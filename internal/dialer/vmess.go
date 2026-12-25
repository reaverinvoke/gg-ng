package dialer

// VMess client (AEAD authentication, alterID=0), implemented from the
// published VMess protocol specification (v2fly "VMess 协议" document):
//
//	wire: EAuID(16) | ALength(18) | Nonce(8) | AHeader | data...
//	data: standard chunk format, AES-128-GCM or ChaCha20-Poly1305.
//
// KDF is nested HMAC-SHA256: KDF(key, p1..pn) =
// HMAC(pn, ..HMAC(p1, HMAC("VMess AEAD KDF", key))..).

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	"github.com/gg-ng/gg-ng/internal/transport"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"
)

// vmessKDFSalt is the base HMAC key of the VMess AEAD key derivation.
const vmessKDFSalt = "VMess AEAD KDF"

// vmessCmdKeySalt is appended to the UUID when deriving the command key.
const vmessCmdKeySalt = "c48619fe-8f02-49e0-b9e9-edf763e17e21"

// vmessKDF derives key material with the VMess AEAD KDF: a chain of
// HMAC-SHA256 levels where each level's HASH FUNCTION is the previous
// level's HMAC constructor, the outermost level is keyed with the LAST
// path, and the key material is the message. This is the exact semantic
// of v2ray's aead.KDF (verified against its published test vector
// 53e9d7e1...); a flat "HMAC(output) = message of next" chain produces
// different bytes and every real server rejects the handshake.
func vmessKDF(key []byte, paths ...string) []byte {
	if len(paths) == 0 {
		return nil
	}
	ctor := func() hash.Hash { return hmac.New(sha256.New, []byte(vmessKDFSalt)) }
	for _, p := range paths[:len(paths)-1] {
		p := p
		prev := ctor
		ctor = func() hash.Hash { return hmac.New(prev, []byte(p)) }
	}
	mac := hmac.New(ctor, []byte(paths[len(paths)-1]))
	mac.Write(key)
	return mac.Sum(nil)
}

// vmessCmdKey = MD5(UUID + cmdKeySalt), per the spec's CmdKey definition.
func vmessCmdKey(uuid []byte) []byte {
	h := md5.New()
	h.Write(uuid)
	h.Write([]byte(vmessCmdKeySalt))
	return h.Sum(nil)
}

// vmessAuthID builds the encrypted authentication ID: plaintext is
// timestamp(8, BE) || rand(4) || CRC32-IEEE(12), AES-128-ECB encrypted with
// KDF(cmdKey, "AES Auth ID Encryption")[:16].
func vmessAuthID(cmdKey []byte, ts int64) ([]byte, error) {
	pt := make([]byte, 16)
	binary.BigEndian.PutUint64(pt[0:8], uint64(ts))
	if _, err := randRead(pt[8:12]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(pt[12:16], crc32.ChecksumIEEE(pt[0:12]))
	key := vmessKDF(cmdKey, "AES Auth ID Encryption")[:16]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out, pt)
	return out, nil
}

// vmessDialer speaks VMess with AEAD authentication (alterID must be 0).
type vmessDialer struct {
	node *link.Node
}

// newVMessDialer validates the node before use.
func newVMessDialer(n *link.Node) (Dialer, error) {
	if _, err := parseUUID(n.User); err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	if n.AlterID != 0 {
		return nil, errors.New("vmess: only AEAD authentication (alterID=0) is supported")
	}
	switch n.Cipher {
	case "", "auto", "aes-128-gcm", "chacha20-poly1305", "none":
	default:
		return nil, fmt.Errorf("vmess: unsupported security %q", n.Cipher)
	}
	return &vmessDialer{node: n}, nil
}

// vmessSec picks the payload security code for the node cipher.
func vmessSec(cipher string) byte {
	switch cipher {
	case "chacha20-poly1305":
		return 0x04
	case "none":
		return 0x05
	default: // "", "auto", "aes-128-gcm"
		return 0x03
	}
}

// DialContext opens the transport and runs the VMess request handshake.
func (d *vmessDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	return d.dial(ctx, 0x01, host, port)
}

func (d *vmessDialer) SupportsUDP() bool { return true }

// dial runs the full VMess request/response handshake and returns the
// data-stream connection.
func (d *vmessDialer) dial(ctx context.Context, cmd byte, host string, port uint16) (net.Conn, error) {
	base, err := transport.Dial(ctx, d.node)
	if err != nil {
		return nil, fmt.Errorf("vmess transport: %w", err)
	}
	uuid, err := parseUUID(d.node.User)
	if err != nil {
		base.Close()
		return nil, err
	}
	cmdKey := vmessCmdKey(uuid)

	// Random session parameters.
	iv := make([]byte, 16)
	key := make([]byte, 16)
	respV := make([]byte, 1)
	nonce := make([]byte, 8)
	if _, err := randRead(iv); err != nil {
		base.Close()
		return nil, err
	}
	if _, err := randRead(key); err != nil {
		base.Close()
		return nil, err
	}
	copy(respV, []byte{0x00})
	if _, err := randRead(respV); err != nil {
		base.Close()
		return nil, err
	}
	if _, err := randRead(nonce); err != nil {
		base.Close()
		return nil, err
	}

	// Authentication ID (timestamp ±30s accepted server-side).
	auid, err := vmessAuthID(cmdKey, time.Now().Unix())
	if err != nil {
		base.Close()
		return nil, err
	}

	// Command section (plaintext): ver, IV, key, V, opt, sec, reserved, cmd,
	// port, addr, FNV1a checksum.
	opt := byte(0x05) // S (standard format) | M (metadata obfuscation)
	sec := vmessSec(d.node.Cipher)
	var addr []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			addr = append([]byte{0x01}, v4...)
		} else {
			addr = append([]byte{0x03}, ip.To16()...)
		}
	} else {
		addr = append([]byte{0x02, byte(len(host))}, host...)
	}
	hdr := make([]byte, 0, 41+len(addr))
	hdr = append(hdr, 0x01) // version
	hdr = append(hdr, iv...)
	hdr = append(hdr, key...)
	hdr = append(hdr, respV...)
	hdr = append(hdr, opt)
	hdr = append(hdr, sec) // padding nibble (P<<4) is zero
	hdr = append(hdr, 0x00)
	hdr = append(hdr, cmd)
	hdr = append(hdr, byte(port>>8), byte(port))
	hdr = append(hdr, addr...)
	f := fnv.New32a()
	f.Write(hdr)
	hdr = append(hdr, byte(f.Sum32()>>24), byte(f.Sum32()>>16), byte(f.Sum32()>>8), byte(f.Sum32()))

	// AEAD-encrypt the header.
	aeadKey := vmessKDF(cmdKey, "VMess Header AEAD Key", string(auid), string(nonce))[:16]
	aeadNonce := vmessKDF(cmdKey, "VMess Header AEAD Nonce", string(auid), string(nonce))[:12]
	lenKey := vmessKDF(cmdKey, "VMess Header AEAD Key_Length", string(auid), string(nonce))[:16]
	lenNonce := vmessKDF(cmdKey, "VMess Header AEAD Nonce_Length", string(auid), string(nonce))[:12]
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		base.Close()
		return nil, err
	}
	aead, _ := cipher.NewGCM(block)
	aHeader := aead.Seal(nil, aeadNonce, hdr, auid)
	lb, _ := aes.NewCipher(lenKey)
	lenAead, _ := cipher.NewGCM(lb)
	// The length block carries the PLAINTEXT header length (the server
	// reads headerLen+16 ciphertext bytes); sealing len(aHeader) here —
	// the ciphertext length — made every real server reject the request
	// (found by byte-level capture diffing against the sing-box client).
	aLength := lenAead.Seal(nil, lenNonce, []byte{byte(len(hdr) >> 8), byte(len(hdr))}, auid)

	wire := make([]byte, 0, 16+18+8+len(aHeader))
	wire = append(wire, auid...)
	wire = append(wire, aLength...)
	wire = append(wire, nonce...)
	wire = append(wire, aHeader...)
	if _, err := base.Write(wire); err != nil {
		base.Close()
		return nil, fmt.Errorf("vmess write request: %w", err)
	}

	// Response header material: derive from SHA256 of the request key/IV.
	// The header itself is consumed LAZILY on the first read — reference
	// clients (sing-vmess) do the same because servers may piggy-back the
	// response header on the first data instead of sending it eagerly.
	respKey := sha256.Sum256(key)
	respIV := sha256.Sum256(iv)
	respLenKey := vmessKDF(respKey[:16], "AEAD Resp Header Len Key")[:16]
	respLenNonce := vmessKDF(respIV[:16], "AEAD Resp Header Len IV")[:12]
	respPayKey := vmessKDF(respKey[:16], "AEAD Resp Header Key")[:16]
	respPayNonce := vmessKDF(respIV[:16], "AEAD Resp Header IV")[:12]
	rb, _ := aes.NewCipher(respLenKey)
	respLenAead, _ := cipher.NewGCM(rb)
	readRespHeader := func() error {
		head := make([]byte, 18)
		if _, err := io.ReadFull(base, head); err != nil {
			return fmt.Errorf("vmess read response length: %w", err)
		}
		lplain, err := respLenAead.Open(nil, respLenNonce, head, nil)
		if err != nil {
			return fmt.Errorf("vmess response length auth: %w", err)
		}
		body := make([]byte, int(binary.BigEndian.Uint16(lplain))+16)
		if _, err := io.ReadFull(base, body); err != nil {
			return fmt.Errorf("vmess read response header: %w", err)
		}
		pb, _ := aes.NewCipher(respPayKey)
		respPayAead, _ := cipher.NewGCM(pb)
		rplain, err := respPayAead.Open(nil, respPayNonce, body, nil)
		if err != nil {
			return fmt.Errorf("vmess response header auth: %w", err)
		}
		if len(rplain) < 2 || rplain[0] != respV[0] {
			return errors.New("vmess: response auth V mismatch")
		}
		return nil
	}
	lazy := func(inner net.Conn) net.Conn {
		return &vmessLazyResp{conn: base, inner: inner, init: readRespHeader}
	}

	// Data streams: AES-128-GCM with per-chunk counters.
	if sec == 0x05 {
		return lazy(&vmessPlainConn{conn: base, mask: vmessShake(iv), respMask: vmessShake(respIV[:16])}), nil
	}
	var dataAead cipher.AEAD
	if sec == 0x04 {
		ck := md5.Sum(key)
		ck2 := md5.Sum(ck[:])
		dataAead, err = chacha20poly1305.New(append(ck[:], ck2[:]...))
	} else {
		// Data encryption key = the command section's Key field.
		db, derr := aes.NewCipher(key)
		if derr != nil {
			base.Close()
			return nil, derr
		}
		dataAead, err = cipher.NewGCM(db)
	}
	if err != nil {
		base.Close()
		return nil, err
	}
	// Response direction: the server encrypts data with
	// responseKey = SHA256(requestKey)[:16] (AES) or the MD5-expanded
	// variant (chacha), never with the request key. A single AEAD for
	// both directions made every real server's replies undecryptable.
	var respAead cipher.AEAD
	rk := sha256.Sum256(key)
	if sec == 0x04 {
		ck1 := md5.Sum(rk[:16])
		ck2 := md5.Sum(ck1[:])
		respAead, err = chacha20poly1305.New(append(ck1[:], ck2[:]...))
	} else {
		rb, derr := aes.NewCipher(rk[:16])
		if derr != nil {
			base.Close()
			return nil, derr
		}
		respAead, err = cipher.NewGCM(rb)
	}
	if err != nil {
		base.Close()
		return nil, err
	}
	return lazy(&vmessConn{
		conn:     base,
		aead:     dataAead,
		respAead: respAead,
		iv:       iv,
		respIV:   respIV[:16],
		mask:     vmessShake(iv),
		respMask: vmessShake(respIV[:16]),
	}), nil
}

// vmessLazyResp consumes the encrypted response header transparently on
// the first Read; real servers may not send it eagerly. Everything but
// the first read delegates to the inner data stream.
type vmessLazyResp struct {
	conn  net.Conn // the raw stream the response header arrives on
	inner net.Conn // the data stream (vmessConn / vmessPlainConn)
	init  func() error
	done  bool
}

// Read initializes (reads + validates the response header) on first use.
func (v *vmessLazyResp) Read(p []byte) (int, error) {
	if !v.done {
		v.done = true
		if err := v.init(); err != nil {
			return 0, err
		}
	}
	return v.inner.Read(p)
}

// Write goes through the inner data stream (chunk framing + masking).
func (v *vmessLazyResp) Write(p []byte) (int, error) { return v.inner.Write(p) }

// Close closes the raw stream.
func (v *vmessLazyResp) Close() error { return v.conn.Close() }

// LocalAddr, RemoteAddr and deadline setters mirror the raw stream.
func (v *vmessLazyResp) LocalAddr() net.Addr                { return v.conn.LocalAddr() }
func (v *vmessLazyResp) RemoteAddr() net.Addr               { return v.conn.RemoteAddr() }
func (v *vmessLazyResp) SetDeadline(t time.Time) error      { return v.conn.SetDeadline(t) }
func (v *vmessLazyResp) SetReadDeadline(t time.Time) error  { return v.conn.SetReadDeadline(t) }
func (v *vmessLazyResp) SetWriteDeadline(t time.Time) error { return v.conn.SetWriteDeadline(t) }

// vmessShake creates the Shake128 length-mask stream for one direction.
func vmessShake(seed []byte) sha3.ShakeHash {
	h := sha3.NewShake128()
	h.Write(seed)
	return h
}

// nextMask reads the next 2-byte chunk-length mask.
func nextMask(h sha3.ShakeHash) uint16 {
	var b [2]byte
	if _, err := h.Read(b[:]); err != nil {
		return 0
	}
	return binary.BigEndian.Uint16(b[:])
}

// vmessChunkNonce: data chunk nonce = BE16(count) || IV[2:12].
func vmessChunkNonce(iv []byte, count uint16) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint16(n[0:2], count)
	copy(n[2:], iv[2:12])
	return n
}

// vmessMaxChunk is the spec cap for one data chunk (2^14).
const vmessMaxChunk = 0x3FFF

// vmessConn carries the encrypted chunk stream after the handshake.
type vmessConn struct {
	conn     net.Conn
	respAead cipher.AEAD
	aead     cipher.AEAD
	iv       []byte
	respIV   []byte
	mask     sha3.ShakeHash // request length mask stream
	respMask sha3.ShakeHash // response length mask stream

	// request direction state
	sentHeader bool
	count      uint16
	// response direction state
	rbuf   []byte
	roff   int
	rcount uint16
	reof   bool
}

func (c *vmessConn) Read(p []byte) (int, error) {
	if c.reof {
		return 0, io.EOF
	}
	if c.roff < len(c.rbuf) {
		n := copy(p, c.rbuf[c.roff:])
		c.roff += n
		return n, nil
	}
	for {
		lh := make([]byte, 2)
		if _, err := io.ReadFull(c.conn, lh); err != nil {
			c.reof = true
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, err
		}
		l := binary.BigEndian.Uint16(lh) ^ nextMask(c.respMask)
		if l == 0 {
			c.reof = true
			return 0, io.EOF
		}
		body := make([]byte, int(l))
		if _, err := io.ReadFull(c.conn, body); err != nil {
			c.reof = true
			return 0, err
		}
		plain, err := c.respAead.Open(nil, vmessChunkNonce(c.respIV, c.rcount), body, nil)
		c.rcount++
		if err != nil {
			c.reof = true
			return 0, fmt.Errorf("vmess decrypt chunk: %w", err)
		}
		if len(plain) == 0 {
			c.reof = true
			return 0, io.EOF
		}
		c.rbuf = plain
		c.roff = 0
		n := copy(p, plain)
		c.roff += n
		return n, nil
	}
}

func (c *vmessConn) Write(p []byte) (int, error) {
	total := len(p)
	first := !c.sentHeader
	for {
		payload := p
		if first {
			// The server routes by the header; no target address is needed
			// in the data chunks (unlike shadowsocks).
			first = false
			c.sentHeader = true
		}
		if len(payload) == 0 {
			return total, nil
		}
		n := payload
		if len(n) > vmessMaxChunk-16 { // reserve the GCM tag inside L
			n = n[:vmessMaxChunk-16]
		}
		l := uint16(len(n) + 16)
		lh := make([]byte, 2)
		binary.BigEndian.PutUint16(lh, l^nextMask(c.mask))
		if _, err := c.conn.Write(lh); err != nil {
			return 0, err
		}
		if _, err := c.conn.Write(c.aead.Seal(nil, vmessChunkNonce(c.iv, c.count), n, nil)); err != nil {
			return 0, err
		}
		c.count++
		if len(n) == len(payload) {
			return total, nil
		}
		p = p[len(n):]
	}
}

// Close sends the terminal chunk (empty payload, L = tag length) then closes.
func (c *vmessConn) Close() error {
	l := uint16(16)
	lh := make([]byte, 2)
	binary.BigEndian.PutUint16(lh, l^nextMask(c.mask))
	_, _ = c.conn.Write(lh)
	_, _ = c.conn.Write(c.aead.Seal(nil, vmessChunkNonce(c.iv, c.count), nil, nil))
	return c.conn.Close()
}

func (c *vmessConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *vmessConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *vmessConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *vmessConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *vmessConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// vmessPlainConn is the data stream for security=none (no chunk encryption,
// lengths still masked when opt M was negotiated).
type vmessPlainConn struct {
	conn     net.Conn
	mask     sha3.ShakeHash
	respMask sha3.ShakeHash
	rbuf     []byte
	roff     int
	reof     bool
}

func (c *vmessPlainConn) Read(p []byte) (int, error) {
	if c.reof {
		return 0, io.EOF
	}
	if c.roff < len(c.rbuf) {
		n := copy(p, c.rbuf[c.roff:])
		c.roff += n
		return n, nil
	}
	lh := make([]byte, 2)
	if _, err := io.ReadFull(c.conn, lh); err != nil {
		c.reof = true
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, err
	}
	l := binary.BigEndian.Uint16(lh) ^ nextMask(c.respMask)
	if l == 0 {
		c.reof = true
		return 0, io.EOF
	}
	c.rbuf = make([]byte, int(l))
	if _, err := io.ReadFull(c.conn, c.rbuf); err != nil {
		c.reof = true
		return 0, err
	}
	c.roff = 0
	n := copy(p, c.rbuf)
	c.roff += n
	return n, nil
}

func (c *vmessPlainConn) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := p
		if len(n) > vmessMaxChunk {
			n = n[:vmessMaxChunk]
		}
		lh := make([]byte, 2)
		binary.BigEndian.PutUint16(lh, uint16(len(n))^nextMask(c.mask))
		if _, err := c.conn.Write(lh); err != nil {
			return 0, err
		}
		if _, err := c.conn.Write(n); err != nil {
			return 0, err
		}
		p = p[len(n):]
	}
	return total, nil
}

// Close sends the terminal zero-length chunk then closes.
func (c *vmessPlainConn) Close() error {
	lh := make([]byte, 2)
	binary.BigEndian.PutUint16(lh, uint16(0)^nextMask(c.mask))
	_, _ = c.conn.Write(lh)
	return c.conn.Close()
}

func (c *vmessPlainConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *vmessPlainConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *vmessPlainConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *vmessPlainConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *vmessPlainConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// ensure the tls import stays for future reality integration in dialTLS.
var _ = tls.VersionTLS12
