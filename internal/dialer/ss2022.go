package dialer

// Shadowsocks 2022 (SIP022) client, implemented from the published spec:
//   - PSKs are raw base64 keys (NO EVP_BytesToKey);
//   - session subkey = blake3 derive_key("shadowsocks 2022 session subkey", key||salt);
//   - nonces are 12-byte LITTLE-endian counters, incremented after every
//     AEAD operation (each direction has its own counter);
//   - request: salt | [fixed header chunk 11B+tag] | [variable header
//     chunk] | [len chunk][payload chunk]...;
//   - response: salt | [fixed header chunk 27/43B+tag] | payload chunks;
//   - UDP: AES-ECB-encrypted 16-byte separate header (session ID + packet
//     ID) followed by one AEAD body per datagram.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	"lukechampine.com/blake3"
)

// ss2022Params returns (pskLen, saltLen) for a 2022 method.
func ss2022Params(method string) (int, int) {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16, 16
	case "2022-blake3-aes-256-gcm":
		return 32, 32
	}
	return 0, 0
}

// ss2022Subkey = blake3::derive_key("shadowsocks 2022 session subkey", key+salt).
func ss2022Subkey(key, salt []byte, outLen int) []byte {
	out := make([]byte, outLen)
	mat := make([]byte, 0, len(key)+len(salt))
	mat = append(mat, key...)
	mat = append(mat, salt...)
	blake3.DeriveKey(out, "shadowsocks 2022 session subkey", mat)
	return out
}

// ss2022Nonce: 12-byte counter nonce, little-endian from byte 0 (the
// sing shadowaead/shadowio increaseNonce convention, verified against
// sing-box 1.14 captures).
func ss2022Nonce(i uint64) []byte {
	n := make([]byte, 12)
	binary.LittleEndian.PutUint64(n[0:8], i)
	return n
}

// ss2022PSKs decodes the base64 PSK chain ("psk" or, for SIP022 extended
// identities, "identityPsk:...:psk"; the LAST entry is the session key).
func ss2022PSKs(method, password string) ([][]byte, error) {
	want, _ := ss2022Params(method)
	if want == 0 {
		return nil, fmt.Errorf("ss2022: unknown method %q", method)
	}
	var psks [][]byte
	for _, part := range strings.Split(strings.TrimSpace(password), ":") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("ss2022: empty PSK in identity chain")
		}
		psk, err := base64.StdEncoding.DecodeString(part)
		if err != nil {
			psk, err = base64.RawStdEncoding.DecodeString(part)
		}
		if err != nil {
			psk, err = base64.URLEncoding.DecodeString(part)
		}
		if err != nil {
			return nil, fmt.Errorf("ss2022: PSK is not valid base64: %w", err)
		}
		if len(psk) != want {
			return nil, fmt.Errorf("ss2022: PSK is %d bytes, want %d (openssl rand -base64 %d)", len(psk), want, want)
		}
		psks = append(psks, psk)
	}
	if len(psks) == 0 {
		return nil, fmt.Errorf("ss2022: missing PSK")
	}
	return psks, nil
}

// ss2022MaxChunk is the SIP022 payload cap (0xFFFF, up from 0x3FFF).
const ss2022MaxChunk = 0xFFFF

// ss2022Dialer speaks the 2022 edition.
type ss2022Dialer struct {
	node    *link.Node
	psks    [][]byte     // identity chain; the LAST entry is the session key
	psk     []byte       // session PSK (= last entry)
	hashes  [][]byte     // blake3(psk_i)[:16] per identity, for the EIH chain
	block0  cipher.Block // AES-ECB for the UDP separate header (first PSK)
	runner  *pluginRunner
	aead    func(subkey []byte) (cipher.AEAD, error)
}

// newSS2022Dialer validates the node and decodes the PSK chain once.
func newSS2022Dialer(n *link.Node) (Dialer, error) {
	psks, err := ss2022PSKs(n.User, n.Password)
	if err != nil {
		return nil, err
	}
	d := &ss2022Dialer{node: n, psks: psks, psk: psks[len(psks)-1], runner: newPluginRunner(n)}
	d.hashes = make([][]byte, len(psks))
	for i, psk := range psks {
		sum := blake3.Sum512(psk)
		d.hashes[i] = sum[:16]
	}
	if d.block0, err = aes.NewCipher(psks[0]); err != nil {
		return nil, err
	}
	d.aead = func(subkey []byte) (cipher.AEAD, error) {
		block, err := aes.NewCipher(subkey)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	return d, nil
}

// identityHeaders builds the SIP022 extended identity headers for a PSK
// chain: EIH_i = AES-ECB(identitySubkey_i).Encrypt(blake3(psk_{i+1})[:16])
// with identitySubkey_i = blake3 derive_key("shadowsocks 2022 identity
// subkey", psk_i || salt). They go on the wire right after the salt
// (sing-box / sing-shadowsocks2 compatible).
func (d *ss2022Dialer) identityHeaders(salt []byte) []byte {
	if len(d.psks) < 2 {
		return nil
	}
	out := make([]byte, 0, 16*(len(d.psks)-1))
	for i := 0; i < len(d.psks)-1; i++ {
		mat := make([]byte, 0, len(d.psks[i])+len(salt))
		mat = append(mat, d.psks[i]...)
		mat = append(mat, salt...)
		sub := make([]byte, len(d.psks[i]))
		blake3.DeriveKey(sub, "shadowsocks 2022 identity subkey", mat)
		block, err := aes.NewCipher(sub)
		if err != nil {
			return nil
		}
		h := make([]byte, 16)
		block.Encrypt(h, d.hashes[i+1])
		out = append(out, h...)
	}
	return out
}

// ss2022Writer frames one direction: header chunks first, then
// [len chunk][payload chunk] pairs with a LE-counter nonce.
type ss2022Writer struct {
	conn    net.Conn
	aead    cipher.AEAD
	counter uint64
}

// writeChunk seals payload as one AEAD operation and writes it.
func (w *ss2022Writer) writeChunk(payload []byte) error {
	if _, err := w.conn.Write(w.aead.Seal(nil, ss2022Nonce(w.counter), payload, nil)); err != nil {
		return err
	}
	w.counter++
	return nil
}

// writeStream emits payload as [len chunk][payload chunk] pairs, splitting
// large payloads across multiple chunks.
func (w *ss2022Writer) writeStream(payload []byte) error {
	for len(payload) > 0 {
		n := payload
		if len(n) > ss2022MaxChunk {
			n = n[:ss2022MaxChunk]
		}
		var lh [2]byte
		binary.BigEndian.PutUint16(lh[:], uint16(len(n)))
		if err := w.writeChunk(lh[:]); err != nil {
			return err
		}
		if err := w.writeChunk(n); err != nil {
			return err
		}
		payload = payload[len(n):]
	}
	return nil
}

// DialContext performs the 2022 TCP request handshake.
func (d *ss2022Dialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	raw, err := dialBase(ctx, d.node, d.runner)
	if err != nil {
		return nil, fmt.Errorf("ss2022 connect proxy: %w", err)
	}
	_, saltLen := ss2022Params(d.node.User)
	salt := make([]byte, saltLen)
	if _, err := randRead(salt); err != nil {
		raw.Close()
		return nil, err
	}
	enc, err := d.aead(ss2022Subkey(d.psk, salt, len(d.psk)))
	if err != nil {
		raw.Close()
		return nil, err
	}
	w := &ss2022Writer{conn: raw, aead: enc}

	// Fixed-length header chunk: type(0) + timestamp + variable length.
	varHdr := ssEncodeAddress(host, port)
	// Detection prevention: initial payload or non-zero padding MUST be
	// present; pad 1..64 random bytes when the relay has no queued payload.
	padLen := 1 + int(randByte()%64)
	pad := make([]byte, padLen)
	if _, err := randRead(pad); err != nil {
		raw.Close()
		return nil, err
	}
	varHdr = append(varHdr, byte(padLen>>8), byte(padLen))
	varHdr = append(varHdr, pad...)
	fixed := make([]byte, 11)
	fixed[0] = 0 // HeaderTypeClientStream
	binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixed[9:11], uint16(len(varHdr)))

	// salt + identity headers + both header chunks MUST go out in one
	// write (detection prevention, spec §3.1.4).
	burst := make([]byte, 0, saltLen+27+len(varHdr)+32)
	burst = append(burst, salt...)
	burst = append(burst, d.identityHeaders(salt)...)
	burst = append(burst, enc.Seal(nil, ss2022Nonce(w.counter), fixed, nil)...)
	w.counter++
	burst = append(burst, enc.Seal(nil, ss2022Nonce(w.counter), varHdr, nil)...)
	w.counter++
	if _, err := raw.Write(burst); err != nil {
		raw.Close()
		return nil, fmt.Errorf("ss2022 write request: %w", err)
	}

	// The server's response salt is written lazily (with the first
	// response data) by sing-box and friends: derive the read direction
	// on the first read, never eagerly, or the pipeline deadlocks.
	return &ss2022Conn{Conn: raw, w: w, r: &ss2022LazyResp{
		conn: raw, d: d, saltLen: saltLen, reqSalt: salt, pskLen: len(d.psk),
	}}, nil
}

// ss2022LazyResp derives the read AEAD from the server's salt lazily.
type ss2022LazyResp struct {
	conn    net.Conn
	d       *ss2022Dialer
	saltLen int
	reqSalt []byte
	pskLen  int
	r       *ss2022Reader
}

// Read initializes the read AEAD on first use, then decrypts chunks.
func (l *ss2022LazyResp) Read(p []byte) (int, error) {
	if l.r == nil {
		srvSalt := make([]byte, l.saltLen)
		if _, err := io.ReadFull(l.conn, srvSalt); err != nil {
			return 0, fmt.Errorf("ss2022 read server salt: %w", err)
		}
		dec, err := l.d.aead(ss2022Subkey(l.d.psk, srvSalt, l.pskLen))
		if err != nil {
			return 0, err
		}
		l.r = &ss2022Reader{conn: l.conn, aead: dec, reqSalt: l.reqSalt, pskLen: l.pskLen}
	}
	return l.r.Read(p)
}

// ss2022Reader decrypts the response stream and validates the header.
type ss2022Reader struct {
	conn    net.Conn
	aead    cipher.AEAD
	counter uint64
	reqSalt []byte
	pskLen  int
	buf     []byte
	off     int
	started bool
}

func (r *ss2022Reader) Read(p []byte) (int, error) {
	if r.off < len(r.buf) {
		n := copy(p, r.buf[r.off:])
		r.off += n
		return n, nil
	}
	if !r.started {
		// Fixed-length header chunk: type(1)+ts(8)+reqSalt(pskLen)+len(2).
		ct := make([]byte, 11+r.pskLen+16)
		if _, err := io.ReadFull(r.conn, ct); err != nil {
			return 0, err
		}
		plain, err := r.aead.Open(nil, ss2022Nonce(r.counter), ct, nil)
		r.counter++
		if err != nil {
			return 0, fmt.Errorf("ss2022 response header auth: %w", err)
		}
		if plain[0] != 1 {
			return 0, errors.New("ss2022: bad response header type")
		}
		if !bytesEq(plain[9:9+len(r.reqSalt)], r.reqSalt) {
			return 0, errors.New("ss2022: response request-salt mismatch")
		}
		size := int(binary.BigEndian.Uint16(plain[9+len(r.reqSalt) : 11+len(r.reqSalt)]))
		if size == 0 {
			return 0, io.EOF
		}
		body := make([]byte, size+16)
		if _, err := io.ReadFull(r.conn, body); err != nil {
			return 0, err
		}
		payload, err := r.aead.Open(nil, ss2022Nonce(r.counter), body, nil)
		r.counter++
		if err != nil {
			return 0, fmt.Errorf("ss2022 response payload auth: %w", err)
		}
		r.started = true
		r.buf = payload
		r.off = 0
		n := copy(p, payload)
		r.off = n
		return n, nil
	}
	lct := make([]byte, 2+r.aead.Overhead())
	if _, err := io.ReadFull(r.conn, lct); err != nil {
		return 0, err
	}
	lsz, err := r.aead.Open(nil, ss2022Nonce(r.counter), lct, nil)
	if err != nil {
		return 0, fmt.Errorf("ss2022 length chunk auth (nonce op %d): %w", r.counter, err)
	}
	r.counter++
	size := int(binary.BigEndian.Uint16(lsz))
	if size == 0 {
		return 0, io.EOF
	}
	body := make([]byte, size+16)
	if _, err := io.ReadFull(r.conn, body); err != nil {
		return 0, err
	}
	payload, err := r.aead.Open(nil, ss2022Nonce(r.counter), body, nil)
	r.counter++
	if err != nil {
		return 0, fmt.Errorf("ss2022 payload auth: %w", err)
	}
	r.buf = payload
	r.off = copy(p, payload)
	return r.off, nil
}

func bytesEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// randByte returns one random byte.
func randByte() byte {
	var b [1]byte
	_, _ = randRead(b[:])
	return b[0]
}

// ss2022Conn pairs the request writer with the response reader.
type ss2022Conn struct {
	net.Conn
	w *ss2022Writer
	r io.Reader // *ss2022Reader or *ss2022LazyResp (read AEAD derived lazily)
}

func (c *ss2022Conn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *ss2022Conn) Write(b []byte) (int, error) {
	if err := c.w.writeStream(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// DialUDP opens a 2022 UDP session for one target: Write seals one packet,
// Read opens one packet (server→client direction).
func (d *ss2022Dialer) DialUDP(host string, port uint16) (net.Conn, error) {
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	// Resolve the server address once; packets go there directly.
	raddr, err := net.ResolveUDPAddr("udp", d.node.HostPort())
	if err != nil {
		udp.Close()
		return nil, err
	}
	sessionID := make([]byte, 8)
	if _, err := randRead(sessionID); err != nil {
		udp.Close()
		return nil, err
	}
	block, err := aes.NewCipher(d.psk)
	if err != nil {
		udp.Close()
		return nil, err
	}
	block0, err := aes.NewCipher(d.psks[0])
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &ss2022UDPConn{
		udp:       udp,
		raddr:     raddr,
		block:     block,  // server→client separate header (last PSK)
		block0:    block0, // client→server separate header (first PSK)
		d:         d,
		sessionID: sessionID,
		target:    ssEncodeAddress(host, port),
	}, nil
}

func (d *ss2022Dialer) SupportsUDP() bool { return true }

// ss2022UDPConn implements the 2022 UDP packet format for one session.
type ss2022UDPConn struct {
	udp       *net.UDPConn
	raddr     *net.UDPAddr
	block     cipher.Block
	block0    cipher.Block
	d         *ss2022Dialer
	sessionID []byte
	target    []byte
	packetID  uint64
}

// Write sends one datagram: AES-ECB separate header + AEAD body.
func (c *ss2022UDPConn) Write(b []byte) (int, error) {
	c.packetID++
	sep := make([]byte, 16)
	copy(sep[0:8], c.sessionID)
	binary.BigEndian.PutUint64(sep[8:16], c.packetID)
	enc := make([]byte, 16)
	c.block0.Encrypt(enc, sep) // single ECB block per the spec
	sub := ss2022Subkey(c.d.psk, c.sessionID, len(c.d.psk))
	a, err := aes.NewCipher(sub)
	if err != nil {
		return 0, err
	}
	g, err := cipher.NewGCM(a)
	if err != nil {
		return 0, err
	}
	body := make([]byte, 0, 11+len(c.target)+len(b)+16)
	body = append(body, 0) // HeaderTypeClientPacket
	binary.BigEndian.PutUint64(body[len(body):len(body)+8], uint64(time.Now().Unix()))
	body = body[:len(body)+8]
	body = append(body, 0x00, 0x00) // padding length 0 (payload present)
	body = append(body, c.target...)
	body = append(body, b...)
	pkt := enc
	// UDP identity chain: each EIH block XORs the raw session block with
	// blake3(psk_{i+1})[:16] and ECB-encrypts it with psk_i (sing client
	// compatible); the session block itself was already ECB'd with psk_0.
	for i := 0; i < len(c.d.psks)-1; i++ {
		h := make([]byte, 16)
		for j := range h {
			h[j] = c.d.hashes[i+1][j] ^ sep[j]
		}
		blk, err := aes.NewCipher(c.d.psks[i])
		if err != nil {
			return 0, err
		}
		blk.Encrypt(h, h)
		pkt = append(pkt, h...)
	}
	pkt = append(pkt, g.Seal(nil, sep[4:16], body, nil)...)
	if _, err := c.udp.WriteToUDP(pkt, c.raddr); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Read receives one datagram, decrypts it and returns the payload.
func (c *ss2022UDPConn) Read(b []byte) (int, error) {
	buf := make([]byte, 65535)
	n, _, err := c.udp.ReadFromUDP(buf)
	if err != nil {
		return 0, err
	}
	if n < 32 {
		return 0, errors.New("ss2022 udp: packet too short")
	}
	sep := make([]byte, 16)
	c.block.Decrypt(sep, buf[:16])
	sub := ss2022Subkey(c.d.psk, sep[0:8], len(c.d.psk))
	a, _ := aes.NewCipher(sub)
	g, _ := cipher.NewGCM(a)
	body, err := g.Open(nil, sep[4:16], buf[16:n], nil)
	if err != nil {
		return 0, fmt.Errorf("ss2022 udp: body auth: %w", err)
	}
	if len(body) < 1+8+2 {
		return 0, errors.New("ss2022 udp: bad body")
	}
	if body[0] != 1 {
		return 0, errors.New("ss2022 udp: bad server packet type")
	}
	// server→client body: type, ts(8), clientSessionID(8), padLen(2), padding,
	// ATYP addr port, payload.
	off := 1 + 8
	if !bytesEq(body[off:off+8], c.sessionID) {
		return 0, errors.New("ss2022 udp: client session mismatch")
	}
	off += 8
	padLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + padLen
	// Skip the SOCKS address to reach the payload
	// (0x01 IPv4, 0x03 domain, 0x04 IPv6 — SOCKS numbering).
	switch {
	case off < len(body) && body[off] == 0x01:
		off += 1 + 4 + 2
	case off < len(body) && body[off] == 0x03:
		off += 1 + 1 + int(body[off+1]) + 2
	case off < len(body) && body[off] == 0x04:
		off += 1 + 16 + 2
	default:
		return 0, errors.New("ss2022 udp: bad address type")
	}
	if off > len(body) {
		return 0, errors.New("ss2022 udp: truncated body")
	}
	return copy(b, body[off:]), nil
}

func (c *ss2022UDPConn) Close() error                       { return c.udp.Close() }
func (c *ss2022UDPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *ss2022UDPConn) RemoteAddr() net.Addr               { return c.raddr }
func (c *ss2022UDPConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *ss2022UDPConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *ss2022UDPConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }
