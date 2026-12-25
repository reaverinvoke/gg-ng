package dialer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/gg-ng/gg-ng/internal/link"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// newShadowsocksDialer builds the AEAD or stream-cipher dialer for a node.
func newShadowsocksDialer(n *link.Node) (Dialer, error) {
	method := n.User
	switch method {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
		"xchacha20-ietf-poly1305":
		return &ssAEADDialer{node: n, runner: newPluginRunner(n)}, nil
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
		return newSS2022Dialer(n)
	case "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"chacha20", "chacha20-ietf", "bf-cfb", "cast5-cfb", "des-cfb":
		return &ssStreamDialer{node: n, runner: newPluginRunner(n)}, nil
	case "":
		return nil, errors.New("ss: missing cipher method")
	default:
		return nil, fmt.Errorf("ss: unsupported cipher %q", method)
	}
}

// ssSaltLen returns the salt length for an AEAD method.
func ssSaltLen(method string) int {
	switch method {
	case "aes-128-gcm":
		return 16
	case "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
		return 32
	}
	return 32
}

// ssKeyLen returns the key length for a method.
func ssKeyLen(method string) int {
	switch method {
	case "aes-128-gcm", "aes-128-cfb", "rc4-md5":
		return 16
	case "aes-192-gcm", "aes-192-cfb":
		return 24
	default:
		return 32
	}
}

// evpBytesToKey derives the key (and stream-cipher IV seed) from the
// password the classic Shadowsocks way: MD5 chains.
func evpBytesToKey(password []byte, keyLen int) []byte {
	var buf, last []byte
	for len(buf) < keyLen {
		h := md5.New()
		h.Write(last)
		h.Write(password)
		last = h.Sum(nil)
		buf = append(buf, last...)
	}
	return buf[:keyLen]
}

// hkdfSHA1 derives the AEAD subkey: key = HKDF-SHA1(key, salt, "ss-subkey", 32).
func hkdfSHA1(key, salt []byte, outLen int) []byte {
	r := hkdf.New(sha1.New, key, salt, []byte("ss-subkey"))
	out := make([]byte, outLen)
	_, _ = io.ReadFull(r, out)
	return out
}

// ssAEADDialer speaks the modern Shadowsocks AEAD framing (SIP004):
//
//	salt | [len-block][tag] [payload-block][tag] ...
type ssAEADDialer struct {
	node   *link.Node
	runner *pluginRunner
}

// DialContext connects and wraps the stream in the AEAD codec.
func (d *ssAEADDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	raw, err := dialBase(ctx, d.node, d.runner)
	if err != nil {
		return nil, fmt.Errorf("ss connect proxy: %w", err)
	}
	key := evpBytesToKey([]byte(d.node.Password), ssKeyLen(d.node.User))
	salt := make([]byte, ssSaltLen(d.node.User))
	if _, err := randRead(salt); err != nil {
		raw.Close()
		return nil, err
	}
	enc, err := newAEAD(d.node.User, hkdfSHA1(key, salt, ssKeyLen(d.node.User)))
	if err != nil {
		raw.Close()
		return nil, err
	}
	// First payload: salt is sent in the clear, then the target address
	// encrypted with the salted key.
	target := ssEncodeAddress(host, port)
	if _, err := raw.Write(salt); err != nil {
		raw.Close()
		return nil, err
	}
	w := &ssAEADWriter{conn: raw, aead: enc, first: append([]byte{}, target...)}
	if _, err := w.Write(nil); err != nil { // flush the address block
		raw.Close()
		return nil, err
	}
	// The server's response salt is NOT sent eagerly by every server:
	// sing-box (and libev in some paths) writes it with the first
	// response data, after our request has flowed. Blocking here would
	// deadlock the pipeline, so the salt is consumed lazily on the first
	// read through ssLazyResp.
	return &ssConn{Conn: raw, r: &ssLazyResp{conn: raw, key: key, method: d.node.User}, w: w}, nil
}

// ssLazyResp derives the read direction (server salt → subkey) lazily.
type ssLazyResp struct {
	conn   net.Conn
	key    []byte
	method string
	r      *ssAEADReader
}

// Read initializes the read AEAD on first use, then decrypts.
func (l *ssLazyResp) Read(p []byte) (int, error) {
	if l.r == nil {
		srvSalt := make([]byte, ssSaltLen(l.method))
		if _, err := io.ReadFull(l.conn, srvSalt); err != nil {
			return 0, fmt.Errorf("ss read server salt: %w", err)
		}
		dec, err := newAEAD(l.method, hkdfSHA1(l.key, srvSalt, ssKeyLen(l.method)))
		if err != nil {
			return 0, err
		}
		l.r = &ssAEADReader{conn: l.conn, aead: dec}
	}
	return l.r.Read(p)
}

func (d *ssAEADDialer) SupportsUDP() bool { return true }

// newAEAD builds the AEAD cipher for a method name.
func newAEAD(method string, key []byte) (cipher.AEAD, error) {
	switch method {
	case "aes-128-gcm":
		block, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case "aes-256-gcm":
		block, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
		return chacha20poly1305.New(key[:32])
	}
	return nil, fmt.Errorf("ss: not an AEAD method: %q", method)
}

// aeadNonce builds the SIP004 nonce for AEAD operation i: the 12-byte
// nonce is the LITTLE-ENDIAN encoding of the operation counter (the same
// convention as shadowsocks-libev, shadowsocks-rust and sing: byte 0 is
// the least significant). Length and payload blocks each consume one
// operation number. Verified against sing-box 1.14 captures: a
// big-endian counter is accepted by no real server.
func aeadNonce(i uint64) []byte {
	var n [12]byte
	binary.LittleEndian.PutUint64(n[0:8], i)
	return n[:]
}

// ssAEADReader decrypts [len][tag][payload][tag] blocks.
type ssAEADReader struct {
	conn net.Conn
	aead cipher.AEAD
	n    uint64 // next AEAD operation number (own direction counter)
	buf  []byte // undecrypted payload already read
	off  int
}

// Read decrypts the next block on demand.
func (r *ssAEADReader) Read(p []byte) (int, error) {
	if r.off < len(r.buf) {
		n := copy(p, r.buf[r.off:])
		r.off += n
		return n, nil
	}
	head := make([]byte, 2+r.aead.Overhead())
	if _, err := io.ReadFull(r.conn, head); err != nil {
		return 0, err
	}
	plain, err := r.aead.Open(nil, aeadNonce(r.n), head, nil)
	if err != nil {
		return 0, fmt.Errorf("ss decrypt length: %w", err)
	}
	r.n++
	if len(plain) != 2 {
		return 0, errors.New("ss: bad length block")
	}
	size := int(binary.BigEndian.Uint16(plain))
	if size == 0 {
		return 0, errors.New("ss: zero-length block")
	}
	block := make([]byte, size+r.aead.Overhead())
	if _, err := io.ReadFull(r.conn, block); err != nil {
		return 0, err
	}
	payload, err := r.aead.Open(nil, aeadNonce(r.n), block, nil)
	if err != nil {
		return 0, fmt.Errorf("ss decrypt payload: %w", err)
	}
	r.n++
	r.buf = payload
	r.off = copy(p, payload)
	return r.off, nil
}

// ssAEADWriter encrypts writes into [len][tag][payload][tag] blocks.
type ssAEADWriter struct {
	conn  net.Conn
	aead  cipher.AEAD
	first []byte // pending target address for the first block
	n     uint64 // next AEAD operation number (own direction counter)
}

// ssMaxChunk is the SIP004 payload cap per chunk (2^14-1).
const ssMaxChunk = 0x3FFF

// Write encrypts p into one or more [len][tag][payload][tag] blocks
// (target address piggybacks on block 0; writes larger than the SIP004
// chunk cap are split transparently).
func (w *ssAEADWriter) Write(p []byte) (int, error) {
	total := len(p)
	for {
		payload := p
		if w.first != nil {
			payload = append(w.first, p...)
			w.first = nil
		}
		if len(payload) == 0 {
			return total, nil
		}
		if len(payload) > ssMaxChunk {
			// Split: seal only the first ssMaxChunk bytes this round.
			if err := w.sealChunk(payload[:ssMaxChunk]); err != nil {
				return 0, err
			}
			p = p[ssMaxChunk:]
			continue
		}
		if err := w.sealChunk(payload); err != nil {
			return 0, err
		}
		return total, nil
	}
}

// sealChunk emits one length block + one payload block for payload.
func (w *ssAEADWriter) sealChunk(payload []byte) error {
	lenPlain := []byte{byte(len(payload) >> 8), byte(len(payload))}
	lenBlock := w.aead.Seal(nil, aeadNonce(w.n), lenPlain, nil)
	if _, err := w.conn.Write(lenBlock); err != nil {
		return err
	}
	w.n++
	dataBlock := w.aead.Seal(nil, aeadNonce(w.n), payload, nil)
	if _, err := w.conn.Write(dataBlock); err != nil {
		return err
	}
	w.n++
	return nil
}

// ssConn adapts the AEAD reader/writer pair onto the raw connection.
type ssConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c *ssConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *ssConn) Write(b []byte) (int, error) { return c.w.Write(b) }

// ssEncodeAddress renders the Shadowsocks SOCKS address format.
func ssEncodeAddress(host string, port uint16) []byte {
	var b []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0x01)
			b = append(b, v4...)
		} else {
			b = append(b, 0x04)
			b = append(b, ip.To16()...)
		}
	} else {
		b = append(b, 0x03, byte(len(host)))
		b = append(b, host...)
	}
	b = append(b, byte(port>>8), byte(port))
	return b
}

// ssStreamDialer speaks the legacy stream-cipher framing (no tag blocks):
//
//	iv | encrypted(address | data...)
type ssStreamDialer struct {
	node   *link.Node
	runner *pluginRunner
}

// DialContext connects and wraps the stream cipher codec.
func (d *ssStreamDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	raw, err := dialBase(ctx, d.node, d.runner)
	if err != nil {
		return nil, fmt.Errorf("ss connect proxy: %w", err)
	}
	key := evpBytesToKey([]byte(d.node.Password), ssKeyLen(d.node.User))
	ivLen := streamIVLen(d.node.User)
	iv := make([]byte, ivLen)
	if _, err := randRead(iv); err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(iv); err != nil {
		raw.Close()
		return nil, err
	}
	w, r, err := newStreamCipher(d.node.User, key, iv, raw)
	if err != nil {
		raw.Close()
		return nil, err
	}
	target := ssEncodeAddress(host, port)
	if _, err := w.Write(target); err != nil {
		raw.Close()
		return nil, err
	}
	return &ssConn{Conn: raw, r: r, w: w}, nil
}

func (d *ssStreamDialer) SupportsUDP() bool { return false }
func (d *ssStreamDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, errors.New("ss stream UDP not supported")
}

// streamIVLen returns the legacy IV size per method.
func streamIVLen(method string) int {
	switch method {
	case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "bf-cfb", "des-cfb", "cast5-cfb":
		return 16
	case "chacha20", "chacha20-ietf":
		return 8
	case "rc4-md5":
		return 16
	}
	return 16
}

// newStreamCipher builds the read/write pair for legacy methods over the raw
// connection. Both sides share the same cipher stream state per direction.
func newStreamCipher(method string, key, iv []byte, raw net.Conn) (io.Writer, io.Reader, error) {
	switch method {
	case "rc4-md5":
		h := md5.New()
		h.Write(key)
		h.Write(iv)
		rc, err := rc4.NewCipher(h.Sum(nil))
		if err != nil {
			return nil, nil, err
		}
		return &streamWriter{c: rc, w: raw}, &streamReader{c: rc, r: raw}, nil
	case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, err
		}
		return &streamWriter{c: cipher.NewCFBEncrypter(block, iv), w: raw},
			&streamReader{c: cipher.NewCFBDecrypter(block, iv), r: raw}, nil
	}
	return nil, nil, fmt.Errorf("ss: unknown stream method %q", method)
}

// streamWriter encrypts p with the outbound stream state and writes it out.
type streamWriter struct {
	c cipher.Stream
	w io.Writer
}

func (s *streamWriter) Write(p []byte) (int, error) {
	out := make([]byte, len(p))
	s.c.XORKeyStream(out, p)
	return s.w.Write(out)
}

// streamReader decrypts with the inbound stream state.
type streamReader struct {
	c cipher.Stream
	r io.Reader
}

func (s *streamReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.c.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}
