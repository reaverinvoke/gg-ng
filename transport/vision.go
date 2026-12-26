// XTLS Vision (xtls-rprx-vision) client-side record layer, matching the
// wire format of the reference implementations (xray-core, sing-vmess):
//
//   - the VLESS request header goes out RAW on the TLS connection;
//
//   - afterwards, both directions carry padding records
//
//     [UUID(16, first record only)] [command(1)] [contentLen(2 BE)]
//     [paddingLen(2 BE)] [content] [padding]
//
//   - commands: 0 = padding continue, 1 = padding end, 2 = direct (XTLS
//     splice). After a record with command 1 or 2 the stream is raw;
//
//   - the server's first record also starts with its UUID copy;
//
//   - a stream that does not start with the UUID is treated as raw
//     (passthrough fallback, same as the reference unPadding logic).
//
// The padding pattern mirrors the reference client: TLS-in-TLS streams are
// padded (large padding below 900 bytes of content) and the layer is
// dropped once inner TLS application data (0x17 0x03 0x03) is observed, or
// after a few writes on a plain stream.
package transport

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"unsafe"
)

const (
	visionCommandContinue byte = 0
	visionCommandEnd      byte = 1
	visionCommandDirect   byte = 2

	visionMaxContent = 0xFFFF
	visionHeaderLen  = 5 // command + contentLen + paddingLen
	visionPlainLimit = 3 // writes before a non-TLS stream switches to raw
)

type visionConn struct {
	net.Conn // the TLS/REALITY conn: deadlines, close — and ALL writes
	uuid     []byte
	tls      net.Conn // the TLS/REALITY conn (for draining its internal buffers)
	under    net.Conn // raw TCP conn under the TLS/REALITY layer (XTLS splice)
	r        net.Conn // read source: TLS normally, under after an XTLS splice

	// write state
	uuidSent  bool
	padWrites int
	sawTLS    bool // inner TLS handshake observed on our writes
	rawWrite  bool

	// read state
	rawRead bool
	started bool // UUID handshake done
	buf     []byte
	off     int
}

// NewVisionConn wraps conn (the TLS/REALITY connection) in the Vision
// padding layer; uuid must be the authenticated user's UUID and under must
// be the raw TCP conn beneath it — after a Direct (cmd=2) record the
// reference server splices XTLS and writes outside the outer TLS layer.
func NewVisionConn(conn net.Conn, uuid []byte, under net.Conn) net.Conn {
	if under == nil {
		under = conn
	}
	return &visionConn{Conn: conn, uuid: uuid, tls: conn, under: under, r: conn}
}

// visionPaddingLen mimics the reference padding sizes: TLS-like streams pad
// short records up to ~900 bytes, everything else pads 0..255.
func visionPaddingLen(content int, sawTLS bool) uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	if sawTLS && content < 900 {
		return uint16(900-content) + uint16(b[0])%500
	}
	return uint16(b[0]) % 256
}

// Write emits the payload as padding records until the stream is
// classified (inner TLS application data or a plain stream), then raw.
func (c *visionConn) Write(b []byte) (int, error) {
	if c.rawWrite {
		return c.Conn.Write(b)
	}
	total := len(b)
	for len(b) > 0 {
		content := b
		if len(content) > visionMaxContent {
			content = content[:visionMaxContent]
		}
		c.padWrites++
		isTLSAppData := len(content) >= 3 && content[0] == 0x17 && content[1] == 0x03 && content[2] == 0x03
		isTLSHandshake := len(content) >= 3 && content[0] == 0x16 && content[1] == 0x03
		if isTLSHandshake || isTLSAppData {
			c.sawTLS = true
		}
		cmd := visionCommandContinue
		if isTLSAppData || (!c.sawTLS && c.padWrites >= visionPlainLimit) {
			cmd = visionCommandEnd
			c.rawWrite = true
		}
		padLen := visionPaddingLen(len(content), c.sawTLS)
		rec := make([]byte, 0, len(c.uuid)+visionHeaderLen+len(content)+int(padLen))
		if !c.uuidSent {
			rec = append(rec, c.uuid...)
			c.uuidSent = true
		}
		var cl, pl [2]byte
		binary.BigEndian.PutUint16(cl[:], uint16(len(content)))
		binary.BigEndian.PutUint16(pl[:], padLen)
		rec = append(rec, cmd, cl[0], cl[1], pl[0], pl[1])
		rec = append(rec, content...)
		for i := uint16(0); i < padLen; i++ {
			rec = append(rec, 0)
		}
		if _, err := c.Conn.Write(rec); err != nil {
			return 0, err
		}
		b = b[len(content):]
	}
	return total, nil
}

// Read un-pads the server's records; once a record with command 1 or 2 has
// been consumed the stream is read raw. Reads always go through c.r: TLS
// normally, the raw TCP conn after an XTLS splice — writes stay on TLS.
func (c *visionConn) Read(p []byte) (int, error) {
	for {
		if c.off < len(c.buf) {
			n := copy(p, c.buf[c.off:])
			c.off += n
			return n, nil
		}
		if c.rawRead {
			return c.r.Read(p)
		}
		if !c.started {
			uuid := make([]byte, 16)
			if _, err := io.ReadFull(c.r, uuid); err != nil {
				return 0, err
			}
			if !bytes.Equal(uuid, c.uuid) {
				// Not a padded stream after all: passthrough (the 16 bytes
				// already belong to the payload).
				c.rawRead = true
				c.buf, c.off = uuid, 0
				continue
			}
			c.started = true
			continue
		}
		var hdr [visionHeaderLen]byte
		if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
			return 0, err
		}
		contentLen := int(hdr[1])<<8 | int(hdr[2])
		paddingLen := int(hdr[3])<<8 | int(hdr[4])
		cmd := hdr[0]
		if contentLen == 0 {
			if _, err := io.CopyN(io.Discard, c.r, int64(paddingLen)); err != nil {
				return 0, err
			}
			c.applyCommand(cmd)
			continue
		}
		content := make([]byte, contentLen)
		if _, err := io.ReadFull(c.r, content); err != nil {
			return 0, err
		}
		if paddingLen > 0 {
			if _, err := io.CopyN(io.Discard, c.r, int64(paddingLen)); err != nil {
				return 0, err
			}
		}
		c.applyCommand(cmd)
		c.buf, c.off = content, 0
	}
}

// applyCommand switches the read mode after a record has been consumed:
// End drops the padding layer (reads continue through TLS), Direct also
// moves the reads to the raw TCP conn (XTLS splice), draining whatever the
// TLS layer already swallowed so no stream bytes are lost.
func (c *visionConn) applyCommand(cmd byte) {
	if cmd != visionCommandEnd && cmd != visionCommandDirect {
		return
	}
	c.rawRead = true
	if cmd == visionCommandDirect {
		c.r = c.under
		var content []byte
		for _, b := range tlsBuffered(c.tls) {
			content = append(content, b...)
		}
		if len(content) > 0 {
			c.buf, c.off = content, 0
		}
	}
}

// tlsBuffered drains the TLS connection's internal input/rawInput buffers
// (the same reflection trick the reference vision implementations use):
// bytes already decrypted but unread, and raw bytes the TLS layer swallowed
// from the TCP stream. After an XTLS splice those bytes are plain stream
// data, not TLS records.
func tlsBuffered(tlsConn net.Conn) [][]byte {
	var out [][]byte
	drain := func(v reflect.Value) {
		for _, name := range []string{"input", "rawInput"} {
			f := v.FieldByName(name)
			if !f.IsValid() || !f.CanAddr() || f.Kind() != reflect.Struct {
				continue
			}
			r, ok := reflect.NewAt(f.Type(), unsafe.Pointer(f.Addr().Pointer())).Elem().Addr().Interface().(io.Reader)
			if !ok {
				continue
			}
			b, err := io.ReadAll(r)
			if err == nil && len(b) > 0 {
				out = append(out, b)
			}
		}
	}
	v := reflect.ValueOf(tlsConn)
	if v.Kind() != reflect.Ptr || v.IsNil() {
		return nil
	}
	v = v.Elem()
	drain(v)
	// On utls the buffers live in the embedded *Conn: descend when the
	// direct lookup found nothing (FieldByName does not always reach it).
	if len(out) == 0 {
		if emb := v.FieldByName("Conn"); emb.IsValid() && emb.Kind() == reflect.Ptr && !emb.IsNil() {
			drain(emb.Elem())
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
