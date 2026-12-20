package transport

// Minimal RFC 6455 WebSocket client for the "ws" proxy transport: one
// upgrade handshake, then bidirectional binary frames. Only what proxy
// transports need is implemented (no permessage-deflate, no cookies).

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// wsDial performs the HTTP upgrade over the (optionally TLS-wrapped) raw
// connection and returns a framed stream.
func wsDial(ctx context.Context, n *link.Node) (net.Conn, error) {
	raw, err := dialRaw(ctx, n)
	if err != nil {
		return nil, err
	}
	if n.TLS {
		tc, err := tlsWrap(ctx, raw, n)
		if err != nil {
			raw.Close()
			return nil, err
		}
		raw = tc
	}
	br, err := wsHandshake(raw, n)
	if err != nil {
		raw.Close()
		return nil, err
	}
	// The handshake reader keeps any bytes buffered past the 101 response.
	return &wsConn{conn: raw, br: br}, nil
}

// wsHandshake sends the upgrade request and validates the 101 response,
// returning the connection's buffered reader for subsequent frame reads.
func wsHandshake(conn net.Conn, n *link.Node) (*bufio.Reader, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := n.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	host := wsHost(n)
	portPart := ""
	if p := n.Port; p != 0 && p != 80 && p != 443 {
		portPart = fmt.Sprintf(":%d", p)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s%s\r\n", host, portPart)
	b.WriteString("Upgrade: websocket\r\n")
	b.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\n", key)
	b.WriteString("Sec-WebSocket-Version: 13\r\n")
	b.WriteString("User-Agent: gg-ng\r\n\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, fmt.Errorf("ws upgrade write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET", URL: &url.URL{Scheme: "http", Host: host}})
	if err != nil {
		return nil, fmt.Errorf("ws upgrade read: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("ws upgrade: HTTP %s", resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
		resp.Header.Get("Sec-WebSocket-Accept") == "" {
		return nil, errors.New("ws upgrade: no websocket confirmation")
	}
	return br, nil
}

// wsConn implements net.Conn over RFC 6455 binary frames.
type wsConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex

	readBuf []byte
	readOff int
	eof     bool
}

func (c *wsConn) Read(p []byte) (int, error) {
	if c.readOff < len(c.readBuf) {
		n := copy(p, c.readBuf[c.readOff:])
		c.readOff += n
		return n, nil
	}
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		switch opcode {
		case 0x2, 0x1: // binary / text payload
			c.readBuf = payload
			c.readOff = 0
			if fin {
				n := copy(p, c.readBuf)
				c.readOff += n
				return n, nil
			}
			// Fragmented message: keep appending continuation frames.
			for !fin {
				var ffin bool
				ffin, opcode, payload, err = c.readFrame()
				if err != nil {
					return 0, err
				}
				if opcode == 0x0 || opcode == 0x2 {
					c.readBuf = append(c.readBuf, payload...)
				}
				fin = ffin
			}
			n := copy(p, c.readBuf)
			c.readOff += n
			return n, nil
		case 0x9: // ping → pong
			if err := c.writeFrame(0xA, payload); err != nil {
				return 0, err
			}
		case 0xA: // pong: ignore
		case 0x8: // close
			_ = c.writeFrame(0x8, nil)
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("ws: unexpected opcode %#x", opcode)
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	if err := c.writeFrame(0x2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// readFrame reads one frame, unmasking server payloads when masked.
func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	h := make([]byte, 2)
	if _, err = io.ReadFull(c.br, h); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	opcode = h[0] & 0x0F
	masked := h[1]&0x80 != 0
	ln := int(h[1] & 0x7F)
	switch ln {
	case 126:
		ext := make([]byte, 2)
		if _, err = io.ReadFull(c.br, ext); err != nil {
			return
		}
		ln = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err = io.ReadFull(c.br, ext); err != nil {
			return
		}
		ln = int(binary.BigEndian.Uint64(ext))
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, ln)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}

// writeFrame emits one client frame (client frames MUST be masked).
func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [14]byte
	hdr[0] = 0x80 | opcode // FIN + opcode
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 0xFFFF:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
		idx = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[idx:], mask[:])
	idx += 4
	if _, err := c.conn.Write(hdr[:idx]); err != nil {
		return err
	}
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	_, err := c.conn.Write(masked)
	return err
}

func (c *wsConn) Close() error                       { return c.conn.Close() }
func (c *wsConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
