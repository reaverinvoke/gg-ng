package transport

// gRPC transport (the "gun" framing): one HTTP/2 POST stream, then both
// sides exchange length-prefixed messages
// ([0x00][len u32be][payload]) until the stream ends.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	"golang.org/x/net/http2"
)

// grpcMaxChunk caps one gun message payload (16 KiB keeps frames small).
const grpcMaxChunk = 16 << 10

// grpcDial opens the HTTP/2 stream and returns a net.Conn over gun frames.
func grpcDial(ctx context.Context, n *link.Node) (net.Conn, error) {
	tr := &http2.Transport{
		AllowHTTP: !n.TLS, // h2c for plain nodes
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			raw, err := dialRaw(ctx, n)
			if err != nil {
				return nil, err
			}
			if !n.TLS {
				return raw, nil
			}
			tc, err := tlsWrap(ctx, raw, n)
			if err != nil {
				raw.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	scheme := "http"
	if n.TLS {
		scheme = "https"
	}
	urlStr := fmt.Sprintf("%s://%s:%d/%s/Tun", scheme, n.Host, n.Port, grpcService(n))
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, "POST", urlStr, pr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "gg-ng/1.0")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("grpc dial %s: %w", urlStr, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("grpc dial %s: HTTP %d", urlStr, resp.StatusCode)
	}
	return &grpcConn{body: resp.Body, pw: pw, ctx: ctx}, nil
}

// grpcConn adapts gun message framing onto the h2 request/response pair.
type grpcConn struct {
	body   io.Reader
	pw     *io.PipeWriter
	ctx    context.Context
	once   sync.Once
	werr   error
	rbuf   []byte
	roff   int
	closed bool
}

func (c *grpcConn) Read(p []byte) (int, error) {
	if c.roff < len(c.rbuf) {
		n := copy(p, c.rbuf[c.roff:])
		c.roff += n
		return n, nil
	}
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c.body, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return 0, io.EOF
			}
			return 0, err
		}
		if hdr[0] != 0x00 {
			// Compressed messages are not part of the gun framing.
			return 0, errors.New("grpc: unexpected compressed gun message")
		}
		ln := int(binary.BigEndian.Uint32(hdr[1:]))
		if ln == 0 {
			continue // empty message (keepalive)
		}
		msg := make([]byte, ln)
		if _, err := io.ReadFull(c.body, msg); err != nil {
			return 0, fmt.Errorf("grpc: read message: %w", err)
		}
		c.rbuf = msg
		c.roff = 0
		n := copy(p, msg)
		c.roff += n
		return n, nil
	}
}

func (c *grpcConn) Write(p []byte) (int, error) {
	total := len(p)
	for off := 0; off < len(p) || (len(p) == 0 && off == 0); off += grpcMaxChunk {
		end := off + grpcMaxChunk
		if end > len(p) {
			end = len(p)
		}
		var hdr [5]byte
		binary.BigEndian.PutUint32(hdr[1:], uint32(end-off))
		if _, err := c.pw.Write(hdr[:]); err != nil {
			return 0, err
		}
		if _, err := c.pw.Write(p[off:end]); err != nil {
			return 0, err
		}
		if len(p) == 0 {
			break
		}
	}
	return total, nil
}

// Close half-closes the writer and waits briefly for the server trailers,
// then drops the stream.
func (c *grpcConn) Close() error {
	c.once.Do(func() {
		c.werr = c.pw.CloseWithError(io.EOF)
		c.closed = true
	})
	// Draining the body lets the server see the half-close; do not block
	// long — the h2 stream is reset by the server's trailers.
	if rc, ok := c.body.(interface{ Close() error }); ok {
		go func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(c.body, 1<<20))
			_ = rc.Close()
		}()
	}
	return c.werr
}

func (c *grpcConn) LocalAddr() net.Addr {
	return addrString("gg-ng-grpc-local")
}

func (c *grpcConn) RemoteAddr() net.Addr {
	return addrString("gg-ng-grpc-remote")
}

func (c *grpcConn) SetDeadline(t time.Time) error {
	type deadliner interface{ SetDeadline(time.Time) error }
	if d, ok := c.body.(deadliner); ok {
		return d.SetDeadline(t)
	}
	return nil // h2 body deadlines follow the context
}

func (c *grpcConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *grpcConn) SetWriteDeadline(t time.Time) error { return nil }

// addrString is a minimal net.Addr placeholder for the h2 stream.
type addrString string

func (a addrString) Network() string { return "grpc" }
func (a addrString) String() string  { return string(a) }
