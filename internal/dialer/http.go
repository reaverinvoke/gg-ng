package dialer

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gg-ng/gg-ng/internal/link"
)

// httpDialer implements HTTP CONNECT (and fails gracefully when the proxy
// answers a non-2xx status).
type httpDialer struct {
	node *link.Node
}

// DialContext opens the tunnel with a CONNECT request.
func (d *httpDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	conn, err := dialTLS(ctx, func() (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", d.node.HostPort())
	}, d.node)
	if err != nil {
		return nil, fmt.Errorf("http connect proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(timeZero) }()
	}
	target := host + ":" + fmt.Sprint(port)
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: http.Header{},
	}
	if d.node.User != "" || d.node.Password != "" {
		req.Header.Set("Proxy-Authorization",
			"Basic "+base64.StdEncoding.EncodeToString([]byte(d.node.User+":"+d.node.Password)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("http CONNECT write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("http CONNECT reply: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		conn.Close()
		return nil, fmt.Errorf("http CONNECT: %s", resp.Status)
	}
	// Anything the server wrote after the response head belongs to the
	// tunnel stream (rare but legal); wrap to surface it first.
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func (d *httpDialer) SupportsUDP() bool { return false }
func (d *httpDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, fmt.Errorf("http proxies have no UDP support")
}

// bufferedConn drains a bufio.Reader before reading the raw connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// hostHeader computes the Host header / SNI-adjacent value for trojan/vless
// websocket or host override.
func hostHeader(n *link.Node) string {
	if n.HostHeader != "" {
		return n.HostHeader
	}
	if n.SNI != "" {
		return n.SNI
	}
	return n.Host
}

// wsPath returns the websocket path with a guaranteed leading slash.
func wsPath(n *link.Node) string {
	p := n.Path
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}
