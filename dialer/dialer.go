// Package dialer implements outbound proxy protocol dialers.
//
// A Dialer turns "connect me to host:port" into a connected stream through
// a specific proxy protocol. All dialers share the same interface so the
// relay, the node tester and the racing selector can treat them alike.
package dialer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"net"

	"github.com/gg-ng/gg-ng/link"
)

// Dialer establishes a stream connection to host:port via a proxy node.
type Dialer interface {
	// DialContext connects to target host:port through the proxy.
	DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error)
	// SupportsUDP reports whether the node's protocol can relay UDP.
	SupportsUDP() bool
	// DialUDP, if SupportsUDP() is true, returns a connected UDP relay.
	DialUDP(host string, port uint16) (net.Conn, error)
}

// New builds the Dialer for a parsed node.
func New(n *link.Node) (Dialer, error) {
	switch n.Protocol {
	case link.SOCKS5:
		return &socks5Dialer{node: n}, nil
	case link.SOCKS4, link.SOCKS4A:
		return &socks4Dialer{node: n}, nil
	case link.HTTP:
		return &httpDialer{node: n}, nil
	case link.Shadowsocks:
		return newShadowsocksDialer(n)
	case link.Trojan:
		return &trojanDialer{node: n}, nil
	case link.VLESS:
		return &vlessDialer{node: n}, nil
	case link.VMess:
		return newVMessDialer(n)
	case link.SSH:
		return newSSHDialer(n)
	}
	return nil, fmt.Errorf("protocol %q: no dialer", n.Protocol)
}

// dialTLS wraps the raw TCP connection in TLS when the node requires it,
// honoring SNI and allowInsecure.
func dialTLS(ctx context.Context, raw func() (net.Conn, error), n *link.Node) (net.Conn, error) {
	conn, err := raw()
	if err != nil {
		return nil, err
	}
	if !n.TLS {
		return conn, nil
	}
	hostname := n.SNI
	if hostname == "" {
		hostname = n.Host
	}
	cfg := &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: n.AllowInsecure, //nolint:gosec // explicit user opt-in
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("tls handshake with %s: %w", n.HostPort(), err)
	}
	return tc, nil
}

// randRead fills b with crypto-random bytes.
func randRead(b []byte) (int, error) { return rand.Read(b) }

// hostHeaderString is kept for tests.
var _ = fmt.Sprint
