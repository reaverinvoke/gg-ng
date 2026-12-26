// Package transport builds the underlying stream a proxy protocol runs on:
// plain TCP, WebSocket (RFC 6455) or gRPC (the "gun" framing), optionally
// wrapped in TLS — implemented from the public wire behavior of each
// transport, no external transport library.
package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"

	"github.com/gg-ng/gg-ng/link"
)

// Options controls how a transport connection is built for a node.
type Options struct {
	Log logger
}

// logger avoids importing slog everywhere; slog.Logger satisfies it.
type logger interface {
	Debug(msg string, args ...any)
	Warn(msg string, args ...any)
}

// Dial connects to the node's host:port and returns a stream with the
// node's front transports applied, in fixed order: CONNECT proxy (if set)
// → TLS/REALITY → payload injection. The returned connection is ready for
// the proxy protocol to speak on.
func Dial(ctx context.Context, n *link.Node) (net.Conn, error) {
	switch n.Network {
	case "", "tcp":
		var conn net.Conn
		if n.ProxyURL != "" {
			pc, err := proxyConnect(ctx, n)
			if err != nil {
				return nil, err
			}
			conn = pc
		} else {
			raw, err := dialRaw(ctx, n)
			if err != nil {
				return nil, err
			}
			conn = raw
		}
		if n.TLS {
			if n.Reality {
				rc, err := realityDial(ctx, conn, n)
				if err != nil {
					conn.Close()
					return nil, err
				}
				conn = rc
			} else {
				tc, err := tlsWrap(ctx, conn, n)
				if err != nil {
					conn.Close()
					return nil, err
				}
				conn = tc
			}
		}
		if n.Payload != "" {
			pc, err := payloadDial(ctx, conn, n)
			if err != nil {
				conn.Close()
				return nil, err
			}
			conn = pc
		}
		return conn, nil
	case "ws":
		return wsDial(ctx, n)
	case "grpc":
		return grpcDial(ctx, n)
	default:
		return nil, fmt.Errorf("transport: unsupported network %q", n.Network)
	}
}

// dialRaw opens the plain TCP connection to the node.
func dialRaw(ctx context.Context, n *link.Node) (net.Conn, error) {
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", n.HostPort())
	if err != nil {
		return nil, fmt.Errorf("transport dial %s: %w", n.HostPort(), err)
	}
	return conn, nil
}

// tlsWrap upgrades an established raw connection to TLS with the node's
// SNI/allowInsecure settings (REALITY/uTLS integration lands in reality.go).
func tlsWrap(ctx context.Context, raw net.Conn, n *link.Node) (net.Conn, error) {
	hostname := n.SNI
	if hostname == "" {
		hostname = n.Host
	}
	cfg := &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: n.AllowInsecure, //nolint:gosec // explicit user opt-in
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("tls handshake with %s: %w", n.HostPort(), err)
	}
	return tc, nil
}

// wsHost returns the HTTP Host header value for a websocket handshake.
func wsHost(n *link.Node) string {
	if n.HostHeader != "" {
		return n.HostHeader
	}
	if n.SNI != "" {
		return n.SNI
	}
	return n.Host
}

// grpcService returns the gRPC service name (default "GunService" matches
// the convention the transport was designed around; the path/query of the
// share-link overrides it).
func grpcService(n *link.Node) string {
	s := strings.Trim(n.Path, "/")
	if s == "" {
		return "GunService"
	}
	return strings.TrimSuffix(s, "/Tun")
}
