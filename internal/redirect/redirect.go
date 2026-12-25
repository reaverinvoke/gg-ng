// Package redirect: platform-neutral declarations shared by every backend.
package redirect

import (
	"context"
	"log/slog"
	"net"
)

// CommandSpec names the child command and its arguments.
type CommandSpec struct {
	Path string
	Args []string
}

// BypassFunc decides whether a destination should bypass the proxy.
type BypassFunc func(host string, port uint16) bool

// Dialer is the minimal dial surface needed to reach targets through the
// proxy node (satisfied by dialer.Dialer).
type Dialer interface {
	DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error)
}

// Options is the platform-neutral configuration for Wrap.
type Options struct {
	// Bypass decides whether a destination should reach the network
	// directly. Platform backends must honor it.
	Bypass BypassFunc
	// Log receives diagnostics.
	Log *slog.Logger
	// Dialer dials the original target through the proxy.
	Dialer Dialer
	// Seccomp enables the seccomp-accelerated tracer (Linux only).
	Seccomp bool
}
