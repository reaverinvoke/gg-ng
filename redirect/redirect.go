// Package redirect: platform-neutral declarations shared by every backend.
package redirect

import (
	"context"
	"errors"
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
	// NoUDP disables UDP support in the local relay (--no-udp).
	NoUDP bool
}

// noUDP hides a dialer's UDP surface so relays treat the node as
// TCP-only when the user passes --no-udp.
type noUDP struct{ Dialer }

// DialUDP always fails: UDP support is disabled.
func (noUDP) DialUDP(string, uint16) (net.Conn, error) {
	return nil, errors.New("udp disabled (--no-udp)")
}

// WithoutUDP wraps d unless udp support is wanted.
func WithoutUDP(d Dialer, udp bool) Dialer {
	if udp {
		return d
	}
	return noUDP{d}
}
