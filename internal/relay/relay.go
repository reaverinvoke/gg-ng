// Package relay runs the local TCP relay the traced child is redirected to.
//
// Each intercepted connect() gets a dedicated listener on 127.0.0.1:0 whose
// port the tracer pokes into the child's sockaddr. The first accepted
// connection is dialed through the proxy dialer to the original target and
// spliced bidirectionally.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/mapper"
)

// Dialer is the minimal dial surface the relay needs. dialer.Dialer
// satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error)
}

// Relay owns the listener for one intercepted connection.
type Relay struct {
	ln     net.Listener
	port   uint16
	target mapper.Target
	d      Dialer
	log    *slog.Logger
	m      *mapper.Mapper

	closeOnce sync.Once
	done      chan struct{}
}

// New starts a listener for exactly one original target.
// The listener is bound before returning, so the tracer can rewrite the
// child's sockaddr immediately without a race.
func New(d Dialer, m *mapper.Mapper, target mapper.Target, log *slog.Logger) (*Relay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("relay listen: %w", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	r := &Relay{
		ln:     ln,
		port:   uint16(addr.Port),
		target: target,
		d:      d,
		log:    log,
		m:      m,
		done:   make(chan struct{}),
	}
	m.Put(r.port, target)
	go r.serve()
	return r, nil
}

// Port returns the local port the child will be pointed at.
func (r *Relay) Port() uint16 { return r.port }

// Close tears the listener down and releases the mapping.
func (r *Relay) Close() {
	r.closeOnce.Do(func() {
		r.ln.Close()
		r.m.Delete(r.port)
		close(r.done)
	})
}

// serve accepts connections until Close. The child reconnecting the same
// rewritten sockaddr (rare but possible after EINTR) simply gets a new relay.
func (r *Relay) serve() {
	idle := time.NewTimer(5 * time.Minute)
	defer idle.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-idle.C:
			// Nothing ever connected: a dead listener would leak a port.
			r.Close()
			return
		default:
		}
		r.ln.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
		conn, err := r.ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		go r.pipe(conn)
	}
}

// pipe connects one accepted child connection through the proxy.
func (r *Relay) pipe(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	upstream, err := r.d.DialContext(ctx, "tcp", r.target.Host, r.target.Port)
	if err != nil {
		r.log.Warn("relay dial failed", "target", r.target.Host, "port", r.target.Port, "err", err)
		return
	}
	defer upstream.Close()
	// Reset the accept deadline for real traffic.
	conn.SetDeadline(time.Time{})
	r.log.Debug("relaying", "from", conn.RemoteAddr(), "to", fmt.Sprintf("%s:%d", r.target.Host, r.target.Port))
	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
	// Half-close handling: when one side finishes, signal the other by
	// closing both (simple, robust; full-duplex shutdowns are rare needs).
}
