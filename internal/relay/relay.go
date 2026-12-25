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
	"sync/atomic"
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
	udp    *net.UDPConn // shares the TCP port; packets → UDPUpstream dialer
	port   uint16
	target mapper.Target
	d      Dialer
	ud     UDPDialer
	log    *slog.Logger
	m      *mapper.Mapper

	upMu      sync.Mutex
	upstreams map[string]*udpUpstream
	closeOnce sync.Once
	done      chan struct{}
	closed    atomic.Bool
	active    atomic.Int64 // unix-nano of last accept or UDP datagram
}

// UDPDialer is the optional UDP relay interface a dialer may implement
// (dialer.Dialer does when the protocol supports UDP).
type UDPDialer interface {
	// DialUDP returns a per-target relay: Write sends one datagram toward
	// the target, Read returns one datagram from it.
	DialUDP(host string, port uint16) (net.Conn, error)
}

// udpUpstream is one proxied UDP session toward a single target.
type udpUpstream struct {
	conn      net.Conn // Write/Read carry datagrams through the proxy
	lastChild *net.UDPAddr
	log       *slog.Logger
}

// New starts a listener for exactly one original target.
// The listener is bound before returning, so the tracer can rewrite the
// child's sockaddr immediately without a race.
func New(d Dialer, m *mapper.Mapper, target mapper.Target, log *slog.Logger) (*Relay, error) {
	return NewAddr(d, m, target, "127.0.0.1", log)
}

// NewAddr is New with an explicit loopback listen IP ("127.0.0.1" or
// "::1"). The WinDivert backend needs ::1 for IPv6 destinations because
// the NAT preserves the address family of the original target.
func NewAddr(d Dialer, m *mapper.Mapper, target mapper.Target, listenIP string, log *slog.Logger) (*Relay, error) {
	network := "tcp"
	udpIP := net.IPv4(127, 0, 0, 1)
	if listenIP == "::1" {
		network = "tcp6"
		udpIP = net.ParseIP("::1")
	}
	listenAddr := listenIP + ":0"
	if listenIP == "::1" {
		// IPv6 literals need brackets in Go's listen address form.
		listenAddr = "[::1]:0"
	}
	ln, err := net.Listen(network, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("relay listen: %w", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	// Bind the UDP socket on the SAME port: TCP and UDP namespaces are
	// independent, so one port serves both the stream relay and the
	// datagram relay (the tracer rewrites connect() and sendto() alike).
	udp, uerr := net.ListenUDP("udp", &net.UDPAddr{IP: udpIP, Port: addr.Port})
	r := &Relay{
		ln:        ln,
		udp:       udp,
		port:      uint16(addr.Port),
		target:    target,
		d:         d,
		log:       log,
		m:         m,
		upstreams: map[string]*udpUpstream{},
		done:      make(chan struct{}),
	}
	r.active.Store(time.Now().UnixNano())
	if ud, ok := d.(UDPDialer); ok && uerr == nil {
		r.ud = ud
		go r.serveUDP()
	}
	m.Put(r.port, target)
	go r.serve()
	return r, nil
}

// Port returns the local port the child will be pointed at.
func (r *Relay) Port() uint16 { return r.port }

// Closed reports whether the relay has been torn down (its listener no
// longer accepts). Callers must not reuse a closed relay's port.
func (r *Relay) Closed() bool { return r.closed.Load() }

// touch records activity so the idle reaper keeps live relays.
func (r *Relay) touch() { r.active.Store(time.Now().UnixNano()) }

// Close tears the listener down and releases the mapping.
func (r *Relay) Close() {
	r.closeOnce.Do(func() {
		r.ln.Close()
		if r.udp != nil {
			r.udp.Close()
		}
		r.upMu.Lock()
		for _, u := range r.upstreams {
			u.conn.Close()
		}
		r.upstreams = map[string]*udpUpstream{}
		r.upMu.Unlock()
		r.m.Delete(r.port)
		r.closed.Store(true)
		close(r.done)
	})
}

// serveUDP forwards child datagrams through the proxy and relays replies
// back to the child's most recent source address.
func (r *Relay) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.touch()
		up := r.upstream(from)
		if up == nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if _, err := up.conn.Write(pkt); err != nil {
			r.log.Debug("udp upstream write", "err", err)
		}
	}
}

// upstream returns the proxied UDP session for the relay's target,
// creating (and replying-from) it lazily per child source.
func (r *Relay) upstream(from *net.UDPAddr) *udpUpstream {
	key := r.target.Host + ":" + fmt.Sprint(r.target.Port)
	r.upMu.Lock()
	defer r.upMu.Unlock()
	up, ok := r.upstreams[key]
	if ok {
		up.lastChild = from
		return up
	}
	if r.ud == nil {
		return nil
	}
	conn, err := r.ud.DialUDP(r.target.Host, r.target.Port)
	if err != nil {
		r.log.Warn("udp upstream dial failed", "target", key, "err", err)
		return nil
	}
	up = &udpUpstream{conn: conn, lastChild: from, log: r.log}
	r.upstreams[key] = up
	go r.pump(up)
	return up
}

// pump forwards datagrams from the proxied session back to the child.
func (r *Relay) pump(up *udpUpstream) {
	buf := make([]byte, 65535)
	for {
		n, err := up.conn.Read(buf)
		if err != nil {
			return
		}
		if up.lastChild == nil {
			continue
		}
		if _, err := r.udp.WriteToUDP(buf[:n], up.lastChild); err != nil {
			return
		}
	}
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
			// No accepts and no UDP datagrams for 5 minutes: a dead
			// listener would leak a port. Established pipes keep working
			// after Close; new connections recreate the relay upstream.
			if time.Since(time.Unix(0, r.active.Load())) >= 5*time.Minute {
				r.Close()
				return
			}
			idle.Reset(5 * time.Minute)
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
		r.touch()
		idle.Reset(5 * time.Minute)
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
