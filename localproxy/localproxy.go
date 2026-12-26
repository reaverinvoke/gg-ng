// Package localproxy exposes a dialer (proxy node) as local SOCKS4/5 and
// HTTP CONNECT servers — the "one port, auto-detected protocol" listener
// the GUI dashboard hands out. Auto-detection reads the first byte: 0x04
// or 0x05 means SOCKS, anything else is parsed as an HTTP request line.
package localproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gg-ng/gg-ng/dialer"
)

// Server serves TCP listeners and bridges every accepted connection
// through d.
type Server struct {
	d       dialer.Dialer
	log     *slog.Logger
	conns   atomic.Int64
	stopped chan struct{}
}

// New builds a server bridging through d.
func New(d dialer.Dialer, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{d: d, log: log, stopped: make(chan struct{})}
}

// Connections reports live bridged connections.
func (s *Server) Connections() int64 { return s.conns.Load() }

// Serve accepts until ln closes or Stop; one goroutine per connection.
func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopped:
				return nil
			default:
				return err
			}
		}
		go s.handle(conn)
	}
}

// Stop marks the accept loop done (listeners are closed by their owner).
func (s *Server) Stop() {
	select {
	case <-s.stopped:
	default:
		close(s.stopped)
	}
}

// handle sniffs the client protocol and bridges.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	var hdr [1]byte
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	s.conns.Add(1)
	defer s.conns.Add(-1)
	switch hdr[0] {
	case 0x04:
		s.socks4(conn)
	case 0x05:
		s.socks5(conn)
	default:
		s.http(conn, hdr[0])
	}
}

// connect dials the target through the node (reply + pipe may follow).
func (s *Server) connect(host string, port uint16) (net.Conn, error) {
	upstream, err := s.d.DialContext(context.Background(), "tcp", host, port)
	if err != nil {
		s.log.Warn("localproxy dial failed", "target", host, "port", port, "err", err)
	}
	return upstream, err
}

// pipe pumps both directions until either side ends, closing both.
func pipe(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// socks5 implements the no-auth subset of RFC 1928 (CONNECT only; UDP
// ASSOCIATE answers command-not-supported).
func (s *Server) socks5(conn net.Conn) {
	// The version byte was already consumed by handle(): read nmethods +
	// methods directly, or the stream desyncs when the client offers more
	// than one auth method (curl offers two).
	var nm [1]byte
	if _, err := io.ReadFull(conn, nm[:]); err != nil {
		return
	}
	methods := make([]byte, nm[0])
	if nm[0] > 0 {
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil { // no auth
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		return
	}
	host, port, ok := readSOCKSAddr(conn, req[3])
	if !ok {
		conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck // general failure
		return
	}
	upstream, err := s.connect(host, port)
	if err != nil {
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck // connection refused
		return
	}
	defer upstream.Close()
	// The success reply must precede the data pump.
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
	pipe(conn, upstream)
}

// readSOCKSAddr parses the ATYP/address/port of a socks4a/5 request.
func readSOCKSAddr(conn net.Conn, atyp byte) (string, uint16, bool) {
	switch atyp {
	case 0x01: // IPv4
		var b [6]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return "", 0, false
		}
		return net.IP(b[:4]).String(), binary.BigEndian.Uint16(b[4:6]), true
	case 0x03: // domain
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", 0, false
		}
		host := make([]byte, l[0])
		if _, err := io.ReadFull(conn, host); err != nil {
			return "", 0, false
		}
		var pp [2]byte
		if _, err := io.ReadFull(conn, pp[:]); err != nil {
			return "", 0, false
		}
		return string(host), binary.BigEndian.Uint16(pp[:]), true
	case 0x04: // IPv6
		var b [18]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return "", 0, false
		}
		return net.IP(b[:16]).String(), binary.BigEndian.Uint16(b[16:18]), true
	}
	return "", 0, false
}

// socks4 implements SOCKS4/4a CONNECT (bind unsupported).
func (s *Server) socks4(conn net.Conn) {
	head := make([]byte, 7) // cmd, port(2), ip(4), nul
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != 0x01 { // CONNECT only
		conn.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		return
	}
	port := binary.BigEndian.Uint16(head[1:3])
	ip := net.IP(head[3:7])
	host := ip.String()
	// 4a: SOCKS4A appends the hostname after the userid when ip starts
	// with 0.0.0.x.
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
		userid, err := readCSTRING(conn)
		if err != nil {
			return
		}
		_ = userid
		hostname, err := readCSTRING(conn)
		if err != nil || hostname == "" {
			conn.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
			return
		}
		host = hostname
	} else {
		if _, err := readCSTRING(conn); err != nil { // userid
			return
		}
	}
	upstream, err := s.connect(host, port)
	if err != nil {
		conn.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		return
	}
	defer upstream.Close()
	conn.Write([]byte{0, 0x5A, byte(port >> 8), byte(port), 0, 0, 0, 0}) //nolint:errcheck
	pipe(conn, upstream)
}

// readCSTRING reads a NUL-terminated string.
func readCSTRING(conn net.Conn) (string, error) {
	var out []byte
	var b [1]byte
	for {
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return "", err
		}
		if b[0] == 0 {
			return string(out), nil
		}
		out = append(out, b[0])
		if len(out) > 255 {
			return "", fmt.Errorf("string too long")
		}
	}
}

// http implements HTTP CONNECT and absolute-URI proxying. The first byte
// (sniffed by handle) is part of the method.
func (s *Server) http(conn net.Conn, first byte) {
	br := bufio.NewReader(io.MultiReader(strings.NewReader(string(first)), conn))
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 3 {
		return
	}
	host, port, ok := splitHostPort(parts[1], defaultPort(parts[2]))
	if !ok {
		conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) //nolint:errcheck
		return
	}
	if strings.EqualFold(parts[0], "CONNECT") {
		upstream, err := s.connect(host, port)
		if err != nil {
			conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n")) //nolint:errcheck
			return
		}
		defer upstream.Close()
		conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n")) //nolint:errcheck
		pipe(conn, upstream)
		return
	}
	// Plain request: dial, replay the head, then pump.
	upstream, err := s.d.DialContext(context.Background(), "tcp", host, port)
	if err != nil {
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n")) //nolint:errcheck
		return
	}
	defer upstream.Close()
	if _, err := io.Copy(upstream, br); err != nil && err != io.EOF {
		return
	}
	done := make(chan struct{}, 1)
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	_, _ = io.Copy(upstream, conn)
	done <- struct{}{}
}

// splitHostPort parses "host[:port]" from a request target (absolute-URI
// or authority-form).
func splitHostPort(target string, def uint16) (string, uint16, bool) {
	t := target
	if i := strings.Index(t, "://"); i >= 0 { // strip scheme for absolute-URI
		t = t[i+3:]
		if j := strings.IndexByte(t, '/'); j >= 0 {
			t = t[:j]
		}
	} else if j := strings.IndexByte(t, '/'); j >= 0 {
		t = t[:j]
	}
	h, p, err := net.SplitHostPort(t)
	if err != nil {
		return t, def, true
	}
	v, err := strconv.Atoi(p)
	if err != nil || v <= 0 || v > 65535 {
		return "", 0, false
	}
	return h, uint16(v), true
}

func defaultPort(proto string) uint16 {
	if strings.HasPrefix(proto, "HTTP/") && !strings.Contains(proto, "1.0") {
		return 80
	}
	return 80
}
