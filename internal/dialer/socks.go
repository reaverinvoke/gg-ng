package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// socks5Dialer implements RFC 1928 (SOCKS5) with username/password auth
// (RFC 1929) and UDP ASSOCIATE (RFC 1928 section 4, for the relay's UDP path).
type socks5Dialer struct {
	node *link.Node
}

// nodeHostPort is a helper for the closure above; the dialer embeds it to
// avoid capturing d in a nested closure after the shadowing fix.
type netDialerWithAddr struct {
	nodeHostPort string
}

func (nd netDialerWithAddr) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, nd.nodeHostPort)
}

// DialContext performs the SOCKS5 greeting, auth, CONNECT and reads the reply.
func (d *socks5Dialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	conn, err := dialTLS(ctx, func() (net.Conn, error) {
		return netDialerWithAddr{nodeHostPort: d.node.HostPort()}.DialContext(ctx, "tcp", "")
	}, d.node)
	if err != nil {
		return nil, fmt.Errorf("socks5 connect proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(timeZero) }()
	}
	if err := socks5Handshake(conn, d.node.User, d.node.Password); err != nil {
		conn.Close()
		return nil, err
	}
	// CONNECT request.
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 CONNECT: %w", err)
	}
	if err := socks5ReadReply(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// socks5Handshake negotiates the auth method.
func socks5Handshake(conn net.Conn, user, password string) error {
	var greeting []byte
	if user != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02} // no-auth, user/pass
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("socks5: bad version %#x", reply[0])
	}
	switch reply[1] {
	case 0x00:
		return nil
	case 0x02:
		return socks5UserPassAuth(conn, user, password)
	case 0xFF:
		return errors.New("socks5: no acceptable auth method")
	default:
		return fmt.Errorf("socks5: unexpected method %#x", reply[1])
	}
}

// socks5UserPassAuth performs RFC 1929 username/password auth.
func socks5UserPassAuth(conn net.Conn, user, password string) error {
	if len(user) > 255 || len(password) > 255 {
		return errors.New("socks5: username/password too long")
	}
	req := make([]byte, 0, 3+len(user)+len(password))
	req = append(req, 0x01, byte(len(user)))
	req = append(req, user...)
	req = append(req, byte(len(password)))
	req = append(req, password...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 auth write: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("socks5 auth reply: %w", err)
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("socks5: auth failed (%#x)", reply[1])
	}
	return nil
}

// socks5ReadReply reads and validates the CONNECT reply head (variable
// bind address is drained).
func socks5ReadReply(conn net.Conn) error {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("socks5 reply: %w", err)
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5: connect rejected: %s", socks5Status(head[1]))
	}
	var drain int
	switch head[3] {
	case 0x01:
		drain = 4 // IPv4
	case 0x03:
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			return fmt.Errorf("socks5 reply addr: %w", err)
		}
		drain = int(lenByte[0])
	case 0x04:
		drain = 16 // IPv6
	default:
		return fmt.Errorf("socks5: bad address type %#x", head[3])
	}
	if drain > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(drain)+2); err != nil { // addr + port
			return fmt.Errorf("socks5 drain: %w", err)
		}
	}
	return nil
}

// socks5Status maps reply codes to human names (RFC 1928 §6).
func socks5Status(code byte) string {
	switch code {
	case 0x01:
		return "general failure"
	case 0x02:
		return "connection not allowed"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	}
	return fmt.Sprintf("code %#x", code)
}

// SupportsUDP: SOCKS5 UDP ASSOCIATE is supported.
func (d *socks5Dialer) SupportsUDP() bool { return true }

// DialUDP performs UDP ASSOCIATE and returns the relay socket pair.
func (d *socks5Dialer) DialUDP(host string, port uint16) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", d.node.HostPort(), timeoutStd)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	if err := socks5Handshake(conn, d.node.User, d.node.Password); err != nil {
		conn.Close()
		return nil, err
	}
	local, err := net.ListenUDP("udp", nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	laddr := local.LocalAddr().(*net.UDPAddr)
	req := []byte{0x05, 0x03, 0x00, 0x01,
		byte(laddr.IP.To4()[0]), byte(laddr.IP.To4()[1]), byte(laddr.IP.To4()[2]), byte(laddr.IP.To4()[3]),
		byte(laddr.Port >> 8), byte(laddr.Port)}
	if _, err := conn.Write(req); err != nil {
		local.Close()
		conn.Close()
		return nil, fmt.Errorf("socks5 udp associate write: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		local.Close()
		conn.Close()
		return nil, fmt.Errorf("socks5 udp reply: %w", err)
	}
	if head[1] != 0x00 {
		local.Close()
		conn.Close()
		return nil, fmt.Errorf("socks5: udp associate rejected: %s", socks5Status(head[1]))
	}
	var relayIP net.IP
	switch head[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			local.Close()
			conn.Close()
			return nil, err
		}
		relayIP = net.IP(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			local.Close()
			conn.Close()
			return nil, err
		}
		relayIP = net.IP(b)
	case 0x03:
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			local.Close()
			conn.Close()
			return nil, err
		}
		b := make([]byte, lenByte[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			local.Close()
			conn.Close()
			return nil, err
		}
		relayIP = net.IP(b)
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		local.Close()
		conn.Close()
		return nil, err
	}
	relayAddr := &net.UDPAddr{IP: relayIP, Port: int(binary.BigEndian.Uint16(portBytes))}
	uc, err := net.DialUDP("udp", laddr, relayAddr)
	if err != nil {
		local.Close()
		conn.Close()
		return nil, err
	}
	return &socks5UDPConn{udp: uc, tcp: conn, target: host, tport: port}, nil
}

// socks5UDPConn couples the UDP relay socket with the TCP control channel:
// closing the TCP stream tears the association down server-side (RFC 1928).
// Datagrams carry the RFC 1928 UDP relay header.
type socks5UDPConn struct {
	udp    *net.UDPConn
	tcp    net.Conn
	target string
	tport  uint16
}

func (c *socks5UDPConn) Read(b []byte) (int, error) {
	pkt := make([]byte, 65535)
	n, err := c.udp.Read(pkt)
	if err != nil {
		return 0, err
	}
	data, err := socks5StripUDPFrame(pkt[:n])
	if err != nil {
		return 0, err
	}
	return copy(b, data), nil
}

func (c *socks5UDPConn) Write(b []byte) (int, error) {
	return c.udp.Write(socks5FixUDPFrame(c.target, c.tport, b))
}
func (c *socks5UDPConn) Close() error {
	c.udp.Close()
	return c.tcp.Close()
}
func (c *socks5UDPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *socks5UDPConn) RemoteAddr() net.Addr               { return c.udp.RemoteAddr() }
func (c *socks5UDPConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *socks5UDPConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

// socks4Dialer implements SOCKS4 (and 4a with hostname, RFC 1413-adjacent
// classic protocol; 4a per the socks4a extension note).
type socks4Dialer struct {
	node *link.Node
}

// DialContext issues a SOCKS4/4a CONNECT.
func (d *socks4Dialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	conn, err := func() (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", d.node.HostPort())
	}()
	if err != nil {
		return nil, fmt.Errorf("socks4 connect proxy: %w", err)
	}
	req := make([]byte, 0, 12+len(host))
	req = append(req, 0x04, 0x01, byte(port>>8), byte(port))
	if d.node.Protocol == link.SOCKS4A || net.ParseIP(host) == nil {
		// 4a: fake IP 0.0.0.x, then the hostname after the user string.
		req = append(req, 0, 0, 0, 1)
	} else {
		ip := net.ParseIP(host).To4()
		if ip == nil {
			conn.Close()
			return nil, fmt.Errorf("socks4: %q is not an IPv4 address", host)
		}
		req = append(req, ip...)
	}
	req = append(req, d.node.User...)
	req = append(req, 0) // NUL user terminator
	if d.node.Protocol == link.SOCKS4A || net.ParseIP(host) == nil {
		req = append(req, host...)
		req = append(req, 0) // NUL host terminator
	}
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks4 write: %w", err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks4 reply: %w", err)
	}
	if reply[1] != 0x5A {
		conn.Close()
		return nil, fmt.Errorf("socks4: rejected (%#x)", reply[1])
	}
	return conn, nil
}

func (d *socks4Dialer) SupportsUDP() bool { return false }
func (d *socks4Dialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, errors.New("socks4 has no UDP support")
}

// timeZero is the zero deadline used to clear per-call deadlines.
var timeZero time.Time

// timeoutStd is the default timeout for dialer-level operations.
const timeoutStd = 10 * time.Second
