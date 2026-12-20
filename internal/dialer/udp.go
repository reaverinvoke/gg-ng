package dialer

// UDP relay paths for each protocol. Every DialUDP returns a connected
// net.Conn per target: Write sends one datagram toward the target, Read
// returns one datagram from it.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// socks5FixUDPFrame wraps a datagram in the RFC 1928 UDP relay header for
// the given target: RSV(2) FRAG(1) ATYP(1) ADDR PORT.
func socks5FixUDPFrame(host string, port uint16, data []byte) []byte {
	var addr []byte
	atyp := byte(0x01)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			addr = v4
		} else {
			atyp, addr = 0x04, ip.To16()
		}
	} else {
		atyp = 0x03
		addr = append([]byte{byte(len(host))}, host...)
	}
	out := make([]byte, 0, 4+len(addr)+2+len(data))
	out = append(out, 0x00, 0x00, 0x00, atyp)
	out = append(out, addr...)
	out = append(out, byte(port>>8), byte(port))
	return append(out, data...)
}

// socks5StripUDPFrame removes the UDP relay header, returning the payload.
func socks5StripUDPFrame(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 {
		return nil, errors.New("socks5 udp: packet too short")
	}
	if pkt[2] != 0x00 { // fragment 0 only (one datagram per frame)
		return nil, errors.New("socks5 udp: fragmented datagram unsupported")
	}
	switch pkt[3] {
	case 0x01:
		if len(pkt) < 4+4+2 {
			return nil, errors.New("socks5 udp: truncated v4")
		}
		return pkt[10:], nil
	case 0x04:
		if len(pkt) < 4+16+2 {
			return nil, errors.New("socks5 udp: truncated v6")
		}
		return pkt[22:], nil
	case 0x03:
		if len(pkt) < 4+1+2 || len(pkt) < 4+1+int(pkt[4])+2 {
			return nil, errors.New("socks5 udp: truncated domain")
		}
		return pkt[4+1+int(pkt[4])+2:], nil
	}
	return nil, fmt.Errorf("socks5 udp: bad address type %#x", pkt[3])
}

// ssUDPFrame builds one Shadowsocks 2017 UDP packet: salt ||
// AEAD(saltedKey, nonce0, ATYP addr port data).
func ssUDPFrame(method, password string, host string, port uint16, data []byte) ([]byte, error) {
	key := evpBytesToKey([]byte(password), ssKeyLen(method))
	saltLen := ssSaltLen(method)
	salt := make([]byte, saltLen)
	if _, err := randRead(salt); err != nil {
		return nil, err
	}
	enc, err := newAEAD(method, hkdfSHA1(key, salt, ssKeyLen(method)))
	if err != nil {
		return nil, err
	}
	body := ssEncodeAddress(host, port)
	body = append(body, data...)
	return append(salt, enc.Seal(nil, aeadNonce(0)[:], body, nil)...), nil
}

// ssUDPOpen decodes one SS UDP packet, returning the payload and source
// address (verified against the expected target when known).
func ssUDPOpen(method, password string, pkt []byte) ([]byte, error) {
	saltLen := ssSaltLen(method)
	if len(pkt) <= saltLen+16 {
		return nil, errors.New("ss udp: packet too short")
	}
	key := evpBytesToKey([]byte(password), ssKeyLen(method))
	enc, err := newAEAD(method, hkdfSHA1(key, pkt[:saltLen], ssKeyLen(method)))
	if err != nil {
		return nil, err
	}
	return enc.Open(nil, aeadNonce(0)[:], pkt[saltLen:], nil)
}

// ssAEADDialerUDPConn couples a local UDP socket with the SS UDP format.
type ssUDPConn struct {
	udp    *net.UDPConn
	raddr  *net.UDPAddr
	method string
	psw    string
	target string
	tport  uint16
}

func (c *ssUDPConn) Write(b []byte) (int, error) {
	pkt, err := ssUDPFrame(c.method, c.psw, c.target, c.tport, b)
	if err != nil {
		return 0, err
	}
	if _, err := c.udp.WriteToUDP(pkt, c.raddr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *ssUDPConn) Read(b []byte) (int, error) {
	pkt := make([]byte, 65535)
	n, _, err := c.udp.ReadFromUDP(pkt)
	if err != nil {
		return 0, err
	}
	body, err := ssUDPOpen(c.method, c.psw, pkt[:n])
	if err != nil {
		return 0, err
	}
	// Strip the echoed SOCKS address prefix.
	host, port, rest, ok := ssSplitAddress(body)
	if !ok || host != c.target || port != c.tport {
		return 0, errors.New("ss udp: reply address mismatch")
	}
	return copy(b, rest), nil
}

// ssSplitAddress splits ATYP addr port from the front of body.
func ssSplitAddress(body []byte) (string, uint16, []byte, bool) {
	if len(body) < 2 {
		return "", 0, nil, false
	}
	switch body[0] {
	case 0x01:
		if len(body) < 1+4+2 {
			return "", 0, nil, false
		}
		return net.IP(body[1:5]).String(), binary.BigEndian.Uint16(body[5:7]), body[7:], true
	case 0x04:
		if len(body) < 1+16+2 {
			return "", 0, nil, false
		}
		return net.IP(body[1:17]).String(), binary.BigEndian.Uint16(body[17:19]), body[19:], true
	case 0x03:
		l := int(body[1])
		if len(body) < 1+1+l+2 {
			return "", 0, nil, false
		}
		return string(body[2 : 2+l]), binary.BigEndian.Uint16(body[2+l : 2+l+2]), body[2+l+2:], true
	}
	return "", 0, nil, false
}

func (c *ssUDPConn) Close() error                       { return c.udp.Close() }
func (c *ssUDPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *ssUDPConn) RemoteAddr() net.Addr               { return c.raddr }
func (c *ssUDPConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *ssUDPConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *ssUDPConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

// DialUDP performs a SOCKS5 UDP ASSOCIATE and returns a framed relay.
func (d *ssAEADDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", d.node.HostPort())
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &ssUDPConn{
		udp: udp, raddr: raddr,
		method: d.node.User, psw: d.node.Password,
		target: host, tport: port,
	}, nil
}

// trojanUDPConn runs Trojan's UDP ASSOCIATE (command 0x03): the control
// stream stays open and datagrams ride [ATYP addr port len data] CRLF.
type trojanUDPConn struct {
	ctrl   net.Conn
	target string
	tport  uint16
	rbuf   []byte
	roff   int
}

func (d *trojanDialer) SupportsUDP() bool { return true }

// DialUDP opens UDP ASSOCIATE over TLS.
func (d *trojanDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	ctrl, err := d.associate(host, port)
	if err != nil {
		return nil, err
	}
	return &trojanUDPConn{ctrl: ctrl, target: host, tport: port}, nil
}

// associate performs the Trojan header + UDP ASSOCIATE command.
func (d *trojanDialer) associate(host string, port uint16) (net.Conn, error) {
	conn, err := dialTLS(context.Background(), func() (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(context.Background(), "tcp", d.node.HostPort())
	}, d.node)
	if err != nil {
		return nil, fmt.Errorf("trojan udp connect: %w", err)
	}
	if !d.node.TLS {
		conn.Close()
		return nil, errors.New("trojan: refusing password without TLS")
	}
	sum := sha256Sum224([]byte(d.node.Password))
	req := append([]byte{}, sum...)
	req = append(req, "\r\n"...)
	req = append(req, "127.0.0.1:0\r\n"...) // bind hint; server replies with its UDP addr
	req = append(req, 0x03)                 // command: UDP ASSOCIATE
	req = append(req, byte(port>>8), byte(port))
	var addr []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			addr = append([]byte{0x01}, v4...)
		} else {
			addr = append([]byte{0x03}, ip.To16()...)
		}
	} else {
		addr = append([]byte{0x02, byte(len(host))}, host...)
	}
	req = append(req, addr...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("trojan udp header: %w", err)
	}
	// The server replies with its UDP bind address: ATYP addr port.
	rep := make([]byte, 1)
	if _, err := io.ReadFull(conn, rep); err != nil {
		conn.Close()
		return nil, fmt.Errorf("trojan udp reply: %w", err)
	}
	var drain int
	switch rep[0] {
	case 0x01:
		drain = 4
	case 0x04:
		drain = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			conn.Close()
			return nil, err
		}
		drain = int(l[0])
	default:
		conn.Close()
		return nil, fmt.Errorf("trojan udp: bad reply type %#x", rep[0])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(drain)+2); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *trojanUDPConn) Write(b []byte) (int, error) {
	pkt := trojanUDPFrame(c.target, c.tport, b)
	if _, err := c.ctrl.Write(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

// trojanUDPFrame: [ATYP addr port len(2) data] CRLF.
func trojanUDPFrame(host string, port uint16, data []byte) []byte {
	var addr []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			addr = append([]byte{0x01}, v4...)
		} else {
			addr = append([]byte{0x03}, ip.To16()...)
		}
	} else {
		addr = append([]byte{0x02, byte(len(host))}, host...)
	}
	out := append([]byte{}, addr...)
	out = append(out, byte(len(data)>>8), byte(len(data)))
	out = append(out, data...)
	return append(out, '\r', '\n')
}

func (c *trojanUDPConn) Read(b []byte) (int, error) {
	for {
		if c.roff < len(c.rbuf) {
			n := copy(b, c.rbuf[c.roff:])
			c.roff += n
			return n, nil
		}
		// Read one framed datagram: ATYP addr port len data CRLF.
		atyp := make([]byte, 1)
		if _, err := io.ReadFull(c.ctrl, atyp); err != nil {
			return 0, err
		}
		var addrLen int
		switch atyp[0] {
		case 0x01:
			addrLen = 4
		case 0x04:
			addrLen = 16
		case 0x03:
			l := make([]byte, 1)
			if _, err := io.ReadFull(c.ctrl, l); err != nil {
				return 0, err
			}
			addrLen = int(l[0])
		default:
			return 0, fmt.Errorf("trojan udp: bad atyp %#x", atyp[0])
		}
		head := make([]byte, addrLen+2)
		if _, err := io.ReadFull(c.ctrl, head); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(head[addrLen:]))
		pkt := make([]byte, size+2)
		if _, err := io.ReadFull(c.ctrl, pkt); err != nil {
			return 0, err
		}
		if pkt[size] != '\r' || pkt[size+1] != '\n' {
			return 0, errors.New("trojan udp: missing CRLF")
		}
		c.rbuf = pkt[:size]
		c.roff = 0
	}
}

func (c *trojanUDPConn) Close() error                       { return c.ctrl.Close() }
func (c *trojanUDPConn) LocalAddr() net.Addr                { return c.ctrl.LocalAddr() }
func (c *trojanUDPConn) RemoteAddr() net.Addr               { return c.ctrl.RemoteAddr() }
func (c *trojanUDPConn) SetDeadline(t time.Time) error      { return c.ctrl.SetDeadline(t) }
func (c *trojanUDPConn) SetReadDeadline(t time.Time) error  { return c.ctrl.SetReadDeadline(t) }
func (c *trojanUDPConn) SetWriteDeadline(t time.Time) error { return c.ctrl.SetWriteDeadline(t) }

// vmessUDPConn frames datagrams inside the VMess UDP stream
// (command 0x02): each chunk payload is [port][ATYP addr][data].
type vmessUDPConn struct {
	*vmessConn
	target string
	tport  uint16
}

func (c *vmessUDPConn) Write(b []byte) (int, error) {
	var addr []byte
	if ip := net.ParseIP(c.target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			addr = append([]byte{0x01}, v4...)
		} else {
			addr = append([]byte{0x03}, ip.To16()...)
		}
	} else {
		addr = append([]byte{0x02, byte(len(c.target))}, c.target...)
	}
	payload := make([]byte, 0, 3+len(addr)+len(b))
	payload = append(payload, byte(c.tport>>8), byte(c.tport))
	payload = append(payload, addr...)
	payload = append(payload, b...)
	return c.vmessConn.Write(payload)
}

func (c *vmessUDPConn) Read(b []byte) (int, error) {
	for {
		n, err := c.vmessConn.Read(b)
		if err != nil {
			return 0, err
		}
		// Strip [port][ATYP addr] from the echoed datagram.
		body := b[:n]
		if len(body) < 4 {
			continue
		}
		switch body[2] {
		case 0x01:
			if len(body) < 3+4 {
				continue
			}
			copy(b, body[7:n])
			return n - 7, nil
		case 0x03:
			l := int(body[3])
			if len(body) < 4+l {
				continue
			}
			copy(b, body[4+l:n])
			return n - 4 - l, nil
		case 0x04:
			if len(body) < 3+16 {
				continue
			}
			copy(b, body[19:n])
			return n - 19, nil
		}
		return n, nil
	}
}

// DialUDP opens the VMess UDP session for one target.
func (d *vmessDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	base, err := d.dial(ctx, 0x02, host, port)
	if err != nil {
		cancel()
		return nil, err
	}
	vc, ok := base.(*vmessConn)
	if !ok {
		cancel()
		base.Close()
		return nil, errors.New("vmess udp: unexpected conn type")
	}
	return &vmessUDPConn{vmessConn: vc, target: host, tport: port}, nil
}

// sha256Sum224 is shared with trojan.go.
func sha256Sum224(data []byte) []byte {
	sum := sha256.Sum224(data)
	return sum[:]
}
