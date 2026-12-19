package dialer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/gg-ng/gg-ng/internal/link"
)

// trojanDialer implements the Trojan-gfw protocol: TLS + a fixed header of
//
//	hex(SHA224(password)) CRLF host:port CRLF CRLF
//
// followed by the raw stream.
type trojanDialer struct {
	node *link.Node
}

// DialContext writes the Trojan header and returns the tunneled stream.
func (d *trojanDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	conn, err := dialTLS(ctx, func() (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", d.node.HostPort())
	}, d.node)
	if err != nil {
		return nil, fmt.Errorf("trojan connect proxy: %w", err)
	}
	// Trojan requires TLS; a node parsed with security=none still needs an
	// explicit opt-in, else reject early rather than leak the password.
	if !d.node.TLS {
		conn.Close()
		return nil, errors.New("trojan: refusing to send password without TLS (use security=tls)")
	}
	sum := sha256.Sum224([]byte(d.node.Password))
	var b strings.Builder
	b.WriteString(hex.EncodeToString(sum[:]))
	b.WriteString("\r\n")
	b.WriteString(host)
	b.WriteString(fmt.Sprintf(":%d\r\n", port))
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		conn.Close()
		return nil, fmt.Errorf("trojan header: %w", err)
	}
	// The server sends no reply: the connection is now a tunnel.
	return conn, nil
}

func (d *trojanDialer) SupportsUDP() bool { return false }
func (d *trojanDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, errors.New("trojan UDP relay not supported")
}

// vlessDialer implements the VLESS protocol header:
//
//	version(1) UUID(16) addons-len(1) [addons] command(1) port(2) addr-type(1)
//	addr variable-len
//
// followed by the raw stream. Flow is announced in the addons for XTLS.
type vlessDialer struct {
	node *link.Node
}

// DialContext writes the VLESS request header.
func (d *vlessDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	conn, err := dialTLS(ctx, func() (net.Conn, error) {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", d.node.HostPort())
	}, d.node)
	if err != nil {
		return nil, fmt.Errorf("vless connect proxy: %w", err)
	}
	uuid, err := parseUUID(d.node.User)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("vless uuid: %w", err)
	}
	// addons: {"flow": "..."} when set.
	addons := ""
	if d.node.Flow != "" {
		addons = `{"flow":"` + d.node.Flow + `"}`
	}
	// Address: type 0x01 IPv4, 0x02 domain, 0x03 IPv6 (spec order).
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
	req := make([]byte, 0, 3+len(uuid)+len(addons)+len(addr))
	req = append(req, 0x00) // version
	req = append(req, uuid...)
	req = append(req, byte(len(addons)))
	req = append(req, addons...)
	req = append(req, 0x01) // command: TCP
	req = append(req, byte(port>>8), byte(port))
	req = append(req, addr...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("vless header: %w", err)
	}
	// VLESS replies with a tiny response header: version + addons length.
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		conn.Close()
		return nil, fmt.Errorf("vless response: %w", err)
	}
	if extra := int(head[1]); extra > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(extra)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("vless addons: %w", err)
		}
	}
	return conn, nil
}

func (d *vlessDialer) SupportsUDP() bool { return false }
func (d *vlessDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, errors.New("vless UDP relay not supported")
}

// parseUUID converts the canonical 8-4-4-4-12 form into 16 bytes.
func parseUUID(s string) ([]byte, error) {
	clean := strings.ReplaceAll(s, "-", "")
	if len(clean) != 32 {
		return nil, fmt.Errorf("bad UUID %q", s)
	}
	out := make([]byte, 16)
	if _, err := hex.Decode(out, []byte(clean)); err != nil {
		return nil, err
	}
	return out, nil
}
