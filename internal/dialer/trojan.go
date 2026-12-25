package dialer

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/gg-ng/gg-ng/internal/link"
	"github.com/gg-ng/gg-ng/internal/transport"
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
	// transport.Dial applies tcp/ws/grpc + TLS (incl. REALITY) per the node.
	conn, err := transport.Dial(ctx, d.node)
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
	// Wire format (trojan-go / sing-box / xray, the ecosystem standard):
	//   hex(SHA224(password)) CRLF CMD ATYP addr port CRLF
	// CMD 0x01 = CONNECT; ATYP/addr/port is the SOCKS5 address encoding.
	// Note there is exactly ONE trailing CRLF — the original trojan-gfw
	// spec had no command byte and a different trailer; verified against
	// sing-box 1.14's transport/trojan/service.go byte-for-byte: its
	// parser is [56-byte hash][skip 2][cmd][addr][skip 2], so a second
	// CRLF would leak two bytes into the tunnel data.
	addr := trojanSocksAddr(host, port)
	var b strings.Builder
	b.WriteString(hex.EncodeToString(sum[:]))
	b.WriteString("\r\n")
	b.WriteByte(0x01) // CMD CONNECT
	b.Write(addr)
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		conn.Close()
		return nil, fmt.Errorf("trojan header: %w", err)
	}
	// The server sends no reply: the connection is now a tunnel.
	return conn, nil
}

// trojanSocksAddr encodes host:port in the SOCKS5 address format trojan
// uses on the wire (ATYP 1 IPv4 / 3 domain / 4 IPv6, port big-endian).
func trojanSocksAddr(host string, port uint16) []byte {
	out := make([]byte, 0, 1+16+2+4)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	return out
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
	// transport.Dial applies tcp/ws/grpc + TLS (incl. REALITY) per the node.
	conn, err := transport.Dial(ctx, d.node)
	if err != nil {
		return nil, fmt.Errorf("vless connect proxy: %w", err)
	}
	uuid, err := parseUUID(d.node.User)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("vless uuid: %w", err)
	}
	// Addons are a protobuf message: field 1 (flow), wire type 2. The
	// reference servers (xray/sing-vmess) reject anything else — JSON was
	// never valid here ("unknown protobuf message header").
	var addons []byte
	if d.node.Flow != "" {
		if d.node.Flow != "xtls-rprx-vision" {
			conn.Close()
			return nil, fmt.Errorf("vless: unsupported flow %q", d.node.Flow)
		}
		addons = append(addons, 0x0A) // (1<<3)|2: length-delimited field 1
		var l [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(l[:], uint64(len(d.node.Flow)))
		addons = append(addons, l[:n]...)
		addons = append(addons, d.node.Flow...)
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
	// The server's response header (version + addons length) is NOT sent
	// eagerly by every implementation: sing-box (and xray in some paths)
	// piggy-back it on the first response data. Blocking here deadlocks
	// against such servers, so the two bytes are consumed lazily on the
	// first read through vlessLazyResp.
	// With xtls-rprx-vision the padding layer starts AFTER the (raw)
	// request header: both sides open with a UUID-prefixed padding record.
	if d.node.Flow != "" {
		// The raw conn under TLS/REALITY: after a Direct (cmd=2) vision
		// record the reference server splices XTLS outside the outer TLS.
		under := conn
		if nc, ok := conn.(interface{ NetConn() net.Conn }); ok {
			under = nc.NetConn()
		}
		vc := transport.NewVisionConn(conn, uuid, under)
		return &vlessLazyResp{Conn: vc, raw: conn, vision: vc}, nil
	}
	return &vlessLazyResp{Conn: conn}, nil
}

// vlessLazyResp consumes the VLESS response header transparently on the
// first Read. With xtls-rprx-vision the header arrives RAW, in front of
// the server's vision padding records (the reference serverConn prepends
// it outside the padding layer), so it is taken from the TLS conn and the
// rest of the stream flows through the vision layer.
type vlessLazyResp struct {
	net.Conn // user-facing stream (vision conn when flow is set)
	raw      net.Conn // underlying TLS conn (raw response header)
	vision   net.Conn // non-nil when the vision layer is active
	done     bool
}

// Read strips the 2-byte response header (+addons) on first use.
func (c *vlessLazyResp) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		src := c.Conn
		if c.vision != nil {
			src = c.raw
		}
		head := make([]byte, 2)
		if _, err := io.ReadFull(src, head); err != nil {
			return 0, fmt.Errorf("vless response: %w", err)
		}
		if extra := int(head[1]); extra > 0 {
			if _, err := io.CopyN(io.Discard, src, int64(extra)); err != nil {
				return 0, fmt.Errorf("vless addons: %w", err)
			}
		}
	}
	if c.vision != nil {
		return c.vision.Read(p)
	}
	return c.Conn.Read(p)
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
