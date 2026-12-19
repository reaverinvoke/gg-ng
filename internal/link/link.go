// Package link parses proxy share-links into a common Node representation.
//
// Supported schemes (documented behavior only, clean-room implementation from
// the public URI conventions of each protocol):
//
//	ss://        Shadowsocks (SIP002 + legacy base64 full form)
//	trojan://    Trojan-gfw share links
//	vless://     VLESS (XTLS vision flow supported as opaque flow field)
//	socks5://, socks4://, socks4a://   plain SOCKS with optional auth
//	http://, https://  plain HTTP CONNECT proxies
package link

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Protocol enumerates the proxy protocols gg-ng speaks.
type Protocol string

const (
	Shadowsocks Protocol = "shadowsocks"
	Trojan      Protocol = "trojan"
	VLESS       Protocol = "vless"
	SOCKS5      Protocol = "socks5"
	SOCKS4      Protocol = "socks4"
	SOCKS4A     Protocol = "socks4a"
	HTTP        Protocol = "http"
)

// Node is a fully resolved proxy node, independent of the link syntax it
// came from.
type Node struct {
	Name     string
	Protocol Protocol
	Host     string // host or IP, no port
	Port     uint16
	User     string // ss: cipher; trojan/vless/socks/http: username
	Password string // ss: password; trojan/vless/socks/http: password
	// Shadowsocks plugin, SIP003 format: "obfs-local;obfs=http;obfs-host=example.com"
	Plugin string
	// TLS settings (trojan, vless, https).
	TLS           bool
	SNI           string
	AllowInsecure bool
	// vless flow (e.g. xtls-rprx-vision), transport hints.
	Flow       string
	Network    string // tcp, ws, grpc ("" means tcp)
	Path       string // ws path or grpc service name
	HostHeader string // ws/http host header override
}

// HostPort returns "host:port" for dialing.
func (n *Node) HostPort() string {
	return n.Host + ":" + strconv.Itoa(int(n.Port))
}

// String renders the node back as a share-link when possible.
func (n *Node) String() string {
	switch n.Protocol {
	case Shadowsocks:
		// SIP002: ss://base64(method:password)@host:port#name
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(n.User + ":" + n.Password))
		return fmt.Sprintf("ss://%s@%s#%s", userinfo, n.HostPort(), url.QueryEscape(n.Name))
	case Trojan, VLESS:
		u := url.URL{
			Scheme: string(n.Protocol),
			User:   url.User(n.Password),
			Host:   n.HostPort(),
		}
		q := url.Values{}
		if n.TLS {
			q.Set("security", "tls")
		}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.Flow != "" {
			q.Set("flow", n.Flow)
		}
		if n.Network != "" && n.Network != "tcp" {
			q.Set("type", n.Network)
		}
		if n.Path != "" {
			q.Set("path", n.Path)
		}
		if n.HostHeader != "" {
			q.Set("host", n.HostHeader)
		}
		u.RawQuery = q.Encode()
		if n.Name != "" {
			u.Fragment = n.Name
		}
		return u.String()
	case SOCKS5, SOCKS4, SOCKS4A, HTTP:
		u := url.URL{
			Scheme: string(n.Protocol),
			Host:   n.HostPort(),
		}
		if n.User != "" {
			u.User = url.UserPassword(n.User, n.Password)
		}
		if n.Name != "" {
			u.Fragment = n.Name
		}
		return u.String()
	}
	return ""
}

// ErrUnsupportedScheme reports links gg-ng cannot parse.
var ErrUnsupportedScheme = errors.New("unsupported share-link scheme")

// Parse turns a share-link into a Node. Unknown schemes return an error
// wrapping ErrUnsupportedScheme.
func Parse(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "ss":
		return parseSS(u, raw)
	case "trojan":
		return parseTrojanVLESS(u, Trojan)
	case "vless":
		return parseTrojanVLESS(u, VLESS)
	case "socks", "socks5", "socks5h":
		return parseSOCKS(u, SOCKS5)
	case "socks4":
		return parseSOCKS(u, SOCKS4)
	case "socks4a":
		return parseSOCKS(u, SOCKS4A)
	case "http", "https":
		return parseHTTP(u)
	default:
		return nil, fmt.Errorf("%q: %w", u.Scheme, ErrUnsupportedScheme)
	}
}

// parseSS handles both SIP002 (ss://base64(method:pass)@host:port) and the
// legacy form (ss://base64(method:pass@host:port)).
func parseSS(u *url.URL, raw string) (*Node, error) {
	n := &Node{Protocol: Shadowsocks, Network: "tcp"}
	n.Name = unescapeFragment(u)
	// Query params (SIP003 plugin spec) work in both forms.
	n.Plugin = u.Query().Get("plugin")

	if u.User == nil {
		// Legacy form: no @, everything before # or ? is one base64 blob
		// (method:password@host:port).
		blob := strings.TrimPrefix(raw, "ss://")
		if i := strings.IndexAny(blob, "#?"); i >= 0 {
			blob = blob[:i]
		}
		dec, err := b64DecodeFlexible(blob)
		if err != nil {
			return nil, fmt.Errorf("legacy ss link: %w", err)
		}
		// Layout: method:password@host:port. The password may contain ':' or
		// even '@', so anchor on the LAST '@' and the first ':' before it.
		at := strings.LastIndex(dec, "@")
		if at < 0 {
			return nil, errors.New("legacy ss link: missing host part")
		}
		method, password, found := strings.Cut(dec[:at], ":")
		if !found {
			return nil, errors.New("legacy ss link: missing ':' between method and password")
		}
		host, portStr, found := lastCutHostPort(dec[at+1:])
		if !found {
			return nil, errors.New("legacy ss link: missing host:port")
		}
		port, err := parsePort(portStr)
		if err != nil {
			return nil, fmt.Errorf("legacy ss link: %w", err)
		}
		n.User, n.Password, n.Host, n.Port = method, password, host, port
		return n, nil
	}

	// SIP002: userinfo is base64(method:password), sometimes plain
	// "method:password".
	userinfo := u.User.Username()
	method, password := "", ""
	if p, has := u.User.Password(); has {
		// Plain-text form.
		method, password = userinfo, p
	} else if dec, err := b64DecodeFlexible(userinfo); err == nil {
		method, password, _ = strings.Cut(dec, ":")
	} else {
		method, password, _ = strings.Cut(userinfo, ":")
	}
	if method == "" {
		return nil, errors.New("ss link: missing method")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("ss link: missing host")
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, fmt.Errorf("ss link: %w", err)
	}
	n.User, n.Password, n.Host, n.Port = method, password, host, port
	return n, nil
}

// parseTrojanVLESS parses trojan:// and vless:// links (same shape):
//
//	proto://password@host:port?security=tls&sni=X&flow=Y&type=ws&path=/p&host=H#name
func parseTrojanVLESS(u *url.URL, proto Protocol) (*Node, error) {
	n := &Node{Protocol: proto, Network: "tcp"}
	n.Name = unescapeFragment(u)
	n.Password = u.User.Username()
	if proto == VLESS {
		n.User = u.User.Username() // vless UUID in both fields is unusual; User keeps parity
	}
	if u.User != nil {
		if p, has := u.User.Password(); has {
			if proto == Trojan {
				_ = p // trojan has no second credential; ignore
			}
		}
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%s link: missing host", proto)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", proto, err)
	}
	n.Host, n.Port = host, port

	q := u.Query()
	switch q.Get("security") {
	case "tls", "reality", "xtls":
		n.TLS = true
	}
	if v := q.Get("sni"); v != "" {
		n.SNI = v
	} else if v := q.Get("peer"); v != "" {
		n.SNI = v
	}
	if v := q.Get("allowInsecure"); v == "1" || v == "true" {
		n.AllowInsecure = true
	}
	if v := q.Get("flow"); v != "" {
		n.Flow = v
	}
	switch q.Get("type") {
	case "ws":
		n.Network = "ws"
		n.Path = q.Get("path")
		n.HostHeader = q.Get("host")
	case "grpc":
		n.Network = "grpc"
		n.Path = q.Get("serviceName")
	}
	if proto == Trojan {
		// Trojan defaults to TLS unless explicitly none.
		if q.Get("security") == "none" {
			n.TLS = false
		} else {
			n.TLS = true
		}
	}
	return n, nil
}

// parseSOCKS parses socks://socks5://socks4://socks4a:// links with optional
// user:pass@ for socks5.
func parseSOCKS(u *url.URL, proto Protocol) (*Node, error) {
	n := &Node{Protocol: proto, Network: "tcp"}
	n.Name = unescapeFragment(u)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%s link: missing host", proto)
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", proto, err)
	}
	n.Host, n.Port = host, port
	if u.User != nil {
		n.User = u.User.Username()
		if p, has := u.User.Password(); has {
			n.Password = p
		}
	}
	return n, nil
}

// parseHTTP parses http:// and https:// proxy links.
func parseHTTP(u *url.URL) (*Node, error) {
	n := &Node{Protocol: HTTP, Network: "tcp"}
	if strings.ToLower(u.Scheme) == "https" {
		n.TLS = true
	}
	n.Name = unescapeFragment(u)
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("http link: missing host")
	}
	if u.Port() == "" {
		if strings.ToLower(u.Scheme) == "https" {
			n.Port = 443
		} else {
			n.Port = 8080
		}
	} else {
		port, err := parsePort(u.Port())
		if err != nil {
			return nil, fmt.Errorf("http link: %w", err)
		}
		n.Port = port
	}
	n.Host = host
	if u.User != nil {
		n.User = u.User.Username()
		if p, has := u.User.Password(); has {
			n.Password = p
		}
	}
	if v := u.Query().Get("sni"); v != "" {
		n.SNI = v
	}
	return n, nil
}

// unescapeFragment returns the decoded #name of a link.
func unescapeFragment(u *url.URL) string {
	name := u.Fragment
	if dec, err := url.QueryUnescape(name); err == nil {
		name = dec
	}
	return name
}

// b64DecodeFlexible tries standard, URL-safe and no-padding base64 variants.
func b64DecodeFlexible(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty base64 payload")
	}
	// Strip a leading "SS" prefix some generators emit after padding fixes.
	s = strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "").Replace(s)
	var lastErr error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		} else {
			lastErr = err
		}
	}
	return "", fmt.Errorf("base64 decode: %w", lastErr)
}

// lastCutHostPort splits "host:port" off the right end, tolerating
// IPv6 literals in brackets.
func lastCutHostPort(s string) (string, string, bool) {
	if i := strings.LastIndex(s, "]"); i >= 0 && strings.HasPrefix(s, "[") {
		rest := s[i+1:]
		if strings.HasPrefix(rest, ":") {
			return s[:i+1], rest[1:], true
		}
		return "", "", false
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// parsePort validates and converts a port string.
func parsePort(s string) (uint16, error) {
	if s == "" {
		return 0, errors.New("missing port")
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("bad port %q: %w", s, err)
	}
	if p == 0 {
		return 0, errors.New("port must be > 0")
	}
	return uint16(p), nil
}
