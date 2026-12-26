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
	"encoding/json"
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
	VMess       Protocol = "vmess"
	SOCKS5      Protocol = "socks5"
	SOCKS4      Protocol = "socks4"
	SOCKS4A     Protocol = "socks4a"
	HTTP        Protocol = "http"
	SSH         Protocol = "ssh"
)

// Node is a fully resolved proxy node, independent of the link syntax it
// came from.
type Node struct {
	Name     string
	Protocol Protocol
	Host     string // host or IP, no port
	Port     uint16
	User     string // ss: cipher; trojan/vless/socks/http: username; vmess: UUID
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
	// VMess specifics (AEAD authentication, alterID=0).
	AlterID int
	Cipher  string // payload security: "", auto, aes-128-gcm, chacha20-poly1305, none
	// REALITY/uTLS specifics (vless/trojan over REALITY).
	Reality bool   // security=reality
	FP      string // uTLS client fingerprint (e.g. chrome)
	PBK     string // REALITY server public key (base64)
	SID     string // REALITY short ID
	Spx     string // REALITY spiderX path
	// HTTP payload injection (HTTP Injector / HTTP Custom style): a raw
	// HTTP request template sent through the transport before the proxy
	// protocol speaks; placeholders like [crlf]/[host]/[port]/[ua] are
	// substituted at dial time.
	Payload string
	Wait    string // tunnel after this substring shows up in the response
	DelayMS int    // extra settle time (ms) after the payload, before tunneling
	// Front HTTP proxy (CONNECT) chained before the node's own transport.
	ProxyURL string // http://user:pass@host:port
	// SSH specifics.
	Key     string // private key: inline PEM/base64 or a file path
	KeyPass string // passphrase for Key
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
	case VMess:
		// Render back as the base64 JSON form (v2rayN convention).
		obj := map[string]any{
			"v":    "2",
			"ps":   n.Name,
			"add":  n.Host,
			"port": n.Port,
			"id":   n.User,
			"aid":  n.AlterID,
			"scy":  n.Cipher,
			"net":  map[bool]string{true: n.Network, false: "tcp"}[n.Network != ""],
		}
		if n.Network == "ws" || n.Network == "grpc" {
			obj["path"] = n.Path
			obj["host"] = n.HostHeader
		}
		if n.TLS {
			obj["tls"] = "tls"
			obj["sni"] = n.SNI
		}
		if n.FP != "" {
			obj["fp"] = n.FP
		}
		j, err := json.Marshal(obj)
		if err != nil {
			return ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(j)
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
	var n *Node
	switch strings.ToLower(u.Scheme) {
	case "ss":
		n, err = parseSS(u, raw)
	case "trojan":
		n, err = parseTrojanVLESS(u, Trojan)
	case "vless":
		n, err = parseTrojanVLESS(u, VLESS)
	case "vmess":
		n, err = parseVMess(u, raw)
	case "socks", "socks5", "socks5h":
		n, err = parseSOCKS(u, SOCKS5)
	case "socks4":
		n, err = parseSOCKS(u, SOCKS4)
	case "socks4a":
		n, err = parseSOCKS(u, SOCKS4A)
	case "http", "https":
		n, err = parseHTTP(u)
	case "ssh":
		n, err = parseSSH(u)
	default:
		return nil, fmt.Errorf("%q: %w", u.Scheme, ErrUnsupportedScheme)
	}
	if err != nil {
		return nil, err
	}
	// Front-transport params (payload injection, CONNECT proxy, SSH key)
	// are shared by every scheme.
	applyTunnelQuery(n, u.Query())
	return n, nil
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
	if q.Get("security") == "reality" {
		n.Reality = true
		n.PBK = q.Get("pbk")
		n.SID = q.Get("sid")
		n.Spx = q.Get("spx")
		if v := q.Get("fp"); v != "" {
			n.FP = v
		}
	}
	if v := q.Get("fp"); v != "" && n.FP == "" {
		n.FP = v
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

// parseVMess parses vmess:// links. The dominant form is a base64-encoded
// JSON object (v2rayN style): {v, ps, add, port, id, aid, scy, net, type,
// host, path, tls, sni, alpn, fp}. AEAD authentication requires aid=0.
func parseVMess(u *url.URL, raw string) (*Node, error) {
	blob := raw
	if i := strings.IndexAny(blob, "#"); i >= 0 {
		blob = blob[:i]
	}
	blob = strings.TrimPrefix(blob, "vmess://")
	dec, err := b64DecodeFlexible(blob)
	if err != nil {
		return nil, fmt.Errorf("vmess link: %w", err)
	}
	var obj struct {
		V    string      `json:"v"`
		PS   string      `json:"ps"`
		Add  string      `json:"add"`
		Port interface{} `json:"port"` // string or number in the wild
		ID   string      `json:"id"`
		Aid  interface{} `json:"aid"` // string or number
		Scy  string      `json:"scy"`
		Net  string      `json:"net"`
		Host string      `json:"host"`
		Path string      `json:"path"`
		TLS  string      `json:"tls"`
		SNI  string      `json:"sni"`
		FP   string      `json:"fp"`
		Type string      `json:"type"`
	}
	if err := json.Unmarshal([]byte(dec), &obj); err != nil {
		return nil, fmt.Errorf("vmess link: bad JSON: %w", err)
	}
	if obj.Add == "" || obj.ID == "" {
		return nil, errors.New("vmess link: missing add or id")
	}
	port, err := parsePort(toStr(obj.Port))
	if err != nil {
		return nil, fmt.Errorf("vmess link: %w", err)
	}
	n := &Node{
		Protocol: VMess,
		Name:     obj.PS,
		Host:     obj.Add,
		Port:     port,
		User:     obj.ID,
		Cipher:   obj.Scy,
		Network:  obj.Net,
		FP:       obj.FP,
	}
	if aid, err := strconv.Atoi(toStr(obj.Aid)); err == nil {
		n.AlterID = aid
	}
	switch obj.Net {
	case "ws":
		n.Path = obj.Path
		n.HostHeader = obj.Host
	case "grpc":
		n.Path = obj.Path // service name
		n.HostHeader = obj.Host
	case "tcp", "": // type header (http obfs) is not a transport we dial
	default:
		return nil, fmt.Errorf("vmess link: unsupported network %q", obj.Net)
	}
	if obj.TLS == "tls" {
		n.TLS = true
	}
	if obj.SNI != "" {
		n.SNI = obj.SNI
	} else if obj.Host != "" && obj.TLS == "tls" && obj.Net == "ws" {
		n.SNI = obj.Host
	}
	return n, nil
}

// toStr renders a JSON value that may be a string or a number.
func toStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return string(t)
	}
	return ""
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

// parseSSH parses ssh:// links (HTTP Custom style tunneling):
//
//	ssh://user:password@host:22
//	ssh://user@host:22?key=<pem-or-base64-or-path>&keypass=...
//	ssh://user:pass@host:22?payload=<url-encoded>&wait=...&proxy=http://...
//
// Query params (shared with every other scheme via applyTunnelQuery):
// payload, wait, delay, proxy, key, keypass, sni, security, allowInsecure.
func parseSSH(u *url.URL) (*Node, error) {
	n := &Node{Protocol: SSH, Network: "tcp"}
	n.Name = unescapeFragment(u)
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("ssh link: missing host")
	}
	port := uint16(22)
	if u.Port() != "" {
		p, err := parsePort(u.Port())
		if err != nil {
			return nil, fmt.Errorf("ssh link: %w", err)
		}
		port = p
	}
	n.Host, n.Port = host, port
	if u.User != nil {
		n.User = u.User.Username()
		if p, has := u.User.Password(); has {
			n.Password = p
		}
	}
	q := u.Query()
	switch q.Get("security") {
	case "tls", "ssl":
		n.TLS = true
	}
	if v := q.Get("sni"); v != "" {
		n.SNI = v
	}
	if v := q.Get("allowInsecure"); v == "1" || v == "true" {
		n.AllowInsecure = true
	}
	return n, nil
}

// applyTunnelQuery reads the front-transport params shared by every
// scheme: an HTTP payload injection, an HTTP CONNECT front proxy, SSH
// keys, and the settle delay. Present-but-empty values are ignored.
func applyTunnelQuery(n *Node, q url.Values) {
	if v := q.Get("payload"); v != "" {
		// Accept raw (URL-decoded by the query parser) or base64 payloads.
		n.Payload = v
		if dec, err := b64DecodeFlexible(v); err == nil && !strings.Contains(dec, "\x00") && isPrintablePayload(dec) {
			n.Payload = dec
		}
	}
	if v := q.Get("wait"); v != "" {
		n.Wait = v
	}
	if v := q.Get("delay"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 0 && ms <= 60000 {
			n.DelayMS = ms
		}
	}
	if v := q.Get("proxy"); v != "" {
		if pu, err := url.Parse(v); err == nil && pu.Host != "" {
			n.ProxyURL = v
		}
	}
	if v := q.Get("key"); v != "" {
		n.Key = v
	}
	if v := q.Get("keypass"); v != "" {
		n.KeyPass = v
	}
}

// isPrintablePayload reports whether s looks like a text payload (base64
// decoded successfully but is actually text, not binary junk).
func isPrintablePayload(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 && r != '\r' && r != '\n' && r != '\t' {
			return false
		}
	}
	return true
}
