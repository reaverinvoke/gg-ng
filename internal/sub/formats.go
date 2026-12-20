package sub

// Surge, Quantumult and Quantumult X subscription formats, parsed from the
// documented plain-text line syntax of each client.

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/gg-ng/gg-ng/internal/link"
)

// ParseSurge parses the [Proxy] section of a Surge configuration:
//
//	Name = ss, host, port, encrypt-method=aes-128-gcm, password=pw, udp-relay=true
//	Name = vmess, host, port, username=UUID, ws=true, ws-path=/p, tls=true, sni=s
//	Name = trojan, host, port, password=pw, sni=s, ws=true, ws-path=/p
//	Name = socks5, host, port, user, pass
//	Name = http, host, port, user, pass
func ParseSurge(payload []byte) ([]*link.Node, error) {
	nodes, ok := parseSurgeLines(splitSections(string(payload), "[Proxy]"))
	if !ok || len(nodes) == 0 {
		return nil, ErrEmpty
	}
	return nodes, nil
}

// ParseQuantumultX parses the [server_local] section of a Quantumult X
// configuration:
//
//	shadowsocks=host:port, method=..., password=..., tag=Name, obfs=http, obfs-host=h
//	vmess=host:port, method=..., uuid=..., alterId=0, tls=true, obfs=wss, path=/p, host=cdn, tag=Name
//	trojan=host:port, password=..., sni=s, tag=Name
//	http=host:port, user, pass, tag=Name
//	socks5=host:port, user?, pass?, tag=Name
func ParseQuantumultX(payload []byte) ([]*link.Node, error) {
	nodes, ok := parseQuXLines(splitSections(string(payload), "[server_local]"))
	if !ok || len(nodes) == 0 {
		return nil, ErrEmpty
	}
	return nodes, nil
}

// ParseQuantumult parses the legacy Quantumult format (a base64 blob of
// lines like "vmess://host=h, port=443, method=chacha20-poly1305, id=UUID,
// alterId=0, remark=Name, ws=true, wsPath=/p, tls=true").
func ParseQuantumult(payload []byte) ([]*link.Node, error) {
	text := string(payload)
	if dec, ok := tryDecodeBase64(text); ok {
		text = dec
	}
	var nodes []*link.Node
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "vmess://") {
			continue
		}
		n, err := parseQuantumultVMess(strings.TrimPrefix(line, "vmess://"))
		if err != nil {
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, ErrEmpty
	}
	return nodes, nil
}

// splitSections returns the trimmed lines of the named [section]. When the
// header is missing, the whole payload is treated as candidate lines.
func splitSections(text, header string) []string {
	lines := strings.Split(text, "\n")
	in, out := false, []string{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") || l == "" {
			continue
		}
		if strings.HasPrefix(l, "[") {
			in = strings.EqualFold(strings.TrimSpace(l), header)
			continue
		}
		if in || !strings.Contains(text, "[") {
			out = append(out, l)
		}
	}
	return out
}

// parseSurgeLines converts Surge [Proxy] lines into nodes.
func parseSurgeLines(lines []string) ([]*link.Node, bool) {
	var nodes []*link.Node
	for _, line := range lines {
		name, body, found := strings.Cut(line, "=")
		if !found {
			return nil, false
		}
		fields := splitCSV(body)
		if len(fields) < 3 {
			continue
		}
		kv := map[string]string{}
		for _, f := range fields[3:] {
			k, v, has := strings.Cut(f, "=")
			if has {
				kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		port, err := strconv.Atoi(strings.TrimSpace(fields[2]))
		if err != nil {
			continue
		}
		n := &link.Node{Name: strings.TrimSpace(name), Host: fields[1], Port: uint16(port)}
		switch strings.ToLower(fields[0]) {
		case "ss":
			n.Protocol = link.Shadowsocks
			n.User = kv["encrypt-method"]
			n.Password = kv["password"]
			if kv["udp-relay"] == "true" {
				n.Network = "udp" // capability hint; the dialer handles it
			}
			if obfs := kv["obfs"]; obfs != "" {
				n.Plugin = fmt.Sprintf("obfs-local;obfs=%s;obfs-host=%s", obfs, kv["obfs-host"])
			}
		case "vmess":
			n.Protocol = link.VMess
			n.User = kv["username"]
			n.Cipher = kv["vmess-aead"]
			n.AlterID = 0 // Surge AEAD=0; legacy alterId unsupported
			if kv["tls"] == "true" {
				n.TLS = true
			}
			n.SNI = kv["sni"]
			if kv["ws"] == "true" {
				n.Network = "ws"
				n.Path = kv["ws-path"]
				n.HostHeader = kv["ws-headers"] // "Host: cdn" form is rare
			}
		case "trojan":
			n.Protocol = link.Trojan
			n.Password = kv["password"]
			n.TLS = true
			n.SNI = kv["sni"]
			if kv["ws"] == "true" {
				n.Network = "ws"
				n.Path = kv["ws-path"]
			}
		case "socks5":
			n.Protocol = link.SOCKS5
			if len(fields) >= 5 {
				n.User, n.Password = fields[3], fields[4]
			}
		case "http":
			n.Protocol = link.HTTP
			if len(fields) >= 5 {
				n.User, n.Password = fields[3], fields[4]
			}
		case "https":
			n.Protocol = link.HTTP
			n.TLS = true
			if len(fields) >= 5 {
				n.User, n.Password = fields[3], fields[4]
			}
		default:
			continue
		}
		nodes = append(nodes, n)
	}
	return nodes, true
}

// parseQuXLines converts Quantumult X [server_local] lines into nodes.
func parseQuXLines(lines []string) ([]*link.Node, bool) {
	var nodes []*link.Node
	for _, line := range lines {
		scheme, rest, found := strings.Cut(line, "=")
		if !found {
			return nil, false
		}
		fields := splitCSV(rest)
		if len(fields) == 0 {
			continue
		}
		hp := strings.TrimSpace(fields[0])
		host, portStr, found := strings.Cut(hp, ":")
		if !found {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		kv := map[string]string{}
		var positional []string
		for _, f := range fields[1:] {
			if k, v, has := strings.Cut(strings.TrimSpace(f), "="); has {
				kv[strings.TrimSpace(k)] = v
			} else {
				positional = append(positional, strings.TrimSpace(f))
			}
		}
		n := &link.Node{Host: host, Port: uint16(port), Name: kv["tag"]}
		switch strings.ToLower(scheme) {
		case "shadowsocks":
			n.Protocol = link.Shadowsocks
			n.User = kv["method"]
			n.Password = kv["password"]
			if obfs := kv["obfs"]; obfs != "" && obfs != "none" {
				if strings.HasPrefix(obfs, "ws") {
					n.Network = "ws"
					n.Path = kv["path"]
					n.HostHeader = kv["host"]
					n.TLS = strings.Contains(obfs, "tls") // wss
					continue                              // ws obfs rides the ws transport, not a plugin
				}
				n.Plugin = fmt.Sprintf("obfs-local;obfs=%s;obfs-host=%s", obfs, kv["obfs-host"])
			}
		case "vmess":
			n.Protocol = link.VMess
			n.User = kv["uuid"]
			if aid, err := strconv.Atoi(kv["alterId"]); err == nil && aid != 0 {
				continue // only AEAD (alterId=0) is supported
			}
			n.Cipher = kv["method"]
			n.TLS = kv["tls"] == "true"
			n.SNI = kv["sni"]
			if obfs := kv["obfs"]; obfs != "" && obfs != "none" {
				n.Network = "ws"
				n.Path = kv["path"]
				n.HostHeader = kv["host"]
				n.TLS = n.TLS || strings.Contains(obfs, "tls")
			}
		case "trojan":
			n.Protocol = link.Trojan
			n.Password = kv["password"]
			n.TLS = true
			n.SNI = kv["sni"]
			n.AllowInsecure = kv["tls-verification"] == "false"
			if obfs := kv["obfs"]; strings.HasPrefix(obfs, "ws") {
				n.Network = "ws"
				n.Path = kv["path"]
			}
		case "http":
			n.Protocol = link.HTTP
			if len(positional) >= 2 {
				n.User, n.Password = positional[0], positional[1]
			}
		case "https":
			n.Protocol = link.HTTP
			n.TLS = true
			if len(positional) >= 2 {
				n.User, n.Password = positional[0], positional[1]
			}
		case "socks5":
			n.Protocol = link.SOCKS5
			if len(positional) >= 2 {
				n.User, n.Password = positional[0], positional[1]
			}
		default:
			continue
		}
		if n.Name == "" {
			n.Name = host
		}
		nodes = append(nodes, n)
	}
	return nodes, true
}

// parseQuantumultVMess parses the legacy Quantumult vmess KV form.
func parseQuantumultVMess(body string) (*link.Node, error) {
	kv := map[string]string{}
	for _, f := range splitCSV(body) {
		if k, v, has := strings.Cut(strings.TrimSpace(f), "="); has {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	port, err := strconv.Atoi(kv["port"])
	if err != nil {
		return nil, fmt.Errorf("quantumult vmess: bad port %q", kv["port"])
	}
	if aid, err := strconv.Atoi(kv["alterId"]); err == nil && aid != 0 {
		return nil, fmt.Errorf("quantumult vmess: alterId=%d unsupported", aid)
	}
	n := &link.Node{
		Protocol: link.VMess,
		Name:     kv["remark"],
		Host:     kv["host"],
		Port:     uint16(port),
		User:     kv["id"],
		Cipher:   kv["method"],
		TLS:      kv["tls"] == "true",
		SNI:      kv["sni"],
	}
	if kv["ws"] == "true" {
		n.Network = "ws"
		n.Path = kv["wsPath"]
		n.HostHeader = kv["host"]
	}
	if n.Name == "" {
		n.Name = n.Host
	}
	return n, nil
}

// splitCSV splits a comma-separated field list honoring quoted values.
func splitCSV(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ',' && !inQuote:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if v := strings.TrimSpace(cur.String()); v != "" {
		out = append(out, v)
	}
	return out
}

// sortedKeys is used by tests.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// base64Of is a helper for tests.
func base64Of(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
