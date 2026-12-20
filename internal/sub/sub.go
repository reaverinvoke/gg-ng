// Package sub fetches and parses proxy subscriptions.
//
// Supported formats (detected by content, like gg):
//
//   - plain list of share-links, one per line (optionally base64-encoded
//     as a whole, the v2rayN convention)
//   - SIP008 JSON: {"servers": [...]}
//   - Clash YAML: proxies: [{name, type, server, port, ...}]
package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gg-ng/gg-ng/internal/link"
)

// ErrEmpty reports a subscription payload with no usable nodes.
var ErrEmpty = errors.New("subscription contains no usable nodes")

// Parse auto-detects the format and returns the nodes.
func Parse(payload []byte) ([]*link.Node, error) {
	// 1. SIP008 JSON?
	if nodes, err := parseSIP008(payload); err == nil && len(nodes) > 0 {
		return nodes, nil
	}
	// 2. Clash YAML?
	if strings.Contains(string(payload), "proxies:") {
		if nodes, err := parseClash(payload); err == nil && len(nodes) > 0 {
			return nodes, nil
		}
	}
	// 2b. Surge [Proxy] / Quantumult X [server_local] sections?
	if strings.Contains(string(payload), "[Proxy]") {
		if nodes, err := ParseSurge(payload); err == nil && len(nodes) > 0 {
			return nodes, nil
		}
	}
	if strings.Contains(string(payload), "[server_local]") {
		if nodes, err := ParseQuantumultX(payload); err == nil && len(nodes) > 0 {
			return nodes, nil
		}
	}
	// 3. Whole-payload base64 (v2rayN convention)?
	if dec, ok := tryDecodeBase64(string(payload)); ok {
		// Legacy Quantumult KV form rides the same base64 convention.
		if strings.Contains(dec, "vmess://") && strings.Contains(dec, "host=") {
			if nodes, err := ParseQuantumult([]byte(dec)); err == nil && len(nodes) > 0 {
				return nodes, nil
			}
		}
		if nodes := parseLinkList(dec); len(nodes) > 0 {
			return nodes, nil
		}
	}
	// 4. Plain link list.
	nodes := parseLinkList(string(payload))
	if len(nodes) == 0 {
		return nil, ErrEmpty
	}
	return nodes, nil
}

// parseLinkList parses newline (or whitespace) separated share-links.
// Unsupported schemes (vmess:// etc.) are skipped for now — gg does support
// VMess; implementing it is tracked in ROADMAP.md (P0).
func parseLinkList(s string) []*link.Node {
	var out []*link.Node
	for _, raw := range strings.Fields(s) {
		n, err := link.Parse(raw)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

// tryDecodeBase64 decodes a whole-payload base64 subscription. It returns
// ok=false if the payload does not look like base64 (it contains "://" or
// whitespace, which real link lists always have).
func tryDecodeBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "://") {
		return "", false
	}
	clean := strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "", " ", "").Replace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(clean); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// parseSIP008 parses SIP008 JSON subscriptions.
func parseSIP008(payload []byte) ([]*link.Node, error) {
	var doc struct {
		Servers []struct {
			Remarks    string `json:"remarks"`
			Server     string `json:"server"`
			ServerPort uint16 `json:"server_port"`
			Password   string `json:"password"`
			Method     string `json:"method"`
			Plugin     string `json:"plugin"`
			PluginOpts string `json:"plugin_opts"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, err
	}
	if doc.Servers == nil {
		return nil, errors.New("not SIP008: missing servers")
	}
	var out []*link.Node
	for _, s := range doc.Servers {
		n := &link.Node{
			Name:     s.Remarks,
			Protocol: link.Shadowsocks,
			Host:     s.Server,
			Port:     s.ServerPort,
			User:     s.Method,
			Password: s.Password,
		}
		if s.Plugin != "" {
			n.Plugin = s.Plugin + ";" + s.PluginOpts
		}
		out = append(out, n)
	}
	return out, nil
}

// parseClash parses the `proxies:` array of a Clash YAML config.
//
// The YAML subset used by Clash proxy entries is tiny (nested maps, string,
// int, bool, one inline list of strings); a hand-rolled reader keeps gg-ng
// dependency-free. Only the fields needed to dial are extracted; the rest
// is ignored.
func parseClash(payload []byte) ([]*link.Node, error) {
	entries, err := clashProxiesBlock(string(payload))
	if err != nil {
		return nil, err
	}
	var out []*link.Node
	for _, e := range entries {
		n, err := clashEntryToNode(e)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

// clashProxiesBlock extracts the maps under the top-level `proxies:` key.
func clashProxiesBlock(text string) ([]map[string]string, error) {
	var out []map[string]string
	var inBlock bool
	var indent int
	// Map "int" fields like port to strings, keeping everything else verbatim.
	var cur map[string]string
	var curIndent int
	flush := func() {
		if len(cur) > 0 {
			out = append(out, cur)
			cur = map[string]string{}
		}
	}
	cur = map[string]string{}
	for lineNo, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent = countIndent(raw)
		trimmed := strings.TrimSpace(line)
		if !inBlock {
			if trimmed == "proxies:" {
				inBlock = true
				curIndent = indent + 2 // items are more indented than the key
			}
			continue
		}
		if indent < curIndent-1 && strings.HasSuffix(trimmed, ":") {
			// A new top-level key: block over.
			flush()
			inBlock = false
			continue
		}
		if indent < curIndent {
			// proxies: with empty/null value, or list at same indent...
			if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
				// List items written at the same indent as the key.
				flush()
				parseClashItem(trimmed, cur)
				continue
			}
			flush()
			inBlock = false
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			flush()
			parseClashItem(trimmed, cur)
			continue
		}
		// Continuation key: value inside the same item.
		if k, v, found := strings.Cut(trimmed, ":"); found {
			cur[strings.TrimSpace(k)] = unquoteClash(strings.TrimSpace(v))
		} else {
			return nil, fmt.Errorf("clash line %d: %q", lineNo+1, line)
		}
	}
	flush()
	return out, nil
}

// parseClashItem parses "- key: value" (or bare "-") into cur.
func parseClashItem(trimmed string, cur map[string]string) {
	body := strings.TrimPrefix(trimmed, "-")
	body = strings.TrimSpace(body)
	if body == "" {
		return
	}
	if k, v, found := strings.Cut(body, ":"); found {
		cur[strings.TrimSpace(k)] = unquoteClash(strings.TrimSpace(v))
	}
}

// unquoteClash strips surrounding quotes from a scalar.
func unquoteClash(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// countIndent counts leading spaces of a line.
func countIndent(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

// clashTypeToProtocol maps a Clash proxy type to a gg-ng protocol.
func clashTypeToProtocol(t string) (link.Protocol, bool) {
	switch strings.ToLower(t) {
	case "ss":
		return link.Shadowsocks, true
	case "socks5":
		return link.SOCKS5, true
	case "http":
		return link.HTTP, true
	case "trojan":
		return link.Trojan, true
	}
	return "", false
}

// clashEntryToNode converts one Clash proxy map into a Node.
func clashEntryToNode(e map[string]string) (*link.Node, error) {
	proto, ok := clashTypeToProtocol(e["type"])
	if !ok {
		return nil, fmt.Errorf("unsupported clash type %q", e["type"])
	}
	port := uint16(0)
	if p, err := atoi16(e["port"]); err == nil {
		port = p
	}
	if e["server"] == "" || port == 0 {
		return nil, errors.New("clash entry missing server/port")
	}
	n := &link.Node{
		Name:     e["name"],
		Protocol: proto,
		Host:     e["server"],
		Port:     port,
		User:     e["username"],
		Password: e["password"],
	}
	switch proto {
	case link.Shadowsocks:
		n.User = e["cipher"]
	case link.Trojan:
		n.TLS = true
		n.SNI = e["sni"]
	case link.HTTP:
		if strings.EqualFold(e["tls"], "true") {
			n.TLS = true
		}
	}
	if v, ok := e["skip-cert-verify"]; ok && (v == "true" || v == "false") {
		n.AllowInsecure = v == "true"
	}
	if v := e["plugin"]; v != "" {
		n.Plugin = v + ";" + e["plugin-opts"]
	}
	return n, nil
}

// atoi16 parses an int in uint16 range.
func atoi16(s string) (uint16, error) {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 || n > 65535 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return uint16(n), nil
}
