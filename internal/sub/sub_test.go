package sub

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/gg-ng/gg-ng/internal/link"
)

const (
	ssLink1  = "ss://YWVzLTEyOC1nY206dGVzdA@example.com:8388#A"
	ssLink2  = "ss://YWVzLTEyOC1nY206dGVzdA@example.com:8389#B"
	trojanLn = "trojan://pw@t.example.com:443?sni=cdn.example.com#T"
)

func TestParsePlainLinkList(t *testing.T) {
	payload := ssLink1 + "\n" + ssLink2 + "\n"
	nodes, err := Parse([]byte(payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes, want 2", len(nodes))
	}
	if nodes[0].Name != "A" || nodes[1].Name != "B" {
		t.Errorf("names = %q %q", nodes[0].Name, nodes[1].Name)
	}
}

func TestParseBase64WholePayload(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(ssLink1 + "\n" + trojanLn + "\n"))
	nodes, err := Parse([]byte(payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes, want 2", len(nodes))
	}
	if nodes[1].Protocol != link.Trojan {
		t.Errorf("node2 protocol = %s", nodes[1].Protocol)
	}
}

func TestParseSkipsUnsupportedLinks(t *testing.T) {
	payload := "vmess://eyJ2IjoiMiJ9\n" + ssLink1 + "\nhysteria://x\n"
	nodes, err := Parse([]byte(payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes, want 1 (only the ss link)", len(nodes))
	}
}

func TestParseSIP008(t *testing.T) {
	payload := []byte(`{
  "version": "1",
  "servers": [
    {"id": "a", "remarks": "SIP-A", "server": "sip.example.com", "server_port": 8388,
     "password": "pw", "method": "aes-128-gcm"},
    {"id": "b", "remarks": "SIP-B", "server": "sip2.example.com", "server_port": 8389,
     "password": "pw2", "method": "chacha20-ietf-poly1305", "plugin": "obfs-local",
     "plugin_opts": "obfs=http;obfs-host=example.com"}
  ]
}`)
	nodes, err := Parse(payload)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes, want 2", len(nodes))
	}
	if nodes[0].Name != "SIP-A" || nodes[0].Host != "sip.example.com" || nodes[0].Port != 8388 {
		t.Errorf("node1 = %+v", nodes[0])
	}
	if nodes[0].User != "aes-128-gcm" || nodes[0].Password != "pw" {
		t.Errorf("node1 creds = %q/%q", nodes[0].User, nodes[0].Password)
	}
	if !strings.HasPrefix(nodes[1].Plugin, "obfs-local;") {
		t.Errorf("node2 plugin = %q", nodes[1].Plugin)
	}
}

func TestParseClash(t *testing.T) {
	payload := []byte(`port: 7890
proxies:
  - name: "clash-ss"
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: "clashpw"
  - name: "clash-trojan"
    type: trojan
    server: t.example.com
    port: 443
    password: tpw
    sni: cdn.example.com
  - name: "clash-socks"
    type: socks5
    server: 5.6.7.8
    port: "1080"
    username: u
    password: p
rules:
  - MATCH,DIRECT
`)
	nodes, err := Parse(payload)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("got %d nodes, want 3: %+v", len(nodes), nodes)
	}
	if nodes[0].Protocol != link.Shadowsocks || nodes[0].User != "aes-128-gcm" || nodes[0].Password != "clashpw" {
		t.Errorf("clash-ss = %+v", nodes[0])
	}
	if nodes[1].Protocol != link.Trojan || !nodes[1].TLS || nodes[1].SNI != "cdn.example.com" {
		t.Errorf("clash-trojan = %+v", nodes[1])
	}
	if nodes[2].Protocol != link.SOCKS5 || nodes[2].Port != 1080 || nodes[2].User != "u" {
		t.Errorf("clash-socks = %+v", nodes[2])
	}
}

func TestParseEmptyPayload(t *testing.T) {
	for _, payload := range []string{"", "\n\n", "proxies:\nrules:\n  - MATCH,DIRECT\n"} {
		if _, err := Parse([]byte(payload)); err == nil {
			t.Errorf("Parse(%q) = nil error, want ErrEmpty-ish", payload)
		}
	}
}

func TestParseFormatPriority(t *testing.T) {
	// A payload that is BOTH valid base64 and a valid link list must parse
	// as a link list, not be mangled by base64 decoding.
	payload := ssLink1 + "\n"
	nodes, err := Parse([]byte(payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Name != "A" {
		t.Errorf("plain list misdetected: %+v", nodes)
	}
}
