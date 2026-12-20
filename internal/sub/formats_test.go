package sub

// Golden tests for the Surge, Quantumult X and legacy Quantumult formats.

import (
	"testing"

	"github.com/gg-ng/gg-ng/internal/link"
)

func TestParseSurge(t *testing.T) {
	payload := []byte(`[General]
loglevel = notify

[Proxy]
SS节点 = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=secret, udp-relay=true
VLESS节点 = vmess, v.example.com, 443, username=b831381d-6324-4d53-ad4f-8cda48b30811, ws=true, ws-path=/ws, tls=true, sni=cdn.example.com
Trojan节点 = trojan, t.example.com, 443, password=pw123, sni=t.example.com
Socks节点 = socks5, s.example.com, 1080, user1, pass1
Http节点 = http, h.example.com, 8080, user2, pass2

[Rule]
FINAL,DIRECT`)
	nodes, err := ParseSurge(payload)
	if err != nil {
		t.Fatalf("ParseSurge: %v", err)
	}
	if len(nodes) != 5 {
		t.Fatalf("got %d nodes, want 5", len(nodes))
	}
	ss := nodes[0]
	if ss.Protocol != link.Shadowsocks || ss.Host != "1.2.3.4" || ss.Port != 8388 ||
		ss.User != "aes-128-gcm" || ss.Password != "secret" || ss.Name != "SS节点" {
		t.Errorf("ss node: %+v", ss)
	}
	vm := nodes[1]
	if vm.Protocol != link.VMess || vm.User != "b831381d-6324-4d53-ad4f-8cda48b30811" ||
		!vm.TLS || vm.SNI != "cdn.example.com" || vm.Network != "ws" || vm.Path != "/ws" {
		t.Errorf("vmess node: %+v", vm)
	}
	tr := nodes[2]
	if tr.Protocol != link.Trojan || tr.Password != "pw123" || !tr.TLS {
		t.Errorf("trojan node: %+v", tr)
	}
	sk := nodes[3]
	if sk.Protocol != link.SOCKS5 || sk.User != "user1" || sk.Password != "pass1" {
		t.Errorf("socks5 node: %+v", sk)
	}
	if nodes[4].Protocol != link.HTTP {
		t.Errorf("http node: %+v", nodes[4])
	}
	// Auto-detection via Parse.
	all, err := Parse(payload)
	if err != nil || len(all) != 5 {
		t.Errorf("auto-detect: %d nodes, err %v", len(all), err)
	}
}

func TestParseQuantumultX(t *testing.T) {
	payload := []byte(`[server_local]
shadowsocks=1.2.3.4:8388, method=aes-128-gcm, password=secret, tag=SS1, udp-relay=true, obfs=http, obfs-host=cdn
vmess=v.example.com:443, method=aes-128-gcm, uuid=b831381d-6324-4d53-ad4f-8cda48b30811, alterId=0, tls=true, obfs=wss, path=/wss, host=cdn.example.com, tag=VM1
trojan=t.example.com:443, password=pw123, tls-verification=false, tag=TR1
socks5=s.example.com:1080, u1, p1, tag=SK1`)
	nodes, err := ParseQuantumultX(payload)
	if err != nil {
		t.Fatalf("ParseQuantumultX: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("got %d nodes, want 4", len(nodes))
	}
	if nodes[0].Plugin == "" || nodes[0].User != "aes-128-gcm" {
		t.Errorf("ss: %+v", nodes[0])
	}
	if nodes[1].Network != "ws" || !nodes[1].TLS || nodes[1].HostHeader != "cdn.example.com" {
		t.Errorf("vmess: %+v", nodes[1])
	}
	if nodes[2].Protocol != link.Trojan || !nodes[2].AllowInsecure {
		t.Errorf("trojan: %+v", nodes[2])
	}
	if nodes[3].User != "u1" || nodes[3].Password != "p1" {
		t.Errorf("socks5: %+v", nodes[3])
	}
	all, err := Parse(payload)
	if err != nil || len(all) != 4 {
		t.Errorf("auto-detect: %d nodes, err %v", len(all), err)
	}
}

func TestParseQuantumultLegacy(t *testing.T) {
	lines := "vmess://host=v.example.com, port=443, method=chacha20-poly1305, id=b831381d-6324-4d53-ad4f-8cda48b30811, alterId=0, remark=Legacy, ws=true, wsPath=/legacy, tls=true\n"
	payload := []byte(base64Of(lines))
	nodes, err := ParseQuantumult(payload)
	if err != nil {
		t.Fatalf("ParseQuantumult: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes, want 1", len(nodes))
	}
	n := nodes[0]
	if n.Protocol != link.VMess || n.Host != "v.example.com" || n.Port != 443 ||
		n.Cipher != "chacha20-poly1305" || n.Name != "Legacy" || !n.TLS || n.Network != "ws" {
		t.Errorf("node: %+v", n)
	}
	// Auto-detection through Parse (whole-payload base64).
	all, err := Parse(payload)
	if err != nil || len(all) != 1 {
		t.Errorf("auto-detect: %d nodes, err %v", len(all), err)
	}
}

func TestSplitCSVQuoted(t *testing.T) {
	got := splitCSV(`name = ss, 1.2.3.4, 8388, encrypt-method="aes-128-gcm", password=secret`)
	if len(got) != 5 || got[3] != "encrypt-method=aes-128-gcm" {
		t.Errorf("splitCSV: %q", got)
	}
}
