package link

import (
	"net/url"
	"strings"
	"testing"
)

func TestParseSSSIP002(t *testing.T) {
	// method:password = aes-128-gcm:test
	enc := "YWVzLTEyOC1nY206dGVzdA"
	n, err := Parse("ss://" + enc + "@example.com:8388#My%20Node")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.Protocol != Shadowsocks {
		t.Errorf("protocol = %s", n.Protocol)
	}
	if n.User != "aes-128-gcm" || n.Password != "test" {
		t.Errorf("method/password = %q/%q", n.User, n.Password)
	}
	if n.Host != "example.com" || n.Port != 8388 {
		t.Errorf("host:port = %s:%d", n.Host, n.Port)
	}
	if n.Name != "My Node" {
		t.Errorf("name = %q", n.Name)
	}
	if n.HostPort() != "example.com:8388" {
		t.Errorf("HostPort = %s", n.HostPort())
	}
}

func TestParseSSSIP002PlainUserinfo(t *testing.T) {
	n, err := Parse("ss://aes-256-gcm:secretpw@10.0.0.1:8388")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.User != "aes-256-gcm" || n.Password != "secretpw" {
		t.Errorf("plain userinfo = %q/%q", n.User, n.Password)
	}
}

func TestParseSSLegacy(t *testing.T) {
	// aes-128-gcm:pass@1.2.3.4:8888
	enc := "YWVzLTEyOC1nY206cGFzc0AxLjIuMy40Ojg4ODg"
	n, err := Parse("ss://" + enc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.User != "aes-128-gcm" || n.Password != "pass" {
		t.Errorf("legacy method/password = %q/%q", n.User, n.Password)
	}
	if n.Host != "1.2.3.4" || n.Port != 8888 {
		t.Errorf("legacy host:port = %s:%d", n.Host, n.Port)
	}
}

func TestParseSSWithPlugin(t *testing.T) {
	n, err := Parse("ss://YWVzLTEyOC1nY206dGVzdA@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !strings.HasPrefix(n.Plugin, "obfs-local;obfs=http;obfs-host=example.com") {
		t.Errorf("plugin = %q", n.Plugin)
	}
}

func TestParseTrojan(t *testing.T) {
	n, err := Parse("trojan://pass123@example.com:443?sni=cdn.example.com#node1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.Protocol != Trojan || !n.TLS {
		t.Errorf("protocol/TLS = %s/%v", n.Protocol, n.TLS)
	}
	if n.Password != "pass123" {
		t.Errorf("password = %q", n.Password)
	}
	if n.SNI != "cdn.example.com" {
		t.Errorf("SNI = %q", n.SNI)
	}
	if n.Name != "node1" {
		t.Errorf("name = %q", n.Name)
	}
}

func TestParseTrojanSecurityNone(t *testing.T) {
	n, err := Parse("trojan://pw@h.com:80?security=none")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.TLS {
		t.Error("security=none should disable TLS")
	}
}

func TestParseVLESS(t *testing.T) {
	u := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&flow=xtls-rprx-vision&type=ws&path=%2Fws&host=cdn.example.com#vnode"
	n, err := Parse(u)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.Protocol != VLESS || !n.TLS {
		t.Errorf("protocol/TLS = %s/%v", n.Protocol, n.TLS)
	}
	if n.User != "b831381d-6324-4d53-ad4f-8cda48b30811" {
		t.Errorf("uuid = %q", n.User)
	}
	if n.Flow != "xtls-rprx-vision" {
		t.Errorf("flow = %q", n.Flow)
	}
	if n.Network != "ws" || n.Path != "/ws" || n.HostHeader != "cdn.example.com" {
		t.Errorf("ws = %s/%s/%s", n.Network, n.Path, n.HostHeader)
	}
}

func TestParseSOCKS5WithAuth(t *testing.T) {
	n, err := Parse("socks5://user:pass@proxy.example.com:1080#sock")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.Protocol != SOCKS5 {
		t.Errorf("protocol = %s", n.Protocol)
	}
	if n.User != "user" || n.Password != "pass" {
		t.Errorf("auth = %q/%q", n.User, n.Password)
	}
	if n.HostPort() != "proxy.example.com:1080" {
		t.Errorf("hostport = %s", n.HostPort())
	}
}

func TestParseSOCKS4And4A(t *testing.T) {
	n, err := Parse("socks4://1.2.3.4:1080")
	if err != nil || n.Protocol != SOCKS4 {
		t.Fatalf("socks4: %v %s", err, n.Protocol)
	}
	n, err = Parse("socks4a://proxy.example.com:1080")
	if err != nil || n.Protocol != SOCKS4A {
		t.Fatalf("socks4a: %v %s", err, n.Protocol)
	}
}

func TestParseHTTPWithDefaultPort(t *testing.T) {
	n, err := Parse("http://user:pw@proxy.example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n.Protocol != HTTP || n.Port != 8080 {
		t.Errorf("http default port: %s:%d", n.Protocol, n.Port)
	}
	n, err = Parse("https://proxy.example.com")
	if err != nil {
		t.Fatalf("Parse https: %v", err)
	}
	if !n.TLS || n.Port != 443 {
		t.Errorf("https default: TLS=%v port=%d", n.TLS, n.Port)
	}
}

func TestParseRejectsUnknownScheme(t *testing.T) {
	_, err := Parse("wireguard://example.com")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("error = %v", err)
	}
}

func TestStringRoundTrip(t *testing.T) {
	cases := []string{
		"ss://YWVzLTEyOC1nY206dGVzdA@example.com:8388#My%20Node",
		"trojan://pw@example.com:443?sni=cdn.example.com#n1",
		"socks5://user:pass@proxy.example.com:1080",
	}
	for _, raw := range cases {
		n, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse %q: %v", raw, err)
		}
		n2, err := Parse(n.String())
		if err != nil {
			t.Fatalf("re-Parse %q: %v", n.String(), err)
		}
		if n2.HostPort() != n.HostPort() || n2.User != n.User || n2.Password != n.Password {
			t.Errorf("round trip mismatch: %q -> %q", raw, n.String())
		}
	}
}

func TestB64Flexible(t *testing.T) {
	// padded standard, unpadded, URL-safe must all decode.
	for _, enc := range []string{
		"YWVzLTEyOC1nY206dGVzdA==",
		"YWVzLTEyOC1nY206dGVzdA",
	} {
		if _, err := b64DecodeFlexible(enc); err != nil {
			t.Errorf("decode %q: %v", enc, err)
		}
	}
	if _, err := b64DecodeFlexible("!!!not-base64!!!"); err == nil {
		t.Error("expected error for invalid base64")
	}
}

var _ = url.QueryEscape
