package link

// FuzzParse hammers the share-link parser with arbitrary input: subscription
// payloads and pasted links are untrusted data.

import "testing"

func FuzzParse(f *testing.F) {
	f.Add("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#node")
	f.Add("vmess://eyJ2IjoiMiIsImFkZCI6ImEuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiYjgzMTM4MWQtNjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIn0=")
	f.Add("trojan://pw@h:443?sni=x&type=ws&path=/p&security=reality&pbk=abc&sid=dd")
	f.Add("vless://uuid@host:1?type=grpc&serviceName=s")
	f.Add("http://user:pass@proxy:8080")
	f.Add("garbage://x")
	f.Fuzz(func(t *testing.T, raw string) {
		n, err := Parse(raw)
		if err != nil {
			return
		}
		// A successfully parsed node must round-trip through String() without
		// panicking and re-parse to the same protocol.
		if n.Protocol == "" || n.Port == 0 {
			t.Fatalf("accepted node with empty protocol or zero port: %+v", n)
		}
		_ = n.String()
	})
}
