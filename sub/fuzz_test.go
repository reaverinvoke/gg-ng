package sub

// FuzzParse hammers the subscription parser with arbitrary payloads.

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388"))
	f.Add([]byte("[Proxy]\nA = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=x"))
	f.Add([]byte("[server_local]\nshadowsocks=1.2.3.4:8388, method=aes-128-gcm, password=x, tag=A"))
	f.Add([]byte(`proxies: [{name: a, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: x}]`))
	f.Add([]byte("eyJzZXJ2ZXJzIjpbXX0="))
	f.Add([]byte("\xff\xfe garbage"))
	f.Fuzz(func(t *testing.T, payload []byte) {
		nodes, err := Parse(payload)
		if err != nil && len(nodes) > 0 {
			t.Fatalf("error with nodes: %v", err)
		}
		for _, n := range nodes {
			_ = n.String()
		}
	})
}
