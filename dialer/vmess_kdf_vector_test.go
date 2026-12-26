package dialer

import (
	"encoding/hex"
	"testing"
)

// TestVMessKDFVector pins the KDF to the PUBLISHED v2ray-core test vector
// (proxy/vmess/aead/kdf_test.go). Non-circular: this is the value every
// real VMess AEAD server derives.
func TestVMessKDFVector(t *testing.T) {
	got := vmessKDF(
		[]byte("Demo Key for KDF Value Test"),
		"Demo Path for KDF Value Test",
		"Demo Path for KDF Value Test2",
		"Demo Path for KDF Value Test3",
	)
	const want = "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
	if hex.EncodeToString(got) != want {
		t.Fatalf("KDF vector mismatch:\ngot  %x\nwant %s", got, want)
	}
}
