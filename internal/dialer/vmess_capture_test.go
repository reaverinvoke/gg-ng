package dialer

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestVMessDecryptCaptures decrypts the captured request streams (real
// sing-box client vs gg-ng client) with the vector-verified KDF and dumps
// the plaintext headers for a byte-level diff. Skips silently when the
// capture files are absent (local-only forensics).
func TestVMessDecryptCaptures(t *testing.T) {
	uuid := "13630660-4a15-4c17-bd8b-65144896906b"
	ck := vmessCmdKey(mustUUIDBytes(t, uuid))
	authKey := vmessKDF(ck, "AES Auth ID Encryption")[:16]
	blk, _ := aes.NewCipher(authKey)

	for _, f := range []string{"/tmp/sbox/cap-vm-sbox.bin", "/tmp/sbox/cap-vm-ggng.bin"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if len(raw) < 42 {
			t.Fatalf("%s too short", f)
		}
		auid := raw[0:16]
		lenblk := raw[16:34]
		nonce := raw[34:42]
		hdrct := raw[42:]
		plain := make([]byte, 16)
		blk.Decrypt(plain, auid)

		lenKey := vmessKDF(ck, "VMess Header AEAD Key_Length", string(auid), string(nonce))[:16]
		lenNonce := vmessKDF(ck, "VMess Header AEAD Nonce_Length", string(auid), string(nonce))[:12]
		hdrKey := vmessKDF(ck, "VMess Header AEAD Key", string(auid), string(nonce))[:16]
		hdrNonce := vmessKDF(ck, "VMess Header AEAD Nonce", string(auid), string(nonce))[:12]
		la, _ := aesGCM(lenKey)
		ha, _ := aesGCM(hdrKey)
		lplain, lerr := la.Open(nil, lenNonce, lenblk, auid)
		var hdr []byte
		var herr error
		if lerr == nil {
			n := int(binary.BigEndian.Uint16(lplain))
			fmt.Printf("   L=%d hdrctAvail=%d\n", n, len(hdrct))
			if n+16 <= len(hdrct) {
				hdr, herr = ha.Open(nil, hdrNonce, hdrct[:n+16], auid)
				if herr != nil {
					_, e1 := ha.Open(nil, hdrNonce, hdrct[:n+16], nil)
					hk2 := vmessKDF(ck, "VMess Header AEAD Nonce", string(auid), string(nonce))[:16]
					hn2 := vmessKDF(ck, "VMess Header AEAD Key", string(auid), string(nonce))[:12]
					ha2, _ := aesGCM(hk2)
					_, e2 := ha2.Open(nil, hn2, hdrct[:n+16], auid)
					hk3 := vmessKDF(ck, "VMess Header AEAD Key", string(auid), string(nonce))[:32]
					ha3, _ := aesGCM(hk3[:16])
					_, e3 := ha3.Open(nil, hdrNonce, hdrct[:n+16], auid)
					fmt.Printf("   variations: aad-nil=%v swapped=%v kdf32=%v\n", e1 == nil, e2 == nil, e3 == nil)
				}
			} else {
				herr = fmt.Errorf("header ct short: need %d have %d", n+16, len(hdrct))
			}
		}
		fmt.Printf("== %s: authTsDelta=%d lenOK=%v hdrErr=%v hdrLen=%d\n",
			f, time.Now().Unix()-int64(binary.BigEndian.Uint64(plain[0:8])), lerr == nil, herr, len(hdr))
		if herr == nil && len(hdr) > 0 {
			fmt.Printf("   hdr: % x\n", hdr)
		}
	}
}

func mustUUIDBytes(t *testing.T, s string) []byte {
	b, err := parseUUID(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
