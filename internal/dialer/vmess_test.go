package dialer

// Fake VMess server (server side of the same published spec the client
// implements): validates the AEAD auth ID (CRC + timestamp), decrypts the
// command section, answers with a proper AEAD response header and echoes
// the received data in masked chunks.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

func startFakeVMessServer(t *testing.T, uuid string) (addr string, sawTarget chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sawTarget = make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		// ---- request ----
		auid := make([]byte, 16)
		if _, err := io.ReadFull(c, auid); err != nil {
			return
		}
		lenBlock := make([]byte, 18)
		if _, err := io.ReadFull(c, lenBlock); err != nil {
			return
		}
		nonce := make([]byte, 8)
		if _, err := io.ReadFull(c, nonce); err != nil {
			return
		}
		cmdKey := vmessCmdKey(parseUUIDBytes(t, uuid))
		authKey := vmessKDF(cmdKey, "AES Auth ID Encryption")[:16]
		blk := newAesCipher(authKey)
		plain := make([]byte, 16)
		blk.Decrypt(plain, auid)
		ts := int64(binary.BigEndian.Uint64(plain[0:8]))
		if diff := time.Now().Unix() - ts; diff < -120 || diff > 120 {
			return // replay/timeout
		}
		if crc32.ChecksumIEEE(plain[0:12]) != binary.BigEndian.Uint32(plain[12:16]) {
			return
		}
		lenKey := vmessKDF(cmdKey, "VMess Header AEAD Key_Length", string(auid), string(nonce))[:16]
		lenNonce := vmessKDF(cmdKey, "VMess Header AEAD Nonce_Length", string(auid), string(nonce))[:12]
		lb := newAesCipher(lenKey)
		la, _ := cipher.NewGCM(lb)
		lplain, err := la.Open(nil, lenNonce, lenBlock, auid)
		if err != nil {
			return
		}
		hdrKey := vmessKDF(cmdKey, "VMess Header AEAD Key", string(auid), string(nonce))[:16]
		hdrNonce := vmessKDF(cmdKey, "VMess Header AEAD Nonce", string(auid), string(nonce))[:12]
		hb := newAesCipher(hdrKey)
		ha, _ := cipher.NewGCM(hb)
		// The length block carries the PLAINTEXT header length; the wire
		// holds len + GCM tag.
		hdrCT := make([]byte, int(binary.BigEndian.Uint16(lplain))+16)
		if _, err := io.ReadFull(c, hdrCT); err != nil {
			return
		}
		hdr, err := ha.Open(nil, hdrNonce, hdrCT, auid)
		if err != nil {
			return
		}
		if len(hdr) < 41 || hdr[0] != 0x01 {
			return
		}
		iv := hdr[1:17]
		key := hdr[17:33]
		respV := hdr[33]
		cmd := hdr[37]
		port := binary.BigEndian.Uint16(hdr[38:40])
		atyp := hdr[40]
		addrStart := 41
		var target string
		switch atyp {
		case 0x01:
			target = net.IP(hdr[addrStart : addrStart+4]).String()
		case 0x02:
			target = string(hdr[addrStart+1 : addrStart+1+int(hdr[addrStart])])
		case 0x03:
			target = net.IP(hdr[addrStart : addrStart+16]).String()
		}
		select {
		case sawTarget <- target + ":" + itoa(int(port)):
		default:
		}
		// Validate the FNV checksum of the command section.
		f := fnv.New32a()
		f.Write(hdr[:len(hdr)-4])
		if binary.BigEndian.Uint32(hdr[len(hdr)-4:]) != f.Sum32() {
			return
		}

		// ---- response ----
		respKey := sha256.Sum256(key)
		respIV := sha256.Sum256(iv)
		respLenKey := vmessKDF(respKey[:16], "AEAD Resp Header Len Key")[:16]
		respLenNonce := vmessKDF(respIV[:16], "AEAD Resp Header Len IV")[:12]
		respPayKey := vmessKDF(respKey[:16], "AEAD Resp Header Key")[:16]
		respPayNonce := vmessKDF(respIV[:16], "AEAD Resp Header IV")[:12]
		lrb := newAesCipher(respLenKey)
		rla, _ := cipher.NewGCM(lrb)
		prb := newAesCipher(respPayKey)
		rpa, _ := cipher.NewGCM(prb)
		respHdrPlain := []byte{respV, 0x00, 0x00, 0x00}
		lenCT := rla.Seal(nil, respLenNonce, []byte{0x00, byte(len(respHdrPlain))}, nil)
		payCT := rpa.Seal(nil, respPayNonce, respHdrPlain, nil)
		if _, err := c.Write(append(lenCT, payCT...)); err != nil {
			return
		}
		_ = cmd // command section is parsed; echo regardless for the fake

		// ---- echo data chunks (masked lengths, AES-128-GCM, same key) ----
		db := newAesCipher(key)
		dataAead, _ := cipher.NewGCM(db)
		clientMask := vmessShake(iv)
		var got []byte
		count := uint16(0)
		for len(got) < 30000 {
			lh := make([]byte, 2)
			if _, err := io.ReadFull(c, lh); err != nil {
				return
			}
			l := binary.BigEndian.Uint16(lh) ^ nextMask(clientMask)
			if l < 16 {
				break // terminal/zero chunk
			}
			body := make([]byte, int(l))
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			p, err := dataAead.Open(nil, vmessChunkNonce(iv, count), body, nil)
			count++
			if err != nil {
				return
			}
			got = append(got, p...)
		}
		if len(got) == 0 {
			return
		}
		// Echo in two chunks (server→client uses respIV mask stream and
		// the response key = SHA256(request key)[:16], like sing-vmess).
		respMask := vmessShake(respIV[:16])
		rk16 := sha256.Sum256(key)
		respDataAead, _ := cipher.NewGCM(newAesCipher(rk16[:16]))
		rcount := uint16(0)
		for _, part := range [2][]byte{got[:len(got)/2], got[len(got)/2:]} {
			l := uint16(len(part) + 16)
			lh := make([]byte, 2)
			binary.BigEndian.PutUint16(lh, l^nextMask(respMask))
			c.Write(lh)
			c.Write(respDataAead.Seal(nil, vmessChunkNonce(respIV[:16], rcount), part, nil))
			rcount++
		}
		// Terminal chunk.
		lh := make([]byte, 2)
		binary.BigEndian.PutUint16(lh, uint16(16)^nextMask(respMask))
		c.Write(lh)
		c.Write(respDataAead.Seal(nil, vmessChunkNonce(respIV[:16], rcount), nil, nil))
	}()
	return ln.Addr().String(), sawTarget
}

func parseUUIDBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := parseUUID(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [8]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

// TestVMessRoundTrip drives the client dialer against the fake server.
func TestVMessRoundTrip(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	addr, saw := startFakeVMessServer(t, uuid)
	host, ps, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(ps, "%d", &port)
	node := &link.Node{Protocol: link.VMess, Host: host, Port: port, User: uuid, Cipher: "aes-128-gcm"}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "example.org", 80)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	payload := make([]byte, 30000)
	for i := range payload {
		payload[i] = byte(i % 253)
	}
	if _, err := conn.Write(payload[:20000]); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if _, err := conn.Write(payload[20000:]); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	for i := range payload {
		if buf[i] != payload[i] {
			t.Fatalf("echo mismatch at %d", i)
		}
	}
	select {
	case target := <-saw:
		if target != "example.org:80" {
			t.Errorf("server saw %q", target)
		}
	default:
		t.Error("server never reported the target")
	}
}

func newAesCipher(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return b
}
