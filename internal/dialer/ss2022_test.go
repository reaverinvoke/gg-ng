package dialer

// Fake Shadowsocks-2022 server implementing the server side of SIP022 for
// both TCP (echo over chunk streams) and UDP (session echo).

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	"lukechampine.com/blake3"
)

func ss2022SubkeyServer(key, salt []byte) []byte {
	out := make([]byte, len(key))
	mat := append(append([]byte{}, key...), salt...)
	blake3.DeriveKey(out, "shadowsocks 2022 session subkey", mat)
	return out
}

func TestSS2022TCPRoundTrip(t *testing.T) {
	for _, method := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			pskLen, saltLen := ss2022Params(method)
			psk := make([]byte, pskLen)
			if _, err := randRead(psk); err != nil {
				t.Fatal(err)
			}
			pskB64 := base64Std(psk)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			var echoFn func([]byte)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				salt := make([]byte, saltLen)
				if _, err := io.ReadFull(c, salt); err != nil {
					return
				}
				aead, err := cipherByMethod(method, ss2022SubkeyServer(psk, salt))
				if err != nil {
					return
				}
				var ctr uint64
				readChunk := func() ([]byte, bool) {
					ct := make([]byte, 4096)
					// First read exactly the fixed header chunk (11B + tag).
					n, err := io.ReadFull(c, ct[:27])
					if err != nil || n == 0 {
						return nil, false
					}
					p, err := aead.Open(nil, ss2022Nonce(ctr), ct[:27], nil)
					ctr++
					if err != nil {
						return nil, false
					}
					if p[0] != 0 {
						return nil, false
					}
					varLen := int(binary.BigEndian.Uint16(p[9:11]))
					if varLen > 2048 || varLen < 3 {
						return nil, false
					}
					vct := make([]byte, varLen+16)
					if _, err := io.ReadFull(c, vct); err != nil {
						return nil, false
					}
					vp, err := aead.Open(nil, ss2022Nonce(ctr), vct, nil)
					ctr++
					if err != nil {
						return nil, false
					}
					if vp[0] != 0x03 { // domain target expected
						return nil, false
					}
					if string(vp[2:2+int(vp[1])]) != "example.org" {
						return nil, false
					}
					// Respond immediately (client blocks on the server
					// salt before sending any data).
					srvSalt := make([]byte, saltLen)
					randRead(srvSalt)
					srvSub := ss2022SubkeyServer(psk, srvSalt)
					srvAead, _ := cipherByMethod(method, srvSub)
					var sctr uint64
					fixed := make([]byte, 9+pskLen+2)
					fixed[0] = 1
					binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
					copy(fixed[9:9+pskLen], salt)
					binary.BigEndian.PutUint16(fixed[9+pskLen:11+pskLen], 15000) // first payload chunk len
					out := srvSalt
					out = append(out, srvAead.Seal(nil, ss2022Nonce(sctr), fixed, nil)...)
					sctr++
					c.Write(out)
					// Expose the echo machinery through the closure.
					echoFn = func(data []byte) {
						for off := 0; off < len(data); {
							end := off + 15000
							if end > len(data) {
								end = len(data)
							}
							part := data[off:end]
							var out []byte
							if off > 0 {
								// The response header already carried the
								// first chunk's length; later chunks need
								// their own length chunk.
								var lh [2]byte
								binary.BigEndian.PutUint16(lh[:], uint16(len(part)))
								out = srvAead.Seal(nil, ss2022Nonce(sctr), lh[:], nil)
								sctr++
							}
							out = append(out, srvAead.Seal(nil, ss2022Nonce(sctr), part, nil)...)
							sctr++
							c.Write(out)
							off = end
						}
					}
					_ = fixed
					// Then read [len chunk][payload chunk] pairs until the
					// expected 30000 bytes arrive.
					var got []byte
					for len(got) < 30000 {
						lct := make([]byte, 18)
						if _, err := io.ReadFull(c, lct); err != nil {
							return nil, false
						}
						lp, err := aead.Open(nil, ss2022Nonce(ctr), lct, nil)
						ctr++
						if err != nil {
							return nil, false
						}
						sz := int(binary.BigEndian.Uint16(lp))
						if sz == 0 {
							return nil, false
						}
						pct := make([]byte, sz+16)
						if _, err := io.ReadFull(c, pct); err != nil {
							return nil, false
						}
						pp, err := aead.Open(nil, ss2022Nonce(ctr), pct, nil)
						ctr++
						if err != nil {
							return nil, false
						}
						got = append(got, pp...)
					}
					echoFn(got)
					return got, true
				}
				readChunk()
			}()

			host, ps, _ := net.SplitHostPort(ln.Addr().String())
			var port uint16
			fmtSscan(ps, &port)
			node := &link.Node{Protocol: link.Shadowsocks, Host: host, Port: port, User: method, Password: pskB64}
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
				payload[i] = byte(i % 249)
			}
			if _, err := conn.Write(payload[:20000]); err != nil {
				t.Fatalf("write 1: %v", err)
			}
			if _, err := conn.Write(payload[20000:]); err != nil {
				t.Fatalf("write 2: %v", err)
			}
			buf := make([]byte, 30000)
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			for i := range payload {
				if buf[i] != payload[i] {
					t.Fatalf("echo mismatch at %d", i)
				}
			}
		})
	}
}

func TestSS2022UDP(t *testing.T) {
	method := "2022-blake3-aes-128-gcm"
	psk := make([]byte, 16)
	randRead(psk)
	pskB64 := base64Std(psk)
	block, _ := aes.NewCipher(psk)

	udpSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpSrv.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := udpSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 32 {
				continue
			}
			sep := make([]byte, 16)
			block.Decrypt(sep, buf[:16])
			srvAead, err := cipherByMethod(method, ss2022SubkeyServer(psk, sep[0:8]))
			if err != nil {
				continue
			}
			body, err := srvAead.Open(nil, sep[4:16], buf[16:n], nil)
			if err != nil {
				continue
			}
			if body[0] != 0 || len(body) < 11 {
				continue
			}
			padLen := int(binary.BigEndian.Uint16(body[9:11]))
			off := 1 + 8 + 2 + padLen
			if off >= len(body) || body[off] != 0x03 {
				continue
			}
			// Server reply: own session ID, client session echoed, target addr.
			srvSession := []byte{9, 9, 9, 9, 9, 9, 9, 9}
			ssep := make([]byte, 16)
			copy(ssep, srvSession)
			binary.BigEndian.PutUint64(ssep[8:], 1)
			enc := make([]byte, 16)
			block.Encrypt(enc, ssep)
			// The reply body derives its subkey from the SERVER session ID.
			srvAead2, err := cipherByMethod(method, ss2022SubkeyServer(psk, srvSession))
			if err != nil {
				continue
			}
			reply := []byte{1} // HeaderTypeServerPacket
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
			reply = append(reply, ts[:]...)
			reply = append(reply, sep[0:8]...)   // client session ID
			reply = append(reply, 0x00, 0x00)    // padding length 0
			reply = append(reply, body[off:]...) // target address + port
			reply = append(reply, body[off:]...) // payload mirrors addr (test-only)
			reply = append(reply, []byte("UDP-OK")...)
			pkt := append(enc, srvAead2.Seal(nil, ssep[4:16], reply, nil)...)
			udpSrv.WriteToUDP(pkt, src)
		}
	}()

	host, ps, _ := net.SplitHostPort(udpSrv.LocalAddr().String())
	var port uint16
	fmtSscan(ps, &port)
	node := &link.Node{Protocol: link.Shadowsocks, Host: host, Port: port, User: method, Password: pskB64}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	du, ok := d.(interface {
		DialUDP(string, uint16) (net.Conn, error)
	})
	if !ok || !d.SupportsUDP() {
		t.Fatal("dialer does not support UDP")
	}
	conn, err := du.DialUDP("dns.example.org", 53)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("query-1")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !strings.HasSuffix(string(buf[:n]), "UDP-OK") {
		t.Errorf("udp reply = %q", buf[:n])
	}
}

// TestSS2022PSKValidation checks PSK size/method mismatches fail early.
func TestSS2022PSKValidation(t *testing.T) {
	if _, err := ss2022PSKs("2022-blake3-aes-128-gcm", "too-short"); err == nil {
		t.Error("expected error for non-base64 PSK")
	}
	if _, err := ss2022PSKs("2022-blake3-aes-128-gcm", base64Std(make([]byte, 32))); err == nil {
		t.Error("expected error for wrong-size PSK")
	}
	if _, err := ss2022PSKs("2022-blake3-aes-128-gcm", base64Std(make([]byte, 16))); err != nil {
		t.Errorf("valid 16B PSK rejected: %v", err)
	}
}

// base64Std encodes bytes as standard base64 (SIP002 PSK convention).
func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// fmtSscan wraps fmt.Sscanf for tests.
func fmtSscan(s string, v *uint16) {
	fmt.Sscanf(s, "%d", v)
}

// cipherByMethod builds the AES-GCM AEAD for a 2022 method + subkey
// (server side; chacha variants are not part of the required methods).
func cipherByMethod(method string, subkey []byte) (cipher.AEAD, error) {
	if kl, _ := ss2022Params(method); kl == 0 {
		return nil, errors.New("unknown method")
	}
	blk, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// TestSS2022EIHVector anchors the extended-identity-header chain to a
// vector generated with an INDEPENDENT implementation (python-blake3 +
// cryptography, scripts/eih_kat.py) of the sing-shadowsocks2 client
// algorithm: EIH_i = AES-ECB(derive("shadowsocks 2022 identity subkey",
// psk_i||salt)).Encrypt(blake3(psk_{i+1})[:16]).
func TestSS2022EIHVector(t *testing.T) {
	pskA, err1 := base64.StdEncoding.DecodeString("DF7wjMJjbmchn4eOaN91og==")
	pskB, err2 := base64.StdEncoding.DecodeString("XsiGbWUpxoxscBGuHhsz+A==")
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	d := &ss2022Dialer{psks: [][]byte{pskA, pskB}, psk: pskB}
	d.hashes = make([][]byte, 2)
	for i, psk := range d.psks {
		sum := blake3.Sum512(psk)
		d.hashes[i] = sum[:16]
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	got := d.identityHeaders(salt)
	want := "5988b4f48447256ef137c511c12bd5b8"
	if hex.EncodeToString(got) != want {
		t.Errorf("EIH vector mismatch: got %x, want %s", got, want)
	}
}
