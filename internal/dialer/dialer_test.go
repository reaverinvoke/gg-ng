package dialer

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// echoTarget is the address every in-process fake proxy will "connect" to.
const echoPayload = "HELLO-FROM-FAKE-PROXY"

// fakeSocks5Server is a minimal RFC1928 server: accepts CONNECT to any
// address and answers with the echo payload.
func fakeSocks5Server(t *testing.T, requireAuth bool, user, pass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				hasNoAuth := false
				for _, m := range methods {
					if m == 0x00 {
						hasNoAuth = true
					}
				}
				if requireAuth {
					if !hasNoAuth || !containsByte(methods, 0x02) {
						// only accept if client offered user/pass
						if !containsByte(methods, 0x02) {
							c.Write([]byte{0x05, 0xFF})
							return
						}
					}
					c.Write([]byte{0x05, 0x02})
					ver := make([]byte, 2)
					if _, err := io.ReadFull(c, ver); err != nil {
						return
					}
					ulen := int(ver[1])
					ub := make([]byte, ulen)
					io.ReadFull(c, ub)
					plen := make([]byte, 1)
					io.ReadFull(c, plen)
					pb := make([]byte, int(plen[0]))
					io.ReadFull(c, pb)
					if string(ub) != user || string(pb) != pass {
						c.Write([]byte{0x01, 0x01})
						return
					}
					c.Write([]byte{0x01, 0x00})
				} else {
					if !hasNoAuth {
						c.Write([]byte{0x05, 0xFF})
						return
					}
					c.Write([]byte{0x05, 0x00})
				}
				// CONNECT
				req := make([]byte, 5)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var drain int
				switch req[3] {
				case 0x01:
					drain = 4
				case 0x04:
					drain = 16
				case 0x03:
					drain = int(req[4]) // host length was the 5th byte read
				default:
					return
				}
				if drain > 0 {
					if _, err := io.CopyN(io.Discard, c, int64(drain)); err != nil {
						return
					}
				}
				// port
				if _, err := io.CopyN(io.Discard, c, 2); err != nil {
					return
				}
				// success, bind 0.0.0.0:0
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				c.Write([]byte(echoPayload))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func containsByte(b []byte, v byte) bool {
	for _, x := range b {
		if x == v {
			return true
		}
	}
	return false
}

// fakeHTTPServer answers CONNECT with 200 and the echo payload.
func fakeHTTPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if h == "\r\n" || h == "\n" {
						break
					}
				}
				if len(line) < 7 || line[:7] != "CONNECT" {
					c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
					return
				}
				c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				c.Write([]byte(echoPayload))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// socksNode builds a socks5 link.Node pointing at addr.
func socksNode(t *testing.T, addr, user, pass string) *link.Node {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	return &link.Node{Protocol: link.SOCKS5, Host: host, Port: port, User: user, Password: pass}
}

func TestSocks5ConnectNoAuth(t *testing.T) {
	addr := fakeSocks5Server(t, false, "", "")
	d, err := New(socksNode(t, addr, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 80)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len(echoPayload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != echoPayload {
		t.Errorf("echo = %q", buf)
	}
}

func TestSocks5ConnectWithAuth(t *testing.T) {
	addr := fakeSocks5Server(t, true, "alice", "secret")
	d, err := New(socksNode(t, addr, "alice", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 80)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len(echoPayload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
}

func TestSocks5AuthFailure(t *testing.T) {
	addr := fakeSocks5Server(t, true, "alice", "secret")
	d, err := New(socksNode(t, addr, "alice", "wrong"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "example.org", 80)
	if err == nil {
		t.Fatal("expected auth failure")
	}
}

func TestHTTPConnect(t *testing.T) {
	addr := fakeHTTPServer(t)
	host, portStr, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	n := &link.Node{Protocol: link.HTTP, Host: host, Port: port}
	d, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 443)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len(echoPayload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
}

// fakeSocks4Server accepts 4a CONNECTs with hostnames.
func fakeSocks4Server(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				head := make([]byte, 8)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				// user NUL
				for {
					b := make([]byte, 1)
					if _, err := io.ReadFull(c, b); err != nil || b[0] == 0 {
						break
					}
				}
				// 4a: fake IP 0.0.0.x means the hostname follows, NUL-terminated.
				if head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 {
					for {
						b := make([]byte, 1)
						if _, err := io.ReadFull(c, b); err != nil || b[0] == 0 {
							break
						}
					}
				}
				c.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
				c.Write([]byte(echoPayload))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSocks4AConnect(t *testing.T) {
	addr := fakeSocks4Server(t)
	host, portStr, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	n := &link.Node{Protocol: link.SOCKS4A, Host: host, Port: port}
	d, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "host.example.com", 80)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len(echoPayload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
}

// fakeTrojanServer: TLS + trojan header check + echo.
func fakeTrojanServer(t *testing.T, wantPassword string) (*link.Node, func()) {
	t.Helper()
	cert, err := tls.X509KeyPair([]byte(localCertPEM), []byte(localKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	srv := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	stop := func() { ln.Close() }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				// Trojan request (trojan-go/sing-box wire format):
				// hex(SHA224(password)) CRLF CMD ATYP addr port CRLF
				hashHex, err := br.ReadString('\r')
				if err != nil {
					return
				}
				hashHex = strings.TrimSpace(hashHex)
				sum := sha256.Sum224([]byte(wantPassword))
				if hashHex != hex.EncodeToString(sum[:]) {
					return
				}
				if _, err := br.ReadByte(); err != nil { // LF of the CRLF
					return
				}
				cmd, err := br.ReadByte()
				if err != nil || cmd != 0x01 {
					return
				}
				atyp, err := br.ReadByte()
				if err != nil {
					return
				}
				var hostLen int
				switch atyp {
				case 0x01:
					hostLen = 4
				case 0x04:
					hostLen = 16
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(br, l); err != nil {
						return
					}
					hostLen = int(l[0])
				default:
					return
				}
				if _, err := io.CopyN(io.Discard, br, int64(hostLen)); err != nil {
					return
				}
				port := make([]byte, 2)
				if _, err := io.ReadFull(br, port); err != nil {
					return
				}
				crlf := make([]byte, 2)
				if _, err := io.ReadFull(br, crlf); err != nil {
					return
				}
				if crlf[0] != '\r' || crlf[1] != '\n' {
					return
				}
				c.Write([]byte(echoPayload))
			}(c)
		}
	}()
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	return &link.Node{
		Protocol: link.Trojan, Host: host, Port: port, Password: "s3cret",
		TLS: true, AllowInsecure: true,
	}, stop
}

func TestTrojanConnect(t *testing.T) {
	node, stop := fakeTrojanServer(t, "s3cret")
	defer stop()
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 443)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len(echoPayload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
}

// TestVLESSHeader checks the on-the-wire VLESS header against the spec.
func TestVLESSHeader(t *testing.T) {
	// Capture what the dialer writes by pointing it at an in-process
	// listener that records the first bytes.
	var got []byte
	var mu sync.Mutex
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(done)
			return
		}
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		mu.Lock()
		got = append([]byte{}, buf[:n]...)
		mu.Unlock()
		c.Write([]byte{0x00, 0x00}) // vless response header
		c.Write([]byte(echoPayload))
		c.Close()
		close(done)
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	node := &link.Node{
		Protocol: link.VLESS, Host: host, Port: port,
		User: "b831381d-6324-4d53-ad4f-8cda48b30811",
	}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 443)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	conn.Close()
	<-done
	mu.Lock()
	defer mu.Unlock()
	uuid, _ := parseUUID("b831381d-6324-4d53-ad4f-8cda48b30811")
	want := []byte{0x00}
	want = append(want, uuid...)
	want = append(want, 0x00)       // addons len
	want = append(want, 0x01)       // TCP
	want = append(want, 0x01, 0xBB) // 443
	want = append(want, 0x02, 11)
	want = append(want, []byte("example.org")...)
	if len(got) < len(want) || !bytesEqual(got[:len(want)], want) {
		t.Errorf("vless header:\ngot  %x\nwant %x", got, want)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestShadowsocksAEADHandshake verifies the SIP004 framing against a fake
// ss server that decrypts with the same method/password.
func TestShadowsocksAEADHandshake(t *testing.T) {
	method, password := "aes-128-gcm", "test-password"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		key := evpBytesToKey([]byte(password), ssKeyLen(method))
		salt := make([]byte, ssSaltLen(method))
		if _, err := io.ReadFull(c, salt); err != nil {
			return
		}
		aead, err := newAEAD(method, hkdfSHA1(key, salt, ssKeyLen(method)))
		if err != nil {
			return
		}
		// first block: target address (SIP004 nonces: full BE counter,
		// one operation number per AEAD call)
		head := make([]byte, 2+aead.Overhead())
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		plainHead, err := aead.Open(nil, aeadNonce(0), head, nil)
		if err != nil {
			return
		}
		size := binary.BigEndian.Uint16(plainHead)
		block := make([]byte, int(size)+aead.Overhead())
		if _, err := io.ReadFull(c, block); err != nil {
			return
		}
		plain, err := aead.Open(nil, aeadNonce(1), block, nil)
		if err != nil {
			return
		}
		// plain = address; verify it decodes to example.org:80
		if plain[0] != 0x03 || string(plain[2:2+int(plain[1])]) != "example.org" {
			return
		}
		// echo back with our own salt, in several blocks so the
		// multi-chunk path is exercised in both directions
		salt2 := make([]byte, ssSaltLen(method))
		rand.Read(salt2)
		aead2, _ := newAEAD(method, hkdfSHA1(key, salt2, ssKeyLen(method)))
		c.Write(salt2)
		totalIn := 50000
		var got []byte
		i := uint64(2) // addr block consumed operations 0 and 1
		for len(got) < totalIn {
			lh := make([]byte, 2+aead.Overhead())
			if _, err := io.ReadFull(c, lh); err != nil {
				return
			}
			lp, err := aead.Open(nil, aeadNonce(i), lh, nil)
			if err != nil {
				return
			}
			i++
			if len(lp) != 2 {
				return
			}
			sz := int(binary.BigEndian.Uint16(lp))
			pb := make([]byte, sz+aead.Overhead())
			if _, err := io.ReadFull(c, pb); err != nil {
				return
			}
			pp, err := aead.Open(nil, aeadNonce(i), pb, nil)
			if err != nil {
				return
			}
			i++
			got = append(got, pp...)
		}
		if len(got) != totalIn {
			return
		}
		n2 := uint64(0)
		for off := 0; off < len(got); off += 12500 {
			end := off + 12500
			if end > len(got) {
				end = len(got)
			}
			enc := aead2.Seal(nil, aeadNonce(n2), []byte{byte((end - off) >> 8), byte(end - off)}, nil)
			c.Write(enc)
			n2++
			enc2 := aead2.Seal(nil, aeadNonce(n2), got[off:end], nil)
			c.Write(enc2)
			n2++
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)
	node := &link.Node{Protocol: link.Shadowsocks, Host: host, Port: port, User: method, Password: password}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.org", 80)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	// Send 50KB in two 25KB writes: exercises the chunk-splitting path
	// (25KB > the 0x3FFF SIP004 cap) and multi-block nonce counters.
	payload := make([]byte, 50000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := conn.Write(payload[:25000]); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if _, err := conn.Write(payload[25000:]); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytesEqual(buf, payload) {
		t.Errorf("echo mismatch after %d bytes", len(buf))
	}
}

var errUnused = errors.New("unused")
