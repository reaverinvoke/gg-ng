package dialer

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// TestTrojanHeaderBytes captures the exact plaintext the trojan dialer
// writes after the TLS handshake (3 extra bytes were observed against
// sing-box through a MITM).
func TestTrojanHeaderBytes(t *testing.T) {
	cert, err := tls.X509KeyPair([]byte(localCertPEM), []byte(localKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	srv := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		n, err := c.Read(buf) // first read after handshake = the header
		done <- result{data: append([]byte{}, buf[:n]...), err: err}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	_, _ = fmtSscanf(portStr, &port)
	node := &link.Node{
		Protocol: link.Trojan, Host: host, Port: port, Password: "troj-e2e-pass",
		TLS: true, AllowInsecure: true,
	}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "104.26.12.205", 443)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Write([]byte("PING")) // flush any pending header
	conn.Close()
	r := <-done
	if r.err != nil && len(r.data) == 0 {
		t.Fatalf("server read: %v", r.err)
	}
	t.Logf("server got %d bytes: %q", len(r.data), r.data)
	want := trojanHeaderBytes("troj-e2e-pass", "104.26.12.205", 443)
	if len(r.data) < len(want) {
		t.Fatalf("header shorter than expected: got %d want %d", len(r.data), len(want))
	}
	if !bytesEqual(r.data[:len(want)], want) {
		t.Errorf("header mismatch:\ngot  %q\nwant %q", r.data[:len(want)], want)
	}
}

func trojanHeaderBytes(password, host string, port uint16) []byte {
	addr := trojanSocksAddr(host, port)
	hdr := make([]byte, 0, len(addr)+64)
	hdr = append(hdr, hex.EncodeToString(sha224Sum(password))...)
	hdr = append(hdr, '\r', '\n', 0x01)
	hdr = append(hdr, addr...)
	hdr = append(hdr, '\r', '\n')
	return hdr
}

func sha224Sum(p string) []byte {
	sum := sha256.Sum224([]byte(p))
	return sum[:]
}

func fmtSscanf(s string, out *uint16) (int, error) { return fmt.Sscanf(s, "%d", out) }
