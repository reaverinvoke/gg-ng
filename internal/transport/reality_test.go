package transport

// REALITY end-to-end test using the XTLS/REALITY reference server
// (github.com/xtls/reality) as the counterparty: our client handshake must
// satisfy the reference server's auth check, then echo data over the
// authenticated TLS stream.

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	reality "github.com/xtls/reality"
)

// fakeDestServer is the camouflage TLS server the REALITY handshake is
// completed against (its certificate is stolen/mirrored).
func fakeDestServer(t *testing.T) string {
	t.Helper()
	cert := testSelfSignedCert(t, "www.example.com")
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
			tc := tls.Server(c, &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h2", "http/1.1"},
				// Without tickets the dest sends no post-handshake records,
				// so the reference server's replay path stays silent and
				// the authenticated stream is clean for the echo test.
				SessionTicketsDisabled: true,
			})
			_ = tc.Handshake()
		}
	}()
	return ln.Addr().String()
}

func testSelfSignedCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestREALITYRoundTrip(t *testing.T) {
	// Server static X25519 keypair (what `xray x25519` generates).
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := serverPriv.PublicKey().Bytes()
	pbk := base64.RawURLEncoding.EncodeToString(serverPub)

	var shortID [8]byte
	sidBytes := make([]byte, 4)
	rand.Read(sidBytes)
	copy(shortID[:], sidBytes)
	sidHex := hex.EncodeToString(sidBytes)

	dest := fakeDestServer(t)

	realityLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { realityLn.Close() })
	realityCfg := &reality.Config{
		ServerNames: map[string]bool{"www.example.com": true},
		ShortIds:    map[[8]byte]bool{shortID: true},
		PrivateKey:  serverPriv,
		Type:        "tcp",
		Dest:        dest,
		MaxTimeDiff: 60 * time.Second,
		// The fork sends its own post-handshake NewSessionTicket padded to
		// mimic the dest's records; with a ticket-less dest that padding
		// goes negative, so disable tickets server-side too.
		SessionTicketsDisabled: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	}
	// Xray calls this at startup: probe the dest once so authenticated
	// connections do not wait on the post-handshake-records cache. Our
	// ticket-less dest produces an empty list; priming it directly also
	// avoids the probe's blocking read against a silent dest.
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(dest+" www.example.com "+alpn, []int{})
	}
	reality.DetectPostHandshakeRecordsLens(realityCfg)
	go func() {
		for {
			c, err := realityLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				conn, err := reality.Server(context.Background(), c, realityCfg)
				if err != nil {
					c.Close()
					return
				}
				if err := conn.Handshake(); err != nil {
					c.Close()
					return
				}
				// Authenticated inner stream: echo 30KB.
				buf := make([]byte, 30000)
				if _, err := io.ReadFull(conn, buf); err != nil {
					c.Close()
					return
				}
				for i := range buf {
					buf[i] ^= 0xAA // prove we saw the exact bytes
				}
				if _, err := conn.Write(buf); err != nil {
				}
				conn.Close()
				c.Close()
			}(c)
		}
	}()

	host, ps, _ := net.SplitHostPort(realityLn.Addr().String())
	var port uint16
	fmtSscanPort(ps, &port)
	n := &link.Node{
		Protocol: link.VLESS, Host: host, Port: port,
		TLS: true, Reality: true, SNI: "www.example.com",
		PBK: pbk, SID: sidHex,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := Dial(ctx, n)
	if err != nil {
		t.Fatalf("reality dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	payload := make([]byte, 30000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 30000)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	for i := range payload {
		if buf[i] != payload[i]^0xAA {
			t.Fatalf("echo mismatch at %d", i)
		}
	}
}

func fmtSscanPort(s string, v *uint16) {
	var p int
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		p = p*10 + int(c-'0')
	}
	*v = uint16(p)
}
