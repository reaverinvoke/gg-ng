package localproxy

// Bridges a fake dialer: SOCKS5 and HTTP CONNECT clients reach an echo
// target through the Server.

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// fakeDialer dials a single echo listener for every target.
type fakeDialer struct{ echoAddr string }

func (f *fakeDialer) DialContext(_ context.Context, _ string, _ string, _ uint16) (net.Conn, error) {
	return net.Dial("tcp", f.echoAddr)
}
func (*fakeDialer) SupportsUDP() bool                        { return false }
func (*fakeDialer) DialUDP(string, uint16) (net.Conn, error) { return nil, io.EOF }

func newEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }() //nolint:errcheck
		}
	}()
	return ln
}

func TestSOCKS5Bridge(t *testing.T) {
	echo := newEcho(t)
	defer echo.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := New(&fakeDialer{echoAddr: echo.Addr().String()}, nil)
	go srv.Serve(ln) //nolint:errcheck

	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Greeting: version 5, 1 method, no-auth.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("greeting reply: %x err=%v", rep, err)
	}
	// CONNECT target via DOMAIN.
	target := []byte{0x05, 0x01, 0x00, 0x03, 0x04, 'e', 'c', 'h', 'o', 0x00, 0x07}
	if _, err := c.Write(target); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("connect reply status: %x", reply[1])
	}
	if _, err := c.Write([]byte("ping-socks")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping-socks" {
		t.Fatalf("echo through socks5: %q err=%v", buf, err)
	}
}

func TestHTTPConnectBridge(t *testing.T) {
	echo := newEcho(t)
	defer echo.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := New(&fakeDialer{echoAddr: echo.Addr().String()}, nil)
	go srv.Serve(ln) //nolint:errcheck

	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("CONNECT target:99 HTTP/1.1\r\nHost: target\r\n\r\n")) //nolint:errcheck
	head := make([]byte, 19)
	if _, err := io.ReadFull(c, head); err != nil || string(head) != "HTTP/1.1 200 OK\r\n\r\n" {
		t.Fatalf("CONNECT reply: %q err=%v", head, err)
	}
	c.Write([]byte("ping-http")) //nolint:errcheck
	buf := make([]byte, 9)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping-http" {
		t.Fatalf("echo through CONNECT: %q err=%v", buf, err)
	}
}
