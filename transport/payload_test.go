package transport

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/gg-ng/gg-ng/link"
)

func TestExpandPayloadPlaceholders(t *testing.T) {
	got := expandPayload("[method] [host]:[port] [ua][crlf]auth=[auth]", "tunnel.example", 443, "u", "p")
	if len(got) != 1 {
		t.Fatalf("want 1 part, got %d", len(got))
	}
	s := string(got[0].data)
	if !strings.HasPrefix(s, "GET tunnel.example:443 Mozilla/5.0") {
		t.Errorf("missing request-line pieces: %q", s)
	}
	if strings.Contains(s, "[auth]") || strings.Contains(s, "[crlf]") {
		t.Errorf("unexpanded placeholders: %q", s)
	}
	if !strings.HasSuffix(s, "auth=dTpw") { // base64("u:p")
		t.Errorf("auth placeholder wrong: %q", s)
	}
}

func TestExpandPayloadRandLength(t *testing.T) {
	s := substitute("[rand=8]", "h", 1, "", "")
	if len(s) != 8 {
		t.Fatalf("rand=8: got %d chars: %q", len(s), s)
	}
	if substitute("[rand]", "h", 1, "", "") == "[rand]" {
		t.Error("[rand] not expanded")
	}
}

func TestExpandPayloadSplit(t *testing.T) {
	parts := expandPayload("A[split]B[split][delay=50]C", "h", 1, "", "")
	if len(parts) != 3 {
		t.Fatalf("want 3 parts, got %d: %+v", len(parts), parts)
	}
	if string(parts[0].data) != "A" || string(parts[1].data) != "B" || string(parts[2].data) != "C" {
		t.Errorf("split order wrong: %q %q %q", parts[0].data, parts[1].data, parts[2].data)
	}
	if parts[1].delayMS != 50 {
		t.Errorf("delay not applied to part 2 (pause after the split): %d", parts[1].delayMS)
	}
	if parts[2].delayMS != 0 {
		t.Errorf("delay leaked into part 3: %d", parts[2].delayMS)
	}
}

// TestPayloadDialEndToEnd sends a payload to a fake injection server, waits
// for the confirmation substring and checks the pushback preserves bytes.
func TestPayloadDialEndToEnd(t *testing.T) {
	srv, cli := net.Pipe()
	go func() {
		defer srv.Close()
		buf := make([]byte, 4096)
		n, _ := srv.Read(buf)
		want := "GET /tunnel HTTP/1.1\r\nHost: h:1\r\n\r\n"
		if string(buf[:n]) != want {
			t.Errorf("server saw %q want %q", buf[:n], want)
		}
		// Confirmation + data that must NOT be swallowed.
		_, _ = srv.Write([]byte("HTTP/1.1 200 OK\r\nX: ready\r\n\r\n"))
	}()
	n := &link.Node{
		Host: "h", Port: 1,
		Payload: "GET /tunnel HTTP/1.1[crlf]Host: [host]:[port][crlf][crlf]",
		Wait:    "ready",
	}
	conn, err := payloadDial(context.Background(), cli, n)
	if err != nil {
		t.Fatal(err)
	}
	// The pushback should serve the response head, then live bytes.
	head := make([]byte, 29)
	want := "HTTP/1.1 200 OK\r\nX: ready\r\n\r\n"
	if _, err := conn.Read(head); err != nil || string(head) != want {
		t.Fatalf("pushback head wrong: %q err=%v", head, err)
	}
}

// TestProxyConnectEndToEnd runs a fake CONNECT proxy that forwards to a
// local echo server.
func newEchoServer(t *testing.T) net.Listener {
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

func TestProxyConnectEndToEnd(t *testing.T) {
	echo := newEchoServer(t)
	defer echo.Close()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		line, _ := r.ReadString('\n')
		if !strings.HasPrefix(line, "CONNECT echo:7 ") {
			t.Errorf("proxy saw %q", line)
			return
		}
		for {
			l, err := r.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n")) //nolint:errcheck
		up, err := net.Dial("tcp", echo.Addr().String())
		if err != nil {
			return
		}
		defer up.Close()
		go func() { _, _ = io.Copy(c, up) }()
		_, _ = io.Copy(up, c)
	}()

	n := &link.Node{
		Host: "echo", Port: 7,
		ProxyURL: "http://user:pw@" + proxyLn.Addr().String(),
	}
	conn, err := Dial(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("ping")) //nolint:errcheck
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through CONNECT proxy: %q err=%v", buf, err)
	}
}

func TestProxyConnectRefused(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		c, _ := proxyLn.Accept()
		defer c.Close()
		c.Write([]byte("HTTP/1.1 403 Denied\r\n\r\n")) //nolint:errcheck
		go func() { _, _ = io.Copy(io.Discard, c) }()
	}()
	n := &link.Node{Host: "h", Port: 1, ProxyURL: "http://" + proxyLn.Addr().String()}
	if _, err := Dial(context.Background(), n); err == nil {
		t.Fatal("expected CONNECT refusal error")
	}
}
