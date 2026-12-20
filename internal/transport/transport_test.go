package transport

// Fake WS (RFC 6455) and gRPC-gun servers for round-trip transport tests.

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/gg-ng/gg-ng/internal/link"
)

// fakeWSServer upgrades one connection and echoes binary frames back
// (server frames are unmasked per RFC 6455).
func fakeWSServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		if strings.ToLower(req.Header.Get("Upgrade")) != "websocket" {
			return
		}
		accept := wsAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		br := bufio.NewReader(c)
		for {
			fin, opcode, payload, err := readServerFrame(br)
			if err != nil {
				return
			}
			_ = fin
			switch opcode {
			case 0x2, 0x1:
				writeServerFrame(c, 0x2, payload)
			case 0x9:
				writeServerFrame(c, 0xA, payload) // ping → pong
			case 0x8:
				return
			}
		}
	}()
	return ln.Addr().String()
}

// readServerFrame reads one (unmasked) server-side client frame.
func readServerFrame(br *bufio.Reader) (bool, byte, []byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return false, 0, nil, err
	}
	fin := h[0]&0x80 != 0
	opcode := h[0] & 0x0F
	masked := h[1]&0x80 != 0
	ln := int(h[1] & 0x7F)
	switch ln {
	case 126:
		e := make([]byte, 2)
		if _, err := io.ReadFull(br, e); err != nil {
			return false, 0, nil, err
		}
		ln = int(binary.BigEndian.Uint16(e))
	case 127:
		e := make([]byte, 8)
		if _, err := io.ReadFull(br, e); err != nil {
			return false, 0, nil, err
		}
		ln = int(binary.BigEndian.Uint64(e))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	p := make([]byte, ln)
	if _, err := io.ReadFull(br, p); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range p {
			p[i] ^= mask[i%4]
		}
	}
	return fin, opcode, p, nil
}

// writeServerFrame writes an unmasked server frame.
func writeServerFrame(c net.Conn, opcode byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 0xFFFF:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(n))
		idx = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
		idx = 10
	}
	if _, err := c.Write(hdr[:idx]); err != nil {
		return err
	}
	_, err := c.Write(payload)
	return err
}

// TestWSTransportRoundTrip drives the ws client against the fake server.
func TestWSTransportRoundTrip(t *testing.T) {
	addr := fakeWSServer(t)
	host, ps, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(ps, "%d", &port)
	n := &link.Node{Protocol: link.Trojan, Host: host, Port: port, Network: "ws", Path: "/wspath", HostHeader: "cdn.example.com"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, n)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	payload := make([]byte, 70000) // > 64 KiB exercises the 127-bit length form
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ws read: %v", err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("ws echo mismatch at %d", i)
		}
	}
}

// fakeGunServer speaks the gRPC gun framing over h2c.
func fakeGunServer(t *testing.T) string {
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
			go serveGun(c)
		}
	}()
	return ln.Addr().String()
}

func serveGun(c net.Conn) {
	defer c.Close()
	h2 := &http2.Server{}
	h2.ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc := http.NewResponseController(w); rc != nil {
			_ = rc.EnableFullDuplex()
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		// grpc-go sends initial metadata eagerly: flush the 200 headers
		// BEFORE reading any request body, or header-then-data servers
		// deadlock against clients that dial-then-write.
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Echo gun frames from the request body back.
		for {
			hdr := make([]byte, 5)
			if _, err := io.ReadFull(r.Body, hdr); err != nil {
				w.Header().Set("Grpc-Status", "0")
				return
			}
			if hdr[0] != 0 {
				return
			}
			ln := int(binary.BigEndian.Uint32(hdr[1:]))
			msg := make([]byte, ln)
			if _, err := io.ReadFull(r.Body, msg); err != nil {
				return
			}
			out := make([]byte, 5+len(msg))
			binary.BigEndian.PutUint32(out[1:], uint32(ln))
			copy(out[5:], msg)
			if _, err := w.Write(out); err != nil {
				return
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	})})
}

// TestGRPCTransportRoundTrip drives the gun client against the fake server.
func TestGRPCTransportRoundTrip(t *testing.T) {
	addr := fakeGunServer(t)
	host, ps, _ := net.SplitHostPort(addr)
	var port uint16
	fmt.Sscanf(ps, "%d", &port)
	n := &link.Node{Protocol: link.VMess, Host: host, Port: port, Network: "grpc", Path: "GunService"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, n)
	if err != nil {
		t.Fatalf("grpc dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	payload := make([]byte, 40000)
	for i := range payload {
		payload[i] = byte(i % 249)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("grpc write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("grpc read: %v", err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("grpc echo mismatch at %d", i)
		}
	}
}

// wsAcceptKey computes the RFC 6455 Sec-WebSocket-Accept value.
func wsAcceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}
