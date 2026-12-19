package tracer

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/mapper"
)

// fakeUpstream accepts one connection and reports the target the proxy
// asked for (host written by the fake dialer below).
type fakeUpstream struct {
	ln     net.Listener
	gotURL chan string
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{ln: ln, gotURL: make(chan string, 1)}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// The fake dialer writes "host:port" first, then echoes.
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		c.Write([]byte("OK"))
		select {
		case f.gotURL <- string(buf[:n]):
		default:
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

// fakeDialer always connects to the fake upstream and reports the target
// it was asked for, standing in for a real proxy protocol.
type fakeDialer struct {
	upstream string
	got      chan string
}

func (d *fakeDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", d.upstream)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "%s:%d\n", host, port); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// childMain is a tiny Go program run as the traced child: it connects to
// 203.0.113.7:9999 (TEST-NET-3, unroutable) and prints what the peer sends.
const childSource = `package main

import (
	"fmt"
	"net"
	"os"
)

func main() {
	c, err := net.Dial("tcp", "203.0.113.7:9999")
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer c.Close()
	buf := make([]byte, 16)
	n, _ := c.Read(buf)
	fmt.Printf("child read: %s\n", string(buf[:n]))
}
`

// buildChild compiles the helper child binary into a temp dir.
func buildChild(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "child.go")
	if err := os.WriteFile(src, []byte(childSource), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "child")
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build child: %v\n%s", err, out)
	}
	return bin
}

// TestTracerRewritesConnect is the end-to-end integration test: the child
// dials an unroutable test address, the tracer rewrites it to the relay,
// the relay dials through the fake proxy dialer, and the child receives
// the echo of the proxied connection.
func TestTracerRewritesConnect(t *testing.T) {
	if os.Geteuid() != 0 && !canPtrace() {
		t.Skip("ptrace not available in this environment")
	}
	up := newFakeUpstream(t)
	got := make(chan string, 1)
	fd := &fakeDialer{upstream: up.ln.Addr().String(), got: got}

	bin := buildChild(t)
	cmd := Command(bin)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tr := New(cmd, Options{Dialer: fd, Log: log})
	done := make(chan error, 1)
	go func() { done <- tr.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tracer run: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("tracer did not finish")
	}
	select {
	case target := <-up.gotURL:
		if want := "203.0.113.7:9999\n"; target != want {
			t.Errorf("proxy saw %q, want %q", target, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake upstream never saw the proxied dial")
	}
}

// TestTracerBypass verifies the bypass hook leaves matching targets alone.
func TestTracerBypass(t *testing.T) {
	// 127.0.0.1 is bypassed by default in the real wiring; here a bypass
	// hook that bypasses everything must leave the child unable to connect
	// to the unroutable address (proving nothing was rewritten).
	bin := buildChild(t)
	cmd := Command(bin)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tr := New(cmd, Options{
		Dialer: &fakeDialer{upstream: "127.0.0.1:1", got: make(chan string, 1)},
		Log:    log,
		Bypass: func(host string, port uint16) bool { return true },
	})
	done := make(chan error, 1)
	go func() { done <- tr.Run() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("child should have failed to connect to TEST-NET-3")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("tracer did not finish")
	}
}

// canPtrace reports whether a child can be traced at all.
func canPtrace() bool {
	cmd := exec.Command("true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return false
	}
	// If TRACEME worked the child is stopped at execve; wait for it.
	_, err := cmd.Process.Wait()
	if err != nil {
		return false
	}
	return true
}

// mapperRoundTrip guards the mapper contract independently.
func TestMapperRoundTrip(t *testing.T) {
	m := mapper.New()
	m.Put(4242, mapper.Target{Host: "example.com", Port: 443})
	got, ok := m.Get(4242)
	if !ok || got.Host != "example.com" || got.Port != 443 {
		t.Fatalf("mapper round trip failed: %+v ok=%v", got, ok)
	}
	m.Delete(4242)
	if _, ok := m.Get(4242); ok {
		t.Fatal("delete did not remove the mapping")
	}
}
