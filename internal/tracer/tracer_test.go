//go:build linux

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
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/mapper"
)

// fakeUpstream accepts one connection, reads the "host:port" line the fake
// dialer writes, and echoes OK back through it.
func newFakeUpstream(t *testing.T) (addr string, saw chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	saw = make(chan string, 4)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 128)
				n, _ := c.Read(buf)
				c.Write([]byte("OK"))
				select {
				case saw <- strings.TrimSpace(string(buf[:n])):
				default:
				}
			}(c)
		}
	}()
	return ln.Addr().String(), saw
}

// fakeDialer stands in for a real proxy protocol: connect to upstream and
// report the requested target first.
type fakeDialer struct{ upstream string }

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
// A short dial timeout keeps the bypass case from hanging on SYN retries.
const childSource = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.Dial("tcp", "203.0.113.7:9999")
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer c.Close()
	buf := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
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

// capturedOutput is a synchronized stdout/stderr sink for traced children.
// The tracer reaps the child with Wait4 itself, so exec.Cmd's internal
// copy goroutines are only joined by cmd.Wait(); until that happens the
// builder is still being written to (a data race under -race). wait()
// closes the pipe and joins the copiers.
type capturedOutput struct {
	cmd  *exec.Cmd
	b    strings.Builder
	mu   sync.Mutex
	done chan struct{}
}

func newCapturedOutput(cmd *exec.Cmd) *capturedOutput {
	co := &capturedOutput{cmd: cmd, done: make(chan struct{})}
	w := &syncWriter{co: co}
	cmd.Stdout = w
	cmd.Stderr = w
	return co
}

// syncWriter serializes writes into the builder.
type syncWriter struct{ co *capturedOutput }

func (w *syncWriter) Write(p []byte) (int, error) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	return w.co.b.Write(p)
}

// wait joins exec's copy goroutines (safe after the child exited: the
// pipes hit EOF and the copiers return) and returns the captured text.
func (co *capturedOutput) wait() string {
	co.cmd.Wait() // joins the copy goroutines; exit status already reaped
	close(co.done)
	co.mu.Lock()
	defer co.mu.Unlock()
	return co.b.String()
}

// String returns the text captured so far.
func (co *capturedOutput) String() string {
	co.mu.Lock()
	defer co.mu.Unlock()
	return co.b.String()
}

// TestTracerRewritesConnect is the end-to-end integration test: the child
// dials an unroutable test address, the tracer rewrites it to the relay,
// the relay dials through the fake proxy dialer, and the child receives
// the echo of the proxied connection.
func TestTracerRewritesConnect(t *testing.T) {
	upAddr, saw := newFakeUpstream(t)
	bin := buildChild(t)

	cmd := Command(bin)
	out := newCapturedOutput(cmd)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tr := New(cmd, Options{Dialer: &fakeDialer{upstream: upAddr}, Log: log})
	done := make(chan error, 1)
	go func() { done <- tr.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tracer run: %v (child output: %s)", err, out.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatal("tracer did not finish")
	}
	if !strings.Contains(out.String(), "child read: OK") {
		t.Errorf("child did not receive the proxied echo; output: %q", out.String())
	}
	select {
	case target := <-saw:
		if target != "203.0.113.7:9999" {
			t.Errorf("proxy saw %q, want 203.0.113.7:9999", target)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake upstream never saw the proxied dial")
	}
}

// TestTracerBypass verifies the bypass hook leaves matching targets alone:
// nothing is rewritten, so the child cannot connect to TEST-NET-3.
func TestTracerBypass(t *testing.T) {
	bin := buildChild(t)
	cmd := Command(bin)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tr := New(cmd, Options{
		Dialer: &fakeDialer{upstream: "127.0.0.1:1"},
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
	case <-time.After(60 * time.Second):
		t.Fatal("tracer did not finish")
	}
}

// TestMapperRoundTrip guards the mapper contract independently.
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

// canPtrace reports whether a child can be traced at all in this sandbox.
func canPtrace() bool {
	cmd := exec.Command("true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return false
	}
	_, err := cmd.Process.Wait()
	return err == nil
}

// fakeUDPUpstream marks one proxied datagram and echoes it back.
type fakeUDPDialer struct{ saw chan string }

func (d *fakeUDPDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	return d.dialUDP(host, port)
}

func (d *fakeUDPDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return d.dialUDP(host, port)
}

func (d *fakeUDPDialer) dialUDP(host string, port uint16) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		buf := make([]byte, 2048)
		n, _ := c2.Read(buf)
		select {
		case d.saw <- fmt.Sprintf("%s:%d", host, port):
		default:
		}
		c2.Write([]byte("UDP-OK:" + string(buf[:n])))
	}()
	return c1, nil
}

// udpChildSource dials a UDP socket to TEST-NET-3 (rewritten by the tracer)
// and prints what comes back.
const udpChildSource = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 9999})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte("query-payload")); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	buf := make([]byte, 512)
	n, _ := c.Read(buf)
	fmt.Printf("child udp read: %s\n", string(buf[:n]))
}
`

func buildChildSource(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	f := filepath.Join(dir, "child.go")
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "child")
	out, err := exec.Command("go", "build", "-o", bin, f).CombinedOutput()
	if err != nil {
		t.Fatalf("build child: %v\n%s", err, out)
	}
	return bin
}

// TestTracerRewritesUDP is the end-to-end UDP test: the child's connected
// UDP socket is rewritten at connect(), datagrams flow through the relay's
// UDP socket and the proxied UDP path, and the reply comes back.
func TestTracerRewritesUDP(t *testing.T) {
	if !canPtrace() {
		t.Skip("ptrace unavailable")
	}
	bin := buildChildSource(t, udpChildSource)
	saw := make(chan string, 4)
	cmd := Command(bin)
	out := newCapturedOutput(cmd)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tr := New(cmd, Options{Dialer: &fakeUDPDialer{saw: saw}, Log: log})
	done := make(chan error, 1)
	go func() { done <- tr.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tracer run: %v (child output: %s)", err, out.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatal("tracer did not finish")
	}
	final := out.wait()
	if !strings.Contains(final, "child udp read: UDP-OK:query-payload") {
		t.Errorf("child did not receive the proxied UDP reply; output: %q", final)
	}
	select {
	case target := <-saw:
		if target != "203.0.113.7:9999" {
			t.Errorf("proxy saw %q, want 203.0.113.7:9999", target)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake UDP upstream never saw the datagram")
	}
}
