//go:build linux

// End-to-end test: a local SOCKS5 proxy + a TCP echo server; the child
// (curl-less: a tiny Go client compiled on the fly would be heavy, so we
// use bash /dev/tcp) must reach the echo server THROUGH the proxy.
package redirect

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/dialer"
	"github.com/gg-ng/gg-ng/internal/link"
)

// tinySOCKS5 is a minimal SOCKS5 server: no-auth CONNECT to any address.
func tinySOCKS5(t *testing.T, reached chan<- string) net.Listener {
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
			go func(c net.Conn) {
				defer c.Close()
				// greeting: VER, NMETHODS, METHODS...
				gh := make([]byte, 2)
				if _, err := io.ReadFull(c, gh); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, gh[1])); err != nil {
					return
				}
				c.Write([]byte{0x05, 0x00})
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if hdr[1] != 0x01 { // CONNECT only
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					b := make([]byte, 4)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					b := make([]byte, l[0])
					io.ReadFull(c, b)
					host = string(b)
				case 0x04:
					b := make([]byte, 16)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				}
				p := make([]byte, 2)
				io.ReadFull(c, p)
				port := uint16(p[0])<<8 | uint16(p[1])
				reached <- fmt.Sprintf("%s:%d", host, port)
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				// splice so the child sees the echo server's replies
				target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
				if err != nil {
					return
				}
				defer target.Close()
				go io.Copy(c, target)
				io.Copy(target, c)
			}(c)
		}
	}()
	return ln
}

func TestWrapLinuxEndToEndThroughProxy(t *testing.T) {
	if os.Geteuid() != 0 && !canPtraceChildren() {
		t.Skip("ptrace of children not permitted (restrictive ptrace_scope)")
	}

	// 1. echo server on a non-loopback... loopback is bypassed by default,
	// so run the "remote" server on 127.0.0.1 BUT disable the default
	// bypass by supplying a Bypass func that only excludes the proxy and
	// the echo server itself would be proxied. Simpler: bypass nothing
	// except the proxy address.
	reached := make(chan string, 8)
	socksLn := tinySOCKS5(t, reached)
	defer socksLn.Close()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()

	node, err := link.Parse("socks5://" + socksLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d, err := dialer.New(node)
	if err != nil {
		t.Fatal(err)
	}

	echoAddr := echoLn.Addr().(*net.TCPAddr)
	bash := exec.Command("bash", "-c",
		fmt.Sprintf("printf hello | timeout 5 /dev/tcp/%s/%d", "127.0.0.1", echoAddr.Port))
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	_ = bash

	// Only the proxy's own address bypasses; everything else is proxied.
	bypass := func(host string, port uint16) bool {
		return host == "127.0.0.1" && int(port) == socksLn.Addr().(*net.TCPAddr).Port
	}

	// head -c 5 exits after the echo returns, so the child terminates on
	// its own and Wrap can return.
	err = Wrap(CommandSpec{
		Path: "bash",
		Args: []string{"-c", fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d; printf hello >&3; head -c 5 <&3", echoAddr.Port)},
	}, Options{
		Dialer: d,
		Log:    slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Bypass: bypass,
	})
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}

	select {
	case r := <-reached:
		if !strings.HasPrefix(r, fmt.Sprintf("127.0.0.1:%d", echoAddr.Port)) {
			t.Fatalf("proxied to unexpected target: %s", r)
		}
		t.Logf("child traffic went through the SOCKS5 proxy to %s", r)
	case <-time.After(2 * time.Second):
		t.Fatal("no connection reached the SOCKS5 proxy: traffic was not redirected")
	}
}

// canPtraceChildren checks /proc/sys/kernel/yama/ptrace_scope quickly.
func canPtraceChildren() bool {
	b, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil {
		return true // no Yama: classic ptrace rules
	}
	return strings.TrimSpace(string(b)) == "0"
}
