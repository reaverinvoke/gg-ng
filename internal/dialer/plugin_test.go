package dialer

// SIP003 plugin test: builds a tiny plugin binary (socks5-to-TCP pipe
// honoring the SS_* env contract) and drives the ss dialer through it.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

const pluginSource = `package main

import (
	"encoding/binary"
	"io"
	"net"
	"os"
)

func main() {
	lhost := os.Getenv("SS_LOCAL_HOST")
	lport := os.Getenv("SS_LOCAL_PORT")
	rhost := os.Getenv("SS_REMOTE_HOST")
	rport := os.Getenv("SS_REMOTE_PORT")
	ln, err := net.Listen("tcp", lhost+":"+lport)
	if err != nil {
		os.Exit(2)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go pipe(c, rhost+":"+rport)
	}
}

// pipe serves the minimal SOCKS5 CONNECT handshake, then pipes to remote.
func pipe(c net.Conn, remote string) {
	defer c.Close()
	head := make([]byte, 2)
	io.ReadFull(c, head)
	methods := make([]byte, int(head[1]))
	io.ReadFull(c, methods)
	c.Write([]byte{0x05, 0x00}) // no auth
	ver := make([]byte, 4)
	io.ReadFull(c, ver)
	if ver[3] == 0x01 { // IPv4 addr
		io.ReadFull(c, make([]byte, 6))
	} else if ver[3] == 0x03 { // domain
		ln := make([]byte, 1)
		io.ReadFull(c, ln)
		io.ReadFull(c, make([]byte, int(ln[0])+2))
	}
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	r, err := net.Dial("tcp", remote)
	if err != nil {
		return
	}
	defer r.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(r, c); done <- struct{}{} }()
	go func() { io.Copy(c, r); done <- struct{}{} }()
	<-done
	_ = binary.BigEndian
}
`

func buildTestPlugin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "plugin.go")
	if err := os.WriteFile(src, []byte(pluginSource), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "test-plugin")
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build plugin: %v\n%s", err, out)
	}
	// Make it discoverable via PATH for this test.
	dir2 := t.TempDir()
	link := filepath.Join(dir2, "test-plugin")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	return dir2
}

func TestSIP003Plugin(t *testing.T) {
	path := buildTestPlugin(t)
	t.Setenv("PATH", path+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() { _ = exec.Command("pkill", "-f", "test-plugin").Run() })

	// The "SS server": plain TCP echo (the plugin connects here).
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			// Speak the SS AEAD protocol: read salt + addr block, then
			// answer with our own salt and one echo block.
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				method, password := "aes-128-gcm", "plugin-test-password"
				key := evpBytesToKey([]byte(password), ssKeyLen(method))
				salt := make([]byte, ssSaltLen(method))
				if _, err := io.ReadFull(c, salt); err != nil {
					return
				}
				aead, _ := newAEAD(method, hkdfSHA1(key, salt, ssKeyLen(method)))
				head := make([]byte, 2+aead.Overhead())
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				lp, err := aead.Open(nil, aeadNonce(0), head, nil)
				if err != nil {
					return
				}
				block := make([]byte, int(binary.BigEndian.Uint16(lp))+aead.Overhead())
				if _, err := io.ReadFull(c, block); err != nil {
					return
				}
				if _, err := aead.Open(nil, aeadNonce(1), block, nil); err != nil {
					return
				}
				salt2 := make([]byte, ssSaltLen(method))
				rand.Read(salt2)
				aead2, _ := newAEAD(method, hkdfSHA1(key, salt2, ssKeyLen(method)))
				c.Write(salt2)
				enc := aead2.Seal(nil, aeadNonce(0), []byte{0, byte(len(echoPayload))}, nil)
				c.Write(enc)
				c.Write(aead2.Seal(nil, aeadNonce(1), []byte(echoPayload), nil))
			}(c)
		}
	}()

	host, ps, _ := net.SplitHostPort(srv.Addr().String())
	var port uint16
	fmtSscan(ps, &port)
	node := &link.Node{
		Protocol: link.Shadowsocks,
		Host:     host, Port: port,
		User:     "aes-128-gcm",
		Password: "plugin-test-password",
		Plugin:   "test-plugin;obfs=http;obfs-host=example.com",
	}
	d, err := New(node)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "example.org", 80)
	if err != nil {
		t.Fatalf("DialContext via plugin: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ignored")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := io.ReadFull(conn, buf[:len(echoPayload)])
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != echoPayload {
		t.Errorf("got %q", buf[:n])
	}
}
