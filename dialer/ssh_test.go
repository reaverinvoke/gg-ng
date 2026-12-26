package dialer

// In-process SSH server (x/crypto/ssh, server role): password auth,
// direct-tcpip echo. Exercises the real wire handshake of sshDialer
// without needing an sshd binary, plus the payload-injection combo.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/link"
	"golang.org/x/crypto/ssh"
)

// startSSHServer accepts one session at a time; handler echoes data and
// reports the requested target through the returned channel.
func startSSHServer(t *testing.T, password string, onTarget func(host string, port uint32)) net.Listener {
	t.Helper()
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == password {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("auth rejected")
		},
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil // key auth test path
		},
	}
	signer, err := ssh.ParsePrivateKey([]byte(testHostKeyPEM))
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sconn, chans, reqs, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "direct-tcpip" {
						newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var payload struct {
						DestAddr string
						DestPort uint32
						OrigAddr string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(newCh.ExtraData(), &payload); err != nil {
						newCh.Reject(ssh.ConnectionFailed, "bad payload")
						continue
					}
					onTarget(payload.DestAddr, payload.DestPort)
					ch, reqs2, err := newCh.Accept()
					if err != nil {
						continue
					}
					go ssh.DiscardRequests(reqs2)
					go func() {
						buf := make([]byte, 4096)
						for {
							n, err := ch.Read(buf)
							if n > 0 {
								if _, werr := ch.Write(buf[:n]); werr != nil {
									return
								}
							}
							if err != nil {
								ch.Close()
								return
							}
						}
					}()
				}
			}(conn)
		}
	}()
	return ln
}

func TestSSHDialerPasswordEcho(t *testing.T) {
	var gotTarget string
	var gotPort uint32
	ln := startSSHServer(t, "s3cret", func(host string, port uint32) {
		gotTarget, gotPort = host, port
	})
	defer ln.Close()

	n, err := link.Parse("ssh://tunnel-user:s3cret@" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "echo.internal", 8443)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if gotTarget != "echo.internal" || gotPort != 8443 {
		t.Errorf("server saw target %s:%d, want echo.internal:8443", gotTarget, gotPort)
	}
	if _, err := conn.Write([]byte("hola túnel")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hola túnel"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(buf); err != nil || string(buf) != "hola túnel" {
		t.Fatalf("echo mismatch: %q err=%v", buf, err)
	}
}

func TestSSHDialerBadPassword(t *testing.T) {
	ln := startSSHServer(t, "s3cret", func(string, uint32) {})
	defer ln.Close()
	n, _ := link.Parse("ssh://user:WRONG@" + ln.Addr().String())
	d, _ := New(n)
	if _, err := d.DialContext(context.Background(), "tcp", "h", 80); err == nil {
		t.Fatal("expected auth failure")
	}
}

func TestSSHDialerKeyAuth(t *testing.T) {
	ln := startSSHServer(t, "ignored", func(string, uint32) {}) // password auth; key must win
	defer ln.Close()
	keyB64 := base64.StdEncoding.EncodeToString([]byte(testClientKeyPEM))
	n, err := link.Parse("ssh://keyuser@" + ln.Addr().String() + "?key=" + keyB64)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "h", 80)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// TestSSHDialerThroughPayload exercises the full chain: payload injection
// to a fake injector, then SSH handshake on the same stream.
func TestSSHDialerThroughPayload(t *testing.T) {
	injLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer injLn.Close()
	go func() {
		c, err := injLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		if !strings.Contains(string(buf[:n]), "GET /inject HTTP/1.1") {
			t.Errorf("injector saw %q", buf[:n])
			return
		}
		c.Write([]byte("HTTP/1.1 200 Tunnel\r\n\r\nok")) //nolint:errcheck
		// From here on this conn IS the SSH transport.
		sconn, chans, reqs, err := sshHandshake(c)
		if err != nil {
			return
		}
		defer sconn.Close()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			ch, reqs2, err := newCh.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(reqs2)
			go echoChannel(ch)
		}
	}()

	node := "ssh://u:pw123@" + injLn.Addr().String() + "?payload=" +
		base64.StdEncoding.EncodeToString([]byte("GET /inject HTTP/1.1\r\nHost: injector\r\n\r\n")) +
		"&wait=ok"
	n, err := link.Parse(node)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "inner", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("echo through payload+ssh: %q err=%v", buf, err)
	}
}

func echoChannel(ch ssh.Channel) {
	buf := make([]byte, 4096)
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			if _, werr := ch.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			ch.Close()
			return
		}
	}
}

// sshHandshake runs the server side of the SSH handshake on a raw conn
// (payload already sent by the client).
func sshHandshake(conn net.Conn) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw123" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("no")
		},
	}
	signer, err := ssh.ParsePrivateKey([]byte(testHostKeyPEM))
	if err != nil {
		return nil, nil, nil, err
	}
	config.AddHostKey(signer)
	return ssh.NewServerConn(conn, config)
}

// Test keys, generated once per test run (ssh.MarshalPrivateKey).
var testHostKeyPEM, testClientKeyPEM string

func init() {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	if blk, err := ssh.MarshalPrivateKey(hostPriv, "test host key"); err == nil {
		testHostKeyPEM = string(pem.EncodeToMemory(blk))
	}
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	if blk, err := ssh.MarshalPrivateKey(cliPriv, "test client key"); err == nil {
		testClientKeyPEM = string(pem.EncodeToMemory(blk))
	}
}
