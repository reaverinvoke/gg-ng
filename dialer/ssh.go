// SSH tunneling client — the core of the HTTP Custom formats: the proxy
// protocol is SSH's direct-tcpip channel (what ssh -L dynamic / SOCKS
// exposes), authenticated by password or private key, optionally wrapped
// in the front transports (CONNECT proxy, TLS/SNI, payload injection).
//
// Implemented with golang.org/x/crypto/ssh (the reference SSH wire
// library); host keys are accepted by default the way tunneling apps do,
// matching the operator-owns-the-config model.
package dialer

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/link"
	"github.com/gg-ng/gg-ng/transport"
	"golang.org/x/crypto/ssh"
)

// sshDialer holds one multiplexed SSH client per node; direct-tcpip
// channels are opened per destination.
type sshDialer struct {
	node *link.Node

	mu     sync.Mutex
	client *ssh.Client
}

// newSSHDialer validates the node; the SSH connection itself is lazy.
func newSSHDialer(n *link.Node) (Dialer, error) {
	if n.User == "" && n.Key == "" {
		return nil, errors.New("ssh: missing user or key")
	}
	return &sshDialer{node: n}, nil
}

// sshAuthMethods builds the auth list: private key(s) first, then password.
func sshAuthMethods(n *link.Node) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if n.Key != "" {
		signer, err := sshKeySigner(n.Key, n.KeyPass)
		if err != nil {
			return nil, fmt.Errorf("ssh key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if n.Password != "" {
		methods = append(methods,
			ssh.Password(n.Password),
			ssh.KeyboardInteractive(func(name, instruction string, questions []string, echants []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = n.Password
				}
				return answers, nil
			}),
		)
	}
	if len(methods) == 0 {
		return nil, errors.New("ssh: no credentials (need user:pass or key=)")
	}
	return methods, nil
}

// sshKeySigner parses the node's key: inline PEM/base64 or a file path.
func sshKeySigner(key, passphrase string) (ssh.Signer, error) {
	raw := key
	if !strings.Contains(key, "-----BEGIN") {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key)); err == nil &&
			strings.Contains(string(dec), "-----BEGIN") {
			raw = string(dec)
		} else if data, err := os.ReadFile(key); err == nil {
			// Treated as a path when it isn't inline PEM or base64.
			raw = string(data)
		}
	}
	if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase([]byte(raw), []byte(passphrase))
	}
	return ssh.ParsePrivateKey([]byte(raw))
}

// getClient returns the shared SSH client, (re)connecting as needed.
func (d *sshDialer) getClient(ctx context.Context) (*ssh.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != nil {
		return d.client, nil
	}
	auth, err := sshAuthMethods(d.node)
	if err != nil {
		return nil, err
	}
	raw, err := transport.Dial(ctx, d.node)
	if err != nil {
		return nil, err
	}
	if d.node.Payload != "" || d.node.Wait != "" {
		// After payload injection the server's HTTP response precedes the
		// SSH banner; skip to it before the handshake.
		raw, err = skipToSSHBanner(raw)
		if err != nil {
			raw.Close()
			return nil, err
		}
	}
	cfg := &ssh.ClientConfig{
		User:            d.node.User,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // tunneling-app convention; the operator owns the config
		Timeout:         15 * time.Second,
	}
	cconn, chans, reqs, err := ssh.NewClientConn(raw, d.node.HostPort(), cfg)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", d.node.HostPort(), err)
	}
	d.client = ssh.NewClient(cconn, chans, reqs)
	// Clear the cached client the moment the transport dies so the next
	// dial reconnects (the channel-open retry below also guards races).
	go func(c *ssh.Client) {
		_ = c.Wait()
		d.mu.Lock()
		if d.client == c {
			d.client = nil
		}
		d.mu.Unlock()
	}(d.client)
	return d.client, nil
}

// DialContext opens a direct-tcpip channel to host:port.
func (d *sshDialer) DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("ssh: unsupported network %q", network)
	}
	client, err := d.getClient(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := client.Dial(network, net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		// The client may have died with the old transport; retry once.
		d.mu.Lock()
		d.client = nil
		d.mu.Unlock()
		if client, err = d.getClient(ctx); err != nil {
			return nil, err
		}
		if conn, err = client.Dial(network, net.JoinHostPort(host, fmt.Sprint(port))); err != nil {
			return nil, fmt.Errorf("ssh channel %s:%d: %w", host, port, err)
		}
	}
	return conn, nil
}

// prefixConn serves buffered bytes before the underlying connection.
type prefixConn struct {
	net.Conn
	pre []byte
	off int
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.off < len(c.pre) {
		n := copy(p, c.pre[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}

// skipToSSHBanner consumes bytes until the server's "SSH-" version string
// appears (HTTP injection responses end there), returning a conn that
// starts at the banner.
func skipToSSHBanner(conn net.Conn) (net.Conn, error) {
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{}) //nolint:errcheck
	var acc []byte
	buf := make([]byte, 1024)
	for {
		if i := bytes.Index(acc, []byte("SSH-")); i >= 0 {
			return &prefixConn{Conn: conn, pre: acc[i:]}, nil
		}
		n, err := conn.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if len(acc) > 1<<20 {
				return nil, errors.New("ssh: no banner within 1 MiB of response")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("ssh: waiting for banner: %w", err)
		}
	}
}

func (d *sshDialer) SupportsUDP() bool { return false }

func (d *sshDialer) DialUDP(host string, port uint16) (net.Conn, error) {
	return nil, errors.New("ssh UDP relay not supported")
}
