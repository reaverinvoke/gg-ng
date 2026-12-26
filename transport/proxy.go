// Front HTTP CONNECT proxy: any gg-ng protocol can first tunnel through an
// HTTP proxy (HTTP Custom's "SSH via proxy" mode). The chain order is
// fixed: CONNECT proxy → TLS → payload → protocol.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/gg-ng/gg-ng/link"
)

// proxyConnect dials the node through its configured front proxy with a
// CONNECT request to node host:port.
func proxyConnect(ctx context.Context, n *link.Node) (net.Conn, error) {
	pu, err := url.Parse(n.ProxyURL)
	if err != nil || pu.Host == "" {
		return nil, fmt.Errorf("proxy param: bad URL %q", n.ProxyURL)
	}
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, fmt.Errorf("front proxy %s: %w", pu.Host, err)
	}
	switch strings.ToLower(pu.Scheme) {
	case "https":
		tc := tls.Client(conn, &tls.Config{
			ServerName:         pu.Hostname(),
			InsecureSkipVerify: n.AllowInsecure, //nolint:gosec // explicit user opt-in
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("front proxy TLS: %w", err)
		}
		conn = tc
	case "http", "":
	default:
		conn.Close()
		return nil, fmt.Errorf("proxy param: unsupported scheme %q", pu.Scheme)
	}
	target := n.HostPort()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if pu.User != nil {
		pass, _ := pu.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pass))
		req += "Proxy-Authorization: Basic " + auth + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("front proxy CONNECT: %w", err)
	}
	resp, err := readUntilCRLFCRLF(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("front proxy response: %w", err)
	}
	status := resp
	if i := strings.IndexByte(status, '\n'); i >= 0 {
		status = status[:i]
	}
	if !strings.Contains(status, " 200") {
		conn.Close()
		return nil, fmt.Errorf("front proxy refused: %s", strings.TrimSpace(status))
	}
	return conn, nil
}

// readUntilCRLFCRLF reads one HTTP response head.
func readUntilCRLFCRLF(conn net.Conn) (string, error) {
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return line, err
		}
		if l == "\r\n" || l == "\n" {
			return line, nil
		}
		line += l
		if len(line) > 1<<16 {
			return line, fmt.Errorf("proxy response head too large")
		}
	}
}
