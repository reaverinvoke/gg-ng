// HTTP payload injection, the transport HTTP Injector and HTTP Custom use:
// a raw HTTP request template goes out on the established connection
// BEFORE the proxy protocol speaks; the injection point (a CDN edge, a
// reverse proxy, an operator gateway) tunnels whatever follows.
//
// Supported placeholders:
//
//	[crlf] [cr] [lf] [lfcr] [tab]  line breaks
//	[method] [protocol]            request line pieces (GET, HTTP/1.1)
//	[host] [port] [ua]             target host/port, user agent
//	[user] [pass] [auth]           node credentials, Basic auth header value
//	[rand] [rand=N]                random alphanumerics (default 16)
//	[split] [delay=ms]             split the payload here, pause ms
//
// After the payload, the tunnel opens when the configured substring
// (`wait=`) appears in the response, or immediately otherwise. Bytes read
// while waiting are pushed back to the protocol layer, never dropped.
package transport

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gg-ng/gg-ng/link"
)

const payloadUA = "Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36"

// payloadPart is one contiguous write with an optional pause after it.
type payloadPart struct {
	data    []byte
	delayMS int
}

// expandPayload substitutes placeholders and splits on [split] markers.
func expandPayload(tpl, host string, port uint16, user, pass string) []payloadPart {
	if !strings.Contains(tpl, "[split]") {
		return []payloadPart{{data: []byte(substitute(tpl, host, port, user, pass))}}
	}
	var parts []payloadPart
	delay := 0
	var cur strings.Builder
	flush := func() {
		s := substitute(cur.String(), host, port, user, pass)
		parts = append(parts, payloadPart{data: []byte(s), delayMS: delay})
		delay = 0
		cur.Reset()
	}
	for rest := tpl; rest != ""; {
		i := strings.Index(rest, "[split]")
		if i < 0 {
			cur.WriteString(rest)
			break
		}
		cur.WriteString(rest[:i])
		rest = rest[i+len("[split]"):]
		// Optional [delay=ms] right after the split.
		if strings.HasPrefix(rest, "[delay=") {
			if j := strings.Index(rest, "]"); j > 0 {
				if ms, err := strconv.Atoi(rest[len("[delay="):j]); err == nil {
					delay = ms
				}
				rest = rest[j+1:]
			}
		}
		flush()
	}
	flush()
	return parts
}

// substitute replaces the placeholders in one payload fragment.
func substitute(s, host string, port uint16, user, pass string) string {
	auth := ""
	if user != "" || pass != "" {
		auth = base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	}
	rep := strings.NewReplacer(
		"[crlf]", "\r\n",
		"[cr]", "\r",
		"[lf]", "\n",
		"[lfcr]", "\n\r",
		"[tab]", "\t",
		"[method]", "GET",
		"[protocol]", "HTTP/1.1",
		"[host]", host,
		"[port]", strconv.Itoa(int(port)),
		"[ua]", payloadUA,
		"[user]", user,
		"[pass]", pass,
		"[auth]", auth,
	)
	s = rep.Replace(s)
	// [rand] / [rand=N] — random alphanumerics; handle after the fixed set
	// so a [rand=...] inside another placeholder can't be double-expanded.
	for {
		i := strings.Index(s, "[rand")
		if i < 0 {
			break
		}
		n := 16
		rest := s[i:]
		if strings.HasPrefix(rest, "[rand=") {
			if j := strings.Index(rest, "]"); j > 0 {
				if v, err := strconv.Atoi(rest[len("[rand="):j]); err == nil && v > 0 && v <= 4096 {
					n = v
				}
				rest = rest[j+1:]
			}
		} else if strings.HasPrefix(rest, "[rand]") {
			rest = rest[len("[rand]"):]
		} else {
			break // [random... something else: stop to avoid loops
		}
		s = s[:i] + randAlnum(n) + rest
	}
	return s
}

// randAlnum returns n random lowercase alphanumerics.
func randAlnum(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range out {
		k, _ := rand.Int(rand.Reader, max)
		out[i] = alphabet[k.Int64()]
	}
	return string(out)
}

// pushbackConn serves bytes already read from the tunnel (the injection
// server's response) before touching the underlying connection.
type pushbackConn struct {
	net.Conn
	pre []byte
	off int
}

func (c *pushbackConn) Read(p []byte) (int, error) {
	if c.off < len(c.pre) {
		n := copy(p, c.pre[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}

// payloadDial sends the configured payload over conn and re-arms the
// connection for the proxy protocol.
func payloadDial(ctx context.Context, conn net.Conn, n *link.Node) (net.Conn, error) {
	parts := expandPayload(n.Payload, n.Host, n.Port, n.User, n.Password)
	for i, part := range parts {
		if _, err := conn.Write(part.data); err != nil {
			return nil, fmt.Errorf("payload part %d: %w", i+1, err)
		}
		d := part.delayMS
		if n.DelayMS > 0 {
			d += n.DelayMS
		}
		if d > 0 {
			select {
			case <-time.After(time.Duration(d) * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if n.Wait == "" {
		return conn, nil
	}
	// Wait for the injection server's confirmation substring.
	deadline := 15 * time.Second
	if d, ok := ctx.Deadline(); ok {
		if dl := time.Until(d); dl < deadline {
			deadline = dl
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(deadline))
	defer conn.SetReadDeadline(time.Time{})
	var seen []byte
	buf := make([]byte, 4096)
	r := bufio.NewReader(conn)
	for {
		m, err := r.Read(buf)
		if m > 0 {
			seen = append(seen, buf[:m]...)
			if len(seen) > 1<<20 {
				return nil, fmt.Errorf("payload: response exceeded 1 MiB without %q", n.Wait)
			}
			if strings.Contains(string(seen), n.Wait) {
				pc := &pushbackConn{Conn: conn, pre: seen}
				return pc, nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("payload: waiting for %q: %w", n.Wait, err)
		}
	}
}
