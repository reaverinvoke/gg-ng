package dialer

// SIP003 plugin support: launch the plugin binary once per dialer, let it
// expose a SOCKS5 server on a local port, and route the Shadowsocks stream
// through it. The plugin receives the remote endpoint via the SS_* env
// variables specified by SIP003, and its options as --key value flags.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// pluginRunner owns one plugin process and hands out connections to its
// local SOCKS5 listener. The process is started lazily on first use and
// killed when Close is called (or the dialer is garbage).
type pluginRunner struct {
	node    *link.Node
	mu      sync.Mutex
	cmd     *exec.Cmd
	local   string // 127.0.0.1:port the plugin listens on
	started bool
	err     error
}

// newPluginRunner returns nil when the node has no plugin (nil-safe).
func newPluginRunner(n *link.Node) *pluginRunner {
	if n == nil || n.Plugin == "" {
		return nil
	}
	return &pluginRunner{node: n}
}

// parsePlugin splits "name;key=value;key=value" into the binary name and
// the option list (SIP003 plugin format).
func parsePlugin(spec string) (name string, opts [][2]string, err error) {
	parts := strings.Split(spec, ";")
	if len(parts) == 0 || parts[0] == "" {
		return "", nil, errors.New("plugin: empty specification")
	}
	name = parts[0]
	for _, kv := range parts[1:] {
		if kv == "" {
			continue
		}
		k, v, found := strings.Cut(kv, "=")
		if !found {
			return "", nil, fmt.Errorf("plugin: option %q missing '='", kv)
		}
		opts = append(opts, [2]string{k, v})
	}
	return name, opts, nil
}

// ensureStarted launches the plugin once and waits for its listener.
func (p *pluginRunner) ensureStarted() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return p.err
	}
	p.started = true
	p.err = p.start()
	return p.err
}

func (p *pluginRunner) start() error {
	name, opts, err := parsePlugin(p.node.Plugin)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("plugin %q not found in PATH: %w", name, err)
	}
	// Pick a free local port for the plugin's SOCKS5 listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	localAddr := probe.Addr().String()
	probe.Close()

	host, portStr, _ := net.SplitHostPort(p.node.HostPort())
	remotePort, _ := strconv.Atoi(portStr)
	localHost, localPortStr, _ := net.SplitHostPort(localAddr)
	localPort, _ := strconv.Atoi(localPortStr)

	cmd := exec.Command(bin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // die with gg-ng
	cmd.Env = append(os.Environ(),
		"SS_REMOTE_HOST="+host,
		"SS_REMOTE_PORT="+strconv.Itoa(remotePort),
		"SS_LOCAL_HOST="+localHost,
		"SS_LOCAL_PORT="+strconv.Itoa(localPort),
		"SS_PLUGIN_OPTIONS="+strings.Join(opts2strs(opts), ","),
	)
	// SIP003 convention: options become --key value flags.
	var args []string
	for _, kv := range opts {
		args = append(args, "--"+strings.ReplaceAll(kv[0], "_", "-"), kv[1])
	}
	cmd.Args = append([]string{bin}, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("plugin start: %w", err)
	}
	p.cmd = cmd
	p.local = localAddr

	// Wait (briefly) for the plugin's SOCKS5 listener to accept.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", localAddr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.stop()
	return fmt.Errorf("plugin %q did not open %s in time", name, localAddr)
}

// opts2strs renders options for the SS_PLUGIN_OPTIONS env variable.
func opts2strs(opts [][2]string) []string {
	out := make([]string, 0, len(opts))
	for _, kv := range opts {
		out = append(out, kv[0]+"="+kv[1])
	}
	return out
}

// dial returns a connection to the plugin's local SOCKS5 endpoint, having
// completed the full SOCKS5 CONNECT (the plugin relays to the SS server;
// the target inside the CONNECT request is ignored by SIP003 plugins).
func (p *pluginRunner) dial(ctx context.Context) (net.Conn, error) {
	if err := p.ensureStarted(); err != nil {
		return nil, err
	}
	lh, lpStr, _ := net.SplitHostPort(p.local)
	var lp uint16
	fmt.Sscanf(lpStr, "%d", &lp)
	local := &link.Node{Protocol: link.SOCKS5, Host: lh, Port: lp}
	conn, err := (&socks5Dialer{node: local}).DialContext(ctx, "tcp", "127.0.0.1", 1)
	if err != nil {
		return nil, fmt.Errorf("plugin socks5: %w", err)
	}
	return conn, nil
}

// stop terminates the plugin process.
func (p *pluginRunner) stop() {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		p.cmd = nil
	}
}

// pluginConn wraps the tunnel so closing it also releases the runner
// reference (the process itself is shared across connections and stopped
// when the dialer is discarded).
type pluginConn struct {
	net.Conn
	runner *pluginRunner
}

// dialBase is the shared base-connection factory for the SS dialers: with a
// plugin it connects to the plugin's local SOCKS5; without, straight TCP.
func dialBase(ctx context.Context, n *link.Node, runner *pluginRunner) (net.Conn, error) {
	if runner != nil {
		return runner.dial(ctx)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", n.HostPort())
}
