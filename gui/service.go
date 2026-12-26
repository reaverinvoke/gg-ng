package main

// GGService is the Wails-bound backend: everything the pywarp-style UI
// needs, implemented on top of the gg-ng library — node management, the
// localproxy relay (local/LAN/system-proxy modes), per-app launching via
// the ptrace tracer, connectivity probing with exit-IP detection, and an
// activity log.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/buildinfo"
	"github.com/gg-ng/gg-ng/config"
	"github.com/gg-ng/gg-ng/dialer"
	headless "github.com/gg-ng/gg-ng/gui/headless"
	"github.com/gg-ng/gg-ng/link"
	"github.com/gg-ng/gg-ng/localproxy"
	"github.com/gg-ng/gg-ng/sub"
	"github.com/gg-ng/gg-ng/tracer"
)

// GGService is registered with Wails; all exported methods become the
// frontend API.
type GGService struct {
	log   *slog.Logger
	ring  *logRing
	store *config.Store

	mu           sync.Mutex
	activeNode   *link.Node
	activeDialer dialer.Dialer
	relay        *relayState
	apps         map[int]*appRun
	nextID       int
}

type relayState struct {
	port        int
	lan         bool
	systemProxy bool
	ln          net.Listener
	srv         *localproxy.Server
	started     time.Time
}

type appRun struct {
	id      int
	command string
	cmd     *exec.Cmd
	tr      *tracer.Tracer
	started time.Time
	exited  bool
	err     string
}

// LogEntry is one activity-log line streamed to the dashboard.
type LogEntry struct {
	Seq  int64  `json:"seq"`
	TS   string `json:"ts"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// logRing keeps the last N activity events for the UI.
type logRing struct {
	mu    sync.Mutex
	seq   int64
	items []LogEntry
}

func (r *logRing) add(kind, text string) LogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	e := LogEntry{Seq: r.seq, TS: time.Now().Format("15:04:05"), Kind: kind, Text: text}
	r.items = append(r.items, e)
	if len(r.items) > 400 {
		r.items = r.items[len(r.items)-400:]
	}
	return e
}

func (r *logRing) since(seq int64) []LogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []LogEntry{}
	for _, e := range r.items {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out
}

// NewService builds the service; config loads lazily so a broken config
// file never blocks startup.
func NewService(log *slog.Logger) *GGService {
	s := &GGService{
		log:    log,
		ring:   &logRing{},
		apps:   map[int]*appRun{},
		nextID: 1,
	}
	store, err := config.NewStore(config.DefaultPath())
	if err == nil {
		s.store = store
	} else {
		log.Warn("config unreadable; GUI keeps settings in memory only", "err", err)
	}
	s.ring.add("sys", "gg-ng "+buildinfo.Version+" listo")
	if n := s.loadActive(); n != nil {
		s.ring.add("sys", "nodo activo restaurado: "+n.Name+" ("+n.HostPort()+")")
	}
	return s
}

func (s *GGService) loadActive() *link.Node {
	raw := s.getString(config.KeyNode)
	if raw == "" {
		return nil
	}
	n, err := link.Parse(raw)
	if err != nil {
		s.ring.add("warn", "nodo guardado no parsea: "+err.Error())
		return nil
	}
	s.mu.Lock()
	s.activeNode, s.activeDialer = n, nil
	s.mu.Unlock()
	return n
}

func (s *GGService) getString(key config.Key) string {
	if s.store == nil {
		return ""
	}
	return s.store.GetString(key)
}

func (s *GGService) setString(key config.Key, value string) {
	if s.store == nil {
		return
	}
	_ = s.store.Set(key, value)
}

// ---- Status & nodes -------------------------------------------------

// Status is the dashboard's single poll target.
func (s *GGService) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := map[string]any{
		"version": buildinfo.Version,
		"apps":    s.listAppsLocked(),
	}
	if s.activeNode != nil {
		st["node"] = map[string]any{
			"name":     s.activeNode.Name,
			"protocol": string(s.activeNode.Protocol),
			"addr":     s.activeNode.HostPort(),
			"link":     s.activeNode.String(),
		}
	}
	if s.relay != nil {
		st["relay"] = map[string]any{
			"port": s.relay.port, "lan": s.relay.lan,
			"systemProxy": s.relay.systemProxy,
			"uptime":      int(time.Since(s.relay.started).Seconds()),
			"conns":       s.relay.srv.Connections(),
		}
	}
	return st
}

// Nodes lists the saved share-links (config-persisted JSON array).
func (s *GGService) Nodes() []map[string]any {
	raw := s.getString(config.Key("gui.nodes"))
	var links []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &links)
	}
	active := s.getString(config.KeyNode)
	out := []map[string]any{}
	seen := map[string]bool{}
	for _, l := range links {
		n, err := link.Parse(l)
		if err != nil {
			continue
		}
		seen[l] = true
		out = append(out, nodeInfo(n, l, l == active))
	}
	if active != "" && !seen[active] {
		if n, err := link.Parse(active); err == nil {
			out = append(out, nodeInfo(n, active, true))
		}
	}
	return out
}

func nodeInfo(n *link.Node, l string, isActive bool) map[string]any {
	return map[string]any{
		"name": n.Name, "protocol": string(n.Protocol),
		"addr": n.HostPort(), "link": l, "active": isActive,
	}
}

// AddNode parses, saves and activates a share-link.
func (s *GGService) AddNode(linkStr string) map[string]any {
	linkStr = strings.TrimSpace(linkStr)
	n, err := link.Parse(linkStr)
	if err != nil {
		s.ring.add("error", "link inválido: "+err.Error())
		return map[string]any{"ok": false, "error": err.Error()}
	}
	raw := s.getString(config.Key("gui.nodes"))
	var links []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &links)
	}
	for _, l := range links {
		if l == linkStr {
			break
		}
	}
	links = append(links, linkStr)
	if b, err := json.Marshal(links); err == nil {
		s.setString(config.Key("gui.nodes"), string(b))
	}
	s.setString(config.KeyNode, linkStr)
	if d, err := dialer.New(n); err == nil {
		s.mu.Lock()
		s.activeNode, s.activeDialer = n, d
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.activeNode, s.activeDialer = n, nil
		s.mu.Unlock()
	}
	s.ring.add("sys", "nodo añadido y activado: "+n.Name+" ("+n.HostPort()+")")
	return map[string]any{"ok": true, "name": n.Name}
}

// SetActive switches the node used by every mode.
func (s *GGService) SetActive(linkStr string) map[string]any {
	n, err := link.Parse(strings.TrimSpace(linkStr))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	d, err := dialer.New(n)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	s.setString(config.KeyNode, strings.TrimSpace(linkStr))
	s.mu.Lock()
	s.activeNode, s.activeDialer = n, d
	s.mu.Unlock()
	s.ring.add("sys", "nodo activo: "+n.Name+" ("+n.HostPort()+")")
	return map[string]any{"ok": true}
}

// RemoveNode deletes a saved link (the active node cannot be removed).
func (s *GGService) RemoveNode(linkStr string) map[string]any {
	raw := s.getString(config.Key("gui.nodes"))
	var links []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &links)
	}
	var out []string
	for _, l := range links {
		if l != linkStr {
			out = append(out, l)
		}
	}
	if b, err := json.Marshal(out); err == nil {
		s.setString(config.Key("gui.nodes"), string(b))
	}
	return map[string]any{"ok": true}
}

// SetSubscription stores the subscription URL.
func (s *GGService) SetSubscription(u string) map[string]any {
	s.setString(config.KeySubLink, strings.TrimSpace(u))
	return map[string]any{"ok": true}
}

// Subscription returns the stored URL.
func (s *GGService) Subscription() string { return s.getString(config.KeySubLink) }

// RefreshSubscription downloads the subscription and parses its nodes
// (SS/Trojan/VLESS/VMess base64, SIP008, Clash) without saving them.
func (s *GGService) RefreshSubscription() map[string]any {
	u := strings.TrimSpace(s.getString(config.KeySubLink))
	if u == "" {
		return map[string]any{"ok": false, "error": "sin URL de suscripción"}
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		s.ring.add("error", "suscripción: "+err.Error())
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	nodes, err := sub.Parse(body)
	if err != nil {
		s.ring.add("error", "suscripción: "+err.Error())
		return map[string]any{"ok": false, "error": err.Error()}
	}
	out := []map[string]any{}
	for _, n := range nodes {
		out = append(out, nodeInfo(n, n.String(), false))
	}
	s.ring.add("sys", fmt.Sprintf("suscripción: %d nodos parseados", len(out)))
	return map[string]any{"ok": true, "nodes": out}
}

// Probe connects through the ACTIVE node to cloudflare's trace endpoint
// and reports latency + exit IP (pywarp's Smart Route, one profile).
func (s *GGService) Probe() map[string]any {
	n, d := s.currentDialer()
	if n == nil {
		return map[string]any{"ok": false, "error": "no hay nodo activo"}
	}
	start := time.Now()
	ip, err := ipTrace(d)
	if err != nil {
		s.ring.add("error", "prueba falló ("+n.Name+"): "+err.Error())
		return map[string]any{"ok": false, "error": err.Error(), "ms": int(time.Since(start).Milliseconds())}
	}
	ms := int(time.Since(start).Milliseconds())
	s.ring.add("sys", fmt.Sprintf("prueba OK (%s): salida %s, %d ms", n.Name, ip, ms))
	return map[string]any{"ok": true, "ms": ms, "ip": ip, "name": n.Name}
}

// ipTrace dials cloudflare trace through d with TLS and parses the ip line.
// tlsClient upgrades a plain conn to TLS with sane defaults.
func tlsClient(conn net.Conn, host string) *tls.Conn {
	return tls.Client(conn, &tls.Config{ServerName: host}) //nolint:gosec // public endpoint probe
}

func ipTrace(d dialer.Dialer) (string, error) {
	conn, err := d.DialContext(context.Background(), "tcp", "www.cloudflare.com", 443)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tlsConn := tlsClient(conn, "www.cloudflare.com")
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		return "", err
	}
	req := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: gg-ng\r\nConnection: close\r\n\r\n"
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return "", err
	}
	buf, err := io.ReadAll(io.LimitReader(tlsConn, 8192))
	if err != nil && len(buf) == 0 {
		return "", err
	}
	for _, line := range strings.Split(string(buf), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(line[3:]), nil
		}
	}
	return "", fmt.Errorf("respuesta sin ip=")
}

func (s *GGService) currentDialer() (*link.Node, dialer.Dialer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeDialer == nil && s.activeNode != nil {
		if d, err := dialer.New(s.activeNode); err == nil {
			s.activeDialer = d
		}
	}
	return s.activeNode, s.activeDialer
}

// ---- Modes: proxy local / LAN / sistema -------------------------------

// StartProxy runs the localproxy relay. systemProxy also points the
// GNOME system proxy at it (pywarp's "full system" equivalent for
// proxy-aware apps; a root TUN would be needed for truly all traffic).
func (s *GGService) StartProxy(port int, lan bool, systemProxy bool) map[string]any {
	n, d := s.currentDialer()
	if n == nil {
		return map[string]any{"ok": false, "error": "activa un nodo primero"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relay != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("ya hay un relay en el puerto %d", s.relay.port)}
	}
	if port <= 0 || port > 65535 {
		return map[string]any{"ok": false, "error": "puerto inválido"}
	}
	host := "127.0.0.1"
	if lan {
		host = "0.0.0.0"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	srv := localproxy.New(d, s.log)
	rs := &relayState{port: port, lan: lan, systemProxy: systemProxy, ln: ln, srv: srv, started: time.Now()}
	s.relay = rs
	go func() {
		if err := srv.Serve(ln); err != nil {
			s.log.Warn("relay terminado", "err", err)
		}
		s.mu.Lock()
		if s.relay == rs {
			s.relay = nil
		}
		s.mu.Unlock()
	}()
	scope := "local"
	if lan {
		scope = "LAN"
	}
	s.ring.add("sys", fmt.Sprintf("relay %s iniciado en %s:%d (nodo %s)", scope, host, port, n.Name))
	if systemProxy {
		if err := setSystemProxy("127.0.0.1", port); err != nil {
			s.ring.add("warn", "proxy de sistema (gsettings): "+err.Error())
		} else {
			s.ring.add("sys", fmt.Sprintf("proxy de sistema GNOME configurado: socks5://127.0.0.1:%d", port))
		}
	}
	return map[string]any{"ok": true, "port": port}
}

// StopProxy shuts the relay down and reverses the system proxy.
func (s *GGService) StopProxy() map[string]any {
	s.mu.Lock()
	rs := s.relay
	s.relay = nil
	s.mu.Unlock()
	if rs == nil {
		return map[string]any{"ok": false, "error": "no hay relay activo"}
	}
	rs.srv.Stop()
	_ = rs.ln.Close()
	if rs.systemProxy {
		if err := resetSystemProxy(); err != nil {
			s.ring.add("warn", "restaurar proxy de sistema: "+err.Error())
		} else {
			s.ring.add("sys", "proxy de sistema GNOME restaurado")
		}
	}
	s.ring.add("sys", fmt.Sprintf("relay del puerto %d detenido", rs.port))
	return map[string]any{"ok": true}
}

// setSystemProxy points GNOME at the relay (manual mode + socks host).
func setSystemProxy(host string, port int) error {
	if _, err := exec.LookPath("gsettings"); err != nil {
		return fmt.Errorf("gsettings no disponible")
	}
	p := strconv.Itoa(port)
	for _, args := range [][]string{
		{"set", "org.gnome.system.proxy", "mode", "manual"},
		{"set", "org.gnome.system.proxy.socks", "host", host},
		{"set", "org.gnome.system.proxy.socks", "port", p},
	} {
		if out, err := exec.Command("gsettings", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// resetSystemProxy turns the GNOME proxy back off.
func resetSystemProxy() error {
	if _, err := exec.LookPath("gsettings"); err != nil {
		return fmt.Errorf("gsettings no disponible")
	}
	out, err := exec.Command("gsettings", "set", "org.gnome.system.proxy", "mode", "none").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- Mode: applications through the tunnel ----------------------------

// LaunchApp runs a command line with every connection redirected through
// the active node (ptrace tracer; pywarp's per-app split tunnel without
// needing sing-box).
func (s *GGService) LaunchApp(command string) map[string]any {
	command = strings.TrimSpace(command)
	n, d := s.currentDialer()
	if n == nil {
		return map[string]any{"ok": false, "error": "activa un nodo primero"}
	}
	if command == "" {
		return map[string]any{"ok": false, "error": "comando vacío"}
	}
	if _, err := exec.LookPath("bash"); err != nil {
		return map[string]any{"ok": false, "error": "bash no disponible"}
	}
	cmd := exec.Command("bash", "-c", command)
	tr := tracer.New(cmd, tracer.Options{Dialer: d, Log: s.log})
	s.mu.Lock()
	id := s.nextID
	s.nextID++
	run := &appRun{id: id, command: command, cmd: cmd, tr: tr, started: time.Now()}
	s.apps[id] = run
	s.mu.Unlock()
	s.rememberRecent(command)
	s.ring.add("app", fmt.Sprintf("lanzando #%d a través de %s: %s", id, n.Name, command))
	go func() {
		err := tr.Run()
		s.mu.Lock()
		run.exited = true
		if err != nil {
			run.err = err.Error()
		}
		s.mu.Unlock()
		if err != nil {
			s.ring.add("app", fmt.Sprintf("app #%d terminó con error: %v", id, err))
		} else {
			s.ring.add("app", fmt.Sprintf("app #%d terminó OK", id))
		}
	}()
	return map[string]any{"ok": true, "id": id}
}

// StopApp kills a running wrapped app.
func (s *GGService) StopApp(id int) map[string]any {
	s.mu.Lock()
	run, ok := s.apps[id]
	s.mu.Unlock()
	if !ok || run.exited {
		return map[string]any{"ok": false, "error": "app no encontrada o ya terminada"}
	}
	_ = run.cmd.Process.Kill()
	return map[string]any{"ok": true}
}

// ClearApp removes a finished app from the list.
func (s *GGService) ClearApp(id int) map[string]any {
	s.mu.Lock()
	run, ok := s.apps[id]
	if ok && !run.exited {
		s.mu.Unlock()
		return map[string]any{"ok": false, "error": "la app sigue corriendo"}
	}
	delete(s.apps, id)
	s.mu.Unlock()
	return map[string]any{"ok": true}
}

func (s *GGService) listAppsLocked() []map[string]any {
	out := []map[string]any{}
	for _, run := range s.apps {
		out = append(out, map[string]any{
			"id": run.id, "command": run.command,
			"started": int(time.Since(run.started).Seconds()),
			"running": !run.exited, "err": run.err,
		})
	}
	return out
}

func (s *GGService) rememberRecent(command string) {
	raw := s.getString(config.Key("gui.recent_apps"))
	var recents []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &recents)
	}
	var out []string
	for _, c := range recents {
		if c != command {
			out = append(out, c)
		}
	}
	out = append([]string{command}, out...)
	if len(out) > 8 {
		out = out[:8]
	}
	if b, err := json.Marshal(out); err == nil {
		s.setString(config.Key("gui.recent_apps"), string(b))
	}
}

// Recents returns the last launched commands.
func (s *GGService) Recents() []string {
	raw := s.getString(config.Key("gui.recent_apps"))
	var out []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// ---- Activity log ------------------------------------------------------

// Logs returns activity entries newer than since.
func (s *GGService) Logs(since int64) []LogEntry { return s.ring.since(since) }

// logf appends a formatted line to the activity log.
func (s *GGService) logf(kind, format string, args ...any) {
	s.ring.add(kind, fmt.Sprintf(format, args...))
}

var _ = headless.NewManager // keep headless linked for --serve mode
var _ = url.QueryEscape     // silence unused imports on non-linux builds
