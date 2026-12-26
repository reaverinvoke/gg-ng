// Package gui implements the gg-ng dashboard: a local web app that turns
// share-links into live local proxies (SOCKS/HTTP through any supported
// node) and probes connectivity — the library consumed by a second module,
// with no CLI in sight.
package headless

import (
	"context"
	"embed"
	"os"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/buildinfo"
	"github.com/gg-ng/gg-ng/dialer"
	"github.com/gg-ng/gg-ng/link"
	"github.com/gg-ng/gg-ng/localproxy"
)

//go:embed web/index.html
var webFS embed.FS

// relay is one live local proxy.
type relay struct {
	Port    uint16
	Link    string
	Node    *link.Node
	ln      net.Listener
	srv     *localproxy.Server
	started time.Time
}

// Manager owns every relay started through the API.
type Manager struct {
	mu     sync.Mutex
	relays map[uint16]*relay
}

// NewManager returns an empty manager.
func NewManager() *Manager {
	return &Manager{relays: map[uint16]*relay{}}
}

// Handler builds the dashboard's HTTP routes.
func (m *Manager) Handler(log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"version": buildinfo.Version,
			"commit":  buildinfo.Commit,
			"relays":  len(m.relays),
		})
	})
	mux.HandleFunc("GET /api/relays", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, m.list())
	})
	mux.HandleFunc("POST /api/relays", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Link string `json:"link"`
			Port uint16 `json:"port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Link) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"link\": \"...\", \"port\": 10800}"})
			return
		}
		if err := m.Start(in.Link, in.Port, log); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port": in.Port})
	})
	mux.HandleFunc("DELETE /api/relays/{port}", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.ParseUint(r.PathValue("port"), 10, 16)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad port"})
			return
		}
		if err := m.Stop(uint16(port)); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/probe", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Link   string `json:"link"`
			Target string `json:"target"` // host:port, e.g. www.cloudflare.com:443
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Link) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be {\"link\": \"...\", \"target\": \"host:port\"}"})
			return
		}
		writeJSON(w, http.StatusOK, m.probe(in.Link, in.Target))
	})
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "dashboard missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	}))
	return mux
}

// Start parses the link and serves a local proxy on port.
func (m *Manager) Start(rawLink string, port uint16, log *slog.Logger) error {
	node, err := link.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return fmt.Errorf("link: %w", err)
	}
	d, err := dialer.New(node)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		return fmt.Errorf("listen :%d: %w", port, err)
	}
	srv := localproxy.New(d, log)
	r := &relay{Port: port, Link: strings.TrimSpace(rawLink), Node: node, ln: ln, srv: srv, started: time.Now()}
	m.mu.Lock()
	if _, busy := m.relays[port]; busy {
		m.mu.Unlock()
		ln.Close()
		return fmt.Errorf("port %d already in use", port)
	}
	m.relays[port] = r
	m.mu.Unlock()
	go func() {
		if err := srv.Serve(ln); err != nil {
			log.Warn("relay stopped", "port", port, "err", err)
		}
		m.mu.Lock()
		delete(m.relays, port)
		m.mu.Unlock()
	}()
	return nil
}

// Stop shuts a relay down.
func (m *Manager) Stop(port uint16) error {
	m.mu.Lock()
	r, ok := m.relays[port]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("no relay on port %d", port)
	}
	delete(m.relays, port)
	m.mu.Unlock()
	r.srv.Stop()
	return r.ln.Close()
}

// list snapshots the running relays.
func (m *Manager) list() []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]map[string]any, 0, len(m.relays))
	for _, r := range m.relays {
		out = append(out, map[string]any{
			"port":     r.Port,
			"name":     r.Node.Name,
			"protocol": string(r.Node.Protocol),
			"addr":     r.Node.HostPort(),
			"uptime":   int(time.Since(r.started).Seconds()),
			"conns":    r.srv.Connections(),
		})
	}
	return out
}

// probe dials target through the node and reports latency.
func (m *Manager) probe(rawLink, target string) map[string]any {
	node, err := link.Parse(strings.TrimSpace(rawLink))
	if err != nil {
		return map[string]any{"ok": false, "error": "link: " + err.Error()}
	}
	d, err := dialer.New(node)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host, portStr = target, "443"
	}
	port, _ := strconv.ParseUint(portStr, 10, 16)
	start := time.Now()
	conn, err := d.DialContext(context.Background(), "tcp", host, uint16(port))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	conn.Close()
	return map[string]any{"ok": true, "ms": int(time.Since(start).Milliseconds()), "node": node.Name}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Listen serves the REST dashboard on addr until the process exits.
func Listen(h http.Handler, addr string) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

// WithDefaults preloads the dashboard form from flags (also via GG_NODE).
func WithDefaults(next http.Handler, node string, port int) http.Handler {
	if node == "" {
		node = os.Getenv("GG_NODE")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("X-GG-Default-Node", node)
			w.Header().Set("X-GG-Default-Port", strconv.Itoa(port))
		}
		next.ServeHTTP(w, r)
	})
}
