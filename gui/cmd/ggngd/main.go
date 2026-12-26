// Command ggngd serves the headless the gg-ng dashboard: a local web app to manage
// proxy relays over any supported protocol (ss/ss2022/trojan/vless/vmess/
// ssh/socks/http, payload injection, REALITY...).
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"

	headless "github.com/gg-ng/gg-ng/gui/headless"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:7654", "dashboard listen address")
	defaultNode := flag.String("node", "", "default share-link (preloaded in the form)")
	defaultPort := flag.Uint("port", 10800, "default local proxy port")
	logLevel := flag.String("loglevel", "info", "trace|debug|info|warn|error")
	flag.Parse()

	level := slog.LevelInfo
	switch strings.ToLower(*logLevel) {
	case "trace", "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	m := headless.NewManager()
	h := m.Handler(log)
	if *defaultNode != "" {
		h = withDefaults(h, *defaultNode, int(*defaultPort))
	}
	log.Info("gg-ng dashboard", "addr", "http://"+*listen)
	if err := http.ListenAndServe(*listen, h); err != nil {
		log.Error("server exited", "err", err)
		os.Exit(1)
	}
}

// withDefaults preloads the dashboard form from flags (also via GG_NODE).
func withDefaults(next http.Handler, node string, port int) http.Handler {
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
