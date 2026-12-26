// Package main is the gg-ng desktop GUI, built with Wails v3 (GTK3/WebKit
// backend on Linux). It turns the gg-ng library into a pywarp-style
// dashboard: connect a node, expose it as a system/local/LAN proxy, or
// launch specific applications through it.
//
// A headless REST server (`ggngd --serve`) is also included for servers
// and CI; the desktop app shares the same logic through gui/headless.
package main

import (
	"embed"
	"flag"
	"log/slog"
	"os"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/gg-ng/gg-ng/buildinfo"
	headless "github.com/gg-ng/gg-ng/gui/headless"
)

//go:embed frontend/dist/*
var assets embed.FS

//go:embed icon.png
var appIcon []byte

func main() {
	serve := flag.Bool("serve", false, "run the headless REST dashboard instead of the desktop app")
	listen := flag.String("listen", "127.0.0.1:7654", "headless dashboard listen address")
	node := flag.String("node", "", "default share-link (headless mode preloads it)")
	port := flag.Uint("port", 10800, "default local proxy port (headless mode)")
	logLevel := flag.String("loglevel", "info", "trace|debug|info|warn|error")
	flag.Parse()

	log := newLogger(*logLevel)

	if *serve || os.Getenv("GGNG_HEADLESS") == "1" {
		m := headless.NewManager()
		h := m.Handler(log)
		if *node != "" {
			h = headless.WithDefaults(h, *node, int(*port))
		}
		log.Info("gg-ng headless dashboard", "addr", "http://"+*listen)
		if err := headless.Listen(h, *listen); err != nil {
			log.Error("server exited", "err", err)
			os.Exit(1)
		}
		return
	}

	svc := NewService(log)
	app := application.New(application.Options{
		Name: "gg-ng",
		Services: []application.Service{
			application.NewService(svc),
		},
		Assets: application.AssetOptions{
			Handler: application.BundledAssetFileServer(assets),
		},
	})

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:      "gg-ng",
		URL:        "/",
		Width:      1180,
		Height:     760,
		MinWidth:   920,
		MinHeight:  600,
	})

	log.Info("gg-ng desktop", "version", buildinfo.Version)
	if err := app.Run(); err != nil {
		log.Error("app exited", "err", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	lvl := slog.LevelInfo
	switch strings.ToLower(level) {
	case "trace", "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
