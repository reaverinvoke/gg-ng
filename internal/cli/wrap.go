package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gg-ng/gg-ng/internal/config"
	"github.com/gg-ng/gg-ng/internal/dialer"
	"github.com/gg-ng/gg-ng/internal/link"
	"github.com/gg-ng/gg-ng/internal/redirect"
	"github.com/gg-ng/gg-ng/internal/selector"
	"github.com/gg-ng/gg-ng/internal/sub"
)

// runWrap is the main wrapper path:
// flags > env > config file -> node -> dialer -> tracer -> child exit code.
func runWrap(cfg *commandConfig, args []string) error {
	if len(args) == 0 {
		return errors.New("no command given: gg-ng needs a command to run, e.g. gg-ng curl https://ifconfig.me")
	}
	log, err := buildLogger(cfg.LogLevel)
	if err != nil {
		return err
	}

	node, dial, err := resolveNode(cfg, log)
	if err != nil {
		return err
	}
	log.Info("using node", "name", node.Name, "protocol", string(node.Protocol), "addr", node.HostPort())

	bypass := buildBypass(node, cfg, log)
	if cfg.BypassDNS || storeBool(config.KeyBypassDNS) {
		// --bypass-dns (config bypass_dns, default on): never proxy DNS
		// traffic (UDP/TCP port 53 to any resolver).
		base := bypass
		bypass = func(host string, port uint16) bool {
			return port == 53 || base(host, port)
		}
	}
	return redirect.Wrap(redirect.CommandSpec{Path: args[0], Args: args[1:]}, redirect.Options{
		Dialer:  dial,
		Log:     log,
		Bypass:  bypass,
		Seccomp: cfg.Seccomp,
		NoUDP:   cfg.NoUDP || storeBool(config.KeyNoUDP),
	})
}

// resolveNode produces the node to use plus a ready dialer, honoring the
// precedence: --node flag > GG_NODE env > config node >
// --subscription > config subscription (+ selection policy).
func resolveNode(cfg *commandConfig, log *slog.Logger) (*link.Node, dialer.Dialer, error) {
	store, err := config.NewStore(config.DefaultPath())
	if err != nil {
		log.Warn("config file unreadable; continuing with defaults", "err", err)
	}
	_ = store.ApplyEnv()

	// 1. Explicit node link (flag or config).
	rawNode := firstNonEmpty(cfg.Node, store.GetString(config.KeyNode))
	if rawNode != "" {
		n, err := link.Parse(rawNode)
		if err != nil {
			return nil, nil, fmt.Errorf("parse node link: %w", err)
		}
		d, err := dialer.New(n)
		if err != nil {
			return nil, nil, err
		}
		return n, d, nil
	}

	// 2. Subscription.
	rawSub := firstNonEmpty(cfg.Subscription, store.GetString(config.KeySubLink))
	if rawSub == "" {
		return nil, nil, errors.New(`no proxy configured: pass --node ss://..., set GG_NODE, or store one with
  gg-ng config -w node=ss://...
  gg-ng config -w subscription.link=https://...`)
	}
	nodes, err := fetchSubscription(rawSub, 30*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription: %w", err)
	}
	policy, err := selector.ParsePolicy(firstNonEmpty(cfg.Select, store.GetString(config.KeySubSelect)))
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if policy == selector.Fastest {
		log.Info("racing all nodes for latency", "count", len(nodes))
	}
	node, results, err := selector.Select(ctx, policy, nodes)
	if err != nil {
		return nil, nil, fmt.Errorf("node selection: %w", err)
	}
	if policy == selector.Fastest && log.Enabled(ctx, slog.LevelInfo) {
		for _, r := range results {
			if r.Err == nil {
				log.Debug("node latency", "name", r.Node.Name, "latency", r.Latency)
			}
		}
	}
	d, err := dialer.New(node)
	if err != nil {
		return nil, nil, err
	}
	// Cache the winner so the next plain `gg-ng cmd` starts faster.
	if store.GetBool(config.KeySubCache) {
		_ = store.Set(config.KeyCacheLastNode, node.String())
	}
	return node, d, nil
}

// fetchSubscription downloads and parses a subscription payload.
func fetchSubscription(url string, timeout time.Duration) ([]*link.Node, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return sub.Parse(body)
}

// buildBypass combines the built-in defaults with the user's
// bypass.cidrs list (config key or GG_BYPASS_CIDRS).
func buildBypass(node *link.Node, cfg *commandConfig, log *slog.Logger) redirect.BypassFunc {
	base := defaultBypass(node)
	raw := firstNonEmpty(cfg.BypassCIDRs, storeString(log, config.KeyBypassCIDRs))
	var extra []*net.IPNet
	for _, c := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			c += "/32"
		}
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			log.Warn("bypass.cidrs: skipping invalid entry", "cidr", c, "err", err)
			continue
		}
		extra = append(extra, ipnet)
	}
	if len(extra) == 0 {
		return base
	}
	return func(host string, port uint16) bool {
		if base(host, port) {
			return true
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		for _, n := range extra {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
}

// storeString reads a config key defensively (store errors are non-fatal).
func storeString(log *slog.Logger, k config.Key) string {
	store, err := config.NewStore(config.DefaultPath())
	if err != nil {
		return ""
	}
	_ = store.ApplyEnv()
	return store.GetString(k)
}

// storeBool reads a boolean config key defensively (defaults win).
func storeBool(k config.Key) bool {
	store, err := config.NewStore(config.DefaultPath())
	if err != nil {
		return false
	}
	_ = store.ApplyEnv()
	return store.GetBool(k)
}

// defaultBypass keeps local and control traffic out of the proxy:
// loopback, link-local, RFC1918-like ranges, and the proxy node itself
// (else its own dial would loop through the relay).
func defaultBypass(node *link.Node) redirect.BypassFunc {
	nodeIPs := map[string]bool{}
	if node != nil {
		if ips, err := net.LookupIP(node.Host); err == nil {
			for _, ip := range ips {
				nodeIPs[ip.String()] = true
			}
		}
		nodeIPs[node.Host] = true
	}
	return func(host string, port uint16) bool {
		if nodeIPs[host] {
			return true
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return false // hostname: resolve conservatively, proxy it
		}
		return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsPrivate() || ip.IsMulticast() || ip.IsUnspecified()
	}
}

// buildLogger creates the slog logger from a level name (empty = config default).
func buildLogger(level string) (*slog.Logger, error) {
	names := map[string]slog.Level{
		"trace": slog.LevelDebug,
		"debug": slog.LevelDebug,
		"info":  slog.LevelInfo,
		"warn":  slog.LevelWarn,
		"error": slog.LevelError,
	}
	if level == "" {
		if v := os.Getenv("GG_LOG_LEVEL"); v != "" {
			level = v
		} else if store, err := config.NewStore(config.DefaultPath()); err == nil {
			level = store.GetString(config.KeyLogLevel)
		}
	}
	lvl, ok := names[level]
	if !ok {
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})), nil
}

// firstNonEmpty returns the first non-empty argument.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
