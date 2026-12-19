// Package selector picks the node to use from a subscription.
//
// Policies:
//   - first:      the first node that passes a TCP connect test (gg default)
//   - fastest:    race a latency probe over ALL nodes in parallel and pick
//     the lowest (gg-ng improvement; gg only tests sequentially)
//   - interactive: TODO(tab-completion UI) — currently falls back to first
package selector

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/dialer"
	"github.com/gg-ng/gg-ng/internal/link"
)

// Policy names a node selection strategy.
type Policy string

const (
	First       Policy = "first"
	Fastest     Policy = "fastest"
	Interactive Policy = "interactive"
)

// ParsePolicy validates a user-supplied policy name.
func ParsePolicy(s string) (Policy, error) {
	switch s {
	case "", string(First):
		return First, nil
	case string(Fastest):
		return Fastest, nil
	case string(Interactive):
		return Interactive, nil
	}
	return "", fmt.Errorf("unknown select policy %q (want first|fastest|interactive)", s)
}

// Result carries a node and its measured latency (0 = untested).
type Result struct {
	Node    *link.Node
	Latency time.Duration
	Err     error
}

// probeTCP reports the time to complete a TCP handshake with the node.
func probeTCP(ctx context.Context, n *link.Node) (time.Duration, error) {
	start := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", n.HostPort())
	if err != nil {
		return 0, err
	}
	lat := time.Since(start)
	conn.Close()
	return lat, nil
}

// Select picks a node according to policy. ctx bounds the whole selection.
func Select(ctx context.Context, policy Policy, nodes []*link.Node) (*link.Node, []Result, error) {
	switch policy {
	case Fastest:
		return raceLatency(ctx, nodes)
	default: // first, interactive (until the UI lands)
		return firstReachable(ctx, nodes)
	}
}

// firstReachable returns the first node that answers a TCP probe.
func firstReachable(ctx context.Context, nodes []*link.Node) (*link.Node, []Result, error) {
	results := make([]Result, 0, len(nodes))
	for _, n := range nodes {
		if ctx.Err() != nil {
			break
		}
		lat, err := probeTCP(ctx, n)
		results = append(results, Result{Node: n, Latency: lat, Err: err})
		if err == nil {
			return n, results, nil
		}
	}
	return nil, results, fmt.Errorf("no reachable node (%d tried)", len(results))
}

// raceLatency probes every node in parallel and returns the fastest.
// This is the gg-ng racing improvement: a 50-node subscription is measured
// in one round trip instead of 50 sequential dials.
func raceLatency(ctx context.Context, nodes []*link.Node) (*link.Node, []Result, error) {
	if len(nodes) == 0 {
		return nil, nil, fmt.Errorf("no nodes to test")
	}
	results := make([]Result, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n *link.Node) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			lat, err := probeTCP(pctx, n)
			results[i] = Result{Node: n, Latency: lat, Err: err}
		}(i, n)
	}
	wg.Wait()
	ok := make([]Result, 0, len(results))
	for _, r := range results {
		if r.Err == nil {
			ok = append(ok, r)
		}
	}
	if len(ok) == 0 {
		return nil, results, fmt.Errorf("no reachable node (%d tested)", len(results))
	}
	sort.Slice(ok, func(i, j int) bool { return ok[i].Latency < ok[j].Latency })
	return ok[0].Node, results, nil
}

// TestDialer verifies a node end-to-end by opening a real proxied
// connection to a canary target (used by --test-node).
func TestDialer(ctx context.Context, n *link.Node) error {
	d, err := dialer.New(n)
	if err != nil {
		return err
	}
	conn, err := d.DialContext(ctx, "tcp", "www.google.com", 80)
	if err != nil {
		return err
	}
	return conn.Close()
}
