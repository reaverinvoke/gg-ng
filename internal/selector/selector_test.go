package selector

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
)

// TestParsePolicy validates policy names.
func TestParsePolicy(t *testing.T) {
	for _, s := range []string{"", "first", "fastest", "interactive"} {
		if _, err := ParsePolicy(s); err != nil {
			t.Errorf("ParsePolicy(%q): %v", s, err)
		}
	}
	if _, err := ParsePolicy("random"); err == nil {
		t.Error("expected error for unknown policy")
	}
}

// openListener starts a TCP listener that accepts and immediately closes.
func openListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln
}

// nodeForAddr builds an HTTP node for a local listener.
func nodeForAddr(t *testing.T, ln net.Listener, name string) *link.Node {
	t.Helper()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return &link.Node{Protocol: link.HTTP, Host: host, Port: uint16(port), Name: name}
}

func TestFirstReachable(t *testing.T) {
	ln2 := openListener(t)
	ln3 := openListener(t)
	node1 := &link.Node{Protocol: link.HTTP, Host: "127.0.0.1", Port: 1} // unreachable
	node2 := nodeForAddr(t, ln2, "node2")
	node3 := nodeForAddr(t, ln3, "node3")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, results, err := Select(ctx, First, []*link.Node{node1, node2, node3})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if got.Name != "node2" {
		t.Errorf("picked %q, want node2 (first reachable)", got.Name)
	}
	if len(results) != 2 {
		t.Errorf("results = %d entries, want 2 (probe stops at first hit)", len(results))
	}
}

func TestRaceLatency(t *testing.T) {
	ln1 := openListener(t)
	ln2 := openListener(t)
	nodes := []*link.Node{
		nodeForAddr(t, ln1, "a"),
		nodeForAddr(t, ln2, "b"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, results, err := Select(ctx, Fastest, nodes)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if got == nil {
		t.Fatal("no node picked")
	}
	for _, r := range results {
		if r.Err != nil {
			t.Errorf("node %s: unexpected error %v", r.Node.Name, r.Err)
		}
	}
}

func TestRaceLatencyAllDown(t *testing.T) {
	nodes := []*link.Node{
		{Protocol: link.HTTP, Host: "127.0.0.1", Port: 1},
		{Protocol: link.HTTP, Host: "127.0.0.1", Port: 2},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, _, err := Select(ctx, Fastest, nodes)
	if err == nil || got != nil {
		t.Errorf("expected failure with all nodes down, got node %v", got)
	}
}

func TestSelectEmpty(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := Select(ctx, Fastest, nil); err == nil {
		t.Error("expected error for empty node list")
	}
}
