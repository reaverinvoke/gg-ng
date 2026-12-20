// Interactive node picker: arrow-key TUI over the latency-sorted node list.
// Falls back to "first reachable" when stdin/stdout is not a terminal
// (piped commands, CI, tests).

package selector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	"golang.org/x/term"
)

// picker abstracts the terminal so tests can feed scripted input.
type picker interface {
	// pick renders the menu and returns the chosen node.
	pick(results []Result, w io.Writer, in *os.File) (*link.Node, error)
}

// pickInteractive runs the full interactive flow: race latencies first so
// the menu shows measurements, then let the user choose.
func pickInteractive(ctx context.Context, nodes []*link.Node) (*link.Node, []Result, error) {
	if len(nodes) == 0 {
		return nil, nil, fmt.Errorf("no nodes to test")
	}
	results := raceAll(ctx, nodes)
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		// Not a TTY: behave like "first" but keep the measurements.
		return firstFromResults(results)
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Err != nil {
			return false
		}
		if results[j].Err != nil {
			return true
		}
		return results[i].Latency < results[j].Latency
	})
	node, err := defaultPicker{}.pick(results, os.Stdout, os.Stdin)
	if err != nil {
		return nil, results, err
	}
	return node, results, nil
}

// firstFromResults returns the first reachable node (keeps parity with the
// "first" policy when the UI cannot run).
func firstFromResults(results []Result) (*link.Node, []Result, error) {
	for _, r := range results {
		if r.Err == nil {
			return r.Node, results, nil
		}
	}
	return nil, results, fmt.Errorf("no reachable node (%d tested)", len(results))
}

// raceAll probes every node in parallel (shared by fastest and interactive).
func raceAll(ctx context.Context, nodes []*link.Node) []Result {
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
	return results
}

// defaultPicker is the terminal arrow-key picker.
type defaultPicker struct{}

// pick renders the menu and reads keys until enter/q/ctrl-c.
func (defaultPicker) pick(results []Result, w io.Writer, in *os.File) (*link.Node, error) {
	if len(results) == 0 {
		return nil, errors.New("no nodes")
	}
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		node, _, ferr := firstFromResults(results)
		return node, ferr
	}
	defer term.Restore(int(in.Fd()), old)

	sel := 0
	render := func(first bool) {
		var b strings.Builder
		if !first {
			b.WriteString(fmt.Sprintf("\x1b[%dA", len(results)+1))
		}
		b.WriteString("Select a node (\u2191/\u2193, Enter to confirm, q to quit):\r\n")
		for i, r := range results {
			cursor, cur := "  ", "-"
			if i == sel {
				cursor, cur = "> ", "*"
			}
			name := r.Node.Name
			if name == "" {
				name = r.Node.HostPort()
			}
			state := fmt.Sprintf("%4d ms", r.Latency.Milliseconds())
			if r.Err != nil {
				state = "  ERR"
			}
			fmt.Fprintf(&b, "%s%s %s %s %-14s %s\r\n", cursor, cur, name, state,
				string(r.Node.Protocol), r.Node.HostPort())
		}
		fmt.Fprint(w, b.String())
	}
	render(true)

	buf := make([]byte, 3)
	for {
		n, err := in.Read(buf)
		if err != nil {
			node, _, ferr := firstFromResults(results)
			return node, ferr
		}
		switch {
		case n >= 3 && buf[0] == 0x1b && buf[1] == '[' && buf[2] == 'A': // up
			if sel > 0 {
				sel--
			}
			render(false)
		case n >= 3 && buf[0] == 0x1b && buf[1] == '[' && buf[2] == 'B': // down
			if sel < len(results)-1 {
				sel++
			}
			render(false)
		case n == 1 && (buf[0] == '\r' || buf[0] == '\n'):
			if results[sel].Err != nil {
				// Cannot pick a dead node: keep the menu open.
				continue
			}
			fmt.Fprintln(w)
			return results[sel].Node, nil
		case n == 1 && (buf[0] == 'q' || buf[0] == 3): // q / ctrl-c
			fmt.Fprintln(w)
			node, _, ferr := firstFromResults(results)
			return node, ferr
		}
	}
}
