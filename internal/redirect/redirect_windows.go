//go:build windows

// WinDivert redirector (Windows backend for `gg-ng cmd`).
//
// Architecture (clean room — Windows has no ptrace for user mode):
//
//  1. The child runs inside a Job Object with
//     JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, so the whole process tree dies
//     with gg-ng (the EXITKILL equivalent). Grandchildren are auto-added
//     to the job by Windows.
//
//  2. A FLOW-layer WinDivert handle (opened BEFORE the child starts, so
//     no flow is missed) reports every new flow on the machine with its
//     owning PID; flows owned by a process inside the job are marked for
//     redirection (IsProcessInJob check, cached per PID).
//
//  3. A NETWORK-layer handle captures outbound TCP/UDP (loopback
//     included; loopback packets are outbound-only in WinDivert):
//
//     child → real target    (non-loopback): forward NAT — destination
//     rewritten to 127.0.0.1/[::1]:relayPort.
//     relay → child          (loopback):     reverse NAT — source
//     rewritten back to the original target.
//     everything else: re-injected unchanged (captured packets are
//     BLOCKED until re-injected; dropping them would cut the machine's
//     network).
//
//     Checksums are recomputed by WinDivertHelperCalcChecksums after
//     every rewrite. Windows treats any local→local packet as loopback,
//     which is what makes the 127.0.0.1 relay reachable from a NATed
//     outbound packet whose source keeps the child's real IP.
//
//  4. SYN race: the first packet of a flow can reach the NETWORK layer
//     before its FLOW event. Those packets are parked briefly and
//     processed as soon as the flow arrives (or passed through untouched
//     after a short deadline — TCP retransmits recover, a lone UDP
//     datagram may go direct).
package redirect

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/gg-ng/gg-ng/internal/exitcode"
	"github.com/gg-ng/gg-ng/internal/mapper"
	"github.com/gg-ng/gg-ng/internal/relay"
)

// relayEntry couples a relay with its (single) original destination.
type relayEntry struct {
	r        *relay.Relay
	origIP   net.IP // original destination address (always an IP literal here)
	origPort uint16
	proto    uint8
	v6       bool // original destination was IPv6 → relay on [::1]
}

// revKey identifies a reverse-NAT candidate: relayPort + child endpoint.
type revKey struct {
	relayPort uint16
	childIP   [16]byte
	childPort uint16
	proto     uint8
}

// parkedPacket is an outbound packet waiting for its FLOW event.
type parkedPacket struct {
	pkt    []byte
	wdAddr []byte
	expiry time.Time
}

// redirector holds the shared state of one Wrap run.
type redirector struct {
	log   *slog.Logger
	job   *winJob
	netH  *wdHandle
	rel   *relayPool
	ft    *flowTracker
	mu    sync.Mutex // guards flows, rev, parked, relayByTarget
	flows map[natKey]bool
	rev   map[revKey]fwdInfo
	park  map[natKey][]parkedPacket
}

// flowTracker is referenced by the redirector state; on Windows the
// per-PID membership lives in the job cache, so this alias keeps the
// original name meaningful for readers coming from the design notes.
type flowTracker = struct{}

// newFlowTracker exists for symmetry with the design notes; the Windows
// redirector does not need extra flow state beyond d.flows.
func newFlowTracker() *flowTracker { return &flowTracker{} }

// Wrap starts the child inside the job and redirects its traffic until it
// exits. The returned error mirrors the child's exit status like the
// Linux tracer does.
func Wrap(spec CommandSpec, opts Options) error {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	job, err := createKillOnCloseJob()
	if err != nil {
		return fmt.Errorf("create job object: %w", err)
	}
	defer job.close()

	// Handles open BEFORE the child: no flow can be missed.
	flowH, err := wdOpen("true", wdLayerFlow, 0, wdFlagSniff|wdFlagRecvOnly)
	if err != nil {
		return fmt.Errorf("open WinDivert flow layer: %w"+
			" (run as Administrator and keep WinDivert.dll/WinDivert(32|64).sys next to gg-ng.exe)", err)
	}
	defer flowH.close()
	netH, err := wdOpen("outbound and (tcp or udp)", wdLayerNetwork, 0, 0)
	if err != nil {
		return fmt.Errorf("open WinDivert network layer: %w", err)
	}
	defer netH.close()
	_ = flowH.setQueueTime(2000)
	_ = netH.setQueueTime(2000)

	d := &redirector{
		log:   log,
		job:   job,
		netH:  netH,
		rel:   newRelayPool(WithoutUDP(opts.Dialer, !opts.NoUDP), opts.Bypass, log),
		ft:    newFlowTracker(),
		flows: map[natKey]bool{},
		rev:   map[revKey]fwdInfo{},
		park:  map[natKey][]parkedPacket{},
	}

	cmd := exec.Command(spec.Path, spec.Args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start child: %w", err)
	}
	if err := job.assign(uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		return fmt.Errorf("assign child to job: %w", err)
	}
	log.Info("child started (windivert redirector)", "pid", cmd.Process.Pid)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); d.flowLoop(flowH) }()
	go func() { defer wg.Done(); d.netLoop(netH) }()
	go func() { defer wg.Done(); d.parkReaper(stop) }()

	waitErr := cmd.Wait()

	// Let in-flight packets drain, then unblock the loops.
	time.Sleep(150 * time.Millisecond)
	close(stop)
	flowH.shutdownRecv()
	netH.shutdownRecv()
	wg.Wait()
	d.rel.closeAll()
	if waitErr != nil {
		var ee *exec.ExitError
		if exitErr := asExitError(waitErr, &ee); exitErr {
			return exitcode.Error{Code: ee.ExitCode()}
		}
		return waitErr
	}
	return nil
}

// asExitError is errors.As with the concrete type kept local.
func asExitError(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}

// flowLoop consumes FLOW events and marks tracked processes' flows.
func (d *redirector) flowLoop(h *wdHandle) {
	for {
		_, addr, ok, err := h.recv(nil)
		if !ok {
			if err != nil {
				d.log.Debug("flow layer closed", "err", err)
			}
			return
		}
		if addr.Event != wdEventFlowEstablished {
			continue
		}
		pid := addr.Flow.ProcessID
		if !d.job.cachedContains(pid) {
			continue
		}
		key := makeKey(addr.Flow.LocalIP(), addr.Flow.RemoteIP(),
			addr.Flow.LocalPort, addr.Flow.RemotePort, addr.Flow.Protocol)
		d.mu.Lock()
		d.flows[key] = true
		parked := d.park[key]
		delete(d.park, key)
		d.mu.Unlock()
		// The raced packets can now be redirected for real.
		for _, pp := range parked {
			d.processOutbound(pp.pkt, pp.wdAddr)
		}
	}
}

// parkReaper expires parked packets so nothing is silently dropped.
func (d *redirector) parkReaper(stop <-chan struct{}) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			// Final flush: nothing parked may be dropped on shutdown.
			var rest []parkedPacket
			d.mu.Lock()
			for _, list := range d.park {
				rest = append(rest, list...)
			}
			d.park = map[natKey][]parkedPacket{}
			d.mu.Unlock()
			for _, pp := range rest {
				d.passThrough(pp.pkt, pp.wdAddr)
			}
			return
		case <-t.C:
		}
		now := time.Now()
		var expired []parkedPacket
		d.mu.Lock()
		for k, list := range d.park {
			keep := list[:0]
			for _, pp := range list {
				if now.After(pp.expiry) {
					expired = append(expired, pp)
				} else {
					keep = append(keep, pp)
				}
			}
			if len(keep) == 0 {
				delete(d.park, k)
			} else {
				d.park[k] = keep
			}
		}
		d.mu.Unlock()
		for _, pp := range expired {
			d.passThrough(pp.pkt, pp.wdAddr) // too late to redirect
		}
	}
}

// netLoop captures, NATs and re-injects every outbound TCP/UDP packet.
func (d *redirector) netLoop(h *wdHandle) {
	pkt := make([]byte, 65535+40) // WINDIVERT_MTU_MAX
	for {
		n, addr, ok, err := h.recv(pkt)
		if !ok {
			if err != nil {
				d.log.Debug("network layer closed", "err", err)
			}
			return
		}
		p := pkt[:n]
		raw := append([]byte(nil), addr.Raw[:]...)
		if addr.Impostor {
			d.passThrough(p, raw)
			continue
		}
		srcIP, dstIP, srcPort, dstPort, proto, parsed := parsePacket(p)
		if !parsed {
			d.passThrough(p, raw) // ICMP, fragments, exotic: untouched
			continue
		}
		if addr.Loopback {
			d.handleLoopback(p, raw, srcIP, srcPort, dstIP, dstPort, proto)
			continue
		}
		d.processOutboundAt(p, raw, srcIP, dstIP, srcPort, dstPort, proto)
	}
}

// processOutbound handles a non-loopback outbound packet (parked or live).
func (d *redirector) processOutbound(p []byte, rawAddr []byte) {
	srcIP, dstIP, srcPort, dstPort, proto, ok := parsePacket(p)
	if !ok {
		d.passThrough(p, rawAddr)
		return
	}
	d.processOutboundAt(p, rawAddr, srcIP, dstIP, srcPort, dstPort, proto)
}

// processOutboundAt applies the forward NAT when the flow is tracked.
func (d *redirector) processOutboundAt(p, rawAddr []byte, srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8) {
	key := makeKey(srcIP, dstIP, srcPort, dstPort, proto)
	d.mu.Lock()
	tracked := d.flows[key]
	d.mu.Unlock()
	if !tracked {
		if isPlausibleFirstPacket(p, proto) {
			d.parkPacket(key, p, rawAddr)
		} else {
			// Not tracked and not a first packet: this flow belongs to
			// another process (or predates us). Pass it through at once;
			// parking bulk traffic would add latency to the whole machine.
			d.passThrough(p, rawAddr)
		}
		return
	}
	entry := d.rel.forTarget(dstIP, dstPort, proto)
	if entry == nil {
		d.passThrough(p, rawAddr) // bypass destination (or relay failure)
		return
	}
	if err := natForward(p, entry); err != nil {
		d.log.Debug("forward nat failed", "err", err)
		d.passThrough(p, rawAddr)
		return
	}
	rk := revKey{relayPort: entry.r.Port(), childPort: srcPort, proto: proto}
	copy(rk.childIP[:], srcIP.To16())
	d.mu.Lock()
	d.rev[rk] = fwdInfo{origIP: entry.origIP, origPort: entry.origPort}
	d.mu.Unlock()
	calcChecksums(p, rawAddr)
	if err := d.netH.send(p, rawAddr); err != nil {
		d.log.Debug("send forward-natted", "err", err)
	}
}

// handleLoopback reverse-NATs relay → child packets; everything else on
// loopback passes through untouched.
func (d *redirector) handleLoopback(p, rawAddr []byte, srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, proto uint8) {
	if !srcIP.IsLoopback() {
		d.passThrough(p, rawAddr)
		return
	}
	rk := revKey{relayPort: srcPort, childPort: dstPort, proto: proto}
	copy(rk.childIP[:], dstIP.To16())
	d.mu.Lock()
	fwd, ok := d.rev[rk]
	d.mu.Unlock()
	if !ok {
		d.passThrough(p, rawAddr)
		return
	}
	if err := natReverse(p, fwd); err != nil {
		d.log.Debug("reverse nat failed", "err", err)
		d.passThrough(p, rawAddr)
		return
	}
	calcChecksums(p, rawAddr)
	if err := d.netH.send(p, rawAddr); err != nil {
		d.log.Debug("send reverse-natted", "err", err)
	}
}

// parkPacket queues a packet whose flow is not known yet (SYN race).
func (d *redirector) parkPacket(key natKey, p []byte, rawAddr []byte) {
	pc := append([]byte(nil), p...)
	ac := append([]byte(nil), rawAddr...)
	d.mu.Lock()
	if len(d.park[key]) < 8 && totalParked(d.park) < 256 {
		d.park[key] = append(d.park[key], parkedPacket{pkt: pc, wdAddr: ac, expiry: time.Now().Add(250 * time.Millisecond)})
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()
	d.passThrough(pc, ac) // queue full: do not hold the machine's traffic
}

// totalParked counts parked packets (caller holds d.mu).
func totalParked(m map[natKey][]parkedPacket) int {
	n := 0
	for _, l := range m {
		n += len(l)
	}
	return n
}

// passThrough re-injects a packet unchanged. NEVER drop a captured
// packet: at the NETWORK layer a captured packet is blocked until
// re-injected.
func (d *redirector) passThrough(p []byte, rawAddr []byte) {
	if err := d.netH.send(p, rawAddr); err != nil {
		d.log.Debug("passthrough send", "err", err)
	}
}

// natForward rewrites the packet destination to the relay's loopback
// endpoint (family-preserving; same logic as the tested shim).
func natForward(p []byte, e *relayEntry) error {
	return natForwardShim(p, &relayEntryShim{port: e.r.Port(), v6: e.v6})
}

// natReverse rewrites the packet source back to the original target.
func natReverse(p []byte, fwd fwdInfo) error {
	return natReverseShim(p, fwd)
}

// relayPool caches one relay per original destination and remembers
// bypass decisions.
type relayPool struct {
	d      Dialer
	bypass BypassFunc
	log    *slog.Logger
	mu     sync.Mutex
	byTgt  map[string]*relayEntry // nil value = known bypass
	all    []*relay.Relay
}

func newRelayPool(d Dialer, bypass BypassFunc, log *slog.Logger) *relayPool {
	return &relayPool{d: d, bypass: bypass, log: log, byTgt: map[string]*relayEntry{}}
}

// forTarget returns the relay for a destination, or nil when the
// destination bypasses the proxy (or the relay cannot be created).
func (rp *relayPool) forTarget(dstIP net.IP, dstPort uint16, proto uint8) *relayEntry {
	key := dstIP.String() + ":" + fmt.Sprint(dstPort) + "/" + fmt.Sprint(proto)
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if e, ok := rp.byTgt[key]; ok && (e == nil || !e.r.Closed()) {
		return e // nil = known bypass
	}
	if rp.bypass != nil && rp.bypass(dstIP.String(), dstPort) {
		rp.byTgt[key] = nil
		return nil
	}
	if len(rp.all) >= 512 {
		rp.log.Warn("relay limit reached; passing destination through", "dst", key)
		rp.byTgt[key] = nil
		return nil
	}
	host := dstIP.String()
	port := dstPort
	listenIP := "127.0.0.1"
	if dstIP.To4() == nil {
		listenIP = "::1"
	}
	r, err := relay.NewAddr(rp.d, mapper.New(), mapper.Target{Host: host, Port: port}, listenIP, rp.log)
	if err != nil {
		rp.log.Warn("relay create failed; passing through", "dst", key, "err", err)
		rp.byTgt[key] = nil
		return nil
	}
	e := &relayEntry{r: r, origIP: dstIP, origPort: dstPort, proto: proto, v6: dstIP.To4() == nil}
	rp.byTgt[key] = e
	rp.all = append(rp.all, r)
	return e
}

// closeAll tears every relay down.
func (rp *relayPool) closeAll() {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	for _, r := range rp.all {
		r.Close()
	}
	rp.all = nil
}
