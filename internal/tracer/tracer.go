// Package tracer follows a child process with ptrace and rewrites its
// connect() syscalls to point at the local relay.
//
// Technique (clean room, documented ptrace semantics):
//  1. The child is started with SysProcAttr.Ptrace = true, so it stops
//     at execve.
//  2. PTRACE_SETOPTIONS EXITKILL makes the child die with us.
//  3. The trace loop runs PTRACE_SYSCALL; at syscall-ENTER for connect()
//     the child's sockaddr is read with PTRACE_PEEKDATA, and when the
//     target should be proxied the sockaddr is rewritten in place to the
//     relay's loopback endpoint (PTRACE_POKEDATA) before the syscall runs.
//
// The application never sees an error, believes it connected to the
// original target, and the relay maps the loopback port back to the true
// destination. Only AF_INET/AF_INET6 stream connect() is rewritten;
// everything else passes through untouched (safe default).
package tracer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/gg-ng/gg-ng/internal/mapper"
	"github.com/gg-ng/gg-ng/internal/relay"
	"golang.org/x/sys/unix"
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// BypassFunc decides whether a destination should bypass the proxy.
type BypassFunc func(host string, port uint16) bool

// Tracer manages one traced child and its relays.
type Tracer struct {
	cmd    *exec.Cmd
	pid    int
	log    *slog.Logger
	m      *mapper.Mapper
	bypass BypassFunc
	d      Dialer
	// seenExec suppresses the synthetic SIGTRAP of the first execve stop
	// only; later traps (breakpoints, real traps) are forwarded.
	seenExec map[int]bool
	// live tracks every traced tid, so teardown can kill stragglers.
	live   map[int]bool
	mu     sync.Mutex
	relays []*relay.Relay
}

// Dialer is the subset of dialer.Dialer the tracer needs (avoids an import
// cycle and keeps the package testable with fakes).
type Dialer interface {
	DialContext(ctx context.Context, network, host string, port uint16) (net.Conn, error)
}

// Options configures a Tracer.
type Options struct {
	Bypass BypassFunc
	Log    *slog.Logger
	Dialer Dialer
}

// New prepares the tracer around a fully configured exec.Cmd. The cmd is
// NOT started yet; Run() starts it and fills the pid.
func New(cmd *exec.Cmd, opts Options) *Tracer {
	return &Tracer{
		cmd:      cmd,
		log:      opts.Log,
		m:        mapper.New(),
		bypass:   opts.Bypass,
		d:        opts.Dialer,
		seenExec: map[int]bool{},
		live:     map[int]bool{},
	}
}

// Command builds an exec.Cmd that will stop at execve for tracing.
func Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	return cmd
}

// Run starts the child and traces it until it exits. The returned error is
// the child's exit status (nil on code 0). Run reaps the child itself;
// do not call cmd.Wait() afterwards.
func (t *Tracer) Run() error {
	if err := t.cmd.Start(); err != nil {
		return fmt.Errorf("start child: %w", err)
	}
	t.pid = t.cmd.Process.Pid
	// EXITKILL: tracees die with us. TRACESYSGOOD: syscall stops carry
	// SIGTRAP|0x80 so they cannot be confused with real traps.
	// TRACECLONE/TRACEFORK: Go programs dial from worker threads spawned
	// via clone(); without following them those connects escape the
	// rewrite (this is what makes Go programs hard for proxychains).
	// TRACEEXEC: execs stop with an explicit event instead of a bare trap —
	// but only if the options are installed BEFORE the child execs, which
	// is why the initial SIGSTOP of TRACEME is consumed here first.
	const opts = unix.PTRACE_O_EXITKILL |
		unix.PTRACE_O_TRACESYSGOOD |
		unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEEXEC
	// Consume the initial SIGSTOP so setoptions wins the race against exec.
	var st unix.WaitStatus
	if wpid, err := unix.Wait4(t.pid, &st, 0, nil); err == nil && wpid == t.pid && st.Stopped() {
		if err := unix.PtraceSetOptions(t.pid, opts); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("ptrace setoptions: %w", err)
		}
		// Resume with syscall tracing from the very first instruction after
		// the (not yet happened) exec.
		if err := unix.PtraceSyscall(t.pid, 0); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("ptrace syscall: %w", err)
		}
	} else if err := unix.PtraceSetOptions(t.pid, opts); err != nil && !errors.Is(err, unix.ESRCH) {
		// Child already died or never stopped; fall into the loop to reap it.
		_ = err
	}
	return t.traceLoop()
}

// traceLoop waits on ALL traced threads (-1 + __WALL). Every thread's
// syscall-enter connect() is a rewrite candidate; threads arriving via
// clone/fork are traced automatically.
func (t *Tracer) traceLoop() error {
	// started marks tids that have reached their first event/syscall stop (so
	// a bare SIGTRAP before that is the synthetic exec trap; later traps are
	// real program traps and forwarded).
	started := map[int]bool{}
	var regs unix.PtraceRegs
	for {
		var status unix.WaitStatus
		wpid, err := unix.Wait4(-1, &status, unix.WALL, nil)
		if err != nil {
			return fmt.Errorf("wait: %w", err)
		}
		if wpid <= 0 {
			continue
		}
		t.live[wpid] = true
		if status.Exited() || status.Signaled() {
			delete(t.live, wpid)
			if wpid == t.pid {
				t.closeRelays()
				t.reapRemaining()
				if status.Signaled() {
					return fmt.Errorf("child killed by signal %s", status.Signal())
				}
				if code := status.ExitStatus(); code != 0 {
					return fmt.Errorf("child exited with code %d", code)
				}
				return nil
			}
			// A worker thread or forked child ended; keep going.
			delete(started, wpid)
			continue
		}
		if !status.Stopped() {
			continue
		}
		sig := status.StopSignal()
		event := int(uint32(status) >> 16)
		switch {
		case event == unix.PTRACE_EVENT_CLONE || event == unix.PTRACE_EVENT_FORK:
			// The new thread/child is auto-attached and will report its own
			// initial SIGSTOP; resume the parent. Event stops carry no
			// pending signal, so the trap is suppressed (signal 0).
			started[wpid] = true
			_ = unix.PtraceSyscall(wpid, 0)
		case event == unix.PTRACE_EVENT_EXEC:
			// Exec completed; resume into the new image. No pending signal.
			started[wpid] = true
			_ = unix.PtraceSyscall(wpid, 0)
		case sig == syscall.SIGTRAP|0x80: // syscall stop (TRACESYSGOOD)
			started[wpid] = true
			if err := unix.PtraceGetRegs(wpid, &regs); err == nil {
				// Enter detection by register state (robust against threads
				// cloned mid-syscall, where enter/exit toggling desyncs): on
				// x86-64 a syscall-enter stop has Rax == -ENOSYS (the kernel
				// hasn't executed the call yet).
				if isSyscallEnter(&regs) {
					t.rewriteConnect(wpid, &regs)
				}
			}
			_ = unix.PtraceSyscall(wpid, 0)
		case sig == syscall.SIGTRAP:
			// Bare trap with no event: the synthetic stop raised by
			// PTRACE_TRACEME's exec. Resume with PTRACE_CONT and the signal
			// suppressed; switching to PTRACE_SYSCALL here makes the kernel
			// re-raise the pending trap forever. Real program traps after
			// this point are delivered (forwarded) normally.
			if !started[wpid] {
				_ = unix.PtraceCont(wpid, 0)
			} else {
				_ = unix.PtraceSyscall(wpid, int(sig))
			}
		case sig == syscall.SIGSTOP:
			// Group-stop / initial stop of a fresh thread: resume with the
			// signal suppressed (re-sending SIGSTOP would re-stop it).
			_ = unix.PtraceSyscall(wpid, 0)
		default:
			// Forward genuine signals (SIGURG powers Go's preemption).
			_ = unix.PtraceSyscall(wpid, int(sig))
		}
	}
}

// isSyscallEnter reports whether a syscall stop is the entry half, using
// the x86-64 convention Rax == -ENOSYS at enter (the kernel stub writes it
// before executing). This survives threads created mid-syscall, unlike
// toggling per-tid state.
func isSyscallEnter(regs *unix.PtraceRegs) bool {
	return int64(regs.Rax) == -int64(unix.ENOSYS)
}

// reapRemaining kills leftover tracees (threads outliving the main thread
// would otherwise sit stopped forever) and drains their exit statuses
// without blocking: a bounded WNOHANG sweep.
func (t *Tracer) reapRemaining() {
	t.mu.Lock()
	tids := make([]int, 0, len(t.live))
	for tid := range t.live {
		tids = append(tids, tid)
	}
	t.mu.Unlock()
	for _, tid := range tids {
		if tid != t.pid {
			_ = syscall.Kill(tid, syscall.SIGKILL)
		}
	}
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		var st unix.WaitStatus
		wpid, err := unix.Wait4(-1, &st, unix.WNOHANG|unix.WALL, nil)
		if err != nil || wpid <= 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
}

// closeRelays shuts every relay down.
func (t *Tracer) closeRelays() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.relays {
		r.Close()
	}
	t.relays = nil
}

// addRelay registers a relay for teardown.
func (t *Tracer) addRelay(r *relay.Relay) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.relays = append(t.relays, r)
}

// rewriteConnect is invoked at connect() syscall-enter: read the sockaddr,
// maybe create a relay, and rewrite the sockaddr in the child's memory.
func (t *Tracer) rewriteConnect(pid int, regs *unix.PtraceRegs) {
	if regs.Orig_rax != unix.SYS_CONNECT {
		return
	}
	sockaddrPtr := uintptr(regs.Rsi)
	addrlen := regs.Rdx
	if addrlen < 16 {
		return
	}
	family, port, host, ok := readSockaddr(pid, sockaddrPtr, addrlen)
	if !ok {
		return
	}
	if t.bypass != nil && t.bypass(host, port) {
		return
	}
	r, err := relay.New(t.d, t.m, mapper.Target{Host: host, Port: port}, t.log)
	if err != nil {
		t.log.Warn("relay create failed", "err", err)
		return
	}
	t.addRelay(r)
	if err := writeSockaddr(pid, sockaddrPtr, family, r.Port()); err != nil {
		r.Close()
		t.log.Warn("sockaddr rewrite failed", "err", err)
	}
}

// readSockaddr pulls a sockaddr_in/in6 out of the child's memory.
func readSockaddr(pid int, addr uintptr, addrlen uint64) (family uint16, port uint16, host string, ok bool) {
	n := int(addrlen)
	if n > 64 {
		n = 64
	}
	buf := make([]byte, n)
	word := make([]byte, 8)
	read := 0
	for read < n {
		if _, err := unix.PtracePeekData(pid, addr+uintptr(read), word); err != nil {
			return 0, 0, "", false
		}
		chunk := n - read
		if chunk > 8 {
			chunk = 8
		}
		copy(buf[read:read+chunk], word[:chunk])
		read += 8
	}
	family = binary.LittleEndian.Uint16(buf[0:2])
	port = binary.BigEndian.Uint16(buf[2:4])
	switch family {
	case unix.AF_INET:
		if len(buf) < 8 {
			return 0, 0, "", false
		}
		return family, port, net.IP(buf[4:8]).String(), true
	case unix.AF_INET6:
		if len(buf) < 24 {
			return 0, 0, "", false
		}
		return family, port, net.IP(buf[8:24]).String(), true
	}
	return 0, 0, "", false
}

// writeSockaddr rewrites the sockaddr in the child's memory to the relay's
// loopback endpoint, preserving the family. Only whole words are poked;
// the trailing bytes of sockaddr_in (8 bytes of zero) are rewritten with
// the same word-aligned strategy.
func writeSockaddr(pid int, addr uintptr, family uint16, newPort uint16) error {
	switch family {
	case unix.AF_INET:
		// word 0: family, port, 127.0.0.1
		w := make([]byte, 8)
		binary.LittleEndian.PutUint16(w[0:2], family)
		binary.BigEndian.PutUint16(w[2:4], newPort)
		copy(w[4:8], []byte{127, 0, 0, 1})
		_, err := unix.PtracePokeData(pid, addr, w)
		return err
	case unix.AF_INET6:
		// word 0: family, port, flowinfo(0)
		w0 := make([]byte, 8)
		binary.LittleEndian.PutUint16(w0[0:2], family)
		binary.BigEndian.PutUint16(w0[2:4], newPort)
		if _, err := unix.PtracePokeData(pid, addr, w0); err != nil {
			return err
		}
		// words 1..2: ::1
		w1 := make([]byte, 8)
		w2 := make([]byte, 8)
		w2[7] = 1
		if _, err := unix.PtracePokeData(pid, addr+8, w1); err != nil {
			return err
		}
		_, err := unix.PtracePokeData(pid, addr+16, w2)
		return err
	}
	return errors.New("unsupported family for rewrite")
}

// unused keeps the unsafe import honest for future peek/poke batching.
var _ = unsafe.Sizeof(0)
