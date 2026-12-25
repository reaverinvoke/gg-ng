//go:build linux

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
	"github.com/gg-ng/gg-ng/internal/exitcode"
	"github.com/gg-ng/gg-ng/internal/mapper"
	"github.com/gg-ng/gg-ng/internal/relay"
	"golang.org/x/sys/unix"
	"log/slog"
	"net"
	"os/exec"
	"runtime"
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
	opts   Options
	m      *mapper.Mapper
	bypass BypassFunc
	d      Dialer
	// seenExec suppresses the synthetic SIGTRAP of the first execve stop
	// only; later traps (breakpoints, real traps) are forwarded.
	seenExec map[int]bool
	// live tracks every traced tid, so teardown can kill stragglers.
	live      map[int]bool
	seccompOn bool
	mu        sync.Mutex
	relays    []*relay.Relay
	// relaysByTarget reuses one relay (and its UDP session) per target.
	relaysByTarget map[mapper.Target]*relay.Relay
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
	// Seccomp enables the accelerated mode: only connect/sendto/sendmsg
	// stop the tracee (see seccomp.go). Falls back automatically when the
	// kernel or architecture does not support it.
	Seccomp bool
}

// New prepares the tracer around a fully configured exec.Cmd. The cmd is
// NOT started yet; Run() starts it and fills the pid.
func New(cmd *exec.Cmd, opts Options) *Tracer {
	return &Tracer{
		cmd:            cmd,
		log:            opts.Log,
		opts:           opts,
		m:              mapper.New(),
		bypass:         opts.Bypass,
		d:              opts.Dialer,
		seenExec:       map[int]bool{},
		live:           map[int]bool{},
		relaysByTarget: map[mapper.Target]*relay.Relay{},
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
	// Ptrace tracer relationships are recorded against the OS THREAD that
	// forked the child (TRACEME binds the parent task, and every ptrace
	// request must come from that same task). Go migrates goroutines
	// between threads freely — under network load (relays spinning up
	// threads) the trace loop can land on a different thread, every
	// PTRACE_SYSCALL returns ESRCH and the whole child tree freezes.
	// Pinning this goroutine to one thread for the entire run is the
	// standard fix (same approach as Delve).
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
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
	opts := unix.PTRACE_O_EXITKILL |
		unix.PTRACE_O_TRACESYSGOOD |
		unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEEXEC
	if t.opts.Seccomp {
		opts |= ptraceOptSeccomp
	}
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
	// resume resumes a tracee: in seccomp mode every continuation is
	// PTRACE_CONT (the filter brings the tracee back for interesting
	// syscalls only); otherwise PTRACE_SYSCALL keeps single-stepping.
	resume := func(pid int, sig int) error {
		if t.seccompOn {
			return unix.PtraceCont(pid, sig)
		}
		return unix.PtraceSyscall(pid, sig)
	}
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
					return exitcode.Error{Code: code}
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
			_ = resume(wpid, 0)
		case event == unix.PTRACE_EVENT_EXEC:
			// Exec completed; resume into the new image. No pending signal.
			started[wpid] = true
			_ = resume(wpid, 0)
		case event == unix.PTRACE_EVENT_SECCOMP && t.seccompOn:
			// The BPF filter trapped an interesting syscall: rewrite it and
			// let the syscall execute (PTRACE_CONT — no exit stop follows).
			started[wpid] = true
			if nr, args, ok := syscallEnterInfo(wpid); ok {
				t.handleSyscallEnter(wpid, nr, args)
			}
			_ = unix.PtraceCont(wpid, 0)
		case sig == syscall.SIGTRAP|0x80: // syscall stop (TRACESYSGOOD)
			started[wpid] = true
			// Preferred: PTRACE_GET_SYSCALL_INFO — arch-independent entry
			// detection (works on 386/arm/riscv too). Falls back to the
			// x86-64 Rax == -ENOSYS register convention when the kernel
			// lacks the op (or the thread was cloned mid-syscall).
			if nr, args, ok := syscallEnterInfo(wpid); ok {
				t.handleSyscallEnter(wpid, nr, args)
			} else if err := unix.PtraceGetRegs(wpid, &regs); err == nil {
				if nr, args, enter := fallbackNrArgs(&regs); enter {
					_ = nr
					_ = args
					t.handleSyscallEnter(wpid, nr, args)
				}
			}
			_ = resume(wpid, 0)
		case sig == syscall.SIGTRAP:
			// Bare trap with no event: the synthetic stop raised by
			// PTRACE_TRACEME's exec. Resume with PTRACE_CONT and the signal
			// suppressed; switching to PTRACE_SYSCALL here makes the kernel
			// re-raise the pending trap forever. Real program traps after
			// this point are delivered (forwarded) normally.
			if !started[wpid] {
				_ = unix.PtraceCont(wpid, 0)
			} else {
				_ = resume(wpid, int(sig))
			}
		case sig == syscall.SIGSTOP:
			// Group-stop / initial stop of a fresh thread: resume with the
			// signal suppressed (re-sending SIGSTOP would re-stop it).
			_ = resume(wpid, 0)
		default:
			// Forward genuine signals (SIGURG powers Go's preemption).
			_ = resume(wpid, int(sig))
		}
	}
}

// isSyscallEnter reports whether a syscall stop is the entry half, using
// the x86-64 convention Rax == -ENOSYS at enter (the kernel stub writes it
// before executing). This survives threads created mid-syscall, unlike
// toggling per-tid state.
// ptraceSyscallInfo mirrors the kernel's struct ptrace_syscall_info
// (PTRACE_GET_SYSCALL_INFO, op 0x420e).
type ptraceSyscallInfo struct {
	Op                 uint8
	_                  [3]byte
	Arch               uint32
	InstructionPointer uint64
	StackPointer       uint64
	Nr                 uint64
	Args               [6]uint64
}

const (
	ptraceGetSyscallInfo = 0x420e
	ptrSyscallInfoEntry  = 1
)

// syscallEnterInfo asks the kernel whether this stop is a syscall-entry and
// returns the syscall number and arguments. ok=false means the kernel does
// not support PTRACE_GET_SYSCALL_INFO (fall back to register heuristics).
func syscallEnterInfo(pid int) (nr int64, args [6]uint64, ok bool) {
	var info ptraceSyscallInfo
	size := unsafe.Sizeof(info)
	r1, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(ptraceGetSyscallInfo),
		uintptr(pid), size, uintptr(unsafe.Pointer(&info)), 0, 0)
	if errno != 0 || r1 < 24 {
		return 0, args, false
	}
	if info.Op != ptrSyscallInfoEntry {
		return 0, args, false
	}
	return int64(info.Nr), info.Args, true
}

// handleSyscallEnter dispatches the intercepted syscalls. The syscall
// numbers come from unix.SYS_* (arch-correct), which is what makes this
// portable beyond amd64.
func (t *Tracer) handleSyscallEnter(pid int, nr int64, args [6]uint64) {
	switch nr {
	case int64(unix.SYS_CONNECT):
		t.rewriteSockaddrArg(pid, uintptr(args[1]), args[2])
	case int64(unix.SYS_SENDTO):
		t.rewriteSockaddrArg(pid, uintptr(args[4]), args[5])
	case int64(unix.SYS_SENDMSG):
		t.rewriteSendmsg(pid, uintptr(args[1]))
	}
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

// rewriteSockaddrArg inspects a (sockaddr*, addrlen) argument pair and
// rewrites it when the target should be proxied.
func (t *Tracer) rewriteSockaddrArg(pid int, sockaddrPtr uintptr, addrlen uint64) {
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
	r, err := t.relayForTarget(mapper.Target{Host: host, Port: port})
	if err != nil {
		t.log.Warn("relay create failed", "err", err)
		return
	}
	if err := writeSockaddr(pid, sockaddrPtr, family, r.Port()); err != nil {
		// ESRCH here means the tracee thread died between the syscall
		// stop and the poke: the connect never completes, so nothing
		// leaks; keep the tracer loop alive and keep going.
		t.log.Debug("sockaddr rewrite failed", "err", err)
	}
}

// rewriteSendmsg rewrites the destination sockaddr pointed to by the
// msghdr's msg_name field (DNS resolvers and QUIC stacks use sendmsg).
func (t *Tracer) rewriteSendmsg(pid int, msghdrPtr uintptr) {
	// struct msghdr (linux/amd64): msg_name (8), msg_namelen (4), pad (4).
	buf := make([]byte, 16)
	if _, err := unix.PtracePeekData(pid, msghdrPtr, buf); err != nil {
		return
	}
	namePtr := binary.LittleEndian.Uint64(buf[0:8])
	nameLen := binary.LittleEndian.Uint32(buf[8:12])
	if namePtr == 0 || nameLen < 16 {
		return
	}
	t.rewriteSockaddrArg(pid, uintptr(namePtr), uint64(nameLen))
}

// relayForTarget returns a (possibly reused) relay for a target; reusing a
// relay keeps the UDP session and its mapping alive across syscalls.
func (t *Tracer) relayForTarget(target mapper.Target) (*relay.Relay, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.relaysByTarget[target]; ok && !r.Closed() {
		return r, nil
	}
	// IPv6 targets must reach the relay on ::1: writeSockaddr preserves
	// the address family when it pokes the rewritten sockaddr.
	listenIP := "127.0.0.1"
	if ip := net.ParseIP(target.Host); ip != nil && ip.To4() == nil {
		listenIP = "::1"
	}
	r, err := relay.NewAddr(t.d, t.m, target, listenIP, t.log)
	if err != nil {
		return nil, err
	}
	t.relays = append(t.relays, r)
	t.relaysByTarget[target] = r
	return r, nil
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
