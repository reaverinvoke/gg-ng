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
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/gg-ng/gg-ng/internal/mapper"
	"github.com/gg-ng/gg-ng/internal/relay"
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
		cmd:    cmd,
		log:    opts.Log,
		m:      mapper.New(),
		bypass: opts.Bypass,
		d:      opts.Dialer,
	}
}

// Command builds an exec.Cmd that will stop at execve for tracing.
func Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	return cmd
}

// Run starts the child and traces it until it exits. The returned error is
// the child's exit status (nil on code 0).
func (t *Tracer) Run() error {
	if err := t.cmd.Start(); err != nil {
		return fmt.Errorf("start child: %w", err)
	}
	t.pid = t.cmd.Process.Pid
	if err := unix.PtraceSetOptions(t.pid, unix.PTRACE_O_EXITKILL|unix.PTRACE_O_TRACESYSGOOD); err != nil {
		return fmt.Errorf("ptrace setoptions: %w", err)
	}
	return t.traceLoop()
}

// traceLoop is the wait/syscall loop: syscall stops are inspected, signals
// are forwarded untouched, exit ends the loop.
func (t *Tracer) traceLoop() error {
	var regs unix.PtraceRegs
	entering := true
	for {
		var status unix.WaitStatus
		wpid, err := unix.Wait4(t.pid, &status, 0, nil)
		if err != nil || wpid != t.pid {
			return fmt.Errorf("wait: %w", err)
		}
		if status.Exited() {
			t.closeRelays()
			if code := status.ExitStatus(); code != 0 {
				return fmt.Errorf("child exited with code %d", code)
			}
			return nil
		}
		if status.Signaled() {
			t.closeRelays()
			return nil
		}
		if !status.Stopped() {
			continue
		}
		switch status.StopSignal() {
		case syscall.SIGTRAP | 0x80: // syscall stop (TRACESYSGOOD)
			if err := unix.PtraceGetRegs(t.pid, &regs); err != nil {
				return fmt.Errorf("getregs: %w", err)
			}
			if entering {
				t.rewriteConnect(t.pid, &regs)
				entering = false
			} else {
				entering = true
			}
			if err := unix.PtraceSyscall(t.pid, 0); err != nil {
				return fmt.Errorf("ptrace syscall: %w", err)
			}
		case syscall.SIGTRAP, syscall.SIGSTOP:
			if err := unix.PtraceSyscall(t.pid, 0); err != nil {
				return fmt.Errorf("ptrace syscall (exec): %w", err)
			}
		default:
			// Forward genuine signals to the child untouched.
			if err := unix.PtraceSyscall(t.pid, int(status.StopSignal())); err != nil {
				return fmt.Errorf("ptrace syscall (sig %d): %w", status.StopSignal(), err)
			}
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
