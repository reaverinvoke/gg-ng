//go:build linux

package tracer

// Optional seccomp-accelerated tracing: instead of stopping on every
// syscall (PTRACE_SYSCALL), a BPF filter installed inside the child at the
// exec stop flags only connect/sendto/sendmsg with SECCOMP_RET_TRACE, and
// the tracer resumes everything else with PTRACE_CONT. For syscall-heavy
// programs (node, java) this removes the vast majority of ptrace stops.
//
// Technique (classic strace-style syscall redirection): at the execve
// syscall-entry stop, re-point the pending syscall at prctl(PR_SET_NO_NEW_
// PRIVS) and seccomp(SECCOMP_SET_MODE_FILTER) by rewriting the registers,
// running each, then restoring the original registers with the instruction
// pointer rewound so the real execve re-executes. If anything fails,
// tracing transparently falls back to the full-syscall path.

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	prSetNoNewPrivs = 38

	// ptraceOptSeccomp is PTRACE_O_SECCOMP (0x10000000); x/sys does not
	// export the option constant yet.
	ptraceOptSeccomp = 0x10000000

	seccompSetModeFilter = 1
	seccompRetTrace      = 0x7ff00000
	seccompRetAllow      = 0x7fff0000
)

// seccompFilter builds the BPF program: TRACE on connect/sendto/sendmsg
// (native arch only), ALLOW on everything else.
func seccompFilter(nrConnect, nrSendto, nrSendmsg uint32) []unix.SockFilter {
	return []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4}, // arch
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 4, K: auditArch()},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, Jf: 0, K: nrConnect},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: nrSendto},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: nrSendmsg},
		{Code: unix.BPF_RET | unix.BPF_K, K: seccompRetAllow},
		{Code: unix.BPF_RET | unix.BPF_K, K: seccompRetTrace},
	}
}

// installSeccompFilter injects PR_SET_NO_NEW_PRIVS + the BPF filter into
// the stopped child.
func (t *Tracer) installSeccompFilter(pid int) error {
	_, rewind, ok := seccompArch()
	if !ok {
		return fmt.Errorf("seccomp mode unsupported on %s", runtime.GOARCH)
	}
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return err
	}
	orig := regs

	// Re-point the pending execve syscall at another syscall, run it, and
	// restore with the IP rewound so the real syscall re-executes.
	run := func(nr int64, a0, a1, a2 uintptr) error {
		setSeccompRegs(&regs, nr, a0, a1, a2)
		if err := unix.PtraceSetRegs(pid, &regs); err != nil {
			return err
		}
		if err := unix.PtraceSyscall(pid, 0); err != nil {
			return err
		}
		var st unix.WaitStatus
		_, err := unix.Wait4(-1, &st, unix.WALL, nil)
		return err
	}

	rewindIP(&orig, rewind)
	// 1. PR_SET_NO_NEW_PRIVS = 1 (required for unprivileged filters).
	if err := run(int64(unix.SYS_PRCTL), prSetNoNewPrivs, 1, 0); err != nil {
		return err
	}
	// 2. seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog).
	filters := seccompFilter(uint32(unix.SYS_CONNECT), uint32(unix.SYS_SENDTO), uint32(unix.SYS_SENDMSG))
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	if err := run(int64(unix.SYS_SECCOMP), seccompSetModeFilter, 0, uintptr(unsafe.Pointer(&prog))); err != nil {
		return err
	}
	// Restore the original execve registers with the rewound IP.
	return unix.PtraceSetRegs(pid, &orig)
}
