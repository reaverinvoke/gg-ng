//go:build linux

package tracer

// amd64 register plumbing for the seccomp injection.

import "golang.org/x/sys/unix"

const auditArchX8664 = 0xc000003e

// seccompArch returns the AUDIT_ARCH constant and the syscall-instruction
// length (used to rewind the IP after the injected syscalls).
func seccompArch() (uint32, int, bool) {
	return auditArchX8664, 2, true
}

func auditArch() uint32 { return auditArchX8664 }

// regArgs extracts the six syscall arguments from amd64 registers (the
// fallback path when PTRACE_GET_SYSCALL_INFO is unavailable).
func regArgs(regs *unix.PtraceRegs) [6]uint64 {
	return [6]uint64{regs.Rdi, regs.Rsi, regs.Rdx, regs.R10, regs.R8, regs.R9}
}

// isSyscallEnter reports the x86-64 entry convention: Rax == -ENOSYS.
func isSyscallEnter(regs *unix.PtraceRegs) bool {
	return int64(regs.Rax) == -int64(unix.ENOSYS)
}

// fallbackNrArgs returns (nr, args, isEnter) from raw amd64 registers.
func fallbackNrArgs(regs *unix.PtraceRegs) (int64, [6]uint64, bool) {
	if !isSyscallEnter(regs) {
		return 0, [6]uint64{}, false
	}
	return int64(regs.Orig_rax), regArgs(regs), true
}

// setSeccompRegs re-points the pending syscall at nr with three arguments.
func setSeccompRegs(regs *unix.PtraceRegs, nr int64, a0, a1, a2 uintptr) {
	regs.Orig_rax = uint64(nr)
	regs.Rax = uint64(nr)
	regs.Rdi, regs.Rsi, regs.Rdx = uint64(a0), uint64(a1), uint64(a2)
	regs.R10, regs.R8, regs.R9 = 0, 0, 0
}

// rewindIP moves RIP back over the 2-byte syscall instruction.
func rewindIP(regs *unix.PtraceRegs, rewind int) {
	regs.Rip -= uint64(rewind)
}
