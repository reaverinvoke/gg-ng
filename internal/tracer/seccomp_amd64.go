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
