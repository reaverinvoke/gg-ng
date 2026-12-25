//go:build linux

package tracer

// arm64 register plumbing for the seccomp injection.

import "golang.org/x/sys/unix"

const auditArchARM64 = 0xc00000b7

func seccompArch() (uint32, int, bool) {
	return auditArchARM64, 4, true
}

func auditArch() uint32 { return auditArchARM64 }

// regArgs extracts the syscall arguments from arm64 registers (the
// fallback path when PTRACE_GET_SYSCALL_INFO is unavailable).
func regArgs(regs *unix.PtraceRegs) [6]uint64 {
	var out [6]uint64
	copy(out[:], regs.Regs[:6])
	return out
}

// isSyscallEnter reports the arm64 entry convention: x0 == -ENOSYS.
func isSyscallEnter(regs *unix.PtraceRegs) bool {
	return int64(regs.Regs[0]) == -int64(unix.ENOSYS)
}

// fallbackNrArgs returns (nr, args, isEnter) from raw arm64 registers.
func fallbackNrArgs(regs *unix.PtraceRegs) (int64, [6]uint64, bool) {
	if !isSyscallEnter(regs) {
		return 0, [6]uint64{}, false
	}
	return int64(regs.Regs[8]), regArgs(regs), true
}

func setSeccompRegs(regs *unix.PtraceRegs, nr int64, a0, a1, a2 uintptr) {
	regs.Regs[8] = uint64(nr) // w8 = syscall number on arm64
	regs.Regs[0], regs.Regs[1], regs.Regs[2] = uint64(a0), uint64(a1), uint64(a2)
}

// rewindIP moves PC back over the 4-byte svc instruction.
func rewindIP(regs *unix.PtraceRegs, rewind int) {
	regs.Pc -= uint64(rewind)
}
