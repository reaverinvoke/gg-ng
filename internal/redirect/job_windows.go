//go:build windows

// Job Object management: the child runs inside a job that kills the whole
// tree when gg-ng exits (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), and PID
// membership is checked with IsProcessInJob, cached per PID.
package redirect

import (
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winJob wraps a Job Object handle plus a PID membership cache.
type winJob struct {
	h      windows.Handle
	mu     sync.Mutex
	known  map[uint32]bool // pid -> in job (as of last check)
	closed bool
}

// JOBOBJECT_EXTENDED_LIMIT_INFORMATION constants (winnt.h).
const (
	jobObjLimitKillOnJobClose = 0x2000
	jobObjBasicLimitValid     = 0x0001
	jobObjExtendedLimitValid  = 0x8000
)

// jobObjectExtendedLimitInformation is the JobObjectInformationClass for
// QueryInformationJobObject / SetInformationJobObject.
const jobObjectExtendedLimitInformation = 9

// jobBasicLimit mirrors JOBOBJECT_BASIC_LIMIT_INFORMATION (winnt.h), laid
// out field-for-field with explicit padding to match the C ABI on both
// 386 and amd64/arm64 (alignof(ULONG_PTR) = pointer width).
type jobBasicLimit struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	_pad32                  uint32 // align MinimumWorkingSetSize to pointer
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	_pad36                  uint32 // align Affinity
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

// jobIoCounters mirrors IO_COUNTERS (six ULONG_PTR counters).
type jobIoCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// jobExtendedLimit mirrors JOBOBJECT_EXTENDED_LIMIT_INFORMATION exactly:
// BasicLimitInformation, ProcessMemoryLimit, IoInfo[48 bytes].
type jobExtendedLimit struct {
	BasicLimitInformation jobBasicLimit
	ProcessMemoryLimit    uintptr
	IoInfo                jobIoCounters
}

// createKillOnCloseJob creates the job and sets KILL_ON_JOB_CLOSE.
func createKillOnCloseJob() (*winJob, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	info := jobExtendedLimit{
		BasicLimitInformation: jobBasicLimit{
			LimitFlags: jobObjBasicLimitValid | jobObjExtendedLimitValid | jobObjLimitKillOnJobClose,
		},
	}
	if unsafe.Sizeof(info) != jobStructSize() {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("internal error: JOBOBJECT_EXTENDED_LIMIT_INFORMATION size %d != expected %d (ABI drift)",
			unsafe.Sizeof(info), jobStructSize())
	}
	r, _, e := procSetInformationJobObject.Call(
		uintptr(h),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if r == 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("SetInformationJobObject: %w", e)
	}
	return &winJob{h: h, known: map[uint32]bool{}}, nil
}

// assign adds a process to the job. Windows auto-adds every process the
// assigned one creates later (no breakaway by default).
func (j *winJob) assign(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	r, _, e := procAssignProcessToJobObject.Call(uintptr(j.h), uintptr(h))
	if r == 0 {
		return fmt.Errorf("AssignProcessToJobObject: %w", e)
	}
	return nil
}

// cachedContains reports whether pid belongs to the job, caching the
// IsProcessInJob answer (flows arrive in bursts of the same PIDs).
func (j *winJob) cachedContains(pid uint32) bool {
	j.mu.Lock()
	if v, ok := j.known[pid]; ok {
		j.mu.Unlock()
		return v
	}
	j.mu.Unlock()
	in := j.contains(pid)
	j.mu.Lock()
	j.known[pid] = in
	j.mu.Unlock()
	return in
}

// contains performs the raw IsProcessInJob query.
func (j *winJob) contains(pid uint32) bool {
	if j.isClosed() {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var result int32
	r, _, _ := procIsProcessInJob.Call(uintptr(h), uintptr(j.h), uintptr(unsafe.Pointer(&result)))
	return r != 0 && result != 0
}

// isClosed reports whether close() already ran.
func (j *winJob) isClosed() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closed
}

// close terminates the job: every process inside dies with the handle.
func (j *winJob) close() {
	j.mu.Lock()
	if j.closed {
		j.mu.Unlock()
		return
	}
	j.closed = true
	j.mu.Unlock()
	windows.CloseHandle(j.h)
}

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modKernel32.NewProc("AssignProcessToJobObject")
	procIsProcessInJob           = modKernel32.NewProc("IsProcessInJob")
)

// Compile-time ABI size guards: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is
// 144 bytes on 64-bit (winnt.h), 112 on 32-bit. A mismatch would corrupt
// SetInformationJobObject's view of the buffer.
const (
	_jobSize64 = 144
	_jobSize32 = 112
)

// jobStructSize picks the expected size for the current arch.
func jobStructSize() uintptr {
	if ^uintptr(0)>>32 == 0 {
		return _jobSize32
	}
	return _jobSize64
}
