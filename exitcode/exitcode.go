// Package exitcode carries the child process exit status through the
// wrapper stack so the CLI can propagate it as its own exit code
// (like proxychains/gg do): `gg-ng false` exits 1, `gg-ng sh -c 'exit 3'`
// exits 3.
package exitcode

import "fmt"

// Error reports the wrapped child's exit status. Signals are reported as
// 128+sign like shells do.
type Error struct {
	Code int
}

// Error implements error.
func (e Error) Error() string { return fmt.Sprintf("child exited with code %d", e.Code) }

// ExitCode returns the propagated status.
func (e Error) ExitCode() int { return e.Code }
