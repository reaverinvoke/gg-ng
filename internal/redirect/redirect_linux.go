//go:build linux

// Linux backend: the original ptrace tracer, now behind the redirect
// interface. The tracer package itself is unchanged; this file adapts it
// to the platform-neutral Options so the CLI needs no build tags.
package redirect

import (
	"os"
	"os/exec"

	"github.com/gg-ng/gg-ng/internal/tracer"
)

// Command builds an exec.Cmd that stops at execve for tracing (Linux).
func Command(name string, args ...string) *exec.Cmd {
	return tracer.Command(name, args...)
}

// Wrap starts the child under ptrace and blocks until it exits.
func Wrap(spec CommandSpec, opts Options) error {
	cmd := tracer.Command(spec.Path, spec.Args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	tr := tracer.New(cmd, tracer.Options{
		Dialer:  WithoutUDP(opts.Dialer, !opts.NoUDP),
		Log:     opts.Log,
		Bypass:  tracer.BypassFunc(opts.Bypass),
		Seccomp: opts.Seccomp,
	})
	return tr.Run()
}

// Compile-time guards: the neutral function types must stay convertible
// to the tracer's named types (same underlying signature).
var (
	_ tracer.BypassFunc = tracer.BypassFunc(BypassFunc(nil))
	_ tracer.Dialer     = tracer.Dialer(Dialer(nil))
)
