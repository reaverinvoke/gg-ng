package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gg-ng/gg-ng/internal/buildinfo"
	"github.com/gg-ng/gg-ng/internal/exitcode"
)

// commandConfig gathers every user-facing knob for one invocation.
type commandConfig struct {
	Seccomp     bool
	BypassCIDRs string

	Node         string
	Subscription string
	Select       string
	LogLevel     string
	ProxyDNS     bool
	BypassDNS    bool
	NoUDP        bool
	TestNode     bool
	ConfigFile   string
}

// newCommandConfig returns the zero value; the wrap path layers config
// file and environment on top when resolving the node.
func newCommandConfig() *commandConfig { return &commandConfig{} }

// Execute builds the command tree and dispatches. The root command is a
// "precommand" (like gg / proxychains): everything after the flags is an
// arbitrary external command, so dispatch is done manually — cobra's
// subcommand matcher would reject unknown first tokens.
func Execute() error {
	root := NewRootCommand()
	root.AddCommand(
		newVersionCommand(),
		newConfigCommand(),
	)
	root.SetHelpCommand(&cobra.Command{Hidden: true})

	args := os.Args[1:]
	pos := firstPositional(root, args)
	if pos < 0 || pos >= len(args) || isSubCommand(root, args[pos]) {
		// A built-in subcommand (or nothing to run): let cobra handle it.
		return root.Execute()
	}
	// External command: parse our flags, then hand the rest to the wrap.
	if err := root.ParseFlags(args[:pos]); err != nil {
		return err
	}
	cfg := commandConfigFromFlags(root)
	if err := runWrap(cfg, args[pos:]); err != nil {
		// Propagate the child's exit status like a shell wrapper should:
		// `gg-ng sh -c 'exit 3'` exits 3. Any other error is our own.
		var ec exitcode.Error
		if errors.As(err, &ec) {
			os.Exit(ec.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	return nil
}

// firstPositional returns the index in args of the first token that is not
// a flag and not a value consumed by the preceding flag.
func firstPositional(root *cobra.Command, args []string) int {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return i + 1
		}
		if strings.HasPrefix(tok, "--") {
			if !strings.Contains(tok, "=") && flagTakesValue(root, tok[2:], false) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			name := strings.SplitN(strings.TrimPrefix(tok, "-"), "=", 2)[0]
			if !strings.Contains(tok, "=") && flagTakesValue(root, name, true) {
				i++
			}
			continue
		}
		return i
	}
	return -1
}

// flagTakesValue reports whether the named flag consumes the next token.
func flagTakesValue(root *cobra.Command, name string, short bool) bool {
	fs := root.PersistentFlags()
	var f *pflag.Flag
	if short {
		f = fs.ShorthandLookup(name)
	} else {
		f = fs.Lookup(name)
	}
	return f != nil && f.Value.Type() != "bool"
}

// isSubCommand reports whether name matches a registered subcommand.
func isSubCommand(root *cobra.Command, name string) bool {
	for _, c := range root.Commands() {
		if c.Name() == name {
			return true
		}
	}
	return false
}

// commandConfigFromFlags builds the commandConfig from parsed flags.
func commandConfigFromFlags(root *cobra.Command) *commandConfig {
	cfg := &commandConfig{}
	fs := root.PersistentFlags()
	get := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	cfg.Node = get("node")
	cfg.Subscription = get("subscription")
	cfg.Select = get("select")
	cfg.LogLevel = get("loglevel")
	cfg.BypassDNS, _ = fs.GetBool("bypass-dns")
	cfg.NoUDP, _ = fs.GetBool("no-udp")
	cfg.ConfigFile = get("config")
	cfg.Seccomp, _ = fs.GetBool("seccomp")
	cfg.BypassCIDRs = get("bypass-cidrs")
	return cfg
}

// newVersionCommand builds `gg-ng version`.
func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print gg-ng version and build info",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "gg-ng version %s (commit %s, %s)\n",
				buildinfo.Version, buildinfo.Commit, buildinfo.GoVersion)
		},
	}
}
