package cli

import (
	"github.com/spf13/cobra"

	"github.com/gg-ng/gg-ng/internal/buildinfo"
)

// commandConfig gathers every user-facing knob for one invocation.
// It is filled from (in increasing precedence) config file, environment
// and command-line flags, then handed to the runtime.
type commandConfig struct {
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

// newCommandConfig returns the zero value; defaults are applied when the
// config file is loaded (M1).
func newCommandConfig() *commandConfig {
	return &commandConfig{}
}

// Execute builds the command tree and runs it. The returned error has already
// been printed to stderr; the caller only decides the exit code.
func Execute() error {
	root := NewRootCommand()
	root.AddCommand(
		newVersionCommand(),
		newConfigCommand(),
	)
	return root.Execute()
}

// newVersionCommand builds `gg-ng version`.
func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print gg-ng version and build info",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			_ = buildinfo.Version
			cmd.Printf("gg-ng version %s (commit %s, %s)\n",
				buildinfo.Version, buildinfo.Commit, buildinfo.GoVersion)
		},
	}
}
