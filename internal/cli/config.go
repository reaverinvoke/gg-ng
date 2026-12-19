package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

// newConfigCommand builds `gg-ng config` (list/write/unset, gg-compatible).
// Wired up for real in milestone M1.
func newConfigCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config [key | -w key=value | -u key]",
		Short: "Read or write persistent configuration",
		Long: "Read or write persistent configuration.\n\n" +
			"  gg-ng config                       # list all settings\n" +
			"  gg-ng config subscription          # read one key\n" +
			"  gg-ng config -w subscription=URL   # write one key\n" +
			"  gg-ng config -u subscription       # unset one key",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return errors.New("config subcommand: implemented in milestone M1")
		},
	}
	cmd.Flags().StringP("write", "w", "", "write a key=value pair")
	cmd.Flags().StringP("unset", "u", "", "unset a key")
	return cmd
}
