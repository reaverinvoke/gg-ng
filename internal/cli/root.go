package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

// NewRootCommand builds the root `gg-ng` command (the proxy wrapper).
func NewRootCommand() *cobra.Command {
	cfg := newCommandConfig()
	root := &cobra.Command{
		Use:   "gg-ng [flags] command [args...]",
		Short: "Prefix any command to route its traffic through a proxy",
		Long: "gg-ng is a clean-room, next-generation rewrite of the go-graft idea:\n" +
			"prefix any command to transparently route its TCP traffic (and, with\n" +
			"relays that support it, UDP) through a local relay connected to your\n" +
			"proxy node.\n\n" +
			"Examples:\n" +
			"  gg-ng --node ss://... git clone https://example.com/repo\n" +
			"  gg-ng curl https://ifconfig.me            # uses config/subscription\n" +
			"  gg-ng config -w subscription=https://...   # persist a setting",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWrap(cfg, args)
		},
	}
	addSharedFlags(root, cfg)
	return root
}

// addSharedFlags registers the flags shared by root and subcommands.
func addSharedFlags(cmd *cobra.Command, cfg *commandConfig) {
	pflags := cmd.PersistentFlags()
	pflags.StringVarP(&cfg.Node, "node", "n", "", "proxy share-link (ss://, socks5://, http://, trojan://, vless://)")
	pflags.StringVar(&cfg.Subscription, "subscription", "", "subscription URL (base64 list, SIP008 JSON or Clash YAML)")
	pflags.StringVarP(&cfg.Select, "select", "s", "", "node selection policy: first|fastest|interactive")
	pflags.StringVarP(&cfg.LogLevel, "loglevel", "l", "", "log level: trace|debug|info|warn|error")
	pflags.BoolVar(&cfg.BypassDNS, "bypass-dns", false, "never route DNS traffic through the proxy")
	pflags.BoolVar(&cfg.NoUDP, "no-udp", false, "disable UDP support in the local relay")
	pflags.StringVar(&cfg.ConfigFile, "config", "", "explicit config file (default: ~/.config/gg-ng/config.toml + $GG_* env)")
}

// runWrap is the main wrapper path: resolve node -> start relay -> trace child.
func runWrap(cfg *commandConfig, args []string) error {
	if len(args) == 0 {
		return errors.New("no command given: gg-ng needs a command to run, e.g. gg-ng curl https://ifconfig.me")
	}
	return errors.New("wrap path not implemented yet")
}
