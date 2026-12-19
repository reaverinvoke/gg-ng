package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gg-ng/gg-ng/internal/config"
)

// newConfigCommand builds `gg-ng config`, compatible with gg's keys:
// list all, read one key, -w key=value, -u key.
func newConfigCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config [key | -w key=value | -u key]",
		Short: "Read or write persistent configuration",
		Long: "Read or write persistent configuration (stored in " + config.DefaultPath() + ").\n\n" +
			"  gg-ng config                       # list all settings\n" +
			"  gg-ng config subscription.link     # read one key\n" +
			"  gg-ng config -w subscription.link=https://...   # write one key\n" +
			"  gg-ng config -u subscription.link  # unset one key (back to default)\n\n" +
			"Environment variables (GG_NODE, GG_SUBSCRIPTION, GG_SELECT, GG_NO_UDP,\n" +
			"GG_PROXY_DNS, GG_LOG_LEVEL) override the file; flags override both.",
		Args: cobra.ArbitraryArgs,
		RunE: runConfig,
	}
	cmd.Flags().StringP("write", "w", "", "write a key=value pair")
	cmd.Flags().StringP("unset", "u", "", "unset a key")
	return cmd
}

// runConfig implements the config subcommand semantics.
func runConfig(cmd *cobra.Command, args []string) error {
	write, _ := cmd.Flags().GetString("write")
	unset, _ := cmd.Flags().GetString("unset")
	store, err := config.NewStore(config.DefaultPath())
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}

	switch {
	case write != "":
		key, val, found := strings.Cut(write, "=")
		if !found {
			return fmt.Errorf("-w expects key=value, got %q", write)
		}
		k, err := normalizeKey(key)
		if err != nil {
			return err
		}
		if err := store.Set(k, coerce(store, k, val)); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s=%s\n", k, val)
		return nil

	case unset != "":
		k, err := normalizeKey(unset)
		if err != nil {
			return err
		}
		if err := store.Unset(k); err != nil {
			return err
		}
		v, _ := store.Get(k)
		fmt.Fprintf(cmd.OutOrStdout(), "%s=%v\n", k, v)
		return nil

	case len(args) == 1:
		k, err := normalizeKey(args[0])
		if err != nil {
			return err
		}
		v, ok := store.Get(k)
		if !ok {
			return fmt.Errorf("unknown key %q", args[0])
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%v\n", v)
		return nil

	case len(args) == 0:
		for _, e := range store.List() {
			fmt.Fprintf(cmd.OutOrStdout(), "%s=%v\n", e.Key, e.Value)
		}
		return nil

	default:
		return errors.New("config takes at most one key argument")
	}
}

// normalizeKey validates a user-supplied key against the known set, accepting
// gg-era aliases for muscle memory ("subscription" -> "subscription.link").
func normalizeKey(raw string) (config.Key, error) {
	switch strings.TrimSpace(raw) {
	case "subscription":
		return config.KeySubLink, nil
	}
	k := config.Key(strings.TrimSpace(raw))
	if _, ok := config.Defaults[k]; !ok {
		return "", fmt.Errorf("unknown config key %q (see `gg-ng config`)", raw)
	}
	return k, nil
}

// coerce converts a string flag value into the typed value a bool key expects.
func coerce(store *config.Store, k config.Key, val string) any {
	if _, isBool := config.Defaults[k].(bool); isBool {
		switch strings.ToLower(val) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return val
}
