package config

import (
	"os"
	"strings"
)

// EnvPrefix is the namespace for gg-ng environment overrides.
const EnvPrefix = "GG_"

// EnvMappings maps each environment variable name to its config key. These are
// the documented knobs; they override the config file but are overridden by
// command-line flags.
var EnvMappings = map[string]Key{
	"GG_NODE":         KeyNode,
	"GG_SUBSCRIPTION": KeySubLink,
	"GG_SELECT":       KeySubSelect,
	"GG_LOG_LEVEL":    KeyLogLevel,
	"GG_NO_UDP":       KeyNoUDP,
	"GG_PROXY_DNS":    KeyProxyDNS,
	"GG_CONFIG":       Key(""), // path override, handled by DefaultPath
}

// ApplyEnv overlays $GG_* variables on top of the store's current values.
// It returns the list of overridden keys (for logging).
func (s *Store) ApplyEnv() []Key {
	var overridden []Key
	for _, env := range sortedEnvNames() {
		key, ok := EnvMappings[env]
		if !ok || key == "" {
			continue
		}
		raw, set := os.LookupEnv(env)
		if !set || raw == "" {
			continue
		}
		switch key {
		case KeyNoUDP, KeyProxyDNS:
			if b, ok := parseBoolStrict(raw); ok {
				s.m[key] = b
				overridden = append(overridden, key)
			}
		default:
			s.m[key] = raw
			overridden = append(overridden, key)
		}
	}
	return overridden
}

// sortedEnvNames returns EnvMappings keys sorted for stable iteration.
func sortedEnvNames() []string {
	out := make([]string, 0, len(EnvMappings))
	for name := range EnvMappings {
		out = append(out, name)
	}
	// simple insertion sort, output is tiny
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// FormatValue exposes formatValue for tests.
func FormatValue(v any) string { return formatValue(v) }

// ParseBool strict helper for env vars.
func parseBoolStrict(raw string) (bool, bool) {
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}
