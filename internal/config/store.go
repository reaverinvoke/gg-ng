// Package config stores gg-ng's persistent settings.
//
// Design (clean room, improved over gg's store):
//   - A single TOML file under the XDG config home (default ~/.config/gg-ng/config.toml)
//     instead of an opaque binary store, so users can inspect and edit it.
//   - Environment variables GG_<KEY> override the file, and flags override both.
//   - Writes go through a temp file + atomic rename, so a crash mid-write can
//     never corrupt the store (integrity improvement).
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Key is the name of a configuration variable. Keys are lower-case dotted
// identifiers ("node", "subscription.link"). Only known keys are accepted, to
// catch typos early.
type Key string

const (
	KeyNode          Key = "node"
	KeySubLink       Key = "subscription.link"
	KeySubSelect     Key = "subscription.select"
	KeySubCache      Key = "subscription.cache_last_node"
	KeyNoUDP         Key = "no_udp"
	KeyTestNode      Key = "test_node_before_use"
	KeyLogLevel      Key = "log_level"
	KeyProxyDNS      Key = "proxy_dns"
	KeyBypassDNS     Key = "bypass_dns"
	KeyBypassCIDRs   Key = "bypass.cidrs"
	KeySeccomp       Key = "seccomp"
	KeyCacheLastNode Key = "cache.subscription.last_node"
)

// Defaults records the default value for each known key.
var Defaults = map[Key]any{
	KeyNode:          "",
	KeySubLink:       "",
	KeySubSelect:     "first",
	KeySubCache:      true,
	KeyNoUDP:         false,
	KeyTestNode:      true,
	KeyLogLevel:      "info",
	KeyProxyDNS:      false,
	KeyBypassDNS:     true,
	KeyBypassCIDRs:   "",
	KeySeccomp:       false,
	KeyCacheLastNode: "",
}

// Keys lists all known keys in a stable order.
var Keys = []Key{
	KeyNode,
	KeySubLink,
	KeySubSelect,
	KeySubCache,
	KeyNoUDP,
	KeyTestNode,
	KeyLogLevel,
	KeyProxyDNS,
	KeyBypassDNS,
	KeyBypassCIDRs,
	KeySeccomp,
	KeyCacheLastNode,
}

// ErrUnknownKey rejects writes/reads of keys gg-ng does not know.
var ErrUnknownKey = errors.New("unknown config key")

// Store is a persistent key-value configuration store backed by one TOML file.
type Store struct {
	path string
	m    map[Key]any
}

// DefaultPath returns the config file path, overridable with $GG_CONFIG.
// Linux/BSD follow XDG (~/.config/gg-ng/config.toml); Windows uses
// %AppData%\gg-ng\config.toml (os.UserConfigDir handles both).
func DefaultPath() string {
	if p := os.Getenv("GG_CONFIG"); p != "" {
		return p
	}
	if runtime.GOOS != "windows" {
		if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" && filepath.IsAbs(dir) {
			return filepath.Join(dir, "gg-ng", "config.toml")
		}
	}
	dir, err := os.UserConfigDir()
	if err == nil && dir != "" {
		return filepath.Join(dir, "gg-ng", "config.toml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "gg-ng-config.toml"
	}
	return filepath.Join(home, ".config", "gg-ng", "config.toml")
}

// NewStore opens (or creates) the store at path. A missing file is not an
// error: the store starts from defaults.
func NewStore(path string) (*Store, error) {
	s := &Store{path: path, m: map[Key]any{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := s.unmarshalTOML(data); err != nil {
		// A corrupt file is recoverable: keep defaults but surface the error.
		return s, fmt.Errorf("parse config %s: %w", path, err)
	}
	return s, nil
}

// unmarshalTOML parses a minimal TOML document into the store. Only the
// subset gg-ng needs is supported: [section] headers, key = value pairs with
// string, bool and bare values, # comments. (A hand-rolled parser keeps the
// binary dependency-free and is fully covered by unit tests.)
func (s *Store) unmarshalTOML(data []byte) error {
	section := ""
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			return fmt.Errorf("line %d: expected key = value", i+1)
		}
		key := Key(strings.TrimSpace(line[:eq]))
		if section != "" {
			key = Key(section + "." + string(key))
		}
		val, err := parseValue(strings.TrimSpace(line[eq+1:]))
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		s.m[key] = val
	}
	return nil
}

// parseValue interprets a TOML scalar: quoted string, booleans, or bare word.
func parseValue(tok string) (any, error) {
	if len(tok) >= 2 && (tok[0] == '"' && tok[len(tok)-1] == '"' || tok[0] == '\'' && tok[len(tok)-1] == '\'') {
		return tok[1 : len(tok)-1], nil
	}
	switch tok {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return tok, nil // bare string (numbers stay strings; gg-ng has none)
}

// Get returns the effective value for key: store value, else default.
func (s *Store) Get(key Key) (any, bool) {
	if v, ok := s.m[key]; ok {
		return v, true
	}
	d, ok := Defaults[key]
	return d, ok
}

// GetString returns the effective string value for key.
func (s *Store) GetString(key Key) string {
	v, _ := s.Get(key)
	str, _ := v.(string)
	return str
}

// GetBool returns the effective bool value for key.
func (s *Store) GetBool(key Key) bool {
	v, _ := s.Get(key)
	b, _ := v.(bool)
	return b
}

// Set stores value under key and persists the file atomically.
func (s *Store) Set(key Key, value any) error {
	if _, ok := Defaults[key]; !ok {
		return fmt.Errorf("%q: %w", string(key), ErrUnknownKey)
	}
	s.m[key] = value
	return s.save()
}

// Unset removes key from the store (its default applies again) and persists.
func (s *Store) Unset(key Key) error {
	if _, ok := Defaults[key]; !ok {
		return fmt.Errorf("%q: %w", string(key), ErrUnknownKey)
	}
	delete(s.m, key)
	return s.save()
}

// save writes the store as TOML to the atomic temp file, then renames it over
// the real path.
func (s *Store) save() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	var b strings.Builder
	// Group keys by section for a stable, human-friendly layout.
	sections := map[string][]Key{}
	var top []Key
	for _, k := range Keys {
		if s.m[k] == nil {
			continue
		}
		if dot := strings.Index(string(k), "."); dot >= 0 {
			sections[string(k[:dot])] = append(sections[string(k[:dot])], k)
		} else {
			top = append(top, k)
		}
	}
	for _, k := range top {
		fmt.Fprintf(&b, "%s = %s\n", k, formatValue(s.m[k]))
	}
	for _, sec := range sortedKeys(sections) {
		fmt.Fprintf(&b, "\n[%s]\n", sec)
		for _, k := range sections[sec] {
			fmt.Fprintf(&b, "%s = %s\n", strings.TrimPrefix(string(k), sec+"."), formatValue(s.m[k]))
		}
	}
	tmp, err := os.CreateTemp(dir, ".gg-ng-config-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		os.Remove(name)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

// formatValue renders a value as a TOML scalar.
func formatValue(v any) string {
	switch t := v.(type) {
	case string:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(t) + `"`
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", t)
	}
}

// sortedKeys returns map keys sorted, so the file layout is deterministic.
func sortedKeys(m map[string][]Key) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// List returns every known key with its effective value, in Keys order.
func (s *Store) List() []Entry {
	out := make([]Entry, 0, len(Keys))
	for _, k := range Keys {
		v, _ := s.Get(k)
		out = append(out, Entry{Key: k, Value: v})
	}
	return out
}

// Entry pairs a key with its effective value.
type Entry struct {
	Key   Key
	Value any
}

// Path exposes where the store persists.
func (s *Store) Path() string { return s.path }
