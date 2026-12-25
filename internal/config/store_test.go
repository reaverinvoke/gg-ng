package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// newTestStore returns a store backed by a temp file that is removed on cleanup.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func TestNewStoreMissingFileUsesDefaults(t *testing.T) {
	s := newTestStore(t)
	if got := s.GetString(KeyNode); got != "" {
		t.Errorf("KeyNode default = %q, want empty", got)
	}
	if got := s.GetString(KeySubSelect); got != "first" {
		t.Errorf("KeySubSelect default = %q, want first", got)
	}
	if !s.GetBool(KeySubCache) {
		t.Error("KeySubCache default = false, want true")
	}
}

func TestSetGetRoundTrip(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set(KeyNode, "ss://Zm9vYmFy@example.com:8388"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got := s.GetString(KeyNode); got != "ss://Zm9vYmFy@example.com:8388" {
		t.Errorf("Get after Set = %q", got)
	}
	// Reopen from disk: the value must have survived.
	s2, err := NewStore(s.Path())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := s2.GetString(KeyNode); got != "ss://Zm9vYmFy@example.com:8388" {
		t.Errorf("persisted value = %q", got)
	}
}

func TestSetRejectsUnknownKey(t *testing.T) {
	s := newTestStore(t)
	err := s.Set("no.such.key", "x")
	if err == nil {
		t.Fatal("expected ErrUnknownKey, got nil")
	}
}

func TestUnsetFallsBackToDefault(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set(KeyLogLevel, "trace"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Unset(KeyLogLevel); err != nil {
		t.Fatalf("Unset: %v", err)
	}
	if got := s.GetString(KeyLogLevel); got != "info" {
		t.Errorf("after unset = %q, want info (default)", got)
	}
}

func TestSaveCreatesSectionsAndQuoting(t *testing.T) {
	s := newTestStore(t)
	if err := s.Set(KeySubLink, "https://example.com/sub?x=1&y=\"quoted\""); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Set(KeyNoUDP, true); err != nil {
		t.Fatalf("Set: %v", err)
	}
	data, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "[subscription]") {
		t.Errorf("missing [subscription] section in:\n%s", text)
	}
	if !strings.Contains(text, `"https://example.com/sub?x=1&y=\"quoted\""`) {
		t.Errorf("value not escaped in:\n%s", text)
	}
	if !strings.Contains(text, "no_udp = true") {
		t.Errorf("missing no_udp = true in:\n%s", text)
	}
}

func TestParseRoundTripThroughReopen(t *testing.T) {
	s := newTestStore(t)
	_ = s.Set(KeySubLink, "https://example.com/s")
	_ = s.Set(KeySubSelect, "fastest")
	_ = s.Set(KeySubCache, false)
	_ = s.Set(KeyCacheLastNode, "trojan://abc@example.com:443")
	s2, err := NewStore(s.Path())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	for key, want := range map[Key]string{
		KeySubLink:       "https://example.com/s",
		KeySubSelect:     "fastest",
		KeyCacheLastNode: "trojan://abc@example.com:443",
	} {
		if got := s2.GetString(key); got != want {
			t.Errorf("key %s reopened = %q, want %q", key, got, want)
		}
	}
	if s2.GetBool(KeySubCache) {
		t.Error("KeySubCache reopened = true, want false")
	}
}

func TestDefaultPathXDG(t *testing.T) {
	t.Setenv("GG_CONFIG", "")
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	got := DefaultPath()
	if runtime.GOOS == "windows" {
		// Windows ignores XDG and uses %AppData%\gg-ng instead.
		dir, err := os.UserConfigDir()
		if err != nil {
			t.Skip("no UserConfigDir available")
		}
		want := filepath.Join(dir, "gg-ng", "config.toml")
		if got != want {
			t.Errorf("DefaultPath = %q, want %q", got, want)
		}
	} else {
		want := filepath.Join(home, "gg-ng", "config.toml")
		if got != want {
			t.Errorf("DefaultPath = %q, want %q", got, want)
		}
	}
	t.Setenv("GG_CONFIG", "/custom/path.toml")
	if got := DefaultPath(); got != filepath.FromSlash("/custom/path.toml") {
		t.Errorf("GG_CONFIG override = %q", got)
	}
}

func TestCorruptFileKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("this is not toml [at all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(path)
	if err == nil {
		t.Fatal("expected parse error for corrupt file")
	}
	if s == nil {
		t.Fatal("expected non-nil store despite parse error")
	}
	// Defaults still readable so the tool can run and tell the user.
	if got := s.GetString(KeySubSelect); got != "first" {
		t.Errorf("default after corrupt = %q", got)
	}
}
