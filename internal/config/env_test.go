package config

import "testing"

func TestApplyEnvOverrides(t *testing.T) {
	s := newTestStore(t)
	t.Setenv("GG_NODE", "ss://env@example.com:8388")
	t.Setenv("GG_SELECT", "fastest")
	t.Setenv("GG_NO_UDP", "true")
	overridden := s.ApplyEnv()
	if got := s.GetString(KeyNode); got != "ss://env@example.com:8388" {
		t.Errorf("GG_NODE = %q", got)
	}
	if got := s.GetString(KeySubSelect); got != "fastest" {
		t.Errorf("GG_SELECT = %q", got)
	}
	if !s.GetBool(KeyNoUDP) {
		t.Error("GG_NO_UDP not applied")
	}
	if len(overridden) != 3 {
		t.Errorf("overridden = %v, want 3 keys", overridden)
	}
}

func TestApplyEnvSkipsEmptyAndInvalid(t *testing.T) {
	s := newTestStore(t)
	t.Setenv("GG_NODE", "")
	t.Setenv("GG_NO_UDP", "not-a-bool")
	overridden := s.ApplyEnv()
	if len(overridden) != 0 {
		t.Errorf("overridden = %v, want none", overridden)
	}
	if s.GetString(KeySubSelect) != "first" {
		t.Error("default select was modified")
	}
}

func TestApplyEnvFilePrecedence(t *testing.T) {
	// File value exists; env must win.
	s := newTestStore(t)
	_ = s.Set(KeyNode, "ss://file@example.com:1")
	t.Setenv("GG_NODE", "ss://env@example.com:2")
	_ = s.ApplyEnv()
	if got := s.GetString(KeyNode); got != "ss://env@example.com:2" {
		t.Errorf("env should override file, got %q", got)
	}
}
