package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestEnvSrcLegacyWarningOnceAndSuppressed(t *testing.T) {
	t.Setenv("A4SX_BASE", "")
	t.Setenv("AGENT_MDX_BASE", "staging.example")
	t.Setenv("A4SX_HINTS", "")

	// Emits once per legacy variable on stderr.
	ResetLegacyEnvWarnings()
	var errBuf bytes.Buffer
	restore := SetInvocationContext([]string{"version"}, &errBuf)
	defer restore()

	k, v := EnvSrc("BASE")
	if k != "AGENT_MDX_BASE" || v != "staging.example" {
		t.Fatalf("got (%q, %q), want (AGENT_MDX_BASE, staging.example)", k, v)
	}
	// Second read must not repeat.
	EnvSrc("BASE")
	want := "a4sx: note: AGENT_MDX_BASE is deprecated; use A4SX_BASE instead.\n"
	if errBuf.String() != want {
		t.Fatalf("stderr = %q, want %q", errBuf.String(), want)
	}

	// Suppressed under --json.
	ResetLegacyEnvWarnings()
	errBuf.Reset()
	restoreJSON := SetInvocationContext([]string{"mesh", "list", "--json"}, &errBuf)
	EnvSrc("BASE")
	restoreJSON()
	if errBuf.Len() != 0 {
		t.Fatalf("expected no warning under --json, got %q", errBuf.String())
	}

	// Suppressed under A4SX_HINTS=0.
	ResetLegacyEnvWarnings()
	t.Setenv("A4SX_HINTS", "0")
	errBuf.Reset()
	EnvSrc("BASE")
	if errBuf.Len() != 0 {
		t.Fatalf("expected no warning under A4SX_HINTS=0, got %q", errBuf.String())
	}

	// No warning when primary A4SX_BASE is set.
	ResetLegacyEnvWarnings()
	t.Setenv("A4SX_HINTS", "")
	t.Setenv("A4SX_BASE", "primary.example")
	errBuf.Reset()
	k, v = EnvSrc("BASE")
	if k != "A4SX_BASE" || v != "primary.example" {
		t.Fatalf("got (%q, %q), want (A4SX_BASE, primary.example)", k, v)
	}
	if strings.TrimSpace(errBuf.String()) != "" {
		t.Fatalf("expected no warning when A4SX_BASE is set, got %q", errBuf.String())
	}
}
