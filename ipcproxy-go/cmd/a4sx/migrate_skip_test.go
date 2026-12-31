package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3351 review N2: the config migration and the legacy-base rewrite run only for a command this build runs; an
// unknown one changes nothing. The control: `mesh cells --json` (signed out: no request) does rewrite.
func TestUnknownCommandMigratesNothing(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "APPDATA", "LOCALAPPDATA"} {
		t.Setenv(k, home)
	}
	for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE", "A4SX_SESSION", "AGENT_MDX_SESSION"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	lib := cli.LibFile()
	_ = os.MkdirAll(filepath.Dir(lib), 0o700)
	legacy := `{"base": "` + cli.LegacyPublicDomain + `"}`
	if err := os.WriteFile(lib, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s := cli.Streams{Out: io.Discard, Err: io.Discard}
	if rc := run(s, []string{"frobnicate"}); rc != 2 {
		t.Fatalf("rc %d", rc)
	}
	if b, _ := os.ReadFile(lib); string(b) != legacy {
		t.Fatalf("an unknown command rewrote amdx.json: %s", b)
	}
	run(s, []string{"mesh", "cells", "--json"})
	if b, _ := os.ReadFile(lib); !strings.Contains(string(b), cli.PublicDomain) {
		t.Fatalf("a known command didn't migrate: %s", b)
	}
}
