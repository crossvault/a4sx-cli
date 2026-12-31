//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestCLIStartupClosesStandardFoldersAndNotifiesOnce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
		t.Setenv(k, "")
	}

	stateA4sx := filepath.Join(home, "state", "a4sx")
	ahDir := filepath.Join(stateA4sx, "agent-host")
	if err := os.MkdirAll(ahDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateA4sx, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ahDir, 0o777); err != nil {
		t.Fatal(err)
	}

	// Non-TTY start closes silently and leaves notice pending (shown: false).
	var out0, err0 bytes.Buffer
	rc0 := run(cli.Streams{Out: &out0, Err: &err0}, []string{"--version"})
	if rc0 != 0 || err0.Len() != 0 {
		t.Fatalf("non-TTY run expected silent rc=0, got rc=%d stderr=%q", rc0, err0.String())
	}
	fi, _ := os.Stat(ahDir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("agent-host mode = %04o, want 0700", fi.Mode().Perm())
	}

	// Next human TTY start picks up and displays the pending notice once, marking shown: true.
	defer pf.SetForceHumanTTYForTest(true)()
	var out1, err1 bytes.Buffer
	rc1 := run(cli.Streams{Out: &out1, Err: &err1}, []string{"--version"})
	if rc1 != 0 {
		t.Fatalf("run 1 rc=%d stderr=%q", rc1, err1.String())
	}
	if !strings.Contains(err1.String(), "closed permissions on "+ahDir+" to 0700") || !strings.Contains(err1.String(), "could change files in it until now") {
		t.Fatalf("run 1 expected writable notice for agent-host, got %q", err1.String())
	}

	// Second start: silent.
	var out2, err2 bytes.Buffer
	rc2 := run(cli.Streams{Out: &out2, Err: &err2}, []string{"--version"})
	if rc2 != 0 {
		t.Fatalf("run 2 rc=%d stderr=%q", rc2, err2.String())
	}
	if err2.Len() != 0 {
		t.Fatalf("run 2 expected silent stderr, got %q", err2.String())
	}

	// Re-opened to 0755: notifies again.
	if err := os.Chmod(stateA4sx, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ahDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var out3, err3 bytes.Buffer
	rc3 := run(cli.Streams{Out: &out3, Err: &err3}, []string{"--version"})
	if rc3 != 0 {
		t.Fatalf("run 3 rc=%d stderr=%q", rc3, err3.String())
	}
	if !strings.Contains(err3.String(), "closed permissions on "+stateA4sx+" to 0700") || !strings.Contains(err3.String(), "could read it") {
		t.Fatalf("run 3 expected readable notice after re-open, got %q", err3.String())
	}
}
