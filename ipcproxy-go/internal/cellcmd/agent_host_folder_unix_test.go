//go:build unix

package cellcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestAHWriteInDirCloseAndNotify(t *testing.T) {
	defer pf.SetForceHumanTTYForTest(true)()
	for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	stateA4sx := filepath.Join(home, "state", "a4sx")
	ahDir := filepath.Join(stateA4sx, "agent-host")
	if err := os.MkdirAll(ahDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Case 1: 0700 private -> silent, succeeds.
	if err := os.Chmod(ahDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	if err := ahWriteInDir(ahDir, "stop-cell.json", []byte("{}\n"), &errb); err != nil {
		t.Fatalf("0700 write failed: %v", err)
	}
	if errb.Len() != 0 {
		t.Fatalf("0700 should be silent, got %q", errb.String())
	}

	// Case 3: 0755 readable (with reachable 0755 parent) -> closes to 0700, emits 1-line readable notice, succeeds.
	if err := os.Chmod(stateA4sx, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ahDir, 0o755); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if err := ahWriteInDir(ahDir, "stop-cell.json", []byte("{}\n"), &errb); err != nil {
		t.Fatalf("0755 write failed: %v", err)
	}
	if !strings.Contains(errb.String(), "closed permissions on "+ahDir+" to 0700") || !strings.Contains(errb.String(), "could read it") {
		t.Fatalf("0755 unexpected notice: %q", errb.String())
	}
	fi, _ := os.Stat(ahDir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("0755 mode after write = %04o, want 0700", fi.Mode().Perm())
	}

	// Second call while 0700 -> silent.
	errb.Reset()
	if err := ahWriteInDir(ahDir, "stop-cell.json", []byte("{}\n"), &errb); err != nil {
		t.Fatalf("second write failed: %v", err)
	}
	if errb.Len() != 0 {
		t.Fatalf("second write should be silent, got %q", errb.String())
	}

	// Case 4: re-opened to 0777 world-writable -> closes to 0700, emits writable notice, succeeds.
	if err := os.Chmod(ahDir, 0o777); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if err := ahWriteInDir(ahDir, "stop-cell.json", []byte("{}\n"), &errb); err != nil {
		t.Fatalf("0777 write failed: %v", err)
	}
	if !strings.Contains(errb.String(), "closed permissions on "+ahDir+" to 0700") || !strings.Contains(errb.String(), "could change files in it until now") {
		t.Fatalf("0777 unexpected notice: %q", errb.String())
	}
	fi, _ = os.Stat(ahDir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("0777 mode after write = %04o, want 0700", fi.Mode().Perm())
	}

	// Symlink: refuses write, emits "could not tighten permissions", never says "closed".
	realDir := filepath.Join(t.TempDir(), "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(ahDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, ahDir); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if err := ahWriteInDir(ahDir, "stop-cell.json", []byte("{}\n"), &errb); err == nil {
		t.Fatal("expected symlink write to fail")
	}
	if !strings.Contains(errb.String(), "could not tighten permissions on "+ahDir) {
		t.Fatalf("expected symlink failure notice, got %q", errb.String())
	}
	if strings.Contains(strings.ToLower(errb.String()), "closed") {
		t.Fatalf("symlink failure must never say closed: %q", errb.String())
	}
}
