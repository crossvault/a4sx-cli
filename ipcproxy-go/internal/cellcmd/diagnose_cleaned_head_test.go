package cellcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/selfrepair"
)

func TestDiagnoseSummaryLineReflectsCleanedStaleFiles(t *testing.T) {
	selfrepair.ResetLastQuietReport()
	t.Cleanup(selfrepair.ResetLastQuietReport)

	// Nothing cleaned -> standard read-only header.
	lines := report(cli.Obj{{K: "agent", V: "alpha"}}, nil, false)
	if len(lines) == 0 || !strings.Contains(lines[0], cli.CellTextDiagHead) {
		t.Fatalf("expected read-only header when nothing cleaned, got %q", lines)
	}

	// Simulate HealQuiet removing 1 stale .lock and 1 stale .pid file.
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "dead.lock"), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "dead.pid"), []byte("999998\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_SELF_REPAIR", "")
	rep := selfrepair.HealQuiet(stateDir, "")
	if got := len(rep.StaleLocksRemoved) + len(rep.StalePIDsRemoved); got != 2 {
		t.Fatalf("expected 2 stale files cleaned, got locks=%v pids=%v", rep.StaleLocksRemoved, rep.StalePIDsRemoved)
	}

	lines = report(cli.Obj{{K: "agent", V: "alpha"}}, nil, false)
	if len(lines) == 0 {
		t.Fatalf("expected non-empty report lines")
	}
	if strings.Contains(lines[0], "read-only: nothing was sent or changed.") {
		t.Fatalf("misleading read-only summary printed after stale cleanup: %q", lines[0])
	}
	want := "Cleaned 2 stale lock/pid file(s); nothing was sent."
	if !strings.Contains(lines[0], want) {
		t.Fatalf("expected %q in header, got %q", want, lines[0])
	}
}
