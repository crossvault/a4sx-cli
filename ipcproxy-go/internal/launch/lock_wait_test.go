package launch

import (
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Since 1.0.8 a4sx sends the last messages for up to 5 s after Claude Code has ended. A start in that time (a terminal pane
// started again) waits for it; one beside a cell that really runs is still refused, and soon.
func TestAStartWaitsForALaunchThatEnds(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	first, err := AcquireLaunchLock("alpha", "isle-one", &cli.Cell{})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if _, err := AcquireLaunchLock("alpha", "isle-one", &cli.Cell{}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("beside a running cell: %v", err)
	}
	if d := time.Since(t0); d > launchLockWait+3*time.Second {
		t.Errorf("the refusal took %v", d)
	}
	first.Ending()
	go func() { time.Sleep(launchLockWait + time.Second); first.Release() }()
	t0 = time.Now()
	second, err := AcquireLaunchLock("alpha", "isle-one", &cli.Cell{})
	if err != nil {
		t.Fatalf("while the first one ends: %v", err)
	}
	defer second.Release()
	if d := time.Since(t0); d < launchLockWait {
		t.Errorf("started after %v, before the first one had ended", d)
	}
	if launchEnding(second.infoPath) {
		t.Error("the new launch counts as ending")
	}
}
