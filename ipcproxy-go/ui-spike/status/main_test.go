package status

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// TestMain stubs host-level harness and watchdog probes to fast deterministic no-ops by default
// so no unit test in package status ever executes real claude/codex/cursor/schtasks/launchctl binaries.
// Individual tests for harnesses.go and watchdog.go inject explicit stubs or override locally with t.Cleanup.
// The user folders point into a temp root, and what is left of the real computer (sign-in entry, launchctl, installed
// CLI, browser, file manager) panics.
func TestMain(m *testing.M) {
	if strings.EqualFold(filepath.Base(os.Args[0]), "a4sx-fake.exe") {
		os.Exit(0)
	}
	if os.Getenv("A4SX_TEST_HELPER_DUMP_SSH_ENV") == "1" {
		dumpSSHEnvAndExit()
	}
	testiso.KeepGoDirs()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	install.GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	snapshotHarnessesFn = func(context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(context.Context) WatchdogStatus { return WatchdogStatus{} }
	code := m.Run()
	done()
	os.Exit(code)
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	dir, err := DefaultInstallDir()
	if err != nil {
		t.Fatal(err)
	}
	testiso.Check(t, A4SX(), ClaudeSessionsDir(), dir)
}

func mustBeBlocked(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if msg := fmt.Sprint(recover()); !strings.Contains(msg, "install test guard") {
			t.Errorf("%s: not blocked (%s)", what, msg)
		}
	}()
	fn()
}

func TestGuardBlocksRealSideEffects(t *testing.T) {
	mustBeBlocked(t, "guard", func() { install.BlockRealInTests("anything") })
	if t.Failed() {
		t.FailNow() // the calls below would be real
	}
	none := filepath.Join(t.TempDir(), "none")
	mustBeBlocked(t, "installed CLI", func() { _, _ = runWatchdogCLI(context.Background(), none, nil) })
	mustBeBlocked(t, "file manager", func() { _ = openFolderOS(none) })
	mustBeBlocked(t, "browser", func() { _ = openURLOS("https://example.invalid/") })
}
