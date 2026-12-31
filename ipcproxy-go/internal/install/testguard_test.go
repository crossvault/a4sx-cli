package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func mustPanicContaining(t *testing.T, label, wantSubstr string, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("%s: expected panic containing %q, but did not panic", label, wantSubstr)
		}
		msg := ""
		if s, ok := r.(string); ok {
			msg = s
		} else if e, ok := r.(error); ok {
			msg = e.Error()
		}
		if !strings.Contains(msg, wantSubstr) {
			t.Fatalf("%s: panic %q does not contain %q", label, msg, wantSubstr)
		}
	}()
	fn()
}

func TestGuardBlocksRealSideEffectsFailLoudly(t *testing.T) {
	if !testGuardActive {
		t.Fatal("expected TestMain to enable GuardSideEffectsForTest")
	}

	mustPanicContaining(t, "defaultTaskRunner", "TaskRunner", func() {
		_ = defaultTaskRunner()
	})
	mustPanicContaining(t, "EndWatchdogTask", "EndWatchdogTask", func() {
		_ = EndWatchdogTask(`\a4sx\host-watchdog-0123456789ab`)
	})
	mustPanicContaining(t, "defaultRegBackend", "RegBackend", func() {
		_ = defaultRegBackend()
	})
	mustPanicContaining(t, "defaultCreateShortcut", "CreateShortcut", func() {
		_ = defaultCreateShortcut(filepath.Join(t.TempDir(), "a4sx.lnk"), filepath.Join(t.TempDir(), ExeName()))
	})
	mustPanicContaining(t, "defaultLaunchAgentRunner", "LaunchAgentRunner", func() {
		_ = defaultLaunchAgentRunner()
	})

	// Deterministically verify denied-root path checking (outside allowlist).
	origAllow := testGuardAllow
	origDenied := testGuardDenied
	t.Cleanup(func() {
		testGuardAllow = origAllow
		testGuardDenied = origDenied
	})
	fakeReal := filepath.Join(t.TempDir(), "real-user-home")
	testGuardAllow = nil
	testGuardDenied = []string{cleanAbsForGuard(fakeReal)}
	mustPanicContaining(t, "real install dir", "install test guard", func() {
		checkPathNotRealForTest("install dir", filepath.Join(fakeReal, "Programs", "a4sx", "native"))
	})
	mustPanicContaining(t, "real state dir", "install test guard", func() {
		checkPathNotRealForTest("state dir", filepath.Join(fakeReal, "a4sx"))
	})
	// The writers themselves check too: these are reached without Install or Uninstall. The folder doesn't exist, so
	// nothing is written even if a check were missing.
	for name, fn := range map[string]func(){
		"manifest":      func() { _ = writeRawFileAtomic(filepath.Join(fakeReal, ManifestFileName), []byte("{}")) },
		"desktop files": func() { _ = CleanupDesktopOldFiles(fakeReal) },
		"desktop stage": func() { _, _ = createPrivateSiblingStageDir(fakeReal, ".a4sx-desktop-stage-") },
		"mac bundle":    func() { _, _ = BuildAppBundle(AppBundleOptions{DestDir: fakeReal, MainBinary: "none"}) },
		"other package": func() { CheckPathInTests("desktop dir", fakeReal) },
	} {
		mustPanicContaining(t, name, "inside real user dir", fn)
	}
	mustPanicContaining(t, "other package", "sign-in", func() { BlockRealInTests("sign-in registry entry") })
}

func TestGuardLetsOnlyANamedProgramOfTheTestStart(t *testing.T) {
	// In the tests' own root: the temp folder doesn't count when a user folder of the shell lies below it.
	own := filepath.Join(testiso.Root(), "guard-programs")
	exe, other := filepath.Join(own, "a", ExeName()), filepath.Join(own, "b", ExeName())
	undo := AllowProgramInTests(exe)
	BlockProgramInTests("installed CLI", exe)
	mustPanicContaining(t, "another program", "installed CLI", func() { BlockProgramInTests("installed CLI", other) })
	mustPanicContaining(t, "a name without a folder", "installed CLI", func() { BlockProgramInTests("installed CLI", ExeName()) })
	undo()
	mustPanicContaining(t, "after undo", "installed CLI", func() { BlockProgramInTests("installed CLI", exe) })
	if home := testiso.RealHome(); home != "" {
		mustPanicContaining(t, "outside", "isn't in a folder of the tests", func() { AllowProgramInTests(filepath.Join(home, ExeName())) })
	}
}

func TestGuardSeesALinkedHomeForNewFiles(t *testing.T) {
	origAllow, origDenied := testGuardAllow, testGuardDenied
	t.Cleanup(func() { testGuardAllow, testGuardDenied = origAllow, origDenied })
	real, link := filepath.Join(t.TempDir(), "real-home"), filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no right to make a link here: ", err)
	}
	for _, home := range []string{real, link} {
		testGuardAllow, testGuardDenied = nil, []string{cleanAbsForGuard(home)}
		for _, p := range []string{real, link} {
			mustPanicContaining(t, p+" with home "+home, "inside real user dir", func() {
				checkPathNotRealForTest("file", filepath.Join(p, "not", "there", "yet"))
			})
		}
	}
}

func TestGuardDeniesHomeOfUserDatabase(t *testing.T) {
	home := testiso.RealHome()
	if home == "" {
		t.Skip("no home folder in the user database")
	}
	mustPanicContaining(t, "home", "inside real user dir", func() {
		checkPathNotRealForTest("mac apps dir", filepath.Join(home, "Applications"))
	})
}
