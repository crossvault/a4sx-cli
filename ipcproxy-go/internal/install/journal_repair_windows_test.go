package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// holdFile opens path so that it can't be deleted, and with share 0 not even be read, until release is called.
func holdFile(t *testing.T, path string, share uint32) (release func()) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	open := true
	release = func() {
		if open {
			open = false
			_ = windows.CloseHandle(h)
		}
	}
	t.Cleanup(release)
	return release
}

// An uninstall that needs two runs closes the journal in the first one, which deletes the old copies, so an update of an install in another folder can start.
func TestUninstallInTwoRunsClosesTheJournal(t *testing.T) {
	for _, sw := range []string{"", "1"} {
		t.Run("switch "+sw, func(t *testing.T) {
			t.Setenv(RollbackJournalEnv, sw)
			tmp := t.TempDir()
			stateDir, dir, other := filepath.Join(tmp, "state"), filepath.Join(tmp, "program"), filepath.Join(tmp, "other")
			src := filepath.Join(tmp, "src")
			for _, d := range []string{src, other} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, n := range []string{ExeName(), ProxyExeName()} {
				if err := os.WriteFile(filepath.Join(src, n), []byte("new "+n), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			reg, tr, agy := newMemReg(), newMemTaskRunner(), filepath.Join(tmp, "agy")
			res, err := Install(InstallOptions{InstallDir: dir, StateDir: stateDir, SourceExe: filepath.Join(src, ExeName()),
				SkipStartMenu: true, Reg: reg, TaskRunner: tr, AgyHomeDir: agy,
				ExpectedHashes: map[string]string{ProxyExeName(): sha256OfBytes([]byte("new " + ProxyExeName()))}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, ProxyExeName())); err != nil {
				t.Fatalf("the test needs two installed programs: %v", err)
			}
			jp := resolveDesktopJournalPathForStateDir(stateDir)
			seedScopedJournal(t, jp, updatejournal.StatePendingVerify, dir, []string{ExeName(), ProxyExeName()})
			state := func() updatejournal.State {
				j, err := updatejournal.Load(jp)
				if err != nil {
					t.Fatal(err)
				}
				return j.State
			}
			uninstall := func() *UninstallResult {
				r, err := Uninstall(UninstallOptions{InstallDir: dir, StateDir: stateDir, SkipStopProxies: true, KeepPlugin: true,
					Reg: reg, TaskRunner: tr, AgyHomeDir: agy})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}

			release := holdFile(t, res.ExePath, windows.FILE_SHARE_READ)
			if r := uninstall(); len(r.KeptInUse) != 1 || state() != updatejournal.StateIdle {
				t.Fatalf("first run: kept %v, journal %q", r.KeptInUse, state())
			}
			release()
			if r := uninstall(); len(r.KeptInUse) != 0 || state() != updatejournal.StateIdle {
				t.Fatalf("second run: kept %v, journal %q", r.KeptInUse, state())
			}
			seedScopedJournal(t, jp, updatejournal.StatePendingVerify, other, []string{ExeName()})
		})
	}
}

// Another program holds the journal all the time. With the switch on an install stops before its first file; with the
// switch off it goes on and says so. An uninstall always goes on.
func TestAHeldJournal(t *testing.T) {
	for _, sw := range []string{"", "1"} {
		t.Run("switch "+sw, func(t *testing.T) {
			t.Setenv(RollbackJournalEnv, sw)
			tmp := t.TempDir()
			stateDir, dir, other := filepath.Join(tmp, "state"), filepath.Join(tmp, "program"), filepath.Join(tmp, "other")
			src := filepath.Join(tmp, "src", ExeName())
			for _, d := range []string{filepath.Dir(src), other} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(src, []byte("new"), 0o700); err != nil {
				t.Fatal(err)
			}
			reg, tr, agy := newMemReg(), newMemTaskRunner(), filepath.Join(tmp, "agy")
			install := func(to string) (*InstallResult, error) {
				return Install(InstallOptions{InstallDir: to, StateDir: stateDir, SourceExe: src, SkipStartMenu: true, Reg: reg, TaskRunner: tr, AgyHomeDir: agy})
			}
			if _, err := install(dir); err != nil {
				t.Fatal(err)
			}
			jp := resolveDesktopJournalPathForStateDir(stateDir)
			seedScopedJournal(t, jp, updatejournal.StatePendingVerify, other, []string{ExeName()})
			holdFile(t, updatejournal.V2Path(jp), 0)

			second := filepath.Join(tmp, "second")
			res, err := install(second)
			_, there := os.Lstat(second)
			if sw == "1" {
				if !errors.Is(err, updatejournal.ErrUnreadable) || !os.IsNotExist(there) {
					t.Fatalf("switch on: %v, folder: %v", err, there)
				}
			} else if err != nil || res.JournalWarning != updatejournal.WarnUnreadable {
				t.Fatalf("switch off: %+v, %v", res, err)
			}
			ures, err := Uninstall(UninstallOptions{InstallDir: dir, StateDir: stateDir, SkipStopProxies: true, KeepPlugin: true, Reg: reg, TaskRunner: tr, AgyHomeDir: agy})
			if err != nil || ures.JournalWarning != updatejournal.WarnUnreadable {
				t.Fatalf("uninstall: %+v, %v", ures, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, ExeName())); !os.IsNotExist(err) {
				t.Fatalf("uninstall left the program: %v", err)
			}
		})
	}
}
