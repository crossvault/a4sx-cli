package install

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const oldProgramEnv = "A4SX_INSTALL_TEST_OLD_PROGRAM"

type oldInstall struct {
	dir, exe string
	t        *testing.T
}

func newOldInstall(t *testing.T) *oldInstall {
	dir := filepath.Join(t.TempDir(), "native")
	return &oldInstall{dir: dir, exe: filepath.Join(dir, ExeName()), t: t}
}

// install runs Install from a download of its own; watchdog nil: none lies beside it.
func (o *oldInstall) install(exe, watchdog []byte) error {
	o.t.Helper()
	src := filepath.Join(o.t.TempDir(), "download")
	if err := ensurePrivateDir(src); err != nil {
		o.t.Fatal(err)
	}
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(src, name), b, 0o755); err != nil {
			o.t.Fatal(err)
		}
	}
	put(ExeName(), exe)
	if watchdog != nil {
		put(WatchdogExeName(), watchdog)
		defer SetExpectedWatchdogSHA256ForTest(testSHA256Hex(watchdog))()
	}
	_, err := Install(InstallOptions{InstallDir: o.dir, SourceExe: filepath.Join(src, ExeName()), SkipStartMenu: true,
		Reg: newMemReg()})
	return err
}

func (o *oldInstall) must(exe, watchdog []byte) {
	o.t.Helper()
	if err := o.install(exe, watchdog); err != nil {
		o.t.Fatalf("install: %v", err)
	}
}

// over is must over an installed version whose files stay as .prev: an install that worked removes them, but Windows
// refuses that while the old program runs.
func (o *oldInstall) over(exe, watchdog []byte) {
	o.t.Helper()
	keep := os.Link                // the same file, so that a program that runs from it still does
	if runtime.GOOS == "windows" { // a second link would let Windows remove the file of a running program
		keep = func(from, to string) error {
			b, err := os.ReadFile(from)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
			if err != nil {
				return err
			}
			_, err = f.Write(b)
			return errors.Join(err, f.Close())
		}
	}
	kept := o.t.TempDir()
	names := []string{ExeName(), WatchdogExeName()}
	for _, n := range names {
		if err := keep(filepath.Join(o.dir, n), filepath.Join(kept, n)); err != nil && !os.IsNotExist(err) {
			o.t.Fatal(err)
		}
	}
	o.must(exe, watchdog)
	for _, n := range names {
		if err := keep(filepath.Join(kept, n), filepath.Join(o.dir, n+".prev")); err != nil && !os.IsNotExist(err) && !os.IsExist(err) {
			o.t.Fatal(err)
		}
	}
}

func (o *oldInstall) holds(name, want string) {
	o.t.Helper()
	if got, err := os.ReadFile(filepath.Join(o.dir, name)); err != nil || string(got) != want {
		o.t.Fatalf("%s holds %d bytes (%v), want %q", name, len(got), err, want)
	}
	ents, _ := os.ReadDir(o.dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			o.t.Fatalf("left behind: %s", e.Name())
		}
	}
}

func testProgram(t *testing.T) []byte {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// startOld starts the program at path and returns the function that ends it.
func startOld(t *testing.T, path string) func() {
	t.Helper()
	for i := 0; ; i++ {
		cmd := exec.Command(path)
		cmd.Env = append(os.Environ(), oldProgramEnv+"=1")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			if runtime.GOOS != "windows" && errors.Is(err, syscall.ETXTBSY) && i < 50 { // a fork of another test still has it open
				time.Sleep(20 * time.Millisecond)
				continue
			}
			t.Fatal(err)
		}
		done := false
		stop := func() {
			if !done {
				done = true
				_ = in.Close()
				_ = cmd.Wait()
			}
		}
		t.Cleanup(stop)
		if ln, err := bufio.NewReader(out).ReadString('\n'); ln != "up\n" {
			t.Fatalf("the old program said %q (%v)", ln, err)
		}
		return stop
	}
}

// refuseRename makes the system refuse to move <name> aside with errno, and leaves the .prev that is there now in its
// place, as Windows does. On Windows itself nothing is simulated when real is set.
func refuseRename(t *testing.T, dir, name string, errno syscall.Errno, real bool) {
	t.Helper()
	if real && runtime.GOOS == "windows" {
		return
	}
	prev, kept := filepath.Join(dir, name+".prev"), filepath.Join(t.TempDir(), "kept")
	had := os.Link(prev, kept) == nil
	renameFile = func(from, to string) error {
		if filepath.Base(from) != name {
			return os.Rename(from, to)
		}
		if _, err := os.Lstat(to); had && err != nil {
			if err := os.Link(kept, to); err != nil {
				t.Error(err)
			}
		}
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: errno}
	}
	t.Cleanup(func() { renameFile = os.Rename })
}

func replaceError(t *testing.T, err error) *ReplaceError {
	t.Helper()
	var re *ReplaceError
	if !errors.As(err, &re) {
		t.Fatalf("got %v, want a ReplaceError", err)
	}
	return re
}

// The first install over a running a4sx works; the next one can't, while that old one still runs.
func TestSecondInstallWhileTheOldProgramStillRuns(t *testing.T) {
	notOnAMac(t)
	o := newOldInstall(t)
	o.must(testProgram(t), nil)
	stop := startOld(t, o.exe)
	o.over([]byte("second"), nil)
	o.holds(ExeName(), "second")

	refuseRename(t, o.dir, ExeName(), syscall.EBUSY, true)
	re := replaceError(t, o.install([]byte("third"), nil))
	if !re.OldRuns || re.Prev.Write == 0 {
		t.Fatalf("OldRuns %v, %+v", re.OldRuns, re.Prev)
	}
	o.holds(ExeName(), "second")

	stop()
	renameFile = os.Rename
	o.must([]byte("third"), nil)
	o.holds(ExeName(), "third")
}

// Nothing but a program that runs from .prev may be called one.
func TestAnotherFailureIsNotCalledARunningProgram(t *testing.T) {
	inUse := syscall.EBUSY
	if runtime.GOOS == "windows" {
		inUse = syscall.Errno(5) // ERROR_ACCESS_DENIED: also what missing rights give
	}
	for _, c := range []struct {
		name  string
		errno syscall.Errno
		prev  string // "": none | "idle" | "open" | "runs"
	}{
		{"no old file", inUse, ""},
		{"an old file nobody uses", inUse, "idle"},
		{"an old file that is only open for reading", inUse, "open"},
		{"disk full while the old program runs", syscall.ENOSPC, "runs"},
		{"input/output error while the old program runs", syscall.EIO, "runs"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := newOldInstall(t)
			first := []byte("first")
			if c.prev == "runs" {
				first = testProgram(t)
			}
			o.must(first, nil)
			if c.prev == "runs" {
				startOld(t, o.exe)
			}
			o.over([]byte("second"), nil)
			if c.prev == "" {
				if err := os.Remove(o.exe + ".prev"); err != nil {
					t.Fatal(err)
				}
			}
			if c.prev == "open" {
				f, err := os.Open(o.exe + ".prev")
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
			}
			refuseRename(t, o.dir, ExeName(), c.errno, false)
			if re := replaceError(t, o.install([]byte("third"), nil)); re.OldRuns || !errors.Is(re, c.errno) {
				t.Fatalf("OldRuns %v, error %v", re.OldRuns, re)
			}
			o.holds(ExeName(), "second")
		})
	}
}

// The watchdog comes second: when it can't be replaced, a4sx itself goes back to the version before.
func TestABlockedWatchdogLeavesTheInstalledProgramUnchanged(t *testing.T) {
	notOnAMac(t)
	o := newOldInstall(t)
	o.must([]byte("first"), testProgram(t))
	startOld(t, filepath.Join(o.dir, WatchdogExeName()))
	o.over([]byte("second"), []byte("watchdog 2"))

	refuseRename(t, o.dir, WatchdogExeName(), syscall.EBUSY, true)
	if re := replaceError(t, o.install([]byte("third"), []byte("watchdog 3"))); !re.OldRuns {
		t.Fatalf("not recognised: %v %+v", re, re.Prev)
	}
	o.holds(ExeName(), "second")
	o.holds(WatchdogExeName(), "watchdog 2")

	// And when a4sx can't go back, nobody is told that the version before stays.
	refuseRename(t, o.dir, WatchdogExeName(), syscall.EBUSY, true)
	blocked := renameFile
	renameFile = func(from, to string) error {
		if from == o.exe+".prev" {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.EIO}
		}
		return blocked(from, to)
	}
	var re *RestoreError
	if err := o.install([]byte("third"), []byte("watchdog 3")); !errors.As(err, &re) || !errors.Is(re.Undo, syscall.EIO) {
		t.Fatalf("got %v, want a RestoreError", err)
	}
	o.holds(ExeName(), "third") // whole, never half a file
}

// An install that fails before the new files are in place leaves the record as it was, with its date.
func TestAFailedInstallLeavesTheRecordUnchanged(t *testing.T) {
	o := newOldInstall(t)
	o.must([]byte("first"), []byte("watchdog 1"))
	path := filepath.Join(o.dir, ManifestFileName)
	m, err := ReadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	m.InstalledAt = "2026-12-01T00:00:00Z"
	if err := WriteManifest(path, m); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{ExeName(), WatchdogExeName(), ExeName()} {
		watchdog := []byte("watchdog 2")
		if i == 2 { // a download without one: the record still names the watchdog that is there
			watchdog = nil
		}
		refuseRename(t, o.dir, name, syscall.EIO, false)
		refused := renameFile
		renameFile = func(from, to string) error { // here the computer could go off
			if now, err := os.ReadFile(path); err != nil || string(now) != string(before) {
				t.Errorf("%s: before the files are in place the record is %s (%v)", name, now, err)
			}
			return refused(from, to)
		}
		replaceError(t, o.install([]byte("second"), watchdog))
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
			t.Fatalf("%s: the record is now %s (%v), before %s", name, after, err, before)
		}
	}
	renameFile = os.Rename
	o.must([]byte("second"), []byte("watchdog 2"))
	if m, err := ReadManifest(path); err != nil || m.InstalledAt <= "2026-12-01T00:00:00Z" {
		t.Fatalf("after an install that worked: %+v %v", m, err)
	}
}

// The record's date is that of the files: the old one until the new files are in place, also when a file is added, and the new
// one from then on, also when a later step fails.
func TestTheRecordsDateGoesWithTheFiles(t *testing.T) {
	const old = "2026-12-01T00:00:00Z"
	o := newOldInstall(t)
	o.must([]byte("first"), nil)
	path := filepath.Join(o.dir, ManifestFileName)
	date := func() string {
		m, err := ReadManifest(path)
		if err != nil {
			t.Fatal(err)
		}
		return m.InstalledAt
	}
	m, err := ReadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	m.InstalledAt = old
	if err := WriteManifest(path, m); err != nil {
		t.Fatal(err)
	}
	during := ""
	renameFile = func(from, to string) error { during = date(); return os.Rename(from, to) }
	t.Cleanup(func() { renameFile = os.Rename })
	src, wd := filepath.Join(t.TempDir(), "download"), []byte("watchdog")
	if err := ensurePrivateDir(src); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string][]byte{ExeName(): []byte("second"), WatchdogExeName(): wd} {
		if err := os.WriteFile(filepath.Join(src, n), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	defer SetExpectedWatchdogSHA256ForTest(testSHA256Hex(wd))()
	late := errors.New("no shortcut")
	_, err = Install(InstallOptions{InstallDir: o.dir, SourceExe: filepath.Join(src, ExeName()), StartMenuDir: t.TempDir(),
		Reg: newMemReg(), CreateShortcut: func(string, string) error { return late }})
	if !errors.Is(err, late) || during != old || date() <= old {
		t.Fatalf("error %v, date while the files were replaced %q, afterwards %q", err, during, date())
	}
	o.holds(ExeName(), "second")
}

// notOnAMac: macOS lets anybody write into the file of a running program, so it never answers that one runs. There a4sx is
// installed by InstallMacOS, which doesn't ask.
func notOnAMac(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("macOS doesn't say whether a program runs from a file")
	}
}

func TestProgramRunsFrom(t *testing.T) {
	notOnAMac(t)
	p := filepath.Join(t.TempDir(), ExeName())
	if runs, _ := programRunsFrom(p); runs {
		t.Fatal("a missing file runs")
	}
	want := testProgram(t)
	if err := os.WriteFile(p, want, 0o755); err != nil {
		t.Fatal(err)
	}
	if runs, look := programRunsFrom(p); runs || look != (PrevLook{}) {
		t.Fatalf("a file at rest: %v %+v", runs, look)
	}
	stop := startOld(t, p)
	if runs, look := programRunsFrom(p); !runs || look.Write == 0 {
		t.Fatalf("a running program: %v %+v", runs, look)
	}
	stop()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) { // the system lets go a moment later
		if runs, look := programRunsFrom(p); !runs {
			break
		} else if time.Now().After(end) {
			t.Fatalf("still running after its end: %+v", look)
		}
	}
	if got, _ := os.ReadFile(p); !bytes.Equal(got, want) {
		t.Fatal("the look changed the file")
	}
}
