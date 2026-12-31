//go:build linux

package update

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"golang.org/x/sys/unix"
)

// testCell is a cell: this test program, copied into a build's folder, with the files named in its arguments mapped.
func testCell(how string) int {
	if how == "exec" {
		_, _ = os.Stdout.WriteString("up\n")
		for !isThere(os.Args[1]) {
			time.Sleep(10 * time.Millisecond)
		}
		return int(unix.Exec(os.Args[0], os.Args, []string{"A4SX_TEST_CELL=hidden"}).(unix.Errno))
	}
	for _, p := range os.Args[1:] {
		f, err := os.Open(p)
		if err != nil {
			return 2
		}
		if _, err := unix.Mmap(int(f.Fd()), 0, 1, unix.PROT_READ, unix.MAP_PRIVATE); err != nil {
			return 2
		}
	}
	if how == "hidden" && !pf.SetNonDumpable() {
		return 2
	}
	_, _ = os.Stdout.WriteString("up\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

func copyProgram(t *testing.T, dst string) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/exe")
	if err == nil {
		err = os.MkdirAll(filepath.Dir(dst), 0o755)
	}
	if err == nil {
		err = os.WriteFile(dst, b, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// noOtherA4sx: an a4sx that runs on this computer keeps old builds; the test doesn't depend on it.
func noOtherA4sx(t *testing.T) { seeOnly(t, os.Getpid()) }

// seeOnly: the look sees only these processes and process 1.
func seeOnly(t *testing.T, pids ...int) {
	real := procPids
	t.Cleanup(func() { procPids = real })
	procPids = func() ([]int, error) {
		all, err := real()
		return slices.DeleteFunc(all, func(n int) bool { return n != 1 && !slices.Contains(pids, n) }), err
	}
}

// lastCell is the process id of the cell started last.
var lastCell int

// startCell runs a cell and returns what ends it. The look sees only it, this process and process 1.
func startCell(t *testing.T, how, exe string, files ...string) (end func()) {
	t.Helper()
	c := exec.Command(exe, files...)
	c.Env = []string{"A4SX_TEST_CELL=" + how}
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	running := true
	lastCell = c.Process.Pid
	end = func() {
		if running {
			running = false
			_ = in.Close()
			_ = c.Wait()
			// the kernel lets go of a program a moment after its process has ended
			for i := 0; i < 2000; i++ {
				m, _ := filepath.Glob(filepath.Join(filepath.Dir(filepath.Dir(exe)), ".old.*", "a4sx"))
				if !slices.ContainsFunc(append(m, exe), func(p string) bool { b, _ := exeBusy(p); return b }) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	t.Cleanup(end)
	if ln, err := bufio.NewReader(out).ReadString('\n'); ln != "up\n" {
		t.Fatalf("the cell didn't start: %q, %v", ln, err)
	}
	seeOnly(t, os.Getpid(), c.Process.Pid)
	return end
}

func mkfile(t *testing.T, p string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("lib"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func look(paths ...string) []string {
	return unusedBuilds(paths, "a4sx", time.Now().Add(time.Minute))
}

func isThere(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestASetAsideBuildInUseStays(t *testing.T) {
	for _, how := range []string{"open", "hidden"} {
		t.Run(how, func(t *testing.T) {
			app := t.TempDir()
			build := filepath.Join(app, "0.59.160-1234abcd")
			aside := filepath.Join(app, ".old.0.59.160-1234abcd.deadbeef")
			copyProgram(t, filepath.Join(build, "a4sx"))
			end := startCell(t, how, filepath.Join(build, "a4sx"))
			if err := os.Rename(build, aside); err != nil {
				t.Fatal(err)
			}
			cleanupStalePartDirs(app, "a4sx")
			if !isThere(filepath.Join(aside, "a4sx")) {
				t.Fatal("a build in use was deleted")
			}
			end()
			cleanupStalePartDirs(app, "a4sx")
			if isThere(aside) {
				t.Fatal("a build nobody uses stayed")
			}
		})
	}
}

func TestSetAsideContentsInUseStay(t *testing.T) {
	dir := t.TempDir()
	aside := filepath.Join(dir, ".old._a4sx-0.59.160-1234abcd.deadbeef")
	exe, lib := filepath.Join(dir, "a4sx"), mkfile(t, filepath.Join(aside, "lib.so"))
	copyProgram(t, exe)
	end := startCell(t, "open", exe, lib)
	if err := os.Remove(exe); err != nil { // the program is replaced: "a4sx (deleted)"
		t.Fatal(err)
	}
	cleanupStalePartDirs(dir, "a4sx")
	if !isThere(lib) {
		t.Fatal("contents in use were deleted")
	}
	end()
	cleanupStalePartDirs(dir, "a4sx")
	if isThere(aside) {
		t.Fatal("contents nobody uses stayed")
	}
}

func TestAFileKnownOnlyByItsNumber(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old")
	lib, seen := mkfile(t, filepath.Join(old, "lib.so")), filepath.Join(dir, "seen", "lib.so")
	if err := os.Mkdir(filepath.Dir(seen), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(lib, seen); err != nil {
		t.Fatal(err)
	}
	copyProgram(t, filepath.Join(dir, "a4sx"))
	end := startCell(t, "open", filepath.Join(dir, "a4sx"), seen)
	if got := look(old); len(got) != 0 {
		t.Fatalf("in use by number, named %v", got)
	}
	end()
}

// A cell that can't be looked into may use any contents folder; a build whose own program nobody runs goes all the
// same.
func TestAProtectedCellKeepsWhatItMayUse(t *testing.T) {
	// "nobody runs it" is only trusted on the disk of the updater's own program: the test's folder is on that one
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(filepath.Dir(self), "cell")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	old, run := filepath.Join(dir, "old"), filepath.Join(dir, "nobody")
	mkfile(t, filepath.Join(old, "lib.so"))
	copyProgram(t, filepath.Join(run, "a4sx"))
	copyProgram(t, filepath.Join(dir, "a4sx"))
	startCell(t, "hidden", filepath.Join(dir, "a4sx"))
	if got := look(old, run); !slices.Equal(got, []string{run}) {
		t.Fatalf("named %v, want only %s", got, run)
	}
	real := exeBusy
	defer func() { exeBusy = real }()
	exeBusy = func(string) (bool, bool) { return false, true } // a kernel that doesn't refuse the write
	if got := look(old, run); len(got) != 0 {
		t.Fatalf("this kernel can't tell, named %v", got)
	}
}

// A cell that updates itself runs the new build with exec: same process id, same start time. So a folder made after a
// protected cell started may well be the one it uses.
func TestACellThatWentOnInANewerBuildUnderItsOwnID(t *testing.T) {
	dir := t.TempDir()
	made := filepath.Join(dir, ".old._a4sx-0.59.161-1234abcd.deadbeef")
	exe, lib := filepath.Join(dir, "a4sx"), filepath.Join(made, "lib.so")
	copyProgram(t, exe)
	end := startCell(t, "exec", exe, lib) // it says "up", waits for the file, then goes on as a hidden cell
	mkfile(t, lib)
	for i := 0; ; i++ {
		if _, err := os.Readlink("/proc/" + strconv.Itoa(lastCell) + "/exe"); os.IsPermission(err) {
			break
		}
		if i > 2000 {
			t.Fatal("the cell didn't go on")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := look(made); len(got) != 0 {
		t.Fatalf("in use, named %v", got)
	}
	end()
	if got := look(made); len(got) != 1 {
		t.Fatalf("nobody uses it, named %v", got)
	}
}

func TestALookThatFailsOrHangsDeletesNothing(t *testing.T) {
	realPids, realLook := procPids, lookForUse
	defer func() { procPids, lookForUse = realPids, realLook }()
	old := t.TempDir()
	for name, f := range map[string]func() ([]int, error){
		"error":      func() ([]int, error) { return nil, os.ErrPermission },
		"empty":      func() ([]int, error) { return nil, nil },
		"without 1":  func() ([]int, error) { return []int{os.Getpid()}, nil },
		"without me": func() ([]int, error) { return []int{1}, nil },
	} {
		procPids = f
		if got := look(old); len(got) != 0 {
			t.Fatalf("%s: named %v", name, got)
		}
	}
	procPids = func() ([]int, error) { return []int{1, os.Getpid()}, nil }
	if got := look(old); len(got) != 1 {
		t.Fatalf("control: named %v", got)
	}
	if got := unusedBuilds([]string{old}, "a4sx", time.Now().Add(-time.Second)); len(got) != 0 {
		t.Fatalf("over its time: named %v", got)
	}
	hold := make(chan struct{})
	defer close(hold)
	lookForUse = func(p []string, _ string, _ time.Time) []string { <-hold; return nil }
	removeUnused([]string{old}, "a4sx")
	if !isThere(old) {
		t.Fatal("deleted without a look")
	}
}

// The same build installed again while a cell runs from it, in both layouts.
func TestUpdateToTheSameBuildKeepsTheRunningOne(t *testing.T) {
	for _, layout := range []string{"current", "by hand"} {
		t.Run(layout, func(t *testing.T) {
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)
			const build = "0.59.161-a1b2c3d4"
			app := filepath.Join(t.TempDir(), "app")
			if err := pf.SecureDir(app, filepath.Dir(app)); err != nil {
				t.Fatal(err)
			}
			dir, exe, aside := filepath.Join(app, build), filepath.Join(app, "current", "a4sx"), ".old."+build+".*"
			if layout == "by hand" {
				dir, exe, aside = app, filepath.Join(app, "a4sx"), ".old._a4sx-"+build+".*"
			} else if err := os.Symlink(build, filepath.Join(app, "current")); err != nil {
				t.Fatal(err)
			}
			copyProgram(t, filepath.Join(dir, "a4sx"))
			lib := mkfile(t, filepath.Join(dir, "_a4sx-"+build, "lib.so"))
			end := startCell(t, "open", filepath.Join(dir, "a4sx"), lib)
			archive := buildValidReleaseTarGz(t, "0.59.161", []byte("#!/bin/sh\necho '0.59.161 impl:go'\n"))
			srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)
			if _, err := Run(context.Background(), Options{
				BaseURL: srv.URL, ExePath: exe, CurrentVersion: "0.59.160", GOOS: "linux", GOARCH: "amd64",
				TrustKeys: []release.TrustKey{f.trustKey}, HTTPClient: srv.Client(),
			}); err != nil {
				t.Fatal(err)
			}
			if m, _ := filepath.Glob(filepath.Join(app, aside)); len(m) != 1 {
				t.Fatalf("the running build was deleted: %v", m)
			}
			end()
			cleanupStalePartDirs(app, "a4sx")
			if m, _ := filepath.Glob(filepath.Join(app, ".old.*")); len(m) != 0 {
				t.Fatalf("left over: %v", m)
			}
		})
	}
}
