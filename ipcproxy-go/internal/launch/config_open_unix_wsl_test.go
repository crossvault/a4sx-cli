//go:build !windows

package launch

import (
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"
)

type fakeWSLFileInfo struct {
	name string
	mode fs.FileMode
	uid  uint32
}

func (f fakeWSLFileInfo) Name() string       { return f.name }
func (f fakeWSLFileInfo) Size() int64        { return 16 }
func (f fakeWSLFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeWSLFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeWSLFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeWSLFileInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

func TestTightenMeshDirWithRejectsNoopChmodDrvFs(t *testing.T) {
	const uid = 1000
	noopChmod := func(string, os.FileMode) error { return nil }

	// Simulates WSL DrvFs without `metadata`: chmod returns nil, but lstat still reports 0777.
	stillWide := func(string) (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "mesh", mode: fs.ModeDir | 0o777, uid: uid}, nil
	}
	if err := tightenMeshDirWith("/mnt/c/Users/u/AppData/Local/a4sx/mesh", "/mnt/c/Users/u/AppData/Local/a4sx/mesh", uid, noopChmod, stillWide); err == nil {
		t.Fatalf("expected error when chmod 0700 was a silent no-op (mode remained 0777)")
	}

	// Normal POSIX: chmod returns nil and lstat reports 0700.
	tightened := func(string) (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "mesh", mode: fs.ModeDir | 0o700, uid: uid}, nil
	}
	if err := tightenMeshDirWith("/tmp/mesh", "/tmp/mesh", uid, noopChmod, tightened); err != nil {
		t.Fatalf("unexpected error when chmod 0700 tightened mode to 0700: %v", err)
	}

	// Race to symlink after chmod must fail closed.
	symlinked := func(string) (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "mesh", mode: fs.ModeSymlink | 0o700, uid: uid}, nil
	}
	if err := tightenMeshDirWith("/tmp/mesh", "/tmp/mesh", uid, noopChmod, symlinked); err == nil {
		t.Fatalf("expected error when path became a symlink after chmod")
	}

	// Foreign owner after chmod must fail closed.
	foreign := func(string) (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "mesh", mode: fs.ModeDir | 0o700, uid: uid + 1}, nil
	}
	if err := tightenMeshDirWith("/tmp/mesh", "/tmp/mesh", uid, noopChmod, foreign); err == nil {
		t.Fatalf("expected error when path changed owner after chmod")
	}
}

func TestTightenDefaultIslandWithRejectsNoopChmodDrvFs(t *testing.T) {
	const uid = 1000
	noopChmod := func(os.FileMode) error { return nil }

	// Simulates WSL DrvFs without `metadata` (or read-only perm preservation): f.Chmod returns nil, f.Stat still reports 0644.
	initial := fakeWSLFileInfo{name: "default", mode: 0o644, uid: uid}
	stillWide := func() (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "default", mode: 0o644, uid: uid}, nil
	}
	if err := tightenDefaultIslandWith(initial, "/mnt/c/Users/u/AppData/Local/a4sx/default", uid, noopChmod, stillWide); err == nil {
		t.Fatalf("expected error when f.Chmod(0600) was a silent no-op (mode remained 0644)")
	}

	// Normal POSIX: f.Chmod returns nil and f.Stat reports 0600.
	tightened := func() (os.FileInfo, error) {
		return fakeWSLFileInfo{name: "default", mode: 0o600, uid: uid}, nil
	}
	if err := tightenDefaultIslandWith(initial, "/tmp/default", uid, noopChmod, tightened); err != nil {
		t.Fatalf("unexpected error when f.Chmod(0600) tightened mode to 0600: %v", err)
	}

	// Group/world-writable file is still refused before chmod runs.
	writable := fakeWSLFileInfo{name: "default", mode: 0o666, uid: uid}
	chmodCalled := false
	failIfCalled := func(os.FileMode) error {
		chmodCalled = true
		return nil
	}
	if err := tightenDefaultIslandWith(writable, "/tmp/default", uid, failIfCalled, tightened); err == nil {
		t.Fatalf("expected error for group/world-writable default island file")
	}
	if chmodCalled {
		t.Fatalf("chmod must not be called for group/world-writable default island file")
	}
}
