//go:build !windows

package cli

import (
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"
)

type fakeDirInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (f fakeDirInfo) Name() string       { return "a4sx" }
func (f fakeDirInfo) Size() int64        { return 4096 }
func (f fakeDirInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeDirInfo) ModTime() time.Time { return time.Time{} }
func (f fakeDirInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeDirInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

func TestDirOursPrivateRejectsNoopChmodDrvFs(t *testing.T) {
	const uid = 1000
	noopChmod := func(string, os.FileMode) error { return nil }

	// Simulates WSL DrvFs without `metadata`: chmod returns nil, but lstat still reports 0777.
	stillWide := func(string) (os.FileInfo, error) {
		return fakeDirInfo{mode: fs.ModeDir | 0o777, uid: uid}, nil
	}
	if dirOursPrivateWith("/mnt/c/Users/u/AppData/Local/a4sx", fakeDirInfo{mode: fs.ModeDir | 0o777, uid: uid}, uid, noopChmod, stillWide) {
		t.Fatalf("dirOursPrivateWith returned true when chmod 0700 was a silent no-op (mode remained 0777)")
	}

	// Normal POSIX: chmod returns nil and lstat reports 0700.
	tightened := func(string) (os.FileInfo, error) {
		return fakeDirInfo{mode: fs.ModeDir | 0o700, uid: uid}, nil
	}
	if !dirOursPrivateWith("/tmp/a4sx", fakeDirInfo{mode: fs.ModeDir | 0o755, uid: uid}, uid, noopChmod, tightened) {
		t.Fatalf("dirOursPrivateWith returned false when chmod 0700 tightened mode to 0700")
	}

	// Race to symlink after chmod must fail closed.
	symlinked := func(string) (os.FileInfo, error) {
		return fakeDirInfo{mode: fs.ModeSymlink | 0o700, uid: uid}, nil
	}
	if dirOursPrivateWith("/tmp/a4sx", fakeDirInfo{mode: fs.ModeDir | 0o755, uid: uid}, uid, noopChmod, symlinked) {
		t.Fatalf("dirOursPrivateWith returned true when path became a symlink after chmod")
	}
}
