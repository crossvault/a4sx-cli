//go:build !windows

package pf

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeSecureDirInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (f fakeSecureDirInfo) Name() string       { return "a4sx" }
func (f fakeSecureDirInfo) Size() int64        { return 4096 }
func (f fakeSecureDirInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeSecureDirInfo) ModTime() time.Time { return time.Time{} }
func (f fakeSecureDirInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeSecureDirInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

func TestCheckSecureComponentRejectsNoopChmodDrvFs(t *testing.T) {
	const uid = 1000
	noopChmod := func(string, os.FileMode) error { return nil }

	// Simulates WSL DrvFs without `metadata`: chmod returns nil, but lstat still reports 0777.
	alwaysWide := func(string) (os.FileInfo, error) {
		return fakeSecureDirInfo{mode: fs.ModeDir | 0o777, uid: uid}, nil
	}
	err := checkSecureComponentWith("/mnt/c/Users/u/AppData/Local/a4sx", uid, noopChmod, alwaysWide)
	if err == nil || !strings.Contains(err.Error(), "not private") {
		t.Fatalf("checkSecureComponentWith(DrvFs 0777) = %v, want 'not private' error", err)
	}

	// Normal POSIX: first lstat sees 0755, chmod runs, second lstat sees 0700.
	calls := 0
	tightens := func(string) (os.FileInfo, error) {
		calls++
		if calls == 1 {
			return fakeSecureDirInfo{mode: fs.ModeDir | 0o755, uid: uid}, nil
		}
		return fakeSecureDirInfo{mode: fs.ModeDir | 0o700, uid: uid}, nil
	}
	if err := checkSecureComponentWith("/tmp/a4sx", uid, noopChmod, tightens); err != nil {
		t.Fatalf("checkSecureComponentWith(0755->0700) = %v, want nil", err)
	}
}
