package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func TestInstallSaysThatAnOldA4sxRunsOnlyWhenItDoes(t *testing.T) {
	const oldRuns = "a4sx: the install couldn't finish, because an older a4sx is still running. Close the programs that " +
		"use it, for example Claude Code, and run `install` again with the a4sx.exe from the new download. The version " +
		"you have now stays installed and works."
	const failed = "a4sx: install failed (install_failed). Nothing else was changed. Check that you may write to that folder, then run a4sx install again."
	exe := filepath.Join(t.TempDir(), "Jane Doe", "a4sx.exe")
	aside := func(errno syscall.Errno) error {
		return &os.LinkError{Op: "rename", Old: exe, New: exe + ".prev", Err: errno}
	}
	renamed := func(errno, write, alone int, runs bool) map[string]any {
		return map[string]any{"step": "rename", "file": "a4sx.exe", "to": "a4sx.exe.prev", "errno": float64(errno),
			"prev_write_errno": float64(write), "prev_alone_errno": float64(alone), "prev_runs": runs}
	}
	notBack := renamed(5, 32, 0, true)
	notBack["restored"], notBack["restore_errno"] = false, float64(5)
	for _, c := range []struct {
		name, code, text string
		err              error
		details          map[string]any
	}{
		{"old one runs", "old_version_running", oldRuns,
			&install.ReplaceError{Err: aside(5), OldRuns: true, Prev: install.PrevLook{Write: 32}}, renamed(5, 32, 0, true)},
		{"no rights", "install_failed", failed,
			&install.ReplaceError{Err: aside(5), Prev: install.PrevLook{Write: 5}}, renamed(5, 5, 0, false)},
		{"another program holds the old one", "install_failed", failed,
			&install.ReplaceError{Err: aside(5), Prev: install.PrevLook{Write: 32, Alone: 32}}, renamed(5, 32, 32, false)},
		{"old one runs, and the version before didn't come back", "install_failed", failed,
			&install.RestoreError{Err: &install.ReplaceError{Err: aside(5), OldRuns: true, Prev: install.PrevLook{Write: 32}},
				Undo: aside(5)}, notBack},
		{"old one runs, and something else couldn't be put back", "install_failed", failed,
			&install.InstallRollbackError{Cause: &install.ReplaceError{Err: aside(5), OldRuns: true, Prev: install.PrevLook{Write: 32}}},
			renamed(5, 32, 0, true)},
		{"disk full", "install_failed", failed,
			&os.PathError{Op: "write", Path: filepath.Join(filepath.Dir(exe), "a4sx-install-1.tmp"), Err: syscall.ENOSPC},
			map[string]any{"step": "write", "file": "a4sx-install-1.tmp", "errno": float64(syscall.ENOSPC)}},
		{"a name that isn't ours", "install_failed", failed,
			&os.PathError{Op: "mkdir", Path: filepath.Dir(exe), Err: syscall.Errno(5)},
			map[string]any{"step": "mkdir", "errno": float64(5)}},
		{"no file operation", "install_failed", failed, errors.New(exe), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			isolateW5Env(t)
			run, goos := installRunFunc, targetOSFunc
			t.Cleanup(func() { installRunFunc, targetOSFunc = run, goos })
			targetOSFunc = func() string { return "windows" }
			installRunFunc = func(install.InstallOptions) (*install.InstallResult, error) { return nil, c.err }

			rc, out, errOut := runCapture([]string{"install"})
			if rc != 1 || out != "" || errOut != c.text+"\n" {
				t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
			}
			rc, out, errOut = runCapture([]string{"install", "--json"})
			e := decodeJSONMap(t, out)["error"].(map[string]any)
			details, _ := e["details"].(map[string]any)
			if rc != 1 || e["code"] != c.code || "a4sx: "+e["message"].(string) != c.text || !reflect.DeepEqual(details, c.details) {
				t.Fatalf("rc=%d out=%s", rc, out)
			}
			if strings.Contains(out+errOut, "Jane") {
				t.Fatalf("a path leaked: %s%s", out, errOut)
			}
		})
	}
}
