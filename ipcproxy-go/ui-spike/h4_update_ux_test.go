package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUIRollbackToPreviousAndDismissUpdatedNotice(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{installDir, filepath.Join(a4sxDir, "orchestrator")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	prevBin := filepath.Join(installDir, "a4sx-mesh.prev.0123456789abcdef")
	liveBin := filepath.Join(installDir, "a4sx-mesh")
	if err := os.WriteFile(prevBin, []byte("binary-0.1.5"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveBin, []byte("binary-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	prevSHA, err := updatejournal.HashFileNoFollow(prevBin)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := updatejournal.HashFileNoFollow(liveBin)
	if err != nil {
		t.Fatal(err)
	}

	st := &updatejournal.Store{Now: func() time.Time { return time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC) }}
	v1Path := status.DesktopJournalPath(a4sxDir)
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   v1Path,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		Files: []updatejournal.FileEntry{
			{RelPath: "a4sx-mesh", PrevRelPath: "a4sx-mesh.prev.0123456789abcdef", PrevSHA256: prevSHA, TargetSHA256: targetSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	restarted := false
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = a4sxDir
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{At: 1} }
	ui.relauncher = &Relauncher{
		ExecPath: func() (string, error) { return "/fake/a4sx-mesh", nil },
		ExecSelf: func(string, []string) error {
			restarted = true
			return nil
		},
		ExitFunc: func() {},
	}

	// DismissUpdatedNotice clears cached snapshot notice immediately.
	ui.snap = &status.Snapshot{UpdatedNotice: &status.UpdatedNotice{Version: "0.1.6", PrevVersion: "0.1.5", Message: "Updated to 0.1.6.", CanRollback: true}}
	if !ui.DismissUpdatedNotice("0.1.6", "0.1.5") {
		t.Fatal("DismissUpdatedNotice returned false")
	}
	if ui.Snapshot().UpdatedNotice != nil {
		t.Fatal("DismissUpdatedNotice did not clear cached snapshot notice")
	}

	// RollbackToPrevious restores verified 0.1.5 binary and triggers restart.
	res := ui.RollbackToPrevious()
	if !res.OK || res.Status != status.ActionStatusOK {
		t.Fatalf("RollbackToPrevious() = %+v, want OK", res)
	}
	if !restarted {
		t.Fatal("RollbackToPrevious did not trigger RestartApp")
	}
	gotBin, err := os.ReadFile(liveBin)
	if err != nil || string(gotBin) != "binary-0.1.5" {
		t.Fatalf("live binary after rollback = %q (err=%v), want binary-0.1.5", string(gotBin), err)
	}

	// Calling RollbackToPrevious again when journal is already rolled_back fails cleanly.
	res2 := ui.RollbackToPrevious()
	if res2.OK || res2.Status != status.ActionStatusError {
		t.Fatalf("second RollbackToPrevious() = %+v, want error", res2)
	}
}

func TestUIUpdateAndRestartMarksRestartFailedAndExposesProgress(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.desktopUpdater = &status.DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.5-beta" },
		GOOS:            "windows",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		StateDir:        t.TempDir(),
		ApplyFunc: func(context.Context, string) (*install.DesktopV2UpdateAndApplyResult, error) {
			return &install.DesktopV2UpdateAndApplyResult{
				Download: &install.DesktopUpdateResult{Applied: true, Version: "0.1.6-beta", AppVersion: "0.1.6-beta"},
				Applied:  &install.DesktopApplyResult{},
			}, nil
		},
	}
	ui.relauncher = &Relauncher{
		ExecPath: func() (string, error) { return "/fake/a4sx-mesh", nil },
		ExecSelf: func(string, []string) error { return errors.New("restart failed") },
		ExitFunc: func() {},
	}

	res := ui.UpdateAndRestart()
	if res.OK || res.Status != status.ActionStatusError {
		t.Fatalf("UpdateAndRestart() = %+v, want error on restart failure", res)
	}
	if rf, _ := res.Data["restart_failed"].(bool); !rf {
		t.Fatalf("UpdateAndRestart() missing data.restart_failed=true: %+v", res.Data)
	}
	if p := ui.UpdateProgress(); p.Active {
		t.Fatalf("UpdateProgress() after finish = %+v, want inactive", p)
	}
}
