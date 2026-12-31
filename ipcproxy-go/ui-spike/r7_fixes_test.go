package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// No test here reads or edits this computer's real sign-in entries; a test that needs one sets its own hook.
func init() {
	disableAutostartDirect = func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		panic("test guard: the real sign-in entries are off limits; set ui.disableAutostartFn")
	}
	removeLegacyAutostart = func(install.RegBackend, bool) error { return nil }
	readInstalledAutostart = func() (bool, string, bool, error) { return false, "", false, nil }
}

func writeTestManifest(t *testing.T, dir string, names ...string) {
	t.Helper()
	files := make([]string, 0, len(names))
	for _, n := range names {
		files = append(files, filepath.Join(dir, n))
	}
	raw, err := json.Marshal(map[string]any{"v": 1, "install_dir": dir, "exe_path": filepath.Join(dir, install.ExeName()), "files": files})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, install.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Betas 0.1.0-0.1.2 left Run\\a4sx-mesh and nothing installed: the switch shows "on", and switching off has no CLI to ask.
func TestSetLoginAutostartOffWithoutInstalledCLI(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	ui.installManifestDir = filepath.Join(t.TempDir(), "never-installed")
	enabled, viaCLI, calls := true, 0, 0
	ui.watchdog = &status.WatchdogManager{
		QueryFn: func(context.Context) status.WatchdogStatus {
			return status.WatchdogStatus{Enabled: enabled, Supported: true}
		},
		SetFn: func(context.Context, bool, string) status.WatchdogStatus {
			viaCLI++
			return status.WatchdogStatus{Enabled: enabled, Supported: true, Error: "no CLI"}
		},
	}
	ui.disableAutostartFn = func(o install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		calls++
		if o.InstallDir != ui.installManifestDir {
			t.Errorf("InstallDir = %q, want %q", o.InstallDir, ui.installManifestDir)
		}
		enabled = false
		return &install.DisableAutostartResult{RegistryRemoved: true}, nil
	}
	if st := ui.SetLoginAutostart(false); st.Enabled || st.Error != "" || calls != 1 || viaCLI != 0 {
		t.Fatalf("switch off = %+v (direct=%d, via CLI=%d), want off, directly, without an error", st, calls, viaCLI)
	}

	ui.disableAutostartFn = func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		return nil, errors.New("registry denied")
	}
	if st := ui.SetLoginAutostart(false); st.Error != "registry denied" {
		t.Fatalf("failed switch off = %+v, want its error", st)
	}

	// A damaged installation is still left to the CLI manager, which refuses it.
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, install.ManifestFileName), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui.installManifestDir, viaCLI = bad, 0
	if st := ui.SetLoginAutostart(false); viaCLI != 1 || st.Error == "" {
		t.Fatalf("damaged installation: st=%+v via CLI=%d", st, viaCLI)
	}
}

// An installed CLI 1.0.1 or 1.0.2 says it switched off, but doesn't know the old beta's Run\a4sx-mesh.
func TestSetLoginAutostartRemovesLegacyEntryBesideOlderCLI(t *testing.T) {
	legacy, setErr := true, ""
	prev := removeLegacyAutostart
	onlyIfReplaced := false
	removeLegacyAutostart = func(_ install.RegBackend, only bool) error { legacy, onlyIfReplaced = false, only; return nil }
	defer func() { removeLegacyAutostart = prev }()
	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	dir := privateTestDir(t)
	ui.installManifestDir = dir
	names := []string{install.ExeName(), install.TrayExeName(), install.WatchdogExeName()}
	writeTestManifest(t, dir, names...)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ui.watchdog = &status.WatchdogManager{SetFn: func(_ context.Context, on bool, _ string) status.WatchdogStatus {
		return status.WatchdogStatus{Enabled: on, Supported: true, Error: setErr}
	}}
	if st := ui.SetLoginAutostart(false); st.Error != "" || legacy || onlyIfReplaced {
		t.Fatalf("off: %+v, old entry still there = %v", st, legacy)
	}
	legacy = true
	if st := ui.SetLoginAutostart(true); st.Error != "" || legacy || !onlyIfReplaced {
		t.Fatalf("on: %+v, old entry still there = %v (the app would be started twice)", st, legacy)
	}
	legacy, setErr = true, "failed"
	if st := ui.SetLoginAutostart(true); st.Error != "failed" || !legacy {
		t.Fatalf("failed on: %+v, old entry removed = %v; want it kept", st, !legacy)
	}
}

func TestSetLoginAutostartOffersInstallForUnfinishedInstall(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	dir := privateTestDir(t)
	ui.installManifestDir = dir
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return false, "", true, nil }
	ui.watchdog = &status.WatchdogManager{SetFn: func(context.Context, bool, string) status.WatchdogStatus {
		t.Error("went to the CLI instead of offering the installation")
		return status.WatchdogStatus{}
	}}
	// The manifest is written before the programs are copied: an interrupted install looks like this.
	writeTestManifest(t, dir, install.ExeName(), install.TrayExeName())
	if st := ui.Autostart(); st["needs_install"] != true {
		t.Errorf("Autostart() = %+v, want needs_install", st)
	}
	if st := ui.SetLoginAutostart(true); !st.NeedsInstall || st.Error != "" {
		t.Errorf("SetLoginAutostart(true) = %+v, want NeedsInstall", st)
	}
}

// What is still there after switching off starts a4sx at the next sign-in: never "off" without an error.
func TestSetLoginAutostartOffReportsWhatIsLeft(t *testing.T) {
	taskOn, entryOn := false, false
	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	ui.installManifestDir = filepath.Join(t.TempDir(), "never-installed")
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return entryOn, "", true, nil }
	ui.watchdog = &status.WatchdogManager{QueryFn: func(context.Context) status.WatchdogStatus {
		return status.WatchdogStatus{Enabled: taskOn, Supported: true}
	}}
	ui.disableAutostartFn = func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		return &install.DisableAutostartResult{}, nil // swallows a task it couldn't remove
	}
	for _, c := range []struct {
		task, entry bool
		want        string
	}{{false, false, ""}, {true, false, "scheduled_task_still_on"}, {false, true, "sign_in_entry_still_on"}} {
		taskOn, entryOn = c.task, c.entry
		if st := ui.SetLoginAutostart(false); st.Error != c.want {
			t.Errorf("task=%v entry=%v: error %q, want %q", c.task, c.entry, st.Error, c.want)
		}
	}
}
