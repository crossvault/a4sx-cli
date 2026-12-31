package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestBackToLastGoodPrefsDefaultOffAndDowngradeButtonGating(t *testing.T) {
	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs") // not "a4sx": that is the program's name outside Windows
	installDir := filepath.Join(tmp, "install")
	if err := os.MkdirAll(prefsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, install.ExeName()), []byte("cli-old"), 0o700); err != nil {
		t.Fatal(err)
	}

	var sawAllowDowngrade []bool
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = prefsDir
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{At: 1} }
	ui.desktopInstaller = &status.DesktopInstaller{
		ExecPathFn: func() (string, error) { return filepath.Join(tmp, install.TrayExeName()), nil },
		PinsFn: func() status.BundledPins {
			return status.BundledPins{
				CLI:      strings.Repeat("a", 64),
				Proxy:    strings.Repeat("b", 64),
				Watchdog: strings.Repeat("c", 64),
			}
		},
		IsTrustedDirFn:     func(string) bool { return true },
		SourceCLIVersion:   "1.0.1",
		SourceAppVersionFn: func() string { return "0.1.5-beta" },
		InstallFn: func(opts install.InstallOptions) (*install.InstallResult, error) {
			sawAllowDowngrade = append(sawAllowDowngrade, opts.AllowDowngrade)
			if !opts.AllowDowngrade {
				return nil, &install.DowngradeError{
					Component:  "app",
					Installed:  "0.1.6-beta",
					Source:     "0.1.5-beta",
					InstallDir: installDir,
				}
			}
			return &install.InstallResult{
				InstallDir: installDir,
				ExePath:    filepath.Join(installDir, install.ExeName()),
			}, nil
		},
	}

	// 1. Default OFF: BackToLastGood is false, no "Install this older version anyway" button offered,
	// and even calling InstallAndEnableAutostartAllowDowngrade refuses downgrade when switch is off!
	if ui.BackToLastGood() {
		t.Fatal("BackToLastGood() must default to false")
	}
	resOff := ui.InstallAndEnableAutostart()
	if resOff.OK || !resOff.AlreadyNewer || resOff.CanInstallOlder || resOff.InstallOlderLabel != "" {
		t.Fatalf("with switch OFF: InstallAndEnableAutostart() = %+v, want AlreadyNewer=true and CanInstallOlder=false", resOff)
	}
	resBypass := ui.InstallAndEnableAutostartAllowDowngrade()
	if resBypass.OK || !resBypass.AlreadyNewer || resBypass.CanInstallOlder {
		t.Fatalf("with switch OFF: InstallAndEnableAutostartAllowDowngrade() must stay refused: %+v", resBypass)
	}
	if len(sawAllowDowngrade) != 2 || sawAllowDowngrade[0] || sawAllowDowngrade[1] {
		t.Fatalf("AllowDowngrade flags with switch OFF = %v, want [false false]", sawAllowDowngrade)
	}

	// 2. Enable back_to_last_good in ui-prefs.json (read dynamically at every call, no restart needed).
	if err := saveUIPrefs(prefsDir, uiPrefs{StartHidden: true, BackToLastGood: true}); err != nil {
		t.Fatalf("saveUIPrefs: %v", err)
	}
	if !ui.BackToLastGood() {
		t.Fatal("BackToLastGood() should be true immediately after saving ui-prefs.json")
	}
	// First attempt still refuses with DowngradeError, now offering the exact approved button label.
	resOn := ui.InstallAndEnableAutostart()
	const wantLabel = "Install this older version anyway"
	if resOn.OK || !resOn.AlreadyNewer || !resOn.CanInstallOlder || resOn.InstallOlderLabel != wantLabel {
		t.Fatalf("with switch ON: InstallAndEnableAutostart() = %+v, want CanInstallOlder=true label=%q", resOn, wantLabel)
	}

	// Clicking "Install this older version anyway" calls InstallAndEnableAutostartAllowDowngrade -> AllowDowngrade=true!
	resRetry := ui.InstallAndEnableAutostartAllowDowngrade()
	if !resRetry.OK || resRetry.Summary != status.MsgInstallSuccess {
		t.Fatalf("with switch ON: InstallAndEnableAutostartAllowDowngrade() = %+v, want OK", resRetry)
	}
	if len(sawAllowDowngrade) != 4 || sawAllowDowngrade[2] || !sawAllowDowngrade[3] {
		t.Fatalf("AllowDowngrade flags = %v, want [false false false true]", sawAllowDowngrade)
	}

	// 3. Turning switch OFF again takes effect immediately on the next call.
	if err := saveUIPrefs(prefsDir, uiPrefs{StartHidden: true, BackToLastGood: false}); err != nil {
		t.Fatalf("saveUIPrefs(false): %v", err)
	}
	if ui.BackToLastGood() {
		t.Fatal("BackToLastGood() should be false immediately after toggling off")
	}
	if got := loadUIPrefs(prefsDir); !got.StartHidden || got.BackToLastGood {
		t.Fatalf("loadUIPrefs after toggle off = %+v", got)
	}
}

func TestWriteDesktopHealthyStartupHeartbeatGating(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(tmp, "a4sx-mesh")
	if err := os.WriteFile(exePath, []byte("mesh-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	exeFn := func() (string, error) { return exePath, nil }
	now := time.Date(2026, 12, 23, 15, 45, 0, 0, time.UTC)
	markerPath := status.DesktopHealthyMarkerPath(a4sxDir)

	t.Setenv(install.RollbackJournalEnv, "")

	// 1. Both back_to_last_good and A4SX_ROLLBACK_JOURNAL off -> never writes marker.
	msg := writeDesktopHealthyStartupHeartbeat(a4sxDir, status.CLIResolution{}, "0.1.6", exeFn, now)
	if msg != "desktop-healthy: off" {
		t.Fatalf("msg = %q, want desktop-healthy: off", msg)
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("marker should not exist when switched off (err=%v)", err)
	}

	// 2. Enabled via A4SX_ROLLBACK_JOURNAL=1, but sibling check failed -> never writes marker!
	t.Setenv(install.RollbackJournalEnv, "1")
	msg = writeDesktopHealthyStartupHeartbeat(a4sxDir, status.CLIResolution{Warning: status.MsgBundledCLIMismatch}, "0.1.6", exeFn, now)
	if msg != "desktop-healthy: sibling_warning" {
		t.Fatalf("msg = %q, want desktop-healthy: sibling_warning", msg)
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("marker should not exist when sibling check warned (err=%v)", err)
	}

	// 3. Enabled via A4SX_ROLLBACK_JOURNAL=1 and sibling check clean -> writes marker!
	msg = writeDesktopHealthyStartupHeartbeat(a4sxDir, status.CLIResolution{}, "0.1.6", exeFn, now)
	if msg != "desktop-healthy: written" {
		t.Fatalf("msg = %q, want desktop-healthy: written", msg)
	}
	if _, err := os.Lstat(markerPath); err != nil {
		t.Fatalf("marker missing after healthy startup: %v", err)
	}

	// 4. Env off, enabled via back_to_last_good pref -> writes marker!
	_ = os.Remove(markerPath)
	t.Setenv(install.RollbackJournalEnv, "")
	if err := saveUIPrefs(a4sxDir, uiPrefs{BackToLastGood: true}); err != nil {
		t.Fatal(err)
	}
	msg = writeDesktopHealthyStartupHeartbeat(a4sxDir, status.CLIResolution{}, "0.1.6", exeFn, now)
	if msg != "desktop-healthy: written" {
		t.Fatalf("msg = %q, want desktop-healthy: written", msg)
	}
	if _, err := os.Lstat(markerPath); err != nil {
		t.Fatalf("marker missing when back_to_last_good pref enabled: %v", err)
	}
}

func TestT4Boundary2ExplicitFalseOptOutAndSetStartHiddenPreservation(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(tmp, "a4sx-mesh")
	if err := os.WriteFile(exePath, []byte("mesh-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	exeFn := func() (string, error) { return exePath, nil }
	now := time.Date(2026, 12, 23, 19, 15, 0, 0, time.UTC)
	markerPath := status.DesktopHealthyMarkerPath(a4sxDir)

	t.Setenv(install.RollbackJournalEnv, "1")

	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = a4sxDir

	// 1. Fresh install with A4SX_ROLLBACK_JOURNAL=1: toggling StartHidden must NOT disable default-on back_to_last_good.
	_ = ui.SetStartHidden(true)
	if !ui.BackToLastGood() {
		t.Fatal("SetStartHidden on fresh install must not turn off default-on back_to_last_good when A4SX_ROLLBACK_JOURNAL=1")
	}

	// 2. Explicit back_to_last_good=false disables heartbeat even when A4SX_ROLLBACK_JOURNAL=1.
	if err := os.WriteFile(uiPrefsPath(a4sxDir), []byte(`{"start_hidden":false,"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ui.BackToLastGood() {
		t.Fatal("BackToLastGood() must be false when ui-prefs.json explicitly sets back_to_last_good=false")
	}
	if msg := writeDesktopHealthyStartupHeartbeat(a4sxDir, status.CLIResolution{}, "0.1.6", exeFn, now); msg != "desktop-healthy: off" {
		t.Fatalf("writeDesktopHealthyStartupHeartbeat with explicit false = %q, want desktop-healthy: off", msg)
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("marker must not be written when back_to_last_good=false (err=%v)", err)
	}

	// 3. Calling SetStartHidden(true) must preserve explicit back_to_last_good=false!
	_ = ui.SetStartHidden(true)
	if ui.BackToLastGood() {
		t.Fatal("SetStartHidden(true) clobbered explicit back_to_last_good=false")
	}
}
