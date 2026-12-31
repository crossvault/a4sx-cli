package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUIAutostartTruthNeedsInstallAndInstallRPC(t *testing.T) {
	tmp := t.TempDir()
	missingDir := filepath.Join(tmp, "not-yet-installed")

	var refreshes atomic.Int64
	refreshCh := make(chan struct{}, 4)
	ui := newUI(status.Amdx{}, nil, false)
	ui.installManifestDir = missingDir
	ui.takeFn = func(status.Amdx) status.Snapshot {
		return status.Snapshot{At: refreshes.Add(1)}
	}
	ui.onUpdate = func(status.Snapshot) {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}

	// 1. Autostart() shows true ON state even when running from a different folder,
	// and reports needs_install=true when install-manifest.json does not exist yet.
	ui.installAutostartReadFn = func() (bool, string, bool, error) {
		return true, `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx-mesh.exe`, true, nil
	}
	st := ui.Autostart()
	if st["enabled"] != true || st["needs_install"] != true || st["install_dir"] != missingDir {
		t.Fatalf("Autostart() with missing manifest = %+v", st)
	}
	if st["install_dialog_title"] != status.MsgInstallDialogTitle {
		t.Fatalf("install_dialog_title = %q, want %q", st["install_dialog_title"], status.MsgInstallDialogTitle)
	}

	// 2. SetLoginAutostart(true) when manifest missing returns NeedsInstall=true (no scary error).
	wdSt := ui.SetLoginAutostart(true)
	if !wdSt.NeedsInstall || wdSt.Error != "" {
		t.Fatalf("SetLoginAutostart(true) missing manifest = %+v, want NeedsInstall=true", wdSt)
	}

	// 3. Corrupt existing manifest MUST NOT report needs_install=true (fail closed!).
	corruptDir := filepath.Join(tmp, "corrupt-install")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, install.ManifestFileName), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui.installManifestDir = corruptDir
	stCorrupt := ui.Autostart()
	if stCorrupt["needs_install"] != false {
		t.Fatalf("corrupt manifest must NOT offer install: %+v", stCorrupt)
	}

	// 4. InstallAndEnableAutostart() triggers snapshot refresh on success.
	ui.desktopInstaller = &status.DesktopInstaller{
		ExecPathFn: func() (string, error) { return filepath.Join(tmp, "a4sx-mesh.exe"), nil },
		PinsFn: func() status.BundledPins {
			return status.BundledPins{CLI: strings.Repeat("a", 64), Proxy: strings.Repeat("b", 64), Watchdog: strings.Repeat("c", 64)}
		},
		IsTrustedDirFn:     func(string) bool { return true },
		SourceCLIVersion:   "1.0.1",
		SourceAppVersionFn: func() string { return "0.1.4-beta" },
		InstallFn: func(opts install.InstallOptions) (*install.InstallResult, error) {
			return &install.InstallResult{InstallDir: missingDir, ExePath: filepath.Join(missingDir, install.ExeName())}, nil
		},
	}
	if err := os.WriteFile(filepath.Join(tmp, install.ExeName()), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	res := ui.InstallAndEnableAutostart()
	if !res.OK || res.Summary != status.MsgInstallSuccess {
		t.Fatalf("InstallAndEnableAutostart() = %+v", res)
	}
	select {
	case <-refreshCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected InstallAndEnableAutostart to trigger snapshot refresh")
	}
}

func TestAutoInstallVerbatimTextsInAssets(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`"Install a4sx"`,
		`a4sx copies its four programs into a folder of your user account (${dir}) and starts by itself when you sign in. It first checks that the other three programs belong to this app, and that nobody else on this computer, apart from administrators, can change the folder they come from. You can turn the start at sign-in off here at any time.`,
		`"a4sx is installed and starts when you sign in."`,
		`Couldn't install a4sx: ${reason}. Some files may be left in ${dir}.`,
		`call("InstallAndEnableAutostart")`,
		`confirmClass: "btn-primary"`,
		`st.needs_install`,
		`openInstallA4SXModal`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing verbatim auto-install string/wiring: %s", want)
		}
	}
}
