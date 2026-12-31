package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestSetWatchdogUnsupportedShortCircuits(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.goosFn = func() string { return "linux" }

	setCalled := false
	refreshCalled := false
	ui.takeFn = func(status.Amdx) status.Snapshot {
		refreshCalled = true
		return status.Snapshot{}
	}
	ui.watchdog = &status.WatchdogManager{
		GOOS: "linux",
		QueryFn: func(context.Context) status.WatchdogStatus {
			return status.WatchdogStatus{Enabled: false, Supported: false}
		},
		SetFn: func(context.Context, bool, string) status.WatchdogStatus {
			setCalled = true
			return status.WatchdogStatus{Supported: false, Error: "should not be called"}
		},
	}

	st := ui.SetWatchdog(true)
	if setCalled {
		t.Fatal("SetWatchdog must not invoke WatchdogManager.Set when Supported is false")
	}
	if refreshCalled {
		t.Fatal("SetWatchdog must not refresh when Supported is false")
	}
	if st.Supported || st.Enabled || st.Error != "" {
		t.Fatalf("unexpected status from unsupported SetWatchdog: %+v", st)
	}
}

func TestWindowChromeIncludesFocusSupported(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ch := ui.WindowChrome()
	got, ok := ch["focus_supported"].(bool)
	if !ok {
		t.Fatalf("WindowChrome missing bool focus_supported: %+v", ch)
	}
	want := status.FocusSessionSupported()
	if got != want {
		t.Fatalf("WindowChrome focus_supported=%v, want %v (GOOS=%s)", got, want, runtime.GOOS)
	}
	if runtime.GOOS == "linux" && got {
		t.Fatal("FocusSessionSupported must be false on Linux")
	}
	if (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && !got {
		t.Fatalf("FocusSessionSupported must be true on %s", runtime.GOOS)
	}
}

func TestAppImageAutostartErrorsSanitizedOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("AppImage path validation only applies on linux")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	fakeAppImage := filepath.Join(tmp, "a4sx-mesh.AppImage")
	if err := os.WriteFile(fakeAppImage, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Point XDG_CONFIG_HOME at a regular file so creating .../autostart fails deterministically.
	badCfg := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(badCfg, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPIMAGE", fakeAppImage)
	t.Setenv("APPDIR", filepath.Dir(exe))
	t.Setenv("XDG_CONFIG_HOME", badCfg)

	ui := newUI(status.Amdx{}, nil, false)
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return false, "", false, nil }
	ui.prefsDir = tmp

	res := ui.SetAutostart(true)
	if res["strategy"] != "xdg-autostart" {
		t.Fatalf("expected xdg-autostart strategy, got %+v", res)
	}
	errMsg, _ := res["error_message"].(string)
	errDetail, _ := res["error_detail"].(string)
	if errMsg != status.TextCouldntChangeSignInSetting {
		t.Errorf("SetAutostart error_message=%q, want %q", errMsg, status.TextCouldntChangeSignInSetting)
	}
	if errDetail == "" {
		t.Errorf("SetAutostart expected non-empty sanitized error_detail, got %+v", res)
	}

	// Ensure Autostart() doesn't leak raw unsanitized error text when the desktop file cannot be read.
	badDesktopDir := filepath.Join(tmp, "badcfg")
	if err := os.MkdirAll(filepath.Join(badDesktopDir, "autostart", "a4sx-mesh.desktop"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", badDesktopDir)
	readRes := ui.Autostart()
	if readRes["strategy"] != "xdg-autostart" {
		t.Fatalf("expected xdg-autostart strategy, got %+v", readRes)
	}
	if readRes["error"] != status.TextCouldntReadSignInSetting {
		t.Errorf("Autostart error=%q, want %q (full=%+v)", readRes["error"], status.TextCouldntReadSignInSetting, readRes)
	}
	if readRes["error_message"] != status.TextCouldntReadSignInSetting {
		t.Errorf("Autostart error_message=%q, want %q", readRes["error_message"], status.TextCouldntReadSignInSetting)
	}
	if detail, _ := readRes["error_detail"].(string); detail == "" {
		t.Errorf("Autostart expected non-empty error_detail, got %+v", readRes)
	}
}

func TestAppJSGatesFocusSessionAndWatchdogForLinux(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`focusSupported ? domEl("button", { class: "btn btn-xs", dataset: { act: "focus-session"`,
		`focusSupported && isLocal && cellWindowMayBe(back, local) ? inspActionBtn("insp-btn primary", { insp: "focus-cell"`,
		`s.live && focusSupported ? inspActionBtn("insp-btn primary", { insp: "focus-session"`,
		`if (!focusSupported) return;`,
		`const wdUnsupported = !!(wd && wd.supported === false);`,
		`wdBtn.hidden = missingCLI || wdNever || wdUnsupported || wdChecking;`,
		`Not supported on Linux (cells don't come back automatically after a restart).`,
		`Not supported on this system (cells don't come back automatically after a restart).`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing expected guard/copy: %s", want)
		}
	}
}
