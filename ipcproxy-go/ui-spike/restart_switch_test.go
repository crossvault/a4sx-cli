package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// "Cells come back after a restart" with nothing installed: on offers the installation, off works. Both failed with
// "Couldn't change the restart setting." before.
func TestSetWatchdogWithNothingInstalled(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	ui.installManifestDir = filepath.Join(t.TempDir(), "never-installed")
	ui.watchdog = &status.WatchdogManager{
		QueryFn: func(context.Context) status.WatchdogStatus { return status.WatchdogStatus{Supported: true} },
		SetFn: func(context.Context, bool, string) status.WatchdogStatus {
			return status.WatchdogStatus{Supported: true, Error: "no CLI"}
		},
	}
	removed := false
	ui.disableAutostartFn = func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		removed = true
		return &install.DisableAutostartResult{}, nil
	}
	if st := ui.SetWatchdog(true); !st.NeedsInstall || st.Error != "" {
		t.Errorf("on = %+v, want the installation offered", st)
	}
	if st := ui.SetWatchdog(false); st.Error != "" || !removed {
		t.Errorf("off = %+v (removed=%v), want it switched off", st, removed)
	}
}

// Both switches show one setting: each one's change must refresh the other's line.
func TestRestartAndSignInSwitchesRefreshEachOther(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	body := func(name string) string {
		_, rest, ok := strings.Cut(string(js), "async function "+name+"() {")
		if !ok {
			t.Fatalf("%s not found", name)
		}
		b, _, _ := strings.Cut(rest, "\n}\n")
		return b
	}
	if !strings.Contains(body("toggleLoginAutostartCLI"), "loadHostSetup()") {
		t.Error("the sign-in switch leaves the restart line stale")
	}
	for _, name := range []string{"toggleLoginAutostartCLI", "toggleWatchdog"} {
		if first, _, _ := strings.Cut(strings.TrimSpace(body(name)), ";"); !strings.Contains(first, "watchdogBusy") || !strings.Contains(first, "autostartBusy") {
			t.Errorf("%s starts while the other switch is still working: %s", name, first)
		}
	}
	for _, want := range []string{"wdBtn.disabled = watchdogBusy || autostartBusy", "autoBtn.disabled = autostartBusy || watchdogBusy"} {
		if !strings.Contains(string(js), want) {
			t.Errorf("missing: %s", want)
		}
	}
	if w := body("toggleWatchdog"); !strings.Contains(w, "loadAutostart()") || !strings.Contains(w, "needs_install") {
		t.Error("the restart switch leaves the sign-in line stale, or never offers the installation")
	}
}
