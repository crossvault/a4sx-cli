package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW1cServiceFeatureFlagsDefaults(t *testing.T) {
	t.Setenv(status.EnvEnableUIUninstall, "")
	t.Setenv(status.EnvEnableUICellAutostart, "")

	called := false
	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			called = true
			return status.CommandOutput{Stdout: []byte(`{"ok":true}`)}, nil
		},
	}

	info := ui.Info()
	if info["uninstall_enabled"] != false {
		t.Fatalf("expected uninstall_enabled=false by default, got %v", info["uninstall_enabled"])
	}
	if info["cell_autostart_enabled"] != true {
		t.Fatalf("expected cell_autostart_enabled=true by default, got %v", info["cell_autostart_enabled"])
	}

	if res := ui.UninstallA4SX(false); res.OK || !res.Unavailable || res.Status != status.ActionStatusUnavailable {
		t.Fatalf("expected UninstallA4SX disabled by flag, got %+v", res)
	}
	if called {
		t.Fatalf("CLI must not be invoked when uninstall feature flag is off")
	}

	// Cell autostart is ON by default; =0 turns it off cleanly.
	if res := ui.SetCellAutostart("dev-box", "msh_1", true); !res.OK {
		t.Fatalf("expected SetCellAutostart enabled by default, got %+v", res)
	}
	if !called {
		t.Fatalf("expected CLI invocation when cell autostart is enabled by default")
	}
	called = false
	t.Setenv(status.EnvEnableUICellAutostart, "0")
	if info = ui.Info(); info["cell_autostart_enabled"] != false {
		t.Fatalf("expected cell_autostart_enabled=false when =0, got %v", info["cell_autostart_enabled"])
	}
	if res := ui.SetCellAutostart("dev-box", "", true); res.OK || !res.Unavailable || res.Status != status.ActionStatusUnavailable {
		t.Fatalf("expected SetCellAutostart disabled when =0, got %+v", res)
	}
	if called {
		t.Fatalf("CLI must not be invoked when cell autostart is disabled")
	}

	// Turning uninstall on explicitly allows invocation cleanly.
	t.Setenv(status.EnvEnableUIUninstall, "1")
	t.Setenv(status.EnvEnableUICellAutostart, "1")
	if res := ui.UninstallA4SX(true); !res.OK {
		t.Fatalf("expected UninstallA4SX to run when flag is on, got %+v", res)
	}
	if !called {
		t.Fatalf("expected CLI invocation when uninstall flag is on")
	}
}
