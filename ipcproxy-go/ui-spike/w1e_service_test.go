package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW1ePluginMutatorsFeatureFlagOnByDefault(t *testing.T) {
	t.Setenv(status.EnvEnableUIPluginMutators, "")

	called := 0
	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			called++
			return status.CommandOutput{Stdout: []byte("ok")}, nil
		},
	}

	info := ui.Info()
	if info["plugin_mutators_enabled"] != true {
		t.Fatalf("expected plugin_mutators_enabled=true by default, got %v", info["plugin_mutators_enabled"])
	}
	if res := ui.InstallPlugin("claude-code"); !res.OK {
		t.Fatalf("expected InstallPlugin to run by default, got %+v", res)
	}
	if res := ui.UninstallPlugin("claude-code"); !res.OK {
		t.Fatalf("expected UninstallPlugin to run by default, got %+v", res)
	}
	if called != 2 {
		t.Fatalf("expected 2 CLI invocations when flag is default on, got %d", called)
	}

	for _, off := range []string{"0", "false", "no", "off", " FALSE "} {
		t.Setenv(status.EnvEnableUIPluginMutators, off)
		if info := ui.Info(); info["plugin_mutators_enabled"] != false {
			t.Fatalf("expected plugin_mutators_enabled=false for env=%q, got %v", off, info["plugin_mutators_enabled"])
		}
		if res := ui.InstallPlugin("claude-code"); res.OK || !res.Unavailable || res.Status != status.ActionStatusUnavailable {
			t.Fatalf("expected InstallPlugin disabled for env=%q, got %+v", off, res)
		}
		if res := ui.UninstallPlugin("claude-code"); res.OK || !res.Unavailable || res.Status != status.ActionStatusUnavailable {
			t.Fatalf("expected UninstallPlugin disabled for env=%q, got %+v", off, res)
		}
	}
	if called != 2 {
		t.Fatalf("CLI must not be invoked when plugin mutators flag is off, got %d calls", called)
	}

	t.Setenv(status.EnvEnableUIPluginMutators, "1")
	if info := ui.Info(); info["plugin_mutators_enabled"] != true {
		t.Fatalf("expected plugin_mutators_enabled=true when env=1, got %v", info["plugin_mutators_enabled"])
	}
}
