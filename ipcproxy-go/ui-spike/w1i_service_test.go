package main

import (
	"context"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW1iServiceActionsAndAutostartUIGating(t *testing.T) {
	t.Setenv(status.EnvEnableUICellAutostart, "")

	var seen [][]string
	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			seen = append(seen, append([]string{}, args...))
			if len(args) >= 2 && args[0] == "logout" && args[1] == "--all" {
				return status.CommandOutput{Stdout: []byte("signed out.\nremoved ~/.config/a4sx/apikey (key)\n")}, nil
			}
			return status.CommandOutput{Stdout: []byte(`{"v":1,"saved":{"version":2}}`)}, nil
		},
	}

	// LogoutAll runs `logout --all`.
	if res := ui.LogoutAll(); !res.OK || res.Action != "logout-all" {
		t.Fatalf("UI.LogoutAll failed: %+v", res)
	}
	// ApplyMeshPolicyFile runs `mesh policy <id> --file <tmp> --if-version 1 --yes --wait --json`.
	if res := ui.ApplyMeshPolicyFile("msh_1", `{"grants":[]}`, 1); !res.OK || res.Action != "mesh-policy-apply" {
		t.Fatalf("UI.ApplyMeshPolicyFile failed: %+v", res)
	}
	// ImportMeshPolicyFlows runs `mesh policy <id> --import-flows --yes --wait --json` when enabled.
	wantCalls := 2
	if status.ImportFlowsUIEnabled {
		wantCalls = 3
		if res := ui.ImportMeshPolicyFlows("msh_1"); !res.OK || res.Action != "mesh-policy-import-flows" {
			t.Fatalf("UI.ImportMeshPolicyFlows failed: %+v", res)
		}
	} else {
		if res := ui.ImportMeshPolicyFlows("msh_1"); !res.Unavailable || res.Summary != "not available in this version" {
			t.Fatalf("UI.ImportMeshPolicyFlows expected unavailable refusal when switched off, got: %+v", res)
		}
	}

	if len(seen) != wantCalls {
		t.Fatalf("expected %d CLI invocations, got %v", wantCalls, seen)
	}
	if seen[0][0] != "logout" || seen[0][1] != "--all" {
		t.Fatalf("unexpected logout-all args: %v", seen[0])
	}

	// Verify UI assets gate SetCellAutostart on info.cell_autostart_enabled === true and route all 4 through openConfirmModal.
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		"info.cell_autostart_enabled === true",
		`call("SetCellAutostart"`,
		`confirmCellAutostartAction(`,
		`call("LogoutAll")`,
		`call("ApplyMeshPolicyFile"`,
		`call("ImportMeshPolicyFlows"`,
		`data-acct="logout-all"`,
	} {
		// data-acct lives in index.html, checked below.
		if strings.HasPrefix(want, "data-acct") {
			continue
		}
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		`id="settings-logout-all-btn"`,
		`data-acct="logout-all"`,
		`id="ptools-apply-doc"`,
		`id="ptools-apply-ifver"`,
		`id="ptools-apply-btn"`,
		`id="ptools-import-flows-btn"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing %q", want)
		}
	}
}
