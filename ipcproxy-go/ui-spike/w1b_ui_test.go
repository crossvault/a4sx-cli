package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUIW1bMethodsAndFlag(t *testing.T) {
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "")
	var refreshes atomic.Int32
	ui := newUI(status.Amdx{Bin: "fake"}, nil, false)
	ui.takeFn = func(status.Amdx) status.Snapshot {
		refreshes.Add(1)
		return status.Snapshot{}
	}
	ui.actions.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
		return status.CommandOutput{Stdout: []byte(`{"ok":true,"peers":[]}`)}, nil
	}

	if ui.Info()["cells_lifecycle_enabled"] != true {
		t.Fatalf("expected cells_lifecycle_enabled=true by default, got %#v", ui.Info()["cells_lifecycle_enabled"])
	}
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "0")
	if ui.Info()["cells_lifecycle_enabled"] != false {
		t.Fatalf("expected cells_lifecycle_enabled=false when env=0, got %#v", ui.Info()["cells_lifecycle_enabled"])
	}
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "1")
	if ui.Info()["cells_lifecycle_enabled"] != true {
		t.Fatalf("expected cells_lifecycle_enabled=true when env=1, got %#v", ui.Info()["cells_lifecycle_enabled"])
	}

	waitRefresh := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for refreshes.Load() < want {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for refresh >= %d (got %d)", want, refreshes.Load())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// Read-only methods do not trigger refresh.
	if res := ui.ListMeshPeers("msh_1", "cell-a"); !res.OK {
		t.Fatalf("ListMeshPeers failed: %+v", res)
	}
	if res := ui.ExplainMeshTrafficWithCap("msh_1", "cell:a", "cell:b", "reply"); !res.OK {
		t.Fatalf("ExplainMeshTrafficWithCap failed: %+v", res)
	}
	if got := refreshes.Load(); got != 0 {
		t.Fatalf("read-only W1b methods must not refresh, got %d", got)
	}

	// Mutating methods trigger refresh on OK.
	if res := ui.CreateCellWithTTL("msh_1", "cell-a", 30); !res.OK {
		t.Fatalf("CreateCellWithTTL failed: %+v", res)
	}
	waitRefresh(1)
	if res := ui.StopCellInMesh("cell-a", "standalone"); !res.OK {
		t.Fatalf("StopCellInMesh failed: %+v", res)
	}
	waitRefresh(2)
	if res := ui.DetachCell("cell-a", "msh_1"); !res.OK {
		t.Fatalf("DetachCell failed: %+v", res)
	}
	waitRefresh(3)
	if res := ui.SetMeshTrafficRuleNoReplies("msh_1", "cell:a", "cell:b", "none", true); res.OK {
		t.Fatalf("SetMeshTrafficRuleNoReplies(none, true) must fail, got %+v", res)
	}
	if got := refreshes.Load(); got != 3 {
		t.Fatalf("rejected SetMeshTrafficRuleNoReplies must not refresh, got %d", got)
	}
	ui.actions.CLIVersionFn = func(context.Context) string { return status.MinCLIVersionOneWayNoReplies }
	if res := ui.SetMeshTrafficRuleNoReplies("msh_1", "cell:a", "cell:b", "one_way", true); !res.OK {
		t.Fatalf("SetMeshTrafficRuleNoReplies(one_way, true) failed: %+v", res)
	}
	waitRefresh(4)
	if res := ui.SetMeshTrafficRuleNoReplies("msh_1", "cell:a", "cell:b", "both", true); !res.OK {
		t.Fatalf("SetMeshTrafficRuleNoReplies(both, true) failed: %+v", res)
	}
	waitRefresh(5)
}

func TestUICancelPendingActionAbortsW1bBrowserConfirmWaits(t *testing.T) {
	cases := []struct {
		name string
		run  func(*UI) status.ActionResult
	}{
		{"RenameCell", func(u *UI) status.ActionResult { return u.RenameCell("cell-a", "cell-b", "msh_1") }},
		{"ApproveMeshCell", func(u *UI) status.ActionResult { return u.ApproveMeshCell("msh_1", "ins_1") }},
		{"DenyMeshCell", func(u *UI) status.ActionResult { return u.DenyMeshCell("msh_1", "ins_1") }},
		{"RevokeMeshCell", func(u *UI) status.ActionResult { return u.RevokeMeshCell("msh_1", "ins_1") }},
		{"SetMeshTrafficRuleNoReplies", func(u *UI) status.ActionResult {
			return u.SetMeshTrafficRuleNoReplies("msh_1", "cell:a", "cell:b", "both", true)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			ui := newUI(status.Amdx{Bin: "fake"}, nil, false)
			ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
			ui.actions.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
				started <- struct{}{}
				<-ctx.Done()
				return status.CommandOutput{}, ctx.Err()
			}

			done := make(chan status.ActionResult, 1)
			go func() { done <- tc.run(ui) }()

			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not invoke RunCmd in time", tc.name)
			}
			if !ui.CancelPendingAction() {
				t.Fatalf("CancelPendingAction returned false during %s", tc.name)
			}
			select {
			case res := <-done:
				if res.OK || res.Status != status.ActionStatusCancelled {
					t.Fatalf("%s expected cancelled result, got %+v", tc.name, res)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s hung after CancelPendingAction", tc.name)
			}
		})
	}
}

func TestW1bAssetsContracts(t *testing.T) {
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	html := string(htmlBytes)

	// Honest Forget wording (local only, never claims mesh removal).
	if strings.Contains(js, "from local state${meshID ? ` and mesh") {
		t.Error("confirmForgetCellAction still falsely claims mesh removal")
	}
	if !strings.Contains(js, "from this computer only") {
		t.Error("confirmForgetCellAction missing honest local-only wording")
	}

	// Feature-flagged UI containers default to hidden in index.html.
	for _, want := range []string{
		`id="peer-lifecycle-controls" class="btn-group" hidden`,
		`id="rule-no-replies-wrap" class="switch-inline" hidden`,
		`id="rule-explain-cap-wrap" class="matrix-explain-field" hidden`,
		`id="ccell-ttl-wrap" class="field" hidden`,
		`data-mpop="unblock_pair"`,
		`data-mpop="remove"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
	for _, gone := range []string{
		`rule-no-replies-note`,
		`Not available with One way yet.`,
	} {
		if strings.Contains(html, gone) {
			t.Errorf("index.html still contains %q", gone)
		}
	}

	// JS checks for cell name rule parity, owner name in peer table, and single DenyMeshCell call site.
	for _, want := range []string{
		`function isNewCellName(s)`,
		"Member · ${ownerName}",
		`confirmDetachCellAction(`,
		`approveMeshCellAction(`,
		`confirmDenyCellAction(`,
		`function syncRuleNoRepliesControl()`,
		`const allowed = mode === "both" || mode === "one_way";`,
		`if (!allowed && input.checked) input.checked = false;`,
		`$("#rule-mode").addEventListener("change", syncRuleNoRepliesControl)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestSwitchOnDefaultsAndOptOut(t *testing.T) {
	t.Setenv(tryOpenAgainEnv, "")
	if !openAgainEnabledFor("windows") {
		t.Fatalf("expected %s default ON on windows", tryOpenAgainEnv)
	}
	if openAgainEnabledFor("darwin") || openAgainEnabledFor("linux") {
		t.Fatalf("expected %s default OFF on darwin and linux", tryOpenAgainEnv)
	}
	for _, off := range []string{"0", "false", "off", "no"} {
		t.Setenv(tryOpenAgainEnv, off)
		if openAgainEnabledFor("windows") || openAgainEnabledFor("darwin") || openAgainEnabledFor("linux") {
			t.Fatalf("expected %s=%q to turn OFF on all OSes", tryOpenAgainEnv, off)
		}
	}
	for _, on := range []string{"1", "true", "yes", "on"} {
		t.Setenv(tryOpenAgainEnv, on)
		if !openAgainEnabledFor("windows") || !openAgainEnabledFor("darwin") || !openAgainEnabledFor("linux") {
			t.Fatalf("expected %s=%q to turn ON on all OSes", tryOpenAgainEnv, on)
		}
	}

	// A4SX_TRY_CELL_CHAT is a trial and stays OFF by default.
	t.Setenv(tryCellChatEnv, "")
	if envBool(tryCellChatEnv) {
		t.Fatalf("expected %s default OFF", tryCellChatEnv)
	}
}
