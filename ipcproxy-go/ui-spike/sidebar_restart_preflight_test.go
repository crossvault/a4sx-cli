package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

func TestStartRunningCellAgainRefusedOnMacKeepsCellRunning(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
	ui.goosFn = func() string { return "darwin" }

	res := ui.LaunchChatAsCell(twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode))
	if res.OK {
		t.Fatalf("expected macOS mesh cell start without --mesh-reduced-isolation to be refused, got %+v", res)
	}
	if res.OldCellStopped {
		t.Fatalf("running cell must not be marked stopped when start is refused: %+v", res)
	}
	if *stops != 0 {
		t.Fatalf("running cell was stopped %d times before checking start acceptance; want 0", *stops)
	}
	if len(*starts) != 0 {
		t.Fatalf("terminal was opened %d times for a refused start; want 0", len(*starts))
	}
	if !res.NeedsMacReducedIsolationConsent || res.Error != MacReducedIsolationConsentBody {
		t.Fatalf("expected Mac reduced-isolation consent refusal (%q), got needs=%v err=%q", MacReducedIsolationConsentBody, res.NeedsMacReducedIsolationConsent, res.Error)
	}
}

func TestStartRunningCellAgainRefusedOnMacStandaloneKeepsCellRunning(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "", "ins_s"))
	ui.goosFn = func() string { return "darwin" }

	res := ui.LaunchChatAsCell(twinRequest(t, "", "ins_s", sessionbackup.ProgramClaudeCode))
	if res.OK {
		t.Fatalf("expected macOS standalone cell start without --no-sandbox to be refused, got %+v", res)
	}
	if res.OldCellStopped || *stops != 0 || len(*starts) != 0 {
		t.Fatalf("running standalone cell must stay running on refusal: res=%+v stops=%d starts=%d", res, *stops, len(*starts))
	}
	if strings.TrimSpace(res.Error) == "" {
		t.Fatalf("expected refusal reason in res.Error, got empty")
	}
}

func TestStartRunningCellAgainUnverifiedLauncherKeepsCellRunning(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
	ui.goosFn = func() string { return "linux" }
	// Remove the native binary so VerifyBeforeRun fails.
	if err := os.Remove(ui.amdx.Bin); err != nil {
		t.Fatalf("remove fake native bin: %v", err)
	}

	res := ui.LaunchChatAsCell(twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode))
	if res.OK {
		t.Fatalf("expected missing/unverified launcher to fail, got %+v", res)
	}
	if res.OldCellStopped || *stops != 0 || len(*starts) != 0 {
		t.Fatalf("running cell must stay running when launcher verification fails: res=%+v stops=%d starts=%d", res, *stops, len(*starts))
	}
	if strings.TrimSpace(res.Error) == "" {
		t.Fatalf("expected refusal reason in res.Error, got empty")
	}
}

func TestStartRunningCellAgainPreflightHookRefusalKeepsCellRunning(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
	ui.goosFn = func() string { return "linux" }
	ui.checkCellStartFn = func(_ context.Context, _ sidebarCellExecPlan, _ SidebarCellExecRequest) error {
		return errors.New("«worker» didn't start: preflight refused")
	}

	res := ui.LaunchChatAsCell(twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode))
	if res.OK || res.OldCellStopped || *stops != 0 || len(*starts) != 0 {
		t.Fatalf("running cell must stay running on preflight refusal: res=%+v stops=%d starts=%d", res, *stops, len(*starts))
	}
	if res.Error != "«worker» didn't start: preflight refused" {
		t.Fatalf("res.Error = %q, want exact refusal reason", res.Error)
	}
}
