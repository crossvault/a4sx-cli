package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// "Start" on a stopped cell starts that cell: no question about stopping it, and no conversation is needed for it.
func TestStartOnAStoppedCellStartsIt(t *testing.T) {
	ui := newTestSidebarUI(t)
	prevOpen, prevScan, prevExtra, prevLaunch := discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn
	prevDetect := sidebarDetectHarnessesFn
	t.Cleanup(func() {
		discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn = prevOpen, prevScan, prevExtra, prevLaunch
		sidebarDetectHarnessesFn = prevDetect
	})
	discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarLaunchFn = nil, nil, nil
	sidebarDetectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{Name: "Claude Code", Installed: true},
			{Name: "Codex", Installed: true},
			{Name: "Grok", Installed: false},
		}
	}
	history := ""
	sidebarExtraChatsFn = func(*UI) []SidebarChatItem {
		return []SidebarChatItem{{ID: "cell:msh_1/one", Title: "one", Program: "Claude Code", Harness: "claude", IsCell: true, CellName: "one", Folder: t.TempDir(),
			MeshID: "msh_1", InstanceID: "ins_1", Host: "pc", LocalConfirmed: true, SessionID: "s-1", HistoryPath: history}}
	}
	ui.snap = &status.Snapshot{Host: "pc"}
	var got []SidebarCellExecRequest
	ui.launchCellFn = func(_ context.Context, r SidebarCellExecRequest) error { got = append(got, r); return nil }

	req := SidebarLaunchRequest{ChatID: "cell:msh_1/one", TargetProgram: "Claude Code", MeshID: "msh_1", InstanceID: "ins_1"}
	if res := ui.SidebarLaunchAsCell(req); !res.NeedsConsent || len(got) != 0 {
		t.Fatalf("the first start asks once: %+v, started %d", res, len(got))
	}
	req.ConsentAccepted = true
	if res := ui.SidebarLaunchAsCell(req); !res.OK || res.NeedsStopConfirm || len(got) != 1 || got[0].CellName != "one" || got[0].SessionID != "" {
		t.Fatalf("start = %+v, started %+v", res, got)
	}
	history = `C:\x\a4sx\harness\one\claude\projects\p\s-1.jsonl`
	if res := ui.SidebarLaunchAsCell(req); !res.OK || len(got) != 2 || got[1].SessionID != "s-1" {
		t.Fatalf("with its own conversation = %+v, started %+v", res, got)
	}
}

// A chat that isn't a cell yet has no stored cell to start: the window "Add a chat" makes one.
func TestLaunchAsCellOfAPlainChatLeadsToAddAChat(t *testing.T) {
	ui := newTestSidebarUI(t)
	prevOpen, prevScan, prevExtra, prevLaunch, prevDetect := discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn, sidebarDetectHarnessesFn
	t.Cleanup(func() {
		discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn, sidebarDetectHarnessesFn = prevOpen, prevScan, prevExtra, prevLaunch, prevDetect
	})
	discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarLaunchFn = nil, nil, nil
	sidebarDetectHarnessesFn = func(context.Context, bool) []status.HarnessInfo {
		return []status.HarnessInfo{{Name: "Claude Code", Installed: true}}
	}
	sidebarExtraChatsFn = func(*UI) []SidebarChatItem {
		return []SidebarChatItem{{ID: "chat:claude:s-9", Title: "Plan", Program: "Claude Code", Harness: "claude", SessionID: "s-9", Live: true}}
	}
	ui.launchCellFn = nil
	ui.openTerminalFn = func(string, string, []string) error { t.Error("nothing may be started"); return nil }
	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{ChatID: "chat:claude:s-9", TargetProgram: "Claude Code", ConsentAccepted: true})
	if res.OK || res.Code != "needs_new_cell" || res.SessionID != "s-9" {
		t.Fatalf("res = %+v", res)
	}
}

// Fail closed when a stopped cell is not confirmed to live on this computer.
func TestSidebarStartStoppedRefusesUnconfirmedLocal(t *testing.T) {
	ui := newTestSidebarUI(t)
	prevOpen, prevScan, prevExtra, prevLaunch, prevDetect := discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn, sidebarDetectHarnessesFn
	t.Cleanup(func() {
		discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarExtraChatsFn, sidebarLaunchFn, sidebarDetectHarnessesFn = prevOpen, prevScan, prevExtra, prevLaunch, prevDetect
	})
	discoverOpenChatsFn, sidebarScanLocalChatsFn, sidebarLaunchFn = nil, nil, nil
	sidebarDetectHarnessesFn = func(context.Context, bool) []status.HarnessInfo {
		return []status.HarnessInfo{{Name: "Claude Code", Installed: true}}
	}
	sidebarExtraChatsFn = func(*UI) []SidebarChatItem {
		return []SidebarChatItem{{
			ID: "cell:msh_1/remote", Title: "remote", Program: "Claude Code", Harness: "claude",
			IsCell: true, CellName: "remote", MeshID: "msh_1", InstanceID: "ins_1",
			Host: "other-pc", LocalConfirmed: false, SessionID: "s-1",
		}}
	}
	ui.snap = &status.Snapshot{Host: "pc"}
	var got []SidebarCellExecRequest
	ui.launchCellFn = func(_ context.Context, r SidebarCellExecRequest) error {
		got = append(got, r)
		return nil
	}
	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID: "cell:msh_1/remote", TargetProgram: "Claude Code",
		MeshID: "msh_1", InstanceID: "ins_1", ConsentAccepted: true,
	})
	if res.OK || res.Code != "not_local" || len(got) != 0 {
		t.Fatalf("expected not_local refusal with zero launches, got res=%+v launches=%+v", res, got)
	}
}
