package main

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func twinCell(name, mesh, inst string) map[string]any {
	c := map[string]any{"name": name, "instance_id": inst, "standalone": mesh == "", "local": map[string]any{"state": "running"}}
	if mesh != "" {
		c["mesh_id"] = mesh
	}
	return c
}

// twinUI has a stand-in for the native a4sx and notes what is stopped and which start a terminal would get.
func twinUI(t *testing.T, cells ...any) (ui *UI, stops *int, starts *[][]string) {
	t.Helper()
	ui, _ = newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "windows" }
	installTestSidebarLaunchers(t, ui, true, false)
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatal(err)
	}
	ui.snap = &status.Snapshot{Host: "pc", Cells: map[string]any{"cells": cells}}
	stops, starts = new(int), new([][]string)
	ui.stopLiveCellFn = func(context.Context, string, string) error { *stops++; return nil }
	ui.openTerminalFn = func(_, _ string, args []string) error { *starts = append(*starts, args); return nil }
	ui.pollCellRunningFn = func(string, time.Time) bool { return true }
	return ui, stops, starts
}

func twinRequest(t *testing.T, mesh, inst, program string) SidebarLaunchRequest {
	hist, _ := writeTestClaudeHistory(t, t.TempDir(), "twin.jsonl")
	return SidebarLaunchRequest{ChatID: "twin", HistoryPath: hist, WorkDir: t.TempDir(), SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: program, CellName: "worker", MeshID: mesh, InstanceID: inst, IsCell: true, RunningHost: "pc", ConfirmedStop: true}
}

func TestStopAndLaunchStartsTheRightTwin(t *testing.T) {
	a, b, alone := twinCell("worker", "msh_a", "ins_a"), twinCell("worker", "msh_b", "ins_b"), twinCell("worker", "", "ins_s")
	for _, c := range []struct{ mesh, inst, want string }{{"msh_a", "ins_a", "msh_a"}, {"msh_b", "ins_b", "msh_b"}, {"", "ins_b", "msh_b"}, {"", "ins_s", "standalone"}} {
		ui, stops, starts := twinUI(t, a, b, alone)
		res := ui.LaunchChatAsCell(twinRequest(t, c.mesh, c.inst, sessionbackup.ProgramClaudeCode))
		if !res.OK || *stops != 1 || len(*starts) != 1 || !slices.Equal((*starts)[0][:5], []string{"launch", "--cell", "worker", "--mesh", c.want}) {
			t.Errorf("%+v: %+v, stopped %d, started %q", c, res, *stops, *starts)
		}
	}
}

func TestStopAndLaunchStopsNothingWhenTwinsLookAlike(t *testing.T) {
	unknown := map[string]any{"name": "worker", "instance_id": "ins_b"} // the list doesn't say its mesh
	for name, cells := range map[string][]any{
		"same mesh":    {twinCell("worker", "msh_a", "ins_a"), twinCell("worker", "msh_a", "ins_b")},
		"mesh unknown": {twinCell("worker", "msh_a", "ins_a"), unknown},
	} {
		ui, stops, starts := twinUI(t, cells...)
		res := ui.LaunchChatAsCell(twinRequest(t, "msh_a", "ins_a", sessionbackup.ProgramClaudeCode))
		if res.OK || res.OldCellStopped || *stops != 0 || len(*starts) != 0 || res.Error != SidebarLaunchTwinErr {
			t.Errorf("%s: %+v, stopped %d, started %q", name, res, *stops, *starts)
		}
	}
}

// `agy-plugin attach` takes a mesh id, but not `standalone`: that is said before the cell is stopped.
func TestAntigravityAttachNamesTheMesh(t *testing.T) {
	ui, stops, _ := twinUI(t, twinCell("worker", "", "ins_s"), twinCell("worker", "msh_a", "ins_a"))
	plan, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{CellName: "worker", MeshID: "msh_a", HarnessKey: "antigravity"})
	if err != nil || !slices.Equal(plan.Args, []string{"agy-plugin", "attach", "--cell", "worker", "--mesh", "msh_a", "--json"}) {
		t.Errorf("plan = %+v, %v", plan, err)
	}
	res := ui.LaunchChatAsCell(twinRequest(t, "", "ins_s", sessionbackup.ProgramAntigravity))
	if res.OK || *stops != 0 || !strings.Contains(res.Error, "in a mesh") {
		t.Errorf("standalone: %+v, stopped %d", res, *stops)
	}
	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{CellName: "worker", MeshID: "--yes", HarnessKey: "claude"}); err == nil {
		t.Error("an option passed for a mesh id")
	}
}

func TestStartOfAStoppedTwin(t *testing.T) {
	a, b, alone := twinCell("worker", "msh_a", "ins_a"), twinCell("worker", "msh_b", "ins_b"), twinCell("worker", "", "ins_s")
	item := SidebarChatItem{ID: "x", IsCell: true, CellName: "worker", LocalConfirmed: true, Folder: t.TempDir()}
	for _, c := range []struct{ mesh, inst, want string }{{"msh_b", "ins_b", "msh_b"}, {"", "ins_s", "standalone"}, {"", "", ""}} {
		ui, _, starts := twinUI(t, a, b, alone)
		item.MeshID, item.InstanceID = c.mesh, c.inst
		res := ui.startStoppedSidebarCell(item, "claude", sessionbackup.ProgramClaudeCode, true)
		if c.want == "" {
			if res.OK || res.Detail != SidebarLaunchTwinErr || len(*starts) != 0 {
				t.Errorf("unknown twin: %+v, started %q", res, *starts)
			}
		} else if !res.OK || len(*starts) != 1 || !slices.Equal((*starts)[0], []string{"launch", "--cell", "worker", "--mesh", c.want}) {
			t.Errorf("%+v: %+v, started %q", c, res, *starts)
		}
	}
}

func setReleaseBuild(t *testing.T) {
	a, b, c := status.BundledCLISHA256, status.BundledProxySHA256, status.BundledWatchdogSHA256
	t.Cleanup(func() { status.BundledCLISHA256, status.BundledProxySHA256, status.BundledWatchdogSHA256 = a, b, c })
	sum := strings.Repeat("a", 64)
	status.BundledCLISHA256, status.BundledProxySHA256, status.BundledWatchdogSHA256 = sum, sum, sum
}

// An installed app never runs an amdx.py that it finds on the computer; a developer build does.
func TestInstalledAppRunsNoFoundPython(t *testing.T) {
	for _, c := range []struct{ goos, harness, want string }{
		{"windows", "claude", SidebarLaunchNoOwnCLIErr}, {"linux", "claude", SidebarLaunchNoOwnCLIErr},
		{"linux", "antigravity", SidebarLaunchAgyThereErr},
	} {
		ui, _ := newTestSidebarLaunchUI(t)
		ui.goosFn = func() string { return c.goos }
		installTestSidebarLaunchers(t, ui, false, true)
		req := SidebarCellExecRequest{CellName: "worker", HarnessKey: c.harness}
		// The stand-in Python has no Windows name on another system.
		if plan, err := ui.planSidebarCellLaunch(req); (err != nil || plan.Kind != "python") && (c.goos != "windows" || runtime.GOOS == "windows") {
			t.Errorf("%+v, developer build: %+v, %v", c, plan, err)
		}
		if r := ui.cellLaunchDisabledReason(c.harness); r != "" {
			t.Errorf("%+v, developer build: disabled, %q", c, r)
		}
		t.Run(c.goos+"_"+c.harness, func(t *testing.T) {
			setReleaseBuild(t)
			if _, err := ui.planSidebarCellLaunch(req); err == nil || err.Error() != c.want {
				t.Errorf("installed app: %v", err)
			}
			if r := ui.cellLaunchDisabledReason(c.harness); r != c.want {
				t.Errorf("the menu says %q", r)
			}
		})
	}
	// With its own a4sx the installed app starts Claude Code, and still no Antigravity cell on Linux.
	setReleaseBuild(t)
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "linux" }
	installTestSidebarLaunchers(t, ui, true, true)
	if plan, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{CellName: "worker", HarnessKey: "claude"}); err != nil || plan.Kind != "native" {
		t.Errorf("own a4sx: %+v, %v", plan, err)
	}
	for _, goos := range []string{"linux", "windows"} { // refused before a running cell is stopped for it
		ui.goosFn = func() string { return goos }
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{CellName: "worker", HarnessKey: "antigravity"}); err == nil || err.Error() != SidebarLaunchAgyThereErr {
			t.Errorf("Antigravity on %s: %v", goos, err)
		}
	}
}

// Stop on the row of a cell in no mesh stops that one, not the cell with the same name in a mesh.
func TestStopStopsTheRightTwin(t *testing.T) {
	for _, c := range []struct{ inst, want string }{{"ins_s", "standalone"}, {"ins_a", "msh_a"}} {
		ui, _, _ := twinUI(t, twinCell("worker", "msh_a", "ins_a"), twinCell("worker", "", "ins_s"))
		ui.snap.Sessions = []status.Session{{Harness: "claude-code", SessionID: "sid-a", Cell: "worker", Mesh: "msh_a", InstanceID: "ins_a", Live: true},
			{Harness: "claude-code", SessionID: "sid-s", Cell: "worker", InstanceID: "ins_s", Live: true}}
		var ran [][]string
		ui.actions = &status.ActionRunner{CLI: status.Amdx{Bin: "fake-a4sx"}, RunCmd: func(_ context.Context, args []string) (status.CommandOutput, error) {
			ran = append(ran, args)
			return status.CommandOutput{}, nil
		}}
		id := ""
		for _, it := range ui.collectSidebarChats(ui.loadSidebarPrefs()) {
			if it.InstanceID == c.inst {
				id = it.ID
			}
		}
		if id == "" {
			t.Fatalf("%s: no row in %+v", c.inst, ui.collectSidebarChats(ui.loadSidebarPrefs()))
		}
		ui.SidebarStopCell(id, c.inst)
		if len(ran) == 0 || !slices.Equal(ran[0], []string{"mesh", "cell", "stop", "worker", "--mesh", c.want}) {
			t.Errorf("%s: %q", c.inst, ran)
		}
	}
}
