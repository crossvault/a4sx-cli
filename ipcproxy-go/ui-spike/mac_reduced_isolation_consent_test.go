package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func TestMacReducedIsolationConsentPerCellLifecycle(t *testing.T) {
	dir := t.TempDir()
	ui := &UI{prefsDir: dir}

	if ui.HasMacReducedIsolationConsent("msh_team1", "alpha") {
		t.Fatal("fresh cell must not have reduced-isolation consent")
	}
	if err := ui.AcceptMacReducedIsolationConsent("", "alpha"); err == nil {
		t.Fatal("standalone/empty mesh must be rejected")
	}
	if err := ui.AcceptMacReducedIsolationConsent(launch.StandaloneMeshDir, "alpha"); err == nil {
		t.Fatal("standalone sentinel must be rejected")
	}

	if err := ui.AcceptMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	if !ui.HasMacReducedIsolationConsent("msh_team1", "alpha") {
		t.Fatal("expected alpha to be consented")
	}
	if ui.HasMacReducedIsolationConsent("msh_team1", "beta") {
		t.Fatal("consent for alpha must not apply to beta")
	}
	if ui.HasMacReducedIsolationConsent("msh_team2", "alpha") {
		t.Fatal("consent in msh_team1 must not apply to msh_team2")
	}
	if got := ui.ListMacReducedIsolationConsents(); !slices.Equal(got, []string{"msh_team1/alpha"}) {
		t.Fatalf("ListMacReducedIsolationConsents = %v, want [msh_team1/alpha]", got)
	}

	// Persisted across UI instances reading the same prefs dir.
	ui2 := &UI{prefsDir: dir}
	if !ui2.HasMacReducedIsolationConsent("msh_team1", "alpha") {
		t.Fatal("consent must persist across UI instances")
	}

	// Revocation takes it back immediately.
	if err := ui2.RevokeMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	if ui2.HasMacReducedIsolationConsent("msh_team1", "alpha") {
		t.Fatal("revoked cell must no longer have consent")
	}
	if got := ui2.ListMacReducedIsolationConsents(); len(got) != 0 {
		t.Fatalf("ListMacReducedIsolationConsents after revoke = %v, want empty", got)
	}
}

func TestMacReducedIsolationSidebarStartConsentFlow(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
	ui.goosFn = func() string { return "darwin" }

	// 1. Without consent: refused with NeedsMacReducedIsolationConsent, running cell NOT stopped.
	req := twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode)
	res := ui.LaunchChatAsCell(req)
	if res.OK || !res.NeedsMacReducedIsolationConsent {
		t.Fatalf("expected NeedsMacReducedIsolationConsent refusal, got %+v", res)
	}
	if res.OldCellStopped || *stops != 0 || len(*starts) != 0 {
		t.Fatalf("running cell must stay running when consent missing: res=%+v stops=%d starts=%d", res, *stops, len(*starts))
	}
	if res.MacReducedIsolationConsentTitle != MacReducedIsolationConsentTitle {
		t.Fatalf("consent title = %q, want %q", res.MacReducedIsolationConsentTitle, MacReducedIsolationConsentTitle)
	}
	if res.MacReducedIsolationConsentBody != MacReducedIsolationConsentBody {
		t.Fatalf("consent body = %q, want %q", res.MacReducedIsolationConsentBody, MacReducedIsolationConsentBody)
	}

	// 2. With AcceptMacReducedIsolation: consent is recorded, plan includes --mesh-reduced-isolation, launch succeeds.
	reqAccept := twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode)
	reqAccept.AcceptMacReducedIsolation = true
	res2 := ui.LaunchChatAsCell(reqAccept)
	if !res2.OK {
		t.Fatalf("expected launch to succeed with AcceptMacReducedIsolation, got %+v", res2)
	}
	if !ui.HasMacReducedIsolationConsent("msh_team1", "worker") {
		t.Fatal("expected per-cell consent to be persisted after accepting")
	}
	if len(*starts) != 1 || !slices.Contains((*starts)[0], "--mesh-reduced-isolation") {
		t.Fatalf("expected terminal args to include --mesh-reduced-isolation, got %+v", *starts)
	}

	// 3. Plan with --resume places --mesh-reduced-isolation before --.
	plan, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "worker",
		MeshID:     "msh_team1",
		HarnessKey: "claude",
		SessionID:  "11111111-1111-1111-1111-111111111111",
	})
	if err != nil {
		t.Fatalf("planSidebarCellLaunch: %v", err)
	}
	flagIdx := slices.Index(plan.Args, "--mesh-reduced-isolation")
	sepIdx := slices.Index(plan.Args, "--")
	if flagIdx < 0 || sepIdx < 0 || flagIdx > sepIdx {
		t.Fatalf("expected --mesh-reduced-isolation before --, got %v", plan.Args)
	}

	// 4. Subsequent launch without AcceptMacReducedIsolation succeeds because consent is remembered.
	reqAgain := twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode)
	res3 := ui.LaunchChatAsCell(reqAgain)
	if !res3.OK {
		t.Fatalf("expected remembered consent to allow subsequent launch, got %+v", res3)
	}

	// 5. Revoking consent makes the next launch require consent again.
	if err := ui.RevokeMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	res4 := ui.LaunchChatAsCell(twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode))
	if res4.OK || !res4.NeedsMacReducedIsolationConsent {
		t.Fatalf("expected consent prompt again after revoke, got %+v", res4)
	}
}

func TestMacReducedIsolationLaunchCommandCopy(t *testing.T) {
	dir := t.TempDir()
	ui := &UI{prefsDir: dir}
	cell := againCell{Name: "worker", MeshID: "msh_team1", Claude: true}

	// Before consent: never silently included on darwin.
	if cmd := launchCommandForOS(cell, false, "darwin", dir); strings.Contains(cmd, "--mesh-reduced-isolation") {
		t.Fatalf("launchCommandForOS must not include --mesh-reduced-isolation before consent: %q", cmd)
	}

	// After consent: included on darwin, never on linux/windows.
	if err := ui.AcceptMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	if cmd := launchCommandForOS(cell, false, "darwin", dir); !strings.Contains(cmd, "--mesh-reduced-isolation") {
		t.Fatalf("launchCommandForOS must include --mesh-reduced-isolation after consent: %q", cmd)
	}
	if cmd := launchCommandForOS(cell, false, "linux", dir); strings.Contains(cmd, "--mesh-reduced-isolation") {
		t.Fatalf("linux launchCommandForOS must not include --mesh-reduced-isolation: %q", cmd)
	}

	// After revoke: removed again.
	if err := ui.RevokeMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	if cmd := launchCommandForOS(cell, false, "darwin", dir); strings.Contains(cmd, "--mesh-reduced-isolation") {
		t.Fatalf("launchCommandForOS must drop --mesh-reduced-isolation after revoke: %q", cmd)
	}
}

func TestMacReducedIsolationAgainLaunchNoStartOnRecord(t *testing.T) {
	dir := t.TempDir()
	work := t.TempDir()
	ui := &UI{prefsDir: dir}
	cell := againCell{
		ID:     "ins_1",
		Name:   "worker",
		MeshID: "msh_team1",
		Folder: work,
		Claude: true,
	}
	target := openagain.Target{Key: againCellKey + "ins_1", Cells: []string{"ins_1"}, Asked: true}

	// No start on record + darwin + no consent -> refused.
	if _, _, err := againLaunchForOS(cell, target, "darwin", dir); !errors.Is(err, errMacReducedIsolationRequired) {
		t.Fatalf("againLaunchForOS without consent err = %v, want errMacReducedIsolationRequired", err)
	}

	// After consent -> includes --mesh-reduced-isolation.
	if err := ui.AcceptMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	_, args, err := againLaunchForOS(cell, target, "darwin", dir)
	if err != nil {
		t.Fatalf("againLaunchForOS with consent: %v", err)
	}
	if !slices.Contains(args, "--mesh-reduced-isolation") {
		t.Fatalf("againLaunchForOS args = %v, want --mesh-reduced-isolation", args)
	}

	// Revoked -> refused again.
	if err := ui.RevokeMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	if _, _, err := againLaunchForOS(cell, target, "darwin", dir); !errors.Is(err, errMacReducedIsolationRequired) {
		t.Fatalf("againLaunchForOS after revoke err = %v, want errMacReducedIsolationRequired", err)
	}
}

func TestMacReducedIsolationOpenCellConsent(t *testing.T) {
	ui, f, now := openUI(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againSnapshot(t, "worker", againMesh, 77)
	prefs := cli.StateA4sx()
	ui.prefsDir = prefs
	ui.clicks.goos = func() string { return "darwin" }
	ui.clicks.prefsDir = func() string { return prefs }

	// 1. Without consent: refused, terminal not opened.
	res := ui.OpenCell(backID)
	if res.OK || res.Status != openCellNot || !strings.Contains(res.Error, "mac_reduced_isolation_required") {
		t.Fatalf("OpenCell without consent = %+v, want not_opened with mac_reduced_isolation_required", res)
	}
	if len(f.calls) != 0 {
		t.Fatalf("terminal must not open without consent, got %v", f.calls)
	}

	// 2. With consent (immediately, without waiting openCellPause): opens terminal with --mesh-reduced-isolation.
	if err := ui.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	res2 := ui.OpenCell(backID)
	if !res2.OK {
		t.Fatalf("OpenCell with consent = %+v, want OK", res2)
	}
	if len(f.calls) != 1 || !strings.Contains(f.calls[0], "--mesh-reduced-isolation") {
		t.Fatalf("expected --mesh-reduced-isolation in OpenInTerminal call, got %v", f.calls)
	}

	// 3. After revoke (after pause): refused again.
	*now = now.Add(openCellPause + time.Second)
	if err := ui.RevokeMacReducedIsolationConsent(againMesh, "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	res3 := ui.OpenCell(backID)
	if res3.OK || res3.Status != openCellNot || !strings.Contains(res3.Error, "mac_reduced_isolation_required") {
		t.Fatalf("OpenCell after revoke = %+v, want not_opened with mac_reduced_isolation_required", res3)
	}
}


func TestMacReducedIsolationAgainLaunchRevokeBypassWithFlagInLast(t *testing.T) {
	dir := t.TempDir()
	work := t.TempDir()
	ui := &UI{prefsDir: dir}
	cell := againCell{
		ID:     "ins_1",
		Name:   "worker",
		MeshID: "msh_team1",
		Folder: work,
		Claude: true,
		Last: &launch.StartRecord{
			Kind:   launch.StartWindow,
			Folder: work,
			Mode:   "default",
			Flags:  []string{"--mesh-reduced-isolation"},
		},
	}
	target := openagain.Target{Key: againCellKey + "ins_1", Cells: []string{"ins_1"}, Asked: true}

	// With consent: relaunch succeeds and does not duplicate --mesh-reduced-isolation.
	if err := ui.AcceptMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	_, args, err := againLaunchForOS(cell, target, "darwin", dir)
	if err != nil {
		t.Fatalf("againLaunchForOS with consent: %v", err)
	}
	count := 0
	for _, a := range args {
		if a == "--mesh-reduced-isolation" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one --mesh-reduced-isolation flag, got %d in %v", count, args)
	}

	// After revoke: even though c.Last already contains --mesh-reduced-isolation,
	// Open again MUST refuse with errMacReducedIsolationRequired.
	if err := ui.RevokeMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	if _, _, err := againLaunchForOS(cell, target, "darwin", dir); !errors.Is(err, errMacReducedIsolationRequired) {
		t.Fatalf("againLaunchForOS after revoke with flag in c.Last err = %v, want errMacReducedIsolationRequired", err)
	}
}

func TestMacReducedIsolationNotPersistedOnPreflightOrLaunchFailure(t *testing.T) {
	t.Run("LaunchChatAsCell_preflight_failure_does_not_persist_consent", func(t *testing.T) {
		ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
		ui.goosFn = func() string { return "darwin" }
		ui.checkCellStartFn = func(context.Context, sidebarCellExecPlan, SidebarCellExecRequest) error {
			return errors.New("preflight boom")
		}
		req := twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode)
		req.AcceptMacReducedIsolation = true
		res := ui.LaunchChatAsCell(req)
		if res.OK {
			t.Fatalf("expected preflight failure, got %+v", res)
		}
		if *stops != 0 || len(*starts) != 0 {
			t.Fatalf("nothing should stop or start on preflight failure: stops=%d starts=%d", *stops, len(*starts))
		}
		if ui.HasMacReducedIsolationConsent("msh_team1", "worker") {
			t.Fatal("consent must NOT be persisted when preflight fails")
		}
	})

	t.Run("LaunchChatAsCell_needs_stop_confirm_does_not_persist_consent", func(t *testing.T) {
		ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
		ui.goosFn = func() string { return "darwin" }
		req := twinRequest(t, "msh_team1", "ins_1", sessionbackup.ProgramClaudeCode)
		req.ConfirmedStop = false
		req.StopExistingConfirmed = false
		req.AcceptMacReducedIsolation = true
		res := ui.LaunchChatAsCell(req)
		if res.OK || !res.NeedsStopConfirm {
			t.Fatalf("expected NeedsStopConfirm, got %+v", res)
		}
		if *stops != 0 || len(*starts) != 0 {
			t.Fatalf("nothing should stop or start when NeedsStopConfirm: stops=%d starts=%d", *stops, len(*starts))
		}
		if ui.HasMacReducedIsolationConsent("msh_team1", "worker") {
			t.Fatal("consent must NOT be persisted when NeedsStopConfirm is returned")
		}
	})

	t.Run("startStoppedSidebarCell_launch_failure_does_not_persist_consent", func(t *testing.T) {
		ui, _, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
		ui.goosFn = func() string { return "darwin" }
		ui.openTerminalFn = func(_, _ string, _ []string) error { return errors.New("terminal boom") }
		item := SidebarChatItem{
			ID:             "cell:msh_team1/worker",
			CellName:       "worker",
			MeshID:         "msh_team1",
			InstanceID:     "ins_1",
			LocalConfirmed: true,
			Folder:         t.TempDir(),
		}
		res := ui.startStoppedSidebarCellWithOptions(item, "claude", sessionbackup.ProgramClaudeCode, true, true)
		if res.OK {
			t.Fatalf("expected launch failure, got %+v", res)
		}
		if len(*starts) != 0 {
			t.Fatalf("expected no recorded starts, got %v", *starts)
		}
		if ui.HasMacReducedIsolationConsent("msh_team1", "worker") {
			t.Fatal("consent must NOT be persisted when stopped-cell launch fails")
		}
	})

	t.Run("startStoppedSidebarCell_success_persists_consent_and_passes_flag", func(t *testing.T) {
		ui, _, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
		ui.goosFn = func() string { return "darwin" }
		item := SidebarChatItem{
			ID:             "cell:msh_team1/worker",
			CellName:       "worker",
			MeshID:         "msh_team1",
			InstanceID:     "ins_1",
			LocalConfirmed: true,
			Folder:         t.TempDir(),
		}
		res := ui.startStoppedSidebarCellWithOptions(item, "claude", sessionbackup.ProgramClaudeCode, true, true)
		if !res.OK {
			t.Fatalf("expected launch to succeed, got %+v", res)
		}
		if len(*starts) != 1 || !slices.Contains((*starts)[0], "--mesh-reduced-isolation") {
			t.Fatalf("expected --mesh-reduced-isolation in terminal args, got %v", *starts)
		}
		if !ui.HasMacReducedIsolationConsent("msh_team1", "worker") {
			t.Fatal("consent must be persisted after launch succeeds")
		}
	})
}

func TestMacReducedIsolationOpenCellRefusalIncludesExactMeshID(t *testing.T) {
	ui, f, _ := openUI(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againSnapshot(t, "worker", againMesh, 77)
	prefs := t.TempDir()
	ui.prefsDir = prefs
	ui.clicks.goos = func() string { return "darwin" }

	res := ui.OpenCell(backID)
	if res.OK || res.Status != openCellNot || res.Error != "mac_reduced_isolation_required" {
		t.Fatalf("OpenCell without consent = %+v, want not_opened with mac_reduced_isolation_required", res)
	}
	if len(f.calls) != 0 {
		t.Fatalf("terminal must not open without consent, got %v", f.calls)
	}
	if got, _ := res.Data["mesh_id"].(string); got != againMesh {
		t.Fatalf("res.Data[mesh_id] = %q, want %q (data=%v)", got, againMesh, res.Data)
	}
	if got, _ := res.Data["mac_consent_mesh_id"].(string); got != againMesh {
		t.Fatalf("res.Data[mac_consent_mesh_id] = %q, want %q (data=%v)", got, againMesh, res.Data)
	}
	if got, _ := res.Data["mac_consent_cell_name"].(string); got != "worker" {
		t.Fatalf("res.Data[mac_consent_cell_name] = %q, want worker (data=%v)", got, res.Data)
	}

	// Verify app.js uses backend refusal data and has no name-only cellIndex.get(cell) fallback.
	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsBytes)
	idx := strings.Index(js, `res.error === "mac_reduced_isolation_required"`)
	if idx < 0 {
		t.Fatal("expected mac_reduced_isolation_required handler in assets/app.js")
	}
	snippet := js[idx : idx+700]
	if strings.Contains(snippet, "cellIndex.get(cell)") {
		t.Fatalf("assets/app.js open refusal handler must not fall back to name-only cellIndex.get(cell): %s", snippet)
	}
	if !strings.Contains(snippet, "mac_consent_mesh_id") {
		t.Fatalf("assets/app.js open refusal handler must read mac_consent_mesh_id from backend refusal data: %s", snippet)
	}
}
