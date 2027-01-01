package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestMacReducedIsolationApprovedWordingAndUIFlows(t *testing.T) {
	const wantTitle = "Start this cell with reduced isolation?"
	const wantBody = "a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu."

	if MacReducedIsolationConsentTitle != wantTitle {
		t.Fatalf("MacReducedIsolationConsentTitle = %q, want %q", MacReducedIsolationConsentTitle, wantTitle)
	}
	if MacReducedIsolationConsentBody != wantBody {
		t.Fatalf("MacReducedIsolationConsentBody = %q, want %q", MacReducedIsolationConsentBody, wantBody)
	}

	sidebarRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sidebarJS := string(sidebarRaw)
	for _, want := range []string{
		wantTitle,
		wantBody,
		`confirmLabel: "Start"`,
		`cancelLabel: "Cancel"`,
		`function confirmMacReducedIsolationConsent(`,
		`accept_mac_reduced_isolation: !!acceptMacReducedIsolation`,
		`if (res.needs_mac_reduced_isolation_consent)`,
		`chat.mac_reduced_isolation_consented`,
		`label: "Don't allow reduced isolation"`,
		`callUI("RevokeMacReducedIsolationConsent", chat.mesh_id, chat.cell_name)`,
	} {
		if !strings.Contains(sidebarJS, want) {
			t.Errorf("assets/sidebar.js missing %q", want)
		}
	}

	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appJS := string(appRaw)
	for _, want := range []string{
		wantTitle,
		wantBody,
		`confirmLabel: typeof onAccepted === "function" ? "Start" : "Allow"`,
		`function confirmMacReducedIsolation(`,
		`call("AcceptMacReducedIsolationConsent", meshID, cellName)`,
		`call("RevokeMacReducedIsolationConsent", meshID, cellName)`,
		`call("ListMacReducedIsolationConsents")`,
		`res.status === "not_opened" && res.error === "mac_reduced_isolation_required"`,
		`method === "OpenAgainNow" && againErrorCode === "not_opened" && againView && againView.detail === "mac_reduced_isolation_required"`,
		`if (row.needs_mac_reduced_consent)`,
		`label: "Don't allow reduced isolation"`,
		`revokeMacReducedIsolationFor(meshID, name)`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
}

func TestMacReducedIsolationSidebarServiceAndTreeFlow(t *testing.T) {
	ui, stops, starts := twinUI(t, twinCell("worker", "msh_team1", "ins_1"))
	ui.goosFn = func() string { return "darwin" }
	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
		}
	}

	workDir := t.TempDir()
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "mac-consent.jsonl")
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:             "cell:msh_team1/worker",
				Title:          "worker",
				Program:        sessionbackup.ProgramClaudeCode,
				Harness:        "claude",
				Folder:         workDir,
				IsCell:         true,
				Live:           false,
				LocalConfirmed: true,
				CellName:       "worker",
				MeshID:         "msh_team1",
				InstanceID:     "ins_1",
				HistoryPath:    histPath,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	// 1. Running cell Start via SidebarLaunchAsCell with StopExistingConfirmed=true and no Mac consent
	//    prompts with exact approved text and MUST NOT stop the running cell.
	res1 := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:msh_team1/worker",
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		MeshID:                "msh_team1",
		InstanceID:            "ins_1",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res1.OK || !res1.NeedsMacReducedIsolationConsent || res1.Code != "needs_mac_reduced_isolation_consent" {
		t.Fatalf("SidebarLaunchAsCell without consent = %+v, want needs_mac_reduced_isolation_consent", res1)
	}
	if res1.MacReducedIsolationConsentTitle != MacReducedIsolationConsentTitle || res1.MacReducedIsolationConsentBody != MacReducedIsolationConsentBody {
		t.Fatalf("unexpected consent copy: title=%q body=%q", res1.MacReducedIsolationConsentTitle, res1.MacReducedIsolationConsentBody)
	}
	if *stops != 0 || len(*starts) != 0 {
		t.Fatalf("Cancel/prompt must not stop or start anything: stops=%d starts=%d", *stops, len(*starts))
	}

	// 1b. Stopped cell Start via startStoppedSidebarCellWithOptions without consent also prompts cleanly.
	resStopped := ui.startStoppedSidebarCellWithOptions(SidebarChatItem{
		ID:             "cell:msh_team1/worker",
		Title:          "worker",
		Program:        sessionbackup.ProgramClaudeCode,
		Harness:        "claude",
		Folder:         workDir,
		IsCell:         true,
		Live:           false,
		LocalConfirmed: true,
		CellName:       "worker",
		MeshID:         "msh_team1",
		InstanceID:     "ins_1",
		HistoryPath:    histPath,
	}, "claude", sessionbackup.ProgramClaudeCode, true, false)
	if resStopped.OK || !resStopped.NeedsMacReducedIsolationConsent || resStopped.Code != "needs_mac_reduced_isolation_consent" {
		t.Fatalf("startStoppedSidebarCellWithOptions without consent = %+v, want needs_mac_reduced_isolation_consent", resStopped)
	}
	if resStopped.MacReducedIsolationConsentTitle != MacReducedIsolationConsentTitle || resStopped.MacReducedIsolationConsentBody != MacReducedIsolationConsentBody {
		t.Fatalf("unexpected stopped-cell consent copy: title=%q body=%q", resStopped.MacReducedIsolationConsentTitle, resStopped.MacReducedIsolationConsentBody)
	}

	// 2. Tree before consent has MacReducedIsolationConsented=false.
	tree1 := ui.GetSidebarTree()
	item1, ok := findMacConsentSidebarItemByID(tree1, "cell:msh_team1/worker")
	if !ok {
		t.Fatal("worker item missing from sidebar tree")
	}
	if item1.MacReducedIsolationConsented {
		t.Fatal("expected MacReducedIsolationConsented=false before consent")
	}

	// 3. Clicking Start retries with AcceptMacReducedIsolation=true -> succeeds and persists consent.
	res2 := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                    "cell:msh_team1/worker",
		TargetProgram:             sessionbackup.ProgramClaudeCode,
		MeshID:                    "msh_team1",
		InstanceID:                "ins_1",
		ConsentAccepted:           true,
		StopExistingConfirmed:     true,
		AcceptMacReducedIsolation: true,
	})
	if !res2.OK {
		t.Fatalf("SidebarLaunchAsCell with AcceptMacReducedIsolation = %+v, want OK", res2)
	}
	if len(*starts) != 1 {
		t.Fatalf("expected 1 start after accepting consent, got %d", len(*starts))
	}

	// 4. Tree now reports MacReducedIsolationConsented=true so the cell's menu shows revoke.
	tree2 := ui.GetSidebarTree()
	item2, ok := findMacConsentSidebarItemByID(tree2, "cell:msh_team1/worker")
	if !ok || !item2.MacReducedIsolationConsented {
		t.Fatalf("expected MacReducedIsolationConsented=true in tree after accept, got ok=%v item=%+v", ok, item2)
	}

	// 5. Revoking from the cell's menu clears consent and next Start prompts again.
	if err := ui.RevokeMacReducedIsolationConsent("msh_team1", "worker"); err != nil {
		t.Fatalf("RevokeMacReducedIsolationConsent: %v", err)
	}
	tree3 := ui.GetSidebarTree()
	item3, ok := findMacConsentSidebarItemByID(tree3, "cell:msh_team1/worker")
	if !ok || item3.MacReducedIsolationConsented {
		t.Fatalf("expected MacReducedIsolationConsented=false after revoke, got ok=%v item=%+v", ok, item3)
	}
	res3 := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:msh_team1/worker",
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		MeshID:                "msh_team1",
		InstanceID:            "ins_1",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res3.OK || !res3.NeedsMacReducedIsolationConsent {
		t.Fatalf("SidebarLaunchAsCell after revoke = %+v, want NeedsMacReducedIsolationConsent=true", res3)
	}
}

func findMacConsentSidebarItemByID(tree SidebarTreeResponse, id string) (SidebarChatItem, bool) {
	var search func([]SidebarChatItem) (SidebarChatItem, bool)
	search = func(items []SidebarChatItem) (SidebarChatItem, bool) {
		for _, it := range items {
			if it.ID == id {
				return it, true
			}
			if found, ok := search(it.Children); ok {
				return found, true
			}
		}
		return SidebarChatItem{}, false
	}
	if found, ok := search(tree.Pinned); ok {
		return found, true
	}
	for _, f := range tree.Folders {
		if found, ok := search(f.Items); ok {
			return found, true
		}
	}
	if found, ok := search(tree.NoFolder); ok {
		return found, true
	}
	return search(tree.Archived)
}

func TestMacReducedIsolationOpenAgainSafeCodeAndUI(t *testing.T) {
	if got := openAgainSafeCode(errMacReducedIsolationRequired.Error()); got != "mac_reduced_isolation_required" {
		t.Fatalf("openAgainSafeCode = %q, want mac_reduced_isolation_required", got)
	}
	if got := explainOpenAgainCode(errMacReducedIsolationRequired.Error()); got != MacReducedIsolationConsentBody {
		t.Fatalf("explainOpenAgainCode = %q, want %q", got, MacReducedIsolationConsentBody)
	}
}

func TestMacReducedIsolationUIScript(t *testing.T) {
	src := appJS(t)
	runJS(t, "mac_reduced_isolation_ui_test.js",
		"/*MAC_CONSENT*/", jsPart(t, src, "// mac reduced-isolation consent: begin", "// mac reduced-isolation consent: end"),
		"/*CELL_BACK*/", jsPart(t, src, "function cellBackText(row, cell) {", "\n// cellWindowMayBe:"),
		"/*AGAIN_SAID*/", jsPart(t, src, "function againSaid(code) {", "\nfunction againErrorText(v) {"),
	)
}

// Bug #1 RED -> GREEN: Mac side-panel Start (StartCells) must ask once when unconsented,
// start the terminal cell when consented (never "It runs in a terminal..."), enforce
// per-cell consent on multi-cell Start selected, keep closed backChat unchanged, and
// leave Windows behavior 100% unchanged.
func TestMacReducedIsolationSidePanelStartCells(t *testing.T) {
	dir := t.TempDir()
	projA := t.TempDir()
	projB := t.TempDir()
	var launched []SidebarCellExecRequest
	u := newUI(status.Amdx{Bin: "fake"}, nil, false)
	u.prefsDir = dir
	u.goosFn = func() string { return "darwin" }
	u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		launched = append(launched, req)
		return nil
	}
	u.cellsBack = func() []CellBack {
		return []CellBack{
			{Cell: "ins_a", Name: "alpha", Kind: backTerminal, State: chatClosed, Folder: projA, Command: "a4sx launch --cell alpha", home: "msh_team1"},
			{Cell: "ins_b", Name: "beta", Kind: backTerminal, State: chatClosed, Folder: projB, Command: "a4sx launch --cell beta", home: "msh_team1"},
			{Cell: "ins_c", Name: "chatc", Kind: backChat, State: chatClosed, home: "msh_team1"},
		}
	}

	// 1. Unconsented Mac side-panel Start asks for consent (never terminal-only refusal).
	res1 := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
	if res1.OK || res1.Failed != 1 || len(res1.Items) != 1 {
		t.Fatalf("unconsented StartCells = %+v, want OK=false Failed=1", res1)
	}
	if res1.Items[0].Error != errMacReducedIsolationRequired.Error() {
		t.Fatalf("unconsented StartCells item error = %q, want %q", res1.Items[0].Error, errMacReducedIsolationRequired.Error())
	}
	if strings.Contains(res1.Items[0].Error, "It runs in a terminal") || strings.Contains(res1.Items[0].Summary, "It runs in a terminal") {
		t.Fatalf("unconsented StartCells returned terminal-only refusal: %+v", res1.Items[0])
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches before consent, got %d", len(launched))
	}

	// 2. After accepting consent for alpha, side-panel Start actually starts alpha.
	if err := u.AcceptMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	res2 := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
	if !res2.OK || res2.Succeeded != 1 || len(launched) != 1 {
		t.Fatalf("consented StartCells = %+v, launched=%d, want OK=true Succeeded=1 launched=1", res2, len(launched))
	}
	if launched[0].CellName != "alpha" || launched[0].MeshID != "msh_team1" || launched[0].WorkDir != projA {
		t.Fatalf("unexpected launch req: %+v", launched[0])
	}

	// 3. Multi-cell guard: StartCells([alpha, beta]) starts consented alpha ONLY; unconsented beta is refused.
	launched = nil
	resMulti := u.StartCells([]status.CellTarget{
		{Name: "alpha", MeshID: "msh_team1"},
		{Name: "beta", MeshID: "msh_team1"},
	})
	if resMulti.Succeeded != 1 || resMulti.Failed != 1 || len(launched) != 1 || launched[0].CellName != "alpha" {
		t.Fatalf("multi-cell StartCells = %+v, launched=%+v, want only alpha started", resMulti, launched)
	}
	if resMulti.Items[1].Error != errMacReducedIsolationRequired.Error() {
		t.Fatalf("unconsented beta item error = %q, want %q", resMulti.Items[1].Error, errMacReducedIsolationRequired.Error())
	}

	// 4. Closed backChat cell still returns "Its chat isn't open. Open it first."
	resChat := u.StartCells([]status.CellTarget{{Name: "chatc", MeshID: "msh_team1"}})
	if resChat.OK || len(resChat.Items) != 1 || resChat.Items[0].Error != "Its chat isn't open. Open it first." {
		t.Fatalf("closed backChat StartCells = %+v, want chat-not-open refusal", resChat)
	}

	// 5. Windows behavior is 100% unchanged even when Mac consent exists on disk.
	launched = nil
	u.goosFn = func() string { return "windows" }
	resWin := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
	if resWin.OK || len(resWin.Items) != 1 || resWin.Items[0].Error != "It runs in a terminal. Open it there; the side panel shows how." {
		t.Fatalf("windows StartCells = %+v, want unchanged terminal refusal", resWin)
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches on windows, got %d", len(launched))
	}

	// 6. app.js runBulkAction only prompts for consent on single-cell starts (never multi-cell).
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appJS := string(appRaw)
	for _, want := range []string{
		`targets.length === 1 && items.length === 1 && items[0].error === "mac_reduced_isolation_required"`,
		`confirmMacReducedIsolation(meshID, cellName, () => runBulkAction("bulk-start", targets))`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
}

// Bug #2 RED -> GREEN: Mac "Connect again" (ReconnectCell + reconnect_banner.js .rc-btn)
// must ask once when unconsented, start when consented, surface honest errors (never silent),
// and keep Windows behavior unchanged.
func TestMacReducedIsolationReconnectCell(t *testing.T) {
	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })
	offlineSnap := testCellSnapshot("alpha", "msh_team1", "Team", "ins_Alpha01", "claude", "stopped", nil, false)
	w.Observe(offlineSnap)

	var launched []SidebarCellExecRequest
	var launchErr error
	u := newUI(status.Amdx{Bin: "fake"}, nil, false)
	u.prefsDir = dir
	u.reconnect = w
	u.snap = &offlineSnap
	u.takeFn = func(status.Amdx) status.Snapshot { return offlineSnap }
	u.goosFn = func() string { return "darwin" }
	u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		launched = append(launched, req)
		return launchErr
	}
	projA := t.TempDir()
	u.cellsBack = func() []CellBack {
		return []CellBack{
			{Cell: "ins_Alpha01", Name: "alpha", Kind: backTerminal, State: chatClosed, Folder: projA, Command: "a4sx launch --cell alpha", home: "msh_team1"},
		}
	}

	// 1. Unconsented Mac ReconnectCell returns mac_reduced_isolation_required with consent metadata.
	res1 := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
	if res1.OK || res1.Error != errMacReducedIsolationRequired.Error() {
		t.Fatalf("unconsented ReconnectCell = %+v, want Error=%q", res1, errMacReducedIsolationRequired.Error())
	}
	if res1.Data["mac_consent_mesh_id"] != "msh_team1" || res1.Data["mac_consent_cell_name"] != "alpha" {
		t.Fatalf("unconsented ReconnectCell Data = %+v, want mesh+cell metadata", res1.Data)
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches before consent, got %d", len(launched))
	}

	// 2. Consented Mac ReconnectCell starts the cell.
	if err := u.AcceptMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}
	res2 := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
	if !res2.OK || res2.Status != status.ActionStatusOK || len(launched) != 1 {
		t.Fatalf("consented ReconnectCell = %+v, launched=%d, want OK=true launched=1", res2, len(launched))
	}

	// 3. Honest error returned when launch fails.
	launchErr = errors.New("terminal unavailable")
	resErr := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
	if resErr.OK || resErr.Summary == "" || !strings.Contains(resErr.Error, "terminal unavailable") {
		t.Fatalf("failing ReconnectCell = %+v, want honest error + summary", resErr)
	}
	launchErr = nil

	// 4. Windows ReconnectCell behavior is 100% unchanged.
	launched = nil
	u.goosFn = func() string { return "windows" }
	resWin := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
	if resWin.OK || resWin.Error != "It runs in a terminal. Open it there; the side panel shows how." {
		t.Fatalf("windows ReconnectCell = %+v, want unchanged terminal refusal", resWin)
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches on windows, got %d", len(launched))
	}

	// 5. reconnect_banner.js handles mac_reduced_isolation_required and never swallows errors silently.
	rcRaw, err := os.ReadFile(filepath.Join("assets", "reconnect_banner.js"))
	if err != nil {
		t.Fatalf("read assets/reconnect_banner.js: %v", err)
	}
	rcJS := string(rcRaw)
	for _, want := range []string{
		`mac_reduced_isolation_required`,
		`A4SXConfirmMacReducedIsolation`,
		`rc-detail-error`,
		`A4SXShowToast`,
	} {
		if !strings.Contains(rcJS, want) {
			t.Errorf("assets/reconnect_banner.js missing %q", want)
		}
	}
}

// Bug #3 RED -> GREEN: Side-panel "Allow reduced isolation…" dialog button says "Allow"
// when only saving consent (no onAccepted), and "Start" when starting/retrying (with onAccepted).
func TestMacReducedIsolationAllowButtonLabel(t *testing.T) {
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appJS := string(appRaw)
	want := `confirmLabel: typeof onAccepted === "function" ? "Start" : "Allow"`
	if !strings.Contains(appJS, want) {
		t.Fatalf("assets/app.js confirmMacReducedIsolation missing %q", want)
	}
}

// Finding #1 RED -> GREEN: macTerminalStartFn must NEVER blindly hardcode "claude".
// Unknown program (Command == "") must refuse with no_program (approved sentence) on both
// StartCells and ReconnectCell, and known non-claude harnesses must pass their actual harness key.
func TestMacTerminalStartRefusesUnknownProgram(t *testing.T) {
	dir := t.TempDir()
	projDir := t.TempDir()
	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)

	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })
	offlineSnap := testCellSnapshot("alpha", "msh_team1", "Team", "ins_Alpha01", "claude", "stopped", nil, false)
	w.Observe(offlineSnap)

	var launched []SidebarCellExecRequest
	u := newUI(status.Amdx{Bin: "fake"}, nil, false)
	u.prefsDir = dir
	u.reconnect = w
	u.snap = &offlineSnap
	u.takeFn = func(status.Amdx) status.Snapshot { return offlineSnap }
	u.goosFn = func() string { return "darwin" }
	u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		launched = append(launched, req)
		return nil
	}
	if err := u.AcceptMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}

	// 1a. StartCells with unknown program (Command == "") -> refused with no_program.
	u.cellsBack = func() []CellBack {
		return []CellBack{
			{Cell: "ins_Alpha01", Name: "alpha", Kind: backTerminal, State: chatClosed, Folder: projDir, Command: "", home: "msh_team1"},
		}
	}
	resStart := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
	if resStart.OK || resStart.Failed != 1 || len(resStart.Items) != 1 {
		t.Fatalf("unknown-program StartCells = %+v, want OK=false Failed=1", resStart)
	}
	if resStart.Items[0].Error != "no_program" || resStart.Items[0].Summary != status.TextOpenAgainNoProgram {
		t.Fatalf("unknown-program StartCells item = %+v, want Error=no_program Summary=%q", resStart.Items[0], status.TextOpenAgainNoProgram)
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches on unknown program, got %d", len(launched))
	}

	// 1b. ReconnectCell with unknown program (Command == "") -> refused with no_program.
	resRec := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
	if resRec.OK || resRec.Error != "no_program" || resRec.Summary != status.TextOpenAgainNoProgram {
		t.Fatalf("unknown-program ReconnectCell = %+v, want OK=false Error=no_program Summary=%q", resRec, status.TextOpenAgainNoProgram)
	}
	if len(launched) != 0 {
		t.Fatalf("expected 0 launches on unknown-program ReconnectCell, got %d", len(launched))
	}

	// 1c. Known non-claude harness in Command passes its actual harness key (never hardcoded "claude").
	u.cellsBack = func() []CellBack {
		return []CellBack{
			{Cell: "ins_Alpha01", Name: "alpha", Kind: backTerminal, State: chatClosed, Folder: projDir, Command: "a4sx launch --cell alpha --harness codex", home: "msh_team1"},
		}
	}
	resCodex := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
	if !resCodex.OK || len(launched) != 1 || launched[0].HarnessKey != "codex" {
		t.Fatalf("codex StartCells = %+v, launched=%+v, want OK=true HarnessKey=codex", resCodex, launched)
	}
}

// Finding #3 RED -> GREEN: macTerminalStartFn must refuse with no_folder when b.Folder is empty
// or does not exist on disk (never falling back to $HOME), on both StartCells and ReconnectCell.
func TestMacTerminalStartRefusesMissingOrEmptyFolder(t *testing.T) {
	dir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "gone-folder")
	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)

	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })
	offlineSnap := testCellSnapshot("alpha", "msh_team1", "Team", "ins_Alpha01", "claude", "stopped", nil, false)
	w.Observe(offlineSnap)

	var launched []SidebarCellExecRequest
	u := newUI(status.Amdx{Bin: "fake"}, nil, false)
	u.prefsDir = dir
	u.reconnect = w
	u.snap = &offlineSnap
	u.takeFn = func(status.Amdx) status.Snapshot { return offlineSnap }
	u.goosFn = func() string { return "darwin" }
	u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		launched = append(launched, req)
		return nil
	}
	if err := u.AcceptMacReducedIsolationConsent("msh_team1", "alpha"); err != nil {
		t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
	}

	for _, tc := range []struct {
		name   string
		folder string
		want   string
	}{
		{"empty_folder", "", "a4sx can't find the folder alpha last ran in."},
		{"missing_folder", missingDir, status.TextOpenAgainNoFolder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launched = nil
			u.cellsBack = func() []CellBack {
				return []CellBack{
					{Cell: "ins_Alpha01", Name: "alpha", Kind: backTerminal, State: chatClosed, Folder: tc.folder, Command: "a4sx launch --cell alpha", home: "msh_team1"},
				}
			}

			resStart := u.StartCells([]status.CellTarget{{Name: "alpha", MeshID: "msh_team1"}})
			if resStart.OK || resStart.Failed != 1 || len(resStart.Items) != 1 {
				t.Fatalf("StartCells(%s) = %+v, want OK=false Failed=1", tc.name, resStart)
			}
			if resStart.Items[0].Error != "no_folder" || !strings.Contains(resStart.Items[0].Summary, tc.want) {
				t.Fatalf("StartCells(%s) item = %+v, want Error=no_folder Summary=%q", tc.name, resStart.Items[0], tc.want)
			}
			if len(launched) != 0 {
				t.Fatalf("StartCells(%s): expected 0 launches, got %d", tc.name, len(launched))
			}

			resRec := u.ReconnectCell("alpha", "msh_team1", "ins_Alpha01")
			if resRec.OK || resRec.Error != "no_folder" || !strings.Contains(resRec.Summary, tc.want) {
				t.Fatalf("ReconnectCell(%s) = %+v, want OK=false Error=no_folder Summary=%q", tc.name, resRec, tc.want)
			}
			if len(launched) != 0 {
				t.Fatalf("ReconnectCell(%s): expected 0 launches, got %d", tc.name, len(launched))
			}
		})
	}
}

// Finding #2 RED -> GREEN: Carry --local-login from the cell's start record into planned launch args
// for Mac StartCells, Mac ReconnectCell, AND startStoppedSidebarCell (on BOTH darwin AND windows),
// and NEVER add --local-login when the record does not have it.
func TestStartCarriesLocalLoginFromStartRecord(t *testing.T) {
	fakeA4sx := func(t *testing.T) status.Amdx {
		t.Helper()
		binName := "a4sx"
		if runtime.GOOS == "windows" {
			binName = "a4sx.exe"
		}
		bin := filepath.Join(t.TempDir(), binName)
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("write fake a4sx: %v", err)
		}
		return status.Amdx{Bin: bin}
	}

	setupRecord := func(t *testing.T, withLocalLogin bool) (prefsDir, projDir string) {
		t.Helper()
		isolateAgain(t)
		projDir = againFolder(t)
		prefsDir = t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		againRecord(t, "worker", backID, func(r *launch.StartRecord) {
			r.Folder = projDir
			if withLocalLogin {
				r.Flags = []string{"--local-login"}
			} else {
				r.Flags = nil
			}
		})
		return prefsDir, projDir
	}

	assertPlannedLocalLogin := func(t *testing.T, u *UI, req SidebarCellExecRequest, want bool) {
		t.Helper()
		plan, err := u.planSidebarCellLaunch(req)
		if err != nil {
			t.Fatalf("planSidebarCellLaunch(%+v): %v", req, err)
		}
		hasFlag := slices.Contains(plan.Args, "--local-login")
		if hasFlag != want {
			t.Fatalf("planned args = %v (has --local-login=%v), want %v", plan.Args, hasFlag, want)
		}
	}

	for _, withLocalLogin := range []bool{true, false} {
		label := "without_local_login"
		if withLocalLogin {
			label = "with_local_login"
		}

		t.Run("mac_StartCells_"+label, func(t *testing.T) {
			prefsDir, _ := setupRecord(t, withLocalLogin)
			var got SidebarCellExecRequest
			u := newUI(fakeA4sx(t), nil, false)
			u.prefsDir = prefsDir
			u.goosFn = func() string { return "darwin" }
			u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
				got = req
				return nil
			}
			if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
				t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
			}
			res := u.StartCells([]status.CellTarget{{Name: "worker", MeshID: againMesh}})
			if !res.OK || res.Succeeded != 1 {
				t.Fatalf("StartCells = %+v, want OK=true Succeeded=1", res)
			}
			assertPlannedLocalLogin(t, u, got, withLocalLogin)
		})

		t.Run("mac_ReconnectCell_"+label, func(t *testing.T) {
			prefsDir, _ := setupRecord(t, withLocalLogin)
			now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
			w := newReconnectWatcher(prefsDir, 60*time.Second, func() time.Time { return now })
			offlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "stopped", nil, false)
			w.Observe(offlineSnap)

			var got SidebarCellExecRequest
			u := newUI(fakeA4sx(t), nil, false)
			u.prefsDir = prefsDir
			u.reconnect = w
			u.snap = &offlineSnap
			u.takeFn = func(status.Amdx) status.Snapshot { return offlineSnap }
			u.goosFn = func() string { return "darwin" }
			u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
				got = req
				return nil
			}
			if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
				t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
			}
			res := u.ReconnectCell("worker", againMesh, backID)
			if !res.OK {
				t.Fatalf("ReconnectCell = %+v, want OK=true", res)
			}
			assertPlannedLocalLogin(t, u, got, withLocalLogin)
		})

		for _, goos := range []string{"darwin", "windows"} {
			t.Run(goos+"_startStoppedSidebarCell_"+label, func(t *testing.T) {
				prefsDir, projDir := setupRecord(t, withLocalLogin)
				var got SidebarCellExecRequest
				u := newUI(fakeA4sx(t), nil, false)
				u.prefsDir = prefsDir
				u.goosFn = func() string { return goos }
				u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
					got = req
					return nil
				}
				if err := u.AcceptCellLaunchConsent(); err != nil {
					t.Fatalf("AcceptCellLaunchConsent: %v", err)
				}
				if goos == "darwin" {
					if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
						t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
					}
				}
				item := SidebarChatItem{
					ID:             "cell:" + againMesh + "/worker",
					CellName:       "worker",
					MeshID:         againMesh,
					InstanceID:     backID,
					Folder:         projDir,
					LocalConfirmed: true,
				}
				res := u.startStoppedSidebarCell(item, "claude", sessionbackup.ProgramClaudeCode, true)
				if !res.OK {
					t.Fatalf("startStoppedSidebarCell(%s) = %+v, want OK=true", goos, res)
				}
				assertPlannedLocalLogin(t, u, got, withLocalLogin)
			})
		}
	}
}

func TestLaunchChatAsCellLocalLoginCarriedBeforeStopAndOnlyForClaude(t *testing.T) {
	fakeA4sx := func(t *testing.T) status.Amdx {
		t.Helper()
		binName := "a4sx"
		if runtime.GOOS == "windows" {
			binName = "a4sx.exe"
		}
		bin := filepath.Join(t.TempDir(), binName)
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("write fake a4sx: %v", err)
		}
		return status.Amdx{Bin: bin}
	}

	setupRunningCell := func(t *testing.T, withLocalLogin bool) (prefsDir, projDir, histPath string) {
		t.Helper()
		isolateAgain(t)
		projDir = againFolder(t)
		prefsDir = t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		againRecord(t, "worker", backID, func(r *launch.StartRecord) {
			r.Folder = projDir
			if withLocalLogin {
				r.Flags = []string{"--local-login"}
			} else {
				r.Flags = nil
			}
		})
		histPath = filepath.Join(t.TempDir(), "hist.jsonl")
		if err := os.WriteFile(histPath, []byte(`{"type":"user","message":{"role":"user","content":"hello"}}`+"\n"), 0o600); err != nil {
			t.Fatalf("write hist: %v", err)
		}
		return prefsDir, projDir, histPath
	}

	makeRunningUI := func(t *testing.T, prefsDir string) *UI {
		t.Helper()
		snap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "online", nil, true)
		u := newUI(fakeA4sx(t), nil, false)
		u.prefsDir = prefsDir
		u.snap = &snap
		u.takeFn = func(status.Amdx) status.Snapshot { return snap }
		u.goosFn = func() string { return "darwin" }
		if err := u.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("AcceptCellLaunchConsent: %v", err)
		}
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		return u
	}

	t.Run("running_claude_with_local_login_restart_reads_before_stop", func(t *testing.T) {
		prefsDir, projDir, histPath := setupRunningCell(t, true)
		u := makeRunningUI(t, prefsDir)
		var gotExec SidebarCellExecRequest
		u.stopLiveCellFn = func(_ context.Context, _, _ string) error {
			// Clear the start record during stop to prove LaunchChatAsCell read it BEFORE stopping.
			againRecord(t, "worker", backID, func(r *launch.StartRecord) {
				r.Folder = projDir
				r.Flags = nil
			})
			return nil
		}
		u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
			gotExec = req
			return nil
		}
		res := u.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:                "orig-running-chat-ll-1",
			Title:                 "worker",
			HistoryPath:           histPath,
			WorkDir:               projDir,
			SourceProgram:         sessionbackup.ProgramClaudeCode,
			TargetProgram:         sessionbackup.ProgramClaudeCode,
			CellName:              "worker",
			MeshID:                againMesh,
			InstanceID:            backID,
			IsCell:                true,
			ConfirmedStop:         true,
			StopExistingConfirmed: true,
		})
		if !res.OK {
			t.Fatalf("LaunchChatAsCell restart failed: %+v", res)
		}
		if !gotExec.LocalLogin {
			t.Fatalf("execReq.LocalLogin = false, want true (must be read before stop)")
		}
		plan, err := u.planSidebarCellLaunch(gotExec)
		if err != nil {
			t.Fatalf("planSidebarCellLaunch: %v", err)
		}
		if !slices.Contains(plan.Args, "--local-login") {
			t.Fatalf("planned args = %v, want --local-login", plan.Args)
		}
	})

	t.Run("running_claude_with_local_login_preflight_planReq", func(t *testing.T) {
		prefsDir, projDir, histPath := setupRunningCell(t, true)
		u := makeRunningUI(t, prefsDir)
		var gotPlan sidebarCellExecPlan
		var gotPlanReq SidebarCellExecRequest
		u.checkCellStartFn = func(_ context.Context, plan sidebarCellExecPlan, req SidebarCellExecRequest) error {
			gotPlan = plan
			gotPlanReq = req
			return errors.New("stop-after-preflight-capture")
		}
		_ = u.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:                "orig-running-chat-ll-plan",
			Title:                 "worker",
			HistoryPath:           histPath,
			WorkDir:               projDir,
			SourceProgram:         sessionbackup.ProgramClaudeCode,
			TargetProgram:         sessionbackup.ProgramClaudeCode,
			CellName:              "worker",
			MeshID:                againMesh,
			InstanceID:            backID,
			IsCell:                true,
			ConfirmedStop:         true,
			StopExistingConfirmed: true,
		})
		if !gotPlanReq.LocalLogin {
			t.Fatalf("planReq.LocalLogin = false, want true")
		}
		if !slices.Contains(gotPlan.Args, "--local-login") {
			t.Fatalf("preflight plan.Args = %v, want --local-login", gotPlan.Args)
		}
	})

	t.Run("running_claude_without_local_login_restart", func(t *testing.T) {
		prefsDir, projDir, histPath := setupRunningCell(t, false)
		u := makeRunningUI(t, prefsDir)
		var gotExec SidebarCellExecRequest
		u.stopLiveCellFn = func(_ context.Context, _, _ string) error { return nil }
		u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
			gotExec = req
			return nil
		}
		res := u.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:                "orig-running-chat-ll-2",
			Title:                 "worker",
			HistoryPath:           histPath,
			WorkDir:               projDir,
			SourceProgram:         sessionbackup.ProgramClaudeCode,
			TargetProgram:         sessionbackup.ProgramClaudeCode,
			CellName:              "worker",
			MeshID:                againMesh,
			InstanceID:            backID,
			IsCell:                true,
			ConfirmedStop:         true,
			StopExistingConfirmed: true,
		})
		if !res.OK {
			t.Fatalf("LaunchChatAsCell restart failed: %+v", res)
		}
		if gotExec.LocalLogin {
			t.Fatalf("execReq.LocalLogin = true, want false")
		}
		plan, err := u.planSidebarCellLaunch(gotExec)
		if err != nil {
			t.Fatalf("planSidebarCellLaunch: %v", err)
		}
		if slices.Contains(plan.Args, "--local-login") {
			t.Fatalf("planned args = %v, must not contain --local-login", plan.Args)
		}
	})

	t.Run("running_claude_with_local_login_target_antigravity_omits_flag", func(t *testing.T) {
		prefsDir, projDir, histPath := setupRunningCell(t, true)
		u := makeRunningUI(t, prefsDir)
		pyName := "python3"
		if runtime.GOOS == "windows" {
			pyName = "python.exe"
		}
		pyBin := filepath.Join(t.TempDir(), pyName)
		script := filepath.Join(t.TempDir(), "amdx.py")
		_ = os.WriteFile(pyBin, []byte("#!/bin/sh\n"), 0o755)
		_ = os.WriteFile(script, []byte("# fake\n"), 0o644)
		u.amdx.Python = pyBin
		u.amdx.Script = script
		u.goosFn = func() string { return "linux" }
		u.resolvePyExecFn = func(string, string) (string, bool) { return pyBin, true } // Windows marks no file as a program
		var gotExec SidebarCellExecRequest
		u.stopLiveCellFn = func(_ context.Context, _, _ string) error { return nil }
		u.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
			gotExec = req
			return nil
		}
		res := u.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:                "orig-running-chat-ll-3",
			Title:                 "worker",
			HistoryPath:           histPath,
			WorkDir:               projDir,
			SourceProgram:         sessionbackup.ProgramClaudeCode,
			TargetProgram:         sessionbackup.ProgramAntigravity,
			CellName:              "worker",
			MeshID:                againMesh,
			InstanceID:            backID,
			IsCell:                true,
			ConfirmedStop:         true,
			StopExistingConfirmed: true,
		})
		if !res.OK {
			t.Fatalf("LaunchChatAsCell cross-program failed: %+v", res)
		}
		if gotExec.LocalLogin {
			t.Fatalf("execReq.LocalLogin = true for Codex target, want false")
		}
		plan, err := u.planSidebarCellLaunch(gotExec)
		if err != nil {
			t.Fatalf("planSidebarCellLaunch: %v", err)
		}
		if slices.Contains(plan.Args, "--local-login") {
			t.Fatalf("Codex planned args = %v, must not contain --local-login", plan.Args)
		}
	})

	t.Run("planSidebarCellLaunch_only_adds_local_login_for_claude", func(t *testing.T) {
		pyName := "python3"
		if runtime.GOOS == "windows" {
			pyName = "python.exe"
		}
		pyBin := filepath.Join(t.TempDir(), pyName)
		script := filepath.Join(t.TempDir(), "amdx.py")
		_ = os.WriteFile(pyBin, []byte("#!/bin/sh\n"), 0o755)
		_ = os.WriteFile(script, []byte("# fake\n"), 0o644)
		amdx := fakeA4sx(t)
		amdx.Python = pyBin
		amdx.Script = script
		u := newUI(amdx, nil, false)
		u.goosFn = func() string { return "linux" }
		u.resolvePyExecFn = func(string, string) (string, bool) { return pyBin, true } // Windows marks no file as a program
		for _, hk := range []string{"antigravity"} {
			plan, err := u.planSidebarCellLaunch(SidebarCellExecRequest{
				CellName:   "worker",
				MeshID:     againMesh,
				HarnessKey: hk,
				LocalLogin: true,
			})
			if err != nil {
				t.Fatalf("planSidebarCellLaunch(%s): %v", hk, err)
			}
			if slices.Contains(plan.Args, "--local-login") {
				t.Fatalf("planSidebarCellLaunch(%s) args = %v, must NOT add --local-login for non-claude", hk, plan.Args)
			}
		}
		claudePlan, err := u.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "worker",
			MeshID:     againMesh,
			HarnessKey: "claude",
			LocalLogin: true,
		})
		if err != nil {
			t.Fatalf("planSidebarCellLaunch(claude): %v", err)
		}
		if !slices.Contains(claudePlan.Args, "--local-login") {
			t.Fatalf("planSidebarCellLaunch(claude) args = %v, want --local-login", claudePlan.Args)
		}
	})
}

func TestRestartCellPreflightBeforeStopNeverLeavesCellOff(t *testing.T) {
	setupTerminal := func(t *testing.T, withFolder, withProgram bool) (prefsDir, projDir string) {
		t.Helper()
		isolateAgain(t)
		projDir = againFolder(t)
		prefsDir = t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		if withProgram {
			againRecord(t, "worker", backID, func(r *launch.StartRecord) {
				r.Folder = projDir
			})
		}
		if !withFolder {
			if err := os.RemoveAll(projDir); err != nil {
				t.Fatalf("remove projDir: %v", err)
			}
		}
		return prefsDir, projDir
	}

	t.Run("mac_no_consent_refuses_before_stop", func(t *testing.T) {
		prefsDir, _ := setupTerminal(t, true, true)
		stopCalls := 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.goosFn = func() string { return "darwin" }
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
			stopCalls++
			return status.ActionResult{OK: true}
		}
		res := u.RestartCell("worker", againMesh, backID)
		if res.OK {
			t.Fatalf("RestartCell without consent unexpectedly succeeded: %+v", res)
		}
		if res.Error != errMacReducedIsolationRequired.Error() {
			t.Fatalf("Error = %q, want %q", res.Error, errMacReducedIsolationRequired.Error())
		}
		if stopCalls != 0 {
			t.Fatalf("StopCellInMesh called %d times before consent, want 0", stopCalls)
		}
		if stopped, _ := res.Data["stopped"].(bool); stopped {
			t.Fatalf("Data[stopped] = true, want false")
		}
	})

	t.Run("mac_no_folder_refuses_before_stop", func(t *testing.T) {
		prefsDir, _ := setupTerminal(t, false, true)
		stopCalls := 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.goosFn = func() string { return "darwin" }
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
			stopCalls++
			return status.ActionResult{OK: true}
		}
		res := u.RestartCell("worker", againMesh, backID)
		if res.OK || res.Error != errAgainNoFolder.Error() {
			t.Fatalf("RestartCell missing folder = %+v, want error=%q", res, errAgainNoFolder.Error())
		}
		if stopCalls != 0 {
			t.Fatalf("StopCellInMesh called %d times with missing folder, want 0", stopCalls)
		}
	})

	t.Run("resolves_mesh_when_empty", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = projDir })
		onlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", &status.ProxyStatus{Cell: "worker", MeshID: againMesh, Reachable: true, Mesh: "ok"}, true)
		offlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "stopped", nil, false)
		isStopped := false
		var stoppedMesh, reconnectedMesh string

		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &onlineSnap
		u.goosFn = func() string { return "darwin" }
		u.restartWaitTimeout = 500 * time.Millisecond
		u.restartPollInterval = 5 * time.Millisecond
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		u.takeFn = func(status.Amdx) status.Snapshot {
			if isStopped {
				return offlineSnap
			}
			return onlineSnap
		}
		u.stopCellInMeshFn = func(_, mesh string) status.ActionResult {
			stoppedMesh = mesh
			isStopped = true
			return status.ActionResult{OK: true}
		}
		u.reconnectCellFn = func(target status.CellTarget) status.ActionResult {
			reconnectedMesh = target.MeshID
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Summary: "worker is back online."}
		}

		res := u.RestartCell("worker", "", backID)
		if !res.OK {
			t.Fatalf("RestartCell with standalone fallback failed: %+v", res)
		}
		if stoppedMesh != againMesh {
			t.Fatalf("StopCellInMesh mesh = %q, want resolved %q", stoppedMesh, againMesh)
		}
		if reconnectedMesh != againMesh {
			t.Fatalf("ReconnectCell mesh = %q, want resolved %q", reconnectedMesh, againMesh)
		}
	})
}

func TestRestartCellTwentyOfTwentyAfterStopDelay(t *testing.T) {
	for _, goos := range []string{"darwin", "windows"} {
		t.Run(goos+"_20_of_20", func(t *testing.T) {
			isolateAgain(t)
			projDir := againFolder(t)
			prefsDir := t.TempDir()
			againStore(t, "worker", backID, projDir)
			againSnapshot(t, "worker", againMesh, 77)
			againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = projDir })
			onlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", &status.ProxyStatus{Cell: "worker", MeshID: againMesh, Reachable: true, Mesh: "ok"}, true)
			offlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "stopped", nil, false)

			for iter := 0; iter < 20; iter++ {
				now := time.Date(2026, 12, 31, 6, 30, 0, 0, time.UTC)
				w := newReconnectWatcher(prefsDir, 60*time.Second, func() time.Time { return now })
				// Seed watcher with stale online state (the exact bug that caused 2-of-4 failures).
				w.Observe(onlineSnap)

				u := newUI(status.Amdx{}, nil, false)
				u.prefsDir = prefsDir
				u.reconnect = w
				u.snap = &onlineSnap
				u.goosFn = func() string { return goos }
				u.restartWaitTimeout = 500 * time.Millisecond
				u.restartPollInterval = 2 * time.Millisecond
				if goos == "darwin" {
					if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
						t.Fatalf("iter %d consent: %v", iter, err)
					}
				}

				pollsAfterStop := 0
				stopped := false
				u.takeFn = func(status.Amdx) status.Snapshot {
					if !stopped {
						return onlineSnap
					}
					pollsAfterStop++
					// Stay online for 2 polls after stop before going offline.
					if pollsAfterStop <= 2 {
						return onlineSnap
					}
					return offlineSnap
				}
				u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
					stopped = true
					return status.ActionResult{OK: true}
				}
				reconnectCalls := 0
				u.reconnectCellFn = func(target status.CellTarget) status.ActionResult {
					reconnectCalls++
					// On odd iterations, simulate one transient already_running race to verify retry.
					if iter%2 == 1 && reconnectCalls == 1 {
						return status.ActionResult{
							OK:      false,
							Status:  status.ActionStatusError,
							Error:   "already_running",
							Summary: "worker is already running — nothing was changed.",
						}
					}
					return status.ActionResult{OK: true, Status: status.ActionStatusOK, Summary: "worker is back online."}
				}

				res := u.RestartCell("worker", againMesh, backID)
				if !res.OK {
					t.Fatalf("goos=%s iter=%d/20 RestartCell failed: %+v", goos, iter+1, res)
				}
			}
		})
	}

	t.Run("stop_timeout_reports_stopped_clearly", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = projDir })
		onlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", &status.ProxyStatus{Cell: "worker", MeshID: againMesh, Reachable: true, Mesh: "ok"}, true)
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &onlineSnap
		u.goosFn = func() string { return "windows" }
		u.reconnectCellFn = func(status.CellTarget) status.ActionResult { return status.ActionResult{OK: true} }
		u.restartWaitTimeout = 25 * time.Millisecond
		u.restartPollInterval = 5 * time.Millisecond
		u.takeFn = func(status.Amdx) status.Snapshot { return onlineSnap }
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult { return status.ActionResult{OK: true} }

		res := u.RestartCell("worker", againMesh, backID)
		if res.OK || res.Error != "stop_timeout" {
			t.Fatalf("RestartCell timeout = %+v, want error=stop_timeout", res)
		}
		if stopped, _ := res.Data["stopped"].(bool); !stopped {
			t.Fatalf("Data[stopped] = false, want true")
		}
		if !strings.Contains(res.Summary, "Stopped") || !strings.Contains(res.Summary, "Start") {
			t.Fatalf("Summary = %q, want clear stopped + Start guidance", res.Summary)
		}
	})
}

func TestRestartCellSecurityBoundaries(t *testing.T) {
	const meshA = "msh_aaaaaaaaaaaaaaaa"
	const meshB = againMesh
	const instA = "ins_aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const instB = "ins_bbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	makeTwinsSnap := func(onlineA, onlineB bool) status.Snapshot {
		stA, stB := "stopped", "stopped"
		if onlineA {
			stA = "running"
		}
		if onlineB {
			stB = "running"
		}
		return status.Snapshot{
			At:   time.Now().Unix(),
			Host: "workstation-1",
			Me:   map[string]any{"ok": true, "user": map[string]any{"id": "u1"}},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "worker", "mesh_id": meshA, "instance_id": instA, "harness": "claude", "local": map[string]any{"state": stA}},
					map[string]any{"name": "worker", "mesh_id": meshB, "instance_id": instB, "harness": "claude", "local": map[string]any{"state": stB}},
				},
			},
			Proxies: map[string]status.ProxyStatus{},
		}
	}

	t.Run("twins_in_two_meshes_without_instance_id_refused", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		againStore(t, "worker", instA, projDir)
		againSnapshot(t, "worker", meshA, 77)
		againRecord(t, "worker", instA, func(r *launch.StartRecord) { r.Folder = projDir })

		snap := makeTwinsSnap(true, true)
		stopCalls := 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &snap
		u.goosFn = func() string { return "darwin" }
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
			stopCalls++
			return status.ActionResult{OK: true}
		}

		res := u.RestartCell("worker", "", "")
		if res.OK {
			t.Fatalf("RestartCell with ambiguous twins unexpectedly succeeded: %+v", res)
		}
		if stopCalls != 0 {
			t.Fatalf("StopCellInMesh called %d times on ambiguous twins, want 0", stopCalls)
		}
		if stopped, _ := res.Data["stopped"].(bool); stopped {
			t.Fatalf("Data[stopped] = true, want false")
		}
		if !strings.Contains(res.Summary, SidebarLaunchTwinErr) {
			t.Fatalf("Summary = %q, want %q", res.Summary, SidebarLaunchTwinErr)
		}
	})

	t.Run("twins_in_two_meshes_with_instance_id_picks_exact_twin", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		againStore(t, "worker", instB, projDir)
		againSnapshot(t, "worker", meshB, 77)
		againRecord(t, "worker", instB, func(r *launch.StartRecord) { r.Folder = projDir })

		onlineSnap := makeTwinsSnap(true, true)
		offlineBSnap := makeTwinsSnap(true, false)
		stopped := false
		var stoppedMesh, reconnectedMesh string

		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &onlineSnap
		u.goosFn = func() string { return "darwin" }
		u.restartWaitTimeout = 500 * time.Millisecond
		u.restartPollInterval = 2 * time.Millisecond
		if err := u.AcceptMacReducedIsolationConsent(meshB, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		u.takeFn = func(status.Amdx) status.Snapshot {
			if stopped {
				return offlineBSnap
			}
			return onlineSnap
		}
		u.stopCellInMeshFn = func(_, m string) status.ActionResult {
			stoppedMesh = m
			stopped = true
			return status.ActionResult{OK: true}
		}
		u.reconnectCellFn = func(target status.CellTarget) status.ActionResult {
			reconnectedMesh = target.MeshID
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Summary: "worker is back online."}
		}

		res := u.RestartCell("worker", "", instB)
		if !res.OK {
			t.Fatalf("RestartCell with exact twin instance_id failed: %+v", res)
		}
		if stoppedMesh != meshB || reconnectedMesh != meshB {
			t.Fatalf("stoppedMesh=%q reconnectedMesh=%q, want %q", stoppedMesh, reconnectedMesh, meshB)
		}
	})

	t.Run("standalone_beside_mesh_keeps_standalone", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		// Mesh cell in againMesh AND standalone cell with same name.
		againStore(t, "worker", instA, projDir)
		againSnapshot(t, "worker", meshA, 77)
		againRecord(t, "worker", instA, func(r *launch.StartRecord) { r.Folder = projDir })

		snap := status.Snapshot{
			At:   time.Now().Unix(),
			Host: "workstation-1",
			Me:   map[string]any{"ok": true, "user": map[string]any{"id": "u1"}},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "worker", "mesh_id": meshA, "instance_id": instA, "harness": "claude", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "worker", "standalone": true, "instance_id": instB, "harness": "claude", "local": map[string]any{"state": "running"}},
				},
			},
			Proxies: map[string]status.ProxyStatus{},
		}
		stopCalls := 0
		var stoppedMesh string
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &snap
		u.goosFn = func() string { return "darwin" }
		if err := u.AcceptMacReducedIsolationConsent(meshA, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		u.stopCellInMeshFn = func(_, m string) status.ActionResult {
			stopCalls++
			stoppedMesh = m
			return status.ActionResult{OK: true}
		}

		// Calling with "standalone" MUST NOT turn into meshA and stop the mesh cell.
		res := u.RestartCell("worker", "standalone", "")
		if stoppedMesh == meshA {
			t.Fatalf("RestartCell(standalone) turned into mesh cell %q and stopped it!", meshA)
		}
		if res.OK || stopCalls != 0 {
			t.Fatalf("RestartCell(standalone) without standalone CellsBack entry = %+v (stopCalls=%d), want refused with 0 stops", res, stopCalls)
		}
	})

	t.Run("unknown_cell_refused_before_stop", func(t *testing.T) {
		isolateAgain(t)
		prefsDir := t.TempDir()
		snap := testCellSnapshot("ghost", againMesh, "Team", backID, "claude", "running", nil, true)
		stopCalls := 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &snap
		u.goosFn = func() string { return "darwin" }
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "ghost"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
			stopCalls++
			return status.ActionResult{OK: true}
		}

		res := u.RestartCell("ghost", againMesh, backID)
		if res.OK {
			t.Fatalf("RestartCell for unknown cell unexpectedly succeeded: %+v", res)
		}
		if stopCalls != 0 {
			t.Fatalf("StopCellInMesh called %d times for unknown cell, want 0", stopCalls)
		}
		if stopped, _ := res.Data["stopped"].(bool); stopped {
			t.Fatalf("Data[stopped] = true, want false")
		}
	})

	t.Run("mac_attached_chat_restarts_without_reduced_isolation_consent", func(t *testing.T) {
		isolateAgain(t)
		projDir := againFolder(t)
		prefsDir := t.TempDir()
		againStore(t, "worker", backID, projDir)
		againSnapshot(t, "worker", againMesh, 77)
		// Bind an attached chat (backChat, chatOpen) — NOT a terminal cell.
		backBind(t, "sid-attached-1", "claude", projDir)
		backChatFile(t, "sid-attached-1", projDir)

		onlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", &status.ProxyStatus{Cell: "worker", MeshID: againMesh, Reachable: true, Mesh: "ok"}, true)
		offlineSnap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "stopped", nil, false)
		stopped := false
		stopCalls := 0

		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &onlineSnap
		u.goosFn = func() string { return "darwin" }
		u.restartWaitTimeout = 500 * time.Millisecond
		u.restartPollInterval = 2 * time.Millisecond
		// Deliberately NO Mac reduced-isolation consent!
		u.takeFn = func(status.Amdx) status.Snapshot {
			if stopped {
				return offlineSnap
			}
			return onlineSnap
		}
		u.stopCellInMeshFn = func(_, _ string) status.ActionResult {
			stopCalls++
			stopped = true
			return status.ActionResult{OK: true}
		}
		u.reconnectCellFn = func(target status.CellTarget) status.ActionResult {
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Summary: "worker is back online."}
		}

		res := u.RestartCell("worker", againMesh, backID)
		if !res.OK {
			t.Fatalf("RestartCell on Mac attached chat without reduced-isolation consent failed: %+v", res)
		}
		if stopCalls != 1 {
			t.Fatalf("stopCalls = %d, want 1", stopCalls)
		}
	})
}

func TestMissingFolderNeverFallsBackToHomeOnStartOrRestart(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "renamed-away")

	t.Run("startStoppedSidebarCell_refuses_missing_folder", func(t *testing.T) {
		prefsDir := t.TempDir()
		launchCalls := 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.goosFn = func() string { return "darwin" }
		u.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
			launchCalls++
			return nil
		}
		if err := u.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("AcceptCellLaunchConsent: %v", err)
		}
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		item := SidebarChatItem{
			ID:             "cell:" + againMesh + "/worker",
			CellName:       "worker",
			MeshID:         againMesh,
			InstanceID:     backID,
			Folder:         missingDir,
			LocalConfirmed: true,
		}
		res := u.startStoppedSidebarCell(item, "claude", sessionbackup.ProgramClaudeCode, true)
		if res.OK || res.Code != errAgainNoFolder.Error() || !strings.Contains(res.Detail, status.TextOpenAgainNoFolder) || !strings.Contains(res.Detail, missingDir) {
			t.Fatalf("startStoppedSidebarCell(missingDir) = %+v, want code=%q detail=%q", res, errAgainNoFolder.Error(), status.TextOpenAgainNoFolder)
		}
		if launchCalls != 0 {
			t.Fatalf("launchCellFn called %d times with missing folder, want 0", launchCalls)
		}
	})

	t.Run("LaunchChatAsCell_refuses_missing_folder_before_stop", func(t *testing.T) {
		prefsDir := t.TempDir()
		histPath := filepath.Join(t.TempDir(), "hist.jsonl")
		if err := os.WriteFile(histPath, []byte(`{"type":"user","message":{"role":"user","content":"hello"}}`+"\n"), 0o600); err != nil {
			t.Fatalf("write hist: %v", err)
		}
		snap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", nil, true)
		stopCalls, launchCalls := 0, 0
		u := newUI(status.Amdx{}, nil, false)
		u.prefsDir = prefsDir
		u.snap = &snap
		u.goosFn = func() string { return "darwin" }
		u.stopLiveCellFn = func(_ context.Context, _, _ string) error {
			stopCalls++
			return nil
		}
		u.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
			launchCalls++
			return nil
		}
		if err := u.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("AcceptCellLaunchConsent: %v", err)
		}
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
		}
		res := u.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:                "orig-missing-folder",
			Title:                 "worker",
			HistoryPath:           histPath,
			WorkDir:               missingDir,
			SourceProgram:         sessionbackup.ProgramClaudeCode,
			TargetProgram:         sessionbackup.ProgramClaudeCode,
			CellName:              "worker",
			MeshID:                againMesh,
			InstanceID:            backID,
			IsCell:                true,
			ConfirmedStop:         true,
			StopExistingConfirmed: true,
		})
		if res.OK || !strings.Contains(res.Error, status.TextOpenAgainNoFolder) || !strings.Contains(res.Error, missingDir) {
			t.Fatalf("LaunchChatAsCell(missingDir) = %+v, want error=%q", res, status.TextOpenAgainNoFolder)
		}
		if stopCalls != 0 || launchCalls != 0 {
			t.Fatalf("stopCalls=%d launchCalls=%d, want 0/0", stopCalls, launchCalls)
		}
	})

	t.Run("execSidebarLaunchCell_refuses_missing_folder_no_home_fallback", func(t *testing.T) {
		binName := "a4sx"
		if runtime.GOOS == "windows" {
			binName = "a4sx.exe"
		}
		bin := filepath.Join(t.TempDir(), binName)
		_ = os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
		u := newUI(status.Amdx{Bin: bin}, nil, false)
		u.goosFn = func() string { return "darwin" }
		err := u.execSidebarLaunchCell(context.Background(), SidebarCellExecRequest{
			CellName:   "worker",
			MeshID:     againMesh,
			HarnessKey: "claude",
			WorkDir:    missingDir,
		})
		if err == nil || !strings.Contains(err.Error(), status.TextOpenAgainNoFolder) || !strings.Contains(err.Error(), missingDir) {
			t.Fatalf("execSidebarLaunchCell(missingDir) err = %v, want %q", err, status.TextOpenAgainNoFolder)
		}
	})
}

func TestRealAppChatPageStartRefusesDeletedFolderEvenWhenLastFolderIsEmpty(t *testing.T) {
	// Real-app repro of the review: record with cwd, delete folder on disk so
	// launch.LastFolder returns "" and CellsBack shows Folder == "", then start from chat page.
	for _, goos := range []string{"darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			isolateAgain(t)
			projDir := againFolder(t)
			prefsDir := t.TempDir()
			againStore(t, "worker", backID, projDir)
			againSnapshot(t, "worker", againMesh, 77)
			againRecord(t, "worker", backID, func(r *launch.StartRecord) {
				r.Folder = projDir
			})
			// Delete the folder on disk — just like renaming/removing a project folder.
			if err := os.RemoveAll(projDir); err != nil {
				t.Fatalf("RemoveAll(%q): %v", projDir, err)
			}
			// Confirm launch.LastFolder really returns "" once deleted.
			if got := launch.LastFolder("worker", backID); got != "" {
				t.Fatalf("launch.LastFolder after delete = %q, want empty", got)
			}

			launchCalls := 0
			u := newUI(status.Amdx{}, nil, false)
			u.prefsDir = prefsDir
			u.goosFn = func() string { return goos }
			u.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
				launchCalls++
				return nil
			}
			if err := u.AcceptCellLaunchConsent(); err != nil {
				t.Fatalf("AcceptCellLaunchConsent: %v", err)
			}
			if goos == "darwin" {
				if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
					t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
				}
			}

			// Read the real CellsBack entry (where Folder is now "" because LastFolder returned "").
			rows := u.CellsBack()
			var cellRow *CellBack
			for i := range rows {
				if rows[i].Name == "worker" && rows[i].home == againMesh {
					cellRow = &rows[i]
					break
				}
			}
			if cellRow == nil {
				t.Fatalf("CellsBack did not return worker row: %+v", rows)
			}

			item := SidebarChatItem{
				ID:             "cell:" + againMesh + "/worker",
				CellName:       "worker",
				MeshID:         againMesh,
				InstanceID:     backID,
				Folder:         cellRow.Folder, // "" in the real app once deleted!
				LocalConfirmed: true,
			}
			res := u.startStoppedSidebarCell(item, "claude", sessionbackup.ProgramClaudeCode, true)
			if res.OK {
				t.Fatalf("chat-page Start (%s) unexpectedly succeeded with deleted folder: %+v", goos, res)
			}
			if res.Code != errAgainNoFolder.Error() {
				t.Fatalf("Code = %q, want %q", res.Code, errAgainNoFolder.Error())
			}
			if !strings.Contains(res.Detail, status.TextOpenAgainNoFolder) || !strings.Contains(res.Detail, filepath.Base(projDir)) {
				t.Fatalf("Detail = %q, want approved sentence + missing folder %q", res.Detail, projDir)
			}
			if launchCalls != 0 {
				t.Fatalf("launchCellFn called %d times, want 0", launchCalls)
			}
		})
	}
}

func TestEveryCallerOfExecSidebarLaunchCellRefusesEmptyOrMissingFolder(t *testing.T) {
	// Walks every caller of execSidebarLaunchCell on darwin and windows with empty "" AND missing folder.
	for _, goos := range []string{"darwin", "windows"} {
		for _, folderKind := range []string{"empty", "missing"} {
			t.Run(goos+"_"+folderKind, func(t *testing.T) {
				folder, want := "", "a4sx can't find the folder worker last ran in."
				if folderKind == "missing" {
					want = status.TextOpenAgainNoFolder
					folder = filepath.Join(t.TempDir(), "does-not-exist")
				}
				histPath := filepath.Join(t.TempDir(), "hist.jsonl")
				if err := os.WriteFile(histPath, []byte(`{"type":"user","message":{"role":"user","content":"hi"}}`+"\n"), 0o600); err != nil {
					t.Fatalf("write hist: %v", err)
				}
				snap := testCellSnapshot("worker", againMesh, "Team", backID, "claude", "running", nil, true)
				stopCalls, launchCalls := 0, 0
				u := newUI(status.Amdx{}, nil, false)
				u.prefsDir = t.TempDir()
				u.snap = &snap
				u.goosFn = func() string { return goos }
				u.stopLiveCellFn = func(_ context.Context, _, _ string) error {
					stopCalls++
					return nil
				}
				u.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
					launchCalls++
					return nil
				}
				if err := u.AcceptCellLaunchConsent(); err != nil {
					t.Fatalf("AcceptCellLaunchConsent: %v", err)
				}
				if goos == "darwin" {
					if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
						t.Fatalf("AcceptMacReducedIsolationConsent: %v", err)
					}
				}

				// 1) Bottom function: execSidebarLaunchCell
				if err := u.execSidebarLaunchCell(context.Background(), SidebarCellExecRequest{
					CellName: "worker", MeshID: againMesh, InstanceID: backID, HarnessKey: "claude", WorkDir: folder,
				}); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("execSidebarLaunchCell(%s, %q) err = %v, want no_folder", goos, folder, err)
				}

				// 2) Chat-page Start: startStoppedSidebarCell
				startRes := u.startStoppedSidebarCell(SidebarChatItem{
					ID: "cell:" + againMesh + "/worker", CellName: "worker", MeshID: againMesh,
					InstanceID: backID, Folder: folder, LocalConfirmed: true,
				}, "claude", sessionbackup.ProgramClaudeCode, true)
				if startRes.OK || startRes.Code != errAgainNoFolder.Error() || !strings.Contains(startRes.Detail, want) {
					t.Fatalf("startStoppedSidebarCell(%s, %q) = %+v, want no_folder", goos, folder, startRes)
				}

				// 3) Sidebar launch / restart: LaunchChatAsCell (must refuse BEFORE stopping!)
				lRes := u.LaunchChatAsCell(SidebarLaunchRequest{
					ChatID: "c1", Title: "worker", HistoryPath: histPath, WorkDir: folder,
					SourceProgram: sessionbackup.ProgramClaudeCode, TargetProgram: sessionbackup.ProgramClaudeCode,
					CellName: "worker", MeshID: againMesh, InstanceID: backID, IsCell: true,
					ConfirmedStop: true, StopExistingConfirmed: true,
				})
				if lRes.OK || !strings.Contains(lRes.Error, want) {
					t.Fatalf("LaunchChatAsCell(%s, %q) = %+v, want no_folder", goos, folder, lRes)
				}

				if stopCalls != 0 || launchCalls != 0 {
					t.Fatalf("stopCalls=%d launchCalls=%d, want 0/0", stopCalls, launchCalls)
				}
			})
		}
	}
}
