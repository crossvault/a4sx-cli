package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestProgramsSettings_Part2GatedOffByDefault(t *testing.T) {
	t.Setenv(ProgramsInstallUpdateEnv, "")
	if ProgramsInstallUpdateEnabled() {
		t.Fatalf("expected %s to default to false", ProgramsInstallUpdateEnv)
	}
	t.Setenv(ProgramsInstallUpdateEnv, "0")
	if ProgramsInstallUpdateEnabled() {
		t.Fatalf("expected %s=0 to be false", ProgramsInstallUpdateEnv)
	}
	t.Setenv(ProgramsInstallUpdateEnv, "1")
	if !ProgramsInstallUpdateEnabled() {
		t.Fatalf("expected %s=1 to be true", ProgramsInstallUpdateEnv)
	}

	t.Setenv(ProgramsInstallUpdateEnv, "")
	ui := &UI{
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.358", PluginInstalled: true},
				{ID: "codex", Name: "Codex", Installed: true, Version: "0.180.0", PluginInstalled: true},
			}
		},
	}
	resp := ui.GetInstalledPrograms(false)
	if resp.InstallUpdateEnabled {
		t.Fatal("expected InstallUpdateEnabled=false by default")
	}
	for _, r := range resp.Programs {
		if r.InstallUpdateAvail {
			t.Fatalf("program %s should have InstallUpdateAvail=false when flag is off", r.ID)
		}
	}

	// Ensure renderProgramsList gates Part 2 Install/Update buttons strictly behind install_update_enabled.
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	start := strings.Index(js, "function renderProgramsList(")
	end := strings.Index(js, "async function loadProgramsSettings(")
	if start < 0 || end <= start {
		t.Fatal("could not locate renderProgramsList in app.js")
	}
	block := js[start:end]
	if strings.Contains(block, `"Install..."`) || strings.Contains(block, `"Update"`) || strings.Contains(block, `"Update..."`) {
		t.Fatalf("Part 2 Install/Update buttons must stay gated outside renderProgramsList")
	}
	if !strings.Contains(block, "data && data.install_update_enabled") {
		t.Fatalf("renderProgramsList must check data && data.install_update_enabled before calling Part 2 UI")
	}
}

func TestProgramsSettings_SharedSourceAndRealIcons(t *testing.T) {
	shared := DefaultWizardPrograms()
	if len(shared) != 3 {
		t.Fatalf("expected 3 active 1.0.7 programs in DefaultWizardPrograms(), got %d", len(shared))
	}

	ui := &UI{
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.358", PluginInstalled: true},
				{ID: "antigravity", Name: "Antigravity", Installed: false},
				{ID: "cursor", Name: "Cursor", Installed: true, Version: "3.36.4", PluginInstalled: false},
			}
		},
	}

	resp := ui.GetInstalledPrograms(false)
	if len(resp.Programs) != len(shared) {
		t.Fatalf("expected %d rows matching DefaultWizardPrograms(), got %d", len(shared), len(resp.Programs))
	}

	byID := map[string]InstalledProgramRow{}
	for _, r := range resp.Programs {
		byID[r.ID] = r
		iconPath := filepath.Join("assets", "icons", r.Icon)
		info, err := os.Stat(iconPath)
		if err != nil || info.Size() == 0 {
			t.Errorf("program %s icon missing or empty: %s", r.ID, iconPath)
		}
	}

	for _, p := range shared {
		row, ok := byID[p.ID]
		if !ok {
			t.Errorf("program %s from DefaultWizardPrograms() missing in GetInstalledPrograms()", p.ID)
			continue
		}
		if row.Icon != p.Icon {
			t.Errorf("program %s icon drift: got %q, want %q", p.ID, row.Icon, p.Icon)
		}
	}

	if byID["claude-code"].Status != ProgramStatusConnected || byID["claude-code"].StatusLabel != "Up to date" {
		t.Errorf("unexpected claude-code status: %+v", byID["claude-code"])
	}
	if byID["cursor"].Status != ProgramStatusNotConnected || byID["cursor"].StatusLabel != "Not connected" || !byID["cursor"].CanConnect || byID["cursor"].CanRepair {
		t.Errorf("unexpected cursor status (no prior cell should be Not connected + Connect): %+v", byID["cursor"])
	}
	if byID["antigravity"].Status != ProgramStatusNotInstalled || byID["antigravity"].Subtitle != "Attach a running Antigravity window" {
		t.Errorf("unexpected antigravity row: %+v", byID["antigravity"])
	}
}

func TestProgramsSettings_NoSecretOrAuthFilesExposed(t *testing.T) {
	ui := &UI{
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return nil
		},
	}
	resp := ui.GetInstalledPrograms(false)
	forbidden := []string{"auth.json", "credentials", "api_key", "apikey", "token", ".key", "oauth", "secret", "session-key"}
	for _, r := range resp.Programs {
		lowPath := strings.ToLower(r.SettingsPath)
		lowSub := strings.ToLower(r.Subtitle)
		lowHint := strings.ToLower(r.Hint)
		for _, bad := range forbidden {
			if strings.Contains(lowPath, bad) || strings.Contains(lowSub, bad) || strings.Contains(lowHint, bad) {
				t.Errorf("program %s exposes forbidden auth/secret reference %q (path=%q subtitle=%q hint=%q)",
					r.ID, bad, r.SettingsPath, r.Subtitle, r.Hint)
			}
		}
	}
}

func TestProgramsSettings_CursorRepairHonestGuidance(t *testing.T) {
	ui := &UI{}
	res := ui.RepairProgram("cursor")
	if !res.OK {
		t.Fatalf("expected RepairProgram(cursor) to return guidance cleanly, got %+v", res)
	}
	if !strings.Contains(res.Detail, "Settings \u2192 MCP") {
		t.Errorf("expected Cursor repair detail to mention 'Settings → MCP', got %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "a4sx cell attach --harness cursor") {
		t.Errorf("expected Cursor repair detail to mention 'a4sx cell attach --harness cursor', got %q", res.Detail)
	}

	disc := ui.DisconnectProgram("cursor")
	if !strings.Contains(disc.Detail, "Settings \u2192 MCP") {
		t.Errorf("expected Cursor disconnect detail to mention 'Settings → MCP', got %q", disc.Detail)
	}
}

func TestProgramsSettings_CustomFolderAndSettingsMarkup(t *testing.T) {
	dir := t.TempDir()
	ui := &UI{
		prefsDir: dir,
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return nil
		},
	}

	badRes := ui.SetProgramCustomFolder("cursor", filepath.Join(dir, "does-not-exist"))
	if badRes.OK || badRes.Summary != "That folder doesn't exist." {
		t.Fatalf("expected non-existent folder to fail with missing-folder summary, got %+v", badRes)
	}

	customDir := filepath.Join(dir, "custom-cursor")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatal(err)
	}
	okRes := ui.SetProgramCustomFolder("cursor", customDir)
	if !okRes.OK {
		t.Fatalf("expected valid custom folder to succeed, got %+v", okRes)
	}

	resp := ui.GetInstalledPrograms(false)
	found := false
	for _, r := range resp.Programs {
		if r.ID == "cursor" {
			found = true
			if r.CustomFolder != customDir || !r.Installed {
				t.Errorf("expected cursor custom folder %q and Installed=true, got %+v", customDir, r)
			}
		}
	}
	if !found {
		t.Fatal("cursor row missing")
	}

	// Verify Programs tab sits between Account and Host & Updates in index.html.
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	iAcct := strings.Index(html, `data-ssec="account"`)
	iProg := strings.Index(html, `data-ssec="programs"`)
	iHost := strings.Index(html, `data-ssec="host"`)
	if !(iAcct >= 0 && iProg > iAcct && iHost > iProg) {
		t.Fatalf("expected Programs nav button between Account and Host & Updates (acct=%d prog=%d host=%d)", iAcct, iProg, iHost)
	}

	for _, want := range []string{
		"Programs on this computer",
		"Look again",
		"Installed somewhere else?",
		"Add by hand...",
		"a4sx doesn&#39;t install or update anything without asking.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, item := range []string{
		"Open the program",
		"Check the connection",
		"Settings for new cells...",
		"Choose another folder...",
		"Show its settings file",
		"Disconnect from a4sx",
	} {
		if !strings.Contains(js, item) {
			t.Errorf("app.js missing Programs menu item %q", item)
		}
	}
}

func TestProgramsSettings_NotConnectedVsConnectionLost(t *testing.T) {
	// Never-connected program (installed, no plugin, no cell/binding) must be "Not connected" + Connect.
	uiNever := &UI{
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{ID: "cursor", Name: "Cursor", Installed: true, PluginInstalled: false},
				{ID: "opencode", Name: "OpenCode", Installed: true, PluginInstalled: false},
			}
		},
	}
	resp := uiNever.GetInstalledPrograms(false)
	for _, r := range resp.Programs {
		if r.ID == "cursor" || r.ID == "opencode" {
			if r.Status != ProgramStatusNotConnected || r.StatusLabel != "Not connected" || !r.CanConnect || r.CanRepair {
				t.Errorf("%s without prior cell: want not_connected/Connect, got %+v", r.ID, r)
			}
		}
	}
	chkNever := uiNever.CheckProgramConnection("cursor")
	if !chkNever.OK || !strings.Contains(chkNever.Summary, "isn't connected to a4sx yet") {
		t.Errorf("unexpected CheckProgramConnection for never-connected cursor: %+v", chkNever)
	}

	// Previously-connected program (live cell OR non-live cell in snapshot) must be "Connection lost" + Repair.
	uiLost := &UI{
		snap: &status.Snapshot{
			Cells: []any{
				map[string]any{"name": "c1", "mesh_id": "m1", "harness": "cursor", "local": true, "live": true},
				map[string]any{"name": "c2", "mesh_id": "m1", "harness": "opencode", "local": true, "live": false},
			},
		},
		detectHarnessesFn: func(context.Context, bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{ID: "cursor", Name: "Cursor", Installed: true, PluginInstalled: false},
				{ID: "opencode", Name: "OpenCode", Installed: true, PluginInstalled: false},
			}
		},
	}
	respLost := uiLost.GetInstalledPrograms(false)
	for _, r := range respLost.Programs {
		if r.ID == "cursor" || r.ID == "opencode" {
			if r.Status != ProgramStatusConnectionLost || r.StatusLabel != "Connection lost" || !r.CanRepair || r.CanConnect {
				t.Errorf("%s with prior cell: want connection_lost/Repair, got %+v", r.ID, r)
			}
		}
	}
	chkLost := uiLost.CheckProgramConnection("cursor")
	if chkLost.OK || !strings.Contains(chkLost.Summary, "connection is lost") {
		t.Errorf("unexpected CheckProgramConnection for lost cursor: %+v", chkLost)
	}

	// Verify app.js renders Connect button calling openAddCellWizard preselected to row.id.
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`row.can_connect`,
		`text: "Connect"`,
		`openAddCellWizard("", "", "", row.id)`,
		`function openAddCellWizard(preferMeshID, preferMeshName, preferSessionID, preferProgramID, preferChat)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestOpenProgramRefusesNonClaudePrograms(t *testing.T) {
	origOpen := openProgramOSFn
	t.Cleanup(func() {
		openProgramOSFn = origOpen
	})

	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("APPDATA", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	var calls []string
	openProgramOSFn = func(programID, customFolder string) error {
		calls = append(calls, programID+":"+customFolder)
		return nil
	}

	u := &UI{}
	customDir := filepath.Join(tmp, "custom-bin")
	// Set custom folders for all tested IDs to verify guard runs before custom folder lookup / OS launch.
	for _, id := range []string{"codex", "openai-codex", "grok", "opencode", "claude-code"} {
		if err := u.saveProgramCustomFolder(id, customDir); err != nil {
			t.Fatal(err)
		}
	}

	for _, id := range []string{"codex", "openai-codex", "grok", "opencode"} {
		res := u.OpenProgram(id)
		if res.OK || res.Summary != "not available in this version" {
			t.Errorf("OpenProgram(%q): got %+v, want OK=false Summary=%q", id, res, "not available in this version")
		}
	}
	if len(calls) != 0 {
		t.Fatalf("openProgramOSFn called for non-Claude programs: %v", calls)
	}

	// Control: claude-code still calls openProgramOSFn exactly once.
	ctrl := u.OpenProgram("claude-code")
	if !ctrl.OK {
		t.Fatalf("OpenProgram(claude-code) control failed: %+v", ctrl)
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "claude-code:") {
		t.Fatalf("expected exactly 1 claude-code call, got %v", calls)
	}
}
