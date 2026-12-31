package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

type syntheticFiveProgramFixture struct {
	home           string
	prefsDir       string
	restorePaths   sessionbackup.HarnessPaths
	claudeParent   string
	claudeParentID string
	claudeChildID  string
	codexID        string
	openCodeID     string
	grokID         string
	grokPath       string
	antigravityID  string
	liveCellID     string
	liveCellHist   string
}

func writeSyntheticChatFile(t *testing.T, path, content string, modTime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if !modTime.IsZero() {
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}
}

func setupSyntheticFiveProgramFixture(t *testing.T) syntheticFiveProgramFixture {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	prefsDir := filepath.Join(root, "prefs")
	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// 1. Claude Code: parent + child chat in /work/apollo.
	claudeParentPath := filepath.Join(home, ".claude", "projects", "-work-apollo", "claude-parent-01.jsonl")
	writeSyntheticChatFile(t, claudeParentPath, strings.Join([]string{
		`{"type":"user","sessionId":"claude-parent-01","cwd":"/work/apollo","message":{"role":"user","content":"Ship the unified sidebar E2E"},"timestamp":"2026-12-26T10:05:00Z"}`,
		`{"type":"assistant","sessionId":"claude-parent-01","cwd":"/work/apollo","message":{"role":"assistant","content":"Wired S1 scanner, S2 state store, S3 program probe, and S4 launcher."},"timestamp":"2026-12-26T10:05:05Z"}`,
	}, "\n")+"\n", baseTime.Add(5*time.Minute))

	claudeChildPath := filepath.Join(home, ".claude", "projects", "-work-apollo", "claude-child-02.jsonl")
	writeSyntheticChatFile(t, claudeChildPath, strings.Join([]string{
		`{"type":"summary","sessionId":"claude-child-02","parentSessionId":"claude-parent-01","cwd":"/work/apollo","summary":"Check nested child rendering"}`,
		`{"type":"user","sessionId":"claude-child-02","cwd":"/work/apollo","message":{"role":"user","content":"Verify nested child chat"}}`,
	}, "\n")+"\n", baseTime.Add(6*time.Minute))

	// 2. Codex: rollout in /work/apollo.
	codexPath := filepath.Join(home, ".codex", "sessions", "2026", "12", "26", "rollout-2026-12-26T10-04-00-codex-rollout-01.jsonl")
	writeSyntheticChatFile(t, codexPath, strings.Join([]string{
		`{"timestamp":"2026-12-26T10:04:00Z","type":"session_meta","payload":{"id":"codex-rollout-01","cwd":"/work/apollo"}}`,
		`{"timestamp":"2026-12-26T10:04:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Verify Codex carry-over"}]}}`,
		`{"timestamp":"2026-12-26T10:04:02Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Codex rollout verified."}]}}`,
	}, "\n")+"\n", baseTime.Add(4*time.Minute))

	// 3. OpenCode: export JSON in /work/nebula.
	ocPath := filepath.Join(home, ".local", "share", "opencode", "imports", "opencode-sess-01.json")
	writeSyntheticChatFile(t, ocPath, `{
  "info": {
    "id": "opencode-sess-01",
    "title": "Build OpenCode integration",
    "directory": "/work/nebula"
  },
  "messages": [
    {"info":{"role":"user"},"parts":[{"type":"text","text":"Wire OpenCode sidebar chat"}]},
    {"info":{"role":"assistant"},"parts":[{"type":"text","text":"Ready."}]}
  ]
}`, baseTime.Add(3*time.Minute))

	// 4. Grok: updates.jsonl in /work/nebula.
	grokEncoded := strings.ReplaceAll(url.PathEscape("/work/nebula"), ":", "%3A")
	grokPath := filepath.Join(home, ".grok", "sessions", grokEncoded, "grok-sess-01", "updates.jsonl")
	writeSyntheticChatFile(t, grokPath, strings.Join([]string{
		`{"type":"session_header","session_id":"grok-sess-01","created_at":"2026-12-26T10:02:00Z"}`,
		`{"type":"message","role":"user","content":"Tune Grok sidebar discovery"}`,
		`{"type":"message","role":"assistant","content":"Tuned."}`,
	}, "\n")+"\n", baseTime.Add(2*time.Minute))

	// 5. Antigravity: safe brain transcript with NO cwd so it groups under "No folder".
	agyPath := filepath.Join(home, ".gemini", "antigravity", "brain", "agy-conv-01", ".system_generated", "logs", "transcript.jsonl")
	writeSyntheticChatFile(t, agyPath, strings.Join([]string{
		`{"type":"user","role":"user","content":"Standalone Antigravity note"}`,
		`{"type":"assistant","role":"assistant","content":"Captured without a folder."}`,
	}, "\n")+"\n", baseTime.Add(1*time.Minute))

	// Extra synthetic history file for the live running cell so stop-then-switch has real turns.
	liveCellHist := filepath.Join(root, "live-cell-history.jsonl")
	writeSyntheticChatFile(t, liveCellHist, strings.Join([]string{
		`{"type":"user","message":{"role":"user","content":"Monitor apollo deploys"},"timestamp":"2026-12-26T10:00:00Z"}`,
		`{"type":"assistant","message":{"role":"assistant","content":"Watching apollo deploys cleanly."},"timestamp":"2026-12-26T10:00:05Z"}`,
	}, "\n")+"\n", baseTime.Add(7*time.Minute))

	restorePaths := sessionbackup.HarnessPaths{
		ClaudeDir:             filepath.Join(root, "restore", "claude"),
		CodexHome:             filepath.Join(root, "restore", "codex"),
		OpenCodeDataDir:       filepath.Join(root, "restore", "opencode"),
		GrokHome:              filepath.Join(root, "restore", "grok"),
		AntigravityRestoreDir: filepath.Join(root, "restore", "antigravity"),
		StateDir:              filepath.Join(root, "restore", "state"),
	}

	return syntheticFiveProgramFixture{
		home:           home,
		prefsDir:       prefsDir,
		restorePaths:   restorePaths,
		claudeParent:   claudeParentPath,
		claudeParentID: "claude-parent-01",
		claudeChildID:  "claude-child-02",
		codexID:        "codex-rollout-01",
		openCodeID:     "opencode-sess-01",
		grokID:         "grok-sess-01",
		grokPath:       grokPath,
		antigravityID:  "agy-conv-01",
		liveCellID:     "cell:mesh-1/apollo-bot",
		liveCellHist:   liveCellHist,
	}
}

func (f syntheticFiveProgramFixture) newUI(t *testing.T, withLiveCell bool) *UI {
	t.Helper()
	prevDiscover := discoverOpenChatsFn
	prevExtra := sidebarExtraChatsFn
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = nil
	t.Cleanup(func() {
		discoverOpenChatsFn = prevDiscover
		sidebarExtraChatsFn = prevExtra
	})

	snap := &status.Snapshot{Host: "Dev-Workstation"}
	if withLiveCell {
		snap.Sessions = []status.Session{
			{
				Harness:   "claude",
				Cell:      "apollo-bot",
				Mesh:      "mesh-1",
				Name:      "apollo-bot",
				Cwd:       "/work/apollo",
				SessionID: "apollo-bot-sess",
				Live:      true,
				Since:     "2026-12-26T10:07:00Z",
			},
		}
		snap.Flows = map[string]status.Flow{
			"apollo-bot": {
				Harness: "claude",
				Mesh:    "up",
				State:   "live",
				Inbox:   true,
			},
		}
		snap.Proxies = map[string]status.ProxyStatus{
			"apollo-bot": {Cell: "apollo-bot", MeshID: "mesh-1", InstanceID: "ins_apollo", Mesh: "up", Reachable: true},
		}
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:          f.liveCellID,
					Title:       "apollo-bot",
					Program:     sessionbackup.ProgramClaudeCode,
					Harness:     "claude",
					Folder:      "/work/apollo",
					Section:     "apollo",
					IsCell:      true,
					CellName:    "apollo-bot",
					MeshID:      "mesh-1",
					Live:        true,
					HasUnread:   true,
					HistoryPath: f.liveCellHist,
					UpdatedAt:   "2026-12-26T10:07:00Z",
				},
			}
		}
	}

	ui := &UI{
		prefsDir: f.prefsDir,
		snap:     snap,
		goosFn:   func() string { return "linux" },
		savedNowFn: func() time.Time {
			return time.Date(2026, 12, 26, 10, 15, 0, 0, time.UTC)
		},
		restorePathsFn: func() sessionbackup.HarnessPaths {
			return f.restorePaths
		},
		activeSessionsFn: func() []string {
			return []string{f.claudeParentID, "apollo-bot-sess"}
		},
		sidebarScanOptsFn: func() sessionbackup.ScanLocalChatsOptions {
			return sessionbackup.ScanLocalChatsOptions{
				Env: func(k string) string {
					if k == "HOME" {
						return f.home
					}
					return ""
				},
			}
		},
	}
	installTestSidebarLaunchers(t, ui, true, true)
	return ui
}

func flattenSidebarItems(tree SidebarTreeResponse) map[string]SidebarChatItem {
	out := map[string]SidebarChatItem{}
	var visit func(items []SidebarChatItem)
	visit = func(items []SidebarChatItem) {
		for _, it := range items {
			out[it.ID] = it
			if len(it.Children) > 0 {
				visit(it.Children)
			}
		}
	}
	visit(tree.Pinned)
	for _, grp := range tree.Folders {
		visit(grp.Items)
	}
	visit(tree.NoFolder)
	return out
}

func TestSidebarS6_FiveProgramScanAndTreeE2E(t *testing.T) {
	fix := setupSyntheticFiveProgramFixture(t)
	ui := fix.newUI(t, true)

	tree := ui.GetSidebarTree()
	all := flattenSidebarItems(tree)

	// 1. Verify all 5 programs are discovered via real S1 ScanLocalChats with HistoryPath populated.
	wantPrograms := map[string]string{
		fix.claudeParentID: sessionbackup.ProgramClaudeCode,
		fix.claudeChildID:  sessionbackup.ProgramClaudeCode,
		fix.codexID:        sessionbackup.ProgramCodex,
		fix.openCodeID:     sessionbackup.ProgramOpenCode,
		fix.grokID:         sessionbackup.ProgramGrok,
		fix.antigravityID:  sessionbackup.ProgramAntigravity,
	}
	for id, wantProg := range wantPrograms {
		it, ok := all[id]
		if !ok {
			t.Fatalf("expected scanned chat %q (%s) in sidebar tree; got keys=%v", id, wantProg, all)
		}
		if it.Program != wantProg {
			t.Errorf("chat %q program=%q, want %q", id, it.Program, wantProg)
		}
		if it.HistoryPath == "" {
			t.Errorf("chat %q missing HistoryPath from S1 scanner", id)
		}
	}

	// 2. Verify tree grouping: Pinned (empty initially) -> Folders (apollo, nebula) -> NoFolder (Antigravity).
	if len(tree.Pinned) != 0 {
		t.Fatalf("expected 0 pinned initially, got %d", len(tree.Pinned))
	}
	if len(tree.Folders) != 2 {
		t.Fatalf("expected 2 project folders (apollo, nebula), got %d: %+v", len(tree.Folders), tree.Folders)
	}
	if tree.Folders[0].Name != "apollo" || tree.Folders[1].Name != "nebula" {
		t.Fatalf("expected folders [apollo, nebula] ordered by recent activity, got [%s, %s]", tree.Folders[0].Name, tree.Folders[1].Name)
	}
	if len(tree.NoFolder) != 1 || tree.NoFolder[0].ID != fix.antigravityID {
		t.Fatalf("expected Antigravity chat in No folder, got %+v", tree.NoFolder)
	}

	// 3. Verify nested child chat under parent (NOT top-level) and unread dot on live cell.
	foundParentWithChild := false
	foundUnreadCell := false
	for _, it := range tree.Folders[0].Items {
		if it.ID == fix.claudeChildID {
			t.Fatalf("child chat %q must be nested under parent, not at top level", fix.claudeChildID)
		}
		if it.ID == fix.claudeParentID {
			if len(it.Children) != 1 || it.Children[0].ID != fix.claudeChildID {
				t.Fatalf("expected child %q nested under %q, got %+v", fix.claudeChildID, fix.claudeParentID, it.Children)
			}
			foundParentWithChild = true
		}
		if it.ID == fix.liveCellID {
			if !it.IsCell || !it.HasUnread {
				t.Fatalf("expected live cell %q with IsCell=true and HasUnread=true, got %+v", fix.liveCellID, it)
			}
			foundUnreadCell = true
		}
	}
	if !foundParentWithChild {
		t.Fatalf("parent chat %q with nested child not found in apollo folder", fix.claudeParentID)
	}
	if !foundUnreadCell {
		t.Fatalf("live unread cell %q not found in apollo folder", fix.liveCellID)
	}

	// 4. Verify UI wiring parity: unread dot, ⋯ button, and all Go RPC method names in sidebar.js.
	jsBytes, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatalf("read sidebar.js: %v", err)
	}
	js := string(jsBytes)
	for _, token := range []string{
		"cs-unread-dot",
		"cs-more-btn",
		`text: "⋯"`,
		`"GetSidebarTree"`,
		`"SidebarGetPrograms"`,
		`"SidebarLaunchAsCell"`,
		`"SidebarOpenPlain"`,
		`"SidebarChatDelete"`,
		`"SidebarChatPin"`,
		`"SidebarChatRename"`,
		`"SidebarChatMove"`,
		`"SidebarChatArchive"`,
		`"SidebarToggleFolder"`,
	} {
		if !strings.Contains(js, token) {
			t.Errorf("sidebar.js missing expected wired token %s", token)
		}
	}

	// 5. Verify pin / rename / move / collapse / archive mutations persist via S2 sidebar-state.json.
	if res := ui.SidebarChatPin(fix.antigravityID, true); !res.OK {
		t.Fatalf("SidebarChatPin failed: %+v", res)
	}
	if res := ui.SidebarChatRename(fix.antigravityID, "Pinned Antigravity"); !res.OK {
		t.Fatalf("SidebarChatRename failed: %+v", res)
	}
	if res := ui.SidebarChatMove(fix.grokID, "apollo"); !res.OK {
		t.Fatalf("SidebarChatMove to apollo failed: %+v", res)
	}
	if res := ui.SidebarChatMove(fix.openCodeID, ""); !res.OK {
		t.Fatalf("SidebarChatMove to No folder failed: %+v", res)
	}
	if res := ui.SidebarToggleFolder("folder:apollo", true); !res.OK {
		t.Fatalf("SidebarToggleFolder failed: %+v", res)
	}
	if res := ui.SidebarChatArchive(fix.codexID, true); !res.OK {
		t.Fatalf("SidebarChatArchive failed: %+v", res)
	}

	if _, err := os.Stat(filepath.Join(fix.prefsDir, sessionbackup.SidebarStateFileName)); err != nil {
		t.Fatalf("expected S2 %s to be persisted in prefsDir: %v", sessionbackup.SidebarStateFileName, err)
	}

	// Re-create a brand-new UI instance pointing at the same prefsDir to prove disk persistence.
	reloadedUI := fix.newUI(t, true)
	reloadedTree := reloadedUI.GetSidebarTree()

	if len(reloadedTree.Pinned) != 1 || reloadedTree.Pinned[0].ID != fix.antigravityID || reloadedTree.Pinned[0].Title != "Pinned Antigravity" {
		t.Fatalf("expected persisted renamed pinned chat, got %+v", reloadedTree.Pinned)
	}
	if reloadedTree.ArchivedCount != 1 {
		t.Fatalf("expected persisted ArchivedCount=1, got %d", reloadedTree.ArchivedCount)
	}
	if len(reloadedTree.Folders) != 1 || reloadedTree.Folders[0].Name != "apollo" || !reloadedTree.Folders[0].Collapsed {
		t.Fatalf("expected single collapsed apollo folder after move+archive, got %+v", reloadedTree.Folders)
	}
	if len(reloadedTree.NoFolder) != 1 || reloadedTree.NoFolder[0].ID != fix.openCodeID {
		t.Fatalf("expected moved OpenCode chat in No folder, got %+v", reloadedTree.NoFolder)
	}
	reloadedAll := flattenSidebarItems(reloadedTree)
	if _, archivedPresent := reloadedAll[fix.codexID]; archivedPresent {
		t.Fatalf("archived chat %q must not appear in visible sidebar tree", fix.codexID)
	}
	if _, movedPresent := reloadedAll[fix.grokID]; !movedPresent {
		t.Fatalf("moved chat %q missing from reloaded tree", fix.grokID)
	}
}

func TestSidebarS6_FreshInstalledProgramsSubmenuE2E(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	fix := setupSyntheticFiveProgramFixture(t)
	ui := fix.newUI(t, false)

	probeCalls := 0
	installedSet := []status.HarnessInfo{
		{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.0"},
		{ID: "codex", Name: "Codex", Installed: true, Version: "0.42.0"},
		{ID: "opencode", Name: "OpenCode", Installed: false},
		{ID: "grok", Name: "Grok Build", Installed: false},
		{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.9.0"},
	}
	ui.detectHarnessesFn = func(_ context.Context, force bool) []status.HarnessInfo {
		if !force {
			t.Errorf("expected fresh force=true probe on menu open")
		}
		probeCalls++
		return installedSet
	}

	// Open submenu for scanned Claude Code chat.
	resp := ui.SidebarGetPrograms(fix.claudeParentID)
	if probeCalls != 1 {
		t.Fatalf("expected 1 fresh probe, got %d", probeCalls)
	}
	if resp.OriginProgram != sessionbackup.ProgramClaudeCode {
		t.Fatalf("OriginProgram=%q, want %q", resp.OriginProgram, sessionbackup.ProgramClaudeCode)
	}
	if len(resp.Programs) != 3 {
		t.Fatalf("expected 3 installed programs (excluding OpenCode & Grok), got %d: %+v", len(resp.Programs), resp.Programs)
	}

	// Origin first, empty carry-over note.
	if resp.Programs[0].Program != sessionbackup.ProgramClaudeCode || !resp.Programs[0].IsOrigin || resp.Programs[0].CarryOverNote != "" || resp.Programs[0].CarryOverNoteCode != "" {
		t.Fatalf("expected Claude Code first as origin with empty carry-over note, got %+v", resp.Programs[0])
	}

	// Alternates have 1-line grey carry-over note; absent programs excluded.
	for _, alt := range resp.Programs[1:] {
		if alt.IsOrigin {
			t.Fatalf("alternate program must have IsOrigin=false: %+v", alt)
		}
		if alt.Program == sessionbackup.ProgramOpenCode || alt.Program == sessionbackup.ProgramGrok {
			t.Fatalf("uninstalled program %q must not appear", alt.Program)
		}
		if alt.CarryOverNote == "" || strings.Contains(alt.CarryOverNote, "\n") {
			t.Fatalf("expected non-empty single-line CarryOverNote for %q, got %q", alt.Program, alt.CarryOverNote)
		}
		if alt.CarryOverNoteCode != sidebarNoteNewChatMessages {
			t.Fatalf("expected CarryOverNoteCode=%q for %q, got %q", sidebarNoteNewChatMessages, alt.Program, alt.CarryOverNoteCode)
		}
	}

	// Simulate user installing Grok and opening submenu again: cached fast-path + background refresh streams Grok in.
	installedSet = append(installedSet[:3],
		status.HarnessInfo{ID: "grok", Name: "Grok Build", Installed: true, Version: "0.5.0"},
		status.HarnessInfo{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.9.0"},
	)
	cachedFast := ui.SidebarGetPrograms(fix.claudeParentID)
	if !cachedFast.LoadingMore {
		t.Fatalf("expected LoadingMore=true on cached fast-path while fresh probe runs in background")
	}

	ui.sidebarPrograms.mu.Lock()
	bgCh := ui.sidebarPrograms.refreshCh
	ui.sidebarPrograms.mu.Unlock()
	if bgCh == nil {
		t.Fatalf("expected background refresh channel")
	}
	select {
	case <-bgCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("background program refresh did not finish")
	}

	streamed := ui.SidebarGetPrograms(fix.claudeParentID)
	if streamed.LoadingMore {
		t.Fatalf("expected LoadingMore=false after fresh background probe completed")
	}
	if len(streamed.Programs) != 4 {
		t.Fatalf("expected 4 installed programs after Grok installed, got %d: %+v", len(streamed.Programs), streamed.Programs)
	}
}

func TestSidebarS6_LaunchSameCrossSwitchPlainAndDeleteE2E(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	fix := setupSyntheticFiveProgramFixture(t)
	ui := fix.newUI(t, true)

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.0"},
			{ID: "codex", Name: "Codex", Installed: true, Version: "0.42.0"},
			{ID: "grok", Name: "Grok Build", Installed: false},
		}
	}

	origClaudeBytes, err := os.ReadFile(fix.claudeParent)
	if err != nil {
		t.Fatalf("read original claude history: %v", err)
	}
	origGrokBytes, err := os.ReadFile(fix.grokPath)
	if err != nil {
		t.Fatalf("read original grok history: %v", err)
	}

	var events []string
	var lastCellExec SidebarCellExecRequest
	var lastPlainExec SidebarPlainExecRequest
	ui.stopLiveCellFn = func(_ context.Context, _ string, cellName string) error {
		events = append(events, "stop:"+cellName)
		return nil
	}
	ui.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		events = append(events, "launch:"+req.HarnessKey+":"+req.CellName)
		lastCellExec = req
		return nil
	}
	ui.openPlainFn = func(_ context.Context, req SidebarPlainExecRequest) error {
		events = append(events, "plain:"+req.HarnessKey)
		lastPlainExec = req
		return nil
	}

	// 1. First-launch consent gate on same-program launch (Claude Code -> Claude Code cell).
	needConsent := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:        fix.claudeParentID,
		TargetProgram: sessionbackup.ProgramClaudeCode,
	})
	if needConsent.OK || !needConsent.NeedsConsent || needConsent.Code != "needs_consent" {
		t.Fatalf("expected needs_consent before first cell launch, got %+v", needConsent)
	}
	if len(events) != 0 {
		t.Fatalf("expected zero side effects before consent, got %v", events)
	}

	// 2. Accept consent -> same-program launch (Claude Code -> Claude Code cell).
	sameRes := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:          fix.claudeParentID,
		TargetProgram:   sessionbackup.ProgramClaudeCode,
		ConsentAccepted: true,
	})
	if !sameRes.OK || sameRes.CrossProgram || sameRes.TargetProgram != sessionbackup.ProgramClaudeCode {
		t.Fatalf("same-program launch failed: %+v", sameRes)
	}
	if sameRes.SessionID == "" || sameRes.SessionID == fix.claudeParentID {
		t.Fatalf("expected fresh non-conflicting session ID, got %q", sameRes.SessionID)
	}
	if _, err := os.Stat(sameRes.RestoredPath); err != nil {
		t.Fatalf("restored Claude session missing at %q: %v", sameRes.RestoredPath, err)
	}
	if !ui.GetSidebarTree().FirstLaunchConsented {
		t.Fatalf("expected GetSidebarTree().FirstLaunchConsented=true after consent")
	}

	// 3. Cross-program launch (Claude Code -> Codex cell) without re-asking consent.
	crossRes := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:        fix.claudeParentID,
		TargetProgram: sessionbackup.ProgramCodex,
	})
	if !crossRes.OK || !crossRes.CrossProgram || crossRes.TargetProgram != sessionbackup.ProgramCodex {
		t.Fatalf("cross-program Claude->Codex launch failed: %+v", crossRes)
	}
	if !strings.HasPrefix(crossRes.RestoredPath, fix.restorePaths.CodexHome) {
		t.Fatalf("expected Codex restored path inside %q, got %q", fix.restorePaths.CodexHome, crossRes.RestoredPath)
	}
	codexRestored, err := os.ReadFile(crossRes.RestoredPath)
	if err != nil {
		t.Fatalf("read restored Codex file: %v", err)
	}
	if !strings.Contains(string(codexRestored), "Ship the unified sidebar E2E") {
		t.Fatalf("restored Codex file missing carried-over Claude turn: %s", string(codexRestored))
	}
	if lastCellExec.HarnessKey != "codex" {
		t.Fatalf("expected codex launchCellFn call, got %+v", lastCellExec)
	}

	// 4. Already-a-cell stop-confirm-then-switch (apollo-bot Claude -> Codex).
	events = nil
	needStop := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:        fix.liveCellID,
		TargetProgram: sessionbackup.ProgramCodex,
	})
	if needStop.OK || !needStop.NeedsStopConfirm || needStop.Code != "needs_stop_confirm" {
		t.Fatalf("expected needs_stop_confirm for existing cell, got %+v", needStop)
	}
	if len(events) != 0 {
		t.Fatalf("expected zero side effects before stop confirmation, got %v", events)
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "apollo-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-apollo-1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	switchRes := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                fix.liveCellID,
		TargetProgram:         sessionbackup.ProgramCodex,
		MeshID:                "mesh-1",
		InstanceID:            "ins-apollo-1",
		StopExistingConfirmed: true,
	})
	if !switchRes.OK || !switchRes.OldCellStopped || !switchRes.CrossProgram {
		t.Fatalf("confirmed cell switch failed: %+v", switchRes)
	}
	if strings.Join(events, ",") != "stop:apollo-bot,launch:codex:apollo-bot" {
		t.Fatalf("expected stop-before-launch order, got %v", events)
	}

	// 5. Plain open without starting a cell.
	events = nil
	plainRes := ui.SidebarOpenPlain(fix.claudeParentID)
	if !plainRes.OK || plainRes.TargetProgram != sessionbackup.ProgramClaudeCode {
		t.Fatalf("SidebarOpenPlain failed: %+v", plainRes)
	}
	if strings.Join(events, ",") != "plain:claude" {
		t.Fatalf("expected plain open only (no cell launch), got %v", events)
	}
	if lastPlainExec.SessionID == "" || lastPlainExec.SessionID == fix.claudeParentID {
		t.Fatalf("plain open must use fresh non-conflicting session ID, got %q", lastPlainExec.SessionID)
	}

	// 6. Delete confirmation (refuses unconfirmed, names what goes & what stays, hides on confirm, preserves disk files).
	delUnconfirmed := ui.SidebarChatDelete(fix.grokID, false, "")
	if delUnconfirmed.OK || delUnconfirmed.Code != "confirm_required" || delUnconfirmed.WhatGoes == "" || delUnconfirmed.WhatStays == "" {
		t.Fatalf("expected confirm_required with WhatGoes/WhatStays, got %+v", delUnconfirmed)
	}
	delConfirmed := ui.SidebarChatDelete(fix.grokID, true, "")
	if !delConfirmed.OK {
		t.Fatalf("confirmed delete of Grok chat failed: %+v", delConfirmed)
	}
	if _, stillPresent := flattenSidebarItems(ui.GetSidebarTree())[fix.grokID]; stillPresent {
		t.Fatalf("deleted chat %q must no longer appear in sidebar tree", fix.grokID)
	}

	// Confirmed delete of a live cell stops it and removes it from sidebar tree.
	events = nil
	liveItem := flattenSidebarItems(ui.GetSidebarTree())[fix.liveCellID]
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        liveItem.CellName,
					"mesh_id":     liveItem.MeshID,
					"instance_id": liveItem.InstanceID,
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	delCell := ui.SidebarChatDelete(fix.liveCellID, true, liveItem.InstanceID)
	if !delCell.OK || !delCell.OldCellStopped {
		t.Fatalf("confirmed cell delete failed: %+v", delCell)
	}
	if strings.Join(events, ",") != "stop:apollo-bot" {
		t.Fatalf("expected cell stop during delete, got %v", events)
	}
	if _, stillPresent := flattenSidebarItems(ui.GetSidebarTree())[fix.liveCellID]; stillPresent {
		t.Fatalf("deleted cell %q must no longer appear in sidebar tree", fix.liveCellID)
	}

	// Verify original local chat files on disk were NEVER modified by launch, plain open, or delete.
	afterClaude, _ := os.ReadFile(fix.claudeParent)
	if string(afterClaude) != string(origClaudeBytes) {
		t.Fatalf("original Claude history file was modified")
	}
	afterGrok, _ := os.ReadFile(fix.grokPath)
	if string(afterGrok) != string(origGrokBytes) {
		t.Fatalf("original Grok history file was modified")
	}
}
