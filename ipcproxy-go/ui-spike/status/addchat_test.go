package status

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuggestCellName(t *testing.T) {
	cases := []struct {
		folder string
		title  string
		sid    string
		want   string
	}{
		{"Müller Shop", "", "abc12345", "mueller-shop"},
		{"Fix the login page!", "", "abc12345", "fix-the-login-page"},
		{"", "Quarterly Report (Q4)", "abc12345", "quarterly-report-q4"},
		{"", "", "12345678-aaaa-bbbb", "chat-12345678"},
		{"Ärger_Straße_Öl", "", "abc12345", "aerger-strasse-oel"},
		{strings.Repeat("a", 60), "", "abc12345", strings.Repeat("a", 48)},
		{"---!!!---", "", "", "chat"},
	}
	for _, tc := range cases {
		got := SuggestCellName(tc.folder, tc.title, tc.sid)
		if got != tc.want {
			t.Errorf("SuggestCellName(%q, %q, %q) = %q, want %q", tc.folder, tc.title, tc.sid, got, tc.want)
		}
		if err := ValidateCellName(got); err != nil {
			t.Errorf("SuggestCellName(%q, %q, %q) = %q failed ValidateCellName: %v", tc.folder, tc.title, tc.sid, got, err)
		}
		if len(got) > 48 {
			t.Errorf("SuggestCellName(%q) length %d > 48", got, len(got))
		}
	}
}

func TestDiscoverOpenChats_ClaudeCodeAndAntigravity(t *testing.T) {
	origAlive := procAliveFn
	t.Cleanup(func() { procAliveFn = origAlive })
	procAliveFn = func(pid int, _ string) bool {
		return pid != 9999
	}

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	attachDir := filepath.Join(a4sxDir, "attach")
	claudeDir := filepath.Join(tmp, "claude-sessions")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	regs := map[string]any{
		"regs": []map[string]any{
			{
				"host_pid":   1001,
				"proc_start": "1001",
				"session_id": "cc-sess-0001",
				"seq":        2,
				"cwd":        `C:\Users\dev\website`,
				"at":         "2026-12-25T00:10:00Z",
				"harness":    "claude-code",
			},
			{
				"host_pid":   2002,
				"proc_start": "2002",
				"session_id": "agy-conv-98765432",
				"seq":        3,
				"cwd":        `C:\Users\dev\reports`,
				"at":         "2026-12-25T00:12:00Z",
				"harness":    "agy-attach",
			},
			{
				"host_pid":   3003,
				"proc_start": "3003",
				"session_id": "claude-desktop-112233",
				"seq":        4,
				"cwd":        `C:\Users\dev\backend`,
				"at":         "2026-12-25T00:13:00Z",
				"harness":    "claude-desktop",
			},
			{
				"host_pid":   4004,
				"proc_start": "4004",
				"session_id": "already-bound-sess",
				"seq":        5,
				"cwd":        `C:\Users\dev\bound`,
				"at":         "2026-12-25T00:14:00Z",
				"harness":    "claude-code",
			},
			{
				"host_pid":   9999,
				"proc_start": "9999",
				"session_id": "dead-sess-0000",
				"seq":        6,
				"cwd":        `C:\Users\dev\dead`,
				"at":         "2026-12-25T00:15:00Z",
				"harness":    "claude-code",
			},
		},
	}
	regsBytes, _ := json.Marshal(regs)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), regsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	binds := map[string]any{
		"sessions": map[string]any{
			"already-bound-sess": map[string]any{
				"cell":      "bound-cell",
				"mesh_name": "my-mesh",
				"harness":   "claude-code",
				"seq":       5,
			},
		},
	}
	bindsBytes, _ := json.Marshal(binds)
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	cc1001, _ := json.Marshal(map[string]any{
		"pid":        1001,
		"sessionId":  "cc-sess-0001",
		"cwd":        `C:\Users\dev\website`,
		"procStart":  "1001",
		"entrypoint": "claude",
		"name":       "Fix the login page",
	})
	if err := os.WriteFile(filepath.Join(claudeDir, "1001.json"), cc1001, 0o600); err != nil {
		t.Fatal(err)
	}

	cc1005, _ := json.Marshal(map[string]any{
		"pid":        1005,
		"sessionId":  "cc-noplug-5555",
		"cwd":        `C:\Users\dev\Müller Shop`,
		"procStart":  "1005",
		"entrypoint": "claude",
		"name":       "",
	})
	if err := os.WriteFile(filepath.Join(claudeDir, "1005.json"), cc1005, 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 4 {
		t.Fatalf("got %d open chats (%+v), want 4", len(view.Chats), view.Chats)
	}

	bySID := map[string]OpenChat{}
	for _, c := range view.Chats {
		bySID[c.SessionID] = c
	}

	ccPlug, ok := bySID["cc-sess-0001"]
	if !ok {
		t.Fatalf("missing cc-sess-0001")
	}
	if !ccPlug.CanAttach || !ccPlug.PluginLoaded || ccPlug.NeedsRestart {
		t.Errorf("cc-sess-0001 unexpected flags: %+v", ccPlug)
	}
	if ccPlug.Program != "Claude Code" || ccPlug.Badge != "CC" || ccPlug.Title != "Fix the login page" || ccPlug.SuggestedName != "website" {
		t.Errorf("cc-sess-0001 metadata wrong: %+v", ccPlug)
	}

	ccNoPlug, ok := bySID["cc-noplug-5555"]
	if !ok {
		t.Fatalf("missing cc-noplug-5555")
	}
	if !ccNoPlug.CanAttach || ccNoPlug.PluginLoaded || !ccNoPlug.NeedsRestart {
		t.Errorf("cc-noplug-5555 unexpected flags: %+v", ccNoPlug)
	}
	if ccNoPlug.SuggestedName != "mueller-shop" {
		t.Errorf("cc-noplug-5555 SuggestedName = %q, want mueller-shop", ccNoPlug.SuggestedName)
	}
	if ccNoPlug.NoteCode != AddChatNoteNeedsRestart {
		t.Errorf("cc-noplug-5555 NoteCode = %q, want %q", ccNoPlug.NoteCode, AddChatNoteNeedsRestart)
	}

	agy, ok := bySID["agy-conv-98765432"]
	if !ok {
		t.Fatalf("missing agy-conv-98765432")
	}
	if !agy.CanAttach || agy.Program != "Antigravity" || agy.Badge != "AG" || agy.SuggestedName != "reports" || agy.NoteCode != AddChatNoteAgyInbox {
		t.Errorf("agy-conv-98765432 wrong: %+v", agy)
	}

	cd, ok := bySID["claude-desktop-112233"]
	if !ok {
		t.Fatalf("missing claude-desktop-112233")
	}
	if cd.CanAttach {
		t.Errorf("claude-desktop should have CanAttach=false, got true")
	}
	if cd.ReasonCode != AddChatReasonUnsupported {
		t.Errorf("claude-desktop ReasonCode = %q, want %q", cd.ReasonCode, AddChatReasonUnsupported)
	}

	if view.Chats[len(view.Chats)-1].SessionID != "claude-desktop-112233" {
		t.Errorf("expected unsupported claude-desktop chat sorted last, got order: %+v", view.Chats)
	}
}

func TestAddOpenChat_OneClickClaudeCode(t *testing.T) {
	var gotArgs []string
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
			gotArgs = append([]string(nil), args...)
			return CommandOutput{
				Stdout:   []byte(`{"ok":true,"cell":"website","plugin_loaded":true,"inbound_host_state":"ready"}`),
				ExitCode: 0,
			}, nil
		},
	}

	res := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-0001",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	if !res.OK || !res.Added {
		t.Fatalf("AddOpenChat failed: %+v", res)
	}
	if res.CellName != "website" {
		t.Errorf("CellName = %q, want website", res.CellName)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"cell attach", "--mesh msh_1234567890abcdef", "--as website", "--target-pid 1001", "--target-session cc-sess-0001", "--json"} {
		if !strings.Contains(joined, want) {
			t.Errorf("CLI args %q missing %q", joined, want)
		}
	}
}

func TestAddOpenChat_OneClickAntigravity(t *testing.T) {
	var gotArgs []string
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
			gotArgs = append([]string(nil), args...)
			return CommandOutput{
				Stdout:   []byte(`{"ok":true,"cell":"reports","plugin_loaded":true}`),
				ExitCode: 0,
			}, nil
		},
	}

	res := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "2002",
		SessionID: "agy-conv-98765432",
		Harness:   "antigravity",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "reports",
	})
	if !res.OK || !res.Added {
		t.Fatalf("AddOpenChat Antigravity failed: %+v", res)
	}
	if res.Program != "Antigravity" {
		t.Errorf("Program = %q, want Antigravity", res.Program)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"cell attach", "--harness agy-attach", "--conversation agy-conv-98765432", "--mesh msh_1234567890abcdef", "--as reports", "--json"} {
		if !strings.Contains(joined, want) {
			t.Errorf("CLI args %q missing %q", joined, want)
		}
	}
}

func TestAddOpenChat_UnsupportedProgramPlainNote(t *testing.T) {
	called := false
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(_ context.Context, _ []string) (CommandOutput, error) {
			called = true
			return CommandOutput{}, nil
		},
	}

	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "0")
	for _, h := range []string{"claude-desktop", "chatgpt", "unknown-ai"} {
		res := AddOpenChat(context.Background(), r, AddChatRequest{
			PID:       "3003",
			SessionID: "sess-1234",
			Harness:   h,
			MeshID:    "msh_1234567890abcdef",
			CellName:  "demo",
		})
		if called {
			t.Fatalf("harness %q should not invoke CLI", h)
		}
		if res.OK || !res.Unsupported || res.ReasonCode != AddChatReasonUnsupported {
			t.Errorf("harness %q: expected OK=false Unsupported=true ReasonCode=%q, got %+v", h, AddChatReasonUnsupported, res)
		}
		if res.Summary != TextCantAttachThisKindOfSession {
			t.Errorf("harness %q: Summary = %q, want %q", h, res.Summary, TextCantAttachThisKindOfSession)
		}
	}
}

func TestAddOpenChat_TimeoutPreservesMayHaveGoneThrough(t *testing.T) {
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(context.Context, []string) (CommandOutput, error) {
			return CommandOutput{}, context.DeadlineExceeded
		},
	}
	res := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-0001",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	if res.OK || res.Status != ActionStatusTimeout {
		t.Fatalf("expected timeout result, got %+v", res)
	}
	if !strings.Contains(res.Error, TextMayHaveGoneThroughAnyway) {
		t.Errorf("Error = %q, want %q", res.Error, TextMayHaveGoneThroughAnyway)
	}
}

func TestDiscoverOpenChats_ClaudeCodePluginNotInstalled(t *testing.T) {
	origAlive := procAliveFn
	t.Cleanup(func() { procAliveFn = origAlive })
	procAliveFn = func(int, string) bool { return true }

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	claudeDir := filepath.Join(tmp, ".claude", "sessions")
	if err := os.MkdirAll(filepath.Join(a4sxDir, "attach"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cc, _ := json.Marshal(map[string]any{
		"pid":        2042,
		"sessionId":  "cc-noplug-only-1",
		"cwd":        `C:\Users\dev\shop`,
		"procStart":  "2042",
		"entrypoint": "claude",
		"name":       "Shop",
	})
	if err := os.WriteFile(filepath.Join(claudeDir, "2042.json"), cc, 0o600); err != nil {
		t.Fatal(err)
	}

	// Without plugin installed anywhere, NoteCode must be plugin_not_installed (never only needs_restart).
	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 1 {
		t.Fatalf("got %d open chats, want 1", len(view.Chats))
	}
	c := view.Chats[0]
	if c.PluginInstalled || c.PluginLoaded || !c.NeedsRestart {
		t.Errorf("unexpected plugin flags when not installed: %+v", c)
	}
	if c.NoteCode != AddChatNotePluginNotInstalled {
		t.Errorf("NoteCode = %q, want %q", c.NoteCode, AddChatNotePluginNotInstalled)
	}

	// Once the Claude Code plugin is installed on disk, an older session opened before install gets needs_restart.
	if err := os.MkdirAll(filepath.Join(a4sxDir, "claude-code-plugin", "a4sx-mesh"), 0o700); err != nil {
		t.Fatal(err)
	}
	view2 := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view2.Chats) != 1 {
		t.Fatalf("got %d open chats after plugin install, want 1", len(view2.Chats))
	}
	c2 := view2.Chats[0]
	if !c2.PluginInstalled || c2.PluginLoaded || !c2.NeedsRestart {
		t.Errorf("unexpected plugin flags after install: %+v", c2)
	}
	if c2.NoteCode != AddChatNoteNeedsRestart {
		t.Errorf("NoteCode after install = %q, want %q", c2.NoteCode, AddChatNoteNeedsRestart)
	}
}

func TestAddOpenChat_ApproveInBrowser(t *testing.T) {
	opened := ""
	r := &ActionRunner{
		CLI:       Amdx{Bin: "a4sx"},
		OpenURLFn: func(u string) error { opened = u; return nil },
		RunCmd: func(context.Context, []string) (CommandOutput, error) {
			return CommandOutput{
				Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"https://session-exchange.com/meshes/claim#clm_0123456789abcdef","user_code":"W4X9-R2T5","expires_in":599,"plugin_loaded":true}`),
			}, nil
		},
	}
	res := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-0001",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	if !res.OK {
		t.Fatalf("OK = false, want true: %+v", res)
	}
	if res.Added {
		t.Errorf("Added = true while approve_in_browser, want false")
	}
	if !res.PendingApproval {
		t.Errorf("PendingApproval = false, want true")
	}
	if res.Status != ActionStatusApproveInBrowser {
		t.Errorf("Status = %q, want %q", res.Status, ActionStatusApproveInBrowser)
	}
	if res.UserCode != "W4X9-R2T5" {
		t.Errorf("UserCode = %q, want W4X9-R2T5", res.UserCode)
	}
	if res.VerifyURL != "https://session-exchange.com/meshes/claim#clm_0123456789abcdef" {
		t.Errorf("VerifyURL = %q, want claim URL", res.VerifyURL)
	}
	if res.ExpiresIn != 599 {
		t.Errorf("ExpiresIn = %d, want 599", res.ExpiresIn)
	}
	if opened != res.VerifyURL {
		t.Errorf("opened = %q, want %q", opened, res.VerifyURL)
	}
}

func TestAddOpenChat_PluginNotInstalledNoteCode(t *testing.T) {
	a4sxDir := t.TempDir()
	r := &ActionRunner{
		CLI:     Amdx{Bin: "a4sx"},
		A4SXDir: a4sxDir,
		RunCmd: func(context.Context, []string) (CommandOutput, error) {
			return CommandOutput{
				Stdout: []byte(`{"ok":true,"cell":"website","plugin_loaded":false}`),
			}, nil
		},
	}
	res := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-0001",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	if !res.OK || !res.Added {
		t.Fatalf("AddOpenChat failed: %+v", res)
	}
	if res.NoteCode != AddChatNotePluginNotInstalled {
		t.Errorf("NoteCode = %q, want %q", res.NoteCode, AddChatNotePluginNotInstalled)
	}

	if err := os.MkdirAll(filepath.Join(a4sxDir, "claude-code-plugin", "a4sx-mesh"), 0o700); err != nil {
		t.Fatal(err)
	}
	res2 := AddOpenChat(context.Background(), r, AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-0001",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	if res2.NoteCode != AddChatNoteNeedsRestart {
		t.Errorf("NoteCode after install = %q, want %q", res2.NoteCode, AddChatNoteNeedsRestart)
	}
}

func TestDiscoverOpenChats_PullHarnesses(t *testing.T) {
	origAlive := procAliveFn
	t.Cleanup(func() { procAliveFn = origAlive })
	procAliveFn = func(pid int, _ string) bool { return pid > 0 }

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	attachDir := filepath.Join(a4sxDir, "attach")
	claudeDir := filepath.Join(tmp, "claude-sessions")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	regs := map[string]any{
		"regs": []map[string]any{
			{
				"host_pid":   3101,
				"proc_start": "3101",
				"session_id": "opencode-sess-01",
				"seq":        1,
				"cwd":        "/work/api-service",
				"at":         "2026-12-25T01:01:00Z",
				"harness":    "opencode",
			},
			{
				"host_pid":   3102,
				"proc_start": "3102",
				"session_id": "codex-cli-sess-02",
				"seq":        2,
				"cwd":        "/work/codex-backend",
				"at":         "2026-12-25T01:02:00Z",
				"harness":    "codex-cli",
			},
			{
				"host_pid":   3103,
				"proc_start": "3103",
				"session_id": "codex-desktop-sess-03",
				"seq":        3,
				"cwd":        "/work/codex-app",
				"at":         "2026-12-25T01:03:00Z",
				"harness":    "codex-desktop",
			},
			{
				"host_pid":   3104,
				"proc_start": "3104",
				"session_id": "grok-build-sess-04",
				"seq":        4,
				"cwd":        "/work/grok-lab",
				"at":         "2026-12-25T01:04:00Z",
				"harness":    "grok-build",
			},
			{
				"host_pid":   3105,
				"proc_start": "3105",
				"session_id": "cursor-sess-05",
				"seq":        5,
				"cwd":        "/work/cursor-ui",
				"at":         "2026-12-25T01:05:00Z",
				"harness":    "cursor",
			},
			{
				"host_pid":   3106,
				"proc_start": "3106",
				"session_id": "chatgpt-sess-06",
				"seq":        6,
				"cwd":        "/work/chatgpt-notes",
				"at":         "2026-12-25T01:06:00Z",
				"harness":    "chatgpt",
			},
		},
	}
	regsBytes, _ := json.Marshal(regs)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), regsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 6 {
		t.Fatalf("got %d open chats (%+v), want 6", len(view.Chats), view.Chats)
	}

	bySID := map[string]OpenChat{}
	for _, c := range view.Chats {
		bySID[c.SessionID] = c
	}

	wantSupported := []struct {
		sid           string
		wantHarness   string
		wantProgram   string
		wantBadge     string
		wantSuggested string
	}{
		{"opencode-sess-01", "opencode", "OpenCode", "OC", "api-service"},
		{"codex-cli-sess-02", "codex", "Codex", "CX", "codex-backend"},
		{"codex-desktop-sess-03", "codex", "Codex", "CX", "codex-app"},
		{"grok-build-sess-04", "grok", "Grok Build", "GK", "grok-lab"},
		{"cursor-sess-05", "cursor", "Cursor", "CR", "cursor-ui"},
	}
	for _, tc := range wantSupported {
		c, ok := bySID[tc.sid]
		if !ok {
			t.Fatalf("missing %s", tc.sid)
		}
		if !c.CanAttach {
			t.Errorf("%s: CanAttach = false (reason=%q), want true", tc.sid, c.ReasonCode)
		}
		if c.Harness != tc.wantHarness || c.Program != tc.wantProgram || c.Badge != tc.wantBadge || c.SuggestedName != tc.wantSuggested {
			t.Errorf("%s: got harness=%q prog=%q badge=%q suggested=%q, want %q/%q/%q/%q",
				tc.sid, c.Harness, c.Program, c.Badge, c.SuggestedName, tc.wantHarness, tc.wantProgram, tc.wantBadge, tc.wantSuggested)
		}
		if c.NeedsRestart {
			t.Errorf("%s: NeedsRestart = true, want false", tc.sid)
		}
		if c.NoteCode != AddChatNotePullInbox {
			t.Errorf("%s: NoteCode = %q, want %q", tc.sid, c.NoteCode, AddChatNotePullInbox)
		}
	}

	cg := bySID["chatgpt-sess-06"]
	if !cg.CanAttach {
		t.Errorf("chatgpt should be attachable by default (A4SX_CHATGPT_ADD_CHAT default ON), got %+v", cg)
	}
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "0")
	viewOff := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if viewOff.Chats[len(viewOff.Chats)-1].SessionID != "chatgpt-sess-06" || viewOff.Chats[len(viewOff.Chats)-1].CanAttach || viewOff.Chats[len(viewOff.Chats)-1].ReasonCode != AddChatReasonUnsupported {
		t.Errorf("with A4SX_CHATGPT_ADD_CHAT=0, expected unsupported chatgpt sorted last, got %+v", viewOff.Chats)
	}
}

func TestAddOpenChat_OneClickPullHarnesses(t *testing.T) {
	cases := []struct {
		harness     string
		wantFlag    string
		wantProgram string
		cellName    string
	}{
		{"opencode", "opencode", "OpenCode", "api-service"},
		{"codex", "codex", "Codex", "backend"},
		{"codex-cli", "codex-cli", "Codex", "codex-cli-cell"},
		{"codex-desktop", "codex-desktop", "Codex", "codex-app"},
		{"grok", "grok", "Grok Build", "grok-cell"},
		{"grok-build", "grok-build", "Grok Build", "grok-lab"},
		{"cursor", "cursor", "Cursor", "cursor-ui"},
	}
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "0")
	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
			var gotArgs []string
			r := &ActionRunner{
				CLI: Amdx{Bin: "a4sx"},
				RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
					gotArgs = append([]string(nil), args...)
					return CommandOutput{
						Stdout: []byte(`{"ok":true,"state":"attached","cell":"` + tc.cellName + `","harness":"` + tc.wantFlag + `"}`),
					}, nil
				},
			}
			res := AddOpenChat(context.Background(), r, AddChatRequest{
				PID:       "3101",
				SessionID: tc.harness + "-sess-1",
				Harness:   tc.harness,
				MeshID:    "msh_1234567890abcdef",
				CellName:  tc.cellName,
			})
			if !res.OK || !res.Added {
				t.Fatalf("AddOpenChat(%s) failed: %+v", tc.harness, res)
			}
			if res.Program != tc.wantProgram {
				t.Errorf("Program = %q, want %q", res.Program, tc.wantProgram)
			}
			if res.CellName != tc.cellName {
				t.Errorf("CellName = %q, want %q", res.CellName, tc.cellName)
			}
			if res.NoteCode != AddChatNotePullInbox {
				t.Errorf("NoteCode = %q, want %q", res.NoteCode, AddChatNotePullInbox)
			}
			joined := strings.Join(gotArgs, " ")
			for _, want := range []string{"cell attach", "--harness " + tc.wantFlag, "--mesh msh_1234567890abcdef", "--as " + tc.cellName, "--json"} {
				if !strings.Contains(joined, want) {
					t.Errorf("CLI args %q missing %q", joined, want)
				}
			}
			forbidList := []string{"--target-pid", "--target-session"}
			if !strings.HasPrefix(tc.harness, "codex") {
				forbidList = append(forbidList, "--conversation")
			}
			for _, forbid := range forbidList {
				if strings.Contains(joined, forbid) {
					t.Errorf("CLI args %q must not include %q", joined, forbid)
				}
			}
		})
	}
}

func TestAddOpenChat_PullHarnessApproveInBrowser(t *testing.T) {
	for _, tc := range []struct {
		harness     string
		wantProgram string
	}{
		{"opencode", "OpenCode"},
		{"codex", "Codex"},
		{"grok-build", "Grok Build"},
		{"cursor", "Cursor"},
	} {
		t.Run(tc.harness, func(t *testing.T) {
			opened := ""
			r := &ActionRunner{
				CLI:       Amdx{Bin: "a4sx"},
				OpenURLFn: func(u string) error { opened = u; return nil },
				RunCmd: func(context.Context, []string) (CommandOutput, error) {
					return CommandOutput{
						Stdout: []byte(`{"v":1,"state":"approve_in_browser","harness":"` + tc.harness + `","proxy_kind":"mcp-attach","verification_url":"https://session-exchange.com/meshes/claim#clm_abcdef0123456789","user_code":"K7M2-P9Q4","expires_in":595}`),
					}, nil
				},
			}
			res := AddOpenChat(context.Background(), r, AddChatRequest{
				PID:       "3201",
				SessionID: tc.harness + "-sess-2",
				Harness:   tc.harness,
				MeshID:    "msh_1234567890abcdef",
				CellName:  "demo-cell",
			})
			if !res.OK || res.Added || !res.PendingApproval {
				t.Fatalf("AddOpenChat(%s) approve_in_browser unexpected flags: %+v", tc.harness, res)
			}
			if res.Status != ActionStatusApproveInBrowser || res.Program != tc.wantProgram {
				t.Errorf("Status=%q Program=%q, want %q/%q", res.Status, res.Program, ActionStatusApproveInBrowser, tc.wantProgram)
			}
			if res.UserCode != "K7M2-P9Q4" || res.ExpiresIn != 595 {
				t.Errorf("UserCode=%q ExpiresIn=%d, want K7M2-P9Q4/595", res.UserCode, res.ExpiresIn)
			}
			if opened != "https://session-exchange.com/meshes/claim#clm_abcdef0123456789" {
				t.Errorf("opened = %q, want claim URL", opened)
			}
		})
	}
}

func TestAddOpenChat_CLIVersionGates(t *testing.T) {
	type harnessSpec struct {
		harness     string
		wantProgram string
		pid         string
		sessionID   string
		minVer      string // "" means no gate (Claude Code)
	}
	harnesses := []harnessSpec{
		{harness: "antigravity", wantProgram: "Antigravity", pid: "", sessionID: "0f6b2c1e-1111-4222-8333-944455556602", minVer: MinCLIVersionAgyAttach},
		{harness: "opencode", wantProgram: "OpenCode", pid: "3101", sessionID: "oc-1", minVer: MinCLIVersionPullAttach},
		{harness: "codex", wantProgram: "Codex", pid: "3102", sessionID: "cx-1", minVer: MinCLIVersionPullAttach},
		{harness: "grok-build", wantProgram: "Grok Build", pid: "3103", sessionID: "gk-1", minVer: MinCLIVersionPullAttach},
		{harness: "cursor", wantProgram: "Cursor", pid: "3104", sessionID: "cr-1", minVer: MinCLIVersionPullAttach},
		{harness: "claude-code", wantProgram: "Claude Code", pid: "3105", sessionID: "cc-1", minVer: ""},
	}

	versions := []struct {
		cliVer     string
		wantBlocks map[string]string // harness -> expected MinCLIVersion when blocked
	}{
		{
			cliVer: "1.0.3",
			wantBlocks: map[string]string{
				"antigravity": "1.0.6",
				"opencode":    "1.0.6",
				"codex":       "1.0.6",
				"grok-build":  "1.0.6",
				"cursor":      "1.0.6",
			},
		},
		{
			cliVer: "1.0.5",
			wantBlocks: map[string]string{
				"antigravity": "1.0.6",
				"opencode":    "1.0.6",
				"codex":       "1.0.6",
				"grok-build":  "1.0.6",
				"cursor":      "1.0.6",
			},
		},
		{
			cliVer:     "1.0.6",
			wantBlocks: map[string]string{},
		},
		{
			cliVer:     "dev",
			wantBlocks: map[string]string{},
		},
		{
			cliVer:     "0.0.0-go impl:go",
			wantBlocks: map[string]string{},
		},
		{
			cliVer:     "",
			wantBlocks: map[string]string{},
		},
	}

	for _, vc := range versions {
		verLabel := vc.cliVer
		if verLabel == "" {
			verLabel = "empty"
		}
		for _, hc := range harnesses {
			t.Run(verLabel+"/"+hc.harness, func(t *testing.T) {
				called := false
				r := &ActionRunner{
					CLI:          Amdx{Bin: "a4sx"},
					CLIVersionFn: func(context.Context) string { return vc.cliVer },
					RunCmd: func(_ context.Context, _ []string) (CommandOutput, error) {
						called = true
						return CommandOutput{
							Stdout: []byte(`{"ok":true,"state":"attached","cell":"demo-cell"}`),
						}, nil
					},
				}
				res := AddOpenChat(context.Background(), r, AddChatRequest{
					PID:       hc.pid,
					SessionID: hc.sessionID,
					Harness:   hc.harness,
					MeshID:    "msh_1234567890abcdef",
					CellName:  "demo-cell",
				})
				wantMin, wantBlocked := vc.wantBlocks[hc.harness]
				if wantBlocked {
					if res.OK || res.Added {
						t.Fatalf("expected CLI %q to block %s, got %+v", vc.cliVer, hc.harness, res)
					}
					if called {
						t.Fatalf("RunCmd must not be invoked when CLI %q is below %s for %s", vc.cliVer, wantMin, hc.harness)
					}
					if !res.NeedsFallback || res.Status != ActionStatusUnavailable {
						t.Errorf("expected NeedsFallback+unavailable, got %+v", res)
					}
					if res.ReasonCode != AddChatReasonCLITooOld {
						t.Errorf("ReasonCode = %q, want %q", res.ReasonCode, AddChatReasonCLITooOld)
					}
					if res.MinCLIVersion != wantMin {
						t.Errorf("MinCLIVersion = %q, want %q", res.MinCLIVersion, wantMin)
					}
					if res.Program != hc.wantProgram {
						t.Errorf("Program = %q, want %q", res.Program, hc.wantProgram)
					}
					if res.Summary != TextA4sxTooOldToAttach {
						t.Errorf("Summary = %q, want %q", res.Summary, TextA4sxTooOldToAttach)
					}
				} else {
					if !res.OK || !res.Added {
						t.Fatalf("expected CLI %q to allow %s, got %+v", vc.cliVer, hc.harness, res)
					}
					if !called {
						t.Fatalf("expected RunCmd to be invoked for CLI %q / %s", vc.cliVer, hc.harness)
					}
					if res.ReasonCode != "" || res.MinCLIVersion != "" {
						t.Errorf("unexpected gate fields on success: %+v", res)
					}
				}
			})
		}
	}
}
