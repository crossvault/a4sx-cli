package status

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestChatGPTAddChatEnabledDefaultOn(t *testing.T) {
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "")
	if !ChatGPTAddChatEnabled() {
		t.Fatal("expected ChatGPTAddChatEnabled default true")
	}
	for _, off := range []string{"0", "false", "off", "no"} {
		t.Setenv("A4SX_CHATGPT_ADD_CHAT", off)
		if ChatGPTAddChatEnabled() {
			t.Fatalf("expected ChatGPTAddChatEnabled false for %q", off)
		}
	}
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")
	if !ChatGPTAddChatEnabled() {
		t.Fatal("expected ChatGPTAddChatEnabled true for 1")
	}
}

func TestChatGPTAddChatSwitchOffIsUnchanged(t *testing.T) {
	// Default ON when env is unset/empty; explicit 0/false/off disables.
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "")
	if !ChatGPTAddChatEnabled() {
		t.Fatal("ChatGPTAddChatEnabled() must default to true when env is empty")
	}
	for _, off := range []string{"0", "false", "off", "OFF"} {
		t.Setenv("A4SX_CHATGPT_ADD_CHAT", off)
		if ChatGPTAddChatEnabled() {
			t.Fatalf("ChatGPTAddChatEnabled() must be false when A4SX_CHATGPT_ADD_CHAT=%q", off)
		}
	}

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "0")

	idx := filepath.Join(codexHome, "session_index.jsonl")
	line := `{"id":"0195a8f2-1111-7000-8000-000000000001","thread_name":"Secret Project Plan","updated_at":"2026-12-25T07:00:00Z"}` + "\n"
	if err := os.WriteFile(idx, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 0 {
		t.Fatalf("with switch OFF, expected 0 chats, got %+v", view.Chats)
	}
	if view.Notice != "" {
		t.Fatalf("with switch OFF, expected empty Notice, got %q", view.Notice)
	}
	if CanOneClickAttachHarness("chatgpt") || CanOneClickAttachHarness("chatgpt-codex") {
		t.Fatalf("with switch OFF, chatgpt/chatgpt-codex must not be attachable")
	}
}

func TestChatGPTAddChatSwitchOnRankingDedupeBoundExcludeAndNoLockTouch(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	// Condition 1: Create unreadable .lock files next to session_index.jsonl — must NEVER be touched!
	for _, lockName := range []string{"session_index.jsonl.lock", "codex.lock", ".lock"} {
		lp := filepath.Join(codexHome, lockName)
		if err := os.WriteFile(lp, []byte("locked"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lp, 0o600) })
	}

	// Pre-bind one thread ID in bindings.json so it must be excluded.
	attachDir := filepath.Join(a4sxDir, "attach")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bindingsJSON := `{"v":1,"sessions":{"thr_already_bound":{"cell":"existing-codex","instance_id":"ins_ex1","harness":"codex","proxy_kind":"mcp-attach"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Deliberately put older chat with alphabetically-earlier title ("Alpha") and newer chat with "Zebra"
	// to prove ranking is strictly by updated_at descending, NOT alphabetical!
	// Also include a duplicate ID updated later, and the already-bound ID.
	jsonl := strings.Join([]string{
		`{"id":"thr_older","thread_name":"Alpha Old Chat","updated_at":"2026-12-24T10:00:00Z"}`,
		`{"id":"thr_already_bound","thread_name":"Already Bound Chat","updated_at":"2026-12-25T09:00:00Z"}`,
		`{"id":"thr_newer","thread_name":"Zebra Initial","updated_at":"2026-12-25T06:00:00Z"}`,
		`{"id":"thr_mid","thread_name":"Middle Chat","updated_at":"2026-12-25T05:00:00Z"}`,
		`{"id":"thr_newer","thread_name":"Zebra Updated Title","updated_at":"2026-12-25T08:30:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(jsonl), 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if view.Notice != "" {
		t.Fatalf("unexpected Notice: %q", view.Notice)
	}
	if len(view.Chats) != 3 {
		t.Fatalf("got %d chats, want 3 (bound excluded, duplicate merged): %+v", len(view.Chats), view.Chats)
	}
	wantOrder := []struct {
		id    string
		title string
	}{
		{"thr_newer", "Zebra Updated Title"},
		{"thr_mid", "Middle Chat"},
		{"thr_older", "Alpha Old Chat"},
	}
	for i, w := range wantOrder {
		c := view.Chats[i]
		if c.SessionID != w.id || c.Title != w.title {
			t.Errorf("chat[%d] = (id=%q, title=%q), want (id=%q, title=%q)", i, c.SessionID, c.Title, w.id, w.title)
		}
		if c.Program != "ChatGPT or Codex" {
			t.Errorf("chat[%d].Program = %q, want %q", i, c.Program, "ChatGPT or Codex")
		}
		if c.Badge != "CG" && c.Badge != "CX" {
			t.Errorf("chat[%d].Badge = %q, want CG or CX", i, c.Badge)
		}
		if !c.CanAttach {
			t.Errorf("chat[%d].CanAttach = false, want true", i)
		}
		if c.NoteCode != AddChatNotePullInbox {
			t.Errorf("chat[%d].NoteCode = %q, want %q", i, c.NoteCode, AddChatNotePullInbox)
		}
	}
}

// Condition 4: Unknown/changed file format returns 0 chats and one honest sentence (no guessing!).
func TestChatGPTAddChatUnknownFormatReturnsNoChatsAndHonestNotice(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"invalid_json", "{not valid json\n"},
		{"non_object_line", "[\"array\",\"not\",\"object\"]\n"},
		{"missing_id_field", "{\"thread_name\":\"No ID\",\"updated_at\":\"2026-12-25T07:00:00Z\"}\n"},
		{"bad_id_value", "{\"id\":\"../escape\",\"thread_name\":\"Bad ID\"}\n"},
		{"mixed_good_and_corrupt", "{\"id\":\"thr_good\",\"thread_name\":\"Good\"}\n{\"wrong_schema\":true}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a4sxDir := t.TempDir()
			claudeDir := t.TempDir()
			codexHome := t.TempDir()
			t.Setenv("CODEX_HOME", codexHome)
			t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

			if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
			if len(view.Chats) != 0 {
				t.Fatalf("unknown format %q must return 0 chats, got %+v", tc.name, view.Chats)
			}
			if view.Notice != TextCodexSessionIndexUnknownFormat {
				t.Fatalf("Notice = %q, want %q", view.Notice, TextCodexSessionIndexUnknownFormat)
			}
		})
	}
}

func TestChatGPTAddChatRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test on unix")
	}
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	outside := filepath.Join(t.TempDir(), "real.jsonl")
	if err := os.WriteFile(outside, []byte(`{"id":"thr_sym","thread_name":"Outside"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(codexHome, "session_index.jsonl")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 0 {
		t.Fatalf("symlink session_index.jsonl must be refused, got %+v", view.Chats)
	}
}

// Condition 3 + AttachSessionToMesh: passes --conversation <id>, never sends local title.
func TestChatGPTAddChatAttachPassesConversationAndNeverLeaksTitle(t *testing.T) {
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	var gotArgs []string
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
			gotArgs = append([]string(nil), args...)
			return CommandOutput{
				Stdout: []byte(`{"ok":true,"state":"attached","cell":"my-codex-chat","harness":"codex"}`),
			}, nil
		},
	}
	res := AddOpenChat(context.Background(), r, AddChatRequest{
		SessionID: "0195a8f2-3c4d-7e12-89ab-cdef01234567",
		Harness:   "chatgpt-codex",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "my-codex-chat",
	})
	if !res.OK || !res.Added {
		t.Fatalf("AddOpenChat(chatgpt-codex) failed: %+v", res)
	}
	if res.Program != "ChatGPT or Codex" {
		t.Errorf("Program = %q, want %q", res.Program, "ChatGPT or Codex")
	}
	if res.NoteCode != AddChatNotePullInbox {
		t.Errorf("NoteCode = %q, want %q", res.NoteCode, AddChatNotePullInbox)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{
		"cell attach",
		"--harness codex",
		"--conversation 0195a8f2-3c4d-7e12-89ab-cdef01234567",
		"--mesh msh_1234567890abcdef",
		"--as my-codex-chat",
		"--json",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("CLI args %q missing %q", joined, want)
		}
	}

	// Missing session ID for chatgpt-codex must fail closed without invoking CLI.
	gotArgs = nil
	resBad := AddOpenChat(context.Background(), r, AddChatRequest{
		SessionID: "",
		Harness:   "chatgpt-codex",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "my-codex-chat",
	})
	if resBad.OK || len(gotArgs) != 0 {
		t.Fatalf("expected fail-closed on missing sessionID, got res=%+v args=%v", resBad, gotArgs)
	}
}

func TestChatGPTAddChatHalfWrittenLastLineSkipped(t *testing.T) {
	t.Run("truncated_last_line_without_newline_skipped", func(t *testing.T) {
		a4sxDir := t.TempDir()
		claudeDir := t.TempDir()
		codexHome := t.TempDir()
		t.Setenv("CODEX_HOME", codexHome)
		t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

		// Two valid lines followed by a half-written final line without trailing newline.
		content := `{"id":"thr_old","thread_name":"Older Chat","updated_at":"2026-12-25T06:00:00Z"}` + "\n" +
			`{"id":"thr_new","thread_name":"Newer Chat","updated_at":"2026-12-25T08:00:00Z"}` + "\n" +
			`{"id":"thr_half","thread_name":"Still Writ`
		if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
		if view.Notice != "" {
			t.Fatalf("expected empty Notice on half-written last line, got %q", view.Notice)
		}
		if len(view.Chats) != 2 {
			t.Fatalf("expected 2 valid chats, got %d: %+v", len(view.Chats), view.Chats)
		}
		if view.Chats[0].SessionID != "thr_new" || view.Chats[1].SessionID != "thr_old" {
			t.Fatalf("unexpected order: %+v", view.Chats)
		}
	})

	t.Run("corrupt_middle_line_still_fails_closed", func(t *testing.T) {
		a4sxDir := t.TempDir()
		claudeDir := t.TempDir()
		codexHome := t.TempDir()
		t.Setenv("CODEX_HOME", codexHome)
		t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

		content := `{"id":"thr_first","thread_name":"First","updated_at":"2026-12-25T06:00:00Z"}` + "\n" +
			`{"id":"thr_broken","thread_na` + "\n" +
			`{"id":"thr_last","thread_name":"Last","updated_at":"2026-12-25T08:00:00Z"}` + "\n"
		if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
		if len(view.Chats) != 0 {
			t.Fatalf("corrupt middle line must return 0 chats, got %+v", view.Chats)
		}
		if view.Notice != TextCodexSessionIndexUnknownFormat {
			t.Fatalf("Notice = %q, want %q", view.Notice, TextCodexSessionIndexUnknownFormat)
		}
	})
}

func TestChatGPTAddChatBrokenLastLineWithNewlineFailsClosed(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	// Broken JSON on final line WITH trailing newline -> complete line is corrupt -> fail closed!
	content := `{"id":"thr_ok","thread_name":"Valid Chat","updated_at":"2026-12-25T06:00:00Z"}` + "\n" +
		`{"id":"thr_broken","thread_name":"Broken` + "\n"
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(view.Chats) != 0 {
		t.Fatalf("broken last line WITH trailing newline must return 0 chats, got %+v", view.Chats)
	}
	if view.Notice != TextCodexSessionIndexUnknownFormat {
		t.Fatalf("Notice = %q, want %q", view.Notice, TextCodexSessionIndexUnknownFormat)
	}
}

func TestChatGPTAddChatCapsAt50Newest(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	var b strings.Builder
	for i := 1; i <= 65; i++ {
		min := i / 60
		sec := i % 60
		ts := "2026-12-01T00:" + twoDigits(min) + ":" + twoDigits(sec) + "Z"
		id := "thr_" + twoDigits(i)
		b.WriteString(`{"id":"` + id + `","thread_name":"Chat ` + twoDigits(i) + `","updated_at":"` + ts + `"}` + "\n")
	}
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if view.Notice != "" {
		t.Fatalf("unexpected Notice: %q", view.Notice)
	}
	if len(view.Chats) != 50 {
		t.Fatalf("got %d chats, want cap of 50", len(view.Chats))
	}
	if view.Chats[0].SessionID != "thr_65" || view.Chats[49].SessionID != "thr_16" {
		t.Fatalf("got range [%s .. %s], want [thr_65 .. thr_16]", view.Chats[0].SessionID, view.Chats[49].SessionID)
	}
}

func twoDigits(n int) string {
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}

func TestChatGPTAddChatOver4MiBTailRead(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	// Build a >4 MiB session_index.jsonl with padding lines first, then 2 newest chats at the tail.
	pad := strings.Repeat("p", 900)
	var b strings.Builder
	for i := 0; b.Len() < (4<<20)+100*1024; i++ {
		b.WriteString(`{"id":"thr_old_`)
		b.WriteString(twoDigits((i/100)%100) + twoDigits(i%100))
		b.WriteString(`","thread_name":"` + pad + `","updated_at":"2026-12-01T00:00:00Z"}` + "\n")
	}
	b.WriteString(`{"id":"thr_tail_prev","thread_name":"Tail Prev","updated_at":"2026-12-25T08:00:00Z"}` + "\n")
	b.WriteString(`{"id":"thr_tail_newest","thread_name":"Tail Newest","updated_at":"2026-12-25T09:00:00Z"}` + "\n")
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if view.Notice != "" {
		t.Fatalf("expected empty Notice on >4 MiB tail read, got %q", view.Notice)
	}
	if len(view.Chats) == 0 || len(view.Chats) > 50 {
		t.Fatalf("expected 1..50 chats from tail read, got %d", len(view.Chats))
	}
	if view.Chats[0].SessionID != "thr_tail_newest" || view.Chats[1].SessionID != "thr_tail_prev" {
		t.Fatalf("top 2 = (%s, %s), want (thr_tail_newest, thr_tail_prev)", view.Chats[0].SessionID, view.Chats[1].SessionID)
	}
}

// TestChatGPTAddChatPropagatesMCPConfigInstalled verifies that AddOpenChat surfaces
// mcp_config_installed from `a4sx cell attach --json` so the UI can remind the user
// to set up the ChatGPT plugin if they added a chat before installing the plugin.
func TestChatGPTAddChatPropagatesMCPConfigInstalled(t *testing.T) {
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")
	for _, tc := range []struct {
		name    string
		payload string
		wantNil bool
		wantVal bool
	}{
		{
			name:    "not_installed",
			payload: `{"ok":true,"state":"attached","cell":"cg-fresh","harness":"codex","mcp_config_installed":false}`,
			wantVal: false,
		},
		{
			name:    "installed",
			payload: `{"ok":true,"state":"attached","cell":"cg-ready","harness":"chatgpt","mcp_config_installed":true}`,
			wantVal: true,
		},
		{
			name:    "omitted",
			payload: `{"ok":true,"state":"attached","cell":"cg-old","harness":"chatgpt"}`,
			wantNil: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &ActionRunner{
				CLI: Amdx{Bin: "a4sx"},
				RunCmd: func(_ context.Context, _ []string) (CommandOutput, error) {
					return CommandOutput{Stdout: []byte(tc.payload)}, nil
				},
			}
			res := AddOpenChat(context.Background(), r, AddChatRequest{
				SessionID: "0195a8f2-3c4d-7e12-89ab-cdef01234567",
				Harness:   "chatgpt-codex",
				MeshID:    "msh_1234567890abcdef",
				CellName:  "cg-fresh",
			})
			if !res.OK || !res.Added || res.NoteCode != AddChatNotePullInbox {
				t.Fatalf("AddOpenChat(%s) unexpected result: %+v", tc.name, res)
			}
			if tc.wantNil {
				if res.MCPConfigInstalled != nil {
					t.Fatalf("expected MCPConfigInstalled=nil, got %v", *res.MCPConfigInstalled)
				}
				return
			}
			if res.MCPConfigInstalled == nil || *res.MCPConfigInstalled != tc.wantVal {
				t.Fatalf("MCPConfigInstalled = %v, want %v", res.MCPConfigInstalled, tc.wantVal)
			}
		})
	}
}
