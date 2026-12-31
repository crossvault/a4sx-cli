package status

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestChatGPTOneChatOneCellDiscoveryAttachAndRemoveE2E proves the desktop app / status layer
// for Package A2 in a throwaway profile (A4SX_CHATGPT_ADD_CHAT=1, isolated CODEX_HOME + a4sxDir):
//   - Discover Chat 1, Chat 2, Chat 3 from session_index.jsonl
//   - Attach Chat 1 via AttachSessionToMesh (--conversation thread-1, never leaking local title) -> bindings.json["thread-1"]
//   - Add Chat 2 alongside Chat 1 + old-kind codex-ins_oldcg01 -> both bound chats excluded from picker, Chat 3 remains
//   - Remove Chat 1 from bindings.json -> Chat 1 reappears in picker while Chat 2 stays bound
func TestChatGPTOneChatOneCellDiscoveryAttachAndRemoveE2E(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	codexHome := t.TempDir()
	attachDir := filepath.Join(a4sxDir, "attach")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	const meshID = "msh_0123456789abcdef0123456789abcdef"

	jsonl := strings.Join([]string{
		`{"id":"thread-1","thread_name":"Private Chat One Title","updated_at":"2026-12-25T09:00:00Z"}`,
		`{"id":"thread-2","thread_name":"Private Chat Two Title","updated_at":"2026-12-25T09:05:00Z"}`,
		`{"id":"thread-3","thread_name":"Private Chat Three Title","updated_at":"2026-12-25T09:10:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(jsonl), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed an existing old-kind codex-ins_oldcg01 cell (simulating devlaptop-chatgpt).
	sessions := map[string]any{
		"codex-ins_oldcg01": map[string]any{
			"cell":        "devlaptop-chatgpt",
			"instance_id": "ins_oldcg01",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	}
	writeBindings := func() {
		t.Helper()
		b, err := json.Marshal(map[string]any{"v": 1, "sessions": sessions})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeBindings()

	// 1. Discover all 3 unbound chats alongside old-kind binding.
	v0 := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if v0.Notice != "" {
		t.Fatalf("unexpected Notice: %q", v0.Notice)
	}
	if len(v0.Chats) != 3 {
		t.Fatalf("initial DiscoverOpenChatsInDir got %d chats, want 3: %+v", len(v0.Chats), v0.Chats)
	}
	if v0.Chats[0].SessionID != "thread-3" || v0.Chats[1].SessionID != "thread-2" || v0.Chats[2].SessionID != "thread-1" {
		t.Fatalf("initial order = [%s, %s, %s], want [thread-3, thread-2, thread-1]",
			v0.Chats[0].SessionID, v0.Chats[1].SessionID, v0.Chats[2].SessionID)
	}

	// Wire ActionRunner to capture exact CLI args and write bindings.json["<conv>"].
	var calls [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "a4sx"},
		RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
			if len(args) == 1 && args[0] == "--version" {
				return CommandOutput{Stdout: []byte("a4sx 1.0.6\n")}, nil
			}
			cp := append([]string(nil), args...)
			calls = append(calls, cp)
			var conv, cell string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--conversation" {
					conv = args[i+1]
				}
				if args[i] == "--as" {
					cell = args[i+1]
				}
			}
			if conv != "" {
				sessions[conv] = map[string]any{
					"cell":        cell,
					"instance_id": "ins_" + strings.ReplaceAll(conv, "-", ""),
					"harness":     "codex",
					"proxy_kind":  "mcp-attach",
				}
				writeBindings()
			}
			return CommandOutput{Stdout: []byte(`{"v":1,"state":"attached","cell":"` + cell + `","session_id":"` + conv + `","mesh_id":"` + meshID + `","harness":"codex","proxy_kind":"mcp-attach","proxy":"running","say":["Attached"]}`)}, nil
		},
	}

	// 2. Attach Chat 1 (thread-1) -> passes --conversation thread-1, never leaks local title.
	res1 := runner.AttachSessionToMesh(context.Background(), "", "thread-1", v0.Chats[2].Harness, meshID, "cg-chat-1")
	if !res1.OK {
		t.Fatalf("AttachSessionToMesh(thread-1) failed: %+v", res1)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 attach call, got %d: %#v", len(calls), calls)
	}
	joined1 := strings.Join(calls[0], " ")
	if !strings.Contains(joined1, "--conversation thread-1") {
		t.Fatalf("attach Chat 1 args missing --conversation thread-1: %q", joined1)
	}
	if strings.Contains(joined1, "Private Chat One Title") {
		t.Fatalf("attach Chat 1 args leaked local title: %q", joined1)
	}

	// After attaching Chat 1, DiscoverOpenChatsInDir excludes thread-1.
	v1 := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(v1.Chats) != 2 || v1.Chats[0].SessionID != "thread-3" || v1.Chats[1].SessionID != "thread-2" {
		t.Fatalf("after attach thread-1, DiscoverOpenChatsInDir = %+v, want [thread-3, thread-2]", v1.Chats)
	}

	// 3. Attach Chat 2 (thread-2) alongside Chat 1 + old-kind cell.
	res2 := runner.AttachSessionToMesh(context.Background(), "", "thread-2", v1.Chats[1].Harness, meshID, "cg-chat-2")
	if !res2.OK {
		t.Fatalf("AttachSessionToMesh(thread-2) failed: %+v", res2)
	}
	joined2 := strings.Join(calls[1], " ")
	if !strings.Contains(joined2, "--conversation thread-2") {
		t.Fatalf("attach Chat 2 args missing --conversation thread-2: %q", joined2)
	}

	// After attaching Chat 2, only unbound Chat 3 remains in picker.
	v2 := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(v2.Chats) != 1 || v2.Chats[0].SessionID != "thread-3" {
		t.Fatalf("after attach thread-2, DiscoverOpenChatsInDir = %+v, want [thread-3]", v2.Chats)
	}

	// 4. Remove Chat 1 from bindings.json -> Chat 1 reappears, Chat 2 remains excluded, old-kind intact.
	delete(sessions, "thread-1")
	writeBindings()
	v3 := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	if len(v3.Chats) != 2 || v3.Chats[0].SessionID != "thread-3" || v3.Chats[1].SessionID != "thread-1" {
		t.Fatalf("after remove thread-1, DiscoverOpenChatsInDir = %+v, want [thread-3, thread-1]", v3.Chats)
	}
	if _, ok := sessions["codex-ins_oldcg01"]; !ok {
		t.Fatalf("old-kind codex-ins_oldcg01 binding unexpectedly lost")
	}
}
