package status

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBenchE5AddChatDiscovery measures "+ Add a chat" discovery (DiscoverOpenChatsInDirs and SessionsInDirs)
// on a realistic 50-session fixture (20 Claude + 20 Antigravity + 10 Codex) with zero external network.
// Set E5_ADDCHAT_BENCH=1 to execute.
func TestBenchE5AddChatDiscovery(t *testing.T) {
	if os.Getenv("E5_ADDCHAT_BENCH") != "1" {
		t.Skip("set E5_ADDCHAT_BENCH=1 to run E5 Add-a-chat discovery benchmark")
	}
	runs := 9
	if raw := strings.TrimSpace(os.Getenv("E5_ADDCHAT_RUNS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 3 {
			runs = n
		}
	}

	root := t.TempDir()
	a4sxDir := filepath.Join(root, "a4sx")
	attachDir := filepath.Join(a4sxDir, "attach")
	claudeDir := filepath.Join(root, "claude", "sessions")
	agyBrainDir := filepath.Join(root, "agy", "brain")
	codexHome := filepath.Join(root, "codex")
	for _, d := range []string{attachDir, claudeDir, agyBrainDir, codexHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Enable Codex/ChatGPT discovery in isolated CODEX_HOME.
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("A4SX_ENABLE_CHATGPT_ADDCHAT", "1")

	now := time.Now().UTC()
	pid := os.Getpid()

	// 1. 20 Claude sessions (PID=current process so liveness checks succeed realistically)
	regs := make([]map[string]any, 0, 20)
	for i := 0; i < 20; i++ {
		sid := fmt.Sprintf("11111111-1111-4111-8111-%012d", i+1)
		cwd := filepath.Join(root, "workspaces", fmt.Sprintf("proj-%02d", i+1))
		_ = os.MkdirAll(cwd, 0o700)
		sessPath := filepath.Join(claudeDir, fmt.Sprintf("%d.json", pid+i*100000))
		if i < 5 {
			// 5 live Claude sessions using current PID-like record in regs.json
			regs = append(regs, map[string]any{
				"host_pid":   pid,
				"session_id": sid,
				"seq":        i + 1,
				"cwd":        cwd,
				"at":         now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339),
				"harness":    "claude-code",
			})
		}
		payload, _ := json.Marshal(map[string]any{
			"pid":       pid,
			"sessionId": sid,
			"cwd":       cwd,
			"startedAt": now.Add(-time.Duration(i) * time.Minute).UnixMilli(),
			"name":      fmt.Sprintf("Claude Session %02d", i+1),
		})
		if err := os.WriteFile(sessPath, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	regsBytes, _ := json.Marshal(map[string]any{"regs": regs})
	if err := os.WriteFile(filepath.Join(attachDir, "regs.json"), regsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	bindsBytes, _ := json.Marshal(map[string]any{
		"v": 1,
		"sessions": map[string]any{
			"11111111-1111-4111-8111-000000000001": map[string]any{"cell": "cell-1", "mesh_name": "BenchMesh", "seq": 1},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. 20 Antigravity brain directories with realistic transcript.jsonl + task.md
	transcriptLine := strings.Repeat(`{"role":"assistant","content":"Benchmark transcript entry with realistic metadata and workspace details."}`+"\n", 180)
	for i := 0; i < 20; i++ {
		convID := fmt.Sprintf("22222222-2222-4222-8222-%012d", i+1)
		convDir := filepath.Join(agyBrainDir, convID)
		logDir := filepath.Join(convDir, ".system_generated", "logs")
		if err := os.MkdirAll(logDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(logDir, "transcript.jsonl"), []byte(transcriptLine), 0o600); err != nil {
			t.Fatal(err)
		}
		taskContent := fmt.Sprintf("# Antigravity Task %02d\n\nWorking on project %02d\n", i+1, i+1)
		if err := os.WriteFile(filepath.Join(convDir, "task.md"), []byte(taskContent), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 3. 10 Codex sessions in session_index.jsonl
	var codexLines strings.Builder
	for i := 0; i < 10; i++ {
		line, _ := json.Marshal(map[string]any{
			"id":          fmt.Sprintf("33333333-3333-4333-8333-%012d", i+1),
			"thread_name": fmt.Sprintf("Codex Thread %02d", i+1),
			"updated_at":  now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339),
		})
		codexLines.Write(line)
		codexLines.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(codexLines.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	measure := func(fn func() int) (coldMs float64, warmMedMs float64, warmP95Ms float64, count int) {
		t0 := time.Now()
		count = fn()
		coldMs = float64(time.Since(t0).Microseconds()) / 1000.0
		warm := make([]float64, 0, runs)
		for i := 0; i < runs; i++ {
			ts := time.Now()
			count = fn()
			warm = append(warm, float64(time.Since(ts).Microseconds())/1000.0)
		}
		sort.Float64s(warm)
		warmMedMs = warm[len(warm)/2]
		p95Idx := int(float64(len(warm)-1) * 0.95)
		warmP95Ms = warm[p95Idx]
		return
	}

	dcCold, dcMed, dcP95, chatCount := measure(func() int {
		v := DiscoverOpenChatsInDirs(a4sxDir, claudeDir, agyBrainDir)
		return len(v.Chats)
	})
	sCold, sMed, sP95, sessCount := measure(func() int {
		s := SessionsInDirs(a4sxDir, claudeDir, agyBrainDir)
		return len(s)
	})

	out := map[string]any{
		"discover_open_chats": map[string]any{
			"cold_ms":        dcCold,
			"warm_median_ms": dcMed,
			"warm_p95_ms":    dcP95,
			"count":          chatCount,
		},
		"sessions_in_dirs": map[string]any{
			"cold_ms":        sCold,
			"warm_median_ms": sMed,
			"warm_p95_ms":    sP95,
			"count":          sessCount,
		},
	}
	b, _ := json.Marshal(out)
	fmt.Printf("E5_ADDCHAT_JSON:%s\n", string(b))
}
