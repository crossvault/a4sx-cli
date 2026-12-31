package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const codexPortableBinaryWin = `D:\work\winpc-agy\apps\codex\codex-x86_64-pc-windows-msvc.exe`

// TestCodexStdioHelperProcess acts as a fake stdio app-server when CODEX_STDIO_HELPER_MODE is set.
func TestCodexStdioHelperProcess(t *testing.T) {
	mode := os.Getenv("CODEX_STDIO_HELPER_MODE")
	if mode == "" {
		return
	}
	runCodexStdioHelper(mode)
}

func runCodexStdioHelper(mode string) {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	writeLine := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(os.Stdout, "%s\n", b)
	}

	switch mode {
	case "bad-json":
		_, _ = fmt.Fprintln(os.Stdout, "not-json-at-all")
		time.Sleep(5 * time.Second)
	case "wrong-id":
		if sc.Scan() {
			writeLine(map[string]any{"id": 999, "result": map[string]any{}})
		}
	case "error-init":
		if sc.Scan() {
			writeLine(map[string]any{"id": 1, "error": map[string]any{"code": -32000, "message": "unsupported client"}})
		}
	case "hang-init":
		time.Sleep(10 * time.Second)
	case "flood-and-hang":
		// Initialize normally, start a thread, then emit >64 lines without waiting for client reads.
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				writeLine(map[string]any{"id": id, "result": map[string]any{"userAgent": "helper/0.1"}})
			case "initialized":
			case "thread/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"thread": map[string]any{"id": "thr-flood-1"}}})
				for i := 0; i < 200; i++ {
					writeLine(map[string]any{"method": "test/flood", "params": map[string]any{"seq": i}})
				}
				// Wait for stdin EOF cleanly.
				for sc.Scan() {
				}
				os.Exit(0)
			}
		}
	case "init-early-notif":
		if sc.Scan() {
			var req map[string]any
			_ = json.Unmarshal(sc.Bytes(), &req)
			id := req["id"]
			writeLine(map[string]any{"method": "session/configured", "params": map[string]any{"ready": true}})
			writeLine(map[string]any{"method": "test/banner", "params": map[string]any{"msg": "hi"}})
			writeLine(map[string]any{"id": id, "error": nil, "result": map[string]any{"userAgent": "helper/0.1"}})
		}
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			if method == "thread/start" {
				writeLine(map[string]any{"id": id, "error": nil, "result": map[string]any{"thread": map[string]any{"id": "thr-null-err-1"}}})
			}
		}
	case "stale-turn-completed":
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				writeLine(map[string]any{"id": id, "result": map[string]any{"userAgent": "helper/0.1"}})
			case "initialized":
			case "thread/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"thread": map[string]any{"id": "thr-stale-1"}}})
			case "turn/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"turn": map[string]any{"id": "turn-new", "status": "inProgress"}}})
				writeLine(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{
						"turn": map[string]any{"id": "turn-old", "status": "completed", "text": "STALE_WRONG_TEXT"},
					},
				})
				writeLine(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{
						"turn": map[string]any{"id": "turn-new", "status": "completed", "text": "FRESH_RIGHT_TEXT"},
					},
				})
			}
		}
	case "eof-no-newline":
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				writeLine(map[string]any{"id": id, "result": map[string]any{"userAgent": "helper/0.1"}})
			case "initialized":
			case "thread/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"thread": map[string]any{"id": "thr-eof-1"}}})
			case "turn/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"turn": map[string]any{"id": "turn-eof", "status": "inProgress"}}})
				// Write final turn/completed WITHOUT a trailing newline and exit immediately.
				b, _ := json.Marshal(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{
						"turn": map[string]any{"id": "turn-eof", "status": "completed", "text": "FINAL_NO_NEWLINE"},
					},
				})
				_, _ = os.Stdout.Write(b)
				os.Exit(0)
			}
		}
	case "capture-resume":
		logFile := os.Getenv("CODEX_STDIO_HELPER_LOG")
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				writeLine(map[string]any{"id": id, "result": map[string]any{"userAgent": "helper/0.1"}})
			case "initialized":
			case "thread/resume":
				if logFile != "" {
					_ = os.WriteFile(logFile, sc.Bytes(), 0o600)
				}
				writeLine(map[string]any{"id": id, "result": map[string]any{"thread": map[string]any{"id": "thr-resumed-1"}}})
			}
		}
	case "approval":
		logFile := os.Getenv("CODEX_STDIO_HELPER_LOG")
		for sc.Scan() {
			var req map[string]any
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				// Intentionally omit "jsonrpc":"2.0" to match real codex-cli 0.180.0.
				writeLine(map[string]any{"id": id, "result": map[string]any{"userAgent": "helper/0.1"}})
			case "initialized":
			case "thread/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"thread": map[string]any{"id": "thr-approval-test-1"}}})
			case "turn/start":
				writeLine(map[string]any{"id": id, "result": map[string]any{"turn": map[string]any{"id": "turn-1", "status": "inProgress"}}})
				writeLine(map[string]any{
					"id":     77,
					"method": "item/commandExecution/requestApproval",
					"params": map[string]any{"command": "echo danger"},
				})
			default:
				if id != nil && method == "" {
					if logFile != "" {
						_ = os.WriteFile(logFile, sc.Bytes(), 0o600)
					}
					writeLine(map[string]any{
						"method": "turn/completed",
						"params": map[string]any{
							"turn": map[string]any{
								"id":     "turn-1",
								"status": "completed",
								"text":   "AFTER_APPROVAL_REPLY",
							},
						},
					})
				}
			}
		}
	}
	os.Exit(0)
}

func TestCodexStdioThreadResumePassesPolicyAndSandbox(t *testing.T) {
	home := t.TempDir()
	logFile := filepath.Join(home, "resume-req.json")
	sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:         os.Args[0],
		CodexHome:      home,
		ThreadID:       "thr-existing-1",
		ApprovalPolicy: "on-request",
		Sandbox:        "read-only",
		InitTimeout:    5 * time.Second,
		StopTimeout:    2 * time.Second,
		Env: []string{
			"CODEX_STDIO_HELPER_MODE=capture-resume",
			"CODEX_STDIO_HELPER_LOG=" + logFile,
		},
		testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio resume failed: %v", err)
	}
	defer sess.Close()
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read resume request log: %v", err)
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("unmarshal resume request: %v", err)
	}
	params := cxMap(req["params"])
	if got := params["approvalPolicy"]; got != "on-request" {
		t.Fatalf("thread/resume approvalPolicy=%v, want on-request", got)
	}
	if got := params["sandbox"]; got != "read-only" {
		t.Fatalf("thread/resume sandbox=%v, want read-only", got)
	}
}

func TestCodexStdioBadInitializeReturnsOneSentenceNoHang(t *testing.T) {
	modes := []string{"bad-json", "wrong-id", "error-init", "hang-init"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			home := t.TempDir()
			start := time.Now()
			sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
				Binary:      os.Args[0],
				CodexHome:   home,
				InitTimeout: 400 * time.Millisecond,
				StopTimeout: 500 * time.Millisecond,
				Env:         []string{"CODEX_STDIO_HELPER_MODE=" + mode},
				testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
				skipVersion: true,
			})
			elapsed := time.Since(start)
			if err == nil {
				_ = sess.Close()
				t.Fatalf("expected error for mode %s, got nil", mode)
			}
			msg := err.Error()
			if strings.ContainsAny(msg, "\r\n") {
				t.Fatalf("expected single-sentence error without newlines, got %q", msg)
			}
			if !strings.HasSuffix(msg, ".") {
				t.Fatalf("expected sentence ending with period, got %q", msg)
			}
			if elapsed > 3*time.Second {
				t.Fatalf("unexpected hang for mode %s: took %s", mode, elapsed)
			}
			t.Logf("mode=%s elapsed=%s err=%q", mode, elapsed, msg)
		})
	}
}

func TestCodexStdioApprovalStrictlyFailClosed(t *testing.T) {
	t.Run("nil_handler_refuses", func(t *testing.T) {
		home := t.TempDir()
		logFile := filepath.Join(home, "approval-reply.json")
		sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
			Binary:      os.Args[0],
			CodexHome:   home,
			InitTimeout: 5 * time.Second,
			TurnTimeout: 5 * time.Second,
			StopTimeout: 2 * time.Second,
			Env: []string{
				"CODEX_STDIO_HELPER_MODE=approval",
				"CODEX_STDIO_HELPER_LOG=" + logFile,
			},
			testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartCodexStdio failed: %v", err)
		}
		defer sess.Close()

		res, err := sess.SendTurn(context.Background(), "run something")
		if err != nil {
			t.Fatalf("SendTurn failed: %v", err)
		}
		if res.ApprovalsSeen != 1 {
			t.Fatalf("expected 1 approval request seen, got %d", res.ApprovalsSeen)
		}
		b, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("expected approval reply to be logged: %v", err)
		}
		var reply map[string]any
		if err := json.Unmarshal(b, &reply); err != nil {
			t.Fatalf("invalid reply JSON %q: %v", string(b), err)
		}
		if _, hasErr := reply["error"]; !hasErr {
			t.Fatalf("expected fail-closed JSON-RPC error reply, got %s", string(b))
		}
		if _, hasResult := reply["result"]; hasResult {
			t.Fatalf("approval must NOT be quietly allowed with a result: %s", string(b))
		}
	})

	t.Run("callback_invoked", func(t *testing.T) {
		home := t.TempDir()
		logFile := filepath.Join(home, "approval-reply.json")
		var gotMethod string
		sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
			Binary:      os.Args[0],
			CodexHome:   home,
			InitTimeout: 5 * time.Second,
			TurnTimeout: 5 * time.Second,
			StopTimeout: 2 * time.Second,
			Env: []string{
				"CODEX_STDIO_HELPER_MODE=approval",
				"CODEX_STDIO_HELPER_LOG=" + logFile,
			},
			OnApproval: func(method string, params map[string]any) (any, map[string]any) {
				gotMethod = method
				return map[string]any{"decision": "decline"}, nil
			},
			testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartCodexStdio failed: %v", err)
		}
		defer sess.Close()

		res, err := sess.SendTurn(context.Background(), "run something")
		if err != nil {
			t.Fatalf("SendTurn failed: %v", err)
		}
		if gotMethod != "item/commandExecution/requestApproval" {
			t.Fatalf("expected approval callback method, got %q", gotMethod)
		}
		if res.ApprovalsSeen != 1 {
			t.Fatalf("expected 1 approval seen, got %d", res.ApprovalsSeen)
		}
		b, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read logFile: %v", err)
		}
		if !strings.Contains(string(b), `"decline"`) {
			t.Fatalf("expected explicit decline decision, got %s", string(b))
		}
	})
}

func startMockResponsesSSE(t *testing.T, replies []string) (*httptest.Server, *int, *[]string) {
	t.Helper()
	var mu sync.Mutex
	calls := 0
	var bodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		idx := calls
		calls++
		bodies = append(bodies, string(raw))
		mu.Unlock()

		text := "PONG_DEFAULT"
		if idx < len(replies) {
			text = replies[idx]
		}
		respID := fmt.Sprintf("resp_mock_%d", idx+1)
		itemID := fmt.Sprintf("msg_mock_%d", idx+1)

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)

		writeSSE := func(event string, data map[string]any) {
			b, _ := json.Marshal(data)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
			if flusher != nil {
				flusher.Flush()
			}
		}

		writeSSE("response.created", map[string]any{
			"type":     "response.created",
			"response": map[string]any{"id": respID, "object": "response", "status": "in_progress", "output": []any{}},
		})
		writeSSE("response.in_progress", map[string]any{
			"type":     "response.in_progress",
			"response": map[string]any{"id": respID, "object": "response", "status": "in_progress", "output": []any{}},
		})
		writeSSE("response.output_item.added", map[string]any{
			"type":         "response.output_item.added",
			"output_index": 0,
			"item":         map[string]any{"id": itemID, "type": "message", "role": "assistant", "status": "in_progress", "content": []any{}},
		})
		writeSSE("response.content_part.added", map[string]any{
			"type":          "response.content_part.added",
			"item_id":       itemID,
			"output_index":  0,
			"content_index": 0,
			"part":          map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
		})
		writeSSE("response.output_text.delta", map[string]any{
			"type":          "response.output_text.delta",
			"item_id":       itemID,
			"output_index":  0,
			"content_index": 0,
			"delta":         text,
		})
		writeSSE("response.output_text.done", map[string]any{
			"type":          "response.output_text.done",
			"item_id":       itemID,
			"output_index":  0,
			"content_index": 0,
			"text":          text,
		})
		writeSSE("response.content_part.done", map[string]any{
			"type":          "response.content_part.done",
			"item_id":       itemID,
			"output_index":  0,
			"content_index": 0,
			"part":          map[string]any{"type": "output_text", "text": text, "annotations": []any{}},
		})
		writeSSE("response.output_item.done", map[string]any{
			"type":         "response.output_item.done",
			"output_index": 0,
			"item": map[string]any{
				"id":      itemID,
				"type":    "message",
				"role":    "assistant",
				"status":  "completed",
				"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
			},
		})
		writeSSE("response.completed", map[string]any{
			"type": "response.completed",
			"response": map[string]any{
				"id":     respID,
				"object": "response",
				"status": "completed",
				"output": []any{map[string]any{
					"id":      itemID,
					"type":    "message",
					"role":    "assistant",
					"status":  "completed",
					"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
				}},
				"usage": map[string]any{"input_tokens": 5, "output_tokens": 5, "total_tokens": 10},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &bodies
}

func TestCodexStdioEndToEndResume(t *testing.T) {
	if _, err := os.Stat(codexPortableBinaryWin); err != nil {
		t.Skipf("portable codex binary not present at %s: %v", codexPortableBinaryWin, err)
	}

	srv, calls, bodies := startMockResponsesSSE(t, []string{"PONG_TURN_1", "PONG_TURN_2"})
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex_home")
	logDir := filepath.Join(root, "logs")
	workDir := filepath.Join(root, "workspace")
	for _, d := range []string{codexHome, logDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cfgToml := fmt.Sprintf(`model = "mock-model"
model_provider = "mock"
approval_policy = "on-request"
sandbox_mode = "read-only"

[model_providers.mock]
name = "Mock Local"
base_url = "%s/v1"
wire_api = "responses"
requires_openai_auth = false
`, srv.URL)
	if err := os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte(cfgToml), 0o600); err != nil {
		t.Fatal(err)
	}

	// Session 1: start, verify version, send Turn 1, clean stop.
	var stderr1 strings.Builder
	sess1, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:         codexPortableBinaryWin,
		CodexHome:      codexHome,
		LogDir:         logDir,
		Cwd:            workDir,
		Model:          "mock-model",
		ModelProvider:  "mock",
		ApprovalPolicy: "on-request",
		Sandbox:        "read-only",
		InitTimeout:    15 * time.Second,
		TurnTimeout:    30 * time.Second,
		StopTimeout:    5 * time.Second,
		Stderr:         &stderr1,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio session 1 failed: %v (stderr=%q)", err, stderr1.String())
	}
	if !strings.Contains(sess1.Version(), "codex-cli") {
		t.Fatalf("unexpected codex version: %q", sess1.Version())
	}
	tid := sess1.ThreadID()
	if tid == "" {
		t.Fatal("session 1 returned empty thread ID")
	}
	pid1 := sess1.PID()

	var deltas1 strings.Builder
	sess1.cfg.OnDelta = func(d string) { deltas1.WriteString(d) }
	res1, err := sess1.SendTurn(context.Background(), "hello turn one")
	if err != nil {
		_ = sess1.Close()
		t.Fatalf("Turn 1 failed: %v", err)
	}
	if res1.Text != "PONG_TURN_1" {
		_ = sess1.Close()
		t.Fatalf("Turn 1 answer = %q, want PONG_TURN_1", res1.Text)
	}
	if err := sess1.Close(); err != nil {
		t.Fatalf("session 1 Close failed: %v", err)
	}
	t.Logf("session 1 ok: version=%q pid=%d thread=%s turn1=%q deltas=%q", sess1.Version(), pid1, tid, res1.Text, deltas1.String())

	// Session 2: restart in a fresh process/Job Object and resume the SAME thread ID.
	sess2, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:         codexPortableBinaryWin,
		CodexHome:      codexHome,
		LogDir:         logDir,
		Cwd:            workDir,
		ThreadID:       tid,
		ApprovalPolicy: "on-request",
		Sandbox:        "read-only",
		InitTimeout:    15 * time.Second,
		TurnTimeout:    30 * time.Second,
		StopTimeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio session 2 (resume %s) failed: %v", tid, err)
	}
	defer sess2.Close()

	if sess2.ThreadID() != tid {
		t.Fatalf("resumed thread ID = %q, want %q", sess2.ThreadID(), tid)
	}
	res2, err := sess2.SendTurn(context.Background(), "hello turn two")
	if err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}
	if res2.Text != "PONG_TURN_2" {
		t.Fatalf("Turn 2 answer = %q, want PONG_TURN_2", res2.Text)
	}
	if err := sess2.Close(); err != nil {
		t.Fatalf("session 2 Close failed: %v", err)
	}
	if *calls != 2 {
		t.Fatalf("mock received %d requests, want 2", *calls)
	}
	if !strings.Contains((*bodies)[1], "hello turn one") || !strings.Contains((*bodies)[1], "hello turn two") {
		t.Logf("turn 2 body len=%d (check rollout history)", len((*bodies)[1]))
	}
	t.Logf("session 2 ok: pid=%d resumed_thread=%s turn2=%q mock_calls=%d", sess2.PID(), sess2.ThreadID(), res2.Text, *calls)
}

func TestCodexStdioCloseDoesNotDeadlockOnFullReadCh(t *testing.T) {
	home := t.TempDir()
	sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:      os.Args[0],
		CodexHome:   home,
		InitTimeout: 5 * time.Second,
		StopTimeout: 2 * time.Second,
		Env:         []string{"CODEX_STDIO_HELPER_MODE=flood-and-hang"},
		testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio failed: %v", err)
	}
	// Give readLoop time to fill the cap-64 readCh buffer completely.
	time.Sleep(250 * time.Millisecond)

	done := make(chan error, 1)
	go func() { done <- sess.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close deadlocked waiting on readLoop with full readCh buffer")
	}
}

func TestCodexStdioInitSkipsEarlyNotificationsAndNullError(t *testing.T) {
	home := t.TempDir()
	var seen []string
	sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:      os.Args[0],
		CodexHome:   home,
		InitTimeout: 5 * time.Second,
		StopTimeout: 2 * time.Second,
		Env:         []string{"CODEX_STDIO_HELPER_MODE=init-early-notif"},
		OnNotification: func(method string, params map[string]any) {
			seen = append(seen, method)
		},
		testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio failed with early notifications and error:null: %v", err)
	}
	defer sess.Close()

	if sess.ThreadID() != "thr-null-err-1" {
		t.Fatalf("ThreadID = %q, want thr-null-err-1", sess.ThreadID())
	}
	if len(seen) < 2 {
		t.Fatalf("expected >=2 early notifications delivered, got %v", seen)
	}
}

func TestCodexStdioNullErrorInCallNotRefusal(t *testing.T) {
	// Verified jointly by init-early-notif where thread/start returns "error": null;
	// add an explicit direct check via call() with a synthetic readCh line.
	core := &StdioCore{
		label:  "Codex app-server",
		stdin:  nopWriteCloser{},
		readCh: make(chan StdioLine, 2),
		errorFn: func(errObj map[string]any) error {
			return &RefusedErr{Kind: CodexKind(errObj["message"])}
		},
	}
	s := &CodexStdioSession{
		cfg:  CodexStdioConfig{InitTimeout: time.Second},
		core: core,
	}
	core.readCh <- StdioLine{
		Msg: map[string]any{
			"id":     float64(1),
			"error":  nil,
			"result": map[string]any{"ok": true},
		},
	}
	res, _, err := s.call(context.Background(), time.Second, "ping", nil)
	if err != nil {
		t.Fatalf("call treated \"error\": null as refusal: %v", err)
	}
	if res["ok"] != true {
		t.Fatalf("unexpected result: %#v", res)
	}
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

func TestCodexStdioSendTurnIgnoresStaleTurnCompleted(t *testing.T) {
	home := t.TempDir()
	sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:      os.Args[0],
		CodexHome:   home,
		InitTimeout: 5 * time.Second,
		TurnTimeout: 5 * time.Second,
		StopTimeout: 2 * time.Second,
		Env:         []string{"CODEX_STDIO_HELPER_MODE=stale-turn-completed"},
		testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio failed: %v", err)
	}
	defer sess.Close()

	res, err := sess.SendTurn(context.Background(), "hello")
	if err != nil {
		t.Fatalf("SendTurn failed: %v", err)
	}
	if res.TurnID != "turn-new" || res.Text != "FRESH_RIGHT_TEXT" {
		t.Fatalf("got turn=%q text=%q, want turn-new / FRESH_RIGHT_TEXT", res.TurnID, res.Text)
	}
}

func TestCodexStdioFinalLineWithoutNewlineOnEOF(t *testing.T) {
	home := t.TempDir()
	sess, err := StartCodexStdio(context.Background(), CodexStdioConfig{
		Binary:      os.Args[0],
		CodexHome:   home,
		InitTimeout: 5 * time.Second,
		TurnTimeout: 5 * time.Second,
		StopTimeout: 2 * time.Second,
		Env:         []string{"CODEX_STDIO_HELPER_MODE=eof-no-newline"},
		testArgs:    []string{"-test.run=TestCodexStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartCodexStdio failed: %v", err)
	}
	defer sess.Close()

	res, err := sess.SendTurn(context.Background(), "hello")
	if err != nil {
		t.Fatalf("SendTurn failed (dropped final line without newline?): %v", err)
	}
	if res.Text != "FINAL_NO_NEWLINE" {
		t.Fatalf("got text=%q, want FINAL_NO_NEWLINE", res.Text)
	}
}

func TestCodexMCPConfigArgs(t *testing.T) {
	if got := CodexMCPConfigArgs(nil); got != nil {
		t.Fatalf("expected nil for empty servers, got %#v", got)
	}
	if got := CodexMCPEnv(nil); got != nil {
		t.Fatalf("expected nil env for empty servers, got %#v", got)
	}
	servers := []OpenCodeMCPServer{
		{Name: " ", Command: "ignored.exe"},
		{Name: "missing_cmd", Command: " "},
		{
			Name:    "a4sx_mesh",
			Command: `D:\t\w5\mcp.exe`,
			Args:    []string{"--proxy", "http://127.0.0.1:12345"},
			Env: []OpenCodeMCPEnvVar{
				{Name: " ", Value: "skip"},
				{Name: "Z_VAR", Value: "last"},
				{Name: " A_VAR ", Value: "first"},
				{Name: "A_VAR", Value: "secret-bearer-token"},
			},
		},
		{
			Name:    "a4sx.dotted",
			Command: "/usr/bin/mcp",
			Env: []OpenCodeMCPEnvVar{
				{Name: "TOKEN", Value: "super-secret"},
			},
		},
	}
	got := CodexMCPConfigArgs(servers)
	want := []string{
		"-c", `mcp_servers.a4sx_mesh.command="D:\\t\\w5\\mcp.exe"`,
		"-c", `mcp_servers.a4sx_mesh.args=["--proxy","http://127.0.0.1:12345"]`,
		"-c", `mcp_servers.a4sx_mesh.env_vars=["A_VAR","Z_VAR"]`,
		"-c", `mcp_servers."a4sx.dotted".command="/usr/bin/mcp"`,
		"-c", `mcp_servers."a4sx.dotted".env_vars=["TOKEN"]`,
	}
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d: got=%#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("arg[%d]=%q want %q", i, got[i], want[i])
		}
		if strings.Contains(got[i], "secret-bearer-token") || strings.Contains(got[i], "super-secret") {
			t.Fatalf("arg[%d] leaked secret value into argv: %q", i, got[i])
		}
	}

	gotEnv := CodexMCPEnv(servers)
	wantEnv := []string{
		"A_VAR=secret-bearer-token",
		"TOKEN=super-secret",
		"Z_VAR=last",
	}
	if len(gotEnv) != len(wantEnv) {
		t.Fatalf("env len=%d want %d: got=%#v", len(gotEnv), len(wantEnv), gotEnv)
	}
	for i := range wantEnv {
		if gotEnv[i] != wantEnv[i] {
			t.Fatalf("env[%d]=%q want %q", i, gotEnv[i], wantEnv[i])
		}
	}
}
