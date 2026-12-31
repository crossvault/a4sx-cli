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

func TestOpenCodeStdioHelperProcess(t *testing.T) {
	mode := os.Getenv("OPENCODE_STDIO_HELPER_MODE")
	if mode == "" {
		return
	}
	runOpenCodeStdioHelper(mode)
}

func runOpenCodeStdioHelper(mode string) {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	write := func(obj map[string]any) {
		b, _ := json.Marshal(obj)
		_, _ = fmt.Fprintf(os.Stdout, "%s\n", b)
	}
	for sc.Scan() {
		var req map[string]any
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		method, _ := req["method"].(string)
		id := req["id"]
		switch method {
		case "initialize":
			switch mode {
			case "bad-json":
				_, _ = fmt.Fprintln(os.Stdout, "not-json")
				os.Exit(0)
			case "error-init":
				write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": "init denied OPENCODE_SERVER_PASSWORD=topsecret"}})
				continue
			}
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"protocolVersion": 1}})
		case "session/new":
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"sessionId": "ses_helper_1"}})
		case "session/prompt":
			if mode == "approval-nil" || mode == "approval-cb" {
				write(map[string]any{
					"jsonrpc": "2.0",
					"id":      float64(900),
					"method":  "session/request_permission",
					"params":  map[string]any{"tool": "shell"},
				})
				if !sc.Scan() {
					os.Exit(2)
				}
				var aresp map[string]any
				_ = json.Unmarshal(sc.Bytes(), &aresp)
				if mode == "approval-nil" {
					errObj, _ := aresp["error"].(map[string]any)
					code, _ := errObj["code"].(float64)
					write(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": "ses_helper_1",
							"update": map[string]any{
								"sessionUpdate": "agent_message_chunk",
								"content":       map[string]any{"type": "text", "text": fmt.Sprintf("REFUSED:%.0f", code)},
							},
						},
					})
				} else {
					resObj, _ := aresp["result"].(map[string]any)
					outObj, _ := resObj["outcome"].(map[string]any)
					write(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": "ses_helper_1",
							"update": map[string]any{
								"sessionUpdate": "agent_message_chunk",
								"content":       map[string]any{"type": "text", "text": fmt.Sprintf("CB:%v", outObj["outcome"])},
							},
						},
					})
				}
			}
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})
		}
	}
	os.Exit(0)
}

func TestOpenCodeStdioBadInitScrubsSecrets(t *testing.T) {
	home := t.TempDir()
	_, err := StartOpenCodeStdio(context.Background(), OpenCodeStdioConfig{
		Binary:      os.Args[0],
		HomeDir:     home,
		InitTimeout: 2 * time.Second,
		Env:         []string{"OPENCODE_STDIO_HELPER_MODE=error-init"},
		testArgs:    []string{"-test.run=TestOpenCodeStdioHelperProcess"},
		skipVersion: true,
	})
	if err == nil {
		t.Fatal("expected init error")
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("error leaked secret: %q", err.Error())
	}
}

func TestOpenCodeStdioApprovalStrictlyFailClosed(t *testing.T) {
	t.Run("nil_handler_refuses", func(t *testing.T) {
		sess, err := StartOpenCodeStdio(context.Background(), OpenCodeStdioConfig{
			Binary:      os.Args[0],
			HomeDir:     t.TempDir(),
			InitTimeout: 2 * time.Second,
			TurnTimeout: 2 * time.Second,
			Env:         []string{"OPENCODE_STDIO_HELPER_MODE=approval-nil"},
			testArgs:    []string{"-test.run=TestOpenCodeStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartOpenCodeStdio: %v", err)
		}
		defer sess.Close()
		res, err := sess.SendTurn(context.Background(), "run tool")
		if err != nil {
			t.Fatalf("SendTurn: %v", err)
		}
		if res.ApprovalsSeen != 1 || res.Text != "REFUSED:-32601" {
			t.Fatalf("unexpected fail-closed result: %+v", res)
		}
	})

	t.Run("callback_invoked", func(t *testing.T) {
		called := false
		sess, err := StartOpenCodeStdio(context.Background(), OpenCodeStdioConfig{
			Binary:      os.Args[0],
			HomeDir:     t.TempDir(),
			InitTimeout: 2 * time.Second,
			TurnTimeout: 2 * time.Second,
			Env:         []string{"OPENCODE_STDIO_HELPER_MODE=approval-cb"},
			OnApproval: func(method string, params map[string]any) (any, map[string]any) {
				called = true
				return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
			},
			testArgs:    []string{"-test.run=TestOpenCodeStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartOpenCodeStdio: %v", err)
		}
		defer sess.Close()
		res, err := sess.SendTurn(context.Background(), "run tool")
		if err != nil {
			t.Fatalf("SendTurn: %v", err)
		}
		if !called || res.ApprovalsSeen != 1 || res.Text != "CB:cancelled" {
			t.Fatalf("unexpected callback result: called=%v res=%+v", called, res)
		}
	})
}

// TestOpenCodeStdioEndToEndResume runs against real opencode.exe v2.6.7 + a local 127.0.0.1
// OpenAI-compatible SSE stand-in server: Turn 1 -> clean stop -> resume same session -> Turn 2.
func TestOpenCodeStdioEndToEndResume(t *testing.T) {
	bin := os.Getenv("A4SX_TEST_OPENCODE_BIN")
	if bin == "" {
		cand := `D:\work\winpc-agy\apps\opencode\opencode.exe`
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	if bin == "" {
		t.Skip("opencode.exe not found; set A4SX_TEST_OPENCODE_BIN to run")
	}

	var mu sync.Mutex
	var calls int
	var bodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"mock-1","object":"model"}]}`))
			return
		}
		mu.Lock()
		calls++
		n := calls
		bodies = append(bodies, bodyStr)
		mu.Unlock()

		reply := "PONG_OC_TURN_1"
		if strings.Contains(bodyStr, "TURN2_MARKER") {
			reply = "PONG_OC_TURN_2"
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		chunk1 := map[string]any{
			"id":      fmt.Sprintf("chatcmpl-oc-%d", n),
			"object":  "chat.completion.chunk",
			"created": 1700000000 + n,
			"model":   "mock-1",
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{"role": "assistant", "content": reply}, "finish_reason": nil},
			},
		}
		chunk2 := map[string]any{
			"id":      fmt.Sprintf("chatcmpl-oc-%d", n),
			"object":  "chat.completion.chunk",
			"created": 1700000000 + n,
			"model":   "mock-1",
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"},
			},
		}
		b1, _ := json.Marshal(chunk1)
		b2, _ := json.Marshal(chunk2)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b1)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b2)
		_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir opencode cfg: %v", err)
	}
	ocCfg := map[string]any{
		"$schema": "https://opencode.ai/config.json",
		"model":   "localmock/mock-1",
		"provider": map[string]any{
			"localmock": map[string]any{
				"npm":  "@ai-sdk/openai-compatible",
				"name": "Local Mock",
				"options": map[string]any{
					"baseURL": srv.URL + "/v1",
					"apiKey":  "mock-key",
				},
				"models": map[string]any{
					"mock-1": map[string]any{
						"name": "Mock 1",
					},
				},
			},
		},
	}
	cfgBytes, _ := json.MarshalIndent(ocCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(cfgDir, "opencode.json"), cfgBytes, 0o600); err != nil {
		t.Fatalf("write opencode.json: %v", err)
	}

	ctx := context.Background()
	var deltas1 strings.Builder
	s1, err := StartOpenCodeStdio(ctx, OpenCodeStdioConfig{
		Binary:      bin,
		HomeDir:     home,
		Cwd:         home,
		Model:       "localmock/mock-1",
		InitTimeout: 20 * time.Second,
		TurnTimeout: 30 * time.Second,
		StopTimeout: 5 * time.Second,
		OnDelta:     func(d string) { deltas1.WriteString(d) },
	})
	if err != nil {
		t.Fatalf("StartOpenCodeStdio #1: %v", err)
	}
	sid := s1.SessionID()
	t1, err := s1.SendTurn(ctx, "Hello TURN1_MARKER. Reply with PONG_OC_TURN_1.")
	if err != nil {
		_ = s1.Close()
		t.Fatalf("Turn 1 failed: %v", err)
	}
	if !strings.Contains(t1.Text, "PONG_OC_TURN_1") {
		_ = s1.Close()
		t.Fatalf("Turn 1 unexpected text: %q", t1.Text)
	}
	t.Logf("session 1 ok: version=%q pid=%d session=%s turn1=%q deltas=%q", s1.Version(), s1.PID(), sid, t1.Text, deltas1.String())
	if err := s1.Close(); err != nil {
		t.Fatalf("Close #1: %v", err)
	}

	// Session 2: resume the exact same session ID.
	s2, err := StartOpenCodeStdio(ctx, OpenCodeStdioConfig{
		Binary:      bin,
		HomeDir:     home,
		Cwd:         home,
		SessionID:   sid,
		Model:       "localmock/mock-1",
		InitTimeout: 20 * time.Second,
		TurnTimeout: 30 * time.Second,
		StopTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartOpenCodeStdio #2 (resume): %v", err)
	}
	defer s2.Close()
	if s2.SessionID() != sid {
		t.Fatalf("resumed session mismatch: got %q want %q", s2.SessionID(), sid)
	}
	t2, err := s2.SendTurn(ctx, "Follow up TURN2_MARKER. Reply with PONG_OC_TURN_2.")
	if err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}
	if !strings.Contains(t2.Text, "PONG_OC_TURN_2") {
		t.Fatalf("Turn 2 unexpected text: %q", t2.Text)
	}
	mu.Lock()
	gotCalls := calls
	hasTurn1History := len(bodies) >= 2 && strings.Contains(bodies[1], "TURN1_MARKER")
	mu.Unlock()
	t.Logf("session 2 ok: pid=%d resumed_session=%s turn2=%q mock_calls=%d turn1_in_history=%v", s2.PID(), s2.SessionID(), t2.Text, gotCalls, hasTurn1History)
	if gotCalls < 2 {
		t.Fatalf("expected >= 2 mock server calls, got %d", gotCalls)
	}
}
