package harness

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCodexRPC struct {
	Method string
	Params map[string]any
}

type mockCodexAppServer struct {
	mu           sync.Mutex
	calls        []recordedCodexRPC
	threadStatus map[string]string // threadID -> "idle" | "active"
	activeTurnID map[string]string // threadID -> turnID
	refuseMethod string
	refuseMsg    string
	onTurnStart  func(threadID, text string)
}

func startCodexWakeMockServer(t *testing.T, wantToken string, m *mockCodexAppServer) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				key, auth := "", ""
				for {
					lnStr, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if lnStr == "\r\n" {
						break
					}
					k, v, ok := strings.Cut(lnStr, ":")
					if !ok {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(k)) {
					case "sec-websocket-key":
						key = strings.TrimSpace(v)
					case "authorization":
						auth = strings.TrimSpace(v)
					}
				}
				if auth != "Bearer "+wantToken {
					_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				sum := sha1.Sum([]byte(key + wsGUID))
				acc := base64.StdEncoding.EncodeToString(sum[:])
				_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n"))
				for {
					op, data, err := readServerWSFrame(br)
					if err != nil || op == 8 {
						return
					}
					if op != 1 {
						continue
					}
					var req map[string]any
					if json.Unmarshal(data, &req) != nil {
						continue
					}
					method, _ := req["method"].(string)
					params, _ := req["params"].(map[string]any)
					m.mu.Lock()
					m.calls = append(m.calls, recordedCodexRPC{Method: method, Params: params})
					refuseM := m.refuseMethod
					refuseMsg := m.refuseMsg
					cb := m.onTurnStart
					status := "idle"
					liveTurn := ""
					tid, _ := params["threadId"].(string)
					if s, ok := m.threadStatus[tid]; ok {
						status = s
					}
					if lt, ok := m.activeTurnID[tid]; ok {
						liveTurn = lt
					}
					m.mu.Unlock()

					if req["id"] == nil {
						continue
					}
					if refuseM != "" && method == refuseM {
						b, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      req["id"],
							"error":   map[string]any{"code": -32000, "message": refuseMsg},
						})
						_ = writeServerWSFrame(conn, 1, b)
						continue
					}
					var res any = map[string]any{"ok": true}
					switch method {
					case "config/read":
						res = map[string]any{
							"config": map[string]any{
								"mcp_servers": map[string]any{
									"a4sx-mesh": map[string]any{
										"command": "a4sx",
										"args":    []any{"mcp-plugin", "mcp", "--harness", "codex"},
									},
								},
							},
							"layers": []any{},
						}
					case "configRequirements/read":
						res = map[string]any{"requirements": nil}
					case "thread/resume":
						th := map[string]any{
							"id":     tid,
							"status": map[string]any{"type": status},
						}
						if status == "active" && liveTurn != "" {
							th["turns"] = []any{map[string]any{"id": liveTurn, "status": "inProgress"}}
						}
						res = map[string]any{"thread": th}
					case "turn/start":
						if cb != nil {
							text := ""
							if inp, ok := params["input"].([]any); ok && len(inp) > 0 {
								if item, ok := inp[0].(map[string]any); ok {
									text, _ = item["text"].(string)
								}
							}
							cb(tid, text)
						}
						res = map[string]any{"turn": map[string]any{"id": "turn_started_01"}}
					case "turn/steer":
						res = map[string]any{"turn": map[string]any{"id": liveTurn}}
					}
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": res})
					_ = writeServerWSFrame(conn, 1, b)
				}
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String() + "/rpc"
}

func TestCodexInjectWSIdleAndSteer(t *testing.T) {
	dir := t.TempDir()
	tok := writePrivateTokenFile(t, dir, "tok", []byte("codex_wake_secret_tok\n"))

	m := &mockCodexAppServer{
		threadStatus: map[string]string{
			"thr_idle_00001":   "idle",
			"thr_active_00002": "active",
		},
		activeTurnID: map[string]string{
			"thr_active_00002": "turn_live_99",
		},
	}
	wsURL := startCodexWakeMockServer(t, "codex_wake_secret_tok", m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	how, turnID, err := CodexInjectWS(ctx, wsURL, tok, "thr_idle_00001", "wake pointer idle")
	if err != nil {
		t.Fatalf("CodexInjectWS idle: %v", err)
	}
	if how != "started" || turnID != "turn_started_01" {
		t.Fatalf("idle result = (%q, %q), want (started, turn_started_01)", how, turnID)
	}

	how, turnID, err = CodexInjectWS(ctx, wsURL, tok, "thr_active_00002", "wake pointer active")
	if err != nil {
		t.Fatalf("CodexInjectWS active: %v", err)
	}
	if how != "steered" || turnID != "turn_live_99" {
		t.Fatalf("active result = (%q, %q), want (steered, turn_live_99)", how, turnID)
	}

	// Verify thread/loaded/list was NEVER called (strict bound thread only).
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if c.Method == "thread/loaded/list" {
			t.Fatalf("CodexInjectWS must never call thread/loaded/list")
		}
	}
}

func TestCodexInjectWSRejectsBadThreadID(t *testing.T) {
	dir := t.TempDir()
	tok := writePrivateTokenFile(t, dir, "tok", []byte("tok123\n"))
	for _, bad := range []string{"", "short", "-flag-thread", "../escape", "has space 12345"} {
		_, _, err := CodexInjectWS(context.Background(), "ws://127.0.0.1:1/rpc", tok, bad, "hello")
		if err == nil {
			t.Fatalf("expected error for bad threadID %q", bad)
		}
	}
}

func TestCodexExecResumeDirectArgvAndStdin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper is unix-only")
	}
	dir := t.TempDir()
	argsOut := filepath.Join(dir, "args.txt")
	stdinOut := filepath.Join(dir, "stdin.txt")
	bin := filepath.Join(dir, "fake-codex")
	script := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' \"$@\" > \"" + argsOut + "\"\ncat > \"" + stdinOut + "\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := CodexExecResume(ctx, bin, "thr_exec_resume_01", "pointer text via stdin", 5*time.Second); err != nil {
		t.Fatalf("CodexExecResume: %v", err)
	}
	gotArgs, err := os.ReadFile(argsOut)
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := "exec\nresume\n-c\n" +
		`mcp_servers.a4sx-mesh.tools.a4sx_mesh_read_message.approval_mode="approve"` +
		"\nthr_exec_resume_01\n-\n"
	if string(gotArgs) != wantArgs {
		t.Fatalf("argv = %q, want %q", string(gotArgs), wantArgs)
	}
	if n := strings.Count(string(gotArgs), "approval_mode"); n != 1 {
		t.Fatalf("argv has %d approval_mode args, want exactly 1: %q", n, string(gotArgs))
	}
	if strings.Contains(string(gotArgs), "a4sx_mesh_send_message") {
		t.Fatalf("argv must never grant a4sx_mesh_send_message: %q", string(gotArgs))
	}
	gotStdin, err := os.ReadFile(stdinOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotStdin) != "pointer text via stdin" {
		t.Fatalf("stdin = %q, want %q", string(gotStdin), "pointer text via stdin")
	}

	// Missing binary returns non-UncertainErr error (nothing started).
	err = CodexExecResume(ctx, filepath.Join(dir, "missing-codex"), "thr_exec_resume_01", "hi", 2*time.Second)
	if err == nil {
		t.Fatalf("expected error for missing binary")
	}
	var ue *UncertainErr
	if errors.As(err, &ue) {
		t.Fatalf("missing binary must not be UncertainErr: %v", err)
	}
}

func writeFakeCodexScript(t *testing.T, dir, name string, stdoutLines, stderrLines []string, exitCode string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		bin := filepath.Join(dir, name+".cmd")
		var sb strings.Builder
		sb.WriteString("@echo off\r\n")
		for _, l := range stdoutLines {
			if l == "" {
				sb.WriteString("echo.\r\n")
			} else {
				sb.WriteString("echo " + l + "\r\n")
			}
		}
		for _, l := range stderrLines {
			if l == "" {
				sb.WriteString("echo. 1>&2\r\n")
			} else {
				sb.WriteString("echo " + l + " 1>&2\r\n")
			}
		}
		sb.WriteString("exit /b " + exitCode + "\r\n")
		if err := os.WriteFile(bin, []byte(sb.String()), 0o700); err != nil {
			t.Fatal(err)
		}
		return bin
	}
	bin := filepath.Join(dir, name)
	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env sh\n")
	for _, l := range stdoutLines {
		sb.WriteString("printf '%s\\n' '" + strings.ReplaceAll(l, "'", "'\\''") + "'\n")
	}
	for _, l := range stderrLines {
		sb.WriteString("printf '%s\\n' '" + strings.ReplaceAll(l, "'", "'\\''") + "' >&2\n")
	}
	sb.WriteString("exit " + exitCode + "\n")
	if err := os.WriteFile(bin, []byte(sb.String()), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestCodexWakeActiveWriterLineMatching(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()

	// 1. Real codex-cli 0.180.0 pre-start error lines on stderr before any turn starts -> *BusyErr.
	preStartCases := []struct {
		name   string
		stderr []string
	}{
		{
			name: "real_codex_0180_full",
			stderr: []string{
				"ERROR codex_core::session::session: failed to initialize thread persistence:",
				"thread-store conflict: thread 01a2b8af-1111-7222-8333-944455556605 already has an active writer",
				"Error: thread/resume: thread/resume failed: thread 01a2b8af-1111-7222-8333-944455556605 already has an active writer (code -32600)",
			},
		},
		{
			name: "error_line_only",
			stderr: []string{
				"Error: thread/resume: thread/resume failed: thread thr_busy_0001 already has an active writer (code -32600)",
			},
		},
	}
	for _, tc := range preStartCases {
		t.Run("busy_"+tc.name, func(t *testing.T) {
			bin := writeFakeCodexScript(t, dir, "fake-"+tc.name, nil, tc.stderr, "1")
			err := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
				BinPath:   bin,
				ThreadID:  "thr_busy_0001",
				Text:      "pointer",
				Timeout:   5 * time.Second,
				CodexHome: home,
			})
			var be *BusyErr
			if !errors.As(err, &be) {
				t.Fatalf("expected *BusyErr, got %T: %v", err, err)
			}
			var ue *UncertainErr
			if errors.As(err, &ue) {
				t.Fatalf("pre-start active writer conflict must NOT be UncertainErr: %v", err)
			}
		})
	}

	// 2. Sentence quoted on stderr AFTER a turn has started -> must NOT be *BusyErr (must be *UncertainErr).
	afterStartCases := []struct {
		name   string
		stdout []string
		stderr []string
	}{
		{
			name: "quoted_after_banner_and_thread_id",
			stderr: []string{
				"OpenAI Codex v0.180.0",
				"--------",
				"thread id: 01a2b8af-1111-7222-8333-944455556605",
				"--------",
				"user",
				"check inbox",
				"codex",
				"thread-store conflict: thread 01a2b8af-1111-7222-8333-944455556605 already has an active writer",
			},
		},
		{
			name: "quoted_error_line_after_codex_marker",
			stderr: []string{
				"codex",
				"Error: thread/resume: thread/resume failed: thread 01a2b8af-1111-7222-8333-944455556605 already has an active writer (code -32600)",
			},
		},
		{
			name: "quoted_after_stdout_output",
			stdout: []string{"partial answer"},
			stderr: []string{
				"thread-store conflict: thread 01a2b8af-1111-7222-8333-944455556605 already has an active writer",
			},
		},
		{
			name: "quoted_prose_no_marker",
			stderr: []string{
				"The previous run reported that the thread already has an active writer.",
			},
		},
		{
			name: "non_anchored_error_prose",
			stderr: []string{
				"Note: thread-store conflict: thread thr_busy_0001 already has an active writer happened earlier",
			},
		},
		{
			name: "bare_phrase_only",
			stderr: []string{
				"already has an active writer",
			},
		},
	}
	for _, tc := range afterStartCases {
		t.Run("not_busy_"+tc.name, func(t *testing.T) {
			bin := writeFakeCodexScript(t, dir, "fake-"+tc.name, tc.stdout, tc.stderr, "1")
			err := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
				BinPath:   bin,
				ThreadID:  "thr_busy_0002",
				Text:      "pointer",
				Timeout:   5 * time.Second,
				CodexHome: home,
			})
			var be *BusyErr
			if errors.As(err, &be) {
				t.Fatalf("case %s must NOT be classified as *BusyErr, got %v", tc.name, err)
			}
			var ue *UncertainErr
			if !errors.As(err, &ue) {
				t.Fatalf("case %s must be classified as *UncertainErr, got %T: %v", tc.name, err, err)
			}
		})
	}
}
