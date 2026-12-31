package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGrokStdioHelperProcess(t *testing.T) {
	mode := os.Getenv("GROK_STDIO_HELPER_MODE")
	if mode == "" {
		return
	}
	runGrokStdioHelper(mode)
}

func runGrokStdioHelper(mode string) {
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
				write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": "init denied GROK_API_KEY=topsecret_grok"}})
				continue
			}
			// Real grok.exe emits an unsolicited skills-reload response before replying.
			write(map[string]any{"jsonrpc": "2.0", "id": "skills-reload", "result": map[string]any{"result": map[string]any{"reloaded": 0}}})
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"protocolVersion": 1}})
		case "session/new":
			if mode == "auth-error" {
				write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": "Authentication required"}})
				continue
			}
			if mode == "auth-phase" {
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"phase": "auth"}})
				continue
			}
			if mode == "echo-mcp" {
				if p, ok := req["params"].(map[string]any); ok {
					b, _ := json.Marshal(p["mcpServers"])
					_ = os.WriteFile(os.Getenv("GROK_STDIO_MCP_CAPTURE"), b, 0o600)
				}
			}
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"sessionId": "grok_helper_1"}})
		case "session/load":
			if mode == "echo-mcp" {
				if p, ok := req["params"].(map[string]any); ok {
					b, _ := json.Marshal(p["mcpServers"])
					_ = os.WriteFile(os.Getenv("GROK_STDIO_MCP_CAPTURE"), b, 0o600)
				}
			}
			write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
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
							"sessionId": "grok_helper_1",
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
							"sessionId": "grok_helper_1",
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

func TestGrokStdioBadInitScrubsSecrets(t *testing.T) {
	home := t.TempDir()
	_, err := StartGrokStdio(context.Background(), GrokStdioConfig{
		Binary:      os.Args[0],
		HomeDir:     home,
		InitTimeout: 2 * time.Second,
		Env:         []string{"GROK_STDIO_HELPER_MODE=error-init"},
		testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
		skipVersion: true,
	})
	if err == nil {
		t.Fatal("expected init error")
	}
	if strings.Contains(err.Error(), "topsecret_grok") {
		t.Fatalf("error leaked secret: %q", err.Error())
	}
}

func TestGrokStdioApprovalStrictlyFailClosed(t *testing.T) {
	t.Run("nil_handler_refuses", func(t *testing.T) {
		sess, err := StartGrokStdio(context.Background(), GrokStdioConfig{
			Binary:      os.Args[0],
			HomeDir:     t.TempDir(),
			InitTimeout: 2 * time.Second,
			TurnTimeout: 2 * time.Second,
			Env:         []string{"GROK_STDIO_HELPER_MODE=approval-nil"},
			testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartGrokStdio: %v", err)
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
		sess, err := StartGrokStdio(context.Background(), GrokStdioConfig{
			Binary:      os.Args[0],
			HomeDir:     t.TempDir(),
			InitTimeout: 2 * time.Second,
			TurnTimeout: 2 * time.Second,
			Env:         []string{"GROK_STDIO_HELPER_MODE=approval-cb"},
			OnApproval: func(method string, params map[string]any) (any, map[string]any) {
				called = true
				return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
			},
			testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
			skipVersion: true,
		})
		if err != nil {
			t.Fatalf("StartGrokStdio: %v", err)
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

func TestGrokStdioAuthGateClearMessage(t *testing.T) {
	for _, mode := range []string{"auth-error", "auth-phase"} {
		t.Run(mode, func(t *testing.T) {
			_, err := StartGrokStdio(context.Background(), GrokStdioConfig{
				Binary:      os.Args[0],
				HomeDir:     t.TempDir(),
				InitTimeout: 2 * time.Second,
				Env:         []string{"GROK_STDIO_HELPER_MODE=" + mode},
				testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
				skipVersion: true,
			})
			if err == nil {
				t.Fatalf("expected auth error for mode %s", mode)
			}
			low := strings.ToLower(err.Error())
			if !strings.Contains(low, "grok login") {
				t.Fatalf("expected error to mention grok login, got %q", err.Error())
			}
		})
	}
}

func findTestGrokBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("A4SX_TEST_GROK_BIN")
	if bin == "" && runtime.GOOS == "windows" {
		cand := `C:\Users\exampleuser\AppData\Local\Microsoft\WinGet\Links\grok.exe`
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	if bin == "" {
		if p, err := exec.LookPath("grok"); err == nil {
			bin = p
		}
	}
	if bin == "" {
		t.Skip("grok binary not found; set A4SX_TEST_GROK_BIN to run")
	}
	return bin
}

func countGrokProcesses(t *testing.T) int {
	t.Helper()
	if runtime.GOOS != "windows" {
		return 0
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"@(Get-Process -Name 'grok*' -ErrorAction SilentlyContinue).Count").Output()
	if err != nil {
		return 0
	}
	var n int
	_, _ = fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &n)
	return n
}

// TestGrokStdioRealInitializeAndCleanStop launches real grok.exe 1.0.104 in an isolated
// temp directory, verifies ACP initialize succeeds (and logs stderr on any failure),
// checks clean EOF/Job stop, and confirms zero stray grok* processes remain.
func TestGrokStdioRealInitializeAndCleanStop(t *testing.T) {
	bin := findTestGrokBinary(t)
	home := t.TempDir()
	var stderrBuf bytes.Buffer
	ctx := context.Background()

	ver, err := GrokStdioVersion(ctx, bin)
	if err != nil {
		t.Fatalf("GrokStdioVersion: %v", err)
	}
	t.Logf("grok version=%q", ver)

	core, err := StartStdioCore(StdioCoreConfig{
		Label:       "Grok ACP",
		Binary:      bin,
		Args:        []string{"agent", "--no-leader", "stdio"},
		Cwd:         home,
		Env:         StdioIsolatedEnv(home, []string{"GROK_HOME=" + home + string(os.PathSeparator) + ".grok"}),
		StopTimeout: 5 * time.Second,
		Stderr:      &stderrBuf,
		ErrorFn:     grokStdioError,
	})
	if err != nil {
		t.Fatalf("StartStdioCore: %v", err)
	}
	initRes, _, initErr := core.Call(ctx, 15*time.Second, "initialize", map[string]any{
		"protocolVersion": 1,
		"clientInfo": map[string]any{
			"name":    grokStdioDefaultClientName,
			"version": grokStdioDefaultClientVersion,
		},
		"clientCapabilities": map[string]any{},
	})
	if initErr != nil {
		_ = core.Close()
		t.Fatalf("real grok initialize failed: %v (stderr=%q)", initErr, stderrBuf.String())
	}
	t.Logf("real grok initialize ok: pid=%d result=%v", core.PID(), initRes)

	// Also verify unsigned-in session/new does not hang and reports a clear error (or returns a session).
	sessRes, _, sessErr := core.Call(ctx, 15*time.Second, "session/new", map[string]any{
		"cwd":        home,
		"mcpServers": []any{},
	})
	t.Logf("real grok session/new: res=%v err=%v", sessRes, sessErr)

	if err := core.Close(); err != nil {
		t.Fatalf("core.Close: %v", err)
	}
	if stray := countGrokProcesses(t); stray != 0 {
		t.Fatalf("expected 0 stray grok* processes after Close, found %d", stray)
	}
}

func TestGrokStdioMCPServersPassed(t *testing.T) {
	home := t.TempDir()
	capture := home + string(os.PathSeparator) + "mcp.json"

	// 1. Empty MCPServers defaults to [].
	sEmpty, err := StartGrokStdio(context.Background(), GrokStdioConfig{
		Binary:      os.Args[0],
		HomeDir:     home,
		InitTimeout: 3 * time.Second,
		Env:         []string{"GROK_STDIO_HELPER_MODE=echo-mcp", "GROK_STDIO_MCP_CAPTURE=" + capture},
		testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
		skipVersion: true,
	})
	if err != nil {
		t.Fatalf("StartGrokStdio empty mcp: %v", err)
	}
	_ = sEmpty.Close()
	raw, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("read capture: %v", err)
	}
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("expected empty mcpServers [], got %s", string(raw))
	}

	// 2. Non-empty MCPServers passed to session/new and session/load.
	servers := []OpenCodeMCPServer{
		{
			Name:    "a4sx_mesh",
			Command: `D:\bin\a4sx-mcp.exe`,
			Args:    []string{"--url", "http://127.0.0.1:9999"},
			Env:     []OpenCodeMCPEnvVar{{Name: "A4SX_TOKEN", Value: "tok1"}},
		},
	}
	for _, tc := range []struct {
		name string
		sid  string
	}{
		{"new", ""},
		{"load", "grok_helper_1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(capture)
			s, err := StartGrokStdio(context.Background(), GrokStdioConfig{
				Binary:      os.Args[0],
				HomeDir:     home,
				SessionID:   tc.sid,
				MCPServers:  servers,
				InitTimeout: 3 * time.Second,
				Env:         []string{"GROK_STDIO_HELPER_MODE=echo-mcp", "GROK_STDIO_MCP_CAPTURE=" + capture},
				testArgs:    []string{"-test.run=TestGrokStdioHelperProcess"},
				skipVersion: true,
			})
			if err != nil {
				t.Fatalf("StartGrokStdio %s: %v", tc.name, err)
			}
			_ = s.Close()
			got, err := os.ReadFile(capture)
			if err != nil {
				t.Fatalf("read capture: %v", err)
			}
			var decoded []map[string]any
			if err := json.Unmarshal(got, &decoded); err != nil {
				t.Fatalf("decode mcpServers %s: %v", string(got), err)
			}
			if len(decoded) != 1 || decoded[0]["name"] != "a4sx_mesh" || decoded[0]["command"] != `D:\bin\a4sx-mcp.exe` {
				t.Fatalf("unexpected mcpServers: %s", string(got))
			}
		})
	}
}
