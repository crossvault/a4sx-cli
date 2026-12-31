package proxy

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func writeCodexTestBindings(t *testing.T, attachDir string, sessions map[string]any) {
	t.Helper()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"v": 1, "seq": 1, "sessions": sessions})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeCodexTestToken(t *testing.T, dir, tok string) string {
	t.Helper()
	p := filepath.Join(dir, "codex.tok")
	f, err := pf.OpenNoFollow(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(tok + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(p, 0o600)
	}
	return p
}

type codexWakeCapture struct {
	mu      sync.Mutex
	methods []string
	threads []string
	inputs  []string
}

func (c *codexWakeCapture) record(method, threadID, text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.methods = append(c.methods, method)
	if threadID != "" {
		c.threads = append(c.threads, threadID)
	}
	if text != "" {
		c.inputs = append(c.inputs, text)
	}
}

func (c *codexWakeCapture) snapshot() (methods, threads, inputs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.methods...), append([]string(nil), c.threads...), append([]string(nil), c.inputs...)
}

func readTestWSFrame(br *bufio.Reader) (byte, []byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	masked := (h[1] & 0x80) != 0
	n := int(h[1] & 0x7f)
	if n == 126 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(br, ext); err != nil {
			return 0, nil, err
		}
		n = int(ext[0])<<8 | int(ext[1])
	} else if n == 127 {
		ext := make([]byte, 8)
		if _, err := io.ReadFull(br, ext); err != nil {
			return 0, nil, err
		}
		n = int(ext[4])<<24 | int(ext[5])<<16 | int(ext[6])<<8 | int(ext[7])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(br, data); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range data {
			data[i] ^= mask[i%4]
		}
	}
	return op, data, nil
}

func writeTestWSFrame(w io.Writer, op byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|op)
	switch {
	case len(payload) < 126:
		hdr = append(hdr, byte(len(payload)))
	case len(payload) < 65536:
		hdr = append(hdr, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		hdr = append(hdr, 127, 0, 0, 0, 0, byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func startTestCodexAppServer(t *testing.T, wantToken string, onWake func(threadID, pointer string)) (string, *codexWakeCapture) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	capRec := &codexWakeCapture{}
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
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
					op, data, err := readTestWSFrame(br)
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
					tid, _ := params["threadId"].(string)
					text := ""
					if inp, ok := params["input"].([]any); ok && len(inp) > 0 {
						if item, ok := inp[0].(map[string]any); ok {
							text, _ = item["text"].(string)
						}
					}
					capRec.record(method, tid, text)
					if req["id"] == nil {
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
						res = map[string]any{"thread": map[string]any{"id": tid, "status": map[string]any{"type": "idle"}}}
					case "turn/start":
						res = map[string]any{"turn": map[string]any{"id": "turn_auto_01"}}
						if onWake != nil {
							go onWake(tid, text)
						}
					}
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": res})
					_ = writeTestWSFrame(conn, 1, b)
				}
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String() + "/rpc", capRec
}

// 1) Switch OFF (default) = unchanged pull-only behavior.
func TestCodexAutoWakeSwitchOffRemainsPullOnly(t *testing.T) {
	f := newMCPFixture(t, "codex")
	tok := writeCodexTestToken(t, t.TempDir(), "codex-tok-off")
	wsURL, capRec := startTestCodexAppServer(t, "codex-tok-off", nil)
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_approved_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	// Switch OFF (enabled=false) even when server URL & token exist.
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:   false,
		wsURL:     wsURL,
		tokenFile: tok,
	})

	if !f.p.isPullOnly() {
		t.Fatalf("isPullOnly() = false with switch OFF, want true")
	}
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["delivery_mode"] != "pull" {
		t.Fatalf("status = (%d, %v), want delivery_mode=pull", code, st)
	}

	relayMsg := harness.RelayFirst + "\nping while switch off\n" + harness.RelayLast
	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-off-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false")
	}
	methods, _, _ := capRec.snapshot()
	if len(methods) != 0 {
		t.Fatalf("switch OFF must not contact codex app-server; got RPCs %v", methods)
	}
	// Message is stored in pull inbox.
	code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 || inbox["unread_count"] != float64(1) {
		t.Fatalf("inbox = (%d, %v), want 1 unread", code, inbox)
	}
}

// 2) app_server_ws is disabled for waking (no version check, no verified final answer text);
// only exec_resume wakes Codex threads.
func TestCodexAutoWakeSwitchOnWakesAndReplies(t *testing.T) {
	f := newMCPFixture(t, "codex")
	tok := writeCodexTestToken(t, t.TempDir(), "codex-tok-on")
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_approved_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	wsURL, capRec := startTestCodexAppServer(t, "codex-tok-on", nil)

	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:   true,
		wsURL:     wsURL,
		tokenFile: tok,
	})

	if !f.p.isPullOnly() {
		t.Fatalf("isPullOnly() = false with wsURL-only config, want true (ws disabled for waking)")
	}
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["delivery_mode"] != "pull" {
		t.Fatalf("status = (%d, %v), want delivery_mode=pull when only wsURL is configured", code, st)
	}

	relayMsg := harness.RelayFirst + "\nping from peer without human typing\n" + harness.RelayLast
	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-wake-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false")
	}
	if !info.PullOnly {
		t.Fatalf("info.PullOnly = false with wsURL-only config, want true")
	}
	methods, _, _ := capRec.snapshot()
	if len(methods) != 0 {
		t.Fatalf("wsURL-only wake must not contact codex app-server; got RPCs %v", methods)
	}
	code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 || inbox["unread_count"] != float64(1) {
		t.Fatalf("inbox = (%d, %v), want 1 unread", code, inbox)
	}
}

// 3) Strict cell identity binding: never wakes another thread, refuses unbound/ambiguous/bad IDs,
// and non-Codex harnesses never wake.
func TestCodexAutoWakeStrictThreadBinding(t *testing.T) {
	cases := []struct {
		name     string
		display  string
		sessions map[string]any
	}{
		{
			name:     "no_binding_for_this_cell",
			display:  "codex",
			sessions: map[string]any{"thr_other_00000001": map[string]any{"instance_id": "ins_OtherCell99", "harness": "codex", "proxy_kind": MCPAttachHarness}},
		},
		{
			name:    "ambiguous_two_threads_same_cell",
			display: "codex",
			sessions: map[string]any{
				"thr_first_00000001":  map[string]any{"instance_id": mcpTestIID, "harness": "codex", "proxy_kind": MCPAttachHarness},
				"thr_second_00000002": map[string]any{"instance_id": mcpTestIID, "harness": "codex", "proxy_kind": MCPAttachHarness},
			},
		},
		{
			name:     "bad_thread_id_flag_injection",
			display:  "codex",
			sessions: map[string]any{"-evil-flag-0001": map[string]any{"instance_id": mcpTestIID, "harness": "codex", "proxy_kind": MCPAttachHarness}},
		},
		{
			name:     "non_codex_harness_never_wakes",
			display:  "claude-desktop",
			sessions: map[string]any{"thr_codex_approved_01": map[string]any{"instance_id": mcpTestIID, "harness": "claude-desktop", "proxy_kind": MCPAttachHarness}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPFixture(t, tc.display)
			tok := writeCodexTestToken(t, t.TempDir(), "tok-strict")
			wsURL, capRec := startTestCodexAppServer(t, "tok-strict", nil)
			writeCodexTestBindings(t, f.attachDir, tc.sessions)
			f.ep.setCodexWakeConfig(codexWakeConfig{
				enabled:   isCodexDisplay(tc.display),
				wsURL:     wsURL,
				tokenFile: tok,
			})

			relayMsg := harness.RelayFirst + "\nhello strict binding\n" + harness.RelayLast
			info := &deliverInfo{}
			if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-strict-1", deliverOpts{info: info}) {
				t.Fatalf("Deliver returned false; expected pull-only fallback")
			}
			methods, _, _ := capRec.snapshot()
			if len(methods) != 0 {
				t.Fatalf("must not wake any thread; got RPCs %v", methods)
			}
			if isCodexDisplay(tc.display) && !info.PullOnly {
				t.Fatalf("expected info.PullOnly=true on binding refusal fallback")
			}
			// Message must still be safely stored in inbox.
			code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
			if code != 200 || inbox["unread_count"] != float64(1) {
				t.Fatalf("inbox = (%d, %v), want 1 unread", code, inbox)
			}
		})
	}
}

// 4) Clean failure/fallback when app-server or CLI is unavailable.
func TestCodexAutoWakeCleanFallbackWhenUnavailable(t *testing.T) {
	f := newMCPFixture(t, "codex")
	tok := writeCodexTestToken(t, t.TempDir(), "tok-down")
	// Allocate and immediately close a loopback TCP port so connection is refused cleanly.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_approved_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:   true,
		wsURL:     "ws://" + deadAddr + "/rpc",
		tokenFile: tok,
		timeout:   2 * time.Second,
	})

	relayMsg := harness.RelayFirst + "\nfallback message when codex down\n" + harness.RelayLast
	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-down-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false; must succeed via durable inbox fallback")
	}
	// Async wake fails cleanly in background while message stays durably in inbox.
	f.ep.codexWakeCtrl.stop()
	code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 || inbox["unread_count"] != float64(1) {
		t.Fatalf("inbox = (%d, %v), want 1 unread", code, inbox)
	}
}

// 5) Env switch gate: default OFF unless A4SX_AUTO_WAKE_CODEX=1 and harness is codex/codex-cli/codex-desktop.
func TestCodexWakeConfigFromEnvGate(t *testing.T) {
	t.Setenv(CodexAppServerWSEnv, "ws://127.0.0.1:9999/rpc")
	t.Setenv(CodexAppServerTokenFileEnv, "/tmp/tok")
	t.Setenv(CodexExecBinEnv, "")

	for _, val := range []string{"", "0", "false", "true", "yes"} {
		t.Setenv(CodexAutoWakeEnv, val)
		if cfg := codexWakeConfigFromEnv("codex"); cfg.enabled || cfg.configured() {
			t.Fatalf("A4SX_AUTO_WAKE_CODEX=%q must stay OFF, got %+v", val, cfg)
		}
	}

	t.Setenv(CodexAutoWakeEnv, "1")
	if cfg := codexWakeConfigFromEnv("codex"); !cfg.enabled || cfg.configured() {
		t.Fatalf("wsURL+tokenFile alone must NOT be configured (ws disabled for waking), got %+v", cfg)
	}
	t.Setenv(CodexExecBinEnv, "/usr/local/bin/codex")
	if cfg := codexWakeConfigFromEnv("claude-desktop"); cfg.enabled || cfg.configured() {
		t.Fatalf("non-codex harness must stay OFF even when A4SX_AUTO_WAKE_CODEX=1, got %+v", cfg)
	}
	for _, disp := range []string{"codex", "codex-cli", "codex-desktop"} {
		cfg := codexWakeConfigFromEnv(disp)
		if !cfg.enabled || !cfg.configured() {
			t.Fatalf("harness=%q with A4SX_AUTO_WAKE_CODEX=1 and execBin must be enabled+configured, got %+v", disp, cfg)
		}
	}
}

// MUST 3: wsURL set without tokenFile must NEVER bypass version checking for exec_resume.
func TestCodexVersionCheckedEvenWhenWSURLSet(t *testing.T) {
	f := newMCPFixture(t, "codex")
	f.ep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_ws_bypass_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	dir := t.TempDir()
	ranMarker := filepath.Join(dir, "exec-ran.txt")
	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex.cmd")
		_ = os.WriteFile(bin, []byte("@echo off\r\nif \"%1\"==\"--version\" (echo codex-cli 9.9.9 & exit /b 0)\r\necho ran > \""+ranMarker+"\"\r\nexit /b 0\r\n"), 0o700)
	} else {
		bin = filepath.Join(dir, "fake-codex")
		_ = os.WriteFile(bin, []byte("#!/usr/bin/env sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 9.9.9'; exit 0; fi\necho ran > \""+ranMarker+"\"\nexit 0\n"), 0o700)
	}
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:     true,
		wsURL:       "ws://127.0.0.1:4500/rpc", // no tokenFile!
		execBin:     bin,
		codexHome:   t.TempDir(),
		turnTimeout: 5 * time.Second,
	})
	done := make(chan bool, 1)
	f.ep.codexWakeCtrl.triggerWithDone("msg-ws-v-1", agyattach.ShortRef("msg-ws-v-1"), func(ok bool) { done <- ok })
	if <-done {
		t.Fatal("untried codex 9.9.9 must NOT wake even when wsURL is set without tokenFile")
	}
	if _, err := os.Stat(ranMarker); err == nil {
		t.Fatal("exec binary was invoked without passing version check")
	}
	_, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if st["codex_untried_version"] != "9.9.9" {
		t.Fatalf("expected codex_untried_version=9.9.9, got %+v", st)
	}
}

func TestCodexExecMissingEnvClassified(t *testing.T) {
	f := newMCPFixture(t, "codex")
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()
	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex.cmd")
		_ = os.WriteFile(bin, []byte("@echo off\r\nif \"%1\"==\"--version\" (echo codex-cli 0.180.0 & exit /b 0)\r\necho {\"type\":\"turn.failed\",\"error\":{\"message\":\"Missing environment variable: OPENAI_API_KEY.\"}} 1>&2\r\nexit /b 1\r\n"), 0o700)
	} else {
		bin = filepath.Join(dir, "fake-codex")
		_ = os.WriteFile(bin, []byte("#!/usr/bin/env sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.180.0'; exit 0; fi\nprintf '%s\\n' '{\"type\":\"turn.failed\",\"error\":{\"message\":\"Missing environment variable: OPENAI_API_KEY.\"}}' >&2\nexit 1\n"), 0o700)
	}
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_env_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:     true,
		execBin:     bin,
		codexHome:   home,
		authMode:    harness.CodexAuthModeUnknown,
		turnTimeout: 5 * time.Second,
	})
	_, _, _, reason, uncertain := f.ep.wakeCodexBoundThreadWithDraftCtx(t.Context(), "m-env", "ref-env", "ptr")
	if reason != "codex_missing_env" || uncertain {
		t.Fatalf("got reason=%q uncertain=%v; want codex_missing_env uncertain=false", reason, uncertain)
	}
}

// 6) Official `codex exec resume` CLI transport works when app-server is not configured,
// and falls back cleanly to pull-only if the CLI binary is unavailable.
func TestCodexAutoWakeExecResumeTransportAndFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper is unix-only")
	}
	f := newMCPFixture(t, "codex-desktop")
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_exec_bound_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex-desktop",
			"proxy_kind":  MCPAttachHarness,
		},
	})

	dir := t.TempDir()
	argsOut := filepath.Join(dir, "args.txt")
	stdinOut := filepath.Join(dir, "stdin.txt")
	bin := filepath.Join(dir, "fake-codex")
	script := "#!/usr/bin/env bash\nset -euo pipefail\nif [ \"${1:-}\" = \"--version\" ]; then echo \"codex-cli 0.180.0\"; exit 0; fi\nprintf '%s\\n' \"$@\" > \"" + argsOut + "\"\ncat > \"" + stdinOut + "\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		execBin: bin,
		timeout: 5 * time.Second,
	})

	relayMsg := harness.RelayFirst + "\nping via codex exec resume\n" + harness.RelayLast
	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-exec-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false")
	}
	if info.PullOnly {
		t.Fatalf("info.PullOnly = true on successful exec resume wake, want false")
	}
	deadline := time.Now().Add(5 * time.Second)
	var gotArgs []byte
	var err error
	for time.Now().Before(deadline) {
		gotArgs, err = os.ReadFile(argsOut)
		if err == nil && len(gotArgs) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(gotArgs) != "exec\nresume\n-c\nmcp_servers.a4sx-mesh.tools.a4sx_mesh_read_message.approval_mode=\"approve\"\nthr_exec_bound_01\n-\n" {
		t.Fatalf("argv = %q, want exec resume thr_exec_bound_01 -", string(gotArgs))
	}
	gotStdin, err := os.ReadFile(stdinOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotStdin), agyattach.ShortRef("msg-exec-1")) || strings.Contains(string(gotStdin), "ping via codex exec resume") {
		t.Fatalf("stdin must contain ref pointer only, got %q", string(gotStdin))
	}

	// Missing CLI binary falls back cleanly to pull-only.
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		execBin: filepath.Join(dir, "no-such-codex"),
		timeout: 2 * time.Second,
	})
	info2 := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-exec-2", deliverOpts{info: info2}) {
		t.Fatalf("Deliver returned false on missing CLI fallback")
	}
	f.ep.codexWakeCtrl.stop()
	if _, unread, err := f.ep.inbox.Stats(); err != nil || unread < 2 {
		t.Fatalf("expected missing CLI fallback message retained in inbox: unread=%d err=%v", unread, err)
	}
}
