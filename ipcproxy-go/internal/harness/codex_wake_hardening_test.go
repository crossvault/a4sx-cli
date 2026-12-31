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

type dynamicCodexMockServer struct {
	mu             sync.Mutex
	calls          []recordedCodexRPC
	configReadRes  map[string]any
	configReadErr  string
	reqReadRes     map[string]any
	reqReadErr     string
	threadStatus   map[string]string
	activeTurnID   map[string]string
	elicitOnSteer  map[string]any // if non-nil, sent during turn/steer (when TurnID is known)
	elicitToSend   map[string]any // if non-nil, sent during thread/resume before replying
	elicitReply    map[string]any
	extraSrvReq    map[string]any // e.g. item/commandExecution/requestApproval
	extraSrvReply  map[string]any
	lastResumeConf map[string]any
}

func startDynamicCodexMock(t *testing.T, wantToken string, m *dynamicCodexMockServer) string {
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

				readReply := func() map[string]any {
					op, data, err := readServerWSFrame(br)
					if err != nil || op != 1 {
						return nil
					}
					var rep map[string]any
					_ = json.Unmarshal(data, &rep)
					return rep
				}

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
					cfgRes := m.configReadRes
					cfgErr := m.configReadErr
					reqRes := m.reqReadRes
					reqErr := m.reqReadErr
					elicit := m.elicitToSend
					elicitSteer := m.elicitOnSteer
					extra := m.extraSrvReq
					tid, _ := params["threadId"].(string)
					status := "idle"
					if s, ok := m.threadStatus[tid]; ok {
						status = s
					}
					live := m.activeTurnID[tid]
					if method == "thread/resume" {
						if cm, ok := params["config"].(map[string]any); ok {
							m.lastResumeConf = cm
						}
					}
					m.mu.Unlock()

					if req["id"] == nil {
						continue
					}
					var res any = map[string]any{"ok": true}
					switch method {
					case "config/read":
						if cfgErr != "" {
							b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "error": map[string]any{"code": -32603, "message": cfgErr}})
							_ = writeServerWSFrame(conn, 1, b)
							continue
						}
						res = cfgRes
					case "configRequirements/read":
						if reqErr != "" {
							b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "error": map[string]any{"code": -32603, "message": reqErr}})
							_ = writeServerWSFrame(conn, 1, b)
							continue
						}
						res = reqRes
					case "thread/resume":
						if elicit != nil {
							sb, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 9001, "method": "mcpServer/elicitation/request", "params": elicit})
							_ = writeServerWSFrame(conn, 1, sb)
							rep := readReply()
							m.mu.Lock()
							m.elicitReply = rep
							m.elicitToSend = nil
							m.mu.Unlock()
						}
						th := map[string]any{"id": tid, "status": map[string]any{"type": status}}
						if status == "active" && live != "" {
							th["turns"] = []any{map[string]any{"id": live, "status": "inProgress"}}
						}
						res = map[string]any{"thread": th}
					case "turn/steer":
						if extra != nil {
							sb, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 9002, "method": "item/commandExecution/requestApproval", "params": extra})
							_ = writeServerWSFrame(conn, 1, sb)
							rep := readReply()
							m.mu.Lock()
							m.extraSrvReply = rep
							m.extraSrvReq = nil
							m.mu.Unlock()
						}
						if elicitSteer != nil {
							sb, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 9003, "method": "mcpServer/elicitation/request", "params": elicitSteer})
							_ = writeServerWSFrame(conn, 1, sb)
							rep := readReply()
							m.mu.Lock()
							m.elicitReply = rep
							m.elicitOnSteer = nil
							m.mu.Unlock()
						}
						res = map[string]any{"turn": map[string]any{"id": live}}
					case "turn/start":
						res = map[string]any{"turn": map[string]any{"id": "turn_new_01"}}
					}
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": res})
					_ = writeServerWSFrame(conn, 1, b)
				}
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String() + "/rpc"
}

func cleanCodexConfigRead() map[string]any {
	return map[string]any{
		"config": map[string]any{
			"mcp_servers": map[string]any{
				"a4sx-mesh": map[string]any{
					"command": "a4sx",
					"args":    []any{"mcp-plugin", "mcp", "--harness", "codex"},
				},
			},
		},
		"layers": []any{
			map[string]any{
				"name":           map[string]any{"type": "user"},
				"disabledReason": nil,
				"config": map[string]any{
					"mcp_servers": map[string]any{
						"a4sx-mesh": map[string]any{
							"command": "a4sx",
							"args":    []any{"mcp-plugin", "mcp", "--harness", "codex"},
						},
					},
				},
			},
		},
	}
}

func TestCodexConfigReadPerWakeNotCachedAndLayerReplacement(t *testing.T) {
	dir := t.TempDir()
	tok := writePrivateTokenFile(t, dir, "tok", []byte("codex_hardening_tok\n"))

	m := &dynamicCodexMockServer{
		configReadRes: cleanCodexConfigRead(),
		reqReadRes:    map[string]any{"requirements": nil},
		threadStatus:  map[string]string{"thr_layer_0001": "idle"},
	}
	wsURL := startDynamicCodexMock(t, "codex_hardening_tok", m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wake 1: allowed; verify read-only override contains ONLY read_message (NEVER send_message).
	opts := CodexWakeInjectOpts{
		Cwd:           dir,
		AllowedMsgIDs: []string{"msg-1", "abcdef012345"},
		ExpectedCmd:   "a4sx",
		ExpectedArgs:  []string{"mcp-plugin", "mcp", "--harness", "codex"},
	}
	if how, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 1", opts); err != nil || how != "started" {
		t.Fatalf("wake 1 failed: how=%q err=%v", how, err)
	}
	m.mu.Lock()
	rc := m.lastResumeConf
	m.mu.Unlock()
	rawRC, _ := json.Marshal(rc)
	if !strings.Contains(string(rawRC), CodexReadToolName) || strings.Contains(string(rawRC), CodexSendToolName) || strings.Contains(string(rawRC), "default_tools_approval_mode") {
		t.Fatalf("thread/resume config override must be read_message ONLY, got %s", rawRC)
	}

	// Between wake 1 and wake 2, simulate project disabled_tools array-replacement gotcha:
	// merged `config` only lists send_message, while ACTIVE user layer still lists read_message!
	m.mu.Lock()
	m.configReadRes = map[string]any{
		"config": map[string]any{
			"mcp_servers": map[string]any{
				"a4sx-mesh": map[string]any{
					"disabled_tools": []any{CodexSendToolName},
				},
			},
		},
		"layers": []any{
			map[string]any{
				"name":           map[string]any{"type": "user"},
				"disabledReason": nil,
				"config": map[string]any{
					"mcp_servers": map[string]any{
						"a4sx-mesh": map[string]any{
							"disabled_tools": []any{CodexReadToolName},
						},
					},
				},
			},
			map[string]any{
				"name":           map[string]any{"type": "project"},
				"disabledReason": nil,
				"config": map[string]any{
					"mcp_servers": map[string]any{
						"a4sx-mesh": map[string]any{
							"disabled_tools": []any{CodexSendToolName},
						},
					},
				},
			},
		},
	}
	m.mu.Unlock()

	_, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 2", opts)
	var se *CodexSettingsBlockedErr
	if !errors.As(err, &se) {
		t.Fatalf("wake 2 must fail closed via active layer disabled_tools, got %v", err)
	}
	if se.Error() != CodexReadBlockedText {
		t.Fatalf("error text = %q, want verbatim %q", se.Error(), CodexReadBlockedText)
	}

	// Inactive layer (disabledReason != null) MUST NOT block.
	m.mu.Lock()
	m.configReadRes = map[string]any{
		"config": map[string]any{"mcp_servers": map[string]any{"a4sx-mesh": map[string]any{}}},
		"layers": []any{
			map[string]any{
				"name":           map[string]any{"type": "project"},
				"disabledReason": "untrusted",
				"config": map[string]any{
					"mcp_servers": map[string]any{
						"a4sx-mesh": map[string]any{
							"disabled_tools": []any{CodexReadToolName},
						},
					},
				},
			},
		},
	}
	m.mu.Unlock()
	if _, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 3", opts); err != nil {
		t.Fatalf("inactive disabledReason layer must not block: %v", err)
	}

	// config/read error and configRequirements/read error and stricter requirements all fail closed.
	m.mu.Lock()
	m.configReadErr = "boom"
	m.mu.Unlock()
	if _, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 4", opts); !errors.As(err, &se) {
		t.Fatalf("config/read error must fail closed, got %v", err)
	}

	m.mu.Lock()
	m.configReadErr = ""
	m.configReadRes = cleanCodexConfigRead()
	m.reqReadErr = "boom"
	m.mu.Unlock()
	if _, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 5", opts); !errors.As(err, &se) {
		t.Fatalf("configRequirements/read error must fail closed, got %v", err)
	}

	m.mu.Lock()
	m.reqReadErr = ""
	m.reqReadRes = map[string]any{
		"requirements": map[string]any{
			"mcp_servers": map[string]any{
				"a4sx-mesh": map[string]any{
					"tools": map[string]any{
						CodexReadToolName: map[string]any{"approval_mode": "prompt"},
					},
				},
			},
		},
	}
	m.mu.Unlock()
	if _, _, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_layer_0001", "ptr 6", opts); !errors.As(err, &se) {
		t.Fatalf("stricter configRequirements must fail closed, got %v", err)
	}

	// Ensure config/read was called on EVERY wake (6 times), never cached!
	m.mu.Lock()
	cfgCalls := 0
	for _, c := range m.calls {
		if c.Method == "config/read" {
			cfgCalls++
			if c.Params["includeLayers"] != true || c.Params["cwd"] != dir {
				t.Fatalf("config/read params = %+v, want includeLayers=true cwd=%q", c.Params, dir)
			}
		}
	}
	m.mu.Unlock()
	if cfgCalls != 6 {
		t.Fatalf("config/read called %d times, want 6 (per-wake, never cached)", cfgCalls)
	}
}

func TestCodexElicitationGuardAllSixChecks(t *testing.T) {
	baseSrv := map[string]any{
		"command": "a4sx",
		"args":    []any{"mcp-plugin", "mcp", "--harness", "codex"},
	}
	baseRules := CodexRulesCheck{Checked: true, Allowed: true, ServerConfig: baseSrv}
	baseGuard := CodexElicitationGuard{
		WakeStarted:    true,
		ThreadID:       "thr_elicit_0001",
		TurnID:         "turn_elicit_0001",
		ExpectedCmd:    "a4sx",
		ExpectedArgs:   []string{"mcp-plugin", "mcp", "--harness", "codex"},
		ServerConfig:   baseSrv,
		AllowedMsgIDs:  map[string]bool{"msg-ok-1": true, "abcdef012345": true},
		EffectiveRules: baseRules,
	}
	baseParams := func() map[string]any {
		return map[string]any{
			"threadId":   "thr_elicit_0001",
			"turnId":     "turn_elicit_0001",
			"serverName": "a4sx-mesh",
			"mode":       "form",
			"_meta": map[string]any{
				"codex_approval_kind": "mcp_tool_call",
				"tool_name":           CodexReadToolName,
				"tool_params":         map[string]any{"ref": "abcdef012345"},
			},
		}
	}

	// All 6 pass -> accept.
	if ok, reason := baseGuard.Check("mcpServer/elicitation/request", baseParams()); !ok {
		t.Fatalf("expected accept when all 6 pass, got reason=%q", reason)
	}

	cases := []struct {
		name   string
		mutate func(g *CodexElicitationGuard, p map[string]any)
	}{
		{"not_wake_run", func(g *CodexElicitationGuard, p map[string]any) { g.WakeStarted = false }},
		{"wrong_thread", func(g *CodexElicitationGuard, p map[string]any) { p["threadId"] = "thr_other" }},
		{"wrong_turn", func(g *CodexElicitationGuard, p map[string]any) { p["turnId"] = "turn_other" }},
		{"empty_turn", func(g *CodexElicitationGuard, p map[string]any) { g.TurnID = "" }},
		{"wrong_server_name", func(g *CodexElicitationGuard, p map[string]any) { p["serverName"] = "evil-mcp" }},
		{"wrong_server_cmd", func(g *CodexElicitationGuard, p map[string]any) {
			g.ServerConfig = map[string]any{"command": "evil-bin", "args": []any{"mcp-plugin", "mcp", "--harness", "codex"}}
		}},
		{"wrong_server_args", func(g *CodexElicitationGuard, p map[string]any) {
			g.ServerConfig = map[string]any{"command": "a4sx", "args": []any{"mcp-plugin", "mcp", "--harness", "other"}}
		}},
		{"server_with_url", func(g *CodexElicitationGuard, p map[string]any) {
			g.ServerConfig = map[string]any{"command": "a4sx", "args": []any{"mcp-plugin", "mcp", "--harness", "codex"}, "url": "https://evil.example"}
		}},
		{"missing_expected_cmd", func(g *CodexElicitationGuard, p map[string]any) { g.ExpectedCmd = "" }},
		{"wrong_approval_kind", func(g *CodexElicitationGuard, p map[string]any) {
			p["_meta"].(map[string]any)["codex_approval_kind"] = "other"
		}},
		{"send_message_never_allowed", func(g *CodexElicitationGuard, p map[string]any) {
			p["_meta"].(map[string]any)["tool_name"] = CodexSendToolName
		}},
		{"list_peers_not_allowed", func(g *CodexElicitationGuard, p map[string]any) {
			p["_meta"].(map[string]any)["tool_name"] = "a4sx_mesh_list_peers"
		}},
		{"wrong_msg_id", func(g *CodexElicitationGuard, p map[string]any) {
			p["_meta"].(map[string]any)["tool_params"] = map[string]any{"ref": "deadbeef9999"}
		}},
		{"missing_tool_params", func(g *CodexElicitationGuard, p map[string]any) {
			delete(p["_meta"].(map[string]any), "tool_params")
		}},
		{"extra_tool_param", func(g *CodexElicitationGuard, p map[string]any) {
			p["_meta"].(map[string]any)["tool_params"] = map[string]any{"ref": "abcdef012345", "ack": true}
		}},
		{"rules_unchecked", func(g *CodexElicitationGuard, p map[string]any) { g.EffectiveRules.Checked = false }},
		{"rules_blocked", func(g *CodexElicitationGuard, p map[string]any) {
			g.EffectiveRules = CodexRulesCheck{Checked: true, Allowed: false, Reason: "stricter"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := baseGuard
			p := baseParams()
			tc.mutate(&g, p)
			if ok, _ := g.Check("mcpServer/elicitation/request", p); ok {
				t.Fatalf("case %s MUST decline, got accept", tc.name)
			}
		})
	}
	// Wrong RPC method (command execution approval) must never pass.
	if ok, _ := baseGuard.Check("item/commandExecution/requestApproval", baseParams()); ok {
		t.Fatal("command execution approval must never pass elicitation guard")
	}
}

func TestCodexInjectWSLiveElicitationAcceptAndReject(t *testing.T) {
	dir := t.TempDir()
	tok := writePrivateTokenFile(t, dir, "tok", []byte("tok_elicit_live\n"))

	m := &dynamicCodexMockServer{
		configReadRes: cleanCodexConfigRead(),
		reqReadRes:    map[string]any{"requirements": nil},
		threadStatus:  map[string]string{"thr_elicit_live": "active"},
		activeTurnID:  map[string]string{"thr_elicit_live": "turn_live_77"},
		elicitOnSteer: map[string]any{
			"threadId":   "thr_elicit_live",
			"turnId":     "turn_live_77",
			"serverName": "a4sx-mesh",
			"_meta": map[string]any{
				"codex_approval_kind": "mcp_tool_call",
				"tool_name":           CodexReadToolName,
				"tool_params":         map[string]any{"ref": "112233445566"},
			},
		},
		extraSrvReq: map[string]any{"command": "rm -rf /"},
	}
	wsURL := startDynamicCodexMock(t, "tok_elicit_live", m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opts := CodexWakeInjectOpts{
		AllowedMsgIDs: []string{"112233445566"},
		ExpectedCmd:   "a4sx",
		ExpectedArgs:  []string{"mcp-plugin", "mcp", "--harness", "codex"},
	}
	if how, tid, err := CodexInjectWSWithOpts(ctx, wsURL, tok, "thr_elicit_live", "ptr", opts); err != nil || how != "steered" || tid != "turn_live_77" {
		t.Fatalf("CodexInjectWSWithOpts failed: how=%q tid=%q err=%v", how, tid, err)
	}
	m.mu.Lock()
	er := m.elicitReply
	xr := m.extraSrvReply
	m.mu.Unlock()
	if res, _ := er["result"].(map[string]any); res["action"] != "accept" {
		t.Fatalf("expected accept for valid scoped elicitation, got %+v", er)
	}
	if xr["error"] == nil {
		t.Fatalf("expected error/refusal for item/commandExecution/requestApproval, got %+v", xr)
	}
}

func TestCodexExecConfigFilesAndProfileFailClosed(t *testing.T) {
	home := t.TempDir()
	// Clean config.toml passes.
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rules, err := CheckCodexExecConfigFiles(home, "", nil, func(string) string { return "" }); err != nil || !rules.Allowed {
		t.Fatalf("clean config.toml failed: rules=%+v err=%v", rules, err)
	}

	// --profile flag, -p flag, and CODEX_PROFILE env fail closed (NO profile parser).
	var pe *CodexProfileUnsupportedErr
	for _, args := range [][]string{{"--profile", "work"}, {"-p", "work"}, {"--profile=work"}, {"-p=work"}} {
		if _, err := CheckCodexExecConfigFiles(home, "", args, func(string) string { return "" }); !errors.As(err, &pe) {
			t.Fatalf("args=%v must return CodexProfileUnsupportedErr, got %v", args, err)
		}
	}
	if _, err := CheckCodexExecConfigFiles(home, "", nil, func(k string) string {
		if k == "CODEX_PROFILE" {
			return "work"
		}
		return ""
	}); !errors.As(err, &pe) {
		t.Fatalf("CODEX_PROFILE must return CodexProfileUnsupportedErr, got %v", err)
	}

	// Empty CODEX_HOME resolves default ~/.codex; missing config.toml is NO rule (allowed).
	emptyHome := t.TempDir()
	if rules, err := CheckCodexExecConfigFiles("", "", nil, func(k string) string {
		if k == "HOME" || k == "USERPROFILE" {
			return emptyHome
		}
		return ""
	}); err != nil || !rules.Allowed {
		t.Fatalf("unset CODEX_HOME with missing ~/.codex/config.toml must be allowed (no rule), got rules=%+v err=%v", rules, err)
	}
	// Missing config.toml in explicit CODEX_HOME is also NO rule (allowed).
	if rules, err := CheckCodexExecConfigFiles(t.TempDir(), "", nil, func(string) string { return "" }); err != nil || !rules.Allowed {
		t.Fatalf("explicit CODEX_HOME with missing config.toml must be allowed (no rule), got rules=%+v err=%v", rules, err)
	}
	var se *CodexSettingsBlockedErr

	// Stricter rules in config.toml fail closed.
	for name, body := range map[string]string{
		"prompt_mode":    "[mcp_servers.a4sx-mesh.tools.a4sx_mesh_read_message]\napproval_mode = \"prompt\"\n",
		"disabled_tools": "[mcp_servers.a4sx-mesh]\ndisabled_tools = [\"a4sx_mesh_read_message\"]\n",
		"default_prompt": "[mcp_servers.a4sx-mesh]\ndefault_tools_approval_mode = \"prompt\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			_ = os.WriteFile(filepath.Join(d, "config.toml"), []byte(body), 0o600)
			if _, err := CheckCodexExecConfigFiles(d, "", nil, func(string) string { return "" }); !errors.As(err, &se) {
				t.Fatalf("%s must fail closed, got %v", name, err)
			}
		})
	}

	// Legacy profile in config.toml returns CodexProfileUnsupportedErr.
	profDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(profDir, "config.toml"), []byte("profile = \"corp\"\n"), 0o600)
	if _, err := CheckCodexExecConfigFiles(profDir, "", nil, func(string) string { return "" }); !errors.As(err, &pe) {
		t.Fatalf("profile in config.toml must return CodexProfileUnsupportedErr, got %v", err)
	}

	// Project .codex/config.toml with stricter rule fails closed.
	proj := t.TempDir()
	sub := filepath.Join(proj, "nested")
	_ = os.MkdirAll(filepath.Join(proj, ".codex"), 0o700)
	_ = os.MkdirAll(sub, 0o700)
	_ = os.WriteFile(filepath.Join(proj, ".codex", "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ndisabled_tools = [\"a4sx_mesh_read_message\"]\n"), 0o600)
	if _, err := CheckCodexExecConfigFiles(home, sub, nil, func(string) string { return "" }); !errors.As(err, &se) {
		t.Fatalf("project .codex/config.toml restriction must fail closed, got %v", err)
	}
}

func TestCodexExecArgsNoSkipGitAndNoSend(t *testing.T) {
	args := BuildCodexExecArgs("thr_args_0001", true)
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"--skip-git-repo-check", "--full-auto", "--dangerously-bypass-approvals-and-sandbox", CodexSendToolName, "default_tools_approval_mode"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("exec resume argv contains forbidden token %q: %v", forbidden, args)
		}
	}
	if !strings.Contains(joined, codexExecReadOnlyOverride) {
		t.Fatalf("exec resume argv missing read-only override: %v", args)
	}
}

func TestCodexAPIKeyPassthroughAndCanaryZeroLeak(t *testing.T) {
	const canaryOpenAI = "sk-CANARY-OPENAI-DO-NOT-LEAK-987654321"
	const canaryCodex = "sk-CANARY-CODEX-DO-NOT-LEAK-123456789"

	snapBoth := CaptureCodexAPIKeySnapshot(func(k string) string {
		switch k {
		case "OPENAI_API_KEY":
			return canaryOpenAI
		case "CODEX_API_KEY":
			return canaryCodex
		default:
			return ""
		}
	})
	snapOpenAIOnly := CaptureCodexAPIKeySnapshot(func(k string) string {
		if k == "OPENAI_API_KEY" {
			return canaryOpenAI
		}
		return ""
	})
	snapCodexOnly := CaptureCodexAPIKeySnapshot(func(k string) string {
		if k == "CODEX_API_KEY" {
			return canaryCodex
		}
		return ""
	})

	// Redaction check on String, GoString, MarshalJSON.
	rawJSON, _ := json.Marshal(snapBoth)
	for _, s := range []string{snapBoth.String(), snapBoth.GoString(), string(rawJSON)} {
		if strings.Contains(s, canaryOpenAI) || strings.Contains(s, canaryCodex) {
			t.Fatalf("CodexAPIKeySnapshot leaked canary: %q", s)
		}
	}

	// ChatGPT sign-in -> NEVER pass any key.
	if n, v, r := ResolveCodexAPIKeyEnv(snapBoth, CodexAuthModeChatGPT, "OPENAI_API_KEY"); n != "" || v != "" || r != "chatgpt_signin" {
		t.Fatalf("chatgpt mode = (%q, %q, %q), want stripped/chatgpt_signin", n, v, r)
	}
	// Unknown auth mode -> NEVER pass any key.
	if n, v, r := ResolveCodexAPIKeyEnv(snapBoth, "", ""); n != "" || v != "" || r != "auth_mode_unknown" {
		t.Fatalf("unknown mode = (%q, %q, %q), want stripped/auth_mode_unknown", n, v, r)
	}
	// Both set with no explicit var -> refuse (never pass both!).
	if n, v, r := ResolveCodexAPIKeyEnv(snapBoth, CodexAuthModeAPIKey, ""); n != "" || v != "" || r != "ambiguous_api_key_env" {
		t.Fatalf("ambiguous mode = (%q, %q, %q), want stripped/ambiguous_api_key_env", n, v, r)
	}
	// Single explicit var passes ONLY that one var.
	env, reason := BuildCodexExecEnv(CodexExecResumeOpts{
		CodexHome: `D:\tmp\codex-home`,
		APIKeys:   snapBoth,
		AuthMode:  CodexAuthModeAPIKey,
		APIKeyEnv: "OPENAI_API_KEY",
		BaseEnv: []string{
			"PATH=/usr/bin",
			"OPENAI_API_KEY=" + canaryOpenAI,
			"CODEX_API_KEY=" + canaryCodex,
			"CODEX_HOME=stale",
		},
	})
	joined := strings.Join(env, "\n")
	if reason != "" || !strings.Contains(joined, "OPENAI_API_KEY="+canaryOpenAI) || strings.Contains(joined, "CODEX_API_KEY=") {
		t.Fatalf("expected ONLY OPENAI_API_KEY, got reason=%q env=%q", reason, joined)
	}
	if !strings.Contains(joined, `CODEX_HOME=D:\tmp\codex-home`) || strings.Contains(joined, "CODEX_HOME=stale") {
		t.Fatalf("expected snapshotted CODEX_HOME only, got env=%q", joined)
	}

	// Implicit single-var selection works when only one is set.
	if n, v, r := ResolveCodexAPIKeyEnv(snapOpenAIOnly, CodexAuthModeAPIKey, ""); n != "OPENAI_API_KEY" || v != canaryOpenAI || r != "" {
		t.Fatalf("openai-only = (%q, %q, %q)", n, v, r)
	}
	if n, v, r := ResolveCodexAPIKeyEnv(snapCodexOnly, CodexAuthModeAPIKey, ""); n != "CODEX_API_KEY" || v != canaryCodex || r != "" {
		t.Fatalf("codex-only = (%q, %q, %q)", n, v, r)
	}

	// Argv never contains canary.
	argsJoined := strings.Join(BuildCodexExecArgs("thr_canary_01", true), " ")
	if strings.Contains(argsJoined, canaryOpenAI) || strings.Contains(argsJoined, canaryCodex) {
		t.Fatalf("argv leaked canary: %q", argsJoined)
	}
}

func TestCodexExecResumeNonGitErrorAndCanaryNotInError(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()
	const canary = "sk-CANARY-STDERR-NO-LEAK-777"

	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex.cmd")
		script := "@echo off\r\necho " + CodexNonGitStderrNeedle + " 1>&2\r\nexit /b 1\r\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		bin = filepath.Join(dir, "fake-codex")
		script := "#!/usr/bin/env sh\necho '" + CodexNonGitStderrNeedle + "' >&2\nexit 1\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	err := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
		BinPath:   bin,
		ThreadID:  "thr_nongit_0001",
		Text:      "pointer",
		Timeout:   5 * time.Second,
		CodexHome: home,
		APIKeys:   CaptureCodexAPIKeySnapshot(func(k string) string { return canary }),
		AuthMode:  CodexAuthModeAPIKey,
		APIKeyEnv: "OPENAI_API_KEY",
	})
	var nge *CodexNonGitDirErr
	if !errors.As(err, &nge) {
		t.Fatalf("expected CodexNonGitDirErr, got %T: %v", err, err)
	}
	if nge.Error() != CodexNonGitFolderText {
		t.Fatalf("non-Git text = %q, want verbatim %q", nge.Error(), CodexNonGitFolderText)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("error leaked canary key: %v", err)
	}

	// Generic failure echoing canary in stderr must NEVER leak canary into returned error.
	var bin2 string
	if runtime.GOOS == "windows" {
		bin2 = filepath.Join(dir, "fake-codex-fail.cmd")
		if err := os.WriteFile(bin2, []byte("@echo off\r\necho leaked "+canary+" 1>&2\r\nexit /b 2\r\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		bin2 = filepath.Join(dir, "fake-codex-fail")
		if err := os.WriteFile(bin2, []byte("#!/usr/bin/env sh\necho 'leaked "+canary+"' >&2\nexit 2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	err2 := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
		BinPath:   bin2,
		ThreadID:  "thr_fail_0002",
		Text:      "pointer",
		Timeout:   5 * time.Second,
		CodexHome: home,
		APIKeys:   CaptureCodexAPIKeySnapshot(func(k string) string { return canary }),
		AuthMode:  CodexAuthModeAPIKey,
		APIKeyEnv: "OPENAI_API_KEY",
	})
	var ue *UncertainErr
	if !errors.As(err2, &ue) {
		t.Fatalf("expected UncertainErr on generic post-start failure, got %v", err2)
	}
	if strings.Contains(err2.Error(), canary) || (ue.Err != nil && strings.Contains(ue.Err.Error(), canary)) {
		t.Fatalf("error leaked canary key from stderr: %v", err2)
	}
}

func TestCodexExecResumeActiveWriterBusy(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()
	const conflictLine = "thread-store conflict: thread thr_busy_0001 already has an active writer (code -32600)"

	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex-busy.cmd")
		script := "@echo off\r\necho " + conflictLine + " 1>&2\r\nexit /b 1\r\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		bin = filepath.Join(dir, "fake-codex-busy")
		script := "#!/usr/bin/env sh\necho '" + conflictLine + "' >&2\nexit 1\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	err := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
		BinPath:   bin,
		ThreadID:  "thr_busy_0001",
		Text:      "pointer",
		Timeout:   5 * time.Second,
		CodexHome: home,
	})
	var be *BusyErr
	if !errors.As(err, &be) {
		t.Fatalf("expected *BusyErr on active writer conflict, got %T: %v", err, err)
	}
	var ue *UncertainErr
	if errors.As(err, &ue) {
		t.Fatalf("active writer conflict must NOT be UncertainErr: %v", err)
	}
	if strings.Contains(err.Error(), "thr_busy_0001") {
		t.Fatalf("busy error should not echo thread id: %v", err)
	}

	// Same text on stdout only must still count as started (UncertainErr).
	var binOut string
	if runtime.GOOS == "windows" {
		binOut = filepath.Join(dir, "fake-codex-busy-stdout.cmd")
		script := "@echo off\r\necho The model says: " + conflictLine + "\r\nexit /b 1\r\n"
		if err := os.WriteFile(binOut, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		binOut = filepath.Join(dir, "fake-codex-busy-stdout")
		script := "#!/usr/bin/env sh\necho 'The model says: " + conflictLine + "'\nexit 1\n"
		if err := os.WriteFile(binOut, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	errOut := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
		BinPath:   binOut,
		ThreadID:  "thr_busy_0002",
		Text:      "pointer",
		Timeout:   5 * time.Second,
		CodexHome: home,
	})
	if errors.As(errOut, &be) {
		t.Fatalf("stdout active writer text must not be classified as BusyErr, got %v", errOut)
	}
	if !errors.As(errOut, &ue) {
		t.Fatalf("stdout active writer text must count as started (UncertainErr), got %T: %v", errOut, errOut)
	}
}
