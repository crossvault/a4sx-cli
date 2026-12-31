package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	openCodeStdioDefaultClientName    = "a4sx_opencode_stdio"
	openCodeStdioDefaultClientVersion = "0.1.0"
	openCodeStdioDefaultInitTimeout   = 15 * time.Second
	openCodeStdioDefaultTurnTimeout   = 60 * time.Second
	openCodeStdioDefaultStopTimeout   = 5 * time.Second
	openCodeStdioVersionTimeout       = 5 * time.Second
)

// OpenCodeStdioConfig configures a direct-child `opencode acp` session running on StdioCore.
type OpenCodeStdioConfig struct {
	Binary               string
	HomeDir              string
	Cwd                  string
	SessionID            string // if set, resumes this session via session/load
	Model                string
	ClientName           string
	ClientVersion        string
	Env                  []string
	MCPServers           []OpenCodeMCPServer
	ModelBaseURL         string
	ModelAPIKey          string
	OpenCodeDBPath       string
	FallbackToNewSession bool
	InitTimeout          time.Duration
	TurnTimeout          time.Duration
	StopTimeout          time.Duration
	// OnApproval handles server-to-client permission requests (e.g. session/request_permission).
	// When nil, every server request is strictly refused with JSON-RPC error -32601.
	OnApproval     StdioApprovalFunc
	OnDelta        func(delta string)
	OnNotification func(method string, params map[string]any)
	Stderr         io.Writer

	// unexported fields for unit-testing protocol edge cases with a helper process.
	testArgs    []string
	skipVersion bool
}

// OpenCodeTurnResult summarizes one completed ACP prompt turn.
type OpenCodeTurnResult struct {
	SessionID     string
	StopReason    string
	Text          string
	ApprovalsSeen int
}

// OpenCodeStdioSession owns one `opencode acp` child process on top of the shared StdioCore.
type OpenCodeStdioSession struct {
	cfg           OpenCodeStdioConfig
	version       string
	sessionID     string
	sessionLoaded bool
	turnMu        sync.Mutex
	core          *StdioCore
}

// OpenCodeStdioVersion runs `<binary> --version` with a short timeout and returns the trimmed version line.
func OpenCodeStdioVersion(ctx context.Context, binary string) (string, error) {
	return StdioCheckVersion(ctx, binary, "OpenCode", openCodeStdioVersionTimeout)
}

// StartOpenCodeStdio validates config, checks the OpenCode version, spawns `opencode acp`
// in an isolated HOME/USERPROFILE/XDG_* environment (and Windows Job Object on Windows),
// runs the ACP initialize handshake, and creates or resumes a session.
func StartOpenCodeStdio(ctx context.Context, cfg OpenCodeStdioConfig) (*OpenCodeStdioSession, error) {
	if strings.TrimSpace(cfg.Binary) == "" {
		return nil, errors.New("OpenCode binary path is empty.")
	}
	if strings.TrimSpace(cfg.HomeDir) == "" {
		return nil, errors.New("OpenCode isolated home directory path is empty.")
	}
	if cfg.Cwd == "" {
		cfg.Cwd = cfg.HomeDir
	}
	if cfg.ClientName == "" {
		cfg.ClientName = openCodeStdioDefaultClientName
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = openCodeStdioDefaultClientVersion
	}
	if cfg.InitTimeout <= 0 {
		cfg.InitTimeout = openCodeStdioDefaultInitTimeout
	}
	if cfg.TurnTimeout <= 0 {
		cfg.TurnTimeout = openCodeStdioDefaultTurnTimeout
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = openCodeStdioDefaultStopTimeout
	}

	for _, dir := range []string{cfg.HomeDir, cfg.Cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("Could not create OpenCode directory %s: %s.", dir, oneSentence(err.Error()))
		}
	}

	var version string
	if !cfg.skipVersion {
		v, err := OpenCodeStdioVersion(ctx, cfg.Binary)
		if err != nil {
			return nil, err
		}
		version = v
	}

	args := cfg.testArgs
	if len(args) == 0 {
		args = []string{"acp"}
	}
	extraEnv := buildOpenCodeExtraEnv(cfg)
	env := StdioIsolatedEnv(cfg.HomeDir, extraEnv)

	core, err := StartStdioCore(StdioCoreConfig{
		Label:          "OpenCode ACP",
		Binary:         cfg.Binary,
		Args:           args,
		Cwd:            cfg.Cwd,
		Env:            env,
		StopTimeout:    cfg.StopTimeout,
		OnApproval:     cfg.OnApproval,
		OnNotification: cfg.OnNotification,
		Stderr:         cfg.Stderr,
	})
	if err != nil {
		return nil, err
	}

	s := &OpenCodeStdioSession{
		cfg:     cfg,
		version: version,
		core:    core,
	}
	if err := s.initialize(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.openSession(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *OpenCodeStdioSession) SessionID() string   { return s.sessionID }
func (s *OpenCodeStdioSession) SessionLoaded() bool { return s.sessionLoaded }
func (s *OpenCodeStdioSession) Version() string     { return s.version }
func (s *OpenCodeStdioSession) PID() int {
	if s == nil || s.core == nil {
		return 0
	}
	return s.core.PID()
}

func (s *OpenCodeStdioSession) initialize(ctx context.Context) error {
	_, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "initialize", map[string]any{
		"protocolVersion": 1,
		"clientInfo": map[string]any{
			"name":    s.cfg.ClientName,
			"version": s.cfg.ClientVersion,
		},
		"clientCapabilities": map[string]any{},
	})
	if err != nil {
		return fmt.Errorf("OpenCode initialize failed: %s.", oneSentence(err.Error()))
	}
	return nil
}

func (s *OpenCodeStdioSession) openSession(ctx context.Context) error {
	mcpServers := OpenCodeMCPServersACP(s.cfg.MCPServers)
	if strings.TrimSpace(s.cfg.SessionID) != "" {
		_, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "session/load", map[string]any{
			"sessionId":  s.cfg.SessionID,
			"cwd":        s.cfg.Cwd,
			"mcpServers": mcpServers,
		})
		if err == nil {
			s.sessionID = s.cfg.SessionID
			s.sessionLoaded = true
			return nil
		}
		if !s.cfg.FallbackToNewSession {
			return fmt.Errorf("OpenCode session/load failed for %s: %s.", s.cfg.SessionID, oneSentence(err.Error()))
		}
	}

	res, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "session/new", map[string]any{
		"cwd":        s.cfg.Cwd,
		"mcpServers": mcpServers,
	})
	if err != nil {
		return fmt.Errorf("OpenCode session/new failed: %s.", oneSentence(err.Error()))
	}
	sid, _ := res["sessionId"].(string)
	if strings.TrimSpace(sid) == "" {
		return errors.New("OpenCode session/new returned no sessionId.")
	}
	s.sessionID = sid
	s.sessionLoaded = false
	if strings.TrimSpace(s.cfg.Model) != "" {
		_, _, _ = s.core.Call(ctx, s.cfg.InitTimeout, "session/set_model", map[string]any{
			"sessionId": s.sessionID,
			"modelId":   s.cfg.Model,
		})
	}
	return nil
}

func buildOpenCodeExtraEnv(cfg OpenCodeStdioConfig) []string {
	out := make([]string, 0, len(cfg.Env)+3)
	hasConfigContent := false
	hasDB := false
	for _, kv := range cfg.Env {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			uk := strings.ToUpper(kv[:idx])
			switch uk {
			case "OPENCODE_CONFIG_CONTENT":
				hasConfigContent = true
			case "OPENCODE_DB":
				hasDB = true
			case "NO_PROXY":
				out = append(out, kv[:idx]+"="+appendNoProxyEntries(kv[idx+1:], "127.0.0.1", "localhost"))
				continue
			}
		}
		out = append(out, kv)
	}
	if !hasConfigContent && (strings.TrimSpace(cfg.ModelBaseURL) != "" || len(cfg.MCPServers) > 0) {
		ocCfg := map[string]any{
			"$schema": "https://opencode.ai/config.json",
		}
		if strings.TrimSpace(cfg.ModelBaseURL) != "" {
			apiKey := cfg.ModelAPIKey
			if apiKey == "" {
				apiKey = "local-loopback-key"
			}
			ocCfg["provider"] = map[string]any{
				"anthropic": map[string]any{
					"options": map[string]any{
						"baseURL": cfg.ModelBaseURL,
						"apiKey":  apiKey,
					},
				},
			}
			if strings.TrimSpace(cfg.Model) != "" {
				ocCfg["model"] = cfg.Model
			}
		}
		if mcpBlock := OpenCodeMCPServersConfig(cfg.MCPServers); mcpBlock != nil {
			ocCfg["mcp"] = mcpBlock
		}
		if b, err := json.Marshal(ocCfg); err == nil {
			out = append(out, "OPENCODE_CONFIG_CONTENT="+string(b))
		}
	}
	if !hasDB && strings.TrimSpace(cfg.OpenCodeDBPath) != "" {
		out = append(out, "OPENCODE_DB="+cfg.OpenCodeDBPath)
	}
	return out
}

// SendTurn sends one user message via ACP session/prompt, collecting streamed
// agent_message_chunk deltas until the matching session/prompt response arrives.
// Calls are serialized by turnMu because OpenCode v2.x rejects concurrent prompts.
func (s *OpenCodeStdioSession) SendTurn(ctx context.Context, text string) (OpenCodeTurnResult, error) {
	s.turnMu.Lock()
	defer s.turnMu.Unlock()
	if s.sessionID == "" {
		return OpenCodeTurnResult{}, errors.New("OpenCode session has no active session ID.")
	}
	rid := s.core.NextID()
	if err := s.core.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      rid,
		"method":  "session/prompt",
		"params": map[string]any{
			"sessionId": s.sessionID,
			"prompt": []map[string]any{
				{"type": "text", "text": text},
			},
		},
	}); err != nil {
		return OpenCodeTurnResult{SessionID: s.sessionID}, fmt.Errorf("OpenCode session/prompt write failed: %s.", oneSentence(err.Error()))
	}

	var buf strings.Builder
	approvals := 0
	tctx, cancel := context.WithTimeout(ctx, s.cfg.TurnTimeout)
	defer cancel()

	for {
		select {
		case <-tctx.Done():
			return OpenCodeTurnResult{
				SessionID:     s.sessionID,
				Text:          buf.String(),
				ApprovalsSeen: approvals,
			}, errors.New("OpenCode turn timed out before session/prompt completed.")
		case ln, ok := <-s.core.ReadCh():
			if !ok {
				return OpenCodeTurnResult{
					SessionID:     s.sessionID,
					Text:          buf.String(),
					ApprovalsSeen: approvals,
				}, errors.New("OpenCode ACP exited before completing the turn.")
			}
			if ln.Err != nil {
				return OpenCodeTurnResult{SessionID: s.sessionID, ApprovalsSeen: approvals}, ln.Err
			}
			mName, hasMethod := ln.Msg["method"].(string)
			id, hasID := ln.Msg["id"]
			params := cxMap(ln.Msg["params"])

			if hasID && !hasMethod && sameID(id, rid) {
				if ev, hasErr := ln.Msg["error"]; hasErr && ev != nil {
					e := cxMap(ev)
					return OpenCodeTurnResult{
						SessionID:     s.sessionID,
						Text:          buf.String(),
						ApprovalsSeen: approvals,
					}, fmt.Errorf("OpenCode session/prompt refused: %s.", oneSentence(pyStr(e["message"])))
				}
				res := cxMap(ln.Msg["result"])
				stopReason, _ := res["stopReason"].(string)
				return OpenCodeTurnResult{
					SessionID:     s.sessionID,
					StopReason:    stopReason,
					Text:          buf.String(),
					ApprovalsSeen: approvals,
				}, nil
			}
			if hasMethod && hasID {
				approvals++
				if err := s.core.HandleServerRequest(id, mName, params); err != nil {
					return OpenCodeTurnResult{SessionID: s.sessionID, ApprovalsSeen: approvals}, err
				}
				continue
			}
			if !hasMethod {
				continue
			}
			s.core.NotifyCallback(mName, params)
			if mName == "session/update" {
				upd := cxMap(params["update"])
				if kind, _ := upd["sessionUpdate"].(string); kind == "agent_message_chunk" {
					content := cxMap(upd["content"])
					if t, ok := content["text"].(string); ok && t != "" {
						buf.WriteString(t)
						if s.cfg.OnDelta != nil {
							s.cfg.OnDelta(t)
						}
					}
				}
			}
		}
	}
}

// Close closes stdin (EOF), waits up to StopTimeout for a clean exit, then tears down
// the Job Object (Windows) or process group (POSIX) so zero stray child processes remain.
func (s *OpenCodeStdioSession) Close() error {
	if s == nil || s.core == nil {
		return nil
	}
	return s.core.Close()
}
