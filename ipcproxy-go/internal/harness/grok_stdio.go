package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	grokStdioDefaultClientName    = "a4sx_grok_stdio"
	grokStdioDefaultClientVersion = "0.1.0"
	grokStdioDefaultInitTimeout   = 15 * time.Second
	grokStdioDefaultTurnTimeout   = 60 * time.Second
	grokStdioDefaultStopTimeout   = 5 * time.Second
	grokStdioVersionTimeout       = 5 * time.Second
)

// GrokStdioConfig configures a direct-child `grok agent --no-leader stdio` session running on StdioCore.
type GrokStdioConfig struct {
	Binary        string
	HomeDir       string
	Cwd           string
	SessionID     string // if set, resumes this session via session/load
	Model         string
	ClientName    string
	ClientVersion string
	Env           []string
	MCPServers    []OpenCodeMCPServer
	InitTimeout   time.Duration
	TurnTimeout   time.Duration
	StopTimeout   time.Duration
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

// GrokTurnResult summarizes one completed Grok ACP prompt turn.
type GrokTurnResult struct {
	SessionID     string
	StopReason    string
	Text          string
	ApprovalsSeen int
}

// GrokStdioSession owns one `grok agent --no-leader stdio` child process on top of the shared StdioCore.
type GrokStdioSession struct {
	cfg       GrokStdioConfig
	version   string
	sessionID string
	core      *StdioCore
}

// GrokStdioVersion runs `<binary> --version` with a short timeout and returns the trimmed version line.
func GrokStdioVersion(ctx context.Context, binary string) (string, error) {
	return StdioCheckVersion(ctx, binary, "Grok", grokStdioVersionTimeout)
}

func isGrokAuthErrorObj(errObj map[string]any) bool {
	if errObj == nil {
		return false
	}
	msg := strings.ToLower(pyStr(errObj["message"]))
	dataStr := ""
	if dm := cxMap(errObj["data"]); dm != nil {
		if phase, _ := dm["phase"].(string); strings.EqualFold(strings.TrimSpace(phase), "auth") {
			return true
		}
		dataStr = strings.ToLower(pyStr(dm["message"]))
	} else if s, ok := errObj["data"].(string); ok {
		dataStr = strings.ToLower(s)
	}
	combined := msg + " " + dataStr
	if strings.Contains(combined, "authentication required") ||
		strings.Contains(combined, "not authenticated") ||
		strings.Contains(combined, "not signed in") ||
		strings.Contains(combined, "grok login") {
		return true
	}
	code, hasCode := errObj["code"].(float64)
	if hasCode && int(code) == -32000 && (strings.Contains(combined, "auth") || strings.Contains(combined, "login")) {
		return true
	}
	return false
}

func grokStdioError(errObj map[string]any) error {
	if isGrokAuthErrorObj(errObj) {
		return errors.New("Grok is not signed in. Run `grok login` and try again.")
	}
	msg := pyStr(errObj["message"])
	if msg == "" {
		if s, ok := errObj["data"].(string); ok {
			msg = s
		}
	}
	return fmt.Errorf("Grok ACP error: %s.", oneSentence(msg))
}

// StartGrokStdio validates config, checks the Grok version, spawns `grok agent --no-leader stdio`
// in an isolated HOME/USERPROFILE/GROK_HOME/XDG_* environment (and Windows Job Object on Windows),
// runs the ACP initialize handshake, and creates or resumes a session.
func StartGrokStdio(ctx context.Context, cfg GrokStdioConfig) (*GrokStdioSession, error) {
	if strings.TrimSpace(cfg.Binary) == "" {
		return nil, errors.New("Grok binary path is empty.")
	}
	if strings.TrimSpace(cfg.HomeDir) == "" {
		return nil, errors.New("Grok isolated home directory path is empty.")
	}
	if cfg.Cwd == "" {
		cfg.Cwd = cfg.HomeDir
	}
	if cfg.ClientName == "" {
		cfg.ClientName = grokStdioDefaultClientName
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = grokStdioDefaultClientVersion
	}
	if cfg.InitTimeout <= 0 {
		cfg.InitTimeout = grokStdioDefaultInitTimeout
	}
	if cfg.TurnTimeout <= 0 {
		cfg.TurnTimeout = grokStdioDefaultTurnTimeout
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = grokStdioDefaultStopTimeout
	}

	grokHome := filepath.Join(cfg.HomeDir, ".grok")
	for _, dir := range []string{cfg.HomeDir, cfg.Cwd, grokHome} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("Could not create Grok directory %s: %s.", dir, oneSentence(err.Error()))
		}
	}

	var version string
	if !cfg.skipVersion {
		v, err := GrokStdioVersion(ctx, cfg.Binary)
		if err != nil {
			return nil, err
		}
		version = v
	}

	args := cfg.testArgs
	if len(args) == 0 {
		args = []string{"agent", "--no-leader", "stdio"}
	}
	extraEnv := make([]string, 0, len(cfg.Env)+1)
	extraEnv = append(extraEnv, "GROK_HOME="+grokHome)
	extraEnv = append(extraEnv, cfg.Env...)
	env := StdioIsolatedEnv(cfg.HomeDir, extraEnv)

	core, err := StartStdioCore(StdioCoreConfig{
		Label:          "Grok ACP",
		Binary:         cfg.Binary,
		Args:           args,
		Cwd:            cfg.Cwd,
		Env:            env,
		StopTimeout:    cfg.StopTimeout,
		OnApproval:     cfg.OnApproval,
		OnNotification: cfg.OnNotification,
		Stderr:         cfg.Stderr,
		ErrorFn:        grokStdioError,
	})
	if err != nil {
		return nil, err
	}

	s := &GrokStdioSession{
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

func (s *GrokStdioSession) SessionID() string { return s.sessionID }
func (s *GrokStdioSession) Version() string   { return s.version }
func (s *GrokStdioSession) PID() int {
	if s == nil || s.core == nil {
		return 0
	}
	return s.core.PID()
}

func (s *GrokStdioSession) initialize(ctx context.Context) error {
	_, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "initialize", map[string]any{
		"protocolVersion": 1,
		"clientInfo": map[string]any{
			"name":    s.cfg.ClientName,
			"version": s.cfg.ClientVersion,
		},
		"clientCapabilities": map[string]any{},
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "grok login") {
			return err
		}
		return fmt.Errorf("Grok initialize failed: %s.", oneSentence(err.Error()))
	}
	return nil
}

func (s *GrokStdioSession) openSession(ctx context.Context) error {
	mcpServers := OpenCodeMCPServersACP(s.cfg.MCPServers)
	if strings.TrimSpace(s.cfg.SessionID) != "" {
		_, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "session/load", map[string]any{
			"sessionId":  s.cfg.SessionID,
			"cwd":        s.cfg.Cwd,
			"mcpServers": mcpServers,
		})
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "grok login") {
				return err
			}
			return fmt.Errorf("Grok session/load failed for %s: %s.", s.cfg.SessionID, oneSentence(err.Error()))
		}
		s.sessionID = s.cfg.SessionID
		return nil
	}

	res, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "session/new", map[string]any{
		"cwd":        s.cfg.Cwd,
		"mcpServers": mcpServers,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "grok login") {
			return err
		}
		return fmt.Errorf("Grok session/new failed: %s.", oneSentence(err.Error()))
	}
	if phase, _ := res["phase"].(string); strings.EqualFold(strings.TrimSpace(phase), "auth") {
		return errors.New("Grok is not signed in. Run `grok login` and try again.")
	}
	sid, _ := res["sessionId"].(string)
	if strings.TrimSpace(sid) == "" {
		return errors.New("Grok session/new returned no sessionId.")
	}
	s.sessionID = sid
	if strings.TrimSpace(s.cfg.Model) != "" {
		_, _, _ = s.core.Call(ctx, s.cfg.InitTimeout, "session/set_model", map[string]any{
			"sessionId": s.sessionID,
			"modelId":   s.cfg.Model,
		})
	}
	return nil
}

// SendTurn sends one user message via ACP session/prompt, collecting streamed
// agent_message_chunk deltas until the matching session/prompt response arrives.
func (s *GrokStdioSession) SendTurn(ctx context.Context, text string) (GrokTurnResult, error) {
	if s.sessionID == "" {
		return GrokTurnResult{}, errors.New("Grok session has no active session ID.")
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
		return GrokTurnResult{SessionID: s.sessionID}, fmt.Errorf("Grok session/prompt write failed: %s.", oneSentence(err.Error()))
	}

	var buf strings.Builder
	approvals := 0
	tctx, cancel := context.WithTimeout(ctx, s.cfg.TurnTimeout)
	defer cancel()

	for {
		select {
		case <-tctx.Done():
			return GrokTurnResult{
				SessionID:     s.sessionID,
				Text:          buf.String(),
				ApprovalsSeen: approvals,
			}, errors.New("Grok turn timed out before session/prompt completed.")
		case ln, ok := <-s.core.ReadCh():
			if !ok {
				return GrokTurnResult{
					SessionID:     s.sessionID,
					Text:          buf.String(),
					ApprovalsSeen: approvals,
				}, errors.New("Grok ACP exited before completing the turn.")
			}
			if ln.Err != nil {
				return GrokTurnResult{SessionID: s.sessionID, ApprovalsSeen: approvals}, ln.Err
			}
			mName, hasMethod := ln.Msg["method"].(string)
			id, hasID := ln.Msg["id"]
			params := cxMap(ln.Msg["params"])

			if hasID && !hasMethod && sameID(id, rid) {
				if ev, hasErr := ln.Msg["error"]; hasErr && ev != nil {
					return GrokTurnResult{
						SessionID:     s.sessionID,
						Text:          buf.String(),
						ApprovalsSeen: approvals,
					}, grokStdioError(cxMap(ev))
				}
				res := cxMap(ln.Msg["result"])
				stopReason, _ := res["stopReason"].(string)
				return GrokTurnResult{
					SessionID:     s.sessionID,
					StopReason:    stopReason,
					Text:          buf.String(),
					ApprovalsSeen: approvals,
				}, nil
			}
			if hasMethod && hasID {
				approvals++
				if err := s.core.HandleServerRequest(id, mName, params); err != nil {
					return GrokTurnResult{SessionID: s.sessionID, ApprovalsSeen: approvals}, err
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

// SendTurnBridge adapts SendTurn to the shared TurnSender bridge interface.
func (s *GrokStdioSession) SendTurnBridge(ctx context.Context, text string) (BridgeTurnResult, error) {
	res, err := s.SendTurn(ctx, text)
	return BridgeTurnResult{
		Text:       res.Text,
		StopReason: res.StopReason,
	}, err
}

// Close closes stdin (EOF), waits up to StopTimeout for a clean exit, then tears down
// the Job Object (Windows) or process group (POSIX) so zero stray child processes remain.
func (s *GrokStdioSession) Close() error {
	if s == nil || s.core == nil {
		return nil
	}
	return s.core.Close()
}
