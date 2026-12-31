package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	codexStdioDefaultClientName    = "a4sx_codex_stdio"
	codexStdioDefaultClientVersion = "0.1.0"
	codexStdioDefaultInitTimeout   = 10 * time.Second
	codexStdioDefaultTurnTimeout   = 60 * time.Second
	codexStdioDefaultStopTimeout   = 5 * time.Second
	codexStdioVersionTimeout       = 5 * time.Second
)

// CodexStdioConfig configures a direct-child `codex app-server --listen stdio://` session.
type CodexStdioConfig struct {
	Binary         string
	CodexHome      string
	LogDir         string
	Cwd            string
	Model          string
	ModelProvider  string
	ApprovalPolicy string // defaults to "on-request" (never silently "never")
	Sandbox        string // defaults to "read-only"
	ThreadID       string // if set, resumes this thread via thread/resume
	ClientName     string
	ClientVersion  string
	Env            []string
	MCPServers     []OpenCodeMCPServer
	InitTimeout    time.Duration
	TurnTimeout    time.Duration
	StopTimeout    time.Duration
	// OnApproval handles server-to-client approval/permission requests (e.g.
	// item/commandExecution/requestApproval). When nil, every server request is
	// strictly refused with a JSON-RPC error — never quietly allowed.
	OnApproval     func(method string, params map[string]any) (result any, rpcErr map[string]any)
	OnDelta        func(delta string)
	OnNotification func(method string, params map[string]any)
	Stderr         io.Writer

	// unexported fields for unit-testing protocol edge cases with a helper process.
	testArgs    []string
	skipVersion bool
}

// CodexTurnResult summarizes one completed turn.
type CodexTurnResult struct {
	ThreadID      string
	TurnID        string
	Status        string
	Text          string
	DurationMs    int64
	ApprovalsSeen int
}

// CodexStdioSession owns one `codex app-server --listen stdio://` child process
// on top of the shared StdioCore (Windows Job Object with KILL_ON_JOB_CLOSE on
// Windows, or its own session on POSIX).
type CodexStdioSession struct {
	cfg      CodexStdioConfig
	version  string
	threadID string
	core     *StdioCore
}

// CodexStdioVersion runs `<binary> --version` with a short timeout and returns the trimmed version line.
func CodexStdioVersion(ctx context.Context, binary string) (string, error) {
	return StdioCheckVersion(ctx, binary, "Codex", codexStdioVersionTimeout)
}

// StartCodexStdio validates config, checks the Codex version, starts `codex app-server --listen stdio://`
// in an isolated CODEX_HOME (and Windows Job Object on Windows), performs the initialize handshake
// (handling omitted "jsonrpc":"2.0"), and starts or resumes a thread.
func StartCodexStdio(ctx context.Context, cfg CodexStdioConfig) (*CodexStdioSession, error) {
	if strings.TrimSpace(cfg.Binary) == "" {
		return nil, errors.New("Codex binary path is empty.")
	}
	if strings.TrimSpace(cfg.CodexHome) == "" {
		return nil, errors.New("Codex isolated CODEX_HOME path is empty.")
	}
	if cfg.LogDir == "" {
		cfg.LogDir = filepath.Join(cfg.CodexHome, "logs")
	}
	if cfg.Cwd == "" {
		cfg.Cwd = cfg.CodexHome
	}
	if cfg.ClientName == "" {
		cfg.ClientName = codexStdioDefaultClientName
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = codexStdioDefaultClientVersion
	}
	if cfg.ApprovalPolicy == "" {
		cfg.ApprovalPolicy = "on-request"
	}
	if cfg.Sandbox == "" {
		cfg.Sandbox = "read-only"
	}
	if cfg.InitTimeout <= 0 {
		cfg.InitTimeout = codexStdioDefaultInitTimeout
	}
	if cfg.TurnTimeout <= 0 {
		cfg.TurnTimeout = codexStdioDefaultTurnTimeout
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = codexStdioDefaultStopTimeout
	}

	for _, dir := range []string{cfg.CodexHome, cfg.LogDir, cfg.Cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("Could not create Codex directory %s: %s.", dir, oneSentence(err.Error()))
		}
	}

	var version string
	if !cfg.skipVersion {
		v, err := CodexStdioVersion(ctx, cfg.Binary)
		if err != nil {
			return nil, err
		}
		version = v
	}

	args := cfg.testArgs
	if len(args) == 0 {
		args = []string{"app-server", "--listen", "stdio://", "--log-dir", cfg.LogDir}
		args = append(args, CodexMCPConfigArgs(cfg.MCPServers)...)
	}
	envExtra := make([]string, 0, len(cfg.Env)+len(cfg.MCPServers))
	envExtra = append(envExtra, CodexMCPEnv(cfg.MCPServers)...)
	envExtra = append(envExtra, cfg.Env...)
	env := codexStdioEnv(cfg.CodexHome, envExtra)

	core, err := StartStdioCore(StdioCoreConfig{
		Label:          "Codex app-server",
		Binary:         cfg.Binary,
		Args:           args,
		Cwd:            cfg.Cwd,
		Env:            env,
		StopTimeout:    cfg.StopTimeout,
		MaxLineBytes:   CodexRecvMax,
		OnApproval:     cfg.OnApproval,
		OnNotification: cfg.OnNotification,
		Stderr:         cfg.Stderr,
		ErrorFn: func(errObj map[string]any) error {
			return &RefusedErr{Kind: CodexKind(errObj["message"])}
		},
	})
	if err != nil {
		return nil, err
	}

	s := &CodexStdioSession{
		cfg:     cfg,
		version: version,
		core:    core,
	}

	if err := s.initialize(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.core.Notify("initialized", map[string]any{}); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("Codex initialized notification failed: %s.", oneSentence(err.Error()))
	}
	if err := s.openThread(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *CodexStdioSession) ThreadID() string { return s.threadID }
func (s *CodexStdioSession) Version() string  { return s.version }
func (s *CodexStdioSession) PID() int {
	if s == nil || s.core == nil {
		return 0
	}
	return s.core.PID()
}

func codexStdioEnv(codexHome string, extra []string) []string {
	merged := make([]string, 0, len(extra)+1)
	merged = append(merged, "CODEX_HOME="+codexHome)
	merged = append(merged, extra...)
	return StdioIsolatedEnv(codexHome, merged)
}

func (s *CodexStdioSession) initialize(ctx context.Context) error {
	rid := s.core.NextID()
	params := map[string]any{
		"clientInfo": map[string]any{
			"name":    s.cfg.ClientName,
			"version": s.cfg.ClientVersion,
		},
		"capabilities": map[string]any{},
	}
	if err := s.core.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      rid,
		"method":  "initialize",
		"params":  params,
	}); err != nil {
		return fmt.Errorf("Codex initialize request could not be sent: %s.", oneSentence(err.Error()))
	}

	ictx, cancel := context.WithTimeout(ctx, s.cfg.InitTimeout)
	defer cancel()

	for {
		select {
		case <-ictx.Done():
			return errors.New("Codex app-server did not answer initialize before the timeout expired.")
		case ln, ok := <-s.core.ReadCh():
			if !ok {
				return errors.New("Codex app-server exited before answering initialize.")
			}
			if ln.Err != nil {
				return errors.New("Codex app-server sent an unreadable initialize response instead of JSON.")
			}
			// Note: Codex 0.180.0 omits "jsonrpc":"2.0" on stdout responses; do not require it.
			mName, hasMethod := ln.Msg["method"].(string)
			id, hasID := ln.Msg["id"]
			if hasMethod && hasID {
				if err := s.core.HandleServerRequest(id, mName, cxMap(ln.Msg["params"])); err != nil {
					return fmt.Errorf("Codex initialize server request handling failed: %s.", oneSentence(err.Error()))
				}
				continue
			}
			if hasMethod {
				s.core.NotifyCallback(mName, cxMap(ln.Msg["params"]))
				continue
			}
			if !hasID || !sameID(id, rid) {
				return fmt.Errorf("Codex app-server answered initialize with unexpected id %q instead of %d.", pyStr(id), rid)
			}
			if ev, hasErr := ln.Msg["error"]; hasErr && ev != nil {
				e := cxMap(ev)
				return fmt.Errorf("Codex app-server refused initialize: %s.", oneSentence(pyStr(e["message"])))
			}
			res, ok := ln.Msg["result"].(map[string]any)
			if !ok || res == nil {
				return errors.New("Codex app-server returned an initialize response without a result object.")
			}
			return nil
		}
	}
}

func (s *CodexStdioSession) openThread(ctx context.Context) error {
	if s.cfg.ThreadID != "" {
		res, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "thread/resume", map[string]any{
			"threadId":       s.cfg.ThreadID,
			"approvalPolicy": s.cfg.ApprovalPolicy,
			"sandbox":        s.cfg.Sandbox,
		})
		if err != nil {
			return fmt.Errorf("Codex thread/resume failed for %s: %s.", s.cfg.ThreadID, oneSentence(err.Error()))
		}
		th := cxMap(res["thread"])
		tid, _ := th["id"].(string)
		if tid == "" {
			tid = s.cfg.ThreadID
		}
		s.threadID = tid
		return nil
	}

	params := map[string]any{
		"cwd":            s.cfg.Cwd,
		"approvalPolicy": s.cfg.ApprovalPolicy,
		"sandbox":        s.cfg.Sandbox,
	}
	if s.cfg.Model != "" {
		params["model"] = s.cfg.Model
	}
	if s.cfg.ModelProvider != "" {
		params["modelProvider"] = s.cfg.ModelProvider
	}
	res, _, err := s.core.Call(ctx, s.cfg.InitTimeout, "thread/start", params)
	if err != nil {
		return fmt.Errorf("Codex thread/start failed: %s.", oneSentence(err.Error()))
	}
	th := cxMap(res["thread"])
	tid, _ := th["id"].(string)
	if tid == "" {
		return errors.New("Codex thread/start returned no thread ID.")
	}
	s.threadID = tid
	return nil
}

func (s *CodexStdioSession) call(ctx context.Context, timeout time.Duration, method string, params map[string]any) (map[string]any, int, error) {
	return s.core.Call(ctx, timeout, method, params)
}

// SendTurn routes one inbound message into the active thread via turn/start and waits
// for turn/completed, collecting assistant text from item/agentMessage/delta and item/completed.
func (s *CodexStdioSession) SendTurn(ctx context.Context, text string) (CodexTurnResult, error) {
	if s.threadID == "" {
		return CodexTurnResult{}, errors.New("Codex session has no active thread ID.")
	}
	res, approvals, err := s.core.Call(ctx, s.cfg.TurnTimeout, "turn/start", map[string]any{
		"threadId": s.threadID,
		"input": []map[string]any{
			{"type": "text", "text": text},
		},
	})
	if err != nil {
		return CodexTurnResult{ThreadID: s.threadID, ApprovalsSeen: approvals}, err
	}
	turnID, _ := cxMap(res["turn"])["id"].(string)

	var deltaBuf strings.Builder
	var completedText string
	var status string
	var durationMs int64

	tctx, cancel := context.WithTimeout(ctx, s.cfg.TurnTimeout)
	defer cancel()

	for {
		select {
		case <-tctx.Done():
			return CodexTurnResult{
				ThreadID:      s.threadID,
				TurnID:        turnID,
				Text:          firstNonEmpty(completedText, deltaBuf.String()),
				ApprovalsSeen: approvals,
			}, errors.New("Codex turn timed out before turn/completed arrived.")
		case ln, ok := <-s.core.ReadCh():
			if !ok {
				return CodexTurnResult{
					ThreadID:      s.threadID,
					TurnID:        turnID,
					Text:          firstNonEmpty(completedText, deltaBuf.String()),
					ApprovalsSeen: approvals,
				}, errors.New("Codex app-server exited before completing the turn.")
			}
			if ln.Err != nil {
				return CodexTurnResult{ThreadID: s.threadID, TurnID: turnID, ApprovalsSeen: approvals}, ln.Err
			}
			mName, hasMethod := ln.Msg["method"].(string)
			id, hasID := ln.Msg["id"]
			params := cxMap(ln.Msg["params"])
			if hasMethod && hasID {
				approvals++
				if err := s.core.HandleServerRequest(id, mName, params); err != nil {
					return CodexTurnResult{ThreadID: s.threadID, TurnID: turnID, ApprovalsSeen: approvals}, err
				}
				continue
			}
			if !hasMethod {
				continue
			}
			s.core.NotifyCallback(mName, params)
			switch mName {
			case "item/agentMessage/delta":
				if d, ok := params["delta"].(string); ok && d != "" {
					deltaBuf.WriteString(d)
					if s.cfg.OnDelta != nil {
						s.cfg.OnDelta(d)
					}
				}
			case "item/completed":
				item := cxMap(params["item"])
				if itemType, _ := item["type"].(string); itemType == "agentMessage" {
					if t, ok := item["text"].(string); ok && t != "" {
						completedText = t
					}
				}
			case "turn/completed":
				turn := cxMap(params["turn"])
				completedID, _ := turn["id"].(string)
				if turnID != "" && completedID != "" && completedID != turnID {
					continue
				}
				if turnID == "" {
					turnID = completedID
				}
				status, _ = turn["status"].(string)
				if d, ok := turn["durationMs"].(float64); ok {
					durationMs = int64(d)
				}
				if t, ok := turn["text"].(string); ok && t != "" && completedText == "" {
					completedText = t
				}
				if status == "" {
					status = "completed"
				}
				return CodexTurnResult{
					ThreadID:      s.threadID,
					TurnID:        turnID,
					Status:        status,
					Text:          firstNonEmpty(completedText, deltaBuf.String()),
					DurationMs:    durationMs,
					ApprovalsSeen: approvals,
				}, nil
			}
		}
	}
}

// SendTurnBridge adapts SendTurn to the shared TurnSender bridge interface.
func (s *CodexStdioSession) SendTurnBridge(ctx context.Context, text string) (BridgeTurnResult, error) {
	res, err := s.SendTurn(ctx, text)
	return BridgeTurnResult{
		Text:       res.Text,
		StopReason: res.Status,
	}, err
}

// Close closes stdin (EOF), waits up to StopTimeout for a clean exit, then tears down
// the Job Object (Windows) or process group (POSIX) so no stray child processes remain.
func (s *CodexStdioSession) Close() error {
	if s == nil || s.core == nil {
		return nil
	}
	return s.core.Close()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isTOMLBareKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func tomlKey(k string) string {
	if isTOMLBareKey(k) {
		return k
	}
	return strconv.Quote(k)
}

// CodexMCPConfigArgs encodes stdio MCP server definitions as per-session
// `codex app-server -c mcp_servers.<name>.*=...` overrides so the user's
// global `~/.codex/config.toml` is never modified. Secret environment variable
// values are NOT embedded in `-c` argv (where ps/cmdline/logs expose them);
// only variable names are forwarded via `env_vars`, and values must be passed
// in the child process environment via CodexMCPEnv.
func CodexMCPConfigArgs(servers []OpenCodeMCPServer) []string {
	if len(servers) == 0 {
		return nil
	}
	var args []string
	for _, srv := range servers {
		name := strings.TrimSpace(srv.Name)
		cmd := strings.TrimSpace(srv.Command)
		if name == "" || cmd == "" {
			continue
		}
		prefix := "mcp_servers." + tomlKey(name) + "."
		args = append(args, "-c", prefix+"command="+strconv.Quote(cmd))
		if len(srv.Args) > 0 {
			quoted := make([]string, 0, len(srv.Args))
			for _, a := range srv.Args {
				quoted = append(quoted, strconv.Quote(a))
			}
			args = append(args, "-c", prefix+"args=["+strings.Join(quoted, ",")+"]")
		}
		if len(srv.Env) > 0 {
			seen := make(map[string]struct{}, len(srv.Env))
			keys := make([]string, 0, len(srv.Env))
			for _, ev := range srv.Env {
				k := strings.TrimSpace(ev.Name)
				if k == "" {
					continue
				}
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			if len(keys) > 0 {
				quotedKeys := make([]string, 0, len(keys))
				for _, k := range keys {
					quotedKeys = append(quotedKeys, strconv.Quote(k))
				}
				args = append(args, "-c", prefix+"env_vars=["+strings.Join(quotedKeys, ",")+"]")
			}
		}
	}
	return args
}

// CodexMCPEnv returns sorted `KEY=VALUE` entries for all MCP server env vars
// so StartCodexStdio can pass secret values in the child process environment
// instead of `-c` argv.
func CodexMCPEnv(servers []OpenCodeMCPServer) []string {
	if len(servers) == 0 {
		return nil
	}
	envMap := make(map[string]string)
	keys := make([]string, 0)
	for _, srv := range servers {
		if strings.TrimSpace(srv.Name) == "" || strings.TrimSpace(srv.Command) == "" {
			continue
		}
		for _, ev := range srv.Env {
			k := strings.TrimSpace(ev.Name)
			if k == "" {
				continue
			}
			if _, seen := envMap[k]; !seen {
				keys = append(keys, k)
			}
			envMap[k] = ev.Value
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

// ScrubCodexSecrets delegates to ScrubSecrets for backward compatibility.
func ScrubCodexSecrets(s string) string {
	return ScrubSecrets(s)
}
