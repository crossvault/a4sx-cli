package harness

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	codexExecMaxOutput = 64 * 1024
	codexExecWaitDelay = 2 * time.Second

	// Exact per-run `-c` override for `codex exec resume` granting ONLY a4sx_mesh_read_message.
	// NEVER includes a4sx_mesh_send_message or default_tools_approval_mode.
	codexExecReadOnlyOverride = `mcp_servers.a4sx-mesh.tools.a4sx_mesh_read_message.approval_mode="approve"`
)

// CodexTriedVersions lists the exact Codex versions verified for auto-wake.
// Any other version defaults waking OFF until tried or switched on for that cell.
var CodexTriedVersions = []string{"0.180.0"}

// IsCodexTriedVersion reports whether ver matches an explicitly verified Codex version.
// Unlisted, empty, prerelease, or malformed versions return false (default OFF).
func IsCodexTriedVersion(ver string) bool {
	v := strings.TrimSpace(ver)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if v == "" {
		return false
	}
	for _, tried := range CodexTriedVersions {
		if v == tried {
			return true
		}
	}
	return false
}

var (
	errCodexBadThread = errors.New("codex_wake: bad_thread")
	errCodexNoBin     = errors.New("codex_wake: no_bin")
	errCodexEmptyText = errors.New("codex_wake: empty_text")
	// ErrCodexMissingEnv indicates `codex exec resume` failed because a required environment
	// variable (such as OPENAI_API_KEY) was not passed. Never carries any key or env value.
	ErrCodexMissingEnv = errors.New("codex_missing_env")

	// codexActiveWriterLineRe matches ONLY the real Codex pre-start writer-lock conflict error line
	// (verified on codex-cli 0.180.0):
	//   thread-store conflict: thread <id> already has an active writer
	//   Error: thread/resume: thread/resume failed: thread <id> already has an active writer (code -32600)
	// Anchored strictly to the full trimmed line so quoted text in prose cannot match.
	codexActiveWriterLineRe = regexp.MustCompile(`^(?:Error:\s*thread/resume:\s*(?:thread/resume failed:\s*)?|thread-store conflict:\s*)thread\s+[A-Za-z0-9._-]+\s+already has an active writer(?:\s*\(code\s+-?\d+\))?$`)
)

// codexExecTurnStarted reports whether stdout or stderr shows any indicator that a Codex
// exec/resume turn or session has already started.
func codexExecTurnStarted(stdoutText, stderrText string) bool {
	if strings.TrimSpace(stdoutText) != "" {
		return true
	}
	norm := strings.ReplaceAll(stderrText, "\r\n", "\n")
	for _, raw := range strings.Split(norm, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "OpenAI Codex v") ||
			strings.HasPrefix(line, "OpenAI Codex (v") ||
			strings.HasPrefix(line, "--------") ||
			strings.HasPrefix(line, "thread id:") ||
			strings.HasPrefix(line, "session id:") ||
			strings.HasPrefix(line, "hook:") {
			return true
		}
		switch line {
		case "user", "codex", "thinking", "tokens used":
			return true
		}
		if strings.HasPrefix(line, "{") &&
			(strings.Contains(line, `"turn.started"`) ||
				strings.Contains(line, `"thread.started"`) ||
				strings.Contains(line, `"item.`)) {
			return true
		}
	}
	return false
}

// isCodexActiveWriterConflict reports whether a failed `codex exec resume` died pre-start due to
// the real active-writer lock conflict line on stderr, with no turn-start/progress indicator on
// either stdout or stderr.
func isCodexActiveWriterConflict(stdoutText, stderrText string) bool {
	if codexExecTurnStarted(stdoutText, stderrText) {
		return false
	}
	norm := strings.ReplaceAll(stderrText, "\r\n", "\n")
	for _, raw := range strings.Split(norm, "\n") {
		if codexActiveWriterLineRe.MatchString(strings.TrimSpace(raw)) {
			return true
		}
	}
	return false
}

type codexLimitedBuf struct {
	buf bytes.Buffer
	max int
}

func (b *codexLimitedBuf) Write(p []byte) (int, error) {
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

// ValidCodexThreadID reports whether threadID is a strictly safe Codex thread/session ID:
// matches cxThreadIDRe and never starts with '-' (safe against CLI flag injection).
func ValidCodexThreadID(threadID string) bool {
	return cxThreadIDRe.MatchString(threadID) && !strings.HasPrefix(threadID, "-")
}

// CodexWakeInjectOpts configures one hardened app-server wake call.
// Every wake calls config/read (includeLayers: true) + configRequirements/read live (never cached).
type CodexWakeInjectOpts struct {
	Cwd                   string
	AllowedMsgIDs         []string
	ExpectedCmd           string
	ExpectedArgs          []string
	OnElicitationDecision func(accept bool, reason string)
}

// CodexExecResumeOpts configures one hardened `codex exec resume` fallback call.
type CodexExecResumeOpts struct {
	BinPath   string
	ThreadID  string
	Text      string
	Timeout   time.Duration
	CodexHome string              // snapshotted before ScrubCurrentProcessEnv()
	Cwd       string              // optional working directory (for project .codex/config.toml check)
	ExtraArgs []string            // inspected strictly for --profile / -p (no profile-file parser)
	APIKeys   CodexAPIKeySnapshot // captured strictly from a4sx's own startup env before scrub
	AuthMode  string              // "chatgpt" | "api_key" | "unknown" (unknown keeps stripped!)
	APIKeyEnv string              // optional explicit single var ("OPENAI_API_KEY" | "CODEX_API_KEY")
	BaseEnv   []string            // optional base environ (defaults to os.Environ())
	EnvLookup func(string) string // optional env lookup for CODEX_PROFILE check (defaults to os.Getenv)
}

// CodexInjectWS wakes the exact bound Codex thread via the documented `codex app-server`
// WebSocket JSON-RPC interface, checking config/read + configRequirements/read before every wake.
func CodexInjectWS(ctx context.Context, wsURL, tokenFile, threadID, text string) (string, string, error) {
	return CodexInjectWSWithOpts(ctx, wsURL, tokenFile, threadID, text, CodexWakeInjectOpts{})
}

// CodexInjectWSWithOpts wakes the exact bound Codex thread via `codex app-server` WebSocket JSON-RPC
// with per-wake config/read + configRequirements/read verification, read-only per-chat config override,
// and strict 6-check scoped mcpServer/elicitation/request handling.
func CodexInjectWSWithOpts(ctx context.Context, wsURL, tokenFile, threadID, text string, opts CodexWakeInjectOpts) (string, string, error) {
	if !ValidCodexThreadID(threadID) {
		return "", "", errCodexBadThread
	}
	if strings.TrimSpace(text) == "" {
		return "", "", errCodexEmptyText
	}
	c, err := DialCodexWS(ctx, wsURL, tokenFile)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	return codexWakeInjectClient(c, threadID, text, opts)
}

// CodexInjectSock wakes the exact bound Codex thread via a local Unix-socket `codex app-server`,
// checking config/read + configRequirements/read before every wake.
func CodexInjectSock(path, threadID, text string, timeout time.Duration) (string, string, error) {
	return CodexInjectSockWithOpts(path, threadID, text, timeout, CodexWakeInjectOpts{})
}

// CodexInjectSockWithOpts wakes the exact bound Codex thread via a local Unix-socket `codex app-server`
// with per-wake config/read + configRequirements/read verification, read-only per-chat config override,
// and strict 6-check scoped mcpServer/elicitation/request handling.
func CodexInjectSockWithOpts(path, threadID, text string, timeout time.Duration, opts CodexWakeInjectOpts) (string, string, error) {
	if !ValidCodexThreadID(threadID) {
		return "", "", errCodexBadThread
	}
	if strings.TrimSpace(text) == "" {
		return "", "", errCodexEmptyText
	}
	c, err := DialCodex(path, timeout)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	return codexWakeInjectClient(c, threadID, text, opts)
}

// codexWakeInjectClient performs:
//  1. Live config/read (with cwd and includeLayers: true) + configRequirements/read BEFORE EVERY wake.
//  2. If unreadable or any stricter rule exists in merged config, any active layer (disabledReason == null),
//     or requirements: returns *CodexSettingsBlockedErr without granting permission or starting a turn.
//  3. Installs a strict 6-condition CodexElicitationGuard on c.onServerRequest (never accepts non-read tools
//     or command/file approvals).
//  4. Passes ONLY the read-only per-chat config override (`a4sx_mesh_read_message: "approve"`) on
//     thread/resume, leaving config.toml untouched.
func codexWakeInjectClient(c *CodexClient, threadID, text string, opts CodexWakeInjectOpts) (string, string, error) {
	cfgParams := map[string]any{
		"includeLayers":  true,
		"excludeOrigins": false,
	}
	if strings.TrimSpace(opts.Cwd) != "" {
		cfgParams["cwd"] = opts.Cwd
	} else {
		cfgParams["cwd"] = nil
	}
	cfgRes, err := c.Call("config/read", cfgParams)
	if err != nil {
		return "", "", &CodexSettingsBlockedErr{Reason: "config_read_failed"}
	}
	reqRes, err := c.Call("configRequirements/read", map[string]any{})
	if err != nil {
		return "", "", &CodexSettingsBlockedErr{Reason: "config_requirements_read_failed"}
	}
	rules := CheckCodexEffectiveRules(cfgRes, reqRes)
	if !rules.Checked || !rules.Allowed {
		return "", "", &CodexSettingsBlockedErr{Reason: rules.Reason}
	}

	allowedIDs := make(map[string]bool, len(opts.AllowedMsgIDs))
	for _, id := range opts.AllowedMsgIDs {
		if t := strings.TrimSpace(id); t != "" {
			allowedIDs[t] = true
		}
	}
	guard := CodexElicitationGuard{
		WakeStarted:    true,
		ThreadID:       threadID,
		ExpectedCmd:    opts.ExpectedCmd,
		ExpectedArgs:   opts.ExpectedArgs,
		ServerConfig:   rules.ServerConfig,
		AllowedMsgIDs:  allowedIDs,
		EffectiveRules: rules,
	}
	installGuard := func() {
		g := guard
		c.onServerRequest = func(method string, params map[string]any) (any, map[string]any) {
			if method != "mcpServer/elicitation/request" {
				// Never auto-accept commandExecution, fileChange, or any other approval request.
				return nil, map[string]any{"code": -32601, "message": "not served by this client"}
			}
			accept, reason := g.Check(method, params)
			if opts.OnElicitationDecision != nil {
				opts.OnElicitationDecision(accept, reason)
			}
			if accept {
				return map[string]any{"action": "accept", "content": map[string]any{}}, nil
			}
			return map[string]any{"action": "decline"}, nil
		}
	}
	installGuard()
	defer func() { c.onServerRequest = nil }()

	readOnlyCfg := CodexReadOnlyOverrideConfig()
	items := []map[string]any{{"type": "text", "text": text}}
	send := func(method string, params map[string]any) (map[string]any, error) {
		r, err := c.Call(method, params)
		if err != nil {
			var re *RefusedErr
			if errors.As(err, &re) {
				return nil, re
			}
			return nil, &UncertainErr{Kind: "no_answer", Err: err}
		}
		return r, nil
	}
	turnID := func(r map[string]any) string { s, _ := cxMap(r["turn"])["id"].(string); return s }

	res, err := c.Call("thread/resume", map[string]any{"threadId": threadID, "config": readOnlyCfg})
	var th map[string]any
	if err != nil {
		var re *RefusedErr
		if !errors.As(err, &re) || re.Kind != "no_rollout" {
			return "", "", err
		}
		r2, err2 := c.Call("thread/read", map[string]any{"threadId": threadID, "includeTurns": false})
		if err2 != nil {
			if errors.As(err2, new(*RefusedErr)) {
				return "", "", re
			}
			return "", "", err2
		}
		th = cxMap(r2["thread"])
		switch cxMap(th["status"])["type"] {
		case "active":
			r3, err3 := c.Call("thread/resume", map[string]any{"threadId": threadID, "config": readOnlyCfg})
			if err3 != nil {
				return "", "", err3
			}
			th = cxMap(r3["thread"])
		case "idle":
			r, err := send("turn/start", map[string]any{"threadId": threadID, "input": items})
			if err != nil {
				return "", "", err
			}
			tid := turnID(r)
			guard.TurnID = tid
			installGuard()
			return "first", tid, nil
		default:
			return "", "", re
		}
	} else {
		th = cxMap(res["thread"])
	}
	if live := cxLiveTurn(th); live != "" {
		guard.TurnID = live
		installGuard()
		r, err := send("turn/steer", map[string]any{"threadId": threadID, "expectedTurnId": live, "input": items})
		if err == nil {
			tid := turnID(r)
			if tid == "" {
				tid = live
			}
			guard.TurnID = tid
			installGuard()
			return "steered", tid, nil
		}
		if !errors.As(err, new(*RefusedErr)) {
			return "", "", err
		}
		rCheck, errCheck := c.Call("thread/read", map[string]any{"threadId": threadID, "includeTurns": true})
		if errCheck != nil {
			return "", "", errCheck
		}
		if cxLiveTurn(rCheck["thread"]) != "" {
			return "", "", &BusyErr{Msg: "a running turn can't take the message"}
		}
	}
	guard.TurnID = ""
	installGuard()
	r, err := send("turn/start", map[string]any{"threadId": threadID, "input": items})
	if err != nil {
		return "", "", err
	}
	tid := turnID(r)
	guard.TurnID = tid
	installGuard()
	return "started", tid, nil
}

// BuildCodexExecEnv constructs the strictly sanitized child env for `codex exec resume`:
//   - strips all A4SX_, AGENT_MDX_, ANTHROPIC_, CLAUDE_, GROK_, XAI_, OPENAI_, CODEX_ vars
//   - injects CODEX_HOME only from the pre-scrub snapshot (if non-empty)
//   - injects AT MOST ONE API key var (OPENAI_API_KEY or CODEX_API_KEY, never both) strictly
//     when authMode == "api_key" (never ChatGPT sign-in; unknown stays stripped).
//
// Never logs or returns key values in reason.
func BuildCodexExecEnv(opts CodexExecResumeOpts) (env []string, apiKeyReason string) {
	base := opts.BaseEnv
	if base == nil {
		base = os.Environ()
	}
	env = SanitizedCodexExecEnv(base)
	if ch := strings.TrimSpace(opts.CodexHome); ch != "" {
		env = append(env, "CODEX_HOME="+ch)
	}
	varName, varVal, reason := ResolveCodexAPIKeyEnv(opts.APIKeys, opts.AuthMode, opts.APIKeyEnv)
	if varName != "" && varVal != "" {
		env = append(env, varName+"="+varVal)
	}
	return env, reason
}

// BuildCodexExecArgs builds argv for `codex exec resume`:
//   - NEVER includes `--skip-git-repo-check`, `--full-auto`, or `--dangerously-bypass-approvals-and-sandbox`
//   - NEVER grants `a4sx_mesh_send_message`
//   - Grants ONLY `a4sx_mesh_read_message` via `-c` when settings were verified cleanly.
func BuildCodexExecArgs(threadID string, grantReadOnly bool) []string {
	args := []string{"exec", "resume"}
	if grantReadOnly {
		args = append(args, "-c", codexExecReadOnlyOverride)
	}
	args = append(args, threadID, "-")
	return args
}

// CodexExecResume wakes the exact bound Codex session via the documented `codex exec resume`
// CLI subcommand passing text strictly over stdin (never in argv, never via a shell).
func CodexExecResume(ctx context.Context, binPath, threadID, text string, timeout time.Duration) error {
	return CodexExecResumeWithOpts(ctx, CodexExecResumeOpts{
		BinPath:   binPath,
		ThreadID:  threadID,
		Text:      text,
		Timeout:   timeout,
		CodexHome: os.Getenv("CODEX_HOME"),
	})
}

// CodexExecResumeWithOpts runs the hardened `codex exec resume` fallback, discarding stdout.
func CodexExecResumeWithOpts(ctx context.Context, opts CodexExecResumeOpts) error {
	_, err := CodexExecResumeWithOutput(ctx, opts)
	return err
}

// CodexExecResumeWithOutput runs the hardened `codex exec resume` fallback and returns the exact
// stdout text (capped at codexExecMaxOutput) so the proxy can route the woken answer through the
// shared draft/send/approve-send flow:
//   - NO `--skip-git-repo-check`; non-Git stderr returns *CodexNonGitDirErr (not UncertainErr).
//   - Rejects `--profile` / `-p` / `CODEX_PROFILE` / profile in config.toml (*CodexProfileUnsupportedErr).
//   - Checks CODEX_HOME/config.toml (defaulting to ~/.codex; missing file = no rule) and ancestor
//     .codex/config.toml before granting read-only `-c`.
//   - Passes CODEX_HOME snapshot and AT MOST ONE API key env var strictly in child env (never argv/errors).
func CodexExecResumeWithOutput(ctx context.Context, opts CodexExecResumeOpts) (string, error) {
	if strings.TrimSpace(opts.BinPath) == "" {
		return "", errCodexNoBin
	}
	if !ValidCodexThreadID(opts.ThreadID) {
		return "", errCodexBadThread
	}
	if strings.TrimSpace(opts.Text) == "" {
		return "", errCodexEmptyText
	}
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.Getenv
	}
	rules, rerr := CheckCodexExecConfigFiles(opts.CodexHome, opts.Cwd, opts.ExtraArgs, envLookup)
	if rerr != nil {
		return "", rerr
	}
	if !rules.Checked || !rules.Allowed {
		return "", &CodexSettingsBlockedErr{Reason: rules.Reason}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = WakeTurnLimitFromEnv(os.Getenv)
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	args := BuildCodexExecArgs(opts.ThreadID, true)
	cmd := exec.CommandContext(ctx, opts.BinPath, args...)
	if strings.TrimSpace(opts.Cwd) != "" {
		cmd.Dir = opts.Cwd
	}
	cmdEnv, _ := BuildCodexExecEnv(opts)
	cmd.Env = cmdEnv
	cmd.Stdin = strings.NewReader(opts.Text)
	stdoutBuf := &codexLimitedBuf{max: codexExecMaxOutput}
	stderrBuf := &codexLimitedBuf{max: codexExecMaxOutput}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.WaitDelay = codexExecWaitDelay
	if err := cmd.Start(); err != nil {
		return "", err
	}
	if err := cmd.Wait(); err != nil {
		// Match pre-start refusals in stderr ONLY: stdout carries the model's own words, which
		// may quote these texts after the run has already started.
		stdoutText := stdoutBuf.buf.String()
		stderrText := stderrBuf.buf.String()
		if strings.Contains(stderrText, CodexNonGitStderrNeedle) {
			return "", &CodexNonGitDirErr{}
		}
		if strings.Contains(stderrText, "Missing environment variable:") {
			return "", ErrCodexMissingEnv
		}
		if isCodexActiveWriterConflict(stdoutText, stderrText) {
			return "", &BusyErr{Msg: "already has an active writer"}
		}
		return "", &UncertainErr{Kind: "not_known", Err: errors.New("codex_exec_failed")}
	}
	// Trim only trailing CR/LF from stdout while preserving exact draft bytes (incl. hidden/bidi chars).
	return strings.TrimRight(stdoutBuf.buf.String(), "\r\n"), nil
}
