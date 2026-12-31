package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// GrokReadToolName is the exact double-prefixed Go MCP read tool name observed on Grok 1.0.104.
	// Wildcards (e.g. a4sx_mesh__*) are strictly forbidden.
	GrokReadToolName = "a4sx_mesh__a4sx_mesh_read_message"
	// GrokReadAllowRule is the exact single-tool `--allow` argv rule emitted for woken Grok runs
	// when grok_allow_read is ticked. Never written to config.toml; never a wildcard; never send.
	GrokReadAllowRule = "MCPTool(" + GrokReadToolName + ")"
	// GrokSendToolName is the exact double-prefixed Go MCP send tool name observed on Grok 1.0.104.
	// Wildcards (e.g. a4sx_mesh__*) are strictly forbidden.
	GrokSendToolName = "a4sx_mesh__a4sx_mesh_send_message"

	// EnvAutoWakeGrok gates Grok Build auto-wake in mcp-attach (default OFF; only "1" enables).
	EnvAutoWakeGrok = "A4SX_AUTO_WAKE_GROK"
	// EnvGrokWakeBin optionally overrides the absolute path to the `grok` binary.
	EnvGrokWakeBin = "A4SX_GROK_BIN"
	// EnvGrokWakeSessionID binds Grok auto-wake strictly to one 36-char UUID session.
	EnvGrokWakeSessionID = "A4SX_GROK_SESSION_ID"
	// EnvGrokWakeHome optionally specifies GROK_HOME for live-leader wake (`grok agent --leader stdio`).
	EnvGrokWakeHome = "A4SX_GROK_HOME"
	// EnvGrokWakeAuth optionally specifies an absolute GROK_AUTH_PATH.
	EnvGrokWakeAuth = "A4SX_GROK_AUTH"
	// EnvGrokWakeCwd optionally specifies an absolute working directory for resumed turns.
	EnvGrokWakeCwd = "A4SX_GROK_CWD"

	grokWakeWaitDelay = 2 * time.Second
)

var (
	grokStrictUUIDRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	grokPermRequiredRe = regexp.MustCompile(`permission required:\s+(.+?)\s+was not run`)
	// grokAllowArgSet strictly permits ONLY the read tool for `--allow` flags.
	// The send tool is NEVER allowed on woken runs (the proxy always sends the final text itself).
	grokAllowArgSet = map[string]bool{
		GrokReadToolName: true,
	}
	grokKnownToolExactSet = map[string]bool{
		GrokReadToolName: true,
		GrokSendToolName: true,
	}
	// GrokTriedVersions lists the exact Grok Build versions verified for auto-wake.
	// Any other version defaults waking OFF until tried.
	GrokTriedVersions = []string{"1.0.104"}
)

// IsGrokTriedVersion reports whether ver matches an explicitly verified Grok Build version.
// Unlisted, empty, prerelease, or malformed versions return false (default OFF).
func IsGrokTriedVersion(ver string) bool {
	v := strings.TrimSpace(ver)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if v == "" {
		return false
	}
	for _, tried := range GrokTriedVersions {
		if v == tried {
			return true
		}
	}
	return false
}

const grokDraftMaxBytes = 32 * 1024 // matches proxy.AttachTextMax (32 KiB)

// BuildGrokAllowArgs builds the exact single `--allow MCPTool(a4sx_mesh__a4sx_mesh_read_message)`
// argv flag strictly for GrokReadToolName (deduplicated to at most once). The send tool, wildcards,
// unknown names, `--always-approve`, `use_tool`, and caller-supplied wrapper syntax are strictly rejected.
// Never written into Grok's own config.toml.
func BuildGrokAllowArgs(allowTools []string) []string {
	if len(allowTools) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(grokAllowArgSet))
	var args []string
	for _, t := range allowTools {
		name := strings.TrimSpace(t)
		if !grokAllowArgSet[name] || seen[name] {
			continue
		}
		seen[name] = true
		args = append(args, "--allow", GrokReadAllowRule)
	}
	return args
}

// GrokResumeArgs constructs the headless Grok resume command arguments for sessionID.
// When shortResume is true, uses `-r <sid>` (used for one-shot approve-send runs); otherwise `--resume <sid>`.
func GrokResumeArgs(sessionID, prompt string, allowTools []string, shortResume bool) []string {
	flag := "--resume"
	if shortResume {
		flag = "-r"
	}
	args := []string{flag, sessionID, "-p", prompt, "--output-format", "json", "--disable-web-search"}
	args = append(args, BuildGrokAllowArgs(allowTools)...)
	return args
}

func sanitizeGrokToolName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// If stderr includes an exact known tool name, return it verbatim.
	if grokKnownToolExactSet[s] {
		return s
	}
	// Strip control chars and cap length so arbitrary stderr text/command args never leak into logs.
	var b strings.Builder
	b.Grow(min(len(s), 96))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if r == ' ' || r == '\t' || r == '`' {
			break
		}
		b.WriteRune(r)
		if b.Len() >= 96 {
			break
		}
	}
	return b.String()
}

// CaptureGrokDraftExact preserves exact draft bytes (including invisible, bidi, and control chars)
// without silent mutation or stripping. When raw exceeds grokDraftMaxBytes (32 KiB), it truncates
// at a UTF-8 rune boundary and returns truncated=true so callers never silently send partial text.
func CaptureGrokDraftExact(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if len(raw) <= grokDraftMaxBytes {
		return raw, false
	}
	cut := grokDraftMaxBytes
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut], true
}

type grokStartErr struct {
	err error
}

func (e *grokStartErr) Error() string { return e.err.Error() }
func (e *grokStartErr) Unwrap() error { return e.err }

// ValidGrokSessionID reports whether id is a canonical 36-char UUID.
func ValidGrokSessionID(id string) bool {
	return grokStrictUUIDRe.MatchString(id)
}

// GrokWakeConfig configures Grok Build session auto-wake.
type GrokWakeConfig struct {
	Enabled            bool
	Bin                string
	SessionID          string
	GrokHome           string
	GrokAuth           string
	Cwd                string
	Timeout            time.Duration
	PreferLeader       bool
	AllowTools         []string // exact allowlisted tool names passed via repeated --allow (zero wildcards)
	UseShortResumeFlag bool     // when true, passes -r <sid> instead of --resume <sid>

	// ExecResume overrides the headless `--resume` command execution in tests.
	ExecResume func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error)
	// ExecResumeWithStderr overrides headless execution when tests supply stderr as well as stdout.
	ExecResumeWithStderr func(ctx context.Context, bin string, args []string, cwd string, env []string) (stdout, stderr []byte, err error)
	// InjectLeader overrides live ACP leader injection in tests.
	InjectLeader func(exe, home, sessionID, cwd, text, auth string, acceptTimeout time.Duration) (string, error)
}

// GrokWakeResult describes a Grok Build wake attempt, including honest cancellation details.
type GrokWakeResult struct {
	Method         string // "leader" or "resume"
	Detail         string
	SessionID      string
	IsError        bool
	StopReason     string
	Subtype        string
	Text           string
	Cancelled      bool   // true when is_error, stopReason == "cancelled", or permission-required stderr appeared
	CancelledTool  string // sanitized tool name from stderr (never contains peer body/secrets)
	DraftText      string // exact draft bytes for proxy-sent / click-to-send flow (never logged, never mutated)
	DraftTruncated bool   // true when raw draft exceeded grokDraftMaxBytes (32 KiB)
}

// GrokWakeConfigFromEnv builds a GrokWakeConfig from environment variables.
// Auto-wake is OFF by default unless A4SX_AUTO_WAKE_GROK is exactly "1".
func GrokWakeConfigFromEnv(getenv func(string) string) GrokWakeConfig {
	if getenv == nil {
		getenv = os.Getenv
	}
	return GrokWakeConfig{
		Enabled:      getenv(EnvAutoWakeGrok) == "1",
		Bin:          strings.TrimSpace(getenv(EnvGrokWakeBin)),
		SessionID:    strings.TrimSpace(getenv(EnvGrokWakeSessionID)),
		GrokHome:     strings.TrimSpace(getenv(EnvGrokWakeHome)),
		GrokAuth:     strings.TrimSpace(getenv(EnvGrokWakeAuth)),
		Cwd:          strings.TrimSpace(getenv(EnvGrokWakeCwd)),
		Timeout:      WakeTurnLimitFromEnv(getenv),
		PreferLeader: false,
	}
}

func grokWakeEnv(home, auth string, base []string) []string {
	var raw []string
	if home != "" {
		raw = GrokBridgeEnv(home, auth, base)
	} else {
		// Reuse GrokBridgeEnv sanitization, then drop the empty GROK_HOME entry.
		raw = GrokBridgeEnv("", auth, base)
	}
	out := make([]string, 0, len(raw))
	for _, kv := range raw {
		if home == "" && kv == "GROK_HOME=" {
			continue
		}
		// Never leak app-only UI approval token env vars to woken Grok processes.
		if strings.HasPrefix(kv, "A4SX_UI_TOKEN_HANDLE=") || strings.HasPrefix(kv, "A4SX_UI_TOKEN_FD=") || strings.HasPrefix(kv, "A4SX_UI_TOKEN=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func execGrokResumeFull(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	if cwd != "" {
		cmd.Dir = cwd
	}
	out := &codexLimitedBuf{max: GrokLineMax}
	errBuf := &codexLimitedBuf{max: GrokLineMax}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	cmd.WaitDelay = grokWakeWaitDelay
	if err := cmd.Start(); err != nil {
		return nil, nil, &grokStartErr{err: err}
	}
	if err := cmd.Wait(); err != nil {
		return out.buf.Bytes(), errBuf.buf.Bytes(), err
	}
	return out.buf.Bytes(), errBuf.buf.Bytes(), nil
}

// grokResumeParsed holds structured fields parsed from Grok's `--output-format json` stdout + stderr.
type grokResumeParsed struct {
	sessionID     string
	isError       bool
	stopReason    string
	subtype       string
	text          string
	draft         string
	cancelledTool string
}

// parseGrokResumeOutput extracts sessionId, is_error, stopReason, subtype, text, optional draft,
// and permission-required tool name from Grok JSON/NDJSON stdout and stderr.
func parseGrokResumeOutput(stdout, stderr []byte) grokResumeParsed {
	var p grokResumeParsed
	apply := func(b []byte) bool {
		var doc map[string]any
		if json.Unmarshal(b, &doc) != nil || doc == nil {
			return false
		}
		if s, ok := doc["sessionId"].(string); ok && s != "" {
			p.sessionID = s
		} else if s, ok := doc["session_id"].(string); ok && s != "" {
			p.sessionID = s
		}
		if v, ok := doc["is_error"].(bool); ok {
			p.isError = v
		}
		if s, ok := doc["stopReason"].(string); ok && s != "" {
			p.stopReason = s
		} else if s, ok := doc["stop_reason"].(string); ok && s != "" {
			p.stopReason = s
		}
		if s, ok := doc["subtype"].(string); ok && s != "" {
			p.subtype = s
		}
		if s, ok := doc["text"].(string); ok {
			p.text = s
		}
		if s, ok := doc["draft"].(string); ok && s != "" {
			p.draft = s
		}
		return true
	}
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) > 0 && !apply(trimmed) {
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			lb := bytes.TrimSpace(line)
			if len(lb) == 0 {
				continue
			}
			apply(lb)
		}
	}
	if len(stderr) > 0 {
		if m := grokPermRequiredRe.FindSubmatch(stderr); len(m) >= 2 {
			p.cancelledTool = sanitizeGrokToolName(string(m[1]))
		}
	}
	return p
}

// parseGrokResumeSessionID extracts sessionId / session_id from JSON or NDJSON output if present.
func parseGrokResumeSessionID(raw []byte) string {
	return parseGrokResumeOutput(raw, nil).sessionID
}

// GrokWakeSession wakes a specific bound Grok Build session via its documented interfaces:
//  1. Live interactive TUI via ACP leader (`grok agent --leader stdio`) when GROK_HOME has a live private leader.
//  2. Headless CLI session resume (`grok --resume <uuid> -p <prompt> --output-format json`).
//
// Never falls back to `--continue` or bare `--resume`; fails closed on missing/invalid/mismatched session ID.
// After a turn timeout or broken run, reports UncertainErr{Kind: "not_known"}, never RefusedErr.
func GrokWakeSession(ctx context.Context, cfg GrokWakeConfig, prompt string) (GrokWakeResult, error) {
	if !cfg.Enabled {
		return GrokWakeResult{}, &RefusedErr{Kind: "disabled"}
	}
	if cfg.SessionID == "" {
		return GrokWakeResult{}, &RefusedErr{Kind: "unbound"}
	}
	if !ValidGrokSessionID(cfg.SessionID) {
		return GrokWakeResult{}, &RefusedErr{Kind: "bad_session_id"}
	}
	if strings.TrimSpace(prompt) == "" {
		return GrokWakeResult{}, &RefusedErr{Kind: "empty_prompt"}
	}
	if strings.HasPrefix(prompt, "-") {
		return GrokWakeResult{}, &RefusedErr{Kind: "bad_prompt"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bin := cfg.Bin
	if bin != "" {
		if !filepath.IsAbs(bin) {
			return GrokWakeResult{}, &RefusedErr{Kind: "bad_bin"}
		}
	} else {
		var err error
		bin, err = exec.LookPath("grok")
		if err != nil {
			return GrokWakeResult{}, &RefusedErr{Kind: "no_bin"}
		}
	}
	if cfg.Cwd != "" && (utf8.RuneCountInString(cfg.Cwd) > grokCwdMax || !filepath.IsAbs(cfg.Cwd) || grokCwdBadRe.MatchString(cfg.Cwd)) {
		return GrokWakeResult{}, &RefusedErr{Kind: "bad_cwd"}
	}
	if cfg.GrokAuth != "" && !filepath.IsAbs(cfg.GrokAuth) {
		return GrokWakeResult{}, &RefusedErr{Kind: "bad_auth"}
	}

	if cfg.PreferLeader && cfg.GrokHome != "" && filepath.IsAbs(cfg.GrokHome) {
		if GrokLeaderWhy(cfg.GrokHome) == "" && GrokHadTurn(cfg.GrokHome, cfg.SessionID) {
			injectFn := cfg.InjectLeader
			if injectFn == nil {
				injectFn = GrokInject
			}
			how, err := injectFn(bin, cfg.GrokHome, cfg.SessionID, cfg.Cwd, prompt, cfg.GrokAuth, GrokAcceptS)
			if err == nil {
				return GrokWakeResult{Method: "leader", Detail: how, SessionID: cfg.SessionID}, nil
			}
			var ue *UncertainErr
			if errors.As(err, &ue) {
				return GrokWakeResult{}, err
			}
			// RefusedErr or transport error before acceptance: fall back cleanly to headless `--resume`.
		}
	}

	select {
	case grokSlots <- struct{}{}:
		defer func() { <-grokSlots }()
	default:
		return GrokWakeResult{}, &RefusedErr{Kind: "busy"}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = WakeTurnLimitFromEnv(os.Getenv)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := GrokResumeArgs(cfg.SessionID, prompt, cfg.AllowTools, cfg.UseShortResumeFlag)
	env := grokWakeEnv(cfg.GrokHome, cfg.GrokAuth, os.Environ())
	var out, stderr []byte
	var err error
	switch {
	case cfg.ExecResumeWithStderr != nil:
		out, stderr, err = cfg.ExecResumeWithStderr(runCtx, bin, args, cfg.Cwd, env)
	case cfg.ExecResume != nil:
		out, err = cfg.ExecResume(runCtx, bin, args, cfg.Cwd, env)
	default:
		out, stderr, err = execGrokResumeFull(runCtx, bin, args, cfg.Cwd, env)
	}
	if err != nil {
		var se *grokStartErr
		if errors.As(err, &se) {
			return GrokWakeResult{}, &RefusedErr{Kind: "resume_start_failed"}
		}
		return GrokWakeResult{}, &UncertainErr{Kind: "not_known", Err: err}
	}
	parsed := parseGrokResumeOutput(out, stderr)
	if parsed.sessionID != "" && !strings.EqualFold(parsed.sessionID, cfg.SessionID) {
		return GrokWakeResult{}, &RefusedErr{Kind: "session_mismatch"}
	}
	cancelled := parsed.isError || strings.EqualFold(parsed.stopReason, "cancelled") || parsed.cancelledTool != ""
	draft := ""
	draftTruncated := false
	if cancelled && parsed.cancelledTool == GrokSendToolName {
		if parsed.draft != "" {
			draft, draftTruncated = CaptureGrokDraftExact(parsed.draft)
		} else if parsed.text != "" {
			draft, draftTruncated = CaptureGrokDraftExact(parsed.text)
		}
	} else if !cancelled {
		if parsed.draft != "" {
			draft, draftTruncated = CaptureGrokDraftExact(parsed.draft)
		} else if parsed.text != "" {
			draft, draftTruncated = CaptureGrokDraftExact(parsed.text)
		}
	}
	detail := "ok"
	if cancelled {
		detail = "cancelled"
	}
	return GrokWakeResult{
		Method:         "resume",
		Detail:         detail,
		SessionID:      cfg.SessionID,
		IsError:        parsed.isError,
		StopReason:     parsed.stopReason,
		Subtype:        parsed.subtype,
		Text:           parsed.text,
		Cancelled:      cancelled,
		CancelledTool:  parsed.cancelledTool,
		DraftText:      draft,
		DraftTruncated: draftTruncated,
	}, nil
}
