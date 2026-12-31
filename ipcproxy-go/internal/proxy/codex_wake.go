package proxy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// CodexAutoWakeEnv gates automatic Codex thread wakeup on inbound mesh messages.
	// Default OFF: only exact value "1" enables auto-wake for Codex mcp-attach cells.
	CodexAutoWakeEnv = "A4SX_AUTO_WAKE_CODEX"

	// Official codex app-server / CLI transport configuration env vars (read only when
	// A4SX_AUTO_WAKE_CODEX=1).
	CodexAppServerWSEnv        = "A4SX_CODEX_APP_SERVER_WS"
	CodexAppServerTokenFileEnv = "A4SX_CODEX_APP_SERVER_TOKEN_FILE"
	CodexAppServerSockEnv      = "A4SX_CODEX_APP_SERVER_SOCK"
	CodexExecBinEnv            = "A4SX_CODEX_BIN"

	// Non-secret auth mode declaration env vars (snapshotted before scrub).
	// Default when unset is "unknown", which keeps API keys strictly stripped.
	CodexAuthModeEnv  = "A4SX_CODEX_AUTH_MODE"
	CodexAPIKeyEnvVar = "A4SX_CODEX_API_KEY_ENV"
	CodexCwdEnv       = "A4SX_CODEX_CWD"
)

type codexWakeConfig struct {
	enabled       bool
	wsURL         string
	tokenFile     string
	sockPath      string
	execBin       string
	codexHome     string                      // snapshotted from CODEX_HOME before ScrubCurrentProcessEnv()
	apiKeys       harness.CodexAPIKeySnapshot // captured from a4sx startup env only (unexported/redacted)
	authMode      string                      // "chatgpt" | "api_key" | "unknown"
	apiKeyEnv     string                      // optional single var: "OPENAI_API_KEY" | "CODEX_API_KEY"
	cwd           string                      // optional chat working dir for config/read + .codex check
	execExtraArgs []string                    // inspected for --profile / -p (no profile-file parser)
	timeout       time.Duration               // optional test override; otherwise rpcTimeout/turnTimeout apply
	rpcTimeout    time.Duration               // short startup/handshake/RPC timeout for app-server
	turnTimeout   time.Duration               // long upper turn limit for headless `codex exec resume`
	wakeFn        func(ctx context.Context, threadID, pointer string) (via, how string, err error)
}

func isCodexDisplay(display string) bool {
	return display == "codex" || display == "codex-cli" || display == "codex-desktop"
}

func codexWakeConfigFromEnv(harnessDisplay string) codexWakeConfig {
	return codexWakeConfigFromLookup(os.Getenv, harnessDisplay)
}

func codexWakeConfigFromEnvMap(env map[string]string, harnessDisplay string) codexWakeConfig {
	return codexWakeConfigFromLookup(func(k string) string { return env[k] }, harnessDisplay)
}

func codexWakeConfigFromLookup(getenv func(string) string, harnessDisplay string) codexWakeConfig {
	if !isCodexDisplay(harnessDisplay) || getenv == nil {
		return codexWakeConfig{}
	}
	if strings.TrimSpace(getenv(CodexAutoWakeEnv)) != "1" {
		return codexWakeConfig{}
	}
	return codexWakeConfig{
		enabled:     true,
		wsURL:       strings.TrimSpace(getenv(CodexAppServerWSEnv)),
		tokenFile:   strings.TrimSpace(getenv(CodexAppServerTokenFileEnv)),
		sockPath:    strings.TrimSpace(getenv(CodexAppServerSockEnv)),
		execBin:     strings.TrimSpace(getenv(CodexExecBinEnv)),
		codexHome:   strings.TrimSpace(getenv("CODEX_HOME")),
		apiKeys:     harness.CaptureCodexAPIKeySnapshot(getenv),
		authMode:    harness.NormalizeCodexAuthMode(getenv(CodexAuthModeEnv)),
		apiKeyEnv:   strings.ToUpper(strings.TrimSpace(getenv(CodexAPIKeyEnvVar))),
		cwd:         strings.TrimSpace(getenv(CodexCwdEnv)),
		rpcTimeout:  harness.CodexRPCTimeout,
		turnTimeout: harness.WakeTurnLimitFromEnv(getenv),
	}
}

func (c codexWakeConfig) configured() bool {
	if !c.enabled {
		return false
	}
	if c.wakeFn != nil {
		return true
	}
	// app_server_ws and app_server_sock are intentionally disabled for waking because they
	// do not yield a verified final turn answer text into the shared draft flow and are not
	// version-checked. Only exec_resume is an active wake transport.
	return c.execBin != ""
}

func (ep *mcpAttachEndpoint) setCodexWakeConfig(cfg codexWakeConfig) {
	varName, _, reason := harness.ResolveCodexAPIKeyEnv(cfg.apiKeys, cfg.authMode, cfg.apiKeyEnv)
	ep.mcpMu.Lock()
	ep.codexWake = cfg
	ep.codexAPIKeyPassthrough = varName != ""
	ep.codexAPIKeyReason = reason
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) getCodexWakeConfig() codexWakeConfig {
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.codexWake
}

func (ep *mcpAttachEndpoint) setCodexWakeInFlight(inFlight bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.codexWakeInFlight = inFlight
	ep.mcpMu.Unlock()
}

// checkCodexSendBlock refuses POST /v1/send from ANY woken Codex run without exception,
// mirroring Grok's checkGrokSendGrant so woken Codex turns cannot bypass the shared
// draft / approve-send / auto-send flow.
func (ep *mcpAttachEndpoint) checkCodexSendBlock() (int, string) {
	if ep == nil || !isCodexDisplay(ep.harnessDisplay) {
		return 0, ""
	}
	ep.mcpMu.Lock()
	inFlight := ep.codexWakeInFlight
	ep.mcpMu.Unlock()
	if inFlight {
		if ep.p != nil {
			ep.p.Event("codex_send_refused", "reason", "send_not_allowed")
		}
		return 403, "send_not_allowed"
	}
	return 0, ""
}

func (ep *mcpAttachEndpoint) setCodexReadStatus(blocked bool, statusText string) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.codexReadBlocked = blocked
	ep.codexReadStatus = statusText
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) setCodexVersionState(ver string, unreadable bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.codexUntriedVersion = ver
	ep.codexVersionUnreadable = unreadable
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) codexWakeEnabled() bool {
	if ep == nil || !isCodexDisplay(ep.harnessDisplay) {
		return false
	}
	return ep.getCodexWakeConfig().enabled
}

func (ep *mcpAttachEndpoint) codexWakeReady() bool {
	if ep == nil || !isCodexDisplay(ep.harnessDisplay) {
		return false
	}
	return ep.getCodexWakeConfig().configured()
}

// boundCodexThreadID resolves the SINGLE approved Codex thread/conversation ID bound to this
// cell (ep.iid) in bindings.json. Fails closed on missing, ambiguous, or invalid thread IDs.
// Never discovers or wakes another thread.
func (ep *mcpAttachEndpoint) boundCodexThreadID() (string, string) {
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	if b == nil {
		return "", "no_binding"
	}
	sess, _ := b["sessions"].(map[string]any)
	if len(sess) == 0 {
		return "", "no_binding"
	}
	var matches []string
	for tid, raw := range sess {
		ent, _ := raw.(map[string]any)
		if ent == nil {
			continue
		}
		if ent["instance_id"] != ep.iid {
			continue
		}
		h, _ := ent["harness"].(string)
		if !isCodexDisplay(h) {
			continue
		}
		if pk, _ := ent["proxy_kind"].(string); pk != "" && NormalizeMCPHarnessKind(pk) != MCPAttachHarness {
			continue
		}
		matches = append(matches, tid)
	}
	switch len(matches) {
	case 0:
		return "", "no_binding"
	case 1:
		if !harness.ValidCodexThreadID(matches[0]) {
			return "", "bad_thread_id"
		}
		return matches[0], ""
	default:
		return "", "ambiguous_binding"
	}
}

// codexWakeController serializes background Codex wakes for a single cell (strictly one turn at a
// time; later messages stay in the durable inbox and coalesce into at most one pending wake).
type codexWakeController struct {
	ep *mcpAttachEndpoint

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.Mutex
	running    bool
	pending    bool
	pendMsgID  string
	pendRef    string
	stopped    bool
	activeDone func(wakeOutcome)
	pendDone   func(wakeOutcome)
}

func newCodexWakeController(ep *mcpAttachEndpoint) *codexWakeController {
	ctx, cancel := context.WithCancel(context.Background())
	return &codexWakeController{
		ep:     ep,
		ctx:    ctx,
		cancel: cancel,
	}
}

func (c *codexWakeController) stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.stopped = true
	c.pending = false
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
}

func (c *codexWakeController) trigger(msgID, shortRef string) {
	c.triggerWithDone(msgID, shortRef, nil)
}

func (c *codexWakeController) triggerWithDone(msgID, shortRef string, onDone func(ok bool)) {
	c.triggerWithOutcome(msgID, shortRef, wrapWakeDone(onDone))
}

func (c *codexWakeController) triggerWithOutcome(msgID, shortRef string, onDone func(wakeOutcome)) {
	if c == nil || c.ep == nil {
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
		if reason != "" {
			c.ep.p.Event("codex_wake_skipped", "reason", reason, "msg_id", msgID)
		}
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if c.running {
		replaced := c.pendDone
		c.pending = true
		c.pendMsgID = msgID
		c.pendRef = shortRef
		c.pendDone = onDone
		c.mu.Unlock()
		if replaced != nil {
			replaced(wakeOutcome{replaced: true})
		}
		return
	}
	c.running = true
	c.activeDone = onDone
	c.wg.Add(1)
	c.mu.Unlock()
	go c.runLoop(msgID, shortRef)
}

func (c *codexWakeController) finishAll(activeOut wakeOutcome) {
	c.mu.Lock()
	active := c.activeDone
	pend := c.pendDone
	c.activeDone = nil
	c.pendDone = nil
	c.pending = false
	c.pendMsgID = ""
	c.pendRef = ""
	c.running = false
	c.mu.Unlock()
	if active != nil {
		active(activeOut)
	}
	if pend != nil {
		pend(wakeOutcome{})
	}
}

func (c *codexWakeController) runLoop(msgID, shortRef string) {
	defer c.wg.Done()
	curMsgID, curRef := msgID, shortRef
	for {
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			c.finishAll(wakeOutcome{})
			return
		}
		c.mu.Unlock()

		// Re-check live per-cell wake policy immediately before every external wake call.
		if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
			c.ep.p.Event("codex_wake_skipped", "reason", reason, "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		if c.ep.wakeLimiter != nil && !c.ep.wakeLimiter.allow() {
			c.ep.p.Event("codex_wake_skipped", "reason", "rate_limited", "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		if c.ep.pendingDraftsFull() {
			c.ep.p.Event("codex_wake_skipped", "reason", "pending_drafts_full", "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		wokeOK := false
		wakeSucceeded := false
		pointer, perr := agyattach.FormatPointer(curRef)
		if perr != nil {
			c.ep.p.Event("codex_wake_failed", "msg_id", curMsgID, "reason", "bad_pointer")
		} else {
			cfg := c.ep.getCodexWakeConfig()
			// Always check tried Codex version (or exact per-cell wake_allowed_untried_version) whenever exec runs.
			if cfg.wakeFn == nil && cfg.execBin != "" {
				ver := harness.ProbeBinaryVersion(c.ctx, cfg.execBin, nil)
				if !c.ep.isWakeVersionAllowed(ver, harness.IsCodexTriedVersion) {
					if ver == "" {
						c.ep.setCodexVersionState("", true)
						c.ep.p.Event("codex_wake_skipped", "reason", "codex_version_unreadable", "msg_id", curMsgID)
					} else {
						c.ep.setCodexVersionState(ver, false)
						c.ep.p.Event("codex_wake_skipped", "reason", "codex_untried_version", "version", ver, "msg_id", curMsgID)
					}
					c.finishAll(wakeOutcome{})
					return
				}
				c.ep.setCodexVersionState("", false)
			}
			targetSender, _ := c.ep.inbox.PeerOf(curMsgID)
			var (
				via       string
				how       string
				rawDraft  string
				reason    string
				uncertain bool
			)
			func() {
				c.ep.setCodexWakeInFlight(true)
				defer c.ep.setCodexWakeInFlight(false)
				via, how, rawDraft, reason, uncertain = c.ep.wakeCodexBoundThreadWithDraftCtx(c.ctx, curMsgID, curRef, pointer)
			}()
			switch {
			case reason == "":
				wokeOK = true
				wakeSucceeded = true
				c.ep.setCodexReadStatus(false, "")
				c.ep.p.Event("codex_wake_ok", "msg_id", curMsgID, "wake_via", via, "wake_how", how)
				if curMsgID != "" && rawDraft != "" {
					readAfter, readErr := c.ep.inbox.IsReadFrom(curMsgID, targetSender)
					if readErr == nil && readAfter {
						draft, truncated := harness.CaptureGrokDraftExact(rawDraft)
						// Feed straight into the single shared pending-draft / approve-send / auto-send flow.
						c.ep.handleWakeAnswer(curMsgID, targetSender, "codex", draft, truncated, c.ep.readCellAutoSend())
					}
				}
			case reason == "codex_read_blocked":
				c.ep.setCodexReadStatus(true, harness.CodexReadBlockedText)
				c.ep.p.Event("codex_read_blocked", "msg_id", curMsgID, "wake_via", nilIfEmpty(via))
			case reason == "profile_unsupported":
				c.ep.setCodexReadStatus(true, harness.CodexReadBlockedText)
				c.ep.p.Event("codex_wake_failed", "msg_id", curMsgID, "reason", reason, "wake_via", nilIfEmpty(via))
			case reason == "non_git_folder":
				c.ep.setCodexReadStatus(false, harness.CodexNonGitFolderText)
				c.ep.p.Event("codex_wake_failed", "msg_id", curMsgID, "reason", reason, "wake_via", nilIfEmpty(via))
			case uncertain:
				// Process started (failed exec or timeout after start): count toward WakeBrake.
				// Pre-start checks (version gate, codex_read_blocked, profile_unsupported,
				// non_git_folder, codex_missing_env, pending_drafts_full, cmd.Start error) stay uncounted.
				wokeOK = true
				c.ep.p.Event("codex_wake_unknown", "state", "unknown", "reason", "not_known", "msg_id", curMsgID, "wake_via", nilIfEmpty(via))
			default:
				c.ep.p.Event("codex_wake_failed", "msg_id", curMsgID, "reason", reason, "wake_via", nilIfEmpty(via))
			}
		}

		out := wakeOutcome{brakeOK: wokeOK, announced: wakeSucceeded, started: true}

		// If waking was turned OFF mid-flight, clear pending immediately so no follow-up wake runs.
		stillEnabled, _ := c.ep.effectiveAutoWake()
		c.mu.Lock()
		active := c.activeDone
		c.activeDone = nil
		if c.stopped || !c.pending || !stillEnabled {
			pend := c.pendDone
			c.pendDone = nil
			c.pending = false
			c.pendMsgID = ""
			c.pendRef = ""
			c.running = false
			c.mu.Unlock()
			if active != nil {
				active(out)
			}
			if pend != nil {
				pend(wakeOutcome{})
			}
			return
		}
		curMsgID = c.pendMsgID
		curRef = c.pendRef
		c.activeDone = c.pendDone
		c.pendDone = nil
		c.pending = false
		c.pendMsgID = ""
		c.pendRef = ""
		c.mu.Unlock()
		if active != nil {
			active(out)
		}
	}
}

func (ep *mcpAttachEndpoint) maybeWakeCodex(msgID, shortRef string) {
	if ep == nil || ep.codexWakeCtrl == nil || !ep.codexWakeEnabled() {
		return
	}
	ep.codexWakeCtrl.trigger(msgID, shortRef)
}

// wakeCodexBoundThreadCtx wakes ONLY this cell's strictly bound Codex thread with a fixed pointer
// notice using the documented Codex interface (app-server WS/Unix JSON-RPC primary with per-wake
// config/read, or small `codex exec resume` fallback).
// Returns (via, how, failReason, uncertain); failReason == "" on success.
func (ep *mcpAttachEndpoint) wakeCodexBoundThreadCtx(parentCtx context.Context, msgID, shortRef, pointer string) (string, string, string, bool) {
	via, how, _, reason, uncertain := ep.wakeCodexBoundThreadWithDraftCtx(parentCtx, msgID, shortRef, pointer)
	return via, how, reason, uncertain
}

// wakeCodexBoundThreadWithDraftCtx is wakeCodexBoundThreadCtx plus captured final answer text
// (from `codex exec resume` stdout) for routing through the shared draft/send/approve-send flow.
func (ep *mcpAttachEndpoint) wakeCodexBoundThreadWithDraftCtx(parentCtx context.Context, msgID, shortRef, pointer string) (string, string, string, string, bool) {
	cfg := ep.getCodexWakeConfig()
	if !cfg.enabled || !isCodexDisplay(ep.harnessDisplay) {
		return "", "", "", "disabled", false
	}
	if !cfg.configured() {
		return "", "", "", "not_configured", false
	}
	threadID, bindErr := ep.boundCodexThreadID()
	if bindErr != "" {
		return "", "", "", bindErr, false
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	turnTimeout := cfg.turnTimeout
	if turnTimeout <= 0 {
		if cfg.timeout > 0 {
			turnTimeout = cfg.timeout
		} else {
			turnTimeout = harness.WakeTurnLimitFromEnv(os.Getenv)
		}
	}

	var (
		via      string
		how      string
		rawDraft string
		err      error
	)
	switch {
	case cfg.wakeFn != nil:
		ctx, cancel := context.WithTimeout(parentCtx, turnTimeout)
		defer cancel()
		via, how, err = cfg.wakeFn(ctx, threadID, pointer)
	case cfg.execBin != "":
		via = "exec_resume"
		how = "exec"
		ctx, cancel := context.WithTimeout(parentCtx, turnTimeout)
		defer cancel()
		rawDraft, err = harness.CodexExecResumeWithOutput(ctx, harness.CodexExecResumeOpts{
			BinPath:   cfg.execBin,
			ThreadID:  threadID,
			Text:      pointer,
			Timeout:   turnTimeout,
			CodexHome: cfg.codexHome,
			Cwd:       cfg.cwd,
			ExtraArgs: cfg.execExtraArgs,
			APIKeys:   cfg.apiKeys,
			AuthMode:  cfg.authMode,
			APIKeyEnv: cfg.apiKeyEnv,
		})
	case cfg.wsURL != "" && cfg.tokenFile != "":
		// app_server_ws is disabled for waking: not version-checked and yields no verified final answer text.
		return "", "", "", "app_server_ws_disabled", false
	case cfg.sockPath != "":
		// app_server_sock is disabled for waking: codexWakeInjectClient is fire-and-forget and
		// does not yield a verified final turn answer text into the shared draft flow.
		return "", "", "", "app_server_sock_disabled", false
	default:
		return "", "", "", "not_configured", false
	}
	if err != nil {
		var ue *harness.UncertainErr
		if errors.As(err, &ue) {
			return via, "", "", "not_known", true
		}
		return via, "", "", classifyCodexWakeErr(err), false
	}
	return via, how, rawDraft, "", false
}

func classifyCodexWakeErr(err error) string {
	var se *harness.CodexSettingsBlockedErr
	if errors.As(err, &se) {
		return "codex_read_blocked"
	}
	var pe *harness.CodexProfileUnsupportedErr
	if errors.As(err, &pe) {
		return "profile_unsupported"
	}
	var nge *harness.CodexNonGitDirErr
	if errors.As(err, &nge) {
		return "non_git_folder"
	}
	if errors.Is(err, harness.ErrCodexMissingEnv) {
		return "codex_missing_env"
	}
	var be *harness.BusyErr
	if errors.As(err, &be) {
		return "codex_busy"
	}
	var re *harness.RefusedErr
	if errors.As(err, &re) {
		return "codex_refused:" + re.Kind
	}
	var ue *harness.UncertainErr
	if errors.As(err, &ue) {
		return "not_known"
	}
	return "unreachable:" + pf.PyErrName(err)
}
