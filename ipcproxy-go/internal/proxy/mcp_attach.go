package proxy

// mcp-attach (§41.K.3-§41.K.4): pull-capable MCP host adapter (Claude Desktop Chat tab, Cursor,
// Codex, etc.). Embeds attachEndpoint to reuse §41.I identity, peer list, mesh state, and outbound
// send validation without modifying attach.go, adding a durable per-cell private inbox (MCPInbox)
// and loopback inbox HTTP endpoints:
//   - GET  /v1/inbox
//   - GET  /v1/inbox/{msg_id}
//   - POST /v1/inbox/{msg_id}/ack

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	// MCPAttachHarness is the --harness-kind value for pull-capable MCP hosts (§41.K.3-§41.K.4).
	MCPAttachHarness          = "mcp-attach"
	mcpAttachHarnessAlias     = "mcp_attach"
	maxMCPNotices             = 16
	noticeRefusedWakeInterval = 10 * time.Minute
)

// §41.K.1.2: exact --harness display regex: lowercase alphanumeric + hyphen, 1..32 chars.
var mcpHarnessDisplayRe = regexp.MustCompile(`\A[a-z0-9][a-z0-9-]{0,31}\z`)

// NormalizeMCPHarnessKind accepts both "mcp-attach" and "mcp_attach".
func NormalizeMCPHarnessKind(kind string) string {
	if kind == mcpAttachHarnessAlias {
		return MCPAttachHarness
	}
	return kind
}

// ValidMCPHarnessDisplay reports whether name is a safe optional --harness display label,
// rejecting raw internal proxy kinds (`mcp-attach`, `mcp_attach`).
func ValidMCPHarnessDisplay(name string) bool {
	if name == "" {
		return true
	}
	if name == MCPAttachHarness || name == mcpAttachHarnessAlias {
		return false
	}
	return mcpHarnessDisplayRe.MatchString(name)
}

type mcpLocalNotice struct {
	MsgID      string
	From       string
	Text       string
	ReceivedAt string
}

type mcpAttachEndpoint struct {
	*attachEndpoint
	inbox          *MCPInbox
	harnessDisplay string
	lnAddr         net.Addr

	mcpMu              sync.Mutex
	notices            []mcpLocalNotice
	wakeLimiter        *wakeRateLimiter
	codexWake          codexWakeConfig
	codexWakeCtrl      *codexWakeController
	grokWake           harness.GrokWakeConfig
	grokWakeCtrl       *grokWakeController
	openCodeWaker      *OpenCodeWaker
	openCodeWakeCtrl   *openCodeWakeController
	cursorWake         *cursorWakeController
	cellsPath          string
	globalWakeEnv      map[string]string
	lastPolicyErr      bool
	wakeBrake          *WakeBrake
	brakeBaseCfg       WakeBrakeConfig
	brakeTimers        map[string]*time.Timer
	brakeStopped       bool
	drainWG            sync.WaitGroup
	drainActive        int
	drainDone          chan struct{}
	storedWhileWakeOff atomic.Bool
	wakeTries          map[string]int  // per-msg_id wake attempts for the life of the process (cap maxWakeTriesPerMsg)
	inFlightMsgs       map[string]bool // prevents concurrent duplicate wakes for the same msg_id (even when WakeBrake is off)
	refusedNoticeLast  map[string]time.Time
	noticeClock        func() time.Time
	shutdownFn         func() // test hook; defaults to ep.p.Shutdown

	// App-only 32-byte hex UI approval token. STRICTLY in-memory:
	// NEVER written to attach/cells/<iid>.json or any file on disk,
	// NEVER passed to plugins, CLI tools, or woken Grok processes,
	// and NEVER falls back to ep.token.
	uiToken string

	// Grok wake permission runtime state (strictly in-memory; never persisted across restart).
	grokWakeInFlight      bool
	grokReadBlocked       bool
	grokReadBlockedPerm   cli.GrokPermPolicy
	grokReadCancelStreak  int
	grokUntriedVersion    string
	grokVersionUnreadable bool
	grokKnownWriters      map[string]bool
	grokNewWriters        []string

	// Shared pending-draft / approve-send / discard state for Grok, OpenCode, AND Codex
	// (strictly in-memory; keyed by waking_msg_id, bounded by maxPendingWakeDrafts = 32).
	pendingDrafts       map[string]pendingWakeDraft
	pendingDraftOrder   []string // FIFO insertion order of active waking_msg_ids
	sentDrafts          map[string]sentWakeDraftRec
	pendingDraftNoticed map[string]bool
	lastAutoSent        *autoSentWakeRec

	// Codex wake runtime status (never contains API key bytes).
	codexWakeInFlight      bool
	codexReadBlocked       bool
	codexReadStatus        string
	codexUntriedVersion    string
	codexVersionUnreadable bool
	codexAPIKeyPassthrough bool
	codexAPIKeyReason      string
}

// NewUIToken generates a fresh 32-byte (64 hex char) app-only UI approval token.
func NewUIToken() string {
	return cli.NewUIToken()
}

func validUITokenShape(tok string) bool {
	return cli.ValidUITokenShape(tok)
}

// readUITokenFromPipeEnv reads an optional app-only UI token from the OS-specific inherited
// pipe env var (Windows: A4SX_UI_TOKEN_HANDLE; Unix: A4SX_UI_TOKEN_FD), closes the handle/fd
// immediately, and scrubs all A4SX_UI_TOKEN* env vars.
func readUITokenFromPipeEnv() string {
	return cli.ReadUITokenFromPipeEnv()
}

func (ep *mcpAttachEndpoint) setUIToken(tok string) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	if validUITokenShape(tok) {
		ep.uiToken = tok
	} else {
		ep.uiToken = ""
	}
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) getUIToken() string {
	if ep == nil {
		return ""
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.uiToken
}

func (ep *mcpAttachEndpoint) hasUIToken() bool {
	return ep.getUIToken() != ""
}

// isUIApprovalRoute reports whether path requires the separate app-only uiToken (never ep.token).
// Only /v1/wake/approve-send requires the app-only uiToken; deliver-now and reset-read-block
// accept the normal cell token (ep.token) and still enforce Host and Origin checks in ServeHTTP.
func isUIApprovalRoute(path string) bool {
	return path == "/v1/wake/approve-send"
}

// requireUIToken enforces the separate in-memory uiToken on human-click routes.
// Returns 403 approval_unavailable when no uiToken was provided (CLI/watchdog proxy),
// or 401 unauthorized on missing/mismatched tokens (including ep.token).
func (ep *mcpAttachEndpoint) requireUIToken(w http.ResponseWriter, r *http.Request) bool {
	uiTok := ep.getUIToken()
	if uiTok == "" {
		mcpErr(w, 403, "approval_unavailable")
		return false
	}
	tok, okBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !okBearer || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(uiTok)) != 1 {
		mcpErr(w, 401, "unauthorized")
		return false
	}
	return true
}

// sendWithMsgID sends a message using the exact caller-supplied msgID (for idempotent draft sends/retries).
func (ep *mcpAttachEndpoint) sendWithMsgID(to, text any, msgID string, pid int, start string, notices bool) (int, pyjson.Obj) {
	p := ep.p
	toS, ok1 := to.(string)
	textS, ok2 := text.(string)
	if !ok1 || !ok2 || toS == "" || len(toS) > 128 || strings.TrimSpace(textS) == "" || msgID == "" {
		return 400, pyjson.Obj{{K: "error", V: "bad"}}
	}
	if len(textS) > AttachTextMax {
		return 413, pyjson.Obj{{K: "error", V: "too_large"}}
	}
	if strings.Contains(textS, EnvTag) {
		return 400, pyjson.Obj{{K: "error", V: "bad"}}
	}
	if ready, ans, hasCap := ep.waitForPeer(toS, msgID); !ready {
		if hasCap {
			return 200, ans
		}
		return 404, pyjson.Obj{{K: "error", V: "no_peer"}}
	}
	ans := pyjson.Obj{{K: "ok", V: true}, {K: "msg_id", V: msgID}}
	return 200, p.sendForTool(toS, textS, msgID, pid, start, notices).into(ans, notices)
}

func (ep *mcpAttachEndpoint) setOpenCodeWaker(w *OpenCodeWaker) {
	ep.mcpMu.Lock()
	ep.openCodeWaker = w
	if w != nil {
		if ep.openCodeWakeCtrl == nil {
			ep.openCodeWakeCtrl = newOpenCodeWakeController(ep)
		}
		if w.getLedger() == nil {
			if lp := OpenCodeForkLedgerPath(ep.dir, ep.iid); lp != "" {
				w.SetForkLedgerPath(lp)
			}
		}
		w.SetAllowUntriedVersionFunc(func(ver string) bool {
			return ep.isWakeVersionAllowed(ver, IsTriedOpenCodeWakeVersion)
		})
	}
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) getOpenCodeWaker() *OpenCodeWaker {
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.openCodeWaker
}

func (ep *mcpAttachEndpoint) hasAutoWake() bool {
	return ep != nil && ep.getOpenCodeWaker() != nil
}

func newMCPAttachEndpoint(p *Proxy, attachDir, inboxDir, iid, harnessDisplay string) (*mcpAttachEndpoint, error) {
	inbox, err := NewMCPInbox(inboxDir, iid)
	if err != nil {
		return nil, err
	}
	cellsPath := resolveCellsJSONPath(p, attachDir)
	baseBrake := WakeBrakeConfigFromEnvMap(envMap(os.Environ()), WakeBrakeStatePath(attachDir, iid), func(ev string, kv ...any) {
		p.Event(ev, kv...)
	})
	baseBrake.CountOnly = isClaudeCodeHarness(harnessDisplay)
	effBrake := readCellsJSONBrakeOverride(cellsPath, iid, baseBrake)
	brake, err := NewWakeBrake(effBrake)
	if err != nil {
		return nil, err
	}
	ep := &mcpAttachEndpoint{
		attachEndpoint:    newAttachEndpoint(p, attachDir, iid),
		inbox:             inbox,
		harnessDisplay:    harnessDisplay,
		wakeLimiter:       newWakeRateLimiter(-1),
		codexWake:         codexWakeConfigFromEnv(harnessDisplay),
		grokWake:          harness.GrokWakeConfigFromEnv(os.Getenv),
		cellsPath:         cellsPath,
		wakeBrake:         brake,
		brakeBaseCfg:      baseBrake,
		brakeTimers:       map[string]*time.Timer{},
		wakeTries:         map[string]int{},
		inFlightMsgs:      map[string]bool{},
		refusedNoticeLast: map[string]time.Time{},
	}
	if isCodexDisplay(harnessDisplay) {
		ep.codexWakeCtrl = newCodexWakeController(ep)
	}
	if isGrokMCPDisplay(harnessDisplay) {
		ep.grokWakeCtrl = newGrokWakeController(ep)
	}
	if harnessDisplay == "cursor" {
		ep.cursorWake = newCursorWakeController(p, ep.wakeLimiter)
		ep.cursorWake.ep = ep
	}
	return ep, nil
}

func stoppedInDir(attachDir, iid string) bool {
	d := strings.TrimSpace(attachDir)
	if d == "" || strings.TrimSpace(iid) == "" {
		return false
	}
	sum := sha256.Sum256([]byte(iid))
	p := filepath.Join(d, "p", hex.EncodeToString(sum[:])[:16], "stopped")
	_, err := os.Lstat(p)
	return err == nil
}

func wakeEnvKeyForDisplay(display string) string {
	switch {
	case display == openCodeHarnessName:
		return OpenCodeAutoWakeEnv
	case isCodexDisplay(display):
		return CodexAutoWakeEnv
	case isGrokMCPDisplay(display):
		return harness.EnvAutoWakeGrok
	case display == "cursor":
		return harness.CursorAutoWakeEnv
	default:
		return ""
	}
}

func snapshotWakeEnvFlags(env map[string]string) map[string]string {
	out := make(map[string]string, 4)
	for _, k := range []string{OpenCodeAutoWakeEnv, CodexAutoWakeEnv, harness.EnvAutoWakeGrok, harness.CursorAutoWakeEnv} {
		out[k] = strings.TrimSpace(env[k])
	}
	return out
}

func (ep *mcpAttachEndpoint) globalWakeFlag(envKey string) (val string, hasSnap bool) {
	if ep == nil || envKey == "" {
		return "", false
	}
	ep.mcpMu.Lock()
	snap := ep.globalWakeEnv
	ep.mcpMu.Unlock()
	if snap == nil {
		return strings.TrimSpace(os.Getenv(envKey)), false
	}
	return snap[envKey], true
}

func (ep *mcpAttachEndpoint) recordPolicyErr(isErr bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	emit := isErr && !ep.lastPolicyErr
	ep.lastPolicyErr = isErr
	ep.mcpMu.Unlock()
	if emit && ep.p != nil {
		ep.p.Event("auto_wake_policy_unreadable", "cell", ep.iid)
	}
}

// effectiveAutoWake evaluates the live per-cell waking decision with zero mtime caching.
// Precedence: stopped_by_user -> policy_unreadable -> global_off -> cell_off -> readiness.
func (ep *mcpAttachEndpoint) effectiveAutoWake() (bool, string) {
	if ep == nil {
		return false, "not_configured"
	}
	if stoppedInDir(ep.dir, ep.iid) {
		return false, "stopped_by_user"
	}
	ep.mcpMu.Lock()
	cellsPath := ep.cellsPath
	iid := ep.iid
	ep.mcpMu.Unlock()
	pol, err := cli.ReadCellAutoWakePolicy(cellsPath, iid)
	if err != nil {
		ep.recordPolicyErr(true)
		return false, "policy_unreadable"
	}
	ep.recordPolicyErr(false)

	envKey := wakeEnvKeyForDisplay(ep.harnessDisplay)
	globalVal, hasSnap := ep.globalWakeFlag(envKey)
	if envKey == OpenCodeAutoWakeEnv {
		if isOpenCodeAutoWakeExplicitlyOff(globalVal) {
			return false, "global_off"
		}
	} else if globalVal == "0" {
		return false, "global_off"
	}
	if pol.State == "off" {
		return false, "cell_off"
	}
	// OpenCode wake is OFF by default per cell even while A4SX_AUTO_WAKE_OPENCODE defaults ON:
	// an OpenCode cell is woken ONLY when explicitly opted in via cells.json auto_wake (and not in auto_wake_off).
	if envKey == OpenCodeAutoWakeEnv {
		if pol.State != "on" {
			return false, "default_off"
		}
	} else if hasSnap && pol.State != "on" && globalVal != "1" {
		// Other harnesses fail closed to default_off until opted in via env or `a4sx cell wake <name> on`.
		return false, "default_off"
	}

	switch {
	case ep.harnessDisplay == openCodeHarnessName:
		if ep.getOpenCodeWaker() == nil {
			return false, "not_configured"
		}
		return true, ""
	case isCodexDisplay(ep.harnessDisplay):
		cfg := ep.getCodexWakeConfig()
		if !cfg.enabled {
			return false, "global_off"
		}
		if !cfg.configured() {
			return false, "not_configured"
		}
		if _, bindErr := ep.boundCodexThreadID(); bindErr != "" {
			return false, bindErr
		}
		return true, ""
	case isGrokMCPDisplay(ep.harnessDisplay):
		cfg := ep.getGrokWakeConfig()
		if !cfg.Enabled {
			return false, "global_off"
		}
		if !harness.ValidGrokSessionID(cfg.SessionID) {
			if cfg.SessionID != "" {
				return false, "bad_session_id"
			}
			return false, "unbound"
		}
		perm, _ := cli.ReadCellGrokPermPolicy(cellsPath, iid)
		if ep.isGrokReadBlocked(perm) {
			return false, "read_blocked_by_settings"
		}
		if !perm.AllowRead {
			return false, "grok_read_declined"
		}
		return true, ""
	case ep.harnessDisplay == "cursor":
		if ep.cursorWake == nil {
			return false, "not_configured"
		}
		if !harness.CursorAutoWakeEnabled() {
			return false, "default_off"
		}
		ep.cursorWake.mu.Lock()
		cid := ep.cursorWake.chatID
		ep.cursorWake.mu.Unlock()
		if cid == "" {
			return false, "unbound"
		}
		return true, ""
	default:
		return false, "not_configured"
	}
}

const loopbackListenMaxAttempts = 3

func listenLoopbackWithRetry(addr string, listenFn func(string, string) (net.Listener, error), sleepFn func(time.Duration)) (net.Listener, error) {
	var lastErr error
	for attempt := 0; attempt < loopbackListenMaxAttempts; attempt++ {
		ln, err := listenFn("tcp", addr)
		if err == nil {
			return ln, nil
		}
		lastErr = err
		if !pf.IsAddrInUse(err) || attempt == loopbackListenMaxAttempts-1 {
			return nil, err
		}
		jitter := time.Duration(time.Now().UnixNano()%25) * time.Millisecond
		sleepFn(time.Duration(attempt+1)*25*time.Millisecond + jitter)
	}
	return nil, lastErr
}

func (ep *mcpAttachEndpoint) start() error {
	ln, err := listenLoopbackWithRetry("127.0.0.1:0", net.Listen, time.Sleep)
	if err != nil {
		return err
	}
	ep.lnAddr = ln.Addr()
	ep.port = ln.Addr().(*net.TCPAddr).Port
	ep.srv = &http.Server{Handler: ep, ReadHeaderTimeout: AttachReqTimeout, MaxHeaderBytes: AttachHeaderMax}
	ep.markStarted()
	go func() { _ = ep.srv.Serve(ln) }()
	ep.armPersistedBrakeTimers()
	if err := ep.writeState(); err != nil {
		return err
	}
	if ep.inbox != nil {
		if pending, err := ep.inbox.UnannouncedUnread(); err == nil && len(pending) > 0 {
			hasBulk := false
			for _, m := range pending {
				if m.Announced == nil {
					hasBulk = true
					break
				}
			}
			if en, _ := ep.effectiveAutoWake(); !en {
				if hasBulk {
					ep.storedWhileWakeOff.Store(true)
				}
			} else {
				ep.spawnDrain("")
			}
		}
	}
	return nil
}

func (ep *mcpAttachEndpoint) spawnDrain(skipJustFailed string) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	if ep.brakeStopped {
		ep.mcpMu.Unlock()
		return
	}
	if ep.drainActive == 0 {
		ep.drainDone = make(chan struct{})
	}
	ep.drainActive++
	ep.drainWG.Add(1)
	ep.mcpMu.Unlock()
	go func() {
		defer func() {
			ep.mcpMu.Lock()
			ep.drainActive--
			if ep.drainActive == 0 && ep.drainDone != nil {
				close(ep.drainDone)
				ep.drainDone = nil
			}
			ep.mcpMu.Unlock()
			ep.drainWG.Done()
		}()
		ep.drainNextUnannounced(skipJustFailed)
	}()
}

func (ep *mcpAttachEndpoint) waitDrainIdle() bool {
	if ep == nil {
		return false
	}
	ep.mcpMu.Lock()
	ch := ep.drainDone
	ep.mcpMu.Unlock()
	if ch == nil {
		return false
	}
	<-ch
	return true
}

func (ep *mcpAttachEndpoint) hasUnreadBulkMessages() bool {
	if ep == nil || ep.inbox == nil {
		return false
	}
	pending, err := ep.inbox.UnannouncedUnread()
	if err != nil {
		return false
	}
	for _, m := range pending {
		if m.Announced == nil {
			return true
		}
	}
	return false
}

func (ep *mcpAttachEndpoint) stop() {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.brakeStopped = true
	for k, t := range ep.brakeTimers {
		t.Stop()
		delete(ep.brakeTimers, k)
	}
	ep.mcpMu.Unlock()
	ep.drainWG.Wait()
	ep.codexWakeCtrl.stop()
	ep.grokWakeCtrl.stop()
	ep.openCodeWakeCtrl.stop()
	ep.cursorWake.stop()
	ep.attachEndpoint.stop()
}

func (ep *mcpAttachEndpoint) setBrakeBaseConfig(cfg WakeBrakeConfig) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.brakeBaseCfg = cfg
	ep.mcpMu.Unlock()
	ep.refreshWakeBrakeConfig()
}

func (ep *mcpAttachEndpoint) refreshWakeBrakeConfig() {
	if ep == nil || ep.wakeBrake == nil {
		return
	}
	ep.mcpMu.Lock()
	base := ep.brakeBaseCfg
	cellsPath := ep.cellsPath
	iid := ep.iid
	ep.mcpMu.Unlock()
	eff := readCellsJSONBrakeOverride(cellsPath, iid, base)
	ep.wakeBrake.Configure(eff.Enabled, eff.Limit, eff.Window)
}

func (ep *mcpAttachEndpoint) armPersistedBrakeTimers() {
	if ep == nil || ep.wakeBrake == nil {
		return
	}
	for peerKey, wait := range ep.wakeBrake.PendingTimers() {
		ep.scheduleBrakeTimer(peerKey, wait)
	}
}

func (ep *mcpAttachEndpoint) scheduleBrakeTimer(peerKey string, wait time.Duration) {
	if ep == nil || peerKey == "" {
		return
	}
	if wait < 0 {
		wait = 0
	}
	ep.mcpMu.Lock()
	if ep.brakeStopped {
		ep.mcpMu.Unlock()
		return
	}
	if ep.brakeTimers == nil {
		ep.brakeTimers = map[string]*time.Timer{}
	}
	if prev, ok := ep.brakeTimers[peerKey]; ok {
		prev.Stop()
	}
	ep.brakeTimers[peerKey] = time.AfterFunc(wait, func() {
		ep.flushBrakePending(peerKey)
	})
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) isBrakeStopped() bool {
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.brakeStopped
}

func (ep *mcpAttachEndpoint) tryClaimWake(msgID string) bool {
	if ep == nil || msgID == "" {
		return true
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if ep.inFlightMsgs == nil {
		ep.inFlightMsgs = map[string]bool{}
	}
	if ep.inFlightMsgs[msgID] || ep.wakeTries[msgID] >= maxWakeTriesPerMsg {
		return false
	}
	ep.inFlightMsgs[msgID] = true
	return true
}

func (ep *mcpAttachEndpoint) releaseWake(msgID string) {
	if ep == nil || msgID == "" {
		return
	}
	ep.mcpMu.Lock()
	delete(ep.inFlightMsgs, msgID)
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) recordWakeTry(msgID string) int {
	if ep == nil || msgID == "" {
		return 0
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if ep.wakeTries == nil {
		ep.wakeTries = map[string]int{}
	}
	ep.wakeTries[msgID]++
	return ep.wakeTries[msgID]
}

func (ep *mcpAttachEndpoint) wakeTriesExhausted(msgID string) bool {
	if ep == nil || msgID == "" {
		return false
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.wakeTries[msgID] >= maxWakeTriesPerMsg
}

func (ep *mcpAttachEndpoint) resetWakeTries(msgID string) {
	if ep == nil || msgID == "" {
		return
	}
	ep.mcpMu.Lock()
	delete(ep.wakeTries, msgID)
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) oldestUnannouncedForPeer(peer string, respectCap bool) (MCPInboxMessage, bool) {
	if ep == nil || ep.inbox == nil {
		return MCPInboxMessage{}, false
	}
	wantKey, _ := normalizeBrakePeer(peer)
	pending, err := ep.inbox.UnannouncedUnread()
	if err != nil {
		return MCPInboxMessage{}, false
	}
	for _, m := range pending {
		if respectCap && ep.wakeTriesExhausted(m.MsgID) {
			continue
		}
		k, _ := normalizeBrakePeer(m.From)
		if k == wantKey {
			return m, true
		}
	}
	return MCPInboxMessage{}, false
}

// wakeOutcome reports the per-wake result of one dispatched wake attempt.
//   - brakeOK:   whether the wake started/ran enough to count toward WakeBrake
//   - announced: whether the wake succeeded cleanly so the message may be marked announced
//   - started:   whether the wake actually started (false if skipped/stopped/replaced before start)
//   - replaced:  whether a queued pending wake was replaced before starting
type wakeOutcome struct {
	brakeOK   bool
	announced bool
	started   bool
	replaced  bool
}

func wrapWakeDone(onDone func(ok bool)) func(wakeOutcome) {
	if onDone == nil {
		return nil
	}
	return func(o wakeOutcome) { onDone(o.brakeOK) }
}

func (ep *mcpAttachEndpoint) maybeDrainOnWakeEnabled() {
	if ep == nil || ep.isBrakeStopped() {
		return
	}
	if !ep.storedWhileWakeOff.Load() {
		return
	}
	if en, _ := ep.effectiveAutoWake(); en {
		ep.storedWhileWakeOff.Store(false)
		ep.spawnDrain("")
	}
}

func (ep *mcpAttachEndpoint) canContinueDrainAfterFailure() bool {
	if ep == nil || ep.isBrakeStopped() {
		return false
	}
	if en, _ := ep.effectiveAutoWake(); !en {
		return false
	}
	if ep.harnessDisplay == openCodeHarnessName && ep.openCodeWakeCtrl != nil {
		_, denyBlocked, _ := ep.openCodeWakeCtrl.status()
		if denyBlocked {
			return false
		}
	}
	return true
}

func (ep *mcpAttachEndpoint) makeWakeDone(msgID string, bulkIDs []string, finishBrake bool) func(wakeOutcome) {
	return func(out wakeOutcome) {
		if out.started && msgID != "" {
			ep.recordWakeTry(msgID)
		}
		if out.announced && ep.inbox != nil {
			var markErr error
			if len(bulkIDs) > 0 {
				markErr = ep.inbox.MarkBulkAnnounced(bulkIDs)
			} else if msgID != "" {
				markErr = ep.inbox.MarkAnnounced(msgID)
			}
			ep.releaseWake(msgID)
			if markErr != nil {
				if ep.p != nil {
					ep.p.Event("mcp_mark_announced_failed", "msg_id", msgID, "reason", pf.PyErrName(markErr))
				}
				if finishBrake {
					ep.finishWakeAndDrain(out.brakeOK, false, "")
				}
				return
			}
		} else {
			ep.releaseWake(msgID)
		}
		// Only a wake that actually started (and was not replaced while waiting) continues draining.
		// Unstarted wakes (untried version, drafts full, rate limit, unbound, waking off) and
		// replaced pending wakes stop the drain immediately so we never ping-pong across messages.
		continueDrain := out.started && !out.replaced && (out.announced || ep.canContinueDrainAfterFailure())
		skipJustFailed := ""
		if !out.announced {
			skipJustFailed = msgID
		}
		if finishBrake {
			ep.finishWakeAndDrain(out.brakeOK, continueDrain, skipJustFailed)
		} else if continueDrain && !ep.isBrakeStopped() {
			ep.spawnDrain(skipJustFailed)
		}
	}
}

func (ep *mcpAttachEndpoint) flushBrakePending(peerKey string) {
	ep.mcpMu.Lock()
	if ep.brakeStopped {
		ep.mcpMu.Unlock()
		return
	}
	delete(ep.brakeTimers, peerKey)
	ep.mcpMu.Unlock()
	if ep.wakeBrake == nil {
		return
	}
	if enabled, _ := ep.effectiveAutoWake(); !enabled {
		return
	}
	wp, ok := ep.wakeBrake.ClaimDuePending(peerKey)
	if !ok {
		return
	}
	peerName, msgID, ref := wp.Peer, wp.MsgID, wp.Ref
	isBulk := false
	if m, found := ep.oldestUnannouncedForPeer(peerKey, true); found {
		peerName, msgID, ref = m.From, m.MsgID, m.Ref
		isBulk = m.Announced == nil
	} else {
		// Nothing eligible (unread, unannounced, under try cap) remains for this peer.
		return
	}
	ep.refreshWakeBrakeConfig()
	dec := ep.wakeBrake.DecideWake(peerName, msgID, ref)
	if !dec.Allow {
		if dec.Slowed && dec.WaitDuration > 0 {
			ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
		}
		return
	}
	if ann, _, _ := ep.inbox.IsAnnounced(msgID); ann || !ep.tryClaimWake(msgID) {
		ep.finishWakeAndDrain(false, true, "")
		return
	}
	var bulkIDs []string
	if isBulk {
		if all, err := ep.inbox.UnannouncedUnread(); err == nil {
			for _, u := range all {
				if u.Announced == nil {
					bulkIDs = append(bulkIDs, u.MsgID)
				}
			}
		}
	}
	ep.dispatchWakeWithOutcome(msgID, ref, peerName, "scheduled", deliverOpts{}, ep.makeWakeDone(msgID, bulkIDs, true))
}

func (ep *mcpAttachEndpoint) anyAutoWakeActive() bool {
	enabled, _ := ep.effectiveAutoWake()
	return enabled
}

func (ep *mcpAttachEndpoint) finishWakeAndDrain(wokeOK bool, continueDrain bool, skipJustFailed string) {
	if ep == nil {
		return
	}
	if ep.wakeBrake != nil {
		_, _ = ep.wakeBrake.FinishWake(wokeOK)
	}
	if !continueDrain || ep.isBrakeStopped() {
		return
	}
	ep.spawnDrain(skipJustFailed)
}

// drainNextUnannounced checks the durable inbox for the oldest unread message that has not
// yet been announced (and has not reached maxWakeTriesPerMsg attempts in this process) and
// dispatches the next wake through WakeBrake.
//   - Messages with Announced == nil (legacy pre-1.0.8 or stored while wake was off) are
//     coalesced into ONE single bulk wake naming the oldest of them; on success, all of them
//     are marked announced together.
//   - Slowed peers arm their brake timer without starving non-slowed peers.
//   - Each msg_id is attempted at most maxWakeTriesPerMsg (2) times for the life of the
//     process (reset only on restart, explicit deliver-now, or same msg_id redelivery).
func (ep *mcpAttachEndpoint) drainNextUnannounced(skipJustFailed string) {
	if ep == nil || ep.inbox == nil || ep.isBrakeStopped() {
		return
	}
	if enabled, _ := ep.effectiveAutoWake(); !enabled {
		return
	}
	pending, err := ep.inbox.UnannouncedUnread()
	if err != nil || len(pending) == 0 {
		return
	}
	seenSlowed := map[string]bool{}
	for i := range pending {
		m := &pending[i]
		if m.MsgID == skipJustFailed || ep.wakeTriesExhausted(m.MsgID) {
			continue
		}
		peerKey, _ := normalizeBrakePeer(m.From)
		if seenSlowed[peerKey] {
			continue
		}
		if ep.wakeBrake != nil {
			ep.refreshWakeBrakeConfig()
			dec := ep.wakeBrake.DecideWake(m.From, m.MsgID, m.Ref)
			if !dec.Allow {
				if dec.Slowed {
					seenSlowed[peerKey] = true
					if dec.WaitDuration > 0 {
						ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
					}
					continue
				}
				// Another wake is in flight; its completion will re-run drainNextUnannounced.
				return
			}
		}
		if ann, _, _ := ep.inbox.IsAnnounced(m.MsgID); ann || !ep.tryClaimWake(m.MsgID) {
			if ep.wakeBrake != nil {
				_, _ = ep.wakeBrake.FinishWake(false)
			}
			continue
		}
		var bulkIDs []string
		if m.Announced == nil {
			for _, u := range pending {
				if u.Announced == nil {
					bulkIDs = append(bulkIDs, u.MsgID)
				}
			}
		}
		ep.dispatchWakeWithOutcome(m.MsgID, m.Ref, m.From, "coalesced", deliverOpts{}, ep.makeWakeDone(m.MsgID, bulkIDs, ep.wakeBrake != nil))
		return
	}
}

func sendAnswerFailed(ans pyjson.Obj) bool {
	for _, kv := range ans {
		if kv.K == "notice" {
			if n, ok := kv.V.(pyjson.Obj); ok {
				for _, nkv := range n {
					if nkv.K == "failed" {
						b, _ := nkv.V.(bool)
						return b
					}
				}
			}
		}
	}
	return false
}

func (ep *mcpAttachEndpoint) writeState() error {
	start, _ := pf.ProcStart(os.Getpid())
	st := pyjson.Obj{
		{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: start}, {K: "port", V: ep.port},
		{K: "token", V: ep.token}, {K: "cell", V: ep.p.Agent}, {K: "mesh_id", V: ep.meshID()},
		{K: "instance_id", V: ep.iid}, {K: "started_at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		{K: "day0_ws", V: false}, {K: "mcp_attach", V: true},
	}
	if ep.harnessDisplay != "" {
		st = append(st, pyjson.KV{K: "harness", V: ep.harnessDisplay})
	}
	st = append(st, ep.identity()...)
	if err := pf.MkdirAllPrivate(filepath.Dir(ep.statePath)); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", ep.statePath, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, ep.statePath, pyjson.Compact(st))
}

func (ep *mcpAttachEndpoint) recordNotice(fromLabel, text, msgID string) {
	n := mcpLocalNotice{
		MsgID:      msgID,
		From:       fromLabel,
		Text:       harness.EnvTagNeutral(harness.HcNormalise(text)),
		ReceivedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	ep.mcpMu.Lock()
	ep.notices = append(ep.notices, n)
	if len(ep.notices) > maxMCPNotices {
		ep.notices = ep.notices[len(ep.notices)-maxMCPNotices:]
	}
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) snapshotNotices() []any {
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if len(ep.notices) == 0 {
		return nil
	}
	out := make([]any, len(ep.notices))
	for i, n := range ep.notices {
		out[i] = pyjson.Obj{
			{K: "msg_id", V: n.MsgID}, {K: "from", V: n.From},
			{K: "text", V: n.Text}, {K: "received_at", V: n.ReceivedAt},
		}
	}
	return out
}

// PurgeInbox removes this cell's private inbox store file.
func (ep *mcpAttachEndpoint) PurgeInbox() error {
	if ep == nil || ep.inbox == nil {
		return nil
	}
	return ep.inbox.Purge()
}

func (ep *mcpAttachEndpoint) mcpStatus(detailLinks bool) pyjson.Obj {
	st := ep.attachEndpoint.statusDetail(true, true, detailLinks)
	st = st.Set("inbox", true)
	total, unread, _ := ep.inbox.Stats()
	enabled, wakeReason := ep.effectiveAutoWake()
	deliveryMode := "pull"
	if enabled {
		deliveryMode = "push"
	}
	st = append(st,
		pyjson.KV{K: "mcp_attach", V: true},
		pyjson.KV{K: "delivery_mode", V: deliveryMode},
		pyjson.KV{K: "auto_wake", V: enabled},
		pyjson.KV{K: "inbox_count", V: total},
		pyjson.KV{K: "unread_count", V: unread},
	)
	if !enabled && wakeReason != "" {
		st = append(st, pyjson.KV{K: "auto_wake_reason", V: wakeReason})
	}
	if ep.harnessDisplay != "" {
		st = append(st, pyjson.KV{K: "harness", V: ep.harnessDisplay})
	}
	if isCodexDisplay(ep.harnessDisplay) {
		ep.mcpMu.Lock()
		cWakeInFlight := ep.codexWakeInFlight
		cBlocked := ep.codexReadBlocked
		cStatus := ep.codexReadStatus
		cUntried := ep.codexUntriedVersion
		cUnreadable := ep.codexVersionUnreadable
		cPass := ep.codexAPIKeyPassthrough
		cReason := ep.codexAPIKeyReason
		cAuthMode := ep.codexWake.authMode
		ep.mcpMu.Unlock()
		st = append(st,
			pyjson.KV{K: "codex_auto_wake", V: enabled},
			pyjson.KV{K: "codex_wake_in_flight", V: cWakeInFlight},
			pyjson.KV{K: "codex_read_blocked", V: cBlocked},
			pyjson.KV{K: "codex_api_key_passthrough", V: cPass},
		)
		if cStatus != "" {
			st = append(st, pyjson.KV{K: "codex_read_status", V: cStatus})
		}
		if cUnreadable {
			st = append(st,
				pyjson.KV{K: "codex_version_unreadable", V: true},
				pyjson.KV{K: "codex_untried_version", V: "unknown"},
			)
		} else if cUntried != "" {
			st = append(st, pyjson.KV{K: "codex_untried_version", V: cUntried})
		}
		if cReason != "" {
			st = append(st, pyjson.KV{K: "codex_api_key_reason", V: cReason})
		}
		if cAuthMode == harness.CodexAuthModeAPIKey || cPass {
			st = append(st, pyjson.KV{K: "codex_api_key_note", V: harness.CodexAPIKeyCreditNote})
		}
	}
	// Shared pending-draft / approve-send status for ALL mcp-attach wake programs (Grok, OpenCode, Codex).
	ep.mcpMu.Lock()
	pend := ep.oldestPendingDraftLocked()
	allPend := ep.snapshotPendingDraftsLocked()
	pendFull := len(ep.pendingDrafts) >= maxPendingWakeDrafts
	lastSent := ep.lastAutoSent
	grokUntried := ep.grokUntriedVersion
	grokUnreadable := ep.grokVersionUnreadable
	grokWakeInFlight := ep.grokWakeInFlight
	ep.mcpMu.Unlock()
	uiAvail := ep.hasUIToken()
	st = append(st,
		pyjson.KV{K: "ui_approval_available", V: uiAvail},
		pyjson.KV{K: "pending_send_approval", V: pend.active},
		pyjson.KV{K: "pending_sends_count", V: len(allPend)},
		pyjson.KV{K: "pending_sends_full", V: pendFull},
	)
	if pendFull {
		st = append(st, pyjson.KV{K: "pending_sends_full_text", V: PendingDraftsFullText})
	}
	if len(allPend) > 0 {
		items := make([]any, 0, len(allPend))
		for _, ps := range allPend {
			item := pyjson.Obj{
				{K: "draft_id", V: ps.draftID},
				{K: "sha256", V: ps.sha256},
				{K: "waking_msg_id", V: ps.wakingMsgID},
				{K: "out_msg_id", V: ps.msgID},
				{K: "peer", V: ps.peerName},
				{K: "peer_id", V: ps.peerID},
				{K: "program", V: ps.program},
				{K: "harness", V: ps.program},
				{K: "truncated", V: ps.truncated},
				{K: "state", V: ps.state},
			}
			if ps.text != "" {
				item = append(item, pyjson.KV{K: "draft", V: ps.text})
			}
			if ps.lastError != "" {
				item = append(item, pyjson.KV{K: "error", V: ps.lastError})
			}
			items = append(items, item)
		}
		st = append(st, pyjson.KV{K: "pending_sends", V: items})
	}
	if pend.active {
		st = append(st,
			pyjson.KV{K: "pending_send_draft_id", V: pend.draftID},
			pyjson.KV{K: "pending_send_sha256", V: pend.sha256},
			pyjson.KV{K: "pending_send_msg_id", V: pend.wakingMsgID},
			pyjson.KV{K: "pending_send_out_msg_id", V: pend.msgID},
			pyjson.KV{K: "pending_send_peer", V: pend.peerName},
			pyjson.KV{K: "pending_send_peer_id", V: pend.peerID},
			pyjson.KV{K: "pending_send_program", V: pend.program},
			pyjson.KV{K: "pending_send_draft_truncated", V: pend.truncated},
			pyjson.KV{K: "pending_send_state", V: pend.state},
		)
		if pend.text != "" {
			st = append(st, pyjson.KV{K: "pending_send_draft", V: pend.text})
		}
		if pend.lastError != "" {
			st = append(st, pyjson.KV{K: "pending_send_error", V: pend.lastError})
		}
	}
	if lastSent != nil {
		st = append(st, pyjson.KV{K: "last_auto_sent", V: pyjson.Obj{
			{K: "msg_id", V: lastSent.msgID},
			{K: "waking_msg_id", V: lastSent.wakingMsgID},
			{K: "peer", V: lastSent.peer},
			{K: "program", V: lastSent.program},
			{K: "text", V: lastSent.text},
			{K: "sent_at", V: lastSent.sentAt},
			{K: "ok", V: lastSent.ok},
			{K: "error", V: lastSent.errKey},
		}})
	}
	if isGrokMCPDisplay(ep.harnessDisplay) {
		perm := ep.readGrokPermPolicy()
		readBlocked := ep.isGrokReadBlocked(perm)
		readStatus := ""
		if readBlocked {
			readStatus = GrokReadStatusBlockedBySettings
		} else if !perm.AllowRead {
			readStatus = GrokReadStatusDeclined
		}
		writers := ep.currentWriters()
		newWriters := ep.syncAndSnapshotNewWriters(perm.AllowSend, writers)
		var readNoAnsIDs []any
		if ep.inbox != nil {
			if uids, err := ep.inbox.ReadWithoutAnswerIDs(); err == nil && len(uids) > 0 {
				readNoAnsIDs = make([]any, len(uids))
				for i, id := range uids {
					readNoAnsIDs[i] = id
				}
			}
		}
		writersAny := make([]any, len(writers))
		for i, w := range writers {
			writersAny[i] = w
		}
		st = append(st,
			pyjson.KV{K: "grok_auto_wake", V: enabled},
			pyjson.KV{K: "grok_allow_read", V: perm.AllowRead},
			pyjson.KV{K: "grok_allow_send", V: perm.AllowSend},
			pyjson.KV{K: "grok_perm_declined", V: perm.Declined},
			pyjson.KV{K: "grok_read_blocked", V: readBlocked},
			pyjson.KV{K: "grok_wake_in_flight", V: grokWakeInFlight},
			pyjson.KV{K: "grok_ui_approval_available", V: uiAvail},
			pyjson.KV{K: "grok_writers", V: writersAny},
		)
		if grokUnreadable {
			st = append(st,
				pyjson.KV{K: "grok_version_unreadable", V: true},
				pyjson.KV{K: "grok_untried_version", V: "unknown"},
			)
		} else if grokUntried != "" {
			st = append(st, pyjson.KV{K: "grok_untried_version", V: grokUntried})
		}
		if len(newWriters) > 0 {
			nwAny := make([]any, len(newWriters))
			for i, w := range newWriters {
				nwAny[i] = w
			}
			st = append(st, pyjson.KV{K: "grok_new_writers", V: nwAny})
		}
		if len(readNoAnsIDs) > 0 {
			st = append(st, pyjson.KV{K: "read_without_answer_msg_ids", V: readNoAnsIDs})
		}
		if readStatus != "" {
			st = append(st, pyjson.KV{K: "grok_read_status", V: readStatus})
		}
	}
	if ep.harnessDisplay == openCodeHarnessName && ep.openCodeWakeCtrl != nil {
		noHist, denyBlk, lastErr := ep.openCodeWakeCtrl.status()
		if noHist {
			st = append(st,
				pyjson.KV{K: "opencode_no_history_fallback", V: true},
				pyjson.KV{K: "opencode_no_history_text", V: OpenCodeNoHistoryFallbackText},
			)
		}
		if denyBlk {
			st = append(st,
				pyjson.KV{K: "opencode_deny_blocked", V: true},
				pyjson.KV{K: "opencode_deny_text", V: OpenCodeOwnDenyRuleText},
			)
		}
		if lastErr == "opencode_version_unreadable" {
			st = append(st,
				pyjson.KV{K: "opencode_version_unreadable", V: true},
				pyjson.KV{K: "opencode_untried_version", V: "unknown"},
				pyjson.KV{K: "opencode_untried_warning", V: OpenCodeUnknownVersionText},
			)
		} else if lastErr == "opencode_untried_version" {
			if waker := ep.getOpenCodeWaker(); waker != nil {
				ver := waker.LastVersion()
				if ver == "" {
					st = append(st,
						pyjson.KV{K: "opencode_version_unreadable", V: true},
						pyjson.KV{K: "opencode_untried_version", V: "unknown"},
						pyjson.KV{K: "opencode_untried_warning", V: OpenCodeUnknownVersionText},
					)
				} else {
					st = append(st,
						pyjson.KV{K: "opencode_untried_version", V: ver},
						pyjson.KV{K: "opencode_untried_warning", V: waker.UntriedVersionWarning()},
					)
				}
			}
		} else if lastErr == "opencode_ledger_failed" {
			st = append(st,
				pyjson.KV{K: "opencode_ledger_failed", V: true},
				pyjson.KV{K: "opencode_ledger_failed_text", V: OpenCodeLedgerFailedText},
			)
		}
	}
	if ep.harnessDisplay == "cursor" {
		st = append(st, pyjson.KV{K: "cursor_auto_wake", V: enabled})
	}
	ep.refreshWakeBrakeConfig()
	if ep.wakeBrake != nil {
		st = append(st, pyjson.KV{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()})
	}
	if notices := ep.snapshotNotices(); len(notices) > 0 {
		st = append(st, pyjson.KV{K: "notices", V: notices})
	}
	return st
}

func (ep *mcpAttachEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if e := recover(); e != nil {
			ep.p.Event("attach_error", "error", "panic")
			mcpErr(w, 500, "failed")
		}
	}()
	// Strict Host header validation (DNS-rebinding protection): accept ONLY 127.0.0.1:<ep.port>.
	if ep.port > 0 {
		wantHost := fmt.Sprintf("127.0.0.1:%d", ep.port)
		if r.Host != wantHost {
			mcpErr(w, 403, "host")
			return
		}
	}
	// Origin refusal (403) MUST precede bearer token check (401).
	if _, has := r.Header["Origin"]; has {
		mcpErr(w, 403, "origin")
		return
	}
	path, _, _ := strings.Cut(r.URL.Path, "?")
	// Human-click approval routes require the separate app-only uiToken (never ep.token).
	if isUIApprovalRoute(path) {
		if !ep.requireUIToken(w, r) {
			return
		}
	} else {
		tok, okBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !okBearer || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(ep.token)) != 1 {
			mcpErr(w, 401, "unauthorized")
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		ep.handleGet(w, r, path)
	case http.MethodPost:
		ep.handlePost(w, r, path)
	default:
		mcpErr(w, 405, "method")
	}
}

func mcpErr(w http.ResponseWriter, code int, msg string) {
	attachReply(w, code, pyjson.Obj{{K: "error", V: msg}})
}

func (ep *mcpAttachEndpoint) handleGet(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/v1/status":
		ep.maybeDrainOnWakeEnabled()
		detailLinks := r.URL.Query().Get("detail") == "links"
		out := ep.mcpStatus(detailLinks)
		if chatAsks(r) {
			out = ep.p.attachSendRefusals(out)
		}
		if attachReplyErr(w, 200, out) == nil && chatAsks(r) {
			ep.p.statusRead(out)
		}
	case path == "/v1/peers":
		peers := ep.peers()
		list := make([]any, len(peers))
		for i, n := range peers {
			list[i] = n
		}
		out := pyjson.Obj{{K: "peers", V: list}}
		if wantPeerDetails(r) {
			out = append(out, pyjson.KV{K: "peer_details", V: ep.peerDetails(peers)})
		}
		attachReply(w, 200, ep.p.attachSendRefusals(out))
	case path == "/v1/inbox":
		q := r.URL.Query()
		unreadOnly := q.Get("unread") == "1" || strings.EqualFold(q.Get("unread"), "true")
		limit := MCPInboxDefaultLimit
		if ls := strings.TrimSpace(q.Get("limit")); ls != "" {
			if n, err := strconv.Atoi(ls); err == nil && n > 0 {
				limit = n
			}
		}
		sums, unread, err := ep.inbox.List(unreadOnly, limit)
		if err != nil {
			mcpErr(w, 500, "failed")
			return
		}
		items := make([]any, len(sums))
		for i, s := range sums {
			obj := pyjson.Obj{
				{K: "msg_id", V: s.MsgID},
				{K: "ref", V: s.Ref},
				{K: "from", V: s.From},
				{K: "to", V: ep.p.Agent},
				{K: "mesh", V: nilIfEmpty(s.Mesh)},
				{K: "received_at", V: s.ReceivedAt},
				{K: "read", V: s.Read},
				{K: "bytes", V: s.Bytes},
			}
			if s.ReadAt != "" {
				obj = append(obj, pyjson.KV{K: "read_at", V: s.ReadAt})
			}
			items[i] = obj
		}
		attachReply(w, 200, ep.p.attachSendRefusals(pyjson.Obj{
			{K: "cell", V: ep.p.Agent},
			{K: "instance_id", V: ep.iid},
			{K: "unread_count", V: unread},
			{K: "messages", V: items},
		}))
	case strings.HasPrefix(path, "/v1/inbox/"):
		msgID := strings.TrimPrefix(path, "/v1/inbox/")
		if msgID == "" || strings.Contains(msgID, "/") {
			mcpErr(w, 404, "not_found")
			return
		}
		msg, err := ep.inbox.Read(msgID)
		if err != nil {
			if errors.Is(err, ErrMCPInboxAmbiguousRef) {
				mcpErr(w, 409, "ambiguous_ref")
				return
			}
			if errors.Is(err, ErrMCPInboxNotFound) {
				mcpErr(w, 404, "not_found")
				return
			}
			mcpErr(w, 500, "failed")
			return
		}
		obj := pyjson.Obj{
			{K: "type", V: "a4sx.peer_message"},
			{K: "from", V: msg.From},
			{K: "to", V: ep.p.Agent},
			{K: "mesh", V: nilIfEmpty(msg.Mesh)},
			{K: "msg_id", V: msg.MsgID},
			{K: "ref", V: msg.Ref},
			{K: "authority", V: "none"},
			{K: "note", V: AttachNote},
			{K: "received_at", V: msg.ReceivedAt},
			{K: "read", V: msg.Read},
			{K: "body", V: msg.Body},
		}
		if msg.ReadAt != "" {
			obj = append(obj, pyjson.KV{K: "read_at", V: msg.ReadAt})
		}
		if otherUnread := ep.inbox.OtherUnreadRefs(msg.MsgID, agyattach.DefaultStatusLimit); len(otherUnread) > 0 {
			list := make([]any, len(otherUnread))
			for i, r := range otherUnread {
				list[i] = r
			}
			obj = append(obj, pyjson.KV{K: "other_unread_refs", V: list})
		}
		attachReply(w, 200, ep.p.attachSendRefusals(obj))
	default:
		mcpErr(w, 404, "not_found")
	}
}

func (ep *mcpAttachEndpoint) handlePost(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/v1/bind" && ep.cursorWakeEnabled():
		ep.handleCursorBind(w, r)
	case path == "/v1/wake/deliver-now":
		ep.handleWakeDeliverNow(w, r)
	case path == "/v1/wake/approve-send":
		ep.handleWakeApproveSend(w, r)
	case path == "/v1/wake/discard-draft":
		ep.handleWakeDiscardDraft(w, r)
	case path == "/v1/wake/retry-untried":
		ep.handleWakeRetryUntried(w, r)
	case path == "/v1/wake/reset-read-block":
		ep.handleWakeResetReadBlock(w, r)
	case path == "/v1/send":
		body, ok := ep.readPostBody(w, r, false)
		if !ok || !ep.checkCellParam(w, body) {
			return
		}
		if code, errKey := ep.checkGrokSendGrant(r, body); code != 0 {
			mcpErr(w, code, errKey)
			return
		}
		if code, errKey := ep.checkCodexSendBlock(); code != 0 {
			mcpErr(w, code, errKey)
			return
		}
		code, ans := ep.send(body["to"], body["text"], 0, "", pyjson.IsTrue(body["notices"]))
		if code == 200 {
			if !sendAnswerFailed(ans) && ep.wakeBrake != nil {
				if toS, ok := body["to"].(string); ok {
					ep.wakeBrake.RecordSend(toS)
				}
			}
		}
		if gone := ep.p.answerUnread(r, body["to"], ans); code == 200 && !gone {
			ans = ep.p.attachSendRefusals(ans)
		}
		attachReply(w, code, ans)
	case path == "/v1/shutdown":
		ep.postShutdown(w, r)
	case strings.HasPrefix(path, "/v1/inbox/") && strings.HasSuffix(path, "/ack"):
		msgID := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/inbox/"), "/ack")
		if msgID == "" || strings.Contains(msgID, "/") {
			mcpErr(w, 404, "not_found")
			return
		}
		if err := ep.inbox.Ack(msgID); err != nil {
			if errors.Is(err, ErrMCPInboxAmbiguousRef) {
				mcpErr(w, 409, "ambiguous_ref")
				return
			}
			if errors.Is(err, ErrMCPInboxNotFound) {
				mcpErr(w, 404, "not_found")
				return
			}
			mcpErr(w, 500, "failed")
			return
		}
		attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}, {K: "acked", V: true}, {K: "msg_id", V: msgID}})
	default:
		mcpErr(w, 404, "not_found")
	}
}

func (ep *mcpAttachEndpoint) postShutdown(w http.ResponseWriter, _ *http.Request) {
	attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}})
	fn := ep.shutdownFn
	if fn == nil {
		fn = ep.p.Shutdown
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		fn()
	}()
}

func (ep *mcpAttachEndpoint) readPostBody(w http.ResponseWriter, r *http.Request, allowEmpty bool) (map[string]any, bool) {
	if r.ContentLength < 0 {
		mcpErr(w, 400, "bad")
		return nil, false
	}
	if r.ContentLength > AttachBodyMax {
		mcpErr(w, 413, "too_large")
		return nil, false
	}
	if r.ContentLength == 0 && allowEmpty {
		return map[string]any{}, true
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(AttachReqTimeout))
	raw, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		mcpErr(w, 400, "bad")
		return nil, false
	}
	if len(strings.TrimSpace(string(raw))) == 0 && allowEmpty {
		return map[string]any{}, true
	}
	body, ok := pyjson.LoadsObject(raw)
	if !ok {
		mcpErr(w, 400, "bad")
		return nil, false
	}
	return body, true
}

func (ep *mcpAttachEndpoint) checkCellParam(w http.ResponseWriter, body map[string]any) bool {
	if rawCell, has := body["cell"]; has && rawCell != nil {
		if cs, ok := rawCell.(string); !ok || (cs != "" && cs != ep.iid && cs != ep.p.Agent) {
			mcpErr(w, 403, "cell_mismatch")
			return false
		}
	}
	return true
}

// StartMCPAttach scrubs host credentials from the proxy process env, initializes the durable
// per-cell private inbox, and starts the mcp-attach loopback HTTP endpoint.
func (p *Proxy) StartMCPAttach() {
	disp, _ := p.conf["harness_display"].(string)
	// Snapshot optional gated wake configs before ScrubCurrentProcessEnv() removes secret-shaped
	// vars (OPENCODE_SERVER_PASSWORD, A4SX_CODEX_APP_SERVER_TOKEN_FILE, A4SX_GROK_AUTH).
	rawEnv := os.Environ()
	envSnap := envMap(rawEnv)
	ocWaker, ocReason, ocErr := OpenCodeWakerFromEnv(rawEnv, disp)
	codexCfg := codexWakeConfigFromEnvMap(envSnap, disp)
	grokCfg := harness.GrokWakeConfigFromEnv(func(k string) string { return envSnap[k] })
	uiTok := readUITokenFromPipeEnv()
	agyattach.ScrubCurrentProcessEnv()
	dir, _ := p.conf["attach_dir"].(string)
	iid := p.attachCell()
	if dir == "" || !AttachIIDRe.MatchString(iid) {
		die(ExitConfig, strings.Replace(AttachCellText, AttachHarness, MCPAttachHarness, 1))
	}
	inboxDir, _ := p.conf["inbox_dir"].(string)
	if inboxDir == "" {
		inboxDir = MCPInboxDirFromAttachDir(dir)
	}
	if !ValidMCPHarnessDisplay(disp) {
		die(ExitConfig, MCPBadHarnessText)
	}
	ep, err := newMCPAttachEndpoint(p, dir, inboxDir, iid, disp)
	if err != nil {
		p.Event("attach_off", "error", pf.PyErrName(err))
		die(ExitConfig, fmt.Sprintf(strings.Replace(AttachEndpointText, AttachHarness, MCPAttachHarness, 1), pf.PyErrName(err)))
	}
	ep.setCodexWakeConfig(codexCfg)
	ep.setGrokWakeConfig(grokCfg)
	if uiTok != "" {
		ep.setUIToken(uiTok)
	}
	ep.mcpMu.Lock()
	ep.globalWakeEnv = snapshotWakeEnvFlags(envSnap)
	ep.mcpMu.Unlock()
	brakeBase := WakeBrakeConfigFromEnvMap(envSnap, WakeBrakeStatePath(dir, iid), func(ev string, kv ...any) {
		p.Event(ev, kv...)
	})
	brakeBase.CountOnly = isClaudeCodeHarness(disp)
	ep.setBrakeBaseConfig(brakeBase)
	if ocWaker != nil {
		if lp := OpenCodeForkLedgerPath(dir, iid); lp != "" {
			ocWaker.SetForkLedgerPath(lp)
		}
		ep.setOpenCodeWaker(ocWaker)
		sctx, scancel := context.WithTimeout(context.Background(), OpenCodeWakeTimeout)
		ocWaker.SweepOrphanForks(sctx)
		scancel()
	} else if ocErr != nil {
		p.Event("opencode_wake_disabled", "reason", ocReason)
	}
	if err := ep.start(); err != nil {
		p.Event("attach_off", "error", pf.PyErrName(err))
		ep.stop()
		die(ExitConfig, fmt.Sprintf(strings.Replace(AttachEndpointText, AttachHarness, MCPAttachHarness, 1), pf.PyErrName(err)))
	}
	p.mu.Lock()
	p.mcpAttachEP = ep
	p.mu.Unlock()
	p.Event("attach_on", "port", ep.port, "harness", MCPAttachHarness, "harness_display", nilIfEmpty(disp))
}

func (p *Proxy) mcpAttachEndpoint() *mcpAttachEndpoint {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mcpAttachEP
}

// isPullOnly reports whether this proxy currently serves a pull-only inbox without push wake
// (true for mcp-attach, or agy-attach while push is not ready). Derived from live capability,
// never by harness name.
func (p *Proxy) isPullOnly() bool {
	if ep := p.mcpAttachEndpoint(); ep != nil {
		enabled, _ := ep.effectiveAutoWake()
		return !enabled
	}
	ep := p.agyAttachEndpoint()
	return ep != nil && !ep.isPushReady()
}

// PurgeMCPInbox removes this cell's private mcp-attach durable inbox file.
func (p *Proxy) PurgeMCPInbox() error {
	return p.mcpAttachEndpoint().PurgeInbox()
}

func (p *Proxy) mcpAttachRecord() map[string]any {
	ep := p.mcpAttachEndpoint()
	if ep == nil {
		return nil
	}
	rec := map[string]any{
		"pid":     os.Getpid(),
		"harness": MCPAttachHarness,
		"name":    p.Agent,
		"status":  "idle",
	}
	if ep.harnessDisplay != "" {
		rec["harness_display"] = ep.harnessDisplay
	}
	return rec
}

// deliverMCPAttach handles inbound delivery for --harness-kind mcp-attach (§41.K.3-§41.K.4).
// Returning true allows recv.go to send `rcpt inbox` (or `rcpt held` under §28 holds).
func (p *Proxy) deliverMCPAttach(h map[string]any, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil {
		p.Event("drop", "reason", "mcp_attach_no_ctl", "msg_id", msgID)
		return false
	}
	ep := p.mcpAttachEndpoint()
	if ep == nil {
		p.Event("drop", "reason", "mcp_attach_no_endpoint", "msg_id", msgID)
		return false
	}
	if !agyattach.ValidMsgID(msgID) {
		if o.info != nil {
			o.info.BadFrame = true
		}
		p.Event("drop", "reason", "bad_frame", "msg_id", echoID(msgID))
		return false
	}
	// Local proxy notices are never stored as peer messages in the durable inbox.
	// E7 Fix 2: "Queued" and "rate limited" notices NEVER wake (stored cleanly in notices/status);
	// "Refused, will never arrive" notices MAY wake, at most once per partner in 10 minutes.
	if o.notice {
		ep.recordNotice(fromLabel, text, msgID)
		if !p.stopping.Load() && !o.quiet && classifyNoticeForWake(text, o.short) == "refused" {
			if enabled, _ := ep.effectiveAutoWake(); enabled {
				partnerKey := noticePartnerKey(fromLabel)
				if !ep.canRefusedNoticeWake(partnerKey) {
					p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "notice_refused_throttled")
					return true
				}
				if ep.wakeBrake != nil && !ep.wakeBrake.TryStartNoticeWake() {
					p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "notice_refused_coalesced")
					return true
				}
				ref := agyattach.ShortRef(msgID)
				onDone := func(ok bool) {
					if ok {
						ep.recordRefusedNoticeWake(partnerKey)
					}
					if ep.wakeBrake != nil {
						ep.finishWakeAndDrain(ok, ok, "")
					}
				}
				if ep.dispatchWakeWithDone(msgID, ref, fromLabel, mode, o, onDone) {
					p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "notice_refused_wake")
				} else {
					p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "notice_refused_failed")
				}
				return true
			}
		}
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "notice")
		return true
	}
	// §28 hold-before-write: refuse to persist into the durable inbox while a hold is active.
	if st, cause := p.predictHold(mode); st == "held" {
		if o.info != nil {
			o.info.Nack = "held_by_host"
		}
		p.Event("drop", "reason", "held_by_host", "cause", cause, "msg_id", msgID)
		return false
	}

	// Fail closed on non-relay-format messages: never store unquoted text as "a4sx".
	_, rest, _ := strings.Cut(text, "\n")
	raw, last, nl := rpartition(rest, "\n")
	if !strings.HasPrefix(text, harness.RelayFirst) || !nl || !strings.HasPrefix(last, harness.RelayLast) {
		p.Event("drop", "reason", "mcp_attach_non_relay", "msg_id", msgID)
		return false
	}
	body := harness.HcNeutralLines(raw, "markup")
	if len(raw) > AttachTextMax || len(body) > AttachTextMax {
		p.Event("drop", "reason", "too_large_after_normalise", "msg_id", msgID)
		return false
	}
	name, _, _ := strings.Cut(fromLabel, " (")
	name = attachFromDropRe.ReplaceAllString(name, "")
	if len(name) > 64 {
		name = name[:64]
	}
	fromName := name

	meshLabel := ""
	if mid, ok := ep.meshID().(string); ok {
		meshLabel = harness.HcNormalise(mid)
		if utf8.RuneCountInString(meshLabel) > 64 {
			meshLabel = string([]rune(meshLabel)[:64])
		}
	}

	ep.refreshWakeBrakeConfig()
	wakeEnabled, wakeReason := ep.effectiveAutoWake()
	var initAnnounced *bool
	if wakeEnabled {
		initAnnounced = agyattach.BoolPtr(false)
	} else {
		ep.storedWhileWakeOff.Store(true)
	}

	ep.resetWakeTries(msgID)
	err := ep.inbox.Append(MCPInboxMessage{
		MsgID:      msgID,
		From:       fromName,
		To:         p.Agent,
		Mesh:       meshLabel,
		ReceivedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Body:       body,
		Announced:  initAnnounced,
	})
	if err != nil {
		if errors.Is(err, ErrMCPInboxBadMsgID) {
			if o.info != nil {
				o.info.BadFrame = true
			}
			p.Event("drop", "reason", "bad_frame", "msg_id", echoID(msgID))
			return false
		}
		if errors.Is(err, ErrMCPInboxFull) || errors.Is(err, ErrMCPInboxSenderQuotaFull) {
			if o.info != nil {
				o.info.Drop = "queue_full"
			}
			reason := "mcp_inbox_full"
			if errors.Is(err, ErrMCPInboxSenderQuotaFull) {
				reason = "mcp_inbox_sender_quota_full"
			}
			p.Event("drop", "reason", reason, "msg_id", msgID)
			return false
		}
		p.Event("drop", "reason", "mcp_inbox_failed", "msg_id", msgID)
		return false
	}
	if !wakeEnabled {
		if o.info != nil {
			o.info.PullOnly = true
		}
		p.Event("auto_wake_skipped", "msg_id", msgID, "reason", wakeReason)
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox")
		return true
	}

	ref := agyattach.ShortRef(msgID)
	if ep.wakeBrake != nil {
		if ocWaker := ep.getOpenCodeWaker(); ocWaker != nil && ep.wakeBrake.NeedsHumanCheck() {
			if hid, cms, ok := ocWaker.LatestHumanMessage(context.Background()); ok {
				ep.wakeBrake.RecordHumanMessageID(hid, cms)
			}
		}
		ep.refreshWakeBrakeConfig()
		dec := ep.wakeBrake.DecideWake(fromName, msgID, ref)
		if !dec.Allow {
			if dec.Slowed {
				if dec.WaitDuration > 0 {
					ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
				}
				p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox_brake_delayed")
			} else {
				p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox_coalesced")
			}
			return true
		}
	}

	if ann, _, _ := ep.inbox.IsAnnounced(msgID); ann || !ep.tryClaimWake(msgID) {
		ep.finishWakeAndDrain(false, true, "")
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox_coalesced")
		return true
	}

	onDone := ep.makeWakeDone(msgID, nil, ep.wakeBrake != nil)
	ep.dispatchWakeWithOutcome(msgID, ref, fromLabel, mode, o, onDone)
	return true
}

// dispatchWakeWithDone wraps dispatchWakeWithOutcome for callers that only need a bool callback.
func (ep *mcpAttachEndpoint) dispatchWakeWithDone(msgID, ref, fromLabel, mode string, o deliverOpts, onDone func(ok bool)) bool {
	return ep.dispatchWakeWithOutcome(msgID, ref, fromLabel, mode, o, wrapWakeDone(onDone))
}

// dispatchWakeWithOutcome routes an allowed wake to the active async controller (Codex, Grok,
// Cursor, or OpenCode), guaranteeing onDone(wakeOutcome) is invoked once finished.
func (ep *mcpAttachEndpoint) dispatchWakeWithOutcome(msgID, ref, fromLabel, mode string, o deliverOpts, onDone func(wakeOutcome)) bool {
	p := ep.p
	if ep.codexWakeEnabled() {
		if !ep.codexWakeReady() {
			if o.info != nil {
				o.info.PullOnly = true
			}
			p.Event("codex_wake_failed", "msg_id", msgID, "reason", "not_configured")
			p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox_pull_fallback")
			if onDone != nil {
				onDone(wakeOutcome{})
			}
			return false
		}
		if _, bindErr := ep.boundCodexThreadID(); bindErr != "" {
			if o.info != nil {
				o.info.PullOnly = true
			}
			p.Event("codex_wake_failed", "msg_id", msgID, "reason", bindErr)
			p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox_pull_fallback")
			if onDone != nil {
				onDone(wakeOutcome{})
			}
			return false
		}
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "codex_wake")
		if ep.codexWakeCtrl != nil {
			ep.codexWakeCtrl.triggerWithOutcome(msgID, ref, onDone)
			return true
		}
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return false
	}
	if isGrokMCPDisplay(ep.harnessDisplay) && ep.getGrokWakeConfig().Enabled {
		if !ep.grokWakeReady() {
			if o.info != nil {
				o.info.PullOnly = true
			}
			reason := "unbound"
			if ep.getGrokWakeConfig().SessionID != "" {
				reason = "bad_session_id"
			}
			p.Event("grok_wake_fallback", "msg_id", msgID, "reason", reason)
			p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox")
			if onDone != nil {
				onDone(wakeOutcome{})
			}
			return false
		}
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox+grok_wake")
		if ep.grokWakeCtrl != nil {
			ep.grokWakeCtrl.triggerWithOutcome(msgID, ref, onDone)
			return true
		}
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return false
	}
	if ep.cursorWakeEnabled() && ep.getOpenCodeWaker() == nil {
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox")
		ep.cursorWake.triggerWithOutcome(msgID, ref, onDone)
		return true
	}
	if waker := ep.getOpenCodeWaker(); waker != nil {
		if ep.wakeLimiter != nil && !ep.wakeLimiter.allow() {
			if o.info != nil {
				o.info.PullOnly = true
			}
			p.Event("opencode_wake_skipped", "msg_id", msgID, "reason", "rate_limited")
			p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox")
			if onDone != nil {
				onDone(wakeOutcome{})
			}
			return false
		}
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox+opencode_fork_wake")
		if ep.openCodeWakeCtrl != nil {
			ep.openCodeWakeCtrl.triggerWithOutcome(msgID, ref, onDone)
			return true
		}
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", MCPAttachHarness, "delivery", "inbox")
	if onDone != nil {
		onDone(wakeOutcome{})
	}
	return false
}

// handleWakeRetryUntried handles POST /v1/wake/retry-untried (normal cell token + Host/Origin
// checks in ServeHTTP). Clears stale untried/unreadable version flags and triggers a wake for
// the latest unread message; the wake controller still re-probes the binary/server version and
// enforces exact match against tried versions or cells.json wake_allowed_untried_version.
func (ep *mcpAttachEndpoint) handleWakeRetryUntried(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	ep.setGrokVersionState("", false)
	ep.setCodexVersionState("", false)
	if ep.openCodeWakeCtrl != nil {
		ep.openCodeWakeCtrl.clearUntriedErr()
	}
	triggered := false
	if enabled, _ := ep.effectiveAutoWake(); enabled && ep.inbox != nil {
		if msgs, _, err := ep.inbox.List(true, 1); err == nil && len(msgs) > 0 {
			m := msgs[0]
			allow := true
			var onDone func(wakeOutcome)
			if ep.wakeBrake != nil {
				ep.refreshWakeBrakeConfig()
				dec := ep.wakeBrake.DecideWake(m.From, m.MsgID, m.Ref)
				if !dec.Allow {
					allow = false
					if dec.Slowed && dec.WaitDuration > 0 {
						ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
					}
				} else {
					onDone = ep.makeWakeDone(m.MsgID, nil, true)
				}
			} else {
				onDone = ep.makeWakeDone(m.MsgID, nil, false)
			}
			if allow && ep.tryClaimWake(m.MsgID) {
				triggered = ep.dispatchWakeWithOutcome(m.MsgID, m.Ref, m.From, "allow_untried_version", deliverOpts{}, onDone)
			} else if allow {
				if ep.wakeBrake != nil {
					ep.finishWakeAndDrain(false, true, "")
				}
			}
		}
	}
	attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}, {K: "triggered", V: triggered}})
}

// handleWakeDeliverNow handles POST /v1/wake/deliver-now (authenticated loopback IPC).
// Triggers ONE immediate coalesced wake-up for slowed peer(s) while keeping the brake ACTIVE.
func (ep *mcpAttachEndpoint) handleWakeDeliverNow(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	peerFilter, _ := body["peer"].(string)
	ep.refreshWakeBrakeConfig()
	if ep.wakeBrake == nil {
		attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}, {K: "delivered", V: 0}})
		return
	}
	if enabled, _ := ep.effectiveAutoWake(); !enabled {
		attachReply(w, 200, pyjson.Obj{
			{K: "ok", V: true},
			{K: "delivered", V: 0},
			{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()},
		})
		return
	}
	items := ep.wakeBrake.DeliverNow(peerFilter)
	delivered := 0
	for _, wp := range items {
		ep.mcpMu.Lock()
		if t, ok := ep.brakeTimers[wp.PeerKey]; ok {
			t.Stop()
			delete(ep.brakeTimers, wp.PeerKey)
		}
		ep.mcpMu.Unlock()
		msgID, ref := wp.MsgID, wp.Ref
		var bulkIDs []string
		if m, found := ep.oldestUnannouncedForPeer(wp.Peer, false); found {
			msgID, ref = m.MsgID, m.Ref
			if m.Announced == nil {
				bulkIDs = []string{msgID}
			}
		} else if ref == "" {
			if mid, r, found := latestUnreadRefForPeer(ep.inbox, wp.Peer); found {
				msgID, ref = mid, r
			} else {
				continue
			}
		}
		if enabled, _ := ep.effectiveAutoWake(); !enabled {
			continue
		}
		ep.resetWakeTries(msgID)
		if !ep.tryClaimWake(msgID) {
			continue
		}
		if ep.dispatchWakeWithOutcome(msgID, ref, wp.Peer, "deliver_now", deliverOpts{}, ep.makeWakeDone(msgID, bulkIDs, false)) {
			delivered++
		}
	}
	attachReply(w, 200, pyjson.Obj{
		{K: "ok", V: true},
		{K: "delivered", V: delivered},
		{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()},
	})
}

func isClaudeCodeHarness(display string) bool {
	switch strings.ToLower(strings.TrimSpace(display)) {
	case "claude", "claude-code", "claude-attach", "claude-stream":
		return true
	default:
		return false
	}
}

func (ep *mcpAttachEndpoint) nowNotice() time.Time {
	ep.mcpMu.Lock()
	clk := ep.noticeClock
	ep.mcpMu.Unlock()
	if clk != nil {
		return clk().UTC()
	}
	return time.Now().UTC()
}

func (ep *mcpAttachEndpoint) canRefusedNoticeWake(partnerKey string) bool {
	now := ep.nowNotice()
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if ep.refusedNoticeLast == nil {
		return true
	}
	if last, ok := ep.refusedNoticeLast[partnerKey]; ok && now.Sub(last) < noticeRefusedWakeInterval {
		return false
	}
	return true
}

func (ep *mcpAttachEndpoint) recordRefusedNoticeWake(partnerKey string) {
	now := ep.nowNotice()
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if ep.refusedNoticeLast == nil {
		ep.refusedNoticeLast = map[string]time.Time{}
	}
	ep.refusedNoticeLast[partnerKey] = now
}

func noticePartnerKey(fromLabel string) string {
	s := strings.TrimSpace(fromLabel)
	if _, after, ok := strings.Cut(s, "(proxy notice about "); ok {
		if target, _, ok2 := strings.Cut(after, ")"); ok2 {
			k, _ := normalizeBrakePeer(target)
			return k
		}
	}
	k, _ := normalizeBrakePeer(s)
	return k
}

// classifyNoticeForWake classifies a local proxy/delivery notice for E7 Fix 2 auto-wake filtering.
// Returns "rate_limited", "queued", "refused", or "other".
func classifyNoticeForWake(text, short string) string {
	lt := strings.ToLower(text)
	ls := strings.ToLower(short)
	if strings.Contains(lt, "] not confirmed:") || strings.HasPrefix(lt, "not confirmed:") {
		return "other" // it may have arrived: "the connection dropped" is no refusal
	}
	if strings.Contains(lt, "rate limited") || strings.Contains(lt, "rate_limited") || strings.Contains(lt, "rate-limited") {
		return "rate_limited"
	}
	if strings.Contains(ls, "waits until") || strings.Contains(lt, "waits until") ||
		strings.Contains(lt, "only waits") || strings.Contains(lt, "keeps your message") ||
		strings.Contains(lt, "keeps it") ||
		(strings.Contains(lt, "queued") && !strings.Contains(lt, "not queued") && !strings.Contains(lt, "dropped") && !strings.Contains(lt, "not delivered")) {
		return "queued"
	}
	if strings.Contains(lt, "was not delivered") || strings.Contains(lt, "not delivered") ||
		strings.Contains(lt, "not queued") || strings.Contains(lt, "dropped") ||
		strings.Contains(lt, "expired after") || strings.Contains(lt, "will never arrive") ||
		strings.Contains(lt, "refused") || strings.Contains(lt, "denied") ||
		strings.Contains(lt, "not allowed") || strings.Contains(lt, "nothing reached") ||
		strings.Contains(ls, "not delivered") {
		return "refused"
	}
	return "other"
}

func isGrokMCPDisplay(display string) bool {
	return display == "grok" || display == "grok-build"
}

func (ep *mcpAttachEndpoint) setGrokWakeConfig(cfg harness.GrokWakeConfig) {
	ep.mcpMu.Lock()
	ep.grokWake = cfg
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) getGrokWakeConfig() harness.GrokWakeConfig {
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return ep.grokWake
}

func (ep *mcpAttachEndpoint) grokWakeReady() bool {
	if ep == nil || !isGrokMCPDisplay(ep.harnessDisplay) {
		return false
	}
	cfg := ep.getGrokWakeConfig()
	return cfg.Enabled && harness.ValidGrokSessionID(cfg.SessionID)
}
