package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	// GrokReadStatusDeclined is the verbatim status shown when the first tick (read) is off / declined.
	GrokReadStatusDeclined = "Reads when asked"
	// GrokReadStatusBlockedBySettings is the exact status line
	// shown when the user's own Grok settings block read_message (deny or repeated cancelled read).
	GrokReadStatusBlockedBySettings = "Grok isn't allowed to read mesh messages by its own settings."

	sentWakeDraftsMax    = 256
	maxPendingWakeDrafts = 32

	// PendingDraftsFullText is shown verbatim when all 32 waiting draft slots are occupied.
	PendingDraftsFullText = "32 answers are waiting here. Send, copy or discard some of them. Until then new messages wait and don't start this chat."
)

// pendingWakeDraft holds the exact immutable draft waiting for the person's click (or retry),
// shared across Grok, OpenCode, and Codex. Strictly in-memory: never persisted across proxy restarts
// so stale approvals can never execute.
type pendingWakeDraft struct {
	active      bool
	program     string // "grok" | "opencode" | "codex"
	draftID     string // unique random ID ("gdr_" + 32 hex)
	msgID       string // stable outbound idempotency key generated ONCE for this draft
	wakingMsgID string // exact inbound message ID that woke the chat
	peerName    string // sender cell name
	peerID      string // resolved receiver cell aid
	text        string // exact stored bytes (never mutated or silently stripped)
	sha256      string // hex SHA-256 of exact stored text bytes
	truncated   bool   // true if raw draft exceeded AttachTextMax (32 KiB)
	state       string // "pending" | "in_flight" | "sent" | "failed"
	lastError   string // sanitized error key from last failed send attempt
	used        bool   // true once accepted/sent so double-click/retry never sends twice
}

type sentWakeDraftRec struct {
	msgID       string
	wakingMsgID string
	peer        string
	program     string
}

type autoSentWakeRec struct {
	msgID       string
	wakingMsgID string
	peer        string
	program     string
	text        string
	sentAt      string
	ok          bool
	errKey      string
}

// grokWakeController serializes background Grok Build wakes for a single cell (strictly one turn
// at a time; later messages stay in the durable inbox and coalesce into at most one pending wake).
// Always passes ONLY the fixed pointer sentence (agyattach.FormatPointer(ref)), never peer body text.
// The woken run NEVER gets the right to send; it may only read (exact read tool name), and writes
// its final text which the proxy sends directly (either immediately when send is ticked, or after
// human click approval of the exact stored draft bytes).
type grokWakeController struct {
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

func newGrokWakeController(ep *mcpAttachEndpoint) *grokWakeController {
	ctx, cancel := context.WithCancel(context.Background())
	return &grokWakeController{
		ep:     ep,
		ctx:    ctx,
		cancel: cancel,
	}
}

func (c *grokWakeController) stop() {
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

func (c *grokWakeController) trigger(msgID, shortRef string) {
	c.triggerWithDone(msgID, shortRef, nil)
}

func (c *grokWakeController) triggerWithDone(msgID, shortRef string, onDone func(ok bool)) {
	c.triggerWithOutcome(msgID, shortRef, wrapWakeDone(onDone))
}

func (c *grokWakeController) triggerWithOutcome(msgID, shortRef string, onDone func(wakeOutcome)) {
	if c == nil || c.ep == nil {
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
		if reason != "" {
			c.ep.p.Event("grok_wake_skipped", "reason", reason, "msg_id", msgID)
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

func (c *grokWakeController) finishAll(activeOut wakeOutcome) {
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

// grokAllowToolsFromPolicy returns ONLY the exact read tool name when read is ticked.
// Woken Grok runs NEVER receive `--allow a4sx_mesh__a4sx_mesh_send_message`, even when send is ticked:
// the proxy always sends the answer itself (one path for both auto-send and click-to-send).
func grokAllowToolsFromPolicy(perm cli.GrokPermPolicy) []string {
	if perm.AllowRead {
		return []string{harness.GrokReadToolName}
	}
	return nil
}

func (c *grokWakeController) runLoop(msgID, shortRef string) {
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
			c.ep.p.Event("grok_wake_skipped", "reason", reason, "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		if c.ep.wakeLimiter != nil && !c.ep.wakeLimiter.allow() {
			c.ep.p.Event("grok_wake_skipped", "reason", "rate_limited", "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		if c.ep.pendingDraftsFull() {
			c.ep.p.Event("grok_wake_skipped", "reason", "pending_drafts_full", "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		wokeOK := false
		wakeSucceeded := false
		pointer, perr := agyattach.FormatPointer(curRef)
		if perr != nil {
			c.ep.p.Event("grok_wake_fallback", "msg_id", curMsgID, "reason", "bad_pointer")
		} else {
			perm := c.ep.readGrokPermPolicy()
			targetSender, _ := c.ep.inbox.PeerOf(curMsgID)
			cfg := c.ep.getGrokWakeConfig()
			// Check tried Grok version (or exact per-cell wake_allowed_untried_version) before launching external wake binary.
			if cfg.ExecResume == nil && cfg.ExecResumeWithStderr == nil && cfg.Bin != "" {
				ver := harness.ProbeBinaryVersion(c.ctx, cfg.Bin, nil)
				if !c.ep.isWakeVersionAllowed(ver, harness.IsGrokTriedVersion) {
					if ver == "" {
						c.ep.setGrokVersionState("", true)
						c.ep.p.Event("grok_wake_skipped", "reason", "grok_version_unreadable", "msg_id", curMsgID)
					} else {
						c.ep.setGrokVersionState(ver, false)
						c.ep.p.Event("grok_wake_skipped", "reason", "grok_untried_version", "version", ver, "msg_id", curMsgID)
					}
					c.finishAll(wakeOutcome{})
					return
				}
				c.ep.setGrokVersionState("", false)
			}
			cfg.AllowTools = grokAllowToolsFromPolicy(perm)
			cfg.UseShortResumeFlag = false
			// Never use the ACP leader path for wakes: it returns before message read
			// and bypasses --disable-web-search.
			cfg.PreferLeader = false

			c.ep.setGrokWakeInFlight(true)
			res, werr := harness.GrokWakeSession(c.ctx, cfg, pointer)
			c.ep.setGrokWakeInFlight(false)

			if werr == nil {
				// Scope read confirmation strictly to the exact waking msg_id AND target sender.
				readAfter, readErr := c.ep.inbox.IsReadFrom(curMsgID, targetSender)
				readConfirmed := curMsgID == "" || (readErr == nil && readAfter)
				isSoftDeny := !res.Cancelled && curMsgID != "" && readErr == nil && !readAfter

				switch {
				case res.Cancelled:
					// Grok process started and ran before cancelling/erroring: count toward WakeBrake.
					wokeOK = true
					tool := res.CancelledTool
					reason := "cancelled"
					if tool == "" && !readConfirmed {
						tool = harness.GrokReadToolName
						reason = "read_cancelled"
					}
					c.ep.p.Event("grok_wake_cancelled",
						"msg_id", curMsgID,
						"tool", tool,
						"reason", reason,
						"stop_reason", res.StopReason,
						"is_error", res.IsError,
					)
					if tool == harness.GrokSendToolName && readAfter {
						// Grok tried/cancelled send_message AFTER reading THIS exact waking message.
						// Re-read live perm so removing the tick during the run takes effect immediately.
						c.ep.handleWakeAnswer(curMsgID, targetSender, "grok", res.DraftText, res.DraftTruncated, c.ep.readCellAutoSend())
					}
					// Cancelled reads (e.g. headless ask / permission_cancelled) are NOT sticky:
					// do NOT mark read_blocked_by_settings so the next message is tried again.
					// Actual config.toml `deny` rules (rc=0, end_turn w/o read) enter isSoftDeny below.
				case isSoftDeny:
					// Grok process started and ran to end_turn without calling read_message: count toward WakeBrake.
					wokeOK = true
					// Catches user config.toml `deny` rules (rc=0, is_error:false, stopReason:"end_turn" w/o MCP call).
					c.ep.p.Event("grok_wake_cancelled",
						"msg_id", curMsgID,
						"tool", harness.GrokReadToolName,
						"reason", "read_not_confirmed",
						"stop_reason", res.StopReason,
						"is_error", res.IsError,
					)
					if perm.AllowRead || strings.EqualFold(res.StopReason, "end_turn") {
						c.ep.recordGrokReadBlocked(perm, true)
					}
				default:
					wokeOK = true
					wakeSucceeded = true
					c.ep.resetGrokReadCancelStreak()
					c.ep.p.Event("grok_wake_ok", "msg_id", curMsgID, "method", res.Method, "detail", res.Detail, "session_id", res.SessionID)
					if curMsgID != "" && readAfter && (res.DraftText != "" || res.DraftTruncated) {
						// Single unified path: woken run wrote its final text; proxy sends or holds as draft.
						c.ep.handleWakeAnswer(curMsgID, targetSender, "grok", res.DraftText, res.DraftTruncated, c.ep.readCellAutoSend())
					}
				}
			} else {
				var ue *harness.UncertainErr
				var re *harness.RefusedErr
				switch {
				case errors.As(werr, &ue):
					// Grok started and failed/timed out after start: count toward WakeBrake.
					wokeOK = true
					c.ep.p.Event("grok_wake_unknown", "state", "unknown", "reason", "not_known", "msg_id", curMsgID)
				case errors.As(werr, &re):
					// session_mismatch is returned only after Grok ran and exited; all other RefusedErrs are pre-start.
					if re.Kind == "session_mismatch" {
						wokeOK = true
					}
					c.ep.p.Event("grok_wake_fallback", "msg_id", curMsgID, "reason", re.Kind)
				default:
					wokeOK = true
					c.ep.p.Event("grok_wake_unknown", "state", "unknown", "reason", "not_known", "msg_id", curMsgID)
				}
			}
		}

		out := wakeOutcome{brakeOK: wokeOK, announced: wakeSucceeded, started: true}

		// If waking was turned OFF mid-flight (or blocked by deny/ask), clear pending immediately so no follow-up wake runs.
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

func (ep *mcpAttachEndpoint) readGrokPermPolicy() cli.GrokPermPolicy {
	if ep == nil {
		return cli.GrokPermPolicy{}
	}
	ep.mcpMu.Lock()
	cellsPath := ep.cellsPath
	iid := ep.iid
	ep.mcpMu.Unlock()
	pol, _ := cli.ReadCellGrokPermPolicy(cellsPath, iid)
	return pol
}

func (ep *mcpAttachEndpoint) setGrokWakeInFlight(inFlight bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.grokWakeInFlight = inFlight
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) resetGrokReadCancelStreak() {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.grokReadCancelStreak = 0
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) recordGrokReadBlocked(perm cli.GrokPermPolicy, immediate bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.grokReadCancelStreak++
	block := immediate || ep.grokReadCancelStreak >= 2
	if block && !ep.grokReadBlocked {
		ep.grokReadBlocked = true
		ep.grokReadBlockedPerm = perm
		if ep.p != nil {
			ep.p.Event("grok_read_blocked", "reason", "read_blocked_by_settings")
		}
	}
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) isGrokReadBlocked(curPerm cli.GrokPermPolicy) bool {
	if ep == nil {
		return false
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if !ep.grokReadBlocked {
		return false
	}
	// Automatically clear block if the user changed cell permissions.
	if curPerm != ep.grokReadBlockedPerm {
		ep.grokReadBlocked = false
		ep.grokReadCancelStreak = 0
		return false
	}
	return true
}

func (ep *mcpAttachEndpoint) clearGrokReadBlock() {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.grokReadBlocked = false
	ep.grokReadCancelStreak = 0
	ep.mcpMu.Unlock()
}

func draftSHA256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func (ep *mcpAttachEndpoint) resolvePeerID(fromName string) string {
	if ep == nil || ep.p == nil || fromName == "" {
		return ""
	}
	return ep.p.cellAid(strings.TrimSpace(fromName))
}

func (ep *mcpAttachEndpoint) checkSendPolicy(peerName, peerID string) (int, string) {
	if peerName == "" || peerID == "" {
		return 404, "no_peer"
	}
	if ep.p.flows != nil {
		ep.p.flows.Poll(false)
	}
	curAid := ep.p.cellAid(peerName)
	if curAid == "" {
		return 404, "no_peer"
	}
	if curAid != peerID {
		return 403, "peer_changed"
	}
	if ep.p.flows != nil && ep.p.flows.Denied(ep.p.me(), Who{Aid: peerID, Name: peerName}) {
		return 403, "denied_sender_side"
	}
	if !ep.p.WantMirror(peerName) {
		return 404, "no_peer"
	}
	return 0, ""
}

func extractSendErrorKey(code int, ans pyjson.Obj) string {
	if code != 200 {
		if ev, _ := ans.Get("error"); ev != nil {
			if s, ok := ev.(string); ok && s != "" {
				return s
			}
		}
		return "send_failed"
	}
	if n, _ := ans.Get("notice"); n != nil {
		if obj, ok := n.(pyjson.Obj); ok {
			if tv, _ := obj.Get("text"); tv != nil {
				if s, ok := tv.(string); ok && s != "" {
					if strings.Contains(strings.ToLower(s), "denied") || strings.Contains(strings.ToLower(s), "block") {
						return "denied"
					}
					if strings.Contains(strings.ToLower(s), "offline") {
						return "offline"
					}
				}
			}
		}
	}
	return "send_failed"
}

func (ep *mcpAttachEndpoint) setGrokVersionState(ver string, unreadable bool) {
	if ep == nil {
		return
	}
	ep.mcpMu.Lock()
	ep.grokUntriedVersion = ver
	ep.grokVersionUnreadable = unreadable
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) pendingDraftsFull() bool {
	if ep == nil {
		return false
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	return len(ep.pendingDrafts) >= maxPendingWakeDrafts
}

func (ep *mcpAttachEndpoint) setPendingDraftLocked(pend pendingWakeDraft) {
	if ep.pendingDrafts == nil {
		ep.pendingDrafts = map[string]pendingWakeDraft{}
	}
	if _, exists := ep.pendingDrafts[pend.wakingMsgID]; !exists {
		ep.pendingDraftOrder = append(ep.pendingDraftOrder, pend.wakingMsgID)
	}
	ep.pendingDrafts[pend.wakingMsgID] = pend
}

func (ep *mcpAttachEndpoint) deletePendingDraftLocked(wakingMsgID string) {
	if ep.pendingDrafts == nil {
		return
	}
	delete(ep.pendingDrafts, wakingMsgID)
	for i, id := range ep.pendingDraftOrder {
		if id == wakingMsgID {
			ep.pendingDraftOrder = append(ep.pendingDraftOrder[:i], ep.pendingDraftOrder[i+1:]...)
			break
		}
	}
}

func (ep *mcpAttachEndpoint) oldestPendingDraftLocked() pendingWakeDraft {
	for _, id := range ep.pendingDraftOrder {
		if ps, ok := ep.pendingDrafts[id]; ok && ps.active {
			return ps
		}
	}
	for _, ps := range ep.pendingDrafts {
		if ps.active {
			return ps
		}
	}
	return pendingWakeDraft{}
}

func (ep *mcpAttachEndpoint) snapshotPendingDraftsLocked() []pendingWakeDraft {
	if len(ep.pendingDrafts) == 0 {
		return nil
	}
	out := make([]pendingWakeDraft, 0, len(ep.pendingDrafts))
	seen := make(map[string]bool, len(ep.pendingDrafts))
	for _, id := range ep.pendingDraftOrder {
		if ps, ok := ep.pendingDrafts[id]; ok && ps.active {
			out = append(out, ps)
			seen[id] = true
		}
	}
	for id, ps := range ep.pendingDrafts {
		if ps.active && !seen[id] {
			out = append(out, ps)
		}
	}
	return out
}

func (ep *mcpAttachEndpoint) findPendingDraftByIDLocked(draftID string) (pendingWakeDraft, bool) {
	for _, ps := range ep.pendingDrafts {
		if ps.active && ps.draftID == draftID {
			return ps, true
		}
	}
	return pendingWakeDraft{}, false
}

func (ep *mcpAttachEndpoint) recordPendingWakeDraft(wakingMsgID, fromName, program, draft string, truncated bool) bool {
	if ep == nil || wakingMsgID == "" {
		return false
	}
	peerName := strings.TrimSpace(fromName)
	peerID := ep.resolvePeerID(peerName)
	draftID := "gdr_" + TokenHex(16)
	outMsgID := ULID() + "." + ep.p.launch
	sha := draftSHA256Hex(draft)
	prog := strings.TrimSpace(program)
	if prog == "" {
		prog = ep.harnessDisplay
	}

	ep.mcpMu.Lock()
	existing, already := ep.pendingDrafts[wakingMsgID]
	already = already && existing.active
	if !already && len(ep.pendingDrafts) >= maxPendingWakeDrafts {
		ep.mcpMu.Unlock()
		if ep.p != nil {
			ep.p.Event("wake_pending_full", "program", prog, "waking_msg_id", wakingMsgID)
		}
		return false
	}
	ep.setPendingDraftLocked(pendingWakeDraft{
		active:      true,
		program:     prog,
		draftID:     draftID,
		msgID:       outMsgID,
		wakingMsgID: wakingMsgID,
		peerName:    peerName,
		peerID:      peerID,
		text:        draft,
		sha256:      sha,
		truncated:   truncated,
		state:       "pending",
	})
	if ep.pendingDraftNoticed == nil {
		ep.pendingDraftNoticed = map[string]bool{}
	}
	shouldNotify := !already && !ep.pendingDraftNoticed[wakingMsgID]
	if shouldNotify {
		if len(ep.pendingDraftNoticed) >= MCPInboxMaxMessages {
			clear(ep.pendingDraftNoticed)
		}
		ep.pendingDraftNoticed[wakingMsgID] = true
	}
	ep.mcpMu.Unlock()
	if shouldNotify && ep.p != nil {
		ep.p.sendAnswerPendingNotice(wakingMsgID, peerName, prog)
	}
	return true
}

// handleWakeAnswer implements the SINGLE unified proxy-sent path for a completed woken run
// across Grok, OpenCode, AND Codex:
//   - When allowSend is ticked live for this cell and draft is non-empty and not truncated: proxy
//     sends immediately to the exact peer whose message woke the chat, re-checking mesh rules and
//     counting the wake brake.
//   - Otherwise: proxy stores exact immutable draft bytes in memory for human click approval and
//     notifies the sender via op:"peer_notice" (code:"answer_pending").
func (ep *mcpAttachEndpoint) handleWakeAnswer(wakingMsgID, fromName, program, draft string, truncated bool, allowSend bool) {
	if ep == nil || wakingMsgID == "" {
		return
	}
	peerName := strings.TrimSpace(fromName)
	prog := strings.TrimSpace(program)
	if prog == "" {
		prog = ep.harnessDisplay
	}
	if !allowSend || draft == "" || truncated {
		ep.recordPendingWakeDraft(wakingMsgID, peerName, prog, draft, truncated)
		return
	}
	peerID := ep.resolvePeerID(peerName)
	draftID := "gdr_" + TokenHex(16)
	outMsgID := ULID() + "." + ep.p.launch
	sha := draftSHA256Hex(draft)

	if pcode, perr := ep.checkSendPolicy(peerName, peerID); pcode != 0 {
		ep.recordAutoSendResult(outMsgID, wakingMsgID, peerName, prog, draft, false, perr)
		ep.storeFailedPendingWakeDraft(draftID, outMsgID, wakingMsgID, peerName, peerID, prog, draft, sha, perr)
		return
	}
	code, ans := ep.sendWithMsgID(peerName, draft, outMsgID, 0, "", true)
	if code == 200 && !sendAnswerFailed(ans) {
		ep.recordAutoSendResult(outMsgID, wakingMsgID, peerName, prog, draft, true, "")
		if ep.wakeBrake != nil {
			ep.wakeBrake.RecordSend(peerName)
		}
		if ep.inbox != nil {
			_ = ep.inbox.MarkAnswered(wakingMsgID)
		}
		ep.mcpMu.Lock()
		ep.recordSentDraftLocked(draftID, outMsgID, wakingMsgID, peerName, prog)
		ep.deletePendingDraftLocked(wakingMsgID)
		ep.mcpMu.Unlock()
		ep.p.Event("wake_auto_sent", "program", prog, "msg_id", outMsgID, "waking_msg_id", wakingMsgID, "peer", peerName, "ok", true)
		return
	}
	errKey := extractSendErrorKey(code, ans)
	ep.recordAutoSendResult(outMsgID, wakingMsgID, peerName, prog, draft, false, errKey)
	ep.storeFailedPendingWakeDraft(draftID, outMsgID, wakingMsgID, peerName, peerID, prog, draft, sha, errKey)
	ep.p.Event("wake_auto_send_failed", "program", prog, "msg_id", outMsgID, "waking_msg_id", wakingMsgID, "peer", peerName, "error", errKey)
}

func (ep *mcpAttachEndpoint) recordAutoSendResult(outMsgID, wakingMsgID, peerName, program, text string, ok bool, errKey string) {
	ep.mcpMu.Lock()
	ep.lastAutoSent = &autoSentWakeRec{
		msgID:       outMsgID,
		wakingMsgID: wakingMsgID,
		peer:        peerName,
		program:     program,
		text:        text,
		sentAt:      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		ok:          ok,
		errKey:      errKey,
	}
	ep.mcpMu.Unlock()
}

func (ep *mcpAttachEndpoint) storeFailedPendingWakeDraft(draftID, outMsgID, wakingMsgID, peerName, peerID, program, draft, sha, errKey string) bool {
	prog := strings.TrimSpace(program)
	if prog == "" {
		prog = ep.harnessDisplay
	}
	ep.mcpMu.Lock()
	_, already := ep.pendingDrafts[wakingMsgID]
	if !already && len(ep.pendingDrafts) >= maxPendingWakeDrafts {
		ep.mcpMu.Unlock()
		if ep.p != nil {
			ep.p.Event("wake_pending_full", "program", prog, "waking_msg_id", wakingMsgID)
		}
		return false
	}
	ep.setPendingDraftLocked(pendingWakeDraft{
		active:      true,
		program:     prog,
		draftID:     draftID,
		msgID:       outMsgID,
		wakingMsgID: wakingMsgID,
		peerName:    peerName,
		peerID:      peerID,
		text:        draft,
		sha256:      sha,
		state:       "failed",
		lastError:   errKey,
	})
	ep.mcpMu.Unlock()
	return true
}

func (ep *mcpAttachEndpoint) recordSentDraftLocked(draftID, outMsgID, wakingMsgID, peer, program string) {
	if ep.sentDrafts == nil {
		ep.sentDrafts = map[string]sentWakeDraftRec{}
	}
	if len(ep.sentDrafts) >= sentWakeDraftsMax {
		clear(ep.sentDrafts)
	}
	ep.sentDrafts[draftID] = sentWakeDraftRec{
		msgID:       outMsgID,
		wakingMsgID: wakingMsgID,
		peer:        peer,
		program:     program,
	}
}

// checkGrokSendGrant refuses POST /v1/send from ANY woken Grok run without exception.
// Also rejects any legacy/forged send_grant header or body field.
func (ep *mcpAttachEndpoint) checkGrokSendGrant(r *http.Request, body map[string]any) (int, string) {
	if ep == nil || !isGrokMCPDisplay(ep.harnessDisplay) {
		return 0, ""
	}
	explicitGrantID := strings.TrimSpace(r.Header.Get("X-A4SX-Send-Grant"))
	if explicitGrantID == "" {
		if gv, ok := body["send_grant"].(string); ok {
			explicitGrantID = strings.TrimSpace(gv)
		}
	}
	if explicitGrantID != "" {
		if ep.p != nil {
			ep.p.Event("grok_send_grant_refused", "reason", "invalid_or_expired")
		}
		return 403, "send_grant_invalid"
	}
	ep.mcpMu.Lock()
	inFlight := ep.grokWakeInFlight
	ep.mcpMu.Unlock()
	if inFlight {
		if ep.p != nil {
			ep.p.Event("grok_send_grant_refused", "reason", "send_not_allowed")
		}
		return 403, "send_not_allowed"
	}
	return 0, ""
}

// handleWakeApproveSend handles app-only uiToken-protected POST /v1/wake/approve-send across
// Grok, OpenCode, and Codex. Accepts ONLY {"draft_id", "sha256"} (any "text" field is rejected —
// proxy sends ONLY its own exact stored draft bytes). Re-checks mesh rules at send time, uses the
// stable per-draft msg_id for idempotency across double-clicks/retries, and reports failures honestly.
func (ep *mcpAttachEndpoint) handleWakeApproveSend(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	// Reject any caller-supplied text field outright: proxy sends ONLY its own stored bytes.
	if _, hasText := body["text"]; hasText {
		mcpErr(w, 400, "unexpected_field")
		return
	}
	draftID, _ := body["draft_id"].(string)
	draftID = strings.TrimSpace(draftID)
	reqSHA, _ := body["sha256"].(string)
	reqSHA = strings.ToLower(strings.TrimSpace(reqSHA))
	if draftID == "" || reqSHA == "" {
		mcpErr(w, 400, "bad")
		return
	}

	ep.mcpMu.Lock()
	// Idempotent: a retry/double-click on an already-sent draft never sends twice.
	if sent, already := ep.sentDrafts[draftID]; already {
		ep.mcpMu.Unlock()
		attachReply(w, 200, pyjson.Obj{
			{K: "ok", V: true},
			{K: "sent", V: true},
			{K: "already_sent", V: true},
			{K: "draft_id", V: draftID},
			{K: "msg_id", V: sent.msgID},
			{K: "peer", V: sent.peer},
			{K: "program", V: sent.program},
		})
		return
	}
	if len(ep.pendingDrafts) == 0 {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "no_pending_send")
		return
	}
	pend, found := ep.findPendingDraftByIDLocked(draftID)
	if !found {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "draft_id_mismatch")
		return
	}
	if pend.text == "" {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "no_draft")
		return
	}
	if pend.truncated {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "draft_truncated")
		return
	}
	if subtle.ConstantTimeCompare([]byte(reqSHA), []byte(pend.sha256)) != 1 {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "draft_hash_mismatch")
		return
	}
	if pend.state == "sent" || pend.used {
		mid := pend.msgID
		peer := pend.peerName
		prog := pend.program
		ep.mcpMu.Unlock()
		attachReply(w, 200, pyjson.Obj{
			{K: "ok", V: true},
			{K: "sent", V: true},
			{K: "already_sent", V: true},
			{K: "draft_id", V: draftID},
			{K: "msg_id", V: mid},
			{K: "peer", V: peer},
			{K: "program", V: prog},
		})
		return
	}
	if pend.state == "in_flight" {
		mid := pend.msgID
		ep.mcpMu.Unlock()
		attachReply(w, 409, pyjson.Obj{
			{K: "ok", V: false},
			{K: "sent", V: false},
			{K: "error", V: "in_flight"},
			{K: "draft_id", V: draftID},
			{K: "msg_id", V: mid},
		})
		return
	}
	pend.state = "in_flight"
	pend.lastError = ""
	ep.pendingDrafts[pend.wakingMsgID] = pend
	ep.mcpMu.Unlock()

	failRetryable := func(httpCode int, errKey string) {
		ep.mcpMu.Lock()
		if cur, ok := ep.pendingDrafts[pend.wakingMsgID]; ok && cur.active && cur.draftID == pend.draftID {
			cur.state = "failed"
			cur.lastError = errKey
			ep.pendingDrafts[pend.wakingMsgID] = cur
		}
		ep.mcpMu.Unlock()
		ep.p.Event("wake_approve_send_failed", "program", pend.program, "draft_id", pend.draftID, "msg_id", pend.msgID, "sent", false, "error", errKey)
		attachReply(w, httpCode, pyjson.Obj{
			{K: "ok", V: false},
			{K: "sent", V: false},
			{K: "error", V: errKey},
			{K: "draft_id", V: pend.draftID},
			{K: "msg_id", V: pend.msgID},
			{K: "retryable", V: true},
		})
	}

	// Re-check normal mesh rules right at send time (block, rule change, removed/rebound member wins!).
	if pcode, perr := ep.checkSendPolicy(pend.peerName, pend.peerID); pcode != 0 {
		failRetryable(pcode, perr)
		return
	}

	code, ans := ep.sendWithMsgID(pend.peerName, pend.text, pend.msgID, 0, "", true)
	if code != 200 || sendAnswerFailed(ans) {
		errKey := extractSendErrorKey(code, ans)
		respCode := code
		if respCode == 200 {
			respCode = 502
		}
		failRetryable(respCode, errKey)
		return
	}

	// Success: mark sent, record idempotency entry, mark waking message answered, count wake brake.
	ep.mcpMu.Lock()
	ep.recordSentDraftLocked(pend.draftID, pend.msgID, pend.wakingMsgID, pend.peerName, pend.program)
	ep.lastAutoSent = &autoSentWakeRec{
		msgID:       pend.msgID,
		wakingMsgID: pend.wakingMsgID,
		peer:        pend.peerName,
		program:     pend.program,
		text:        pend.text,
		sentAt:      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		ok:          true,
	}
	if cur, ok := ep.pendingDrafts[pend.wakingMsgID]; ok && cur.draftID == pend.draftID {
		ep.deletePendingDraftLocked(pend.wakingMsgID)
	}
	ep.mcpMu.Unlock()

	if ep.wakeBrake != nil {
		ep.wakeBrake.RecordSend(pend.peerName)
	}
	if ep.inbox != nil {
		_ = ep.inbox.MarkAnswered(pend.wakingMsgID)
	}
	ep.p.Event("wake_approve_send_ok", "program", pend.program, "draft_id", pend.draftID, "msg_id", pend.msgID, "waking_msg_id", pend.wakingMsgID, "peer", pend.peerName, "sent", true)
	attachReply(w, 200, pyjson.Obj{
		{K: "ok", V: true},
		{K: "sent", V: true},
		{K: "draft_id", V: pend.draftID},
		{K: "msg_id", V: pend.msgID},
		{K: "peer", V: pend.peerName},
		{K: "peer_id", V: pend.peerID},
		{K: "program", V: pend.program},
	})
}

// handleWakeDiscardDraft handles POST /v1/wake/discard-draft (normal cell token ep.token +
// Host & Origin checks in ServeHTTP). Deletes ONLY the matching draft by draft_id from the
// bounded pending map so waiting slots can be freed without sending; the message stays in inbox.
func (ep *mcpAttachEndpoint) handleWakeDiscardDraft(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, false)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	draftID, _ := body["draft_id"].(string)
	draftID = strings.TrimSpace(draftID)
	if draftID == "" || len(draftID) > 128 {
		mcpErr(w, 400, "bad")
		return
	}
	ep.mcpMu.Lock()
	pend, found := ep.findPendingDraftByIDLocked(draftID)
	if !found {
		ep.mcpMu.Unlock()
		mcpErr(w, 404, "draft_not_found")
		return
	}
	if pend.state == "in_flight" {
		ep.mcpMu.Unlock()
		mcpErr(w, 409, "in_flight")
		return
	}
	ep.deletePendingDraftLocked(pend.wakingMsgID)
	remaining := len(ep.pendingDrafts)
	ep.mcpMu.Unlock()
	if ep.p != nil {
		ep.p.Event("wake_draft_discarded", "program", pend.program, "draft_id", draftID, "waking_msg_id", pend.wakingMsgID)
	}
	attachReply(w, 200, pyjson.Obj{
		{K: "ok", V: true},
		{K: "discarded", V: true},
		{K: "draft_id", V: draftID},
		{K: "pending_sends_count", V: remaining},
	})
}

// currentWriters returns sorted peer names currently allowed by mesh policy to write to this cell.
func (ep *mcpAttachEndpoint) currentWriters() []string {
	if ep == nil || ep.p == nil || ep.p.flows == nil {
		return nil
	}
	ep.p.flows.Poll(false)
	me := ep.p.me()
	ep.p.mu.Lock()
	names := make(map[string]string, len(ep.p.byName))
	for n, aid := range ep.p.byName {
		names[n] = aid
	}
	ep.p.mu.Unlock()
	var out []string
	for n, aid := range names {
		if ep.p.flows.Denied(Who{Aid: aid, Name: n}, me) {
			continue
		}
		if ep.p.maySend(n, ep.p.Agent, false) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// syncAndSnapshotNewWriters tracks peers that newly gained permission to write to this cell
// while "send without asking" is enabled, so the UI can show one quiet line per new cell.
func (ep *mcpAttachEndpoint) syncAndSnapshotNewWriters(allowSend bool, writers []string) []string {
	if ep == nil {
		return nil
	}
	ep.mcpMu.Lock()
	defer ep.mcpMu.Unlock()
	if !allowSend {
		ep.grokKnownWriters = nil
		ep.grokNewWriters = nil
		return nil
	}
	if ep.grokKnownWriters == nil {
		ep.grokKnownWriters = make(map[string]bool, len(writers))
		for _, w := range writers {
			ep.grokKnownWriters[w] = true
		}
		return nil
	}
	for _, w := range writers {
		if !ep.grokKnownWriters[w] {
			ep.grokKnownWriters[w] = true
			ep.grokNewWriters = append(ep.grokNewWriters, w)
		}
	}
	if len(ep.grokNewWriters) == 0 {
		return nil
	}
	out := make([]string, len(ep.grokNewWriters))
	copy(out, ep.grokNewWriters)
	return out
}

// handleWakeResetReadBlock clears a user-settings read block after the person updates their Grok config.
// Protected by the separate app-only uiToken in ServeHTTP.
func (ep *mcpAttachEndpoint) handleWakeResetReadBlock(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	ep.clearGrokReadBlock()
	attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}})
}

func (ep *mcpAttachEndpoint) maybeWakeGrok(msgID, shortRef string) {
	if ep == nil || ep.grokWakeCtrl == nil || !isGrokMCPDisplay(ep.harnessDisplay) || !ep.getGrokWakeConfig().Enabled {
		return
	}
	ep.grokWakeCtrl.trigger(msgID, shortRef)
}
