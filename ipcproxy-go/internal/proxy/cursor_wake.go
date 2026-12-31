package proxy

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// cursorWakeController serializes best-effort headless Cursor CLI wakes for a single bound
// cursor mcp-attach cell, coalescing bursts into at most one in-flight wake plus one pending retry.
type cursorWakeController struct {
	p       *Proxy
	ep      *mcpAttachEndpoint
	limiter *wakeRateLimiter

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.Mutex
	chatID     string
	workspace  string
	waker      *harness.CursorWaker
	running    bool
	pending    bool
	pendMsgID  string
	pendRef    string
	stopped    bool
	activeDone func(wakeOutcome)
	pendDone   func(wakeOutcome)
}

func newCursorWakeController(p *Proxy, limiter *wakeRateLimiter) *cursorWakeController {
	ctx, cancel := context.WithCancel(context.Background())
	c := &cursorWakeController{
		p:       p,
		limiter: limiter,
		ctx:     ctx,
		cancel:  cancel,
		waker:   &harness.CursorWaker{},
	}
	if p != nil && p.conf != nil {
		if cid, _ := p.conf["cursor_chat_id"].(string); harness.ValidCursorChatID(cid) {
			c.chatID = cid
		}
		if ws, _ := p.conf["cursor_workspace"].(string); ws != "" && harness.ValidCursorWorkspace(ws) {
			c.workspace = ws
		}
	}
	if c.chatID == "" {
		if cid := strings.TrimSpace(os.Getenv(harness.CursorChatIDEnv)); harness.ValidCursorChatID(cid) {
			c.chatID = cid
		}
	}
	if c.workspace == "" {
		if ws := strings.TrimSpace(os.Getenv(harness.CursorWorkspaceEnv)); ws != "" && harness.ValidCursorWorkspace(ws) {
			c.workspace = ws
		}
	}
	return c
}

func (c *cursorWakeController) stop() {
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

func (c *cursorWakeController) bind(chatID, workspace string) (int, pyjson.Obj) {
	if !harness.ValidCursorChatID(chatID) {
		return 400, pyjson.Obj{{K: "error", V: "bad_chat_id"}}
	}
	if !harness.ValidCursorWorkspace(workspace) {
		return 400, pyjson.Obj{{K: "error", V: "bad_workspace"}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chatID != "" && c.chatID != chatID {
		return 409, pyjson.Obj{{K: "error", V: "cell_already_bound"}}
	}
	c.chatID = chatID
	if workspace != "" {
		c.workspace = workspace
	}
	res := pyjson.Obj{
		{K: "ok", V: true},
		{K: "bound", V: true},
		{K: "chat_id", V: c.chatID},
	}
	if c.workspace != "" {
		res = append(res, pyjson.KV{K: "workspace", V: c.workspace})
	}
	return 200, res
}

func (c *cursorWakeController) trigger(msgID, shortRef string) {
	c.triggerWithDone(msgID, shortRef, nil)
}

func (c *cursorWakeController) triggerWithDone(msgID, shortRef string, onDone func(ok bool)) {
	c.triggerWithOutcome(msgID, shortRef, wrapWakeDone(onDone))
}

func (c *cursorWakeController) triggerWithOutcome(msgID, shortRef string, onDone func(wakeOutcome)) {
	if c == nil || !harness.CursorAutoWakeEnabled() {
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if c.ep != nil {
		if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
			if reason != "" {
				c.p.Event("cursor_wake_skipped", "reason", reason, "msg_id", msgID)
			}
			if onDone != nil {
				onDone(wakeOutcome{})
			}
			return
		}
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if c.chatID == "" {
		c.mu.Unlock()
		c.p.Event("cursor_wake_skipped", "reason", "unbound", "msg_id", msgID)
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

func (c *cursorWakeController) finishAll(activeOut wakeOutcome) {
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

func (c *cursorWakeController) runLoop(msgID, shortRef string) {
	defer c.wg.Done()
	curMsgID, curRef := msgID, shortRef
	for {
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			c.finishAll(wakeOutcome{})
			return
		}
		chatID := c.chatID
		workspace := c.workspace
		base := c.waker
		c.mu.Unlock()

		// Re-check live per-cell wake policy immediately before every external wake call.
		if c.ep != nil {
			if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
				c.p.Event("cursor_wake_skipped", "reason", reason, "msg_id", curMsgID)
				c.finishAll(wakeOutcome{})
				return
			}
		}

		if c.limiter != nil && !c.limiter.allow() {
			c.p.Event("cursor_wake_skipped", "reason", "rate_limited", "msg_id", curMsgID)
			c.finishAll(wakeOutcome{})
			return
		}

		var w harness.CursorWaker
		if base != nil {
			w = *base
		}
		w.ChatID = chatID
		w.Workspace = workspace

		err := w.Wake(c.ctx, curRef)
		var ue *harness.UncertainErr
		wokeOK := err == nil
		wakeSucceeded := err == nil
		switch {
		case err == nil:
			c.p.Event("cursor_wake_ok", "msg_id", curMsgID, "chat_id", chatID)
		case errors.Is(err, harness.ErrCursorWakeDisabled):
			// Switch turned off between trigger and execution; silent no-op.
		case errors.Is(err, harness.ErrCursorCLINotFound):
			c.p.Event("cursor_wake_fallback", "reason", "cli_unavailable", "msg_id", curMsgID)
		case errors.Is(err, harness.ErrCursorChatUnbound):
			c.p.Event("cursor_wake_skipped", "reason", "unbound", "msg_id", curMsgID)
		case errors.As(err, &ue):
			// Process may have started (timeout/error after spawn): count toward WakeBrake,
			// matching Codex and Grok wake drivers.
			wokeOK = true
			c.p.Event("cursor_wake_unknown", "state", "unknown", "reason", "not_known", "msg_id", curMsgID)
		default:
			c.p.Event("cursor_wake_failed", "reason", pf.PyErrName(err), "msg_id", curMsgID)
		}

		out := wakeOutcome{brakeOK: wokeOK, announced: wakeSucceeded, started: true}

		// If waking was turned OFF mid-flight, clear pending immediately so no follow-up wake runs.
		stillEnabled := true
		if c.ep != nil {
			stillEnabled, _ = c.ep.effectiveAutoWake()
		}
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

func (ep *mcpAttachEndpoint) cursorWakeEnabled() bool {
	return ep != nil && ep.harnessDisplay == "cursor" && ep.cursorWake != nil && harness.CursorAutoWakeEnabled()
}

func (ep *mcpAttachEndpoint) setCursorWakerForTest(w *harness.CursorWaker) {
	if ep == nil || ep.cursorWake == nil {
		return
	}
	ep.cursorWake.mu.Lock()
	ep.cursorWake.waker = w
	if w != nil && harness.ValidCursorChatID(w.ChatID) {
		ep.cursorWake.chatID = w.ChatID
	}
	if w != nil && w.Workspace != "" && harness.ValidCursorWorkspace(w.Workspace) {
		ep.cursorWake.workspace = w.Workspace
	}
	ep.cursorWake.mu.Unlock()
}

func (ep *mcpAttachEndpoint) handleCursorBind(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, false)
	if !ok || !ep.checkCellParam(w, body) {
		return
	}
	chatID, _ := body["chat_id"].(string)
	workspace, _ := body["workspace"].(string)
	code, ans := ep.cursorWake.bind(chatID, workspace)
	attachReply(w, code, ans)
}

func (ep *mcpAttachEndpoint) maybeWakeCursor(msgID, shortRef string) {
	if !ep.cursorWakeEnabled() {
		return
	}
	ep.cursorWake.trigger(msgID, shortRef)
}
