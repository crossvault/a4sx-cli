package main

import (
	"context"
	"strings"
	"sync"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/notify"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// cellNotifyHook observes Snapshot transitions in the desktop app and dispatches
// local-only, secret-free OS notifications via notify.Dispatcher.
// The first snapshot only records a baseline so app startup never spams toasts.
type cellNotifyHook struct {
	mu           sync.Mutex
	dispatcher   *notify.Dispatcher
	primed       bool
	attnCells    map[string]bool
	waitingCells map[string]bool
}

func newCellNotifyHook(prefsDir string, sender notify.Sender, opts ...notify.DispatcherOption) *cellNotifyHook {
	return &cellNotifyHook{
		dispatcher:   notify.NewDispatcher(prefsDir, sender, opts...),
		attnCells:    make(map[string]bool),
		waitingCells: make(map[string]bool),
	}
}

// Observe inspects s for cell state transitions:
//   - newly appearing in Attention.Items -> notify.EventNeedsAttention
//   - transitioning from WaitingReplyCount > 0 to 0 while Reachable && Bound -> notify.EventFinished
func (h *cellNotifyHook) Observe(ctx context.Context, s status.Snapshot) {
	if h == nil || h.dispatcher == nil {
		return
	}
	curAttn := make(map[string]bool)
	if s.Attention != nil {
		for _, item := range s.Attention.Items {
			cell := strings.TrimSpace(item.Cell)
			if cell != "" {
				curAttn[cell] = true
			}
		}
	}
	curWaiting := make(map[string]bool)
	reachableBound := make(map[string]bool)
	for name, ps := range s.Proxies {
		cell := strings.TrimSpace(ps.Cell)
		if cell == "" {
			cell = strings.TrimSpace(name)
		}
		if cell == "" {
			continue
		}
		if ps.WaitingReplyCount > 0 {
			curWaiting[cell] = true
		}
		if ps.Reachable && ps.Bound {
			reachableBound[cell] = true
		}
	}

	type pendingEvent struct {
		cell  string
		event notify.Event
	}
	var events []pendingEvent

	h.mu.Lock()
	if !h.primed {
		h.primed = true
		h.attnCells = curAttn
		h.waitingCells = curWaiting
		h.mu.Unlock()
		return
	}
	for cell := range curAttn {
		if !h.attnCells[cell] {
			events = append(events, pendingEvent{cell: cell, event: notify.EventNeedsAttention})
		}
	}
	for cell := range h.waitingCells {
		if !curWaiting[cell] && !curAttn[cell] && reachableBound[cell] {
			events = append(events, pendingEvent{cell: cell, event: notify.EventFinished})
		}
	}
	h.attnCells = curAttn
	h.waitingCells = curWaiting
	h.mu.Unlock()

	for _, ev := range events {
		_, _ = h.dispatcher.Notify(ctx, ev.cell, ev.event)
	}
}

func (u *UI) notifyHook() *cellNotifyHook {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.notifier == nil {
		u.notifier = newCellNotifyHook(u.statePrefsDir(), nil)
	}
	return u.notifier
}

func (u *UI) observeNotifications(s status.Snapshot) {
	if u == nil {
		return
	}
	u.notifyHook().Observe(context.Background(), s)
}

// NotifyEnabled reports whether local desktop OS notifications are explicitly enabled in ui-prefs.json.
func (u *UI) NotifyEnabled() bool {
	return notify.Enabled(u.statePrefsDir())
}

// NotifyAsked reports whether the user has already answered the one-time desktop notifications prompt.
func (u *UI) NotifyAsked() bool {
	return !notify.ShouldPromptForConsent(u.statePrefsDir())
}

// SetNotifyEnabled persists the notify_enabled preference in <state>/a4sx/ui-prefs.json.
func (u *UI) SetNotifyEnabled(on bool) map[string]any {
	prefs := loadUIPrefs(u.statePrefsDir())
	val := on
	prefs.NotifyEnabled = &val
	if err := saveUIPrefs(u.statePrefsDir(), prefs); err != nil {
		return map[string]any{
			"notify_enabled": notify.Enabled(u.statePrefsDir()),
			"notify_asked":   !notify.ShouldPromptForConsent(u.statePrefsDir()),
			"error_detail":   status.SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	return map[string]any{
		"notify_enabled": on,
		"notify_asked":   true,
	}
}
