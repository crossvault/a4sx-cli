package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/notify"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

type spyNotifySender struct {
	mu   sync.Mutex
	sent []notify.Notification
}

func (s *spyNotifySender) Send(_ context.Context, n notify.Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, n)
	return nil
}

func (s *spyNotifySender) items() []notify.Notification {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]notify.Notification, len(s.sent))
	copy(out, s.sent)
	return out
}

func TestUINotifyPrefsAskedOnce(t *testing.T) {
	dir := t.TempDir()
	ui := &UI{prefsDir: dir}

	if ui.NotifyEnabled() {
		t.Fatal("NotifyEnabled must default to false")
	}
	if ui.NotifyAsked() {
		t.Fatal("NotifyAsked must default to false before user choice")
	}

	res := ui.SetNotifyEnabled(false)
	if res["notify_enabled"] != false || res["notify_asked"] != true {
		t.Fatalf("SetNotifyEnabled(false): unexpected result %+v", res)
	}
	if ui.NotifyEnabled() || !ui.NotifyAsked() {
		t.Fatalf("after opt-out: enabled=%v asked=%v", ui.NotifyEnabled(), ui.NotifyAsked())
	}

	res = ui.SetNotifyEnabled(true)
	if res["notify_enabled"] != true || res["notify_asked"] != true {
		t.Fatalf("SetNotifyEnabled(true): unexpected result %+v", res)
	}
	if !ui.NotifyEnabled() || !ui.NotifyAsked() {
		t.Fatalf("after opt-in: enabled=%v asked=%v", ui.NotifyEnabled(), ui.NotifyAsked())
	}
}

func TestCellNotifyHookTransitionsAndBaseline(t *testing.T) {
	dir := t.TempDir()
	spy := &spyNotifySender{}
	now := time.Date(2026, 12, 26, 7, 15, 0, 0, time.UTC)
	ui := &UI{
		prefsDir: dir,
		notifier: newCellNotifyHook(dir, spy, notify.WithClock(func() time.Time { return now })),
	}

	// Enable opt-in.
	ui.SetNotifyEnabled(true)

	// 1. First snapshot establishes baseline: existing attention must NOT spam on startup.
	ui.observeNotifications(status.Snapshot{
		Attention: &status.AttentionSummary{
			Items: []status.AttentionItem{{Kind: status.AttentionWaitingMessage, Cell: "cell-old"}},
		},
		Proxies: map[string]status.ProxyStatus{
			"cell-work": {Cell: "cell-work", Reachable: true, Bound: true, WaitingReplyCount: 1},
		},
	})
	if len(spy.items()) != 0 {
		t.Fatalf("baseline snapshot must not notify, got %+v", spy.items())
	}

	// 2. Second snapshot: cell-new needs attention, cell-work finishes its turn.
	ui.observeNotifications(status.Snapshot{
		Attention: &status.AttentionSummary{
			Items: []status.AttentionItem{
				{Kind: status.AttentionWaitingMessage, Cell: "cell-old"},
				{Kind: status.AttentionWaitingMessage, Cell: "cell-new"},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"cell-work": {Cell: "cell-work", Reachable: true, Bound: true, WaitingReplyCount: 0},
		},
	})
	got := spy.items()
	if len(got) != 2 {
		t.Fatalf("got %d notifications, want 2: %+v", len(got), got)
	}
	byCell := map[string]notify.Notification{}
	for _, n := range got {
		byCell[n.Cell] = n
	}
	if byCell["cell-new"].Body != "Cell cell-new needs your attention" {
		t.Fatalf("unexpected attention toast: %+v", byCell["cell-new"])
	}
	if byCell["cell-work"].Body != "Cell cell-work finished" {
		t.Fatalf("unexpected finished toast: %+v", byCell["cell-work"])
	}
}
