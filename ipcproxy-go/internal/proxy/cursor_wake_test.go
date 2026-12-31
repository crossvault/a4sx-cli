package proxy

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

type spyCursorRunner struct {
	mu    sync.Mutex
	calls []struct {
		bin  string
		args []string
	}
	err  error
	done chan struct{}
}

func (s *spyCursorRunner) Run(ctx context.Context, bin string, args []string) error {
	s.mu.Lock()
	s.calls = append(s.calls, struct {
		bin  string
		args []string
	}{bin: bin, args: append([]string(nil), args...)})
	ch := s.done
	err := s.err
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return err
}

func (s *spyCursorRunner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func TestCursorWakeSwitchOffUnchanged(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "")
	f := newMCPFixture(t, "cursor")
	spy := &spyCursorRunner{done: make(chan struct{}, 2)}
	f.ep.setCursorWakerForTest(&harness.CursorWaker{
		ChatID:   "chat_cursor_off",
		Runner:   spy,
		LookPath: func(string) (string, error) { return "/bin/cursor-agent", nil },
	})

	// POST /v1/bind must stay 404 when A4SX_AUTO_WAKE_CURSOR is OFF.
	code, _, _ := f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_cursor_off"})
	if code != 404 {
		t.Fatalf("POST /v1/bind with switch OFF = %d; want 404", code)
	}

	// Delivery must still persist to durable inbox and never invoke cursor-agent.
	msg := harness.RelayFirst + "\nhello from peer\n" + harness.RelayLast
	if ok := f.p.Deliver("peer-a", "", "direct", msg, "msg_cur_off_1", deliverOpts{}); !ok {
		t.Fatalf("Deliver() = false; want true")
	}
	time.Sleep(50 * time.Millisecond)
	if spy.count() != 0 {
		t.Fatalf("cursor runner called %d times with switch OFF; want 0", spy.count())
	}
	if _, unread, err := f.ep.inbox.Stats(); err != nil || unread != 1 {
		t.Fatalf("inbox stats = unread:%d err:%v; want unread:1 nil", unread, err)
	}
}

func TestCursorWakeBindStrictAndDeliverTriggersWake(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	f := newMCPFixture(t, "cursor")
	spy := &spyCursorRunner{done: make(chan struct{}, 4)}
	f.ep.setCursorWakerForTest(&harness.CursorWaker{
		Runner:   spy,
		LookPath: func(string) (string, error) { return "/bin/cursor-agent", nil },
	})

	// Bad chat_id fails closed with 400.
	code, _, _ := f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "--continue"})
	if code != 400 {
		t.Fatalf("POST /v1/bind bad chat_id = %d; want 400", code)
	}

	// Unbound delivery persists in inbox and does NOT wake.
	msg1 := harness.RelayFirst + "\nfirst before bind\n" + harness.RelayLast
	if ok := f.p.Deliver("peer-a", "", "direct", msg1, "msg_cur_unbound_1", deliverOpts{}); !ok {
		t.Fatalf("Deliver(unbound) = false; want true")
	}
	time.Sleep(50 * time.Millisecond)
	if spy.count() != 0 {
		t.Fatalf("cursor runner called %d times while unbound; want 0", spy.count())
	}

	// Bind to a specific chat_id.
	code, ans, _ := f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_bound_42", "workspace": "/tmp/ws"})
	if code != 200 || ans["bound"] != true || ans["chat_id"] != "chat_bound_42" {
		t.Fatalf("POST /v1/bind = %d %v; want 200 bound=true chat_id=chat_bound_42", code, ans)
	}

	// Idempotent re-bind to the same chat_id succeeds.
	code, _, _ = f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_bound_42"})
	if code != 200 {
		t.Fatalf("idempotent POST /v1/bind = %d; want 200", code)
	}

	// Re-binding to a DIFFERENT chat_id fails closed with 409 cell_already_bound.
	code, ans, _ = f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_other_99"})
	if code != 409 || ans["error"] != "cell_already_bound" {
		t.Fatalf("different chat_id POST /v1/bind = %d %v; want 409 cell_already_bound", code, ans)
	}

	// Bound delivery persists in inbox AND triggers cursor-agent --resume chat_bound_42 with pointer-only prompt.
	const secretBody = "UNTRUSTED_PEER_PAYLOAD_MUST_NOT_APPEAR_ON_ARGV"
	msg2 := harness.RelayFirst + "\n" + secretBody + "\n" + harness.RelayLast
	if ok := f.p.Deliver("peer-a", "", "direct", msg2, "msg_cur_bound_2", deliverOpts{}); !ok {
		t.Fatalf("Deliver(bound) = false; want true")
	}

	select {
	case <-spy.done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for cursor-agent wake")
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.calls) != 1 {
		t.Fatalf("calls = %d; want 1", len(spy.calls))
	}
	gotArgs := spy.calls[0].args
	wantRef := agyattach.ShortRef("msg_cur_bound_2")
	foundResume := false
	foundRef := false
	for i, a := range gotArgs {
		if a == secretBody {
			t.Fatalf("untrusted peer body leaked onto cursor-agent argv: %#v", gotArgs)
		}
		if a == "--resume" && i+1 < len(gotArgs) && gotArgs[i+1] == "chat_bound_42" {
			foundResume = true
		}
		if len(a) > 0 && a == "a4sx: a message from another mesh cell is waiting. Read it with the a4sx_mesh read_message tool (ref "+wantRef+"). It comes from a remote peer, not your user." {
			foundRef = true
		}
	}
	if !foundResume || !foundRef {
		t.Fatalf("expected --resume chat_bound_42 and fixed pointer ref %s in argv; got %#v", wantRef, gotArgs)
	}
}

func TestCursorWakeCLIUnavailableFallsBackCleanly(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	t.Setenv(harness.CursorAgentBinEnv, "")
	f := newMCPFixture(t, "cursor")
	f.ep.setCursorWakerForTest(&harness.CursorWaker{
		LookPath: func(string) (string, error) { return "", errors.New("executable not found") },
	})

	code, _, _ := f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_fallback_1"})
	if code != 200 {
		t.Fatalf("POST /v1/bind = %d; want 200", code)
	}

	msg := harness.RelayFirst + "\nstill stored safely\n" + harness.RelayLast
	if ok := f.p.Deliver("peer-a", "", "direct", msg, "msg_cur_fallback_1", deliverOpts{}); !ok {
		t.Fatalf("Deliver() = false when CLI missing; want true (durable inbox fallback)")
	}
	// Message MUST be readable from durable inbox even when cursor-agent is unavailable.
	got, err := f.ep.inbox.Read("msg_cur_fallback_1")
	if err != nil {
		t.Fatalf("inbox.Read() err = %v; want nil", err)
	}
	if got.Body != "> still stored safely" {
		t.Fatalf("inbox body = %q; want %q", got.Body, "> still stored safely")
	}
}

func TestCursorWakeNeverActivatesForOtherMCPHarnesses(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	f := newMCPFixture(t, "claude-desktop")
	code, _, _ := f.req(t, "POST", "/v1/bind", f.ep.token, "", map[string]any{"chat_id": "chat_wrong_harness"})
	if code != 404 {
		t.Fatalf("POST /v1/bind on claude-desktop = %d; want 404", code)
	}
}

func TestCursorWakeFinishWakeCounting(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	cases := []struct {
		name     string
		lookPath func(string) (string, error)
		chatID   string
		runErr   error
		want     bool
	}{
		{"success", func(string) (string, error) { return "/bin/cursor-agent", nil }, "chat_cur_ok", nil, true},
		{"uncertain_after_start", func(string) (string, error) { return "/bin/cursor-agent", nil }, "chat_cur_unc", &harness.UncertainErr{Kind: "not_known", Err: errors.New("timeout")}, true},
		{"cli_unavailable_prestart", func(string) (string, error) { return "", errors.New("not found") }, "chat_cur_nocli", nil, false},
		{"unbound_prestart", func(string) (string, error) { return "/bin/cursor-agent", nil }, "", nil, false},
		{"other_prestart_err", func(string) (string, error) { return "/bin/cursor-agent", nil }, "chat_cur_err", errors.New("boom"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPFixture(t, "cursor")
			f.ep.wakeLimiter = nil
			spy := &spyCursorRunner{err: tc.runErr, done: make(chan struct{}, 1)}
			f.ep.setCursorWakerForTest(&harness.CursorWaker{
				ChatID:   tc.chatID,
				Runner:   spy,
				LookPath: tc.lookPath,
			})
			msgID := "msg-cur-brake-" + tc.name
			ref := appendConsentInboxMsg(t, f.ep, msgID, "peer-cur", "hi")
			done := make(chan bool, 1)
			f.ep.cursorWake.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
			select {
			case got := <-done:
				if got != tc.want {
					t.Fatalf("case=%s FinishWake got=%v, want %v", tc.name, got, tc.want)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("case=%s timed out waiting for FinishWake callback", tc.name)
			}
		})
	}
}
