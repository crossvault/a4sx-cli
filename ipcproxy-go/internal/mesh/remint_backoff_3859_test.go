package mesh

import (
	"testing"
	"time"
)

func TestRemintBackoff3859(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	m := &Mode{
		Host:    &stubHost{},
		token:   "tok-1",
		tokenAt: now,
		testNow: func() time.Time { return now },
	}

	// First refusal schedules an immediate remint and doubles the gap 10s -> 20s.
	m.noteRefusal(authMT, 401, "member_token_invalid", true, "tok-1", time.Time{})
	if !m.tokenAt.IsZero() {
		t.Fatalf("expected tokenAt cleared on first refusal, got %v", m.tokenAt)
	}
	if m.remintGap != 20*time.Second {
		t.Fatalf("expected remintGap=20s after first refusal, got %v", m.remintGap)
	}

	// Second refusal inside the backoff window does not double or re-schedule yet.
	now = now.Add(5 * time.Second)
	m.tokenAt = now
	m.noteRefusal(authMT, 401, "member_token_invalid", true, "tok-1", time.Time{})
	if m.remintGap != 20*time.Second {
		t.Fatalf("expected remintGap unchanged at 20s inside window, got %v", m.remintGap)
	}

	// After 20 s, refusal schedules remint again and doubles 20s -> 40s.
	now = now.Add(20 * time.Second)
	m.noteRefusal(authMT, 401, "member_token_invalid", true, "tok-1", time.Time{})
	if !m.tokenAt.IsZero() || m.remintGap != 40*time.Second {
		t.Fatalf("expected tokenAt cleared and remintGap=40s, got tokenAt=%v gap=%v", m.tokenAt, m.remintGap)
	}

	// A held request sent before the refusal answering 200 does NOT reset remintGap.
	m.testRegDo = func(opts RequestOpts) RequestResult {
		now = now.Add(1 * time.Second)
		m.remintRefusedAt = now
		return RequestResult{Status: 200}
	}
	m.regCall(authMT, RequestOpts{Method: "GET", Path: "/peers", Bearer: "tok-1"})
	if m.remintGap != 40*time.Second {
		t.Fatalf("expected held poll not to reset remintGap, got %v", m.remintGap)
	}

	// A late 200 for a replaced token does NOT reset remintGap.
	m.testRegDo = func(opts RequestOpts) RequestResult {
		m.token = "tok-2"
		return RequestResult{Status: 200}
	}
	now = now.Add(2 * time.Second)
	m.regCall(authMT, RequestOpts{Method: "GET", Path: "/peers", Bearer: "tok-1"})
	if m.remintGap != 40*time.Second {
		t.Fatalf("expected replaced-token answer not to reset remintGap, got %v", m.remintGap)
	}

	// A fresh 200 for the current token sent after the last refusal resets remintGap to 10s.
	m.testRegDo = func(opts RequestOpts) RequestResult {
		return RequestResult{Status: 200}
	}
	now = now.Add(2 * time.Second)
	m.regCall(authMT, RequestOpts{Method: "GET", Path: "/peers", Bearer: "tok-2"})
	if m.remintGap != 10*time.Second {
		t.Fatalf("expected fresh answer to reset remintGap to 10s, got %v", m.remintGap)
	}
}
