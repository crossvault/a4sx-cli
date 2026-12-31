package meshmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyReviverSingleFlightCooldownAndBounds(t *testing.T) {
	var calls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	var sawDeadline atomic.Bool

	now := time.Unix(10_000, 0)
	var clockMu sync.Mutex

	rev := NewProxyReviver(10*time.Second, func(ctx context.Context, target string) error {
		if _, ok := ctx.Deadline(); ok {
			sawDeadline.Store(true)
		}
		if calls.Add(1) == 1 {
			started <- struct{}{}
			<-gate
		}
		return nil
	})
	rev.Timeout = 2 * time.Second
	rev.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// 1. Concurrent callers for the same target coalesce onto one flight.
	leaderDone := make(chan bool, 1)
	go func() {
		ok, err := rev.Revive(context.Background(), "ins_TestRevive01")
		leaderDone <- (ok && err == nil)
	}()
	<-started

	const waiters = 5
	waiterDone := make(chan bool, waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			ok, err := rev.Revive(context.Background(), "ins_TestRevive01")
			waiterDone <- (ok && err == nil)
		}()
	}

	// A waiter with a short context cancels cleanly without cancelling the leader.
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelShort()
	if ok, err := rev.Revive(shortCtx, "ins_TestRevive01"); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("short waiter = (%v, %v), want (false, DeadlineExceeded)", ok, err)
	}

	select {
	case res := <-waiterDone:
		t.Fatalf("waiter returned early (%v) before leader finished", res)
	case <-time.After(30 * time.Millisecond):
	}
	close(gate)

	if !<-leaderDone {
		t.Fatal("leader expected (true, nil)")
	}
	for i := 0; i < waiters; i++ {
		if !<-waiterDone {
			t.Fatal("coalesced waiter expected (true, nil)")
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("single-flight calls = %d, want 1", got)
	}
	if !sawDeadline.Load() {
		t.Fatal("expected bounded timeout deadline on revive context")
	}

	// 2. Cooldown blocks immediate retry.
	if ok, err := rev.Revive(context.Background(), "ins_TestRevive01"); ok || err != nil {
		t.Fatalf("within cooldown = (%v, %v), want (false, nil)", ok, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls within cooldown = %d, want 1", calls.Load())
	}

	// 3. ShouldRevive=false skips revival without consuming cooldown.
	clockMu.Lock()
	now = now.Add(15 * time.Second)
	clockMu.Unlock()
	allow := false
	rev.ShouldRevive = func(string) bool { return allow }
	if ok, err := rev.Revive(context.Background(), "ins_TestRevive01"); ok || err != nil {
		t.Fatalf("ShouldRevive=false = (%v, %v), want (false, nil)", ok, err)
	}
	allow = true
	if ok, err := rev.Revive(context.Background(), "ins_TestRevive01"); !ok || err != nil {
		t.Fatalf("after ShouldRevive=true = (%v, %v), want (true, nil)", ok, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after cooldown = %d, want 2", calls.Load())
	}

	// 4. Failed revival still applies cooldown so broken setups never spin-loop.
	boomErr := errors.New("revive_failed")
	var failCalls atomic.Int32
	failRev := NewProxyReviver(10*time.Second, func(context.Context, string) error {
		failCalls.Add(1)
		return boomErr
	})
	failRev.Now = func() time.Time { return now }
	if ok, err := failRev.Revive(context.Background(), "ins_Broken01"); !ok || !errors.Is(err, boomErr) {
		t.Fatalf("first failed revive = (%v, %v), want (true, boomErr)", ok, err)
	}
	if ok, err := failRev.Revive(context.Background(), "ins_Broken01"); ok || err != nil {
		t.Fatalf("second failed revive within cooldown = (%v, %v), want (false, nil)", ok, err)
	}
	if failCalls.Load() != 1 {
		t.Fatalf("failed revive calls = %d, want 1", failCalls.Load())
	}

	// 5. Already-cancelled context returns immediately without invoking callback.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if ok, err := failRev.Revive(canceledCtx, "ins_Canceled01"); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx revive = (%v, %v), want (false, context.Canceled)", ok, err)
	}

	// 6. Panic inside ReviveProxy recovers cleanly into ErrRevivePanic.
	panicRev := NewProxyReviver(10*time.Second, func(context.Context, string) error {
		panic("boom")
	})
	if ok, err := panicRev.Revive(context.Background(), "ins_Panic01"); !ok || !errors.Is(err, ErrRevivePanic) {
		t.Fatalf("panic revive = (%v, %v), want (true, ErrRevivePanic)", ok, err)
	}

	// 7. TrackedEntries stays bounded at MaxEntries.
	rev.ShouldRevive = nil
	for i := 0; i < DefaultMaxReviverEntries+20; i++ {
		_, _ = rev.Revive(context.Background(), fmt.Sprintf("ins_Bound%03d", i))
	}
	if n := rev.TrackedEntries(); n > DefaultMaxReviverEntries {
		t.Fatalf("TrackedEntries() = %d > %d", n, DefaultMaxReviverEntries)
	}
}

func TestServeStdioOnStartAndReviveProxyLifecycle(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	reviveEntered := make(chan struct{})
	reviveRelease := make(chan struct{})
	onStartEntered := make(chan struct{})
	onStartRelease := make(chan struct{})
	var onStartCanceled atomic.Bool

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- ServeStdio(inR, outW, ServerConfig{
			Tools: []ToolDef{
				{Name: "status", Description: "status", InputSchema: map[string]any{"type": "object"}},
			},
			StartTimeout: 5 * time.Second,
			ReviveProxy: func(ctx context.Context) error {
				close(reviveEntered)
				<-reviveRelease
				return errors.New("fail_open_err")
			},
			OnStart: func(ctx context.Context) {
				close(onStartEntered)
				select {
				case <-onStartRelease:
				case <-ctx.Done():
					onStartCanceled.Store(true)
				}
			},
		})
		_ = outW.Close()
	}()

	<-reviveEntered

	// While ReviveProxy/OnStart is still blocked, initialize and tools/list MUST answer immediately.
	br := bufio.NewReader(outR)
	readReply := func() map[string]any {
		t.Helper()
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil {
			t.Fatalf("unmarshal reply %q: %v", line, err)
		}
		return m
	}

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	initReply := readReply()
	if initReply["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("unexpected init reply: %v", initReply)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	listReply := readReply()
	if len(listReply["result"].(map[string]any)["tools"].([]any)) != 1 {
		t.Fatalf("unexpected tools/list reply: %v", listReply)
	}

	close(reviveRelease)
	<-onStartEntered

	// Closing stdin cancels OnStart's context and ServeStdio waits for it before returning.
	_ = inW.Close()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("ServeStdio: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(onStartRelease)
		t.Fatal("ServeStdio did not cancel and await OnStart on EOF")
	}
	if !onStartCanceled.Load() {
		t.Fatal("expected OnStart context to be cancelled on ServeStdio EOF")
	}

	// Panic in ReviveProxy or OnStart never crashes ServeStdio.
	var buf bytes.Buffer
	err := ServeStdio(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &buf, ServerConfig{
		ReviveProxy: func(context.Context) error { panic("revive boom") },
		OnStart:     func(context.Context) { panic("startup boom") },
	})
	if err != nil {
		t.Fatalf("ServeStdio after startup panic: %v", err)
	}
	if !strings.Contains(buf.String(), `"id":1`) {
		t.Fatalf("expected ping reply despite startup panic, got %q", buf.String())
	}
}
