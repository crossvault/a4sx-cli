package proxy

import (
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

func TestAttachSendWaitsRightAfterAttach(t *testing.T) {
	c := started(t, "open")
	c.mirrors = map[string]*Mirror{}
	// Simulate the first ~50ms right after "attached": initial peer list and routes are still empty.
	setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
	dir := t.TempDir()
	ep := newAttachEndpoint(c.Proxy, dir, attachTestIID)
	if err := ep.start(); err != nil {
		t.Fatalf("ep.start: %v", err)
	}
	defer ep.stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		c.announced()
	}()

	t0 := time.Now()
	code, ans := ep.send("peer", "hello right after attach", 0, "", false)
	elapsed := time.Since(t0)
	<-done

	if code != 200 {
		t.Fatalf("ep.send right after attach = (%d, %v), want 200 (elapsed %v)", code, ans, elapsed)
	}
	if okV, _ := ans.Get("ok"); okV != true {
		t.Fatalf("ep.send ok = %v, want true (ans=%v)", okV, ans)
	}
	if elapsed > time.Second {
		t.Fatalf("ep.send took %v, exceeded 1s cap", elapsed)
	}
	select {
	case raw := <-c.link.q:
		if got := frameBody(raw); got != "hello right after attach" {
			t.Fatalf("sent body = %q, want %q", got, "hello right after attach")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("message did not go out on link")
	}
}

func TestAttachSendWaitsForMCPAttachRightAfterAttach(t *testing.T) {
	c := started(t, "open")
	c.mirrors = map[string]*Mirror{}
	setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
	dir := t.TempDir()
	ep, err := newMCPAttachEndpoint(c.Proxy, dir, t.TempDir(), attachTestIID, "")
	if err != nil {
		t.Fatalf("newMCPAttachEndpoint: %v", err)
	}
	if err := ep.start(); err != nil {
		t.Fatalf("ep.start: %v", err)
	}
	defer ep.stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		c.announced()
	}()

	t0 := time.Now()
	code, ans := ep.sendWithMsgID("peer", "hello mcp right after attach", ULID()+"."+c.launch, 0, "", false)
	elapsed := time.Since(t0)
	<-done

	if code != 200 {
		t.Fatalf("mcp sendWithMsgID right after attach = (%d, %v), want 200 (elapsed %v)", code, ans, elapsed)
	}
	if elapsed > time.Second {
		t.Fatalf("mcp sendWithMsgID took %v, exceeded 1s cap", elapsed)
	}
	select {
	case raw := <-c.link.q:
		if got := frameBody(raw); got != "hello mcp right after attach" {
			t.Fatalf("sent body = %q, want %q", got, "hello mcp right after attach")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("mcp message did not go out on link")
	}
}

func TestAttachSendHardCapNeverExceedsOneSecond(t *testing.T) {
	c := started(t, "open")
	c.mirrors = map[string]*Mirror{}
	setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
	dir := t.TempDir()
	ep := newAttachEndpoint(c.Proxy, dir, attachTestIID)
	if err := ep.start(); err != nil {
		t.Fatalf("ep.start: %v", err)
	}
	defer ep.stop()

	t0 := time.Now()
	code, ans := ep.send("never-ready", "nobody home", 0, "", false)
	elapsed := time.Since(t0)

	if code != 404 {
		t.Fatalf("ep.send never-ready = (%d, %v), want 404", code, ans)
	}
	if errV, _ := ans.Get("error"); errV != "no_peer" {
		t.Fatalf("ep.send never-ready error = %v, want no_peer", errV)
	}
	if elapsed < 200*time.Millisecond {
		t.Fatalf("ep.send never-ready returned too fast (%v); expected brief post-attach wait", elapsed)
	}
	if elapsed > time.Second {
		t.Fatalf("ep.send never-ready waited %v, exceeding 1s hard cap", elapsed)
	}
}

func TestAttachSendDoesNotWaitAfterStartupWindowOrWhenDenied(t *testing.T) {
	t.Run("after_startup_window", func(t *testing.T) {
		c := started(t, "open")
		c.mirrors = map[string]*Mirror{}
		setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
		ep := newAttachEndpoint(c.Proxy, t.TempDir(), attachTestIID)
		if err := ep.start(); err != nil {
			t.Fatalf("ep.start: %v", err)
		}
		defer ep.stop()
		ep.mu.Lock()
		ep.startedAt = time.Now().Add(-2 * time.Second)
		ep.mu.Unlock()

		t0 := time.Now()
		code, _ := ep.send("never-ready", "late", 0, "", false)
		elapsed := time.Since(t0)
		if code != 404 {
			t.Fatalf("code = %d, want 404", code)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("waited %v past startup window, want immediate 404", elapsed)
		}
	})

	t.Run("locally_denied_peer", func(t *testing.T) {
		c := started(t, "open")
		c.mirrors = map[string]*Mirror{}
		c.flows.denies = []Deny{{From: "*", To: denyAid}}
		ep := newAttachEndpoint(c.Proxy, t.TempDir(), attachTestIID)
		if err := ep.start(); err != nil {
			t.Fatalf("ep.start: %v", err)
		}
		defer ep.stop()

		t0 := time.Now()
		code, _ := ep.send("peer", "blocked", 0, "", false)
		elapsed := time.Since(t0)
		if code != 404 {
			t.Fatalf("code = %d, want 404", code)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("waited %v for locally denied peer, want immediate 404", elapsed)
		}
	})

	t.Run("proxy_stopping", func(t *testing.T) {
		c := started(t, "open")
		c.mirrors = map[string]*Mirror{}
		setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
		ep := newAttachEndpoint(c.Proxy, t.TempDir(), attachTestIID)
		if err := ep.start(); err != nil {
			t.Fatalf("ep.start: %v", err)
		}
		defer ep.stop()
		c.stopping.Store(true)

		t0 := time.Now()
		code, _ := ep.send("never-ready", "stopping", 0, "", false)
		elapsed := time.Since(t0)
		if code != 404 {
			t.Fatalf("code = %d, want 404", code)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("waited %v while stopping, want immediate 404", elapsed)
		}
	})
}
