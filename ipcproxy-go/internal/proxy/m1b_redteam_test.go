package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestM1BHandleWakeRetryUntriedRespectsWakeBrakeInFlight(t *testing.T) {
	t.Setenv("A4SX_AUTO_WAKE_CODEX", "1")
	f := newMCPFixture(t, "codex")
	writeCodexTestBindings(t, f.ep.dir, map[string]any{
		"thr_m1b_brake_01": map[string]any{"instance_id": f.ep.iid, "harness": "codex", "proxy_kind": MCPAttachHarness},
	})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		execBin: "/bin/echo",
	})
	f.ep.mcpMu.Lock()
	f.ep.globalWakeEnv = map[string]string{"A4SX_AUTO_WAKE_CODEX": "1"}
	f.ep.codexWakeCtrl = nil // forces synchronous dispatch failure, calling onDone(false)
	f.ep.mcpMu.Unlock()
	if enabled, why := f.ep.effectiveAutoWake(); !enabled {
		t.Fatalf("expected effectiveAutoWake=true for test setup, got false (%q)", why)
	}
	if err := f.ep.inbox.Append(MCPInboxMessage{
		MsgID:      "msg-retry-brake-1",
		From:       "alice",
		To:         f.p.Agent,
		ReceivedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Body:       "hello",
	}); err != nil {
		t.Fatalf("inbox append: %v", err)
	}

	// Simulate an active in-flight wake already claimed on wakeBrake.
	if !f.ep.wakeBrake.TryStartNoticeWake() {
		t.Fatalf("expected TryStartNoticeWake to claim in-flight slot")
	}

	code, ans, _ := f.req(t, http.MethodPost, "/v1/wake/retry-untried", f.ep.token, "", map[string]any{})
	if code != 200 {
		t.Fatalf("retry-untried status = %d, want 200 (ans=%+v)", code, ans)
	}
	if trig, _ := ans["triggered"].(bool); trig {
		t.Fatalf("retry-untried should not dispatch concurrently while wakeBrake is in flight")
	}

	// wakeBrake MUST still consider the original wake in-flight (TryStartNoticeWake must return false).
	if f.ep.wakeBrake.TryStartNoticeWake() {
		t.Fatalf("handleWakeRetryUntried corrupted wakeBrake: cleared inFlight of an active wake!")
	}
}

func TestM1BRelayCapRefusalDoesNotLeakForDeniedPeer(t *testing.T) {
	srv := newTestRelayRegistry(t, "msh_m1bdenied", 0) // every relay dial hits 429 relay_link_limit
	srv.capCode = "relay_link_limit"
	defer srv.close()

	p := newAttachedMeshTestCell(t, srv, "alice", 0, "drop", map[string]float64{
		"relay_lru_idle_s":      0.05,
		"relay_idle_close_s":    0.1,
		"relay_free_wait_s":     0.01,
		"relay_limit_backoff_s": 30.0,
	})
	defer func() {
		p.mesh.Stop()
		if p.mcpAttachEP != nil {
			p.mcpAttachEP.stop()
		}
	}()

	bobIID := fmt.Sprintf("ins_%032x", 99)
	bobAid := "IB" + strings.Repeat("D", 42)
	srv.registerStaticPeer(bobIID, bobAid, "blocked-peer")

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if p.mesh.RecordAid("blocked-peer") == bobAid {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if p.mesh.RecordAid("blocked-peer") != bobAid {
		t.Fatalf("alice did not discover blocked-peer from registry")
	}

	p.mesh.RelayDemand(bobAid)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.mesh.RelayCapCodeFor(bobAid) == "relay_link_limit" {
			break
		}
		p.sendOut("blocked-peer", "probe", ULID()+".probe")
		time.Sleep(30 * time.Millisecond)
	}
	if got := p.mesh.RelayCapCodeFor(bobAid); got != "relay_link_limit" {
		t.Fatalf("RelayCapCodeFor(blocked-peer) = %q, want relay_link_limit", got)
	}

	// Now apply a local deny rule blocking traffic to blocked-peer.
	p.flows.mu.Lock()
	p.flows.denies = []Deny{{From: "*", To: bobAid, ToName: "blocked-peer"}}
	p.flows.mu.Unlock()
	if !p.flows.Denied(p.me(), Who{Aid: bobAid, Name: "blocked-peer"}) {
		t.Fatalf("expected flows.Denied to be true for blocked-peer")
	}

	code, ans := p.mcpAttachEP.send("blocked-peer", "should be 404", 0, "", true)
	if code != 404 {
		t.Fatalf("denied peer with relay cap returned HTTP %d (%+v), want 404 no_peer", code, ans)
	}
}
