package proxy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const agyRestoredConvID = "1aa4bf1f-ec0f-4ed5-943e-5b407f6260a1"

// restoredFixture: after a restart the live host (this process) adopted agyRestoredConvID as a restored
// mark, and its NEWEST registration is an unrelated chat (agyTestConvID, not bound to any cell).
func restoredFixture(t *testing.T, comesBack any, markPID int, markStart string) *agyFixture {
	t.Helper()
	f := newAgyFixture(t, false)
	bd := map[string]any{"seq": 5, "instance_id": agyTestIID, "cell": "cella", "harness": AgyAttachHarness, "mesh_name": "TeamMesh"}
	if comesBack != nil {
		bd["comes_back_after_restart"] = comesBack
	}
	writeJSON(t, filepath.Join(f.dir, "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{agyRestoredConvID: bd}})
	if markPID == 0 {
		markPID = os.Getpid()
		markStart, _ = pf.ProcStart(markPID)
	}
	writeJSON(t, filepath.Join(f.dir, agyRestoredFile), map[string]any{"v": 1, "marks": []any{
		map[string]any{"host_pid": markPID, "proc_start": markStart, "session_id": agyRestoredConvID, "instance_id": agyTestIID, "seq": 6, "reason": "restart"},
	}})
	return f
}

func agyRelayText(body string) string {
	return harness.RelayFirst + "bob (mesh)]\n" + body + "\n" + harness.RelayLast + "m1]"
}

// The restored conversation receives the push even though the host's newest registration is an
// unrelated chat, while tools (read/send) stay unbound: a restored mark never grants identity.
func TestAgyRestoredMarkPushesOnlyIntoRestoredConversation(t *testing.T) {
	f := restoredFixture(t, true, 0, "")
	if sid, _, _, _, ok := f.ep.restoredBinding(); !ok || sid != agyRestoredConvID {
		t.Fatalf("restoredBinding = %q %v", sid, ok)
	}
	if _, _, _, _, ok := f.ep.activeBinding(); ok {
		t.Fatal("restored mark leaked into activeBinding (bind/identity path)")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyRelayText("hello"), "01RESTORE1.L2", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected push into the restored conversation")
	}
	if f.runner.startCalls != 1 || len(f.runner.lastArgs) < 4 || f.runner.lastArgs[3] != agyRestoredConvID {
		t.Fatalf("push argv = %q, want conversation %s", f.runner.lastArgs, agyRestoredConvID)
	}
	if strings.Contains(strings.Join(f.runner.lastArgs, " "), agyTestConvID) {
		t.Fatal("push went into the unrelated newer chat")
	}
	h := f.auth(map[string]string{"X-A4sx-Host": f.host})
	ref := agyattach.ShortRef("01RESTORE1.L2")
	if code, _ := f.req(t, "GET", "/v1/messages/"+ref, h, ""); code != 409 {
		t.Fatalf("read via restored mark = %d, want 409 unbound", code)
	}
	if code, _ := f.req(t, "POST", "/v1/send", h, `{"to":"bob","text":"hi"}`); code != 409 {
		t.Fatalf("send via restored mark = %d, want 409 unbound", code)
	}
	if code, st := f.req(t, "GET", "/v1/status", h, ""); code != 200 || st["conversation_id"] != nil || st["messages"] != nil || st["conversation_bound"] != false {
		t.Fatalf("status via restored mark exposed bound details: %d %v", code, st)
	}
}

func TestAgyRestoredMarkIgnoredWhenNotComingBackOrHostDead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		comesBack any
		pid       int
		start     string
	}{
		{name: "comes_back_false", comesBack: false},
		{name: "comes_back_missing", comesBack: nil},
		{name: "dead_host", comesBack: true, pid: 999999, start: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := restoredFixture(t, tc.comesBack, tc.pid, tc.start)
			if _, _, _, _, ok := f.ep.pushTarget(); ok {
				t.Fatal("invalid restored mark used as push target")
			}
			if f.p.Deliver("bob (in Team)", "", "direct", agyRelayText("hello"), "01RESTORE2.L2", deliverOpts{info: &deliverInfo{}}) {
				t.Fatal("delivered via an invalid restored mark")
			}
			if f.runner.startCalls != 0 {
				t.Fatalf("pushed %d times via an invalid restored mark", f.runner.startCalls)
			}
		})
	}
}

// cells/<iid>.json records the host whose env the proxy copied; without the env var the field is
// absent (old layout), and the var never reaches agentapi.
func TestAgyStateRecordsEnvHost(t *testing.T) {
	f := newAgyFixture(t, true)
	raw, _ := os.ReadFile(f.ep.statePath)
	st, _ := pyjson.LoadsObject(raw)
	if _, has := st["env_host_pid"]; has {
		t.Fatalf("env_host_pid written without a known host: %s", raw)
	}
	start, _ := pf.ProcStart(os.Getpid())
	env := []string{"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242", "ANTIGRAVITY_CSRF_TOKEN=t",
		agyattach.EnvHostEnv + "=" + strconv.Itoa(os.Getpid()) + ":" + start}
	ep := newAgyEndpoint(f.p, f.dir, agyTestIID, env)
	if ep.envHostPID != os.Getpid() || ep.envHostStart != start {
		t.Fatalf("env host = %d %q", ep.envHostPID, ep.envHostStart)
	}
	if r, ok := ep.runner.(agyattach.ExecRunner); !ok || len(r.SendEnv) != 2 {
		t.Fatalf("agentapi env = %#v, want the two Antigravity vars only", ep.runner)
	}
	ep.statePath = filepath.Join(t.TempDir(), "cells", agyTestIID+".json")
	if err := ep.writeState(); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(ep.statePath)
	st, _ = pyjson.LoadsObject(raw)
	if pid, _ := pyjson.Int(st["env_host_pid"]); int(pid) != os.Getpid() || st["env_host_proc_start"] != start {
		t.Fatalf("state lacks env host: %s", raw)
	}
	for _, bad := range []string{"x", "0:1", "12", "12:"} {
		if pid, s := parseAgyEnvHost([]string{agyattach.EnvHostEnv + "=" + bad}); pid != 0 || s != "" {
			t.Fatalf("parseAgyEnvHost(%q) = %d %q", bad, pid, s)
		}
	}
}

// Finding 3: Chat A is normally attached (no restored mark), and unrelated chat X on the same live
// host takes a turn (X becomes the host's newest registration). deliverAgyAttach for A's cell MUST
// still push to A, while identify() / X-A4sx-Session=X never grants X tool identity for A.
func TestAgyNormalAttachStillPushesWhenUnrelatedChatTakesTurn(t *testing.T) {
	f := newAgyFixture(t, false)
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	// Chat A (agyRestoredConvID) is bound to agyTestIID with NO restored mark and NO comes_back_after_restart.
	// Unrelated chat X (agyTestConvID) is registered later on the same live host (higher seq -> newest reg).
	writeJSON(t, filepath.Join(f.dir, "bindings.json"), map[string]any{
		"v":   1,
		"seq": 5,
		"sessions": map[string]any{
			agyRestoredConvID: map[string]any{
				"seq": 5, "instance_id": agyTestIID, "cell": "cella",
				"harness": AgyAttachHarness, "mesh_name": "TeamMesh",
			},
		},
	})
	writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{
		"v":   1,
		"seq": 7,
		"regs": []any{
			map[string]any{"host_pid": pid, "proc_start": start, "session_id": agyRestoredConvID, "seq": 4, "source": "startup", "fork": false},
			map[string]any{"host_pid": pid, "proc_start": start, "session_id": agyTestConvID, "seq": 7, "source": "invocation", "fork": false},
		},
	})
	// Deliver for A's cell MUST still push to A (not drop with agy_attach_unbound, not push to X).
	if !f.p.Deliver("bob (in Team)", "", "direct", agyRelayText("ping-a"), "01NORMAL1.L2", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected delivery for normally attached chat A to succeed after unrelated chat X took a turn")
	}
	if f.runner.startCalls != 1 || len(f.runner.lastArgs) < 4 || f.runner.lastArgs[3] != agyRestoredConvID {
		t.Fatalf("push argv = %q, want conversation %s", f.runner.lastArgs, agyRestoredConvID)
	}
	if strings.Contains(strings.Join(f.runner.lastArgs, " "), agyTestConvID) {
		t.Fatal("push leaked into unrelated newer chat X")
	}
	// attachEndpoint.identify() (newest-reg-based) sees X as unbound.
	if _, _, ok := f.ep.identify(f.host); ok {
		t.Fatal("identify() granted bound identity when newest reg is unrelated chat X")
	}
	// Tool requests from chat X (with X-A4sx-Session=X) MUST stay 409 unbound and never see A's data.
	hX := f.auth(map[string]string{"X-A4sx-Host": f.host, "X-A4sx-Session": agyTestConvID})
	ref := agyattach.ShortRef("01NORMAL1.L2")
	if code, _ := f.req(t, "GET", "/v1/messages/"+ref, hX, ""); code != 409 {
		t.Fatalf("read from unrelated chat X = %d, want 409 unbound", code)
	}
	if code, _ := f.req(t, "POST", "/v1/send", hX, `{"to":"bob","text":"hi"}`); code != 409 {
		t.Fatalf("send from unrelated chat X = %d, want 409 unbound", code)
	}
	if code, st := f.req(t, "GET", "/v1/status", hX, ""); code != 200 || st["bound"] != false || st["conversation_id"] != nil || st["messages"] != nil {
		t.Fatalf("status from unrelated chat X exposed bound details: %d %v", code, st)
	}
}
