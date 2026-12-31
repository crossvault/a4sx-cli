package proxy

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
)

// #3041 in Go (#3042): what a send says when the cause is this cell's own (its mesh mode stopped, its clock past the
// correction, its sign-in failing), and that a peer can't make this cell blame itself.
func TestLocalFaultChoices(t *testing.T) {
	for fault, want := range map[string][3]string{
		"":                 {"", "queued", "queue_expired"},
		"mesh_stopped":     {"refuse", "queued", "queue_expired"},
		"clock_skew":       {"refuse", "queued", "queue_expired"},
		"mesh_auth_failed": {"", "queued_auth_failed", "queue_expired_auth_failed"},
	} {
		refuse := ""
		if refusesBeforeQueue(fault) {
			refuse = "refuse"
		}
		got := [3]string{refuse, queuedTextKey(fault, true), queueExpiredTextKey(fault, false)}
		if got != want {
			t.Errorf("%q: %v, want %v", fault, got, want)
		}
		for _, k := range got[1:] {
			if _, ok := DeliveryTexts[k]; !ok {
				t.Errorf("%q: no generated DeliveryTexts[%q]", fault, k)
			}
		}
		if fault != "" {
			if _, ok := NoticeReasons[fault]; !ok || !inSlice(OwnSendReasons, fault) {
				t.Errorf("%q must be a generated NoticeReasons key and an OwnSendReasons member", fault)
			}
			if peerReason(fault, "unknown") != UnacceptedReason || peerReason(fault, "gate_refused") != UnacceptedReason {
				t.Errorf("a peer's %q must be unaccepted_reason", fault)
			}
		}
	}
	for fault, want := range map[string]string{"": "queue_expired_signed_off", "mesh_auth_failed": "queue_expired_auth_failed"} {
		if got := queueExpiredTextKey(fault, true); got != want {
			t.Errorf("no session, %q: %s, want %s", fault, got, want)
		}
	}
	p := &Proxy{testLocalFault: func() string { return "clock_skew" }}
	if p.localFault() != "clock_skew" || (&Proxy{}).localFault() != "" {
		t.Error("localFault: the mesh's, none without mesh mode")
	}
}

// TestReasonVectorsFromPython is for a comparison with Python that is not in this repository, with A4SX_PROXY_REASON_VECTORS naming reasons;
// it writes peerReason's answers (default "unknown", then "gate_refused") next to them for peer_reason's.
func TestReasonVectorsFromPython(t *testing.T) {
	path := os.Getenv("A4SX_PROXY_REASON_VECTORS")
	if path == "" {
		t.Skip("A4SX_PROXY_REASON_VECTORS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Reasons []string `json:"reasons"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	out := [][2]string{}
	for _, r := range in.Reasons {
		out = append(out, [2]string{peerReason(r, "unknown"), peerReason(r, "gate_refused")})
	}
	b, err := json.Marshal(map[string]any{"peer": out})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".go.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A queued message dropped at its delivery time limit is the outcome expired/queue_ttl (Python _queue_expired), with
// the text this cell's own state picks then.
func TestQueueExpiryOutcomeAndText(t *testing.T) {
	dir := t.TempDir()
	for _, fault := range []string{"", "mesh_auth_failed"} {
		p := &Proxy{ID: "p-test", State: dir, queues: map[string][]*queueItem{},
			draining: map[string]bool{}, byName: map[string]string{}, mirrors: map[string]*Mirror{},
			nativeOut: NewOMap[string, string](), dstate: NewOMap[string, *dstate](), swept: NewOMap[string, sweptEnt](),
			testLocalFault: func() string { return fault }}
		mid := "q-" + fault
		p.queues["bob"] = []*queueItem{{mid: mid, expMs: nowMs() - 1, ttlS: 60, size: 1}}
		p.queueTick()
		b, _ := os.ReadFile(dir + "/proxy.log")
		if !strings.Contains(string(b), `"msg_id": "`+mid+`", "status": "expired", "reason": "queue_ttl"`) {
			t.Fatalf("%q: no expired/queue_ttl outcome: %s", fault, b)
		}
	}
}

// Regression test matching cli/ipc_proxy.py reconcile_links: remote mesh links carry a non-nil Entry (Aid/Name)
// but live in the mesh registry, never in the local island registry. reconcileLinks must skip l.Mesh links instead
// of emitting peer_gone and closing them every scan cycle (while still reaping vanished local island links).
func TestReconcileLinksSkipsMeshLinks(t *testing.T) {
	dir := t.TempDir()
	regDir := t.TempDir()
	p := &Proxy{
		ID:      "p-local",
		State:   dir,
		links:   map[string]*Link{},
		dialing: map[string]bool{},
		byName:  map[string]string{},
		mirrors: map[string]*Mirror{},
		conf:    map[string]any{},
		rate:    map[string]int{"burst": 10, "per_min": 60},
	}
	p.reg = &Registry{p: p, Path: regDir, cache: map[string]regCache{}}
	meshPeerID := "ins_878ddb9ce39dc2639ae749e8e9705db1"
	meshLink := &Link{
		p:     p,
		Peer:  meshPeerID,
		Mesh:  true,
		Entry: &RegEntry{Aid: "aid-remote", Name: "devlaptop-cell01"},
		done:  make(chan struct{}),
	}
	meshLink.alive.Store(true)

	c1, c2 := net.Pipe()
	defer c2.Close()
	localPeerID := "p-gone-local"
	localLink := &Link{
		p:     p,
		Peer:  localPeerID,
		conn:  c1,
		Mesh:  false,
		Entry: &RegEntry{Aid: "aid-local", Name: "vanished", Pid: 999999},
		done:  make(chan struct{}),
	}
	localLink.alive.Store(true)

	p.links[meshPeerID] = meshLink
	p.links[localPeerID] = localLink

	for cycle := 1; cycle <= 5; cycle++ {
		p.reconcileLinks(map[string]*RegEntry{})
		if !meshLink.Alive() {
			t.Fatalf("scan cycle %d: reconcileLinks closed live mesh link %s", cycle, meshPeerID)
		}
	}
	if localLink.Alive() {
		t.Fatalf("reconcileLinks did not close vanished local link %s", localPeerID)
	}
	b, _ := os.ReadFile(dir + "/proxy.log")
	logText := string(b)
	if strings.Contains(logText, `"ev": "peer_gone", "peer": "`+meshPeerID+`"`) {
		t.Fatalf("unexpected peer_gone for mesh link: %s", logText)
	}
	if !strings.Contains(logText, `"ev": "peer_gone", "peer": "`+localPeerID+`"`) {
		t.Fatalf("expected peer_gone for vanished local link: %s", logText)
	}
}
