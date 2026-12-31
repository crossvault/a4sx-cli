package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const wantPullOnlyNoticeFmt = "[a4sx ipc-proxy notice] Delivered to \u00ab%s\u00bb, but that cell only looks when its person asks it to."

func newPullOnlyTestProxy(t *testing.T, name, aid, proxyID string, pullOnly bool) *Proxy {
	t.Helper()
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := map[string]any{
		"agent":     name,
		"proxy_id":  proxyID,
		"state_dir": stateDir,
	}
	if pullOnly {
		conf["harness"] = MCPAttachHarness
	}
	p := &Proxy{
		Agent:            name,
		Aid:              aid,
		ID:               proxyID,
		launch:           "L-" + name,
		State:            stateDir,
		conf:             conf,
		rate:             map[string]int{"burst": 60, "per_min": 600, "total_burst": 120, "total_per_min": 1200},
		inbound:          NewBucket(120, 1200),
		homes:            map[string]string{},
		links:            map[string]*Link{},
		dialing:          map[string]bool{},
		routes:           map[string]*Route{},
		byName:           map[string]string{},
		seenAnn:          NewOMap[string, bool](),
		outbox:           NewOMap[string, outboxEnt](),
		mirrors:          map[string]*Mirror{},
		windows:          map[winKey]*window{},
		dedup:            NewDedup(stateDir),
		dstate:           NewOMap[string, *dstate](),
		unconfGone:       NewOMap[string, float64](),
		nativeIn:         NewOMap[string, *rcptEnt](),
		mdeliv:           map[int64]*mdeliv{},
		rcptKept:         map[string]bool{},
		nativeOut:        NewOMap[string, string](),
		senderPend:       NewOMap[string, senderPending](),
		swept:            NewOMap[string, sweptEnt](),
		meshNotice:       map[string]float64{},
		cells:            map[string]*cellMem{},
		queues:           map[string][]*queueItem{},
		draining:         map[string]bool{},
		drainPace:        map[string]*Bucket{},
		drainWaits:       map[string]*drainSlot{},
		sentCopy:         NewOMap[string, *sentCopyEnt](),
		grantsPlans:      NewOMap[string, *grantsPlan](),
		pullNoticedPeers: map[string]bool{},
		syncPullNoticed:  NewOMap[string, bool](),
		syncWanted:       make(chan struct{}, 1),
		seqHi:            -1,
	}
	p.flows = NewFlowSource(p, "", []any{
		map[string]any{"from": "*", "to": "*", "direction": "both"},
	})
	p.harnessOn.Store(true)
	if pullOnly {
		attachDir := filepath.Join(base, "attach")
		inboxDir := MCPInboxDirFromAttachDir(attachDir)
		ep, err := newMCPAttachEndpoint(p, attachDir, inboxDir, "ins_PullOnly01", "chatgpt")
		if err != nil {
			t.Fatalf("newMCPAttachEndpoint: %v", err)
		}
		if err := ep.start(); err != nil {
			t.Fatalf("ep.start: %v", err)
		}
		p.mcpAttachEP = ep
		t.Cleanup(func() { ep.stop() })
	}
	return p
}

func allowPair(a, b *Proxy) {
	allowOne := func(p *Proxy, peerName, peerAid string) {
		p.flows = NewFlowSource(p, "", []any{
			map[string]any{"from": peerName, "to": p.Agent, "mode": "direct"},
			map[string]any{"from": p.Agent, "to": peerName, "mode": "direct"},
			map[string]any{"from_aid": peerAid, "to_aid": p.Aid, "direction": "both"},
		})
	}
	allowOne(a, b.Agent, b.Aid)
	allowOne(b, a.Agent, a.Aid)
}

func connectTestLinkPair(t *testing.T, a, b *Proxy) (*Link, *Link) {
	t.Helper()
	a.homes[b.Agent] = b.ID
	b.homes[a.Agent] = a.ID
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	la := newLink(a, b.ID, c1, nil)
	lb := newLink(b, a.ID, c2, nil)
	a.mu.Lock()
	a.links[b.ID] = la
	a.mu.Unlock()
	b.mu.Lock()
	b.links[a.ID] = lb
	b.mu.Unlock()
	la.start()
	lb.start()
	t.Cleanup(func() {
		la.Close()
		lb.Close()
	})
	if !a.announce(la, "announce") || !b.announce(lb, "announce") {
		t.Fatal("announce failed")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		_, hasB := a.byName[b.Agent]
		a.mu.Unlock()
		b.mu.Lock()
		_, hasA := b.byName[a.Agent]
		b.mu.Unlock()
		if hasB && hasA {
			return la, lb
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for route announcements")
	return nil, nil
}

func waitForInboxCount(t *testing.T, p *Proxy, want int) {
	t.Helper()
	ep := p.mcpAttachEndpoint()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		total, _, err := ep.inbox.Stats()
		if err == nil && total >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	total, _, _ := ep.inbox.Stats()
	t.Fatalf("timed out waiting for inbox count >= %d (got %d)", want, total)
}

func waitForDState(t *testing.T, p *Proxy, msgID, wantState string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		st, ok := p.dstate.Get(msgID)
		got := ""
		if ok && st != nil {
			got = st.state
		}
		p.mu.Unlock()
		if got == wantState {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for msg %s state %q", msgID, wantState)
}

func TestPullOnlyCapLiveCapabilityAdvertisement(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", false)
	pullRecv := newPullOnlyTestProxy(t, "desk-pull", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-pull", true)
	wakeRecv := newPullOnlyTestProxy(t, "wake-cell", "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", "p-wake", false)

	connectTestLinkPair(t, sender, pullRecv)
	connectTestLinkPair(t, sender, wakeRecv)

	sender.mu.Lock()
	pullRt := sender.routes[pullRecv.Aid]
	wakeRt := sender.routes[wakeRecv.Aid]
	sender.mu.Unlock()

	if pullRt == nil || !pullRt.Caps[PullOnlyCap] {
		t.Fatalf("pull-only receiver must advertise %q cap, got %+v", PullOnlyCap, pullRt)
	}
	if wakeRt == nil || wakeRt.Caps[PullOnlyCap] {
		t.Fatalf("auto-wake receiver must NOT advertise %q cap, got %+v", PullOnlyCap, wakeRt)
	}
	// If receiver gains auto-wake (mcpAttachEP becomes nil), live capability stops advertising pull_only.
	pullRecv.mu.Lock()
	savedEP := pullRecv.mcpAttachEP
	pullRecv.mcpAttachEP = nil
	pullRecv.mu.Unlock()
	t.Cleanup(func() {
		pullRecv.mu.Lock()
		pullRecv.mcpAttachEP = savedEP
		pullRecv.mu.Unlock()
	})
	if pullRecv.isPullOnly() {
		t.Fatal("isPullOnly should be false once mcpAttachEP is nil")
	}
}

// rcptDoneTracker deterministically waits for Proxy.onRcpt (including any async notice
// delivery) to finish for specific msg_ids via Proxy.testOnRcptDone, avoiding blind sleeps.
type rcptDoneTracker struct {
	ch      chan string
	settled map[string]bool
}

func newRcptDoneTracker(p *Proxy, buf int) *rcptDoneTracker {
	if buf < 16 {
		buf = 16
	}
	tr := &rcptDoneTracker{
		ch:      make(chan string, buf),
		settled: make(map[string]bool, buf),
	}
	p.testOnRcptDone = func(mid, _, _ string) {
		tr.ch <- mid
	}
	return tr
}

func (tr *rcptDoneTracker) wait(t *testing.T, mids ...string) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		pending := 0
		for _, mid := range mids {
			if !tr.settled[mid] {
				pending++
			}
		}
		if pending == 0 {
			return
		}
		select {
		case mid := <-tr.ch:
			tr.settled[mid] = true
		case <-timer.C:
			t.Fatalf("timed out waiting for %d receipt(s) to finish onRcpt", pending)
		}
	}
}

func TestPullOnlySyncSendNoticeEveryTimeAndNoDuplicateAsync(t *testing.T) {
	// Sender is also an mcp-attach proxy so we can capture async notices in ep.notices AND call HTTP /v1/send.
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	rcptDone := newRcptDoneTracker(sender, 16)
	recv := newPullOnlyTestProxy(t, "chatgpt-desk", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-recv", true)
	connectTestLinkPair(t, sender, recv)
	allowPair(sender, recv)

	// With the receipt in time the answer says "Delivered"; without it "Sent".
	wantSent := "[a4sx ipc-proxy notice] Sent to \u00abchatgpt-desk\u00bb. That cell only looks when its person asks it to."
	wantDelivered := fmt.Sprintf(wantPullOnlyNoticeFmt, "chatgpt-desk")

	// 1st, 2nd, AND 3rd synchronous /v1/send calls with notices:true MUST all carry the non-failed notice!
	for i := 1; i <= 3; i++ {
		payload, _ := json.Marshal(map[string]any{
			"to":      "chatgpt-desk",
			"text":    "hello turn",
			"notices": true,
		})
		req, err := http.NewRequest(http.MethodPost, "http://"+sender.mcpAttachEP.lnAddr.String()+"/v1/send", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+sender.mcpAttachEP.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != 200 || body["ok"] != true {
			t.Fatalf("send %d: status=%d body=%v", i, resp.StatusCode, body)
		}
		notice, _ := body["notice"].(map[string]any)
		if notice == nil {
			t.Fatalf("send %d: expected synchronous notice on EVERY send, got body=%v", i, body)
		}
		if notice["failed"] != false {
			t.Fatalf("send %d: expected failed=false, got %v", i, notice["failed"])
		}
		if notice["text"] != wantSent && notice["text"] != wantDelivered {
			t.Fatalf("send %d: notice text = %q, want %q or %q", i, notice["text"], wantDelivered, wantSent)
		}
		msgID, _ := body["msg_id"].(string)
		rcptDone.wait(t, msgID)
		waitForDState(t, sender, msgID, "inbox")
	}

	waitForInboxCount(t, recv, 3)
	// onRcpt has completed for all 3 sends; verify ZERO duplicate async notices were emitted.
	if got := sender.mcpAttachEP.snapshotNotices(); len(got) != 0 {
		t.Fatalf("expected 0 duplicate async notices after sync /v1/send, got %d: %v", len(got), got)
	}
}

// A refused message never reads "Delivered": the refusal stands in the answer of the send when it comes in time, else
// the answer says "Sent" and the refusal is a notice of its own. "Delivered" is only said for the three taken ones.
func TestPullOnlyRefusedMessageNeverSaysDelivered(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	recv := newPullOnlyTestProxy(t, "chatgpt-desk", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-recv", true)
	connectTestLinkPair(t, sender, recv)
	allowPair(sender, recv)
	recv.mu.Lock()
	recv.inbound = NewBucket(3, 1) // takes three, refuses the rest with rate_limited
	recv.mu.Unlock()
	const sends = 8
	var delivered, inAnswer int
	for i := 0; i < sends; i++ {
		_, ans := sender.mcpAttachEP.send("chatgpt-desk", "hello", 0, "", true)
		raw, err := json.Marshal(ans)
		if err != nil {
			t.Fatal(err)
		}
		switch a := string(raw); {
		case strings.Contains(a, "was NOT delivered") && strings.Contains(a, `"failed","V":true`) && !strings.Contains(a, "Delivered"):
			inAnswer++
		case strings.Contains(a, "Delivered to ") && strings.Contains(a, `"failed","V":false`):
			delivered++
		case strings.Contains(a, "Sent to ") && strings.Contains(a, `"failed","V":false`):
		default:
			t.Fatalf("send %d: answer = %s", i, a)
		}
	}
	var refused int
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if refused = len(sender.mcpAttachEP.snapshotNotices()); refused >= sends-3-inAnswer {
			break
		}
	}
	waitForInboxCount(t, recv, 3)
	sender.mcpAttachEP.mcpMu.Lock()
	notices := append([]mcpLocalNotice(nil), sender.mcpAttachEP.notices...)
	sender.mcpAttachEP.mcpMu.Unlock()
	if len(notices)+inAnswer != sends-3 {
		t.Fatalf("want %d refusals, got %d in answers and %d notices: %+v", sends-3, inAnswer, len(notices), notices)
	}
	if delivered > 3 {
		t.Fatalf("%d answers say Delivered, only three were taken", delivered)
	}
	for _, n := range notices {
		if strings.Contains(n.Text, "Delivered") || !strings.Contains(n.Text, "was NOT delivered") {
			t.Fatalf("refusal notice = %q", n.Text)
		}
	}
}

func TestPullOnlyAsyncNoticeOncePerCellPerProxyRun(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	rcptDone := newRcptDoneTracker(sender, 16)
	recvA := newPullOnlyTestProxy(t, "cursor-cell", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-recva", true)
	recvB := newPullOnlyTestProxy(t, "codex-cell", "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", "p-recvb", true)
	connectTestLinkPair(t, sender, recvA)
	connectTestLinkPair(t, sender, recvB)
	sender.flows = NewFlowSource(sender, "", []any{
		map[string]any{"from": sender.Agent, "to": recvA.Agent, "mode": "direct"},
		map[string]any{"from": recvA.Agent, "to": sender.Agent, "mode": "direct"},
		map[string]any{"from": sender.Agent, "to": recvB.Agent, "mode": "direct"},
		map[string]any{"from": recvB.Agent, "to": sender.Agent, "mode": "direct"},
	})
	recvA.flows = NewFlowSource(recvA, "", []any{
		map[string]any{"from": sender.Agent, "to": recvA.Agent, "mode": "direct"},
	})
	recvB.flows = NewFlowSource(recvB, "", []any{
		map[string]any{"from": sender.Agent, "to": recvB.Agent, "mode": "direct"},
	})

	// Send 1st and 2nd messages to recvA WITHOUT notices:true (mirror/bridge path).
	mid1 := ULID() + "." + sender.launch
	sender.sendOut("cursor-cell", "first", mid1)
	waitForDState(t, sender, mid1, "inbox")

	mid2 := ULID() + "." + sender.launch
	sender.sendOut("cursor-cell", "second", mid2)
	waitForDState(t, sender, mid2, "inbox")

	waitForInboxCount(t, recvA, 2)

	// Send 1st message to a DIFFERENT pull-only cell recvB in the same proxy run.
	mid3 := ULID() + "." + sender.launch
	sender.sendOut("codex-cell", "hello b", mid3)
	rcptDone.wait(t, mid1, mid2, mid3)
	waitForDState(t, sender, mid3, "inbox")
	waitForInboxCount(t, recvB, 1)
	sender.mcpAttachEP.mcpMu.Lock()
	notices := append([]mcpLocalNotice(nil), sender.mcpAttachEP.notices...)
	sender.mcpAttachEP.mcpMu.Unlock()

	if len(notices) != 2 {
		t.Fatalf("expected exactly 2 async notices (1 for cursor-cell, 1 for codex-cell), got %d: %+v", len(notices), notices)
	}
	wantA := "[a4sx ipc-proxy notice] Delivered to \u00abcursor-cell\u00bb, but that cell only looks when its person asks it to."
	wantB := "[a4sx ipc-proxy notice] Delivered to \u00abcodex-cell\u00bb, but that cell only looks when its person asks it to."
	if !strings.HasPrefix(notices[0].Text, wantA) {
		t.Fatalf("notice[0] = %q, want prefix %q", notices[0].Text, wantA)
	}
	if !strings.HasPrefix(notices[1].Text, wantB) {
		t.Fatalf("notice[1] = %q, want prefix %q", notices[1].Text, wantB)
	}
}

func TestPullOnlyBackwardCompatNewSenderToOldReceiver(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "new-sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-new", true)
	rcptDone := newRcptDoneTracker(sender, 16)
	cSender, cOld := net.Pipe()
	t.Cleanup(func() {
		_ = cSender.Close()
		_ = cOld.Close()
	})
	oldID := "p-old"
	oldAid := "IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	sender.homes["old-cell"] = oldID
	sender.flows = NewFlowSource(sender, "", []any{
		map[string]any{"from": sender.Agent, "to": "old-cell", "mode": "direct"},
		map[string]any{"from_aid": sender.Aid, "to_aid": oldAid, "direction": "both"},
	})
	l := newLink(sender, oldID, cSender, nil)
	sender.mu.Lock()
	sender.links[oldID] = l
	sender.mu.Unlock()
	l.start()
	t.Cleanup(func() { l.Close() })

	// Old receiver sends announce WITHOUT pull_only cap, receives msg, replies with plain rcpt{status:"inbox"}.
	var gotMsg map[string]any
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		annBlob := pyjson.Canonical(pyjson.Obj{
			{"v", V}, {"kind", "announce"}, {"aid", oldAid}, {"name", "old-cell"},
			{"slot", "s1"}, {"launch", "L-old"}, {"epoch", 1}, {"seq", 1},
			{"ttl", 600}, {"issued_at", nowMs()}, {"origin_proxy", oldID},
			{"proxy_key", ""}, {"binding", nil}, {"kel_ref", nil},
			{"caps", []any{"rcpt", "ttl"}},
		})
		annFrame := pyjson.Dumps(pyjson.Obj{
			{"v", V}, {"op", "announce"}, {"ann", annBlob}, {"sig", ""},
			{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{oldID}}}},
		}) + "\n"
		_, _ = cOld.Write([]byte(annFrame))

		dec := json.NewDecoder(cOld)
		for {
			var fr map[string]any
			if err := dec.Decode(&fr); err != nil {
				return
			}
			if fr["op"] == "msg" {
				gotMsg = fr
				rcpt := pyjson.Dumps(pyjson.Obj{
					{"v", V}, {"op", "rcpt"}, {"msg_id", fr["msg_id"]}, {"status", "inbox"},
				}) + "\n"
				_, _ = cOld.Write([]byte(rcpt))
				return
			}
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sender.mu.Lock()
		_, ok := sender.byName["old-cell"]
		sender.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// New sender sends with notices:true -> NO bogus pull-only notice!
	msgID := ULID() + "." + sender.launch
	ans := sender.sendForTool("old-cell", "hello old peer", msgID, 0, "", true)
	if ans == nil || ans.text != "" || !ans.delivered { // no notice: the old receiver confirmed it
		t.Fatalf("expected a confirmed send without a notice for old receiver without pull_only cap, got %+v", ans)
	}
	rcptDone.wait(t, msgID)
	waitForDState(t, sender, msgID, "inbox")
	wg.Wait()
	if gotMsg == nil || gotMsg["body"] != "hello old peer" {
		t.Fatalf("old receiver did not get expected msg: %v", gotMsg)
	}
	if got := sender.mcpAttachEP.snapshotNotices(); len(got) != 0 {
		t.Fatalf("expected 0 notices for old receiver, got %v", got)
	}
}

func TestPullOnlyBackwardCompatOldSenderToNewPullOnlyReceiver(t *testing.T) {
	recv := newPullOnlyTestProxy(t, "new-pull-recv", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-recv", true)
	cRecv, cOld := net.Pipe()
	t.Cleanup(func() {
		_ = cRecv.Close()
		_ = cOld.Close()
	})
	oldID := "p-old-sender"
	oldAid := "IEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	recv.homes["old-sender"] = oldID
	recv.flows = NewFlowSource(recv, "", []any{
		map[string]any{"from": "old-sender", "to": recv.Agent, "mode": "direct"},
		map[string]any{"from_aid": oldAid, "to_aid": recv.Aid, "direction": "both"},
	})
	l := newLink(recv, oldID, cRecv, nil)
	recv.mu.Lock()
	recv.links[oldID] = l
	recv.mu.Unlock()
	if !recv.announce(l, "announce") {
		t.Fatal("recv.announce failed")
	}
	l.start()
	t.Cleanup(func() { l.Close() })

	// Old sender reads new receiver's announce (which contains "pull_only"), filters caps to old known set {"rcpt","ttl"},
	// announces itself, sends a msg with rcpt:true, and receives rcpt{status:"inbox", detail:"pull_only"} without failing.
	dec := json.NewDecoder(cOld)
	var annFr map[string]any
	if err := dec.Decode(&annFr); err != nil {
		t.Fatalf("old sender decode announce: %v", err)
	}
	if annFr["op"] != "announce" {
		t.Fatalf("expected announce frame, got %v", annFr)
	}
	var annObj map[string]any
	if err := json.Unmarshal([]byte(annFr["ann"].(string)), &annObj); err != nil {
		t.Fatalf("unmarshal ann: %v", err)
	}
	// Old sender filters unknown cap ("pull_only") and still finds "rcpt" and "ttl".
	oldKnownCaps := map[string]bool{}
	sawPullOnly := false
	for _, raw := range annObj["caps"].([]any) {
		s, _ := raw.(string)
		if s == PullOnlyCap {
			sawPullOnly = true
			continue // old sender ignores unknown cap
		}
		if s == "rcpt" || s == "ttl" {
			oldKnownCaps[s] = true
		}
	}
	if !sawPullOnly || !oldKnownCaps["rcpt"] || !oldKnownCaps["ttl"] {
		t.Fatalf("caps check failed: sawPullOnly=%v oldKnownCaps=%v", sawPullOnly, oldKnownCaps)
	}

	// Old sender announces itself to new receiver.
	oldAnn := pyjson.Canonical(pyjson.Obj{
		{"v", V}, {"kind", "announce"}, {"aid", oldAid}, {"name", "old-sender"},
		{"slot", "s1"}, {"launch", "L-old"}, {"epoch", 1}, {"seq", 1},
		{"ttl", 600}, {"issued_at", nowMs()}, {"origin_proxy", oldID},
		{"proxy_key", ""}, {"binding", nil}, {"kel_ref", nil},
		{"caps", []any{"rcpt", "ttl"}},
	})
	_, _ = cOld.Write([]byte(pyjson.Dumps(pyjson.Obj{
		{"v", V}, {"op", "announce"}, {"ann", oldAnn}, {"sig", ""},
		{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{oldID}}}},
	}) + "\n"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		recv.mu.Lock()
		_, ok := recv.byName["old-sender"]
		recv.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Old sender sends a message with rcpt:true.
	msgID := ULID() + ".L-old"
	msgFr := pyjson.Dumps(pyjson.Obj{
		{"v", V}, {"op", "msg"}, {"msg_id", msgID}, {"origin_proxy", oldID}, {"delivery", "any"},
		{"to", pyjson.Obj{{"aid", recv.Aid}, {"slot", "s1"}, {"launch", recv.launch}, {"name", recv.Agent}}},
		{"from", pyjson.Obj{{"aid", oldAid}, {"slot", "s1"}, {"launch", "L-old"}, {"name", "old-sender"}}},
		{"seq", 2}, {"epoch", 1}, {"ts", nowMs()}, {"grant_ref", "static"}, {"in_reply_to", nil},
		{"perm", "prompting"}, {"body", "from old sender"}, {"sig", ""}, {"rcpt", true},
		{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{oldID}}}},
	}) + "\n"
	if _, err := cOld.Write([]byte(msgFr)); err != nil {
		t.Fatalf("write msg: %v", err)
	}

	var rcptFr map[string]any
	if err := dec.Decode(&rcptFr); err != nil {
		t.Fatalf("read rcpt: %v", err)
	}
	if rcptFr["op"] != "rcpt" || rcptFr["msg_id"] != msgID || rcptFr["status"] != "inbox" || rcptFr["detail"] != PullOnlyCap {
		t.Fatalf("unexpected rcpt frame: %v", rcptFr)
	}
	// Simulate old sender ignoring unknown detail ("pull_only" not in old RcptDetails): clears detail -> "" and succeeds cleanly.
	oldDetails := []string{"mode_mismatch", "setting", "rate_limit", "duplicate", "queue_full", "relay_loop", "bad_frame", "ttl", "uncertain"}
	detail, _ := rcptFr["detail"].(string)
	if !inList(detail, oldDetails) {
		detail = ""
	}
	if RcptText(recv.Agent, "inbox", detail) != "" {
		t.Fatalf("old sender stripping unknown detail should treat inbox as silent delivery, got %q", RcptText(recv.Agent, "inbox", detail))
	}
	waitForInboxCount(t, recv, 1)
}
