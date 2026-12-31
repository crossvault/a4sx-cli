package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func httpJSONInt64(t *testing.T, v any) int64 {
	t.Helper()
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	default:
		t.Fatalf("expected JSON number, got %T (%v)", v, v)
		return 0
	}
}

func httpToolCall(t *testing.T, ep *mcpAttachEndpoint, method, path string, body map[string]any) (int, map[string]any) {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	} else {
		r = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, "http://"+ep.lnAddr.String()+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+ep.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s decode: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func attachFakePeer(t *testing.T, sender *Proxy, peerName, peerID, peerAid string, caps []any, handler func(c net.Conn, fr map[string]any)) net.Conn {
	t.Helper()
	cSender, cPeer := net.Pipe()
	t.Cleanup(func() {
		_ = cSender.Close()
		_ = cPeer.Close()
	})
	sender.homes[peerName] = peerID
	sender.flows = NewFlowSource(sender, "", []any{
		map[string]any{"from": sender.Agent, "to": peerName, "mode": "direct"},
		map[string]any{"from": peerName, "to": sender.Agent, "mode": "direct"},
		map[string]any{"from_aid": sender.Aid, "to_aid": peerAid, "direction": "both"},
	})
	l := newLink(sender, peerID, cSender, nil)
	sender.mu.Lock()
	sender.links[peerID] = l
	sender.mu.Unlock()
	l.start()
	t.Cleanup(func() { l.Close() })

	go func() {
		annBlob := pyjson.Canonical(pyjson.Obj{
			{"v", V}, {"kind", "announce"}, {"aid", peerAid}, {"name", peerName},
			{"slot", "s1"}, {"launch", "L-" + peerName}, {"epoch", 1}, {"seq", 1},
			{"ttl", 600}, {"issued_at", nowMs()}, {"origin_proxy", peerID},
			{"proxy_key", ""}, {"binding", nil}, {"kel_ref", nil},
			{"caps", caps},
		})
		annFrame := pyjson.Dumps(pyjson.Obj{
			{"v", V}, {"op", "announce"}, {"ann", annBlob}, {"sig", ""},
			{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{peerID}}}},
		}) + "\n"
		_, _ = cPeer.Write([]byte(annFrame))

		dec := json.NewDecoder(cPeer)
		for {
			var fr map[string]any
			if err := dec.Decode(&fr); err != nil {
				return
			}
			if fr["op"] == "msg" && handler != nil {
				handler(cPeer, fr)
			}
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sender.mu.Lock()
		_, ok := sender.byName[peerName]
		sender.mu.Unlock()
		if ok {
			return cPeer
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for fake peer %q route", peerName)
	return nil
}

func TestHonestSendPullOnlyNoReceiptSaysSentNotDelivered(t *testing.T) {
	origWait := sendToolWait
	sendToolWait = 120 * time.Millisecond
	t.Cleanup(func() { sendToolWait = origWait })

	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	attachFakePeer(t, sender, "quiet-desk", "p-quiet", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		[]any{"rcpt", "ttl", PullOnlyCap}, nil) // never replies within 120ms

	code, body := httpToolCall(t, sender.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
		"to":      "quiet-desk",
		"text":    "ping without receipt",
		"notices": true,
	})
	if code != 200 || body["ok"] != true {
		t.Fatalf("expected 200 ok:true, got %d %v", code, body)
	}
	n, _ := body["notice"].(map[string]any)
	want := "[a4sx ipc-proxy notice] Sent to \u00abquiet-desk\u00bb. That cell only looks when its person asks it to."
	if n == nil || n["failed"] != false || n["text"] != want {
		t.Fatalf("notice = %v, want non-failed %q", n, want)
	}
	if strings.Contains(fmt.Sprint(n["text"]), "Delivered") {
		t.Fatalf("MUST NOT say Delivered before real receipt: %v", n["text"])
	}
}

func TestHonestSendPullOnlyRealReceiptSaysDelivered(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	rcptDone := newRcptDoneTracker(sender, 16)
	attachFakePeer(t, sender, "desk-ok", "p-deskok", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		[]any{"rcpt", "ttl", PullOnlyCap}, func(c net.Conn, fr map[string]any) {
			rcpt := pyjson.Dumps(pyjson.Obj{
				{"v", V}, {"op", "rcpt"}, {"msg_id", fr["msg_id"]}, {"status", "inbox"}, {"detail", PullOnlyCap},
			}) + "\n"
			_, _ = c.Write([]byte(rcpt))
		})

	start := time.Now()
	code, body := httpToolCall(t, sender.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
		"to":      "desk-ok",
		"text":    "hello desk",
		"notices": true,
	})
	elapsed := time.Since(start)
	if elapsed > 1*time.Second {
		t.Fatalf("real receipt should return promptly, took %v", elapsed)
	}
	if code != 200 || body["ok"] != true {
		t.Fatalf("expected 200 ok:true, got %d %v", code, body)
	}
	n, _ := body["notice"].(map[string]any)
	want := "[a4sx ipc-proxy notice] Delivered to \u00abdesk-ok\u00bb, but that cell only looks when its person asks it to."
	if n == nil || n["failed"] != false || n["text"] != want {
		t.Fatalf("notice = %v, want %q", n, want)
	}
	rcptDone.wait(t, fmt.Sprint(body["msg_id"]))
	if got := sender.mcpAttachEP.snapshotNotices(); len(got) != 0 {
		t.Fatalf("expected 0 duplicate async notices, got %v", got)
	}
}

func TestHonestSendSyncRefusalAllReasonsNoDoubleReport(t *testing.T) {
	reasons := []string{"rate_limited", "denied", "expired", "offline"}
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)

	for i, reason := range reasons {
		peerName := fmt.Sprintf("refuse-%s", reason)
		peerID := fmt.Sprintf("p-ref-%d", i)
		peerAid := fmt.Sprintf("IC%042d", i)
		rCopy := reason
		attachFakePeer(t, sender, peerName, peerID, peerAid, []any{"rcpt", "ttl"}, func(c net.Conn, fr map[string]any) {
			nack := pyjson.Dumps(pyjson.Obj{
				{"v", V}, {"op", "nack"}, {"msg_id", fr["msg_id"]}, {"reason", rCopy},
			}) + "\n"
			_, _ = c.Write([]byte(nack))
		})

		code, body := httpToolCall(t, sender.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
			"to":      peerName,
			"text":    "will be refused: " + reason,
			"notices": true,
		})
		if code != 200 || body["ok"] != false {
			t.Fatalf("reason %s: expected 200 ok:false, got %d %v", reason, code, body)
		}
		n, _ := body["notice"].(map[string]any)
		if n == nil || n["failed"] != true || !strings.Contains(fmt.Sprint(n["text"]), "NOT delivered") {
			t.Fatalf("reason %s: expected failed NOT delivered notice, got %v", reason, n)
		}
		if _, dup := body["a4sx_send_refusals"]; dup {
			t.Fatalf("reason %s: sync refusal must NOT be double-reported in a4sx_send_refusals: %v", reason, body)
		}
		// Next tool call must NOT see it again!
		_, st := httpToolCall(t, sender.mcpAttachEP, http.MethodGet, "/v1/status", nil)
		if _, dup := st["a4sx_send_refusals"]; dup {
			t.Fatalf("reason %s: sync refusal leaked into next /v1/status: %v", reason, st)
		}
		counters := st["counters"].(map[string]any)
		wantCount := int64(i + 1)
		if httpJSONInt64(t, counters["refused"]) != wantCount {
			t.Fatalf("reason %s: counters.refused = %v, want %d", reason, counters["refused"], wantCount)
		}
		if httpJSONInt64(t, counters["dropped"]) != wantCount {
			t.Fatalf("reason %s: counters.dropped = %v, want %d", reason, counters["dropped"], wantCount)
		}
	}
}

func TestHonestSendSyncDroppedRcptReturnsFailed(t *testing.T) {
	sender := newPullOnlyTestProxy(t, "sender", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender", true)
	attachFakePeer(t, sender, "drop-peer", "p-drop", "IDBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		[]any{"rcpt", "ttl"}, func(c net.Conn, fr map[string]any) {
			rcpt := pyjson.Dumps(pyjson.Obj{
				{"v", V}, {"op", "rcpt"}, {"msg_id", fr["msg_id"]}, {"status", "dropped"}, {"detail", "queue_full"},
			}) + "\n"
			_, _ = c.Write([]byte(rcpt))
		})

	code, body := httpToolCall(t, sender.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
		"to":      "drop-peer",
		"text":    "will be dropped",
		"notices": true,
	})
	if code != 200 || body["ok"] != false {
		t.Fatalf("expected ok:false on dropped rcpt, got %d %v", code, body)
	}
	n, _ := body["notice"].(map[string]any)
	if n == nil || n["failed"] != true {
		t.Fatalf("expected failed:true notice, got %v", n)
	}
	// Must not double-report on next tool call.
	_, st := httpToolCall(t, sender.mcpAttachEP, http.MethodGet, "/v1/status", nil)
	if _, dup := st["a4sx_send_refusals"]; dup {
		t.Fatalf("sync dropped rcpt double-reported: %v", st)
	}
	counters := st["counters"].(map[string]any)
	if httpJSONInt64(t, counters["refused"]) != 1 {
		t.Fatalf("counters.refused = %v, want 1", counters["refused"])
	}
}

func TestHonestSendLateRefusalSurvivesRestartShownOnceOnAnyTool(t *testing.T) {
	tools := []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{"status", http.MethodGet, "/v1/status", nil},
		{"peers", http.MethodGet, "/v1/peers", nil},
		{"inbox", http.MethodGet, "/v1/inbox", nil},
		{"send", http.MethodPost, "/v1/send", map[string]any{"to": "peer-next", "text": "followup", "notices": true}},
		{"read_message", http.MethodGet, "/v1/inbox/PLACEHOLDER", nil},
	}
	reasons := []string{"rate_limited", "denied", "expired", "offline", "denied"}

	for idx, tc := range tools {
		t.Run(tc.name, func(t *testing.T) {
			origWait := sendToolWait
			sendToolWait = 120 * time.Millisecond
			t.Cleanup(func() { sendToolWait = origWait })

			base := t.TempDir()
			stateDir := filepath.Join(base, "state")
			attachDir := filepath.Join(base, "attach")
			inboxDir := MCPInboxDirFromAttachDir(attachDir)
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			const iid = "ins_LateRefuse01"
			makeSender := func() *Proxy {
				p := &Proxy{
					Agent: "sender", Aid: "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ID: "p-sender",
					launch: "L-sender", State: stateDir,
					conf:             map[string]any{"agent": "sender", "proxy_id": "p-sender", "state_dir": stateDir, "harness": MCPAttachHarness, "mesh_cell": iid},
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
				p.flows = NewFlowSource(p, "", []any{map[string]any{"from": "*", "to": "*", "direction": "both"}})
				p.harnessOn.Store(true)
				ep, err := newMCPAttachEndpoint(p, attachDir, inboxDir, iid, "chatgpt")
				if err != nil {
					t.Fatal(err)
				}
				if err := ep.start(); err != nil {
					t.Fatal(err)
				}
				p.mcpAttachEP = ep
				return p
			}

			s1 := makeSender()
			reason := reasons[idx]
			var delayedMid string
			var mu sync.Mutex
			release := make(chan struct{})
			nackSent := make(chan struct{})
			attachFakePeer(t, s1, "slow-peer", "p-slow", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
				[]any{"rcpt", "ttl", PullOnlyCap}, func(c net.Conn, fr map[string]any) {
					mu.Lock()
					delayedMid = fmt.Sprint(fr["msg_id"])
					mu.Unlock()
					<-release
					nack := pyjson.Dumps(pyjson.Obj{
						{"v", V}, {"op", "nack"}, {"msg_id", fr["msg_id"]}, {"reason", reason},
					}) + "\n"
					_, _ = c.Write([]byte(nack))
					close(nackSent)
				})

			// 1. Send returns Sent (NOT Delivered) after 120ms wait.
			code, resp := httpToolCall(t, s1.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
				"to": "slow-peer", "text": "late refusal msg", "notices": true,
			})
			if code != 200 || resp["ok"] != true {
				t.Fatalf("send: %d %v", code, resp)
			}
			sentID := fmt.Sprint(resp["msg_id"])
			n, _ := resp["notice"].(map[string]any)
			if n == nil || !strings.HasPrefix(fmt.Sprint(n["text"]), "[a4sx ipc-proxy notice] Sent to \u00abslow-peer\u00bb.") {
				t.Fatalf("unexpected pre-receipt notice: %v", n)
			}

			// 2. Late nack arrives AFTER send already returned!
			close(release)
			select {
			case <-nackSent:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out sending late nack")
			}
			storePath := s1.sendRefusalStore().path
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(storePath); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err := os.Stat(storePath); err != nil {
				t.Fatalf("durable refusal store %s not created: %v", storePath, err)
			}
			if runtime.GOOS != "windows" {
				if fi, err := os.Stat(storePath); err == nil && fi.Mode().Perm() != 0o600 {
					t.Fatalf("store perm = %o, want 0600", fi.Mode().Perm())
				}
			}
			// Must NOT pollute peer-message inbox!
			if total, _, _ := s1.mcpAttachEP.inbox.Stats(); total != 0 {
				t.Fatalf("refusal polluted peer inbox: total=%d", total)
			}

			// 3. Restart sender proxy completely!
			s1.mcpAttachEP.stop()
			s2 := makeSender()
			t.Cleanup(func() { s2.mcpAttachEP.stop() })

			// Tray poller (?detail=links) MUST NOT consume the refusal!
			_, traySt := httpToolCall(t, s2.mcpAttachEP, http.MethodGet, "/v1/status?detail=links", nil)
			if _, leaked := traySt["a4sx_send_refusals"]; leaked {
				t.Fatalf("tray poll ?detail=links must NOT drain refusals: %v", traySt)
			}

			// Setup extra peer/inbox message if needed for this tool test.
			callPath := tc.path
			if tc.name == "send" {
				attachFakePeer(t, s2, "peer-next", "p-next", "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
					[]any{"rcpt", "ttl"}, func(c net.Conn, fr map[string]any) {
						rcpt := pyjson.Dumps(pyjson.Obj{
							{"v", V}, {"op", "rcpt"}, {"msg_id", fr["msg_id"]}, {"status", "inbox"},
						}) + "\n"
						_, _ = c.Write([]byte(rcpt))
					})
			} else if tc.name == "read_message" {
				const inMsgID = "01INBOXMSG01.L1"
				if err := s2.mcpAttachEP.inbox.Append(MCPInboxMessage{
					MsgID: inMsgID, From: "bob", To: "sender", Body: "hello",
				}); err != nil {
					t.Fatal(err)
				}
				callPath = "/v1/inbox/" + inMsgID
			}

			// 4. First mesh tool call after restart shows the refusal ONCE, marked from a4sx NOT a peer!
			code, toolResp := httpToolCall(t, s2.mcpAttachEP, tc.method, callPath, tc.body)
			if code != 200 {
				t.Fatalf("tool %s failed: %d %v", tc.name, code, toolResp)
			}
			refs, ok := toolResp["a4sx_send_refusals"].([]any)
			if !ok || len(refs) != 1 {
				t.Fatalf("tool %s expected 1 durable refusal, got %v", tc.name, toolResp)
			}
			ref := refs[0].(map[string]any)
			if ref["from"] != "a4sx" || ref["authority"] != "a4sx" || ref["not_from_peer"] != true ||
				ref["msg_id"] != sentID || ref["reason"] != reason || ref["to"] != "slow-peer" {
				t.Fatalf("unexpected refusal entry: %v", ref)
			}
			if !strings.Contains(fmt.Sprint(ref["text"]), "NOT delivered") {
				t.Fatalf("refusal text missing NOT delivered: %v", ref["text"])
			}

			// 5. Next tool call does NOT show it again!
			_, secondResp := httpToolCall(t, s2.mcpAttachEP, http.MethodGet, "/v1/status", nil)
			if _, dup := secondResp["a4sx_send_refusals"]; dup {
				t.Fatalf("refusal shown twice on tool %s: %v", tc.name, secondResp)
			}
			_ = delayedMid
		})
	}
}

func TestHonestSendLateRefusalAgyBoundOnly(t *testing.T) {
	f := newAgyFixture(t, true)
	f.p.recordSendRefusal("01AGYREF01.L1", "bob", "denied",
		"[a4sx ipc-proxy notice] your message to bob was NOT delivered: not allowed by the flow policy. Nothing reached bob.\n[a4sx msg 01AGYREF01]")

	// Unbound /v1/status and /v1/peers and tray ?detail=links MUST NOT drain refusals!
	if code, m := f.req(t, "GET", "/v1/status", f.auth(nil), ""); code != 200 || m["a4sx_send_refusals"] != nil {
		t.Fatalf("unbound /v1/status drained refusals: %d %v", code, m)
	}
	if code, m := f.req(t, "GET", "/v1/peers", f.auth(nil), ""); code != 200 || m["a4sx_send_refusals"] != nil {
		t.Fatalf("unbound /v1/peers drained refusals: %d %v", code, m)
	}
	if code, m := f.req(t, "GET", "/v1/status?detail=links", f.auth(map[string]string{"X-A4sx-Host": f.host}), ""); code != 200 || m["a4sx_send_refusals"] != nil {
		t.Fatalf("bound tray ?detail=links drained refusals: %d %v", code, m)
	}

	// Bound /v1/status drains it once.
	code, m := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 {
		t.Fatalf("bound /v1/status: %d %v", code, m)
	}
	refs, ok := m["a4sx_send_refusals"].([]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("expected 1 refusal on bound /v1/status, got %v", m)
	}
	ref := refs[0].(map[string]any)
	if ref["from"] != "a4sx" || ref["authority"] != "a4sx" || ref["not_from_peer"] != true || ref["reason"] != "denied" {
		t.Fatalf("unexpected agy refusal: %v", ref)
	}
	// Second bound call sees none.
	_, m2 := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if _, dup := m2["a4sx_send_refusals"]; dup {
		t.Fatalf("agy refusal shown twice: %v", m2)
	}
}

func TestSendRefusalStoreBoundedRingAndDedup(t *testing.T) {
	dir := t.TempDir()
	s := newSendRefusalStore(dir, "ins_RingTest01")
	for i := 0; i < SendRefusalsMax+6; i++ {
		id := fmt.Sprintf("M%03d.L1", i)
		if err := s.record(SendRefusalEntry{MsgID: id, To: "bob", Reason: "rate_limited", Text: "refused " + id}); err != nil {
			t.Fatal(err)
		}
		// Duplicate msg_id ignored.
		if err := s.record(SendRefusalEntry{MsgID: id, To: "bob", Reason: "rate_limited", Text: "dup " + id}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.drain()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != SendRefusalsMax {
		t.Fatalf("ring len = %d, want %d", len(got), SendRefusalsMax)
	}
	if got[0].MsgID != "M006.L1" || got[len(got)-1].MsgID != fmt.Sprintf("M%03d.L1", SendRefusalsMax+5) {
		t.Fatalf("ring bounds wrong: first=%s last=%s", got[0].MsgID, got[len(got)-1].MsgID)
	}
	got2, err := s.drain()
	if err != nil || len(got2) != 0 {
		t.Fatalf("second drain should be empty: %v %v", got2, err)
	}
}

func TestHonestSendLive20At240PerMinLoopback(t *testing.T) {
	// Real loopback sender + receiver with strict per-link rate limit (burst=5, per_min=60).
	// Sends 20 messages at 240/min (250ms spacing) with the real 2s wait window and verifies
	// EVERY SINGLE ONE of the 20 responses tells the exact truth (delivered OR refused).
	sender := newPullOnlyTestProxy(t, "sender-20", "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "p-sender20", true)
	rcptDone := newRcptDoneTracker(sender, 32)
	recv := newPullOnlyTestProxy(t, "recv-20", "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "p-recv20", true)
	recv.rate = map[string]int{"burst": 5, "per_min": 60, "total_burst": 5, "total_per_min": 60}
	recv.inbound = NewBucket(5, 60)

	connectTestLinkPair(t, sender, recv)
	allowPair(sender, recv)

	const totalMsgs = 20
	const spacing = 250 * time.Millisecond // 240 messages/minute

	var okCount, refusedCount int
	okIDs := map[string]bool{}
	refusedIDs := map[string]bool{}

	for i := 0; i < totalMsgs; i++ {
		if i > 0 {
			time.Sleep(spacing)
		}
		code, body := httpToolCall(t, sender.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
			"to":      "recv-20",
			"text":    fmt.Sprintf("live-msg-%02d", i),
			"notices": true,
		})
		if code != 200 {
			t.Fatalf("msg %d HTTP %d: %v", i, code, body)
		}
		mid := fmt.Sprint(body["msg_id"])
		n, _ := body["notice"].(map[string]any)
		if body["ok"] == true {
			if n != nil && n["failed"] == true {
				t.Fatalf("msg %d contradictory ok:true + failed:true: %v", i, body)
			}
			okCount++
			okIDs[mid] = true
		} else {
			if n == nil || n["failed"] != true || !strings.Contains(fmt.Sprint(n["text"]), "NOT delivered") {
				t.Fatalf("msg %d ok:false without failed NOT delivered notice: %v", i, body)
			}
			refusedCount++
			refusedIDs[mid] = true
		}
	}

	// Wait for onRcpt to complete for every ok:true message, then verify exact match against receiver's durable inbox!
	okList := make([]string, 0, len(okIDs))
	for mid := range okIDs {
		okList = append(okList, mid)
	}
	rcptDone.wait(t, okList...)
	sums, _, err := recv.mcpAttachEP.inbox.List(false, 64)
	if err != nil {
		t.Fatal(err)
	}
	inInbox := map[string]bool{}
	for _, s := range sums {
		inInbox[s.MsgID] = true
	}
	for mid := range okIDs {
		if !inInbox[mid] {
			t.Fatalf("LIE: sender told ok:true for %s, but it is NOT in receiver inbox!", mid)
		}
	}
	for mid := range refusedIDs {
		if inInbox[mid] {
			t.Fatalf("LIE: sender told refused for %s, but it IS in receiver inbox!", mid)
		}
	}
	if len(inInbox) != okCount || okCount+refusedCount != totalMsgs || refusedCount == 0 {
		t.Fatalf("counts mismatch: total=%d ok=%d refused=%d inbox=%d", totalMsgs, okCount, refusedCount, len(inInbox))
	}
	_, st := httpToolCall(t, sender.mcpAttachEP, http.MethodGet, "/v1/status", nil)
	counters := st["counters"].(map[string]any)
	if got := httpJSONInt64(t, counters["refused"]); got != int64(refusedCount) {
		t.Fatalf("sender counters.refused = %d, want %d", got, refusedCount)
	}
	t.Logf("20-msg @ 240/min truth check passed: ok=%d refused=%d inbox=%d counters.refused=%d",
		okCount, refusedCount, len(inInbox), httpJSONInt64(t, counters["refused"]))
}
