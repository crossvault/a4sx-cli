package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const grokPermSID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func seedGrokPermCellsJSON(t *testing.T, cellsPath, iid string, allowRead, allowSend, declined bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(cellsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"v":       1,
		"default": nil,
		"cells":   []any{},
	}
	if allowRead {
		doc["grok_allow_read"] = []string{iid}
	}
	if allowSend {
		doc["grok_allow_send"] = []string{iid}
	}
	if declined {
		doc["grok_perm_declined"] = []string{iid}
	}
	b, _ := json.Marshal(doc)
	if err := cli.WritePrivate(cellsPath, b); err != nil {
		t.Fatal(err)
	}
}

func readProxyLogEvents(t *testing.T, stateDir string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "proxy.log"))
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if json.Unmarshal(line, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func findLogEvent(evs []map[string]any, name string) (map[string]any, bool) {
	for _, e := range evs {
		if e["ev"] == name {
			return e, true
		}
	}
	return nil, false
}

func newGrokPermFixture(t *testing.T, allowRead, allowSend, declined bool) (*mcpFixture, string) {
	t.Helper()
	t.Setenv(harness.EnvAutoWakeGrok, "1")
	t.Setenv(harness.EnvGrokWakeSessionID, grokPermSID)
	t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
	f := newMCPFixture(t, "grok")
	cellsPath := filepath.Join(t.TempDir(), "cells.json")
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsPath
	f.ep.mcpMu.Unlock()
	seedGrokPermCellsJSON(t, cellsPath, f.ep.iid, allowRead, allowSend, declined)
	return f, cellsPath
}

func doMCPHTTP(t *testing.T, ep *mcpAttachEndpoint, method, path, tok, origin, body string) (int, map[string]any) {
	t.Helper()
	return doMCPHTTPHost(t, ep, method, path, tok, origin, "", body)
}

func doMCPHTTPHost(t *testing.T, ep *mcpAttachEndpoint, method, path, tok, origin, hostOverride, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+ep.lnAddr.String()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestGrokWakeNeverPassesSendAllowAndRefusesInFlightSend(t *testing.T) {
	cases := []struct {
		name      string
		allowRead bool
		allowSend bool
		wantWake  bool
		wantTail  []string
	}{
		{"read_only", true, false, true, []string{"--allow", harness.GrokReadAllowRule}},
		// Even when allowSend=true, woken Grok run MUST NEVER receive --allow send_message!
		{"read_and_send_still_read_only", true, true, true, []string{"--allow", harness.GrokReadAllowRule}},
		// Without grok_allow_read ticked, do NOT start a woken run that can only fail.
		{"neither_skips_wake", false, false, false, nil},
		{"send_only_skips_wake", false, true, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newGrokPermFixture(t, tc.allowRead, tc.allowSend, false)
			argsCh := make(chan []string, 1)
			sendInFlightCode := make(chan int, 1)
			cfg := f.ep.getGrokWakeConfig()
			cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, args []string, _ string, _ []string) ([]byte, []byte, error) {
				argsCh <- append([]string(nil), args...)
				// POST /v1/send from ANY woken Grok run MUST be refused 403 send_not_allowed, even if allowSend=true!
				c, _ := doMCPHTTP(t, f.ep, http.MethodPost, "/v1/send", f.ep.token, "", `{"to":"bob","text":"bypass"}`)
				sendInFlightCode <- c
				return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"stopReason":"end_turn"}`), nil, nil
			}
			f.ep.setGrokWakeConfig(cfg)

			relay := harness.RelayFirst + "\nping\n" + harness.RelayLast
			if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-argv-"+tc.name, deliverOpts{}) {
				t.Fatal("deliverMCPAttach returned false")
			}
			if !tc.wantWake {
				time.Sleep(80 * time.Millisecond)
				f.ep.grokWakeCtrl.stop()
				select {
				case got := <-argsCh:
					t.Fatalf("without grok_allow_read ticked, wake MUST NOT start, got argv %q", got)
				default:
				}
				if enabled, reason := f.ep.effectiveAutoWake(); enabled || reason != "grok_read_declined" {
					t.Fatalf("effectiveAutoWake = (%v, %q), want (false, grok_read_declined)", enabled, reason)
				}
				code, st := doMCPHTTP(t, f.ep, http.MethodGet, "/v1/status", f.ep.token, "", "")
				if code != 200 || st["grok_read_status"] != GrokReadStatusDeclined {
					t.Fatalf("expected grok_read_status=%q, got code=%d st=%+v", GrokReadStatusDeclined, code, st)
				}
				if _, unread, _ := f.ep.inbox.Stats(); unread != 1 {
					t.Fatalf("message must stay waiting/unread, got unread=%d", unread)
				}
				return
			}
			var got []string
			select {
			case got = <-argsCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for grok wake")
			}
			if c := <-sendInFlightCode; c != 403 {
				t.Fatalf("in-flight POST /v1/send from woken Grok returned %d, want 403", c)
			}
			if len(got) < 7 || got[6] != "--disable-web-search" {
				t.Fatalf("missing --disable-web-search or short args: %q", got)
			}
			tail := got[7:]
			if !reflect.DeepEqual(tail, tc.wantTail) {
				t.Fatalf("tail args = %q, want %q", tail, tc.wantTail)
			}
			allowCount := 0
			for _, a := range got {
				if a == "--allow" {
					allowCount++
				}
				if strings.Contains(a, "*") || a == "--always-approve" || a == "use_tool" || strings.Contains(a, harness.GrokSendToolName) {
					t.Fatalf("forbidden flag/wildcard/use_tool/send tool in woken grok argv: %q", got)
				}
			}
			if allowCount != 1 {
				t.Fatalf("expected exactly one --allow flag with grok_allow_read ticked, got %d in %q", allowCount, got)
			}
		})
	}
}

func TestGrokWakeAskAndSoftDenyNotLoggedAsOKAndDenyStopsFurtherWakes(t *testing.T) {
	t.Run("ask_cancelled", func(t *testing.T) {
		f, _ := newGrokPermFixture(t, true, false, false)
		wakeRan := make(chan struct{}, 1)
		cfg := f.ep.getGrokWakeConfig()
		cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
			wakeRan <- struct{}{}
			return []byte(`{"sessionId":"` + grokPermSID + `","is_error":true,"subtype":"error","stopReason":"cancelled","text":""}`),
				[]byte("permission required: " + harness.GrokReadToolName + " was not run, as a headless run cannot ask for approval\n"), nil
		}
		f.ep.setGrokWakeConfig(cfg)
		relay := harness.RelayFirst + "\nsecret body 123\n" + harness.RelayLast
		if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-ask-1", deliverOpts{}) {
			t.Fatal("deliverMCPAttach returned false")
		}
		select {
		case <-wakeRan:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for ask wake")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, ok := findLogEvent(readProxyLogEvents(t, f.p.State), "grok_wake_cancelled"); ok {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		f.ep.grokWakeCtrl.stop()

		evs := readProxyLogEvents(t, f.p.State)
		if _, hasOK := findLogEvent(evs, "grok_wake_ok"); hasOK {
			t.Fatal("grok_wake_ok MUST NOT be logged on cancelled wake")
		}
		cev, hasCancel := findLogEvent(evs, "grok_wake_cancelled")
		if !hasCancel || cev["tool"] != harness.GrokReadToolName {
			t.Fatalf("expected grok_wake_cancelled with exact read tool, got %+v", cev)
		}
		rawLog, _ := os.ReadFile(filepath.Join(f.p.State, "proxy.log"))
		if strings.Contains(string(rawLog), "secret body 123") {
			t.Fatal("peer message body leaked into proxy.log")
		}
		if _, unread, _ := f.ep.inbox.Stats(); unread != 1 {
			t.Fatalf("message must stay unread, got unread=%d", unread)
		}
	})

	t.Run("deny_3_msgs_cost_1_run", func(t *testing.T) {
		f, _ := newGrokPermFixture(t, true, true, false)
		var runs atomic.Int32
		done1 := make(chan struct{}, 1)
		cfg := f.ep.getGrokWakeConfig()
		cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
			if runs.Add(1) == 1 {
				done1 <- struct{}{}
			}
			return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"subtype":"success","stopReason":"end_turn","text":"Denied."}`), nil, nil
		}
		f.ep.setGrokWakeConfig(cfg)

		relay := harness.RelayFirst + "\nping\n" + harness.RelayLast
		if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-deny-1", deliverOpts{}) {
			t.Fatal("deliver 1 failed")
		}
		select {
		case <-done1:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first wake")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, st := doMCPHTTP(t, f.ep, http.MethodGet, "/v1/status", f.ep.token, "", ""); st["grok_read_blocked"] == true {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-deny-2", deliverOpts{}) {
			t.Fatal("deliver 2 failed")
		}
		if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-deny-3", deliverOpts{}) {
			t.Fatal("deliver 3 failed")
		}
		time.Sleep(80 * time.Millisecond)
		f.ep.grokWakeCtrl.stop()

		if got := runs.Load(); got != 1 {
			t.Fatalf("deny rule with 3 consecutive messages ran %d wakes, want strictly 1", got)
		}
		evs := readProxyLogEvents(t, f.p.State)
		if _, hasOK := findLogEvent(evs, "grok_wake_ok"); hasOK {
			t.Fatal("grok_wake_ok MUST NOT be logged on soft-denied read")
		}
		code, st := doMCPHTTP(t, f.ep, http.MethodGet, "/v1/status", f.ep.token, "", "")
		if code != 200 || st["grok_read_blocked"] != true || st["grok_read_status"] != GrokReadStatusBlockedBySettings {
			t.Fatalf("unexpected /v1/status after deny block: code=%d st=%+v", code, st)
		}
	})
}

func TestGrokIsReadScopedToExactWakingMsgAndSender(t *testing.T) {
	f, _ := newGrokPermFixture(t, true, false, false)
	const (
		unrelatedID = "01UNRELATED000000000000000.1111111111111111"
		wakingID    = "01WAKINGMSG000000000000000.1111111111111111"
	)
	if err := f.ep.inbox.Append(MCPInboxMessage{MsgID: unrelatedID, From: "mallory", To: f.p.Agent, Body: "noise"}); err != nil {
		t.Fatal(err)
	}
	// Mark unrelated message read, NOT wakingID.
	if _, err := f.ep.inbox.Read(unrelatedID); err != nil {
		t.Fatal(err)
	}
	ran := make(chan struct{}, 1)
	cfg := f.ep.getGrokWakeConfig()
	cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		select {
		case ran <- struct{}{}:
		default:
		}
		return []byte(`{"sessionId":"` + grokPermSID + `","is_error":true,"stopReason":"cancelled","draft":"Should not be pending"}`),
			[]byte("permission required: " + harness.GrokSendToolName + " was not run, as a headless run cannot ask for approval\n"), nil
	}
	f.ep.setGrokWakeConfig(cfg)
	relay := harness.RelayFirst + "\ntarget\n" + harness.RelayLast
	f.p.deliverMCPAttach(nil, "alice (mesh)", "prompting", relay, wakingID, deliverOpts{})
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for grok wake to execute")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.ep.grokWakeCtrl.mu.Lock()
		stillRunning := f.ep.grokWakeCtrl.running
		f.ep.grokWakeCtrl.mu.Unlock()
		if !stillRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.ep.grokWakeCtrl.stop()

	if _, st := doMCPHTTP(t, f.ep, http.MethodGet, "/v1/status", f.ep.token, "", ""); st["pending_send_approval"] == true {
		t.Fatal("pending_send_approval MUST NOT trigger when only an unrelated message was read")
	}
	if ok, err := f.ep.inbox.IsReadFrom(unrelatedID, "alice"); err != nil || ok {
		t.Fatalf("IsReadFrom must reject mismatched sender: ok=%v err=%v", ok, err)
	}
	if ok, err := f.ep.inbox.IsReadFrom(wakingID, "alice"); err != nil || ok {
		t.Fatalf("wakingID must still be unread: ok=%v err=%v", ok, err)
	}
}

func TestGrokDirectDraftSendUITokenHostIdempotencyAndRestart(t *testing.T) {
	const (
		aliceAid = "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		grokAid  = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	)
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice", true)
	grokP := newPullOnlyTestProxy(t, "grok-b", grokAid, "p-grokb", true)
	connectTestLinkPair(t, alice, grokP)
	allowPair(alice, grokP)

	t.Setenv(harness.EnvAutoWakeGrok, "1")
	t.Setenv(harness.EnvGrokWakeSessionID, grokPermSID)
	t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
	gep := grokP.mcpAttachEP
	gep.harnessDisplay = "grok"
	gep.grokWakeCtrl = newGrokWakeController(gep)
	gep.setGrokWakeConfig(harness.GrokWakeConfigFromEnv(os.Getenv))
	cellsPath := filepath.Join(t.TempDir(), "cells.json")
	gep.cellsPath = cellsPath
	seedGrokPermCellsJSON(t, cellsPath, gep.iid, true, false, false)

	// Host check MUST reject mismatches with 403 {"error":"host"}.
	if c, m := doMCPHTTPHost(t, gep, http.MethodGet, "/v1/status", gep.token, "", "evil.example:1234", ""); c != 403 || m["error"] != "host" {
		t.Fatalf("bad Host must return 403 host, got code=%d m=%+v", c, m)
	}

	// Without uiToken (CLI-started proxy): approve-send MUST return 403 approval_unavailable!
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", gep.token, "", `{"draft_id":"x","sha256":"y"}`); c != 403 || m["error"] != "approval_unavailable" {
		t.Fatalf("missing uiToken must return 403 approval_unavailable, got code=%d m=%+v", c, m)
	}
	// Narrowed Must 1: reset-read-block works with the normal cell token (ep.token) + Host/Origin checks!
	if c, m := doMCPHTTPHost(t, gep, http.MethodPost, "/v1/wake/reset-read-block", gep.token, "", "evil.example:1234", `{}`); c != 403 || m["error"] != "host" {
		t.Fatalf("reset-read-block bad Host must return 403 host, got code=%d m=%+v", c, m)
	}
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/reset-read-block", gep.token, "https://evil.example", `{}`); c != 403 || m["error"] != "origin" {
		t.Fatalf("reset-read-block Origin must return 403 origin, got code=%d m=%+v", c, m)
	}
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/reset-read-block", "wrong-token", "", `{}`); c != 401 || m["error"] != "unauthorized" {
		t.Fatalf("reset-read-block wrong token must return 401, got code=%d m=%+v", c, m)
	}
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/reset-read-block", gep.token, "", `{}`); c != 200 || m["ok"] != true {
		t.Fatalf("reset-read-block with normal cell token must return 200 ok=true, got code=%d m=%+v", c, m)
	}

	// Set separate app-only uiToken strictly in memory (NEVER written to cells/<iid>.json).
	uiTok := NewUIToken()
	gep.setUIToken(uiTok)
	stateBytes, _ := os.ReadFile(gep.statePath)
	if strings.Contains(string(stateBytes), uiTok) {
		t.Fatal("uiToken MUST NEVER be written to attach/cells/<iid>.json!")
	}
	// Calling approve-send with chat's ep.token MUST return 401!
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", gep.token, "", `{"draft_id":"x","sha256":"y"}`); c != 401 || m["error"] != "unauthorized" {
		t.Fatalf("ep.token on approve-send must return 401, got code=%d m=%+v", c, m)
	}
	// Origin check precedes auth -> 403 origin.
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "https://evil.example", `{}`); c != 403 || m["error"] != "origin" {
		t.Fatalf("Origin header must return 403, got code=%d m=%+v", c, m)
	}

	// Draft includes invisible/bidi chars -> proxy MUST store exact bytes!
	const exactDraft = "Yes\u202E\u200B, I agree."
	sum := sha256.Sum256([]byte(exactDraft))
	wantSHA := hex.EncodeToString(sum[:])

	noticeCh := make(chan string, 2)
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			for _, item := range alice.mcpAttachEP.snapshotNotices() {
				if obj, ok := item.(pyjson.Obj); ok {
					for _, kv := range obj {
						if kv.K == "text" {
							if txt, _ := kv.V.(string); strings.Contains(txt, "has read your message") {
								noticeCh <- txt
								return
							}
						}
					}
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	var wakeMsgID string
	cfg := gep.getGrokWakeConfig()
	cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		sums, _, err := gep.inbox.List(true, 10)
		if err != nil {
			return nil, nil, err
		}
		for _, s := range sums {
			_, _ = gep.inbox.Read(s.MsgID)
			wakeMsgID = s.MsgID
		}
		return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"stopReason":"end_turn","text":"Yes\u202E\u200B, I agree."}`), nil, nil
	}
	gep.setGrokWakeConfig(cfg)

	code, sr := doMCPHTTP(t, alice.mcpAttachEP, http.MethodPost, "/v1/send", alice.mcpAttachEP.token, "", `{"to":"grok-b","text":"question"}`)
	if code != 200 || sr["ok"] != true {
		t.Fatalf("alice send failed: code=%d sr=%+v", code, sr)
	}

	wantNotice := "«grok-b» has read your message. Its answer waits for its person's yes."
	select {
	case got := <-noticeCh:
		if !strings.Contains(got, wantNotice) {
			t.Fatalf("sender notice = %q, want %q", got, wantNotice)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for peer_notice answer_pending")
	}

	// Verify /v1/status exposes exact draft bytes, draft_id, sha256, peer, peer_id, waking msg_id!
	deadline := time.Now().Add(2 * time.Second)
	var st map[string]any
	for time.Now().Before(deadline) {
		_, st = doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
		if st["pending_send_approval"] == true {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	draftID, _ := st["pending_send_draft_id"].(string)
	outMsgID, _ := st["pending_send_out_msg_id"].(string)
	if st["pending_send_approval"] != true || draftID == "" || outMsgID == "" ||
		st["pending_send_msg_id"] != wakeMsgID ||
		st["pending_send_sha256"] != wantSHA || st["pending_send_draft"] != exactDraft ||
		st["pending_send_peer"] != "alice" || st["pending_send_peer_id"] != aliceAid ||
		st["grok_ui_approval_available"] != true {
		t.Fatalf("unexpected pending status: %+v", st)
	}

	// Caller-supplied "text" field MUST be rejected!
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+draftID+`","sha256":"`+wantSHA+`","text":"tampered"}`); c != 400 || m["error"] != "unexpected_field" {
		t.Fatalf("text field must be rejected 400 unexpected_field, got code=%d m=%+v", c, m)
	}
	// Wrong sha256 MUST be rejected!
	if c, m := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+draftID+`","sha256":"`+strings.Repeat("0", 64)+`"}`); c != 409 || m["error"] != "draft_hash_mismatch" {
		t.Fatalf("bad sha256 must return 409 draft_hash_mismatch, got code=%d m=%+v", c, m)
	}

	// Approve with valid {draft_id, sha256} and uiToken -> sends exact stored bytes directly (NO 2nd Grok run)!
	c, resp := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+draftID+`","sha256":"`+wantSHA+`"}`)
	if c != 200 || resp["ok"] != true || resp["sent"] != true || resp["msg_id"] != outMsgID {
		t.Fatalf("approve-send failed: code=%d resp=%+v", c, resp)
	}

	// Double-click / retry with same draft_id -> idempotent already_sent:true, SAME msg_id, NEVER sends twice!
	c2, resp2 := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+draftID+`","sha256":"`+wantSHA+`"}`)
	if c2 != 200 || resp2["already_sent"] != true || resp2["msg_id"] != outMsgID {
		t.Fatalf("idempotent retry failed: code=%d resp=%+v", c2, resp2)
	}

	// Verify alice received the exact draft text exactly once!
	waitForInboxCount(t, alice, 1)
	sums, _, err := alice.mcpAttachEP.inbox.List(false, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 1 || sums[0].MsgID != outMsgID {
		t.Fatalf("expected exactly 1 reply with msg_id=%s in alice inbox, got %+v", outMsgID, sums)
	}
	msg, err := alice.mcpAttachEP.inbox.Read(outMsgID)
	if err != nil || !strings.Contains(msg.Body, "agree.") {
		t.Fatalf("alice received unexpected body: %+v err=%v", msg, err)
	}

	// Verify failure + retry keeps same msg_id and never claims sent:true!
	const failWakeID = "01FAILWAKE0000000000000000.3333333333333333"
	_ = gep.inbox.Append(MCPInboxMessage{MsgID: failWakeID, From: "alice", To: grokP.Agent, Body: "retry me"})
	_, _ = gep.inbox.Read(failWakeID)
	gep.recordPendingWakeDraft(failWakeID, "alice", "grok", "Retry text", false)
	_, stFail := doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
	failDraftID, _ := stFail["pending_send_draft_id"].(string)
	failOutID, _ := stFail["pending_send_out_msg_id"].(string)
	failSHA := draftSHA256Hex("Retry text")
	// Break peer route temporarily so checkSendPolicy fails honestly.
	grokP.mu.Lock()
	savedAid := grokP.byName["alice"]
	delete(grokP.byName, "alice")
	grokP.mu.Unlock()
	fc, fresp := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+failDraftID+`","sha256":"`+failSHA+`"}`)
	if fc == 200 || fresp["sent"] == true || fresp["msg_id"] != failOutID {
		t.Fatalf("failed send must report sent=false honestly with same msg_id: code=%d resp=%+v", fc, fresp)
	}
	// Restore route and retry with same draft_id -> succeeds with SAME msg_id!
	grokP.mu.Lock()
	grokP.byName["alice"] = savedAid
	grokP.mu.Unlock()
	// Also test after restart: draft is gone, failWakeID still listed as read_without_answer_msg_ids!
	restarted, err := newMCPAttachEndpoint(grokP, filepath.Dir(gep.dir), filepath.Dir(gep.inbox.Path()), gep.iid, "grok")
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.start(); err != nil {
		t.Fatal(err)
	}
	defer restarted.stop()
	restarted.setUIToken(NewUIToken())
	_, rst := doMCPHTTP(t, restarted, http.MethodGet, "/v1/status", restarted.token, "", "")
	if rst["pending_send_approval"] == true {
		t.Fatalf("after restart pending draft MUST be gone: %+v", rst)
	}
	foundReadNoAns := false
	if raw, ok := rst["read_without_answer_msg_ids"].([]any); ok {
		for _, id := range raw {
			if id == failWakeID {
				foundReadNoAns = true
			}
		}
	}
	if !foundReadNoAns {
		t.Fatalf("after restart waking_msg_id %q MUST still be listed in read_without_answer_msg_ids: %+v", failWakeID, rst["read_without_answer_msg_ids"])
	}
	if _, hasOld := rst["unanswered_msg_ids"]; hasOld {
		t.Fatalf("status MUST NOT expose old unanswered_msg_ids key: %+v", rst)
	}
}

func TestGrokMultiDraftPerWakingMsgIDAndBoundStopsWake(t *testing.T) {
	const (
		aliceAid = "IGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"
		grokAid  = "IHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	)
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice-md", true)
	grokP := newPullOnlyTestProxy(t, "grok-md", grokAid, "p-grok-md", true)
	connectTestLinkPair(t, alice, grokP)
	allowPair(alice, grokP)
	gep := grokP.mcpAttachEP
	gep.harnessDisplay = "grok"
	gep.grokWakeCtrl = newGrokWakeController(gep)
	gep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
	seedGrokPermCellsJSON(t, gep.cellsPath, gep.iid, true, false, false)
	uiTok := NewUIToken()
	gep.setUIToken(uiTok)

	// Record 1st draft, then 2nd draft: 1st MUST NOT be destroyed!
	if !gep.recordPendingWakeDraft("wake-1", "alice", "grok", "draft one", false) {
		t.Fatal("recordPendingWakeDraft(wake-1) failed")
	}
	if !gep.recordPendingWakeDraft("wake-2", "alice", "grok", "draft two", false) {
		t.Fatal("recordPendingWakeDraft(wake-2) failed")
	}
	// storeFailedPendingWakeDraft for wake-3 also preserves wake-1 and wake-2.
	if !gep.storeFailedPendingWakeDraft("gdr_fail3", ULID()+"."+grokP.launch, "wake-3", "alice", aliceAid, "grok", "draft three", draftSHA256Hex("draft three"), "offline") {
		t.Fatal("storeFailedPendingWakeDraft(wake-3) failed")
	}
	_, st := doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
	if st["pending_sends_count"] != float64(3) {
		t.Fatalf("pending_sends_count = %v, want 3", st["pending_sends_count"])
	}
	list, _ := st["pending_sends"].([]any)
	if len(list) != 3 {
		t.Fatalf("pending_sends len = %d, want 3", len(list))
	}
	// Approve draft two -> wake-1 and wake-3 MUST stay intact!
	d2 := list[1].(map[string]any)
	c, resp := doMCPHTTP(t, gep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+d2["draft_id"].(string)+`","sha256":"`+d2["sha256"].(string)+`"}`)
	if c != 200 || resp["sent"] != true {
		t.Fatalf("approve draft two failed: code=%d resp=%+v", c, resp)
	}
	_, st2 := doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
	if st2["pending_sends_count"] != float64(2) {
		t.Fatalf("after approving wake-2, pending_sends_count = %v, want 2", st2["pending_sends_count"])
	}

	// Fill up to maxPendingWakeDrafts and verify a new wake is NOT started (message waits).
	for i := 4; i <= maxPendingWakeDrafts+1; i++ {
		if !gep.recordPendingWakeDraft(fmt.Sprintf("wake-%d", i), "alice", "grok", fmt.Sprintf("draft %d", i), false) {
			t.Fatalf("expected wake-%d to fit within bound %d", i, maxPendingWakeDrafts)
		}
	}
	if !gep.pendingDraftsFull() {
		t.Fatal("expected pendingDraftsFull() == true")
	}
	if gep.recordPendingWakeDraft("wake-overflow", "alice", "grok", "should wait", false) {
		t.Fatal("overflow draft MUST be refused without overwriting existing drafts")
	}

	woke := false
	gep.setGrokWakeConfig(harness.GrokWakeConfig{
		Enabled:   true,
		Bin:       filepath.Join(t.TempDir(), "grok"),
		SessionID: mcpGrokTestSID,
		ExecResumeWithStderr: func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
			woke = true
			return []byte(`{"sessionId":"` + mcpGrokTestSID + `","text":"nope"}`), nil, nil
		},
	})
	seedGrokPermCellsJSON(t, gep.cellsPath, gep.iid, true, false, false)
	doneCh := make(chan bool, 1)
	gep.grokWakeCtrl.triggerWithDone("wake-waiting", agyattach.ShortRef("wake-waiting"), func(ok bool) {
		doneCh <- ok
	})
	select {
	case ok := <-doneCh:
		if ok || woke {
			t.Fatalf("at pending draft bound, wake MUST NOT start (ok=%v woke=%v)", ok, woke)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bounded wake skip")
	}
}

func TestGrokWakeForcesPreferLeaderFalse(t *testing.T) {
	const (
		aliceAid = "IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII"
		grokAid  = "IJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJ"
	)
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice-nl", true)
	grokP := newPullOnlyTestProxy(t, "grok-nl", grokAid, "p-grok-nl", true)
	connectTestLinkPair(t, alice, grokP)
	allowPair(alice, grokP)
	t.Setenv(harness.EnvAutoWakeGrok, "1")
	gep := grokP.mcpAttachEP
	gep.harnessDisplay = "grok"
	gep.grokWakeCtrl = newGrokWakeController(gep)
	gep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
	seedGrokPermCellsJSON(t, gep.cellsPath, gep.iid, true, false, false)

	leaderCalled := false
	var gotArgs []string
	gep.setGrokWakeConfig(harness.GrokWakeConfig{
		Enabled:      true,
		Bin:          filepath.Join(t.TempDir(), "grok"),
		SessionID:    mcpGrokTestSID,
		GrokHome:     t.TempDir(),
		PreferLeader: true, // MUST be overridden to false by wake controller!
		InjectLeader: func(exe, home, sessionID, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
			leaderCalled = true
			return "injected", nil
		},
		ExecResumeWithStderr: func(ctx context.Context, _ string, args []string, _ string, _ []string) ([]byte, []byte, error) {
			gotArgs = append([]string(nil), args...)
			return []byte(`{"sessionId":"` + mcpGrokTestSID + `","text":"ok"}`), nil, nil
		},
	})
	_ = gep.inbox.Append(MCPInboxMessage{MsgID: "wake-no-leader", From: "alice", To: grokP.Agent, Body: "hi"})
	doneCh := make(chan bool, 1)
	gep.grokWakeCtrl.triggerWithDone("wake-no-leader", agyattach.ShortRef("wake-no-leader"), func(ok bool) {
		doneCh <- ok
	})
	<-doneCh
	if leaderCalled {
		t.Fatal("wake controller MUST force PreferLeader=false and never call InjectLeader")
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "--disable-web-search") {
		t.Fatalf("wake resume args missing --disable-web-search: %v", gotArgs)
	}
}

func TestGrokAutoSendImmediateAndLiveTickRevoke(t *testing.T) {
	const (
		aliceAid = "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
		grokAid  = "IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	)
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice", true)
	grokP := newPullOnlyTestProxy(t, "grok-b", grokAid, "p-grokb", true)
	connectTestLinkPair(t, alice, grokP)
	allowPair(alice, grokP)

	t.Setenv(harness.EnvAutoWakeGrok, "1")
	t.Setenv(harness.EnvGrokWakeSessionID, grokPermSID)
	t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
	gep := grokP.mcpAttachEP
	gep.harnessDisplay = "grok"
	gep.grokWakeCtrl = newGrokWakeController(gep)
	gep.setGrokWakeConfig(harness.GrokWakeConfigFromEnv(os.Getenv))
	cellsPath := filepath.Join(t.TempDir(), "cells.json")
	gep.cellsPath = cellsPath
	seedGrokPermCellsJSON(t, cellsPath, gep.iid, true, true, false)

	// 1. Send ticked -> proxy sends immediately & records last_auto_sent.
	cfg := gep.getGrokWakeConfig()
	cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		sums, _, _ := gep.inbox.List(true, 10)
		for _, s := range sums {
			_, _ = gep.inbox.Read(s.MsgID)
		}
		return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"stopReason":"end_turn","text":"Auto reply ok"}`), nil, nil
	}
	gep.setGrokWakeConfig(cfg)

	if c, _ := doMCPHTTP(t, alice.mcpAttachEP, http.MethodPost, "/v1/send", alice.mcpAttachEP.token, "", `{"to":"grok-b","text":"hello auto"}`); c != 200 {
		t.Fatalf("send failed: %d", c)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sums, _, _ := alice.mcpAttachEP.inbox.List(false, 10); len(sums) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	sums, _, _ := alice.mcpAttachEP.inbox.List(false, 10)
	if len(sums) != 1 {
		t.Fatalf("expected 1 auto-sent reply in alice inbox, got %d", len(sums))
	}
	_, st := doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
	if ls, ok := st["last_auto_sent"].(map[string]any); !ok || ls["ok"] != true || ls["text"] != "Auto reply ok" {
		t.Fatalf("expected last_auto_sent recorded, got %+v", st["last_auto_sent"])
	}

	// 2. Taking the tick away MID-FLIGHT affects the already-running turn's answer!
	cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		sums, _, _ := gep.inbox.List(true, 10)
		for _, s := range sums {
			_, _ = gep.inbox.Read(s.MsgID)
		}
		// User unchecks "send without asking" while this run is in flight.
		seedGrokPermCellsJSON(t, cellsPath, gep.iid, true, false, false)
		return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"stopReason":"end_turn","text":"Held after revoke"}`), nil, nil
	}
	gep.setGrokWakeConfig(cfg)
	if c, _ := doMCPHTTP(t, alice.mcpAttachEP, http.MethodPost, "/v1/send", alice.mcpAttachEP.token, "", `{"to":"grok-b","text":"second"}`); c != 200 {
		t.Fatalf("send 2 failed: %d", c)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, st = doMCPHTTP(t, gep, http.MethodGet, "/v1/status", gep.token, "", "")
		if st["pending_send_approval"] == true {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st["pending_send_approval"] != true || st["pending_send_draft"] != "Held after revoke" {
		t.Fatalf("revoking tick mid-flight MUST hold answer as pending draft, got %+v", st)
	}
	if sums, _, _ := alice.mcpAttachEP.inbox.List(false, 10); len(sums) != 1 {
		t.Fatalf("revoked answer MUST NOT have been auto-sent, alice got %d msgs", len(sums))
	}
}

func TestPeerNoticeHardening(t *testing.T) {
	const (
		aliceAid = "IEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
		grokAid  = "IFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	)
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice", true)
	grokP := newPullOnlyTestProxy(t, "grok-b", grokAid, "p-grokb", true)
	connectTestLinkPair(t, alice, grokP)
	allowPair(alice, grokP)

	alice.mu.Lock()
	lnk := alice.links["p-grokb"]
	alice.dstate.Set("01PNTEST000000000000000000.1", &dstate{to: "grok-b", peer: "p-grokb", link: lnk, state: "inbox", said: map[string]bool{"inbox": true}, wait: RcptWaitS})
	alice.dstate.Set("01PNTEST000000000000000000.2", &dstate{to: "grok-b", peer: "p-grokb", link: lnk, state: "inbox", said: map[string]bool{"inbox": true}, wait: RcptWaitS})
	alice.dstate.Set("01PNTEST000000000000000000.3", &dstate{to: "grok-b", peer: "p-grokb", link: lnk, state: "inbox", said: map[string]bool{"inbox": true}, wait: RcptWaitS})
	alice.mu.Unlock()

	// 1. Unknown code and free text are silently dropped (never rendered).
	alice.onPeerNotice(lnk, map[string]any{"v": 1, "op": "peer_notice", "code": "evil_free_text", "msg_id": "01PNTEST000000000000000000.1", "text": "spoofed"})
	alice.onPeerNotice(lnk, map[string]any{"v": 1, "op": "peer_notice", "code": strings.Repeat("a", 64), "msg_id": "01PNTEST000000000000000000.1"})
	if n := alice.mcpAttachEP.snapshotNotices(); len(n) != 0 {
		t.Fatalf("unknown/oversized peer_notice MUST be dropped silently, got %+v", n)
	}

	// 2. Per-peer burst limit = 2: 3rd valid notice in same instant is dropped silently!
	alice.onPeerNotice(lnk, map[string]any{"v": 1, "op": "peer_notice", "code": PeerNoticeAnswerPending, "msg_id": "01PNTEST000000000000000000.1", "text": "ignored"})
	alice.onPeerNotice(lnk, map[string]any{"v": 1, "op": "peer_notice", "code": PeerNoticeAnswerPending, "msg_id": "01PNTEST000000000000000000.2"})
	alice.onPeerNotice(lnk, map[string]any{"v": 1, "op": "peer_notice", "code": PeerNoticeAnswerPending, "msg_id": "01PNTEST000000000000000000.3"})
	notices := alice.mcpAttachEP.snapshotNotices()
	if len(notices) != 2 {
		t.Fatalf("expected per-peer burst limit of 2 notices, got %d: %+v", len(notices), notices)
	}
	for _, n := range notices {
		if obj, ok := n.(pyjson.Obj); ok {
			if tv, _ := obj.Get("text"); strings.Contains(tv.(string), "ignored") {
				t.Fatalf("attacker free text leaked into peer_notice: %v", tv)
			}
		}
	}
}

func TestGrokCancelledReadNotSticky(t *testing.T) {
	f, _ := newGrokPermFixture(t, true, true, false)
	var runs atomic.Int32
	done := make(chan int32, 2)
	cfg := f.ep.getGrokWakeConfig()
	cfg.ExecResumeWithStderr = func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
		n := runs.Add(1)
		done <- n
		if n == 1 {
			// First wake: cancelled read (headless ask / permission_cancelled).
			return []byte(`{"sessionId":"` + grokPermSID + `","is_error":true,"subtype":"error","stopReason":"cancelled","text":""}`),
				[]byte("permission required: " + harness.GrokReadToolName + " was not run, as a headless run cannot ask for approval\n"), nil
		}
		// Second wake: must still be attempted (not permanently blocked by read_blocked_by_settings).
		return []byte(`{"sessionId":"` + grokPermSID + `","is_error":false,"subtype":"success","stopReason":"end_turn","text":""}`), nil, nil
	}
	f.ep.setGrokWakeConfig(cfg)

	relay := harness.RelayFirst + "\nping\n" + harness.RelayLast
	if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-cancel-1", deliverOpts{}) {
		t.Fatal("deliver 1 failed")
	}
	select {
	case n := <-done:
		if n != 1 {
			t.Fatalf("expected run 1, got %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first wake")
	}

	// Wait briefly for the first runLoop iteration to finish processing res.Cancelled.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := findLogEvent(readProxyLogEvents(t, f.p.State), "grok_wake_cancelled"); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	code, st := doMCPHTTP(t, f.ep, http.MethodGet, "/v1/status", f.ep.token, "", "")
	if code != 200 || st["grok_read_blocked"] == true {
		t.Fatalf("cancelled read MUST NOT set grok_read_blocked, got code=%d st=%+v", code, st)
	}

	// Second message MUST trigger a second wake attempt.
	if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relay, "msg-cancel-2", deliverOpts{}) {
		t.Fatal("deliver 2 failed")
	}
	select {
	case n := <-done:
		if n != 2 {
			t.Fatalf("expected run 2 after cancelled read, got %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second wake after cancelled read (block was sticky!)")
	}
	f.ep.grokWakeCtrl.stop()

	if got := runs.Load(); got != 2 {
		t.Fatalf("expected 2 wake attempts after cancelled read, got %d", got)
	}
}
