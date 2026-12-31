package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const mcpTestIID = "ins_MCPAttach01"

type mcpFixture struct {
	attachDir string
	inboxDir  string
	p         *Proxy
	ep        *mcpAttachEndpoint
}

func newMCPFixture(t *testing.T, display string) *mcpFixture {
	t.Helper()
	base := t.TempDir()
	attachDir := filepath.Join(base, "a4sx", "attach")
	stateDir := filepath.Join(base, "a4sx", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inboxDir := MCPInboxDirFromAttachDir(attachDir)
	p := &Proxy{
		Agent:      "desktop-cell",
		State:      stateDir,
		conf:       map[string]any{"harness": MCPAttachHarness, "attach_dir": attachDir, "attach_cell": mcpTestIID, "harness_display": display, "state_dir": stateDir},
		links:      map[string]*Link{},
		routes:     map[string]*Route{},
		byName:     map[string]string{},
		outbox:     NewOMap[string, outboxEnt](),
		mirrors:    map[string]*Mirror{},
		windows:    map[winKey]*window{},
		dstate:     NewOMap[string, *dstate](),
		unconfGone: NewOMap[string, float64](),
		nativeIn:   NewOMap[string, *rcptEnt](),
		rcptKept:   map[string]bool{},
		nativeOut:  NewOMap[string, string](),
		senderPend: NewOMap[string, senderPending](),
		swept:      NewOMap[string, sweptEnt](),
		cells:      map[string]*cellMem{},
		queues:     map[string][]*queueItem{},
		draining:   map[string]bool{},
		sentCopy:   NewOMap[string, *sentCopyEnt](),
	}
	ep, err := newMCPAttachEndpoint(p, attachDir, inboxDir, mcpTestIID, display)
	if err != nil {
		t.Fatalf("newMCPAttachEndpoint: %v", err)
	}
	if err := ep.start(); err != nil {
		t.Fatalf("ep.start: %v", err)
	}
	p.mcpAttachEP = ep
	t.Cleanup(func() { ep.stop() })
	return &mcpFixture{attachDir: attachDir, inboxDir: inboxDir, p: p, ep: ep}
}

func (f *mcpFixture) req(t *testing.T, method, path, tok, origin string, body any) (int, map[string]any, string) {
	t.Helper()
	var br io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		br = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, "http://"+f.ep.lnAddr.String()+path, br)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, string(raw)
}

func TestMCPAttachHTTPEndpointsAndAuth(t *testing.T) {
	f := newMCPFixture(t, "claude-desktop")

	// Origin refused (403) before Bearer check (401).
	code, m, _ := f.req(t, http.MethodGet, "/v1/status", "", "https://evil.example", nil)
	if code != 403 || m["error"] != "origin" {
		t.Fatalf("origin check = (%d, %v), want (403, origin)", code, m)
	}
	// Missing/bad bearer -> 401.
	code, m, _ = f.req(t, http.MethodGet, "/v1/status", "wrong", "", nil)
	if code != 401 || m["error"] != "unauthorized" {
		t.Fatalf("auth check = (%d, %v), want (401, unauthorized)", code, m)
	}

	// Deliver two relay-formatted peer messages and one local notice through Proxy.Deliver.
	relayMsg1 := harness.RelayFirst + "\nhello from peer1\n" + harness.RelayLast
	relayMsg2 := harness.RelayFirst + "\nsecond relay message\n" + harness.RelayLast
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg1, "msg-101", deliverOpts{}) {
		t.Fatalf("Deliver msg-101 returned false")
	}
	if !f.p.Deliver("peer2 (ins_Peer02)", "", "msg", relayMsg2, "msg-102", deliverOpts{}) {
		t.Fatalf("Deliver msg-102 returned false")
	}
	// Non-relay-format message MUST fail closed and never enter the inbox.
	if f.p.Deliver("peer2 (ins_Peer02)", "", "msg", "plain unframed text", "msg-unframed", deliverOpts{}) {
		t.Fatalf("expected non-relay-format message to fail closed")
	}
	if !f.p.Deliver("a4sx", "", "msg", "link came up", "notice-1", deliverOpts{notice: true}) {
		t.Fatalf("Deliver notice returned false")
	}

	// GET /v1/status: no token exposed, shows mcp_attach, harness, unread_count=2, inbox_count=2.
	code, m, raw := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status = %d (%s)", code, raw)
	}
	if strings.Contains(raw, f.ep.token) {
		t.Fatalf("token leaked in /v1/status response")
	}
	if m["mcp_attach"] != true || m["harness"] != "claude-desktop" || m["delivery_mode"] != "pull" {
		t.Fatalf("unexpected /v1/status fields: %v", m)
	}
	if int(m["inbox_count"].(float64)) != 2 || int(m["unread_count"].(float64)) != 2 {
		t.Fatalf("inbox/unread counts = (%v, %v), want (2, 2)", m["inbox_count"], m["unread_count"])
	}
	// Local notice recorded in notices, NOT in inbox.
	if notices, ok := m["notices"].([]any); !ok || len(notices) != 1 {
		t.Fatalf("expected 1 notice in /v1/status, got %v", m["notices"])
	}

	// GET /v1/inbox: returns metadata without bodies.
	code, m, raw = f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox = %d (%s)", code, raw)
	}
	if strings.Contains(raw, "hello from peer1") || strings.Contains(raw, f.ep.token) {
		t.Fatalf("GET /v1/inbox leaked body or token: %s", raw)
	}
	msgs, _ := m["messages"].([]any)
	if len(msgs) != 2 || int(m["unread_count"].(float64)) != 2 {
		t.Fatalf("GET /v1/inbox = %v", m)
	}

	// GET /v1/inbox/{12-hex ref}: reads message by short ref as well (§41.K.3.1).
	ref1 := msgs[0].(map[string]any)["ref"].(string)
	if len(ref1) != 12 {
		t.Fatalf("expected 12-hex ref in /v1/inbox, got %q", ref1)
	}
	code, m, raw = f.req(t, http.MethodGet, "/v1/inbox/"+ref1, f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox/%s = %d (%s)", ref1, code, raw)
	}
	if m["body"] != "> hello from peer1" || m["from"] != "peer1" || m["read"] != true || m["authority"] != "none" || m["ref"] != ref1 {
		t.Fatalf("unexpected read response: %v", m)
	}

	// GET /v1/inbox?unread=1 returns only msg-102.
	code, m, _ = f.req(t, http.MethodGet, "/v1/inbox?unread=1", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox?unread=1 = %d", code)
	}
	msgs, _ = m["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["msg_id"] != "msg-102" {
		t.Fatalf("unread filter = %v", m)
	}

	// POST /v1/inbox/msg-101/ack removes msg-101.
	code, m, _ = f.req(t, http.MethodPost, "/v1/inbox/msg-101/ack", f.ep.token, "", nil)
	if code != 200 || m["acked"] != true {
		t.Fatalf("POST /v1/inbox/msg-101/ack = (%d, %v)", code, m)
	}
	code, m, _ = f.req(t, http.MethodGet, "/v1/inbox/msg-101", f.ep.token, "", nil)
	if code != 404 || m["error"] != "not_found" {
		t.Fatalf("GET after ack = (%d, %v), want (404, not_found)", code, m)
	}

	// POST /v1/send rejects wrong cell param.
	code, m, _ = f.req(t, http.MethodPost, "/v1/send", f.ep.token, "", map[string]any{
		"to": "peer1", "text": "hi", "cell": "wrong-cell",
	})
	if code != 403 || m["error"] != "cell_mismatch" {
		t.Fatalf("cell mismatch = (%d, %v), want (403, cell_mismatch)", code, m)
	}
}

func TestMCPAttachDeliverRcptInboxAndHold(t *testing.T) {
	f := newMCPFixture(t, "cursor")
	if f.p.Harness() == nil {
		t.Fatalf("Harness() = nil, want live mcp-attach record")
	}

	// Control frames rejected.
	if f.p.Deliver("peer1", "", "msg", "x", "m-ctl", deliverOpts{ctl: pyjson.Obj{{"op", "ctl"}}}) {
		t.Fatalf("expected ctl delivery to be rejected")
	}
	// Bad msg_id sets BadFrame.
	info := &deliverInfo{}
	if f.p.Deliver("peer1", "", "msg", "x", "../bad", deliverOpts{info: info}) {
		t.Fatalf("expected bad msg_id to fail")
	}
	if !info.BadFrame {
		t.Fatalf("expected info.BadFrame=true for bad msg_id")
	}

	// Verify real §28 hold-before-write: deliverMCPAttach MUST NOT write to the inbox file while held.
	f.p.inbHint = "hold"
	holdInfo := &deliverInfo{}
	relayHeld := harness.RelayFirst + "\nshould be held\n" + harness.RelayLast
	if f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayHeld, "msg-held-1", deliverOpts{info: holdInfo}) {
		t.Fatalf("expected Deliver to return false under §28 hold")
	}
	if holdInfo.Nack != "held_by_host" {
		t.Fatalf("holdInfo.Nack = %q, want held_by_host", holdInfo.Nack)
	}
	if _, err := os.Stat(f.ep.inbox.Path()); !os.IsNotExist(err) {
		t.Fatalf("inbox file was created/written despite active §28 hold: %v", err)
	}
}

func TestMCPHarnessHelpers(t *testing.T) {
	if NormalizeMCPHarnessKind("mcp_attach") != MCPAttachHarness {
		t.Fatalf("NormalizeMCPHarnessKind(mcp_attach) != mcp-attach")
	}
	if NormalizeMCPHarnessKind("mcp-attach") != MCPAttachHarness {
		t.Fatalf("NormalizeMCPHarnessKind(mcp-attach) != mcp-attach")
	}
	if !ValidMCPHarnessDisplay("claude-desktop") || !ValidMCPHarnessDisplay("cursor") || !ValidMCPHarnessDisplay("a1-b2") || !ValidMCPHarnessDisplay("") {
		t.Fatalf("valid harness display names rejected")
	}
	for _, bad := range []string{"../bad", "-leading", "bad space", "Claude-Desktop", "bad_under", "bad.dot", "mcp-attach", "mcp_attach", strings.Repeat("a", 33)} {
		if ValidMCPHarnessDisplay(bad) {
			t.Fatalf("invalid harness display name %q accepted", bad)
		}
	}
}

func TestMCPAttachShutdownEndpoint(t *testing.T) {
	f := newMCPFixture(t, "codex")
	called := make(chan struct{}, 1)
	f.ep.shutdownFn = func() {
		select {
		case called <- struct{}{}:
		default:
		}
	}

	// Origin header must be rejected (403) before auth.
	code, m, _ := f.req(t, http.MethodPost, "/v1/shutdown", "", "https://evil.example", nil)
	if code != 403 || m["error"] != "origin" {
		t.Fatalf("POST /v1/shutdown with Origin = (%d, %v), want (403, origin)", code, m)
	}
	// Missing/wrong bearer token must be rejected (401).
	code, m, _ = f.req(t, http.MethodPost, "/v1/shutdown", "wrong-token", "", nil)
	if code != 401 || m["error"] != "unauthorized" {
		t.Fatalf("POST /v1/shutdown with bad token = (%d, %v), want (401, unauthorized)", code, m)
	}
	// Authenticated POST /v1/shutdown returns 200 {"ok":true} and invokes shutdownFn.
	code, m, raw := f.req(t, http.MethodPost, "/v1/shutdown", f.ep.token, "", nil)
	if code != 200 || m["ok"] != true {
		t.Fatalf("POST /v1/shutdown = (%d, %s), want (200, ok=true)", code, raw)
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdownFn was not invoked after authenticated POST /v1/shutdown")
	}
}
