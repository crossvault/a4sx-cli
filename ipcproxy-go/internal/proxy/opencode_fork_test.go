package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

// validateForkRequestSchema checks a JSON request body against an OpenAPI path/method object schema
// from testdata/opencode-v2.6.7-openapi-excerpt.json (required keys + additionalProperties: false).
func validateForkRequestSchema(t *testing.T, doc openAPIExcerptDoc, route, method string, rawBody []byte) map[string]any {
	t.Helper()
	opRaw, ok := doc.Paths[route][method]
	if !ok {
		t.Fatalf("fixture missing %s %s", strings.ToUpper(method), route)
	}
	var op struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Properties           map[string]json.RawMessage `json:"properties"`
					Required             []string                   `json:"required"`
					AdditionalProperties *bool                      `json:"additionalProperties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(opRaw, &op); err != nil {
		t.Fatalf("decode %s %s op: %v", method, route, err)
	}
	schema := op.RequestBody.Content["application/json"].Schema
	var obj map[string]any
	if err := json.Unmarshal(rawBody, &obj); err != nil {
		t.Fatalf("%s %s body invalid JSON: %v (%q)", method, route, err, string(rawBody))
	}
	if schema.AdditionalProperties != nil && !*schema.AdditionalProperties {
		for k := range obj {
			if _, exists := schema.Properties[k]; !exists {
				t.Errorf("%s %s undeclared property %q (violates additionalProperties: false)", method, route, k)
			}
		}
	}
	for _, rk := range schema.Required {
		if _, exists := obj[rk]; !exists {
			t.Errorf("%s %s missing required property %q", method, route, rk)
		}
	}
	return obj
}

type mockForkSession struct {
	ID          string
	ParentID    string
	ForkOrigin  string
	Title       string
	Agent       string
	Directory   string
	Outcome     string
	Metadata    map[string]any
	Permissions []openCodePermissionRule
	Messages    []map[string]any
}

type mockOpenCodeForkServer struct {
	t           *testing.T
	fixtureRaw  []byte
	fixtureDoc  openAPIExcerptDoc
	version     string
	pid         int64
	omitFork    bool
	omitWait    bool
	forkStatus  int
	forkBody    []byte
	waitStatus  int
	configBody  []byte
	configCT    string
	configCode  int
	patchStatus int
	getForkHook func(s *mockForkSession) *mockForkSession
	getForkCode int
	msgListCode int
	msgListCT   string
	msgListBody []byte
	// msgListOmitCursor drops the cursor object from paged message-list responses.
	msgListOmitCursor bool
	onPrompt          func(forkID, ref, text string)
	promptCustom      func(w http.ResponseWriter, sid, id, txt, deliv string)
	authUser          string
	authPass          string
	replyText         string
	readToolErr       bool

	mu             sync.Mutex
	origID         string
	sessions       map[string]*mockForkSession
	nextSeq        int
	hits           []string
	msgListQueries []string
	origHits       []string
	deleted        []string
	patched        map[string]openCodeSessionPatchReq
	prompted       []string
	srv            *httptest.Server
}

func newMockOpenCodeForkServer(t *testing.T, origID, origDir string) *mockOpenCodeForkServer {
	t.Helper()
	raw, doc := loadOpenCodeV267Fixture(t)
	m := &mockOpenCodeForkServer{
		t:          t,
		fixtureRaw: raw,
		fixtureDoc: doc,
		version:    "2.6.7",
		pid:        4201,
		origID:     origID,
		sessions: map[string]*mockForkSession{
			origID: {
				ID:        origID,
				Directory: origDir,
				Agent:     "build",
			},
		},
		configBody: []byte(`[]`),
		configCT:   "application/json",
		configCode: http.StatusOK,
		patched:    map[string]openCodeSessionPatchReq{},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockOpenCodeForkServer) handle(w http.ResponseWriter, r *http.Request) {
	if m.authPass != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != m.authUser || p != m.authPass {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"_tag":"UnauthorizedError","message":"Authentication required"}`))
			return
		}
	}
	m.mu.Lock()
	m.hits = append(m.hits, r.Method+" "+r.URL.Path)
	if strings.Contains(r.URL.Path, "/reply") {
		m.mu.Unlock()
		m.t.Errorf("FORBIDDEN /reply call: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/session/"+m.origID && (r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
		m.origHits = append(m.origHits, r.Method+" "+r.URL.Path)
	}
	if r.URL.Path == "/api/session/"+m.origID+"/prompt" && r.Method == http.MethodPost {
		m.origHits = append(m.origHits, r.Method+" "+r.URL.Path)
	}
	m.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/info":
		w.Header().Set("Content-Type", "application/json")
		m.mu.Lock()
		ver, pid := m.version, m.pid
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"version": ver, "pid": pid})

	case r.Method == http.MethodGet && r.URL.Path == "/openapi.json":
		m.mu.Lock()
		omitFork, omitWait := m.omitFork, m.omitWait
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !omitFork && !omitWait {
			_, _ = w.Write(m.fixtureRaw)
			return
		}
		var cp map[string]any
		_ = json.Unmarshal(m.fixtureRaw, &cp)
		paths, _ := cp["paths"].(map[string]any)
		if omitFork {
			delete(paths, openCodeV2ForkRoutePath)
		}
		if omitWait {
			delete(paths, openCodeV2WaitRoutePath)
		}
		_ = json.NewEncoder(w).Encode(cp)

	case r.Method == http.MethodGet && r.URL.Path == "/api/config":
		m.mu.Lock()
		code, ct, body := m.configCode, m.configCT, m.configBody
		m.mu.Unlock()
		if code >= 300 && code < 400 {
			w.Header().Set("Location", "http://127.0.0.1:9/evil")
		}
		if ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(code)
		_, _ = w.Write(body)

	case r.Method == http.MethodPost && r.URL.Path == "/api/session":
		raw, _ := io.ReadAll(r.Body)
		obj := validateForkRequestSchema(m.t, m.fixtureDoc, "/api/session", "post", raw)
		if _, hasParent := obj["parentID"]; hasParent {
			m.t.Errorf("fallback POST /api/session must NOT set parentID: %v", obj)
		}
		loc, _ := obj["location"].(map[string]any)
		dir, _ := loc["directory"].(string)
		m.mu.Lock()
		m.nextSeq++
		id := fmt.Sprintf("ses_empty_%03d", m.nextSeq)
		s := &mockForkSession{ID: id, Directory: dir}
		m.sessions[id] = s
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": m.encodeSession(s)})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fork"):
		sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/fork")
		raw, _ := io.ReadAll(r.Body)
		_ = validateForkRequestSchema(m.t, m.fixtureDoc, "/api/session/{sessionID}/fork", "post", raw)
		m.mu.Lock()
		fst := m.forkStatus
		fbody := m.forkBody
		orig := m.sessions[sid]
		if fst != 0 {
			m.mu.Unlock()
			if len(fbody) > 0 {
				w.Header().Set("Content-Type", "application/json")
			}
			w.WriteHeader(fst)
			if len(fbody) > 0 {
				_, _ = w.Write(fbody)
			}
			return
		}
		if orig == nil {
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.nextSeq++
		id := fmt.Sprintf("ses_fork_%03d", m.nextSeq)
		s := &mockForkSession{ID: id, ForkOrigin: orig.ID, Directory: orig.Directory, Agent: orig.Agent}
		m.sessions[id] = s
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": m.encodeSession(s)})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/session/") && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/"):
		sid := strings.TrimPrefix(r.URL.Path, "/api/session/")
		m.mu.Lock()
		code := m.getForkCode
		hook := m.getForkHook
		s := m.sessions[sid]
		origID := m.origID
		m.mu.Unlock()
		if sid != origID && code != 0 {
			w.WriteHeader(code)
			return
		}
		if s == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		cp := *s
		if sid != origID && hook != nil {
			alt := hook(&cp)
			if alt != nil {
				cp = *alt
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": m.encodeSession(&cp)})

	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/session/") && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/"):
		sid := strings.TrimPrefix(r.URL.Path, "/api/session/")
		raw, _ := io.ReadAll(r.Body)
		_ = validateForkRequestSchema(m.t, m.fixtureDoc, "/api/session/{sessionID}", "patch", raw)
		m.mu.Lock()
		pst := m.patchStatus
		s := m.sessions[sid]
		if pst != 0 {
			m.mu.Unlock()
			w.WriteHeader(pst)
			return
		}
		if s == nil {
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req openCodeSessionPatchReq
		if err := json.Unmarshal(raw, &req); err != nil {
			m.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.Metadata = req.Metadata
		s.Permissions = req.Permissions
		m.patched[sid] = req
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/session/") && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/"):
		sid := strings.TrimPrefix(r.URL.Path, "/api/session/")
		m.mu.Lock()
		s := m.sessions[sid]
		if s == nil {
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(m.sessions, sid)
		m.deleted = append(m.deleted, sid)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/prompt"):
		sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/prompt")
		raw, _ := io.ReadAll(r.Body)
		parsed := validatePromptRequestAgainstFixture(m.t, m.fixtureDoc, raw)
		id, _ := parsed["id"].(string)
		txt, _ := parsed["text"].(string)
		deliv, _ := parsed["delivery"].(string)
		if deliv != "queue" {
			m.t.Errorf("prompt delivery=%q, want queue", deliv)
		}
		if parsed["resume"] != true {
			m.t.Errorf("prompt resume=%#v, want true", parsed["resume"])
		}
		m.mu.Lock()
		m.prompted = append(m.prompted, sid)
		cb := m.onPrompt
		custom := m.promptCustom
		reply := m.replyText
		toolErr := m.readToolErr
		s := m.sessions[sid]
		nowMs := float64(time.Now().UnixMilli())
		if custom != nil {
			m.mu.Unlock()
			custom(w, sid, id, txt, deliv)
			return
		}
		if s != nil {
			var content []map[string]any
			if toolErr {
				content = append(content, map[string]any{
					"type": "tool",
					"id":   "tool_1",
					"name": openCodeReadToolName,
					"state": map[string]any{
						"status": "error",
						"input":  map[string]any{},
						"error":  map[string]any{"name": "PermissionDeniedError", "message": "denied"},
					},
					"time": map[string]any{"created": nowMs + 1},
				})
			}
			if reply != "" {
				content = append(content, map[string]any{"type": "text", "text": reply})
			}
			if len(content) > 0 {
				s.Messages = append(s.Messages, map[string]any{
					"id":      "msg_asst_1",
					"type":    "assistant",
					"time":    map[string]any{"created": nowMs + 2},
					"content": content,
				})
			}
			s.Outcome = "succeeded"
		}
		m.mu.Unlock()
		if cb != nil {
			ref := strings.TrimPrefix(id, openCodeWakeIDPrefix)
			cb(sid, ref, txt)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"id":        id,
				"sessionID": sid,
				"time":      map[string]any{"created": nowMs},
				"type":      "user",
				"payload":   map[string]any{"text": txt},
				"delivery":  deliv,
			},
		})

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/experimental/session/") && strings.HasSuffix(r.URL.Path, "/wait"):
		m.mu.Lock()
		wst := m.waitStatus
		m.mu.Unlock()
		if wst != 0 {
			w.WriteHeader(wst)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/message"):
		sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/session/"), "/message")
		m.mu.Lock()
		m.msgListQueries = append(m.msgListQueries, r.URL.RawQuery)
		mcode, mct, mbody := m.msgListCode, m.msgListCT, m.msgListBody
		s := m.sessions[sid]
		msgs := make([]map[string]any, 0)
		if s != nil && len(s.Messages) > 0 {
			msgs = s.Messages
		}
		m.mu.Unlock()
		if mcode != 0 || mct != "" || len(mbody) > 0 {
			if mct != "" {
				w.Header().Set("Content-Type", mct)
			} else {
				w.Header().Set("Content-Type", "application/json")
			}
			if mcode != 0 {
				w.WriteHeader(mcode)
			} else {
				w.WriteHeader(http.StatusOK)
			}
			if len(mbody) > 0 {
				_, _ = w.Write(mbody)
			}
			return
		}
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		if q.Get("limit") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data":   msgs,
				"cursor": map[string]any{},
			})
			return
		}
		// OpenCode 2.6.7 paging: order applies to the first page only; follow-up pages pass the
		// opaque cursor.next (never combined with order). Mock cursor = "desc:<offset>".
		if q.Get("cursor") != "" && q.Get("order") != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"_tag":"InvalidRequestError"}`))
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		desc := make([]map[string]any, len(msgs))
		for i := range msgs {
			desc[len(msgs)-1-i] = msgs[i]
		}
		off := 0
		if c := q.Get("cursor"); c != "" {
			n, err := strconv.Atoi(strings.TrimPrefix(c, "desc:"))
			if err != nil || !strings.HasPrefix(c, "desc:") || n < 0 || n > len(desc) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"_tag":"InvalidCursorError"}`))
				return
			}
			off = n
		}
		end := off + limit
		if end > len(desc) {
			end = len(desc)
		}
		var next any
		if end < len(desc) {
			next = fmt.Sprintf("desc:%d", end)
		}
		m.mu.Lock()
		omitCursor := m.msgListOmitCursor
		m.mu.Unlock()
		resp := map[string]any{"data": desc[off:end]}
		if !omitCursor {
			resp["cursor"] = map[string]any{"previous": nil, "next": next}
		}
		_ = json.NewEncoder(w).Encode(resp)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *mockOpenCodeForkServer) encodeSession(s *mockForkSession) map[string]any {
	out := map[string]any{
		"id":   s.ID,
		"time": map[string]any{"created": 1000, "updated": 1001},
	}
	if s.ParentID != "" {
		out["parentID"] = s.ParentID
	}
	if s.ForkOrigin != "" {
		out["fork"] = map[string]any{
			"sessionID": s.ForkOrigin,
			"boundary":  map[string]any{"type": "before", "messageID": "msg_0"},
		}
	}
	if s.Title != "" {
		out["title"] = s.Title
	}
	if s.Agent != "" {
		out["agent"] = s.Agent
	}
	if s.Directory != "" {
		out["location"] = map[string]any{"directory": s.Directory}
	}
	if s.Outcome != "" {
		out["outcome"] = s.Outcome
	}
	if s.Metadata != nil {
		out["metadata"] = s.Metadata
	}
	if s.Permissions != nil {
		out["permissions"] = s.Permissions
	}
	return out
}

func newTestForkWaker(t *testing.T, srvURL, origID string) (*OpenCodeWaker, string) {
	t.Helper()
	ledgerPath := filepath.Join(t.TempDir(), "opencode-forks", "ins_test00000001.json")
	w, err := NewOpenCodeWaker(OpenCodeWakeConfig{
		ServerURL:      srvURL,
		SessionID:      origID,
		Timeout:        2 * time.Second,
		WaitTimeout:    5 * time.Second,
		ForkLedgerPath: ledgerPath,
	})
	if err != nil {
		t.Fatalf("NewOpenCodeWaker: %v", err)
	}
	return w, ledgerPath
}

func TestOpenCodeForkDenyHappyPathAndExactRulesetOrder(t *testing.T) {
	const origID = "ses_orig_happy_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.configBody = []byte(`[
		{"type":"directory","path":"C:\\work\\proj"},
		{"type":"document","path":"C:\\global.json","info":{
			"permissions":[
				{"action":"read","resource":"*.env","effect":"deny"},
				{"action":"shell","resource":"*","effect":"allow"}
			]
		}}
	]`)
	m.replyText = "Here is the answer."

	w, ledgerPath := newTestForkWaker(t, m.srv.URL, origID)
	ref := agyattach.FullHash("msg-fork-happy-1")[:agyattach.ShortRefLen]
	res, err := w.WakeForkedWithGuard(context.Background(), "msg-fork-happy-1", ref, nil)
	if err != nil {
		t.Fatalf("WakeForkedWithGuard failed: %v", err)
	}
	if res.FallbackNoHistory {
		t.Fatalf("expected fork mode, got fallback")
	}
	if res.DraftText != "Here is the answer." {
		t.Fatalf("DraftText=%q, want %q", res.DraftText, "Here is the answer.")
	}
	if OpenCodeForkRunTimeout != 15*time.Minute {
		t.Fatalf("OpenCodeForkRunTimeout=%v, want 15m", OpenCodeForkRunTimeout)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.origHits) != 0 {
		t.Fatalf("orig_id must NEVER be mutated/prompted/deleted, got: %v", m.origHits)
	}
	patch, ok := m.patched[res.ForkID]
	if !ok {
		t.Fatalf("fork %s was not PATCHed", res.ForkID)
	}
	wantRules := []openCodePermissionRule{
		{Action: "*", Resource: "*", Effect: "deny"},
		{Action: "execute", Resource: "*", Effect: "allow"},
		{Action: openCodeReadToolName, Resource: "*", Effect: "allow"},
		{Action: "read", Resource: "*.env", Effect: "deny"},
	}
	if !equalPermissionRulesets(patch.Permissions, wantRules) {
		t.Fatalf("PATCH ruleset=%+v, want %+v", patch.Permissions, wantRules)
	}
	for _, r := range patch.Permissions {
		if strings.Contains(r.Action, "send_message") {
			t.Fatalf("send_message must NOT be allowed in wake ruleset: %+v", r)
		}
	}
	if len(m.deleted) != 1 || m.deleted[0] != res.ForkID {
		t.Fatalf("deleted=%v, want [%s]", m.deleted, res.ForkID)
	}
	if recs, err := newOpenCodeForkLedger(ledgerPath).list(); err != nil || len(recs) != 0 {
		t.Fatalf("ledger should be empty after cleanup: recs=%v err=%v", recs, err)
	}
}

func TestOpenCodeForkConfigUnreadableFailsClosed(t *testing.T) {
	const origID = "ses_orig_cfg_01"
	cases := []struct {
		name string
		code int
		ct   string
		body []byte
	}{
		{"http_500", http.StatusInternalServerError, "application/json", []byte(`{}`)},
		{"http_401", http.StatusUnauthorized, "application/json", []byte(`{}`)},
		{"http_302", http.StatusFound, "application/json", []byte(`{}`)},
		{"html_200", http.StatusOK, "text/html", []byte(`<html>oops</html>`)},
		{"malformed_json", http.StatusOK, "application/json", []byte(`[bad`)},
		{"oversized", http.StatusOK, "application/json", []byte(strings.Repeat(" ", openCodeMaxConfigBytes+10))},
		{"unknown_entry_type", http.StatusOK, "application/json", []byte(`[{"type":"weird"}]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
			m.configCode = tc.code
			m.configCT = tc.ct
			m.configBody = tc.body
			w, _ := newTestForkWaker(t, m.srv.URL, origID)
			ref := agyattach.FullHash("msg-cfg-" + tc.name)[:agyattach.ShortRefLen]
			_, err := w.WakeForkedWithGuard(context.Background(), "msg-cfg-"+tc.name, ref, nil)
			if got := OpenCodeWakeErrCode(err); got != "opencode_config_unreadable" {
				t.Fatalf("reason=%q, want opencode_config_unreadable (err=%v)", got, err)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.prompted) != 0 || len(m.patched) != 0 || len(m.sessions) != 1 {
				t.Fatalf("expected no fork/patch/prompt on unreadable config: prompted=%v patched=%v sessions=%d", m.prompted, m.patched, len(m.sessions))
			}
		})
	}
}

func TestOpenCodeForkReadBackMismatchBlocksPromptAndCleansUp(t *testing.T) {
	const origID = "ses_orig_rb_01"
	cases := []struct {
		name     string
		hook     func(s *mockForkSession) *mockForkSession
		getCode  int
		wantCode string
	}{
		{
			name: "missing_permissions",
			hook: func(s *mockForkSession) *mockForkSession {
				s.Permissions = nil
				return s
			},
			wantCode: "opencode_permissions_mismatch",
		},
		{
			name: "swapped_order",
			hook: func(s *mockForkSession) *mockForkSession {
				if len(s.Permissions) >= 2 {
					cp := append([]openCodePermissionRule(nil), s.Permissions...)
					cp[0], cp[1] = cp[1], cp[0]
					s.Permissions = cp
				}
				return s
			},
			wantCode: "opencode_permissions_mismatch",
		},
		{
			name: "extra_allow_injected",
			hook: func(s *mockForkSession) *mockForkSession {
				cp := append([]openCodePermissionRule(nil), s.Permissions...)
				cp = append(cp, openCodePermissionRule{Action: "shell", Resource: "*", Effect: "allow"})
				s.Permissions = cp
				return s
			},
			wantCode: "opencode_permissions_mismatch",
		},
		{
			name: "wrong_marker",
			hook: func(s *mockForkSession) *mockForkSession {
				s.Metadata = map[string]any{openCodeForkMarkerKey: "wrong_marker"}
				return s
			},
			wantCode: "opencode_permissions_mismatch",
		},
		{
			name:     "get_500",
			getCode:  http.StatusInternalServerError,
			wantCode: "opencode_permissions_readback_failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
			var seen int
			m.getForkHook = func(s *mockForkSession) *mockForkSession {
				seen++
				// Mutate ONLY the first GET read-back; let cleanup GET see the real marker.
				if seen == 1 && tc.hook != nil {
					return tc.hook(s)
				}
				return s
			}
			m.getForkCode = tc.getCode
			w, _ := newTestForkWaker(t, m.srv.URL, origID)
			ref := agyattach.FullHash("msg-rb-" + tc.name)[:agyattach.ShortRefLen]
			_, err := w.WakeForkedWithGuard(context.Background(), "msg-rb-"+tc.name, ref, nil)
			if got := OpenCodeWakeErrCode(err); got != tc.wantCode {
				t.Fatalf("reason=%q, want %q (err=%v)", got, tc.wantCode, err)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.prompted) != 0 {
				t.Fatalf("prompt MUST NOT be sent on read-back failure: prompted=%v", m.prompted)
			}
			if tc.getCode == 0 && len(m.deleted) != 1 {
				t.Fatalf("expected fork deleted on mismatch, deleted=%v", m.deleted)
			}
		})
	}
}

func TestOpenCodeForkUserDenyRulesAppendedLast(t *testing.T) {
	const origID = "ses_orig_deny_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.configBody = []byte(`[
		{"type":"document","path":"C:\\global.json","info":{
			"permissions":[
				{"action":"read","resource":"~/.ssh/*","effect":"deny"},
				{"action":"write","resource":"*","effect":"allow"}
			],
			"policies":[
				{"action":"mcp.use","resource":"a4sx-mesh","effect":"deny"}
			],
			"agents":{
				"build":{"permissions":[
					{"action":"a4sx-mesh_a4sx_mesh_read_message","resource":"*","effect":"deny"}
				]}
			}
		}},
		{"type":"document","path":"C:\\work\\proj\\opencode.json","info":{
			"permissions":[
				{"action":"execute","resource":"*","effect":"deny"}
			]
		}}
	]`)

	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	ref := agyattach.FullHash("msg-deny-order-1")[:agyattach.ShortRefLen]
	res, err := w.WakeForkedWithGuard(context.Background(), "msg-deny-order-1", ref, nil)
	if err != nil {
		t.Fatalf("WakeForkedWithGuard failed: %v", err)
	}
	if !res.UserDenyBlocksRead || !res.PolicyDenyPossible {
		t.Fatalf("expected UserDenyBlocksRead=true and PolicyDenyPossible=true, got %+v", res)
	}
	m.mu.Lock()
	patch := m.patched[res.ForkID]
	m.mu.Unlock()
	want := []openCodePermissionRule{
		{Action: "*", Resource: "*", Effect: "deny"},
		{Action: "execute", Resource: "*", Effect: "allow"},
		{Action: openCodeReadToolName, Resource: "*", Effect: "allow"},
		{Action: "read", Resource: "~/.ssh/*", Effect: "deny"},
		{Action: "execute", Resource: "*", Effect: "deny"},
		{Action: openCodeReadToolName, Resource: "*", Effect: "deny"},
	}
	if !equalPermissionRulesets(patch.Permissions, want) {
		t.Fatalf("got ruleset=%+v, want %+v", patch.Permissions, want)
	}
}

func TestOpenCodeForkCleanupOnlyOwnedMarkerNeverByTitle(t *testing.T) {
	const origID = "ses_orig_clean_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	// Decoy session with a4sx_fork_ title prefix — must NEVER be touched or listed.
	m.sessions["ses_decoy_user_01"] = &mockForkSession{
		ID:        "ses_decoy_user_01",
		Title:     "a4sx_fork_decoy",
		Directory: `C:\work\proj`,
	}
	// Owned orphan session recorded in ledger.
	m.sessions["ses_orphan_01"] = &mockForkSession{
		ID:         "ses_orphan_01",
		ForkOrigin: origID,
		Directory:  `C:\work\proj`,
		Metadata:   map[string]any{openCodeForkMarkerKey: "a4sx_fork_deadbeef"},
	}
	w, ledgerPath := newTestForkWaker(t, m.srv.URL, origID)
	ledger := newOpenCodeForkLedger(ledgerPath)
	_ = ledger.add(OpenCodeForkRecord{ForkID: "ses_orphan_01", MarkerID: "a4sx_fork_deadbeef", OriginID: origID})
	_ = ledger.add(OpenCodeForkRecord{ForkID: "ses_gone_404", MarkerID: "a4sx_fork_gone", OriginID: origID})

	// Explicitly refuse deleting orig_id or decoy even if passed directly.
	if err := w.deleteOwnedFork(context.Background(), origID); OpenCodeWakeErrCode(err) != "opencode_unsafe_delete_refused" {
		t.Fatalf("deleting orig_id must be refused: %v", err)
	}
	if err := w.deleteOwnedFork(context.Background(), "ses_decoy_user_01"); OpenCodeWakeErrCode(err) != "opencode_unsafe_delete_refused" {
		t.Fatalf("deleting unrecorded decoy must be refused: %v", err)
	}

	cleaned := w.SweepOrphanForks(context.Background())
	if cleaned != 2 {
		t.Fatalf("cleaned=%d, want 2", cleaned)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range m.hits {
		if h == "GET /api/session" {
			t.Fatalf("must NEVER call GET /api/session list endpoint")
		}
	}
	if _, ok := m.sessions["ses_decoy_user_01"]; !ok {
		t.Fatalf("decoy user session was deleted!")
	}
	if _, ok := m.sessions[origID]; !ok {
		t.Fatalf("orig_id was deleted!")
	}
	if _, ok := m.sessions["ses_orphan_01"]; ok {
		t.Fatalf("orphan owned fork was not deleted")
	}
	if recs, _ := ledger.list(); len(recs) != 0 {
		t.Fatalf("ledger should be empty after sweep: %+v", recs)
	}
}

func TestOpenCodeForkUnavailableFallbackEmptySession(t *testing.T) {
	const origID = "ses_orig_fb_01"
	cases := []struct {
		name              string
		omitFork          bool
		forkStatus        int
		forkBody          []byte
		wantShowNoHistory bool
	}{
		{name: "omitted_openapi", omitFork: true, wantShowNoHistory: true},
		{name: "fork_404", forkStatus: http.StatusNotFound, wantShowNoHistory: true},
		{name: "fork_405", forkStatus: http.StatusMethodNotAllowed, wantShowNoHistory: true},
		{name: "fork_501", forkStatus: http.StatusNotImplemented, wantShowNoHistory: true},
		{name: "fork_500", forkStatus: http.StatusInternalServerError, wantShowNoHistory: true},
		{name: "fork_400_other", forkStatus: http.StatusBadRequest, forkBody: []byte(`{"error":"other"}`), wantShowNoHistory: true},
		{name: "fork_400_empty_session", forkStatus: http.StatusBadRequest, forkBody: []byte(`{"error":"empty_session","message":"Cannot fork an empty session"}`), wantShowNoHistory: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
			m.omitFork = tc.omitFork
			m.forkStatus = tc.forkStatus
			m.forkBody = tc.forkBody
			m.replyText = "Fallback reply."
			w, _ := newTestForkWaker(t, m.srv.URL, origID)
			ref := agyattach.FullHash("msg-fb-" + tc.name)[:agyattach.ShortRefLen]
			res, err := w.WakeForkedWithGuard(context.Background(), "msg-fb-"+tc.name, ref, nil)
			if err != nil {
				t.Fatalf("case=%s failed: %v", tc.name, err)
			}
			if res.FallbackNoHistory != tc.wantShowNoHistory || w.NoHistoryFallback() != tc.wantShowNoHistory {
				t.Fatalf("case=%s expected FallbackNoHistory=%v, got res=%v w=%v", tc.name, tc.wantShowNoHistory, res.FallbackNoHistory, w.NoHistoryFallback())
			}
			if !strings.HasPrefix(res.ForkID, "ses_empty_") {
				t.Fatalf("case=%s expected empty session, got %q", tc.name, res.ForkID)
			}
			if OpenCodeNoHistoryFallbackText != "OpenCode answers these messages without knowing this chat." {
				t.Fatalf("fallback text mismatch: %q", OpenCodeNoHistoryFallbackText)
			}
			m.mu.Lock()
			if len(m.origHits) != 0 {
				t.Fatalf("orig_id touched: %v", m.origHits)
			}
			patch, ok := m.patched[res.ForkID]
			if !ok {
				t.Fatalf("fallback session was not PATCHed")
			}
			wantRules := buildOpenCodeWakeRuleset(nil)
			if !equalPermissionRulesets(patch.Permissions, wantRules) {
				t.Fatalf("fallback ruleset=%+v, want %+v", patch.Permissions, wantRules)
			}
			if len(m.prompted) != 1 || m.prompted[0] != res.ForkID || m.prompted[0] == origID {
				t.Fatalf("fallback must prompt ONLY fresh empty session %s, got %v", res.ForkID, m.prompted)
			}
			if len(m.deleted) != 1 || m.deleted[0] != res.ForkID {
				t.Fatalf("fallback session was not deleted: %v", m.deleted)
			}
			getIdx, promptIdx := -1, -1
			for i, h := range m.hits {
				if h == "GET /api/session/"+res.ForkID && getIdx < 0 {
					getIdx = i
				}
				if h == "POST /api/session/"+res.ForkID+"/prompt" && promptIdx < 0 {
					promptIdx = i
				}
			}
			if getIdx < 0 || promptIdx < 0 || getIdx >= promptIdx {
				t.Fatalf("GET read-back (%d) must precede POST prompt (%d); hits=%v", getIdx, promptIdx, m.hits)
			}
			m.mu.Unlock()
		})
	}
}

func TestOpenCodeForkDraftFlowAndDenyCircuitBreaker(t *testing.T) {
	const origID = "ses_orig_cb_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.readToolErr = true
	m.replyText = "I could not read the message."
	m.configBody = []byte(`[{"type":"document","info":{"permissions":[{"action":"a4sx-mesh_a4sx_mesh_read_message","resource":"*","effect":"deny"}]}}]`)

	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()
	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	f.ep.setOpenCodeWaker(w)

	// Message #1: read tool fails, inbox stays unread -> trips deny circuit-breaker, NO draft!
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "first"), "msg-cb-1", deliverOpts{}) {
		t.Fatal("Deliver 1 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()

	_, denyBlk, lastErr := f.ep.openCodeWakeCtrl.status()
	if !denyBlk || lastErr != "opencode_read_denied_by_user" {
		t.Fatalf("expected deny circuit-breaker tripped: denyBlk=%v lastErr=%q", denyBlk, lastErr)
	}
	if len(f.ep.pendingDrafts) != 0 {
		t.Fatalf("draft must NOT be created when message was NOT read: %+v", f.ep.pendingDrafts)
	}
	m.mu.Lock()
	promptCount1 := len(m.prompted)
	m.mu.Unlock()
	if promptCount1 != 1 {
		t.Fatalf("promptCount1=%d, want 1", promptCount1)
	}

	// Messages #2 and #3 with unchanged config -> skipped!
	for _, mid := range []string{"msg-cb-2", "msg-cb-3"} {
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", mid), mid, deliverOpts{}) {
			t.Fatalf("Deliver %s failed", mid)
		}
		f.ep.openCodeWakeCtrl.waitIdle()
	}
	m.mu.Lock()
	promptCount3 := len(m.prompted)
	m.mu.Unlock()
	if promptCount3 != 1 {
		t.Fatalf("expected circuit-breaker to suppress wakes #2 and #3: prompted=%d", promptCount3)
	}

	// Fix config (remove user deny), simulate real read -> circuit-breaker clears and draft delivered!
	m.mu.Lock()
	m.configBody = []byte(`[]`)
	m.readToolErr = false
	m.replyText = "Real draft answer."
	m.onPrompt = func(forkID, ref, text string) {
		_, _ = f.ep.inbox.Read(ref)
	}
	m.mu.Unlock()

	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "fourth"), "msg-cb-4", deliverOpts{}) {
		t.Fatal("Deliver 4 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()

	_, denyBlk2, _ := f.ep.openCodeWakeCtrl.status()
	if denyBlk2 {
		t.Fatalf("expected deny circuit-breaker cleared after config change and read")
	}
	f.ep.mcpMu.Lock()
	pends := f.ep.snapshotPendingDraftsLocked()
	f.ep.mcpMu.Unlock()
	if len(pends) != 4 || pends[0].text != "Real draft answer." || pends[0].program != "opencode" || pends[0].wakingMsgID != "msg-cb-4" {
		t.Fatalf("pendingDrafts=%+v, want 4 opencode drafts (msg-cb-4 plus drained msg-cb-1..3) with exact text", pends)
	}
	gotDraftIDs := map[string]bool{}
	for _, pd := range pends {
		if pd.text != "Real draft answer." || pd.program != "opencode" {
			t.Fatalf("unexpected draft entry: %+v", pd)
		}
		gotDraftIDs[pd.wakingMsgID] = true
	}
	for _, wantID := range []string{"msg-cb-1", "msg-cb-2", "msg-cb-3", "msg-cb-4"} {
		if !gotDraftIDs[wantID] {
			t.Fatalf("missing draft for %s after circuit-breaker cleared: got=%v", wantID, gotDraftIDs)
		}
	}

	// Verify /v1/status reflects no_history_fallback when fallback was used.
	m.mu.Lock()
	m.omitFork = true
	m.mu.Unlock()
	w.clearProbeCache()
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "fifth"), "msg-cb-5", deliverOpts{}) {
		t.Fatal("Deliver 5 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["opencode_no_history_fallback"] != true || st["opencode_no_history_text"] != OpenCodeNoHistoryFallbackText {
		t.Fatalf("status fallback mismatch: code=%d st=%v", code, st)
	}
}

func TestOpenCodeTriedVersionsGate(t *testing.T) {
	if len(TriedOpenCodeWakeVersions) != 1 || TriedOpenCodeWakeVersions[0] != "2.6.7" {
		t.Fatalf("TriedOpenCodeWakeVersions=%v, want [2.6.7]", TriedOpenCodeWakeVersions)
	}
	const origID = "ses_orig_ver_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.version = "2.6.8"

	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	ref := agyattach.FullHash("msg-ver-1")[:agyattach.ShortRefLen]
	_, err := w.WakeForkedWithGuard(context.Background(), "msg-ver-1", ref, nil)
	if got := OpenCodeWakeErrCode(err); got != "opencode_untried_version" {
		t.Fatalf("untried version 2.6.8: got %q, want opencode_untried_version", got)
	}
	if warn := w.UntriedVersionWarning(); warn != fmt.Sprintf(OpenCodeUntriedVersionTextFmt, "2.6.8") {
		t.Fatalf("expected verbatim warning for 2.6.8, got %q", warn)
	}

	// Exact version consent predicate allows ONLY "2.6.8", not "2.6.9".
	allowedVer := "2.6.8"
	w.SetAllowUntriedVersionFunc(func(v string) bool { return v == allowedVer })
	if _, err := w.WakeForkedWithGuard(context.Background(), "msg-ver-1", ref, nil); err != nil {
		t.Fatalf("opted-in untried version 2.6.8 failed: %v", err)
	}
	m.version = "2.6.9"
	if _, err := w.WakeForkedWithGuard(context.Background(), "msg-ver-2", agyattach.FullHash("msg-ver-2")[:agyattach.ShortRefLen], nil); OpenCodeWakeErrCode(err) != "opencode_untried_version" {
		t.Fatalf("untried version 2.6.9 must be blocked when only 2.6.8 allowed, got err=%v", err)
	}
	if w.isUntriedVersionAllowed("") || w.isUntriedVersionAllowed("unknown") {
		t.Fatal("unreadable version must never be allowed")
	}
}

func TestOpenCodeForkLedgerSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	ledgerDir := filepath.Join(dir, "opencode-forks")
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(ledgerDir, "ins_test00000001.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
	l := newOpenCodeForkLedger(linkPath)
	err := l.add(OpenCodeForkRecord{ForkID: "ses_1", MarkerID: "a4sx_fork_1", OriginID: "ses_orig"})
	if err == nil {
		t.Fatalf("expected symlink refusal")
	}
}

// MUST 1: Generic tool error (without user deny rule) leaves message unread, does NOT trip
// blockedConfigDigest, and allows the next message to wake normally.
func TestOpenCodeToolErrorDoesNotTripDenyCircuitBreaker(t *testing.T) {
	const origID = "ses_orig_toolerr_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.configBody = []byte(`[]`) // NO user deny rule
	m.readToolErr = true
	m.replyText = "Oops wrong ref."

	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()
	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	f.ep.setOpenCodeWaker(w)

	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "first"), "msg-te-1", deliverOpts{}) {
		t.Fatal("Deliver 1 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()

	_, denyBlk, lastErr := f.ep.openCodeWakeCtrl.status()
	if denyBlk {
		t.Fatalf("generic tool error must NOT trip deny circuit-breaker (lastErr=%q)", lastErr)
	}
	if lastErr != "opencode_read_tool_error" {
		t.Fatalf("lastErr=%q, want opencode_read_tool_error", lastErr)
	}
	if len(f.ep.pendingDrafts) != 0 {
		t.Fatalf("draft must NOT be created when message was NOT read: %+v", f.ep.pendingDrafts)
	}
	if _, unread, _ := f.ep.inbox.Stats(); unread != 1 {
		t.Fatalf("message 1 must remain unread, got unread=%d", unread)
	}

	// Second message with same unchanged config MUST still be woken!
	m.mu.Lock()
	m.readToolErr = false
	m.replyText = "Recovered answer."
	m.onPrompt = func(forkID, ref, text string) {
		_, _ = f.ep.inbox.Read(ref)
	}
	m.mu.Unlock()

	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "second"), "msg-te-2", deliverOpts{}) {
		t.Fatal("Deliver 2 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()

	// Prompt 1 = initial failed try for msg-te-1; prompt 2 = msg-te-2 (succeeds);
	// prompt 3 = drain retry for still-unannounced msg-te-1 (succeeds).
	m.mu.Lock()
	prompted := len(m.prompted)
	m.mu.Unlock()
	if prompted != 3 {
		t.Fatalf("second message and drained first message must both be woken after tool error; prompted=%d, want 3", prompted)
	}
	f.ep.mcpMu.Lock()
	pends := f.ep.snapshotPendingDraftsLocked()
	f.ep.mcpMu.Unlock()
	if len(pends) != 2 || pends[0].text != "Recovered answer." || pends[0].wakingMsgID != "msg-te-2" || pends[1].text != "Recovered answer." || pends[1].wakingMsgID != "msg-te-1" {
		t.Fatalf("pendingDrafts=%+v, want recovered drafts for msg-te-2 and drained msg-te-1", pends)
	}
}

// MUST 2: readCellAutoSend returns grok_allow_send ONLY for Grok, never for OpenCode or Codex.
func TestReadCellAutoSendOnlyForGrok(t *testing.T) {
	for _, tc := range []struct {
		display string
		want    bool
	}{
		{"grok", true},
		{"opencode", false},
		{"codex", false},
		{"codex-desktop", false},
	} {
		t.Run(tc.display, func(t *testing.T) {
			f := newMCPFixture(t, tc.display)
			cellsPath := filepath.Join(t.TempDir(), "cells.json")
			f.ep.cellsPath = cellsPath
			seedGrokPermCellsJSON(t, cellsPath, f.ep.iid, true, true, false)
			if got := f.ep.readCellAutoSend(); got != tc.want {
				t.Fatalf("display=%q readCellAutoSend()=%v, want %v", tc.display, got, tc.want)
			}
		})
	}
}

// MUST 4: deleteOwnedFork keeps the chat if a user message newer than the copy exists (and drops
// our ledger record) OR if the message list cannot be read (keeping both chat and ledger record).
func TestOpenCodeDeleteOwnedForkKeepsUserMessagesAndUnreadableList(t *testing.T) {
	const origID = "ses_orig_keep_01"
	const forkID = "ses_fork_keep_01"
	const marker = "a4sx_fork_keep_marker"

	newSeeded := func(t *testing.T, msgs []map[string]any) (*mockOpenCodeForkServer, *OpenCodeWaker, *openCodeForkLedger) {
		t.Helper()
		m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
		m.sessions[forkID] = &mockForkSession{
			ID:         forkID,
			ForkOrigin: origID,
			Directory:  `C:\work\proj`,
			Metadata:   map[string]any{openCodeForkMarkerKey: marker},
			Messages:   msgs,
		}
		w, lp := newTestForkWaker(t, m.srv.URL, origID)
		ledger := newOpenCodeForkLedger(lp)
		if err := ledger.add(OpenCodeForkRecord{
			ForkID:    forkID,
			MarkerID:  marker,
			OriginID:  origID,
			CreatedAt: "2020-01-01T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		return m, w, ledger
	}

	t.Run("newer_user_message_kept_and_ledger_dropped", func(t *testing.T) {
		msgs := []map[string]any{
			{"id": "msg_human_01", "type": "user", "time": map[string]any{"created": float64(2000)}},
		}
		m, w, ledger := newSeeded(t, msgs)
		err := w.deleteOwnedFork(context.Background(), forkID)
		if OpenCodeWakeErrCode(err) != "opencode_fork_kept_user_message" {
			t.Fatalf("err=%v, want opencode_fork_kept_user_message", err)
		}
		m.mu.Lock()
		_, stillExists := m.sessions[forkID]
		m.mu.Unlock()
		if !stillExists {
			t.Fatal("fork with newer user message must NOT be deleted")
		}
		if recs, _ := ledger.list(); len(recs) != 0 {
			t.Fatalf("ledger record must be dropped when user message found: %+v", recs)
		}
	})

	t.Run("older_copied_user_and_a4sx_prompt_deleted", func(t *testing.T) {
		msgs := []map[string]any{
			{"id": "msg_copied_old", "type": "user", "time": map[string]any{"created": float64(500)}},
			{"id": "msg_copied_shell", "type": "shell", "time": map[string]any{"created": float64(600)}},
			{"id": "msg_a4sx_abc123", "type": "user", "time": map[string]any{"created": float64(5000)}},
			{"id": "msg_asst_reply", "type": "assistant", "time": map[string]any{"created": float64(5100)}},
			{"id": "msg_idle_mark", "type": "idle", "time": map[string]any{"created": float64(5200)}},
		}
		m, w, ledger := newSeeded(t, msgs)
		if err := w.deleteOwnedFork(context.Background(), forkID); err != nil {
			t.Fatalf("expected delete to succeed, got %v", err)
		}
		m.mu.Lock()
		_, stillExists := m.sessions[forkID]
		queries := append([]string(nil), m.msgListQueries...)
		m.mu.Unlock()
		if stillExists {
			t.Fatal("fork with only older copied entries, msg_a4sx_ prompt, assistant reply, and idle marker should be deleted")
		}
		for _, q := range queries {
			if strings.Contains(q, "type=user") {
				t.Fatalf("deleteOwnedFork must NOT restrict message list to type=user, got query %q", q)
			}
		}
		if recs, _ := ledger.list(); len(recs) != 0 {
			t.Fatalf("ledger should be empty after delete: %+v", recs)
		}
	})

	t.Run("newer_shell_message_without_user_prompt_kept_and_ledger_dropped", func(t *testing.T) {
		msgs := []map[string]any{
			{"id": "msg_a4sx_abc123", "type": "user", "time": map[string]any{"created": float64(1500)}},
			{"id": "msg_shell_01", "type": "shell", "time": map[string]any{"created": float64(2500)}},
		}
		m, w, ledger := newSeeded(t, msgs)
		err := w.deleteOwnedFork(context.Background(), forkID)
		if OpenCodeWakeErrCode(err) != "opencode_fork_kept_user_message" {
			t.Fatalf("err=%v, want opencode_fork_kept_user_message", err)
		}
		m.mu.Lock()
		_, stillExists := m.sessions[forkID]
		queries := append([]string(nil), m.msgListQueries...)
		m.mu.Unlock()
		if !stillExists {
			t.Fatal("fork with newer shell command (no user prompt) must NOT be deleted")
		}
		for _, q := range queries {
			if strings.Contains(q, "type=user") {
				t.Fatalf("deleteOwnedFork must NOT restrict message list to type=user, got query %q", q)
			}
		}
		if recs, _ := ledger.list(); len(recs) != 0 {
			t.Fatalf("ledger record must be dropped when newer shell activity found: %+v", recs)
		}
	})

	for _, tc := range []struct {
		name string
		code int
		ct   string
		body []byte
	}{
		{"list_http_500", http.StatusInternalServerError, "application/json", []byte(`{}`)},
		{"list_html_200", http.StatusOK, "text/html", []byte(`<html>err</html>`)},
		{"list_missing_data", http.StatusOK, "application/json", []byte(`{}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, w, ledger := newSeeded(t, nil)
			m.msgListCode = tc.code
			m.msgListCT = tc.ct
			m.msgListBody = tc.body
			if err := w.deleteOwnedFork(context.Background(), forkID); OpenCodeWakeErrCode(err) != "opencode_fork_delete_failed" {
				t.Fatalf("case=%s err=%v, want opencode_fork_delete_failed", tc.name, err)
			}
			m.mu.Lock()
			_, stillExists := m.sessions[forkID]
			m.mu.Unlock()
			if !stillExists {
				t.Fatalf("case=%s unreadable message list must KEEP the chat", tc.name)
			}
			if recs, _ := ledger.list(); len(recs) != 1 {
				t.Fatalf("case=%s unreadable message list must KEEP ledger record, got %+v", tc.name, recs)
			}
		})
	}
}

// SHOULD 2: Empty session created after 400 empty_session records MadeAsEmptySession=true and
// ShowNoHistory=false, so a failed PATCH still cleans up the session safely.
func TestOpenCodeEmptySessionPatchFailStillDeletes(t *testing.T) {
	const origID = "ses_orig_emp_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.forkStatus = http.StatusBadRequest
	m.forkBody = []byte(`{"error":"empty_session","message":"Cannot fork an empty session"}`)
	m.patchStatus = http.StatusInternalServerError

	w, ledgerPath := newTestForkWaker(t, m.srv.URL, origID)
	ref := agyattach.FullHash("msg-emp-patch-1")[:agyattach.ShortRefLen]
	res, err := w.WakeForkedWithGuard(context.Background(), "msg-emp-patch-1", ref, nil)
	if OpenCodeWakeErrCode(err) != "opencode_fork_patch_failed" {
		t.Fatalf("expected opencode_fork_patch_failed, got %v", err)
	}
	if res.FallbackNoHistory {
		t.Fatal("400 empty_session must keep ShowNoHistory/FallbackNoHistory false")
	}
	m.mu.Lock()
	deleted := append([]string(nil), m.deleted...)
	m.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != res.ForkID {
		t.Fatalf("empty session created for 400 empty_session must still be deleted after failed PATCH: deleted=%v forkID=%q", deleted, res.ForkID)
	}
	if recs, _ := newOpenCodeForkLedger(ledgerPath).list(); len(recs) != 0 {
		t.Fatalf("ledger should be empty after cleanup: %+v", recs)
	}
}

// SHOULD 3: Stale other-origin ledger records are evicted oldest-first instead of wedging at 64,
// while 64 same-origin records still fail closed.
func TestOpenCodeForkLedgerEvictsStaleOtherOrigin(t *testing.T) {
	l := newOpenCodeForkLedger(filepath.Join(t.TempDir(), "opencode-forks", "ins_evict0000001.json"))
	for i := 0; i < openCodeMaxForkLedger; i++ {
		ts := fmt.Sprintf("2026-01-%02dT00:00:00Z", (i%28)+1)
		if i == 5 {
			ts = "2020-01-01T00:00:00Z" // oldest entry
		}
		if err := l.add(OpenCodeForkRecord{
			ForkID:    fmt.Sprintf("ses_old_%02d", i),
			MarkerID:  fmt.Sprintf("m_%02d", i),
			OriginID:  "ses_origin_old",
			CreatedAt: ts,
		}); err != nil {
			t.Fatalf("seed %d failed: %v", i, err)
		}
	}
	if err := l.add(OpenCodeForkRecord{
		ForkID:    "ses_new_01",
		MarkerID:  "m_new_01",
		OriginID:  "ses_origin_new",
		CreatedAt: "2026-12-25T12:00:00Z",
	}); err != nil {
		t.Fatalf("adding new-origin record must evict oldest other-origin entry, got err=%v", err)
	}
	recs, err := l.list()
	if err != nil || len(recs) != openCodeMaxForkLedger {
		t.Fatalf("len(recs)=%d err=%v, want %d", len(recs), err, openCodeMaxForkLedger)
	}
	for _, r := range recs {
		if r.ForkID == "ses_old_05" {
			t.Fatal("oldest other-origin record ses_old_05 should have been evicted")
		}
	}

	// Same-origin full ledger must still fail closed.
	l2 := newOpenCodeForkLedger(filepath.Join(t.TempDir(), "opencode-forks", "ins_evict0000002.json"))
	for i := 0; i < openCodeMaxForkLedger; i++ {
		if err := l2.add(OpenCodeForkRecord{
			ForkID:    fmt.Sprintf("ses_same_%02d", i),
			MarkerID:  fmt.Sprintf("ms_%02d", i),
			OriginID:  "ses_origin_same",
			CreatedAt: "2026-12-25T12:00:00Z",
		}); err != nil {
			t.Fatalf("seed same %d failed: %v", i, err)
		}
	}
	err = l2.add(OpenCodeForkRecord{
		ForkID:    "ses_same_overflow",
		MarkerID:  "ms_overflow",
		OriginID:  "ses_origin_same",
		CreatedAt: "2026-12-25T12:01:00Z",
	})
	if OpenCodeWakeErrCode(err) != "opencode_ledger_failed" {
		t.Fatalf("full same-origin ledger must return opencode_ledger_failed, got %v", err)
	}
}

// SHOULD 4: readAssistantDraft returns NO draft if prompt or answer lacks a created timestamp.
func TestOpenCodeReadAssistantDraftRequiresCreatedTimestamps(t *testing.T) {
	const origID = "ses_orig_ts_01"
	const forkID = "ses_fork_ts_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.sessions[forkID] = &mockForkSession{
		ID:         forkID,
		ForkOrigin: origID,
		Directory:  `C:\work\proj`,
		Messages: []map[string]any{
			{
				"id":      "msg_asst_no_time",
				"type":    "assistant",
				"content": []map[string]any{{"type": "text", "text": "Old history without time"}},
			},
			{
				"id":      "msg_asst_fresh",
				"type":    "assistant",
				"time":    map[string]any{"created": float64(2000)},
				"content": []map[string]any{{"type": "text", "text": "Fresh reply"}},
			},
		},
	}
	w, _ := newTestForkWaker(t, m.srv.URL, origID)

	// Missing prompt created timestamp -> NO draft at all.
	if draft, _, err := w.readAssistantDraft(context.Background(), forkID, 0); err != nil || draft != "" {
		t.Fatalf("promptCreated=0 must return empty draft, got draft=%q err=%v", draft, err)
	}
	// Missing assistant created timestamp -> skipped, returns only the timestamped fresh reply.
	draft, _, err := w.readAssistantDraft(context.Background(), forkID, 1500)
	if err != nil || draft != "Fresh reply" {
		t.Fatalf("got draft=%q err=%v; want %q", draft, err, "Fresh reply")
	}
}

// SHOULD 5: OpenCode wake controller resolves receiver strictly from inbox.PeerOf(msgID).
func TestOpenCodeWakeUsesInboxPeerOfNotLabel(t *testing.T) {
	const origID = "ses_orig_peer_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.replyText = "Peer-verified answer."

	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()
	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	f.ep.setOpenCodeWaker(w)

	msgID := "msg-peerof-1"
	ref := appendConsentInboxMsg(t, f.ep, msgID, "real_inbox_peer", "hello")
	m.mu.Lock()
	m.onPrompt = func(forkID, r, text string) {
		_, _ = f.ep.inbox.Read(r)
	}
	m.mu.Unlock()

	done := make(chan bool, 1)
	f.ep.openCodeWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
	if !<-done {
		t.Fatal("expected wake to succeed")
	}
	f.ep.mcpMu.Lock()
	pends := f.ep.snapshotPendingDraftsLocked()
	f.ep.mcpMu.Unlock()
	if len(pends) != 1 || pends[0].peerName != "real_inbox_peer" {
		t.Fatalf("expected peerName=real_inbox_peer from inbox.PeerOf, got %+v", pends)
	}
}

func setupOpenCodeAnnounceFixture(t *testing.T, origID string) (*mcpFixture, *mockOpenCodeForkServer, string) {
	t.Helper()
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.replyText = ""
	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()
	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	f.ep.setOpenCodeWaker(w)
	return f, m, cellsFile
}

func TestOpenCodeAnnounceM1M2M3DuringWakeAndOtherUnreadRefs(t *testing.T) {
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_orig_ann_01")

	m1, m2, m3 := "01OCANN001.L1", "01OCANN002.L1", "01OCANN003.L1"
	r1, r2, r3 := agyattach.ShortRef(m1), agyattach.ShortRef(m2), agyattach.ShortRef(m3)

	enteredR1 := make(chan struct{})
	releaseR1 := make(chan struct{})
	var mu sync.Mutex
	var promptedRefs []string

	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
		if r == r1 {
			close(enteredR1)
			<-releaseR1
		}
	}
	m.mu.Unlock()

	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "oc 1"), m1, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M1 deliver failed")
	}
	select {
	case <-enteredR1:
	case <-time.After(3 * time.Second):
		t.Fatal("M1 never entered OpenCode prompt")
	}

	// M2 and M3 arrive from bob while M1 is in-flight -> both coalesce into inbox.
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "oc 2"), m2, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M2 deliver failed")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "oc 3"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M3 deliver failed")
	}

	// GET /v1/inbox/<r1> returns other_unread_refs [r2, r3] oldest-first and does NOT mark M2/M3 announced.
	code, body, _ := f.req(t, http.MethodGet, "/v1/inbox/"+r1, f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox/%s code=%d body=%v", r1, code, body)
	}
	rawOther, ok := body["other_unread_refs"].([]any)
	if !ok || len(rawOther) != 2 || rawOther[0] != r2 || rawOther[1] != r3 {
		t.Fatalf("other_unread_refs = %v, want [%s %s]", body["other_unread_refs"], r2, r3)
	}
	for _, id := range []string{m2, m3} {
		ann, found, err := f.ep.inbox.IsAnnounced(id)
		if err != nil || !found || ann {
			t.Fatalf("listing %s in other_unread_refs must not mark it announced: ann=%v found=%v err=%v", id, ann, found, err)
		}
	}

	close(releaseR1)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		rem, _ := f.ep.inbox.UnannouncedUnread()
		if n >= 3 && len(rem) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	if len(got) != 3 || got[0] != r1 || got[1] != r2 || got[2] != r3 {
		t.Fatalf("OpenCode announced refs = %v, want [%s %s %s]", got, r1, r2, r3)
	}
	for _, id := range []string{m1, m2, m3} {
		ann, found, err := f.ep.inbox.IsAnnounced(id)
		if err != nil || !found || !ann {
			t.Fatalf("OpenCode message %s should be marked announced: ann=%v found=%v err=%v", id, ann, found, err)
		}
	}
}

func TestOpenCodeAnnounceSurvivesRestart(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_orig_rst_01")
	f.ep.stop()

	m1, m2 := "01OCRST001.L1", "01OCRST002.L1"
	r1, r2 := agyattach.ShortRef(m1), agyattach.ShortRef(m2)
	if err := f.ep.inbox.Append(MCPInboxMessage{MsgID: m1, From: "bob", To: f.p.Agent, Body: "before restart 1", Announced: agyattach.BoolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	if err := f.ep.inbox.Append(MCPInboxMessage{MsgID: m2, From: "carol", To: f.p.Agent, Body: "before restart 2", Announced: agyattach.BoolPtr(false)}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()

	ep2, err := newMCPAttachEndpoint(f.p, f.attachDir, f.inboxDir, mcpTestIID, openCodeHarnessName)
	if err != nil {
		t.Fatalf("newMCPAttachEndpoint: %v", err)
	}
	ep2.mcpMu.Lock()
	ep2.cellsPath = cellsFile
	ep2.mcpMu.Unlock()
	w2, _ := newTestForkWaker(t, m.srv.URL, "ses_orig_rst_01")
	ep2.setOpenCodeWaker(w2)
	if err := ep2.start(); err != nil {
		t.Fatalf("ep2.start: %v", err)
	}
	t.Cleanup(ep2.stop)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	if len(got) != 2 || got[0] != r1 || got[1] != r2 {
		t.Fatalf("OpenCode post-restart announced refs = %v, want [%s %s]", got, r1, r2)
	}
}

func TestOpenCodeFailedWakeNotMarkedAnnounced(t *testing.T) {
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_orig_fail_01")

	// Start with an unreachable OpenCode server so M1's wake fails pre-prompt.
	deadWaker, _ := newTestForkWaker(t, "http://127.0.0.1:1", "ses_orig_fail_01")
	f.ep.setOpenCodeWaker(deadWaker)

	m1, m2 := "01OCFAIL001.L1", "01OCFAIL002.L1"
	r1, r2 := agyattach.ShortRef(m1), agyattach.ShortRef(m2)
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "fail 1"), m1, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M1 deliver failed")
	}

	// Wait for failed wake attempt to finish.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.ep.openCodeWakeCtrl.mu.Lock()
		running := f.ep.openCodeWakeCtrl.running
		lastErr := f.ep.openCodeWakeCtrl.lastErrCode
		f.ep.openCodeWakeCtrl.mu.Unlock()
		if !running && lastErr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ann1, found1, err := f.ep.inbox.IsAnnounced(m1)
	if err != nil || !found1 || ann1 {
		t.Fatalf("M1 must NOT be marked announced after failed wake: ann=%v found=%v err=%v", ann1, found1, err)
	}

	// Restore working OpenCode server -> M2 succeeds and drains unannounced M1!
	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()
	goodWaker, _ := newTestForkWaker(t, m.srv.URL, "ses_orig_fail_01")
	f.ep.setOpenCodeWaker(goodWaker)

	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ok 2"), m2, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M2 deliver failed")
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	if len(got) != 2 || got[0] != r2 || got[1] != r1 {
		t.Fatalf("OpenCode recovery announced refs = %v, want [%s %s]", got, r2, r1)
	}
}

func TestOpenCodeSlowedBrakeAnnouncesAfterWaitEnds(t *testing.T) {
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_orig_slw_01")

	cfg := DefaultWakeBrakeConfig()
	cfg.Limit = 2
	cfg.SlowInterval = 60 * time.Millisecond
	cfg.StatePath = WakeBrakeStatePath(f.attachDir, mcpTestIID)
	b, err := NewWakeBrake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.ep.wakeBrake = b
	f.ep.setBrakeBaseConfig(cfg)

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		_, _ = f.ep.inbox.Read(r)
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()

	waitPromptCount := func(want int) []string {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(promptedRefs)
			mu.Unlock()
			if n >= want {
				mu.Lock()
				out := append([]string(nil), promptedRefs...)
				mu.Unlock()
				return out
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		out := append([]string(nil), promptedRefs...)
		mu.Unlock()
		t.Fatalf("timed out waiting for %d OpenCode prompts, got %d: %v", want, len(out), out)
		return nil
	}

	// 2 alternating exchanges reach limit=2.
	for i := 1; i <= 2; i++ {
		f.ep.wakeBrake.RecordSend("bob")
		mid := fmt.Sprintf("01OCSLW%03d.L1", i)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("msg %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
		waitPromptCount(i)
		f.ep.openCodeWakeCtrl.waitIdle()
	}

	// 3rd and 4th messages from bob arrive while slowed -> delayed, then announced in order after wait ends.
	m3, m4 := "01OCSLW003.L1", "01OCSLW004.L1"
	r3, r4 := agyattach.ShortRef(m3), agyattach.ShortRef(m4)
	f.ep.wakeBrake.RecordSend("bob")
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 3"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m3 deliver failed")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 4"), m4, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m4 deliver failed")
	}

	got := waitPromptCount(4)
	if got[2] != r3 || got[3] != r4 {
		t.Fatalf("OpenCode slowed announcements = %v, want [%s %s]", got[2:], r3, r4)
	}
}

// Blocker #1 test (OpenCode / mcpAttachEndpoint): write error on MarkAnnounced = exactly 1 wake!
func TestOpenCodeMarkAnnouncedWriteErrorSingleWake(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("chmod read-only test requires non-root")
	}
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_orig_ro_01")

	m1 := "01OCRO0001.L1"
	r1 := agyattach.ShortRef(m1)
	inboxPath := f.ep.inbox.Path()
	inboxDir := filepath.Dir(inboxPath)
	t.Cleanup(func() {
		_ = os.Chmod(inboxDir, 0o700)
		_ = os.Chmod(inboxPath, 0o600)
	})

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
		if r == r1 {
			_ = os.Chmod(inboxPath, 0o400)
			_ = os.Chmod(inboxDir, 0o500)
		}
	}
	m.mu.Unlock()

	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ro oc"), m1, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M1 deliver failed")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	if len(got) != 1 || got[0] != r1 {
		t.Fatalf("expected exactly 1 OpenCode wake on MarkAnnounced write error, got %d: %v", len(got), got)
	}
}

// Blocker #3 test (OpenCode): old inbox (missing "announced" field) with 24 unread = exactly 1 bulk wake!
func TestOpenCodeLegacyInboxMissingAnnouncedSingleBulkWake(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_orig_leg_01")
	f.ep.stop()

	var mids []string
	for i := 1; i <= 24; i++ {
		sender := "bob"
		if i%2 == 0 {
			sender = "carol"
		}
		mid := fmt.Sprintf("01OCLEG%03d.L1", i)
		mids = append(mids, mid)
		if err := f.ep.inbox.Append(MCPInboxMessage{
			MsgID: mid, From: sender, To: f.p.Agent, Body: fmt.Sprintf("legacy oc %d", i),
			Announced: nil,
		}); err != nil {
			t.Fatalf("seed legacy %d: %v", i, err)
		}
	}

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()

	ep2, err := newMCPAttachEndpoint(f.p, f.attachDir, f.inboxDir, mcpTestIID, openCodeHarnessName)
	if err != nil {
		t.Fatalf("newMCPAttachEndpoint: %v", err)
	}
	ep2.mcpMu.Lock()
	ep2.cellsPath = cellsFile
	ep2.mcpMu.Unlock()
	w2, _ := newTestForkWaker(t, m.srv.URL, "ses_orig_leg_01")
	ep2.setOpenCodeWaker(w2)
	if err := ep2.start(); err != nil {
		t.Fatalf("ep2.start: %v", err)
	}
	t.Cleanup(ep2.stop)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	wantOldest := agyattach.ShortRef(mids[0])
	if len(got) != 1 || got[0] != wantOldest {
		t.Fatalf("legacy 24 OpenCode unread messages must produce exactly 1 wake (%s), got %d: %v", wantOldest, len(got), got)
	}
	rem, err := ep2.inbox.UnannouncedUnread()
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 unannounced unread after OpenCode bulk wake, got %d (err=%v)", len(rem), err)
	}
}

// Blocker #3 test (wake off -> store many messages -> wake on = exactly 1 bulk wake)!
func TestOpenCodeWakeOffThenOnSingleBulkWake(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_orig_offon_01")

	// Switch wake OFF for this cell.
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake_off":["`+mcpTestIID+`"]}`)

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()

	// Deliver 20 messages across 2 senders while wake is OFF -> 0 wakes, stored with Announced == nil.
	var mids []string
	for i := 1; i <= 20; i++ {
		sender := "bob"
		if i%2 == 0 {
			sender = "carol"
		}
		mid := fmt.Sprintf("01OCOFF%03d.L1", i)
		mids = append(mids, mid)
		if !f.p.Deliver(sender+" (in Team)", "", "direct", agyWakeRelayText(sender, fmt.Sprintf("while off %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d while wake off failed", i)
		}
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	if len(promptedRefs) != 0 {
		t.Fatalf("expected 0 wakes while wake off, got %v", promptedRefs)
	}
	mu.Unlock()

	// Turn wake ON and poll /v1/status -> triggers EXACTLY 1 bulk wake naming the oldest!
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	code, _, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status code=%d", code)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	wantOldest := agyattach.ShortRef(mids[0])
	if len(got) != 1 || got[0] != wantOldest {
		t.Fatalf("wake off->on with 20 stored messages must produce exactly 1 wake (%s), got %d: %v", wantOldest, len(got), got)
	}
	rem, err := f.ep.inbox.UnannouncedUnread()
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 unannounced unread after wake off->on bulk wake, got %d (err=%v)", len(rem), err)
	}
}

// r3 cap test (OpenCode / mcpAttachEndpoint): 16 messages where every wake fails = at most 32 started wakes!
func TestOpenCodeSixteenFailingMessagesAtMost32Wakes(t *testing.T) {
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_orig_cap16_01")

	var mu sync.Mutex
	totalPrompts := 0
	perRef := map[string]int{}
	// Make every wake fail after prompt is sent (wait returns 500 -> started wake fails, never marked announced).
	m.mu.Lock()
	m.waitStatus = 500
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		totalPrompts++
		perRef[r]++
		mu.Unlock()
	}
	m.mu.Unlock()

	for i := 1; i <= 16; i++ {
		mid := fmt.Sprintf("01OCCAP%03d.L1", i)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("fail oc %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
		f.ep.openCodeWakeCtrl.waitIdle()
	}
	// Let any trailing drain settle.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.ep.openCodeWakeCtrl.waitIdle()
		time.Sleep(20 * time.Millisecond)
		f.ep.openCodeWakeCtrl.mu.Lock()
		running := f.ep.openCodeWakeCtrl.running
		f.ep.openCodeWakeCtrl.mu.Unlock()
		if !running {
			break
		}
	}
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	gotTotal := totalPrompts
	maxPerRef := 0
	for _, n := range perRef {
		if n > maxPerRef {
			maxPerRef = n
		}
	}
	mu.Unlock()
	if gotTotal > 32 {
		t.Fatalf("16 failing OpenCode messages fired %d wakes, want <= 32", gotTotal)
	}
	if maxPerRef > maxWakeTriesPerMsg {
		t.Fatalf("max OpenCode wakes per msg_id = %d, want <= %d", maxPerRef, maxWakeTriesPerMsg)
	}
}
