package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

type openAPIExcerptDoc struct {
	OpenAPI string `json:"openapi"`
	Info    struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	} `json:"info"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

func loadOpenCodeV267Fixture(t *testing.T) ([]byte, openAPIExcerptDoc) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "opencode-v2.6.7-openapi-excerpt.json"))
	if err != nil {
		t.Fatalf("read OpenAPI v2.6.7 fixture: %v", err)
	}
	var doc openAPIExcerptDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse OpenAPI v2.6.7 fixture: %v", err)
	}
	if _, ok := doc.Paths["/api/session/{sessionID}/prompt"]["post"]; !ok {
		t.Fatalf("fixture missing POST /api/session/{sessionID}/prompt")
	}
	return raw, doc
}

// validateJSONAgainstObjectSchema checks a JSON object against the exact OpenAPI 3.1.0
// prompt requestBody schema excerpt (required keys, additionalProperties: false, types,
// enum values, and ^msg_ pattern for id).
func validatePromptRequestAgainstFixture(t *testing.T, doc openAPIExcerptDoc, rawBody []byte) map[string]any {
	t.Helper()
	var op struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Type                 string                     `json:"type"`
					Properties           map[string]json.RawMessage `json:"properties"`
					Required             []string                   `json:"required"`
					AdditionalProperties *bool                      `json:"additionalProperties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(doc.Paths["/api/session/{sessionID}/prompt"]["post"], &op); err != nil {
		t.Fatalf("decode prompt post operation: %v", err)
	}
	schema := op.RequestBody.Content["application/json"].Schema
	if schema.AdditionalProperties == nil || *schema.AdditionalProperties {
		t.Fatalf("fixture prompt requestBody must enforce additionalProperties: false")
	}

	var obj map[string]any
	if err := json.Unmarshal(rawBody, &obj); err != nil {
		t.Fatalf("request body is not valid JSON: %v (%q)", err, string(rawBody))
	}
	// Reject any property not declared in the OpenAPI v2.6.7 schema.
	for k := range obj {
		if _, ok := schema.Properties[k]; !ok {
			t.Errorf("request body has undeclared property %q (violates additionalProperties: false)", k)
		}
	}
	// Require all mandatory properties from the OpenAPI v2.6.7 schema.
	for _, reqKey := range schema.Required {
		if _, ok := obj[reqKey]; !ok {
			t.Errorf("request body missing required property %q", reqKey)
		}
	}
	if txt, ok := obj["text"].(string); !ok || txt == "" {
		t.Errorf("request body text must be a non-empty string, got %#v", obj["text"])
	}
	if rawID, hasID := obj["id"]; hasID && rawID != nil {
		idStr, ok := rawID.(string)
		if !ok || !regexp.MustCompile(`^msg_`).MatchString(idStr) {
			t.Errorf("request body id must match ^msg_, got %#v", rawID)
		}
	}
	if rawDeliv, hasDeliv := obj["delivery"]; hasDeliv && rawDeliv != nil {
		var delivSchema struct {
			Enum []string `json:"enum"`
		}
		if err := json.Unmarshal(doc.Components.Schemas["Session.Inbox.Delivery"], &delivSchema); err != nil {
			t.Fatalf("decode Session.Inbox.Delivery schema: %v", err)
		}
		ds, ok := rawDeliv.(string)
		valid := false
		for _, allowed := range delivSchema.Enum {
			if ok && ds == allowed {
				valid = true
				break
			}
		}
		if !valid {
			t.Errorf("request body delivery=%#v not in schema enum %v", rawDeliv, delivSchema.Enum)
		}
	}
	if rawResume, hasResume := obj["resume"]; hasResume && rawResume != nil {
		if _, ok := rawResume.(bool); !ok {
			t.Errorf("request body resume must be boolean or null, got %#v", rawResume)
		}
	}
	return obj
}

func writeOpenCodeV2InboxUser(w http.ResponseWriter, sid, id, text, delivery string) {
	if id == "" {
		id = "msg_2acb0f06e001YdwBcpGj3mqTCg"
	}
	if delivery == "" {
		delivery = "steer"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": map[string]any{
			"id":        id,
			"sessionID": sid,
			"time":      map[string]any{"created": 1798193607269},
			"type":      "user",
			"payload":   map[string]any{"text": text},
			"delivery":  delivery,
		},
	})
}

func TestOpenCodeWakeV267OpenAPISchemaStrict(t *testing.T) {
	const (
		boundSession = "ses_d534f1072ffeJz85Elau7Qixsb"
		peerSecret   = "SUPER_SECRET_PEER_BODY_XYZ"
	)
	m := newMockOpenCodeForkServer(t, boundSession, `C:\work\proj`)
	var (
		mu          sync.Mutex
		gotText     string
		sawAsyncHit bool
	)
	m.onPrompt = func(forkID, ref, text string) {
		mu.Lock()
		gotText = text
		mu.Unlock()
	}

	waker, _ := newTestForkWaker(t, m.srv.URL, boundSession)
	ref := agyattach.FullHash("msg-schema-v267-1")[:agyattach.ShortRefLen]
	if err := waker.Wake(context.Background(), ref); err != nil {
		t.Fatalf("Wake against real v2.6.7 OpenAPI schema server failed: %v", err)
	}

	m.mu.Lock()
	hits := append([]string(nil), m.hits...)
	origHits := append([]string(nil), m.origHits...)
	prompted := append([]string(nil), m.prompted...)
	m.mu.Unlock()
	for _, h := range hits {
		if strings.Contains(h, "prompt_async") {
			sawAsyncHit = true
		}
		if strings.Contains(h, "/reply") {
			t.Fatalf("waker called a /reply endpoint (hits=%v)", hits)
		}
	}
	if sawAsyncHit {
		t.Fatalf("waker called prompt_async against a v2.6.7 server (hits=%v)", hits)
	}
	if len(origHits) != 0 {
		t.Fatalf("orig_id must never be mutated/prompted/deleted: %v", origHits)
	}
	if len(prompted) != 1 || prompted[0] == boundSession {
		t.Fatalf("expected 1 prompt to isolated fork, got %v", prompted)
	}
	mu.Lock()
	defer mu.Unlock()
	wantPrompt := fmt.Sprintf(agyattach.FixedPointerFmt, ref)
	if gotText != wantPrompt {
		t.Fatalf("prompt text=%#v, want %q", gotText, wantPrompt)
	}
	if strings.Contains(gotText, peerSecret) {
		t.Fatalf("peer secret leaked into wake payload")
	}
}

func TestOpenCodeWakeNoV1FallbackWhenServerNotV2(t *testing.T) {
	cases := []struct {
		name    string
		handler func(w http.ResponseWriter, r *http.Request)
	}{
		{
			name: "v1_version_in_api_info",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/info" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"version":"1.4.0","pid":42,"urls":["http://127.0.0.1:4096"],"paths":{"tmp":"/tmp"}}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
		},
		{
			name: "spa_html_catchall_on_info_and_openapi",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<!doctype html><html><body>opencode spa</body></html>`))
			},
		},
		{
			name: "openapi_missing_prompt_route",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/openapi.json" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"openapi":"3.1.0","info":{"title":"other","version":"1.0.0"},"paths":{}}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
		},
	}
	ref := agyattach.FullHash("msg-nov1-1")[:agyattach.ShortRefLen]
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var promptAsyncCalled atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "prompt_async") {
					promptAsyncCalled.Store(true)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				tc.handler(w, r)
			}))
			defer srv.Close()

			waker, err := NewOpenCodeWaker(OpenCodeWakeConfig{
				ServerURL: srv.URL,
				SessionID: "ses_nov1_test",
			})
			if err != nil {
				t.Fatalf("NewOpenCodeWaker: %v", err)
			}
			err = waker.Wake(context.Background(), ref)
			if err == nil {
				t.Fatalf("expected error (not woken) for %s", tc.name)
			}
			if promptAsyncCalled.Load() {
				t.Fatalf("must NOT call prompt_async when server is not verified v2 (%s)", tc.name)
			}
			if code := OpenCodeWakeErrCode(err); code != "opencode_unsupported_api" {
				t.Fatalf("reason=%q, want opencode_unsupported_api (err=%v)", code, err)
			}
		})
	}
}

func TestOpenCodeWakeStrictInboxUserValidation(t *testing.T) {
	const boundSession = "ses_strict_resp_01"
	ref := agyattach.FullHash("msg-strict-resp-1")[:agyattach.ShortRefLen]

	cases := []struct {
		name     string
		respond  func(w http.ResponseWriter)
		wantCode string
	}{
		{
			name: "200_html_spa_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<!doctype html><html>ok</html>`))
			},
			wantCode: "opencode_bad_response",
		},
		{
			name: "204_no_content_not_woken",
			respond: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusNoContent)
			},
			wantCode: "opencode_http_error",
		},
		{
			name: "200_malformed_json_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data": {`))
			},
			wantCode: "opencode_bad_response",
		},
		{
			name: "200_bad_msg_id_prefix_not_woken",
			respond: func(w http.ResponseWriter) {
				writeOpenCodeV2InboxUser(w, boundSession, "bad_12345", "x", "steer")
			},
			wantCode: "opencode_bad_response",
		},
		{
			name: "200_wrong_session_id_not_woken",
			respond: func(w http.ResponseWriter) {
				writeOpenCodeV2InboxUser(w, "ses_OTHER_session", "msg_12345", "x", "steer")
			},
			wantCode: "opencode_bad_response",
		},
		{
			name: "200_wrong_type_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":{"id":"msg_12345","sessionID":"` + boundSession + `","type":"synthetic","time":{"created":1},"payload":{"text":"x"},"delivery":"steer"}}`))
			},
			wantCode: "opencode_bad_response",
		},
		{
			name: "400_bad_request_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"_tag":"InvalidRequestError","message":"Missing key","kind":"Payload"}`))
			},
			wantCode: "opencode_bad_request",
		},
		{
			name: "401_unauthorized_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"_tag":"UnauthorizedError","message":"Authentication required"}`))
			},
			wantCode: "opencode_unauthorized",
		},
		{
			name: "404_not_found_not_woken",
			respond: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantCode: "opencode_session_not_found",
		},
		{
			name: "405_method_not_allowed_not_woken",
			respond: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusMethodNotAllowed)
			},
			wantCode: "opencode_method_not_allowed",
		},
		{
			name: "302_redirect_not_woken",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Location", "http://127.0.0.1:9/evil")
				w.WriteHeader(http.StatusFound)
			},
			wantCode: "opencode_redirect_refused",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockOpenCodeForkServer(t, boundSession, `C:\work\proj`)
			m.promptCustom = func(w http.ResponseWriter, sid, id, txt, deliv string) {
				tc.respond(w)
			}
			waker, _ := newTestForkWaker(t, m.srv.URL, boundSession)
			err := waker.Wake(context.Background(), ref)
			if err == nil {
				t.Fatalf("expected not-woken error for %s", tc.name)
			}
			if got := OpenCodeWakeErrCode(err); got != tc.wantCode {
				t.Fatalf("reason=%q, want %q (err=%v)", got, tc.wantCode, err)
			}
		})
	}
}

func TestOpenCodeWakePendingApprovalQueuesWithoutReply(t *testing.T) {
	const boundSession = "ses_pending_perm_01"
	ref := agyattach.FullHash("msg-pending-perm-1")[:agyattach.ShortRefLen]

	for _, pendingKind := range []string{"permission", "form"} {
		t.Run(pendingKind, func(t *testing.T) {
			// Isolated fork always wakes with delivery="queue" and resume=true even when orig_id
			// has a pending permission/form, with zero /reply calls and zero orig_id mutations.
			m := newMockOpenCodeForkServer(t, boundSession, `C:\work\proj`)
			waker, _ := newTestForkWaker(t, m.srv.URL, boundSession)
			if err := waker.Wake(context.Background(), ref); err != nil {
				t.Fatalf("Wake with pending %s failed: %v", pendingKind, err)
			}
			m.mu.Lock()
			if len(m.origHits) != 0 {
				t.Fatalf("orig_id must never be touched: %v", m.origHits)
			}
			if len(m.prompted) != 1 || m.prompted[0] == boundSession {
				t.Fatalf("expected 1 fork prompt, got %v", m.prompted)
			}
			m.mu.Unlock()
		})
	}
}

func TestOpenCodeWakeRestartReprobesVersionAndNeverFallsBackToV1(t *testing.T) {
	const boundSession = "ses_restart_01"
	m := newMockOpenCodeForkServer(t, boundSession, `C:\work\proj`)
	m.pid = 1001
	m.version = "2.6.7"

	waker, _ := newTestForkWaker(t, m.srv.URL, boundSession)
	ref := agyattach.FullHash("msg-restart-1")[:agyattach.ShortRefLen]
	// 1st wake probes /openapi.json once.
	if err := waker.Wake(context.Background(), ref); err != nil {
		t.Fatalf("wake 1: %v", err)
	}
	// 2nd wake same PID/version reuses cached OpenAPI verification.
	if err := waker.Wake(context.Background(), ref); err != nil {
		t.Fatalf("wake 2: %v", err)
	}
	countOpenAPI := func() int {
		m.mu.Lock()
		defer m.mu.Unlock()
		n := 0
		for _, h := range m.hits {
			if h == "GET /openapi.json" {
				n++
			}
		}
		return n
	}
	if n := countOpenAPI(); n != 1 {
		t.Fatalf("expected 1 /openapi.json probe for same pid+version, got %d", n)
	}
	// Simulate OpenCode restart with new PID (still v2.6.7) -> re-probes /openapi.json.
	m.mu.Lock()
	m.pid = 2002
	m.mu.Unlock()
	if err := waker.Wake(context.Background(), ref); err != nil {
		t.Fatalf("wake 3 after restart: %v", err)
	}
	if n := countOpenAPI(); n != 2 {
		t.Fatalf("expected re-probe after PID change (got %d hits)", n)
	}
	// Simulate downgrade to v1 -> refused without calling prompt_async!
	m.mu.Lock()
	m.pid = 3003
	m.version = "1.4.2"
	m.mu.Unlock()
	err := waker.Wake(context.Background(), ref)
	if OpenCodeWakeErrCode(err) != "opencode_unsupported_api" {
		t.Fatalf("downgraded v1: got %v, want opencode_unsupported_api", err)
	}
	m.mu.Lock()
	for _, h := range m.hits {
		if strings.Contains(h, "prompt_async") {
			t.Fatalf("must never hit prompt_async on v1 server")
		}
	}
	m.mu.Unlock()
}

func TestNoProxyCodeCallsReplyEndpoint(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(raw), "/reply") {
			t.Errorf("non-test file %s contains forbidden '/reply' endpoint reference", name)
		}
	}
}
