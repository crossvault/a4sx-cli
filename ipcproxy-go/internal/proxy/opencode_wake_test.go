package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

func openCodeRelayMsg(from, body string) string {
	return harness.RelayFirst + from + ":\n" + body + "\n" + harness.RelayLast
}

func TestOpenCodeWakeSwitchOffUnchanged(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	// Explicit OFF ("0", "false", "off") must not create a waker even when server URL and session ID are set.
	for _, flag := range []string{"0", "false", "FALSE", "off", "OFF"} {
		env := []string{
			OpenCodeAutoWakeEnv + "=" + flag,
			OpenCodeServerURLEnv + "=" + srv.URL,
			OpenCodeSessionIDEnv + "=ses_bound_01",
			OpenCodeServerPassEnv + "=super-secret-pass",
		}
		w, reason, err := OpenCodeWakerFromEnv(env, "opencode")
		if w != nil || reason != "" || err != nil {
			t.Fatalf("flag=%q: want (nil, \"\", nil), got (%v, %q, %v)", flag, w, reason, err)
		}
	}

	// Default ON: unset A4SX_AUTO_WAKE_OPENCODE creates a waker when server URL and session ID are configured.
	envDefault := []string{
		OpenCodeServerURLEnv + "=" + srv.URL,
		OpenCodeSessionIDEnv + "=ses_bound_01",
	}
	if w, reason, err := OpenCodeWakerFromEnv(envDefault, "opencode"); w == nil || reason != "" || err != nil {
		t.Fatalf("default ON (unset): want non-nil waker, got (%v, %q, %v)", w, reason, err)
	}

	// Non-opencode harness with switch ON must also remain unchanged.
	envOn := []string{
		OpenCodeAutoWakeEnv + "=1",
		OpenCodeServerURLEnv + "=" + srv.URL,
		OpenCodeSessionIDEnv + "=ses_bound_01",
	}
	if w, reason, err := OpenCodeWakerFromEnv(envOn, "claude-desktop"); w != nil || reason != "" || err != nil {
		t.Fatalf("non-opencode harness: want (nil, \"\", nil), got (%v, %q, %v)", w, reason, err)
	}

	// Deliver through mcp-attach fixture with switch OFF: inbox only, 0 HTTP calls, pull_only=true.
	f := newMCPFixture(t, "opencode")
	if !f.p.isPullOnly() {
		t.Fatalf("expected isPullOnly()=true when switch is OFF")
	}
	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "hello while off"), "msg-oc-off-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false")
	}
	if h := hits.Load(); h != 0 {
		t.Fatalf("expected 0 OpenCode HTTP calls when switch is OFF, got %d", h)
	}
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["delivery_mode"] != "pull" {
		t.Fatalf("status=%d delivery_mode=%v, want 200/pull", code, st["delivery_mode"])
	}
}

func TestOpenCodeWakeSwitchOnWakesBoundSessionAndDeliversReply(t *testing.T) {
	const (
		boundSession = "ses_bound_opencode_42"
		wantUser     = "ocuser"
		wantPass     = "oc-secret-token-999"
		msgID        = "msg-oc-wake-1"
		peerBody     = "ping from remote peer; secret marker UNTRUSTED_BODY_MARKER"
	)

	var (
		mu          sync.Mutex
		gotBodyText string
		replyAcked  bool
		replyBody   string
	)
	wokeDone := make(chan struct{}, 1)

	f := newMCPFixture(t, "opencode")

	m := newMockOpenCodeForkServer(t, boundSession, `C:\work\proj`)
	m.authUser = wantUser
	m.authPass = wantPass
	m.replyText = "fork reply text"
	m.onPrompt = func(forkID, ref, text string) {
		mu.Lock()
		gotBodyText = text
		mu.Unlock()
		// Autonomous session wake: extract ref from pointer prompt, read & ack from proxy inbox.
		wantRef := agyattach.FullHash(msgID)[:agyattach.ShortRefLen]
		if strings.Contains(text, wantRef) {
			go func() {
				code, msgObj, _ := f.req(t, http.MethodGet, "/v1/inbox/"+wantRef, f.ep.token, "", nil)
				if code == 200 {
					ackCode, _, _ := f.req(t, http.MethodPost, "/v1/inbox/"+wantRef+"/ack", f.ep.token, "", nil)
					mu.Lock()
					replyBody, _ = msgObj["body"].(string)
					replyAcked = (ackCode == 200)
					mu.Unlock()
				}
				select {
				case wokeDone <- struct{}{}:
				default:
				}
			}()
		}
	}

	env := []string{
		OpenCodeAutoWakeEnv + "=1",
		OpenCodeServerURLEnv + "=" + m.srv.URL,
		OpenCodeSessionIDEnv + "=" + boundSession,
		OpenCodeServerUserEnv + "=" + wantUser,
		OpenCodeServerPassEnv + "=" + wantPass,
	}
	waker, reason, err := OpenCodeWakerFromEnv(env, "opencode")
	if err != nil || waker == nil {
		t.Fatalf("OpenCodeWakerFromEnv failed: waker=%v reason=%q err=%v", waker, reason, err)
	}
	f.ep.setOpenCodeWaker(waker)
	optInTestCellAutoWake(t, f.ep)

	if f.p.isPullOnly() {
		t.Fatalf("expected isPullOnly()=false when OpenCode waker is active")
	}

	// Status reports push + auto_wake=true and NEVER leaks the password.
	code, st, rawStatus := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["delivery_mode"] != "push" || st["auto_wake"] != true {
		t.Fatalf("status=%d body=%s", code, rawStatus)
	}
	if strings.Contains(rawStatus, wantPass) {
		t.Fatalf("status leaked OPENCODE_SERVER_PASSWORD")
	}

	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", peerBody), msgID, deliverOpts{info: info}) {
		t.Fatalf("Deliver returned false")
	}
	if info.PullOnly {
		t.Fatalf("expected info.PullOnly=false on successful OpenCode wake")
	}

	select {
	case <-wokeDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for woken session to read & ack inbox")
	}
	f.ep.openCodeWakeCtrl.waitIdle()

	m.mu.Lock()
	wakeCount := len(m.prompted)
	origHits := append([]string(nil), m.origHits...)
	deletedCount := len(m.deleted)
	m.mu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	if wakeCount != 1 {
		t.Fatalf("wakeCount=%d, want 1", wakeCount)
	}
	if len(origHits) != 0 {
		t.Fatalf("orig_id must never be mutated/prompted/deleted: %v", origHits)
	}
	if deletedCount != 1 {
		t.Fatalf("expected fork deleted after run, deletedCount=%d", deletedCount)
	}
	wantRef := agyattach.FullHash(msgID)[:agyattach.ShortRefLen]
	wantPrompt := fmt.Sprintf(agyattach.FixedPointerFmt, wantRef)
	if gotBodyText != wantPrompt {
		t.Fatalf("wake prompt=%q, want %q", gotBodyText, wantPrompt)
	}
	if strings.Contains(gotBodyText, "UNTRUSTED_BODY_MARKER") {
		t.Fatalf("untrusted peer body leaked into wake HTTP request")
	}
	if !replyAcked || !strings.Contains(replyBody, "UNTRUSTED_BODY_MARKER") {
		t.Fatalf("woken session did not read/ack peer message: acked=%v body=%q", replyAcked, replyBody)
	}
}

func TestOpenCodeWakeStrictSessionAndLoopbackValidation(t *testing.T) {
	badSessions := []string{
		"",
		"   ",
		"-leading-dash",
		"../other",
		"ses_1/other",
		"ses_1?x=1",
		"ses_1#frag",
		"ses with spaces",
		strings.Repeat("a", 129),
	}
	for _, sid := range badSessions {
		w, reason, err := OpenCodeWakerFromEnv([]string{
			OpenCodeAutoWakeEnv + "=1",
			OpenCodeServerURLEnv + "=http://127.0.0.1:4096",
			OpenCodeSessionIDEnv + "=" + sid,
		}, "opencode")
		if w != nil || err == nil || reason == "" {
			t.Fatalf("bad session %q: expected rejection, got w=%v reason=%q err=%v", sid, w, reason, err)
		}
	}

	badURLs := []string{
		"http://192.168.1.50:4096",
		"http://10.0.0.1:4096",
		"http://evil.example:4096",
		"http://0.0.0.0:4096",
		"http://[::]:4096",
		"file:///etc/passwd",
		"ftp://127.0.0.1:4096",
		"http://user:secretpass@127.0.0.1:4096",
		"http://127.0.0.1:4096/extra/path",
		"http://127.0.0.1:4096?foo=bar",
		"http://127.0.0.1:4096#frag",
	}
	for _, u := range badURLs {
		w, reason, err := OpenCodeWakerFromEnv([]string{
			OpenCodeAutoWakeEnv + "=1",
			OpenCodeServerURLEnv + "=" + u,
			OpenCodeSessionIDEnv + "=ses_valid_1",
		}, "opencode")
		if w != nil || err == nil || reason == "" {
			t.Fatalf("bad url %q: expected rejection, got w=%v reason=%q err=%v", u, w, reason, err)
		}
		if strings.Contains(err.Error(), "secretpass") {
			t.Fatalf("error leaked credentials: %v", err)
		}
	}

	// Valid loopback variants accepted.
	for _, u := range []string{"http://127.0.0.1:4096", "http://127.0.0.1:4096/", "http://localhost:4096", "http://[::1]:4096"} {
		w, _, err := OpenCodeWakerFromEnv([]string{
			OpenCodeAutoWakeEnv + "=1",
			OpenCodeServerURLEnv + "=" + u,
			OpenCodeSessionIDEnv + "=ses_valid_1",
		}, "opencode")
		if err != nil || w == nil {
			t.Fatalf("valid loopback url %q rejected: %v", u, err)
		}
	}

	// Redirect must be refused (never follow redirects with Basic Auth).
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	w, err := NewOpenCodeWaker(OpenCodeWakeConfig{
		ServerURL: redirectSrv.URL,
		SessionID: "ses_valid_1",
		Password:  "never-leak-this-pass",
	})
	if err != nil {
		t.Fatalf("NewOpenCodeWaker: %v", err)
	}
	ref := agyattach.FullHash("msg-redir-1")[:agyattach.ShortRefLen]
	err = w.Wake(context.Background(), ref)
	if err == nil {
		t.Fatalf("expected error on HTTP redirect")
	}
	if OpenCodeWakeErrCode(err) != "opencode_redirect_refused" {
		t.Fatalf("err code=%q, want opencode_redirect_refused (err=%v)", OpenCodeWakeErrCode(err), err)
	}
	if strings.Contains(err.Error(), "never-leak-this-pass") {
		t.Fatalf("error leaked password: %v", err)
	}
}

func TestOpenCodeWakeUnreachableAndErrorCleanFallback(t *testing.T) {
	// Capture proxy events to a temp log file to verify structured failure codes and zero secret leakage.
	logPath := filepath.Join(t.TempDir(), "proxy.log")
	logFh, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFh.Close() })
	readEvents := func() string {
		raw, _ := os.ReadFile(logPath)
		return string(raw)
	}
	resetEvents := func() {
		_ = logFh.Truncate(0)
		_, _ = logFh.Seek(0, 0)
	}
	const secretPass = "fallback-secret-password-777"

	// 1. Unreachable server (start fixture listener first so it cannot reuse the closed ephemeral port).
	f := newMCPFixture(t, "opencode")
	f.p.logFh = logFh
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()
	w, err := NewOpenCodeWaker(OpenCodeWakeConfig{
		ServerURL: deadURL,
		SessionID: "ses_dead_1",
		Password:  secretPass,
		Timeout:   1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewOpenCodeWaker: %v", err)
	}
	f.ep.setOpenCodeWaker(w)
	optInTestCellAutoWake(t, f.ep)

	info := &deliverInfo{}
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "still in inbox"), "msg-oc-dead-1", deliverOpts{info: info}) {
		t.Fatalf("Deliver must return true on wake fallback")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	// Message must still be persisted in durable inbox and readable!
	ref := agyattach.FullHash("msg-oc-dead-1")[:agyattach.ShortRefLen]
	code, msgObj, _ := f.req(t, http.MethodGet, "/v1/inbox/"+ref, f.ep.token, "", nil)
	if code != 200 || !strings.Contains(fmt.Sprint(msgObj["body"]), "still in inbox") {
		t.Fatalf("expected message persisted in inbox on fallback: code=%d obj=%v", code, msgObj)
	}
	if !strings.Contains(readEvents(), `"opencode_wake_failed"`) || !strings.Contains(readEvents(), `"opencode_unreachable"`) {
		t.Fatalf("expected opencode_wake_failed/opencode_unreachable event, got: %s", readEvents())
	}
	if strings.Contains(readEvents(), secretPass) {
		t.Fatalf("event log leaked OPENCODE_SERVER_PASSWORD!")
	}

	// 2. HTTP 401 Unauthorized, 404 Session Not Found, and 500 Server Error also fall back cleanly.
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusUnauthorized, "opencode_unauthorized"},
		{http.StatusNotFound, "opencode_session_not_found"},
		{http.StatusInternalServerError, "opencode_http_error"},
	} {
		origID := "ses_err_1"
		if tc.status == http.StatusNotFound {
			origID = "ses_missing_orig"
		}
		m := newMockOpenCodeForkServer(t, "ses_err_1", `C:\work\proj`)
		if tc.status == http.StatusUnauthorized {
			m.authUser = DefaultOpenCodeUsername
			m.authPass = "different-pass"
		}
		if tc.status == http.StatusInternalServerError {
			m.promptCustom = func(w http.ResponseWriter, sid, id, txt, deliv string) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("server error details"))
			}
		}
		w2, err := NewOpenCodeWaker(OpenCodeWakeConfig{
			ServerURL: m.srv.URL,
			SessionID: origID,
			Password:  secretPass,
		})
		if err != nil {
			t.Fatalf("NewOpenCodeWaker: %v", err)
		}
		f.ep.setOpenCodeWaker(w2)
		resetEvents()
		info2 := &deliverInfo{}
		mid := fmt.Sprintf("msg-oc-status-%d", tc.status)
		ok := f.p.Deliver("peer1 (ins_Peer01)", "", "msg", openCodeRelayMsg("peer1", "fallback body"), mid, deliverOpts{info: info2})
		f.ep.openCodeWakeCtrl.waitIdle()
		if !ok {
			t.Fatalf("status=%d: want ok=true, got ok=%v", tc.status, ok)
		}
		evs := readEvents()
		if !strings.Contains(evs, tc.want) {
			t.Fatalf("status=%d: expected reason %q in events: %s", tc.status, tc.want, evs)
		}
		if strings.Contains(evs, secretPass) {
			t.Fatalf("status=%d: event log leaked password", tc.status)
		}
	}
}

func TestOpenCodeWakeStartMCPAttachScrubsPasswordEnv(t *testing.T) {
	m := newMockOpenCodeForkServer(t, "ses_scrub_test", `C:\work\proj`)
	m.authUser = DefaultOpenCodeUsername
	m.authPass = "ephemeral-secret-42"

	t.Setenv(OpenCodeAutoWakeEnv, "1")
	t.Setenv(OpenCodeServerURLEnv, m.srv.URL)
	t.Setenv(OpenCodeSessionIDEnv, "ses_scrub_test")
	t.Setenv(OpenCodeServerPassEnv, "ephemeral-secret-42")
	t.Setenv(OpenCodeServerUserEnv, "")

	base := t.TempDir()
	attachDir := filepath.Join(base, "a4sx", "attach")
	stateDir := filepath.Join(base, "a4sx", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		Agent: "oc-cell",
		State: stateDir,
		conf: map[string]any{
			"harness":         MCPAttachHarness,
			"attach_dir":      attachDir,
			"attach_cell":     mcpTestIID,
			"harness_display": "opencode",
			"state_dir":       stateDir,
		},
	}
	p.StartMCPAttach()
	t.Cleanup(func() {
		if ep := p.mcpAttachEndpoint(); ep != nil {
			ep.stop()
		}
	})

	// Password MUST be scrubbed from os.Environ() after StartMCPAttach().
	if got := os.Getenv(OpenCodeServerPassEnv); got != "" {
		t.Fatalf("OPENCODE_SERVER_PASSWORD was not scrubbed from process env: %q", got)
	}
	// Yet the in-memory waker MUST still authenticate and wake cleanly!
	ep := p.mcpAttachEndpoint()
	if ep == nil || !ep.hasAutoWake() {
		t.Fatalf("expected active OpenCode waker after StartMCPAttach")
	}
	ref := agyattach.FullHash("msg-scrub-1")[:agyattach.ShortRefLen]
	if err := ep.openCodeWaker.Wake(context.Background(), ref); err != nil {
		t.Fatalf("in-memory waker failed after env scrub: %v", err)
	}
	// Attach state file on disk MUST NOT contain the password.
	stateRaw, err := os.ReadFile(ep.statePath)
	if err != nil {
		t.Fatalf("read statePath: %v", err)
	}
	if strings.Contains(string(stateRaw), "ephemeral-secret-42") {
		t.Fatalf("attach state file leaked OPENCODE_SERVER_PASSWORD")
	}
}
