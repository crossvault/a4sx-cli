package meshcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type stubRT struct {
	mu      sync.Mutex
	handler func(req *http.Request, body []byte) (int, string)
	reqs    []*http.Request
	bodies  [][]byte
}

func (s *stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, r)
	s.bodies = append(s.bodies, body)
	h := s.handler
	s.mu.Unlock()
	st, payload := h(r, body)
	return &http.Response{
		StatusCode: st,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(payload)),
	}, nil
}

func setupCellCreateEnv(t *testing.T, base string, rt http.RoundTripper) {
	t.Helper()
	home := t.TempDir()
	makePrivateTestDir(t, home)
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_STATE_HOME", "LOCALAPPDATA"} {
		t.Setenv(k, home)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, k := range []string{"AGENT_MDX_BASE", "AGENT_MDX_SESSION", "A4SX_NO_BROWSER"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("A4SX_BASE", base)
	t.Setenv("A4SX_SESSION", "ge_sess_testtoken12345")
	cfg := filepath.Join(home, ".config", cli.BrandSlug)
	_ = os.MkdirAll(cfg, 0o700)
	_ = os.WriteFile(filepath.Join(cfg, "amdx.json"), []byte(`{"base": "`+base+`"}`), 0o600)

	oldRT := cli.Transport
	cli.Transport = rt
	oldPoll := waitPollInterval
	oldTimeout := waitTimeout
	oldOpen := openURL
	waitPollInterval = 1 * time.Millisecond
	waitTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		cli.Transport = oldRT
		waitPollInterval = oldPoll
		waitTimeout = oldTimeout
		openURL = oldOpen
	})
}

func TestCellCreate201Direct(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const code = "a4sx_mcc_ABCDEFGHIJKLMNOPQRSTUV"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/"+meshID+"/cells" {
			return 201, `{"code":"` + code + `","instance_id":"ins_abc123","expires_at":"2026-12-21T14:00:00Z"}`
		}
		return 500, `{"error":{"code":"unexpected"}}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var out, errb strings.Builder
	rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	got := out.String()
	for _, want := range []string{
		"Created the cell «alpha» in «" + meshID + "» (ins_abc123)",
		"2026-12-21T14:00:00Z",
		"\n  " + code + "\n",
		"a4sx launch --cell -",
		"a4sx launch --cell alpha",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stdout missing %q:\n%s", want, got)
		}
	}
	if errb.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errb.String())
	}
	var sent map[string]any
	if err := json.Unmarshal(rt.bodies[0], &sent); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if sent["name"] != "alpha" {
		t.Errorf("sent name=%v, want alpha", sent["name"])
	}
	if _, hasTTL := sent["ttl_s"]; hasTTL {
		t.Errorf("unexpected ttl_s when --ttl omitted: %v", sent)
	}
}

func TestCellCreate201WithMeshNameAndTTL(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const code = "a4sx_mcc_1234567890123456789012"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "GET" && req.URL.Path == "/meshes" {
			return 200, `{"meshes":[{"mesh_id":"` + meshID + `","name":"team"}]}`
		}
		if req.Method == "POST" && req.URL.Path == "/meshes/"+meshID+"/cells" {
			return 201, `{"code":"` + code + `","instance_id":"ins_99"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var out, errb strings.Builder
	rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{"team", "worker-1", "--ttl", "30"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Created the cell «worker-1» in «team» (ins_99)") {
		t.Errorf("unexpected stdout: %q", out.String())
	}
	if len(rt.bodies) < 2 {
		t.Fatalf("expected 2 requests, got %d", len(rt.bodies))
	}
	var sent map[string]any
	if err := json.Unmarshal(rt.bodies[1], &sent); err != nil {
		t.Fatalf("unmarshal POST body: %v", err)
	}
	if sent["ttl_s"] != float64(1800) {
		t.Errorf("ttl_s=%v, want 1800", sent["ttl_s"])
	}
}

func TestCellCreate201BadCodeFails(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		return 201, `{"code":"not-a-valid-code","instance_id":"ins_1"}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var out, errb strings.Builder
	rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
	if err != nil || rc != 1 {
		t.Fatalf("rc=%d err=%v, want rc=1 err=nil", rc, err)
	}
	if !strings.Contains(errb.String(), "sent no usable code") {
		t.Errorf("unexpected stderr: %q", errb.String())
	}
}

func TestCellCreateNeedsSigninConfirmed(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const intent = "cfi_0123456789abcdef"
	polls := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/"+meshID+"/cells" {
			return 409, `{"error":{"code":"needs_signin","message":"confirm in browser","details":{"confirm_url":"https://session-exchange.com/meshes/confirm/` + intent + `"}}}`
		}
		if req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status" {
			polls++
			if polls == 1 {
				return 200, `{"status":"pending"}`
			}
			return 200, `{"status":"confirmed","result_ref":"ins_created1"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var openedURL string
	var gotNoBrowser bool
	cleaned := false
	openURL = func(u string, noBrowser bool) (bool, string, func()) {
		openedURL = u
		gotNoBrowser = noBrowser
		return true, "", func() { cleaned = true }
	}

	var out, errb strings.Builder
	rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha", "--ttl", "20"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	wantURL := "https://session-exchange.com/meshes/confirm/" + intent
	if openedURL != wantURL {
		t.Errorf("openedURL=%q, want %q", openedURL, wantURL)
	}
	if gotNoBrowser {
		t.Errorf("expected noBrowser=false")
	}
	if !cleaned {
		t.Errorf("expected redirect cleanup func to be called")
	}
	got := out.String()
	for _, want := range []string{
		"creating the cell: " + cli.MeshTextNeedsBrowser,
		wantURL,
		"(opened in your browser)",
		"waiting for you to confirm or decline in the browser...",
		"confirmed in the browser. (ins_created1)",
		"The cell «alpha» is created in «" + meshID + "»",
		"for 20 minutes.",
		"a4sx launch --cell -",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stdout missing %q:\n%s", want, got)
		}
	}
}

func TestCellCreateNeedsSigninNoBrowser(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const intent = "cfi_nobrowser99"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" {
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://session-exchange.com/meshes/confirm/` + intent + `"}}}`
		}
		if req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status" {
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	openCalled := false
	openURL = func(u string, noBrowser bool) (bool, string, func()) {
		openCalled = true
		if !noBrowser {
			t.Errorf("expected noBrowser=true")
		}
		return false, "--no-browser was given", func() {}
	}

	var out, errb strings.Builder
	rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha", "--no-browser"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if !openCalled {
		t.Fatalf("expected openURL helper to be invoked with noBrowser=true")
	}
	got := out.String()
	if !strings.Contains(got, "Not opened here: --no-browser was given.") {
		t.Errorf("stdout missing not-opened message:\n%s", got)
	}
	if !strings.Contains(got, "for 15 minutes.") {
		t.Errorf("stdout missing default TTL 15:\n%s", got)
	}
}

func TestCellCreateNeedsSigninTerminalStatuses(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const intent = "cfi_term123"

	cases := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"declined", 200, `{"status":"declined"}`, "it was declined in the browser; nothing changed."},
		{"expired", 200, `{"status":"expired"}`, "it was expired in the browser; nothing changed."},
		{"failed", 200, `{"status":"failed"}`, "it was failed in the browser; nothing changed."},
		{"404", 404, `{}`, "the confirmation link is no longer valid; nothing changed."},
		{"410", 410, `{}`, "the confirmation link is no longer valid; nothing changed."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				if req.Method == "POST" {
					return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://session-exchange.com/meshes/confirm/` + intent + `"}}}`
				}
				return tc.status, tc.body
			}}
			setupCellCreateEnv(t, "session-exchange.com", rt)
			openURL = func(u string, noBrowser bool) (bool, string, func()) {
				return true, "", func() {}
			}
			var out, errb strings.Builder
			rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
			if err != nil || rc != 1 {
				t.Fatalf("rc=%d err=%v, want rc=1 err=nil", rc, err)
			}
			if !strings.Contains(errb.String(), tc.wantErr) {
				t.Errorf("stderr %q missing %q", errb.String(), tc.wantErr)
			}
			if strings.Contains(out.String(), "is created in") {
				t.Errorf("stdout must not claim cell created on %s: %q", tc.name, out.String())
			}
		})
	}
}

func TestCellCreateCrossOriginConfirmURLRejectedFailClosed(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	badURLs := []struct {
		name string
		raw  string
	}{
		{"cross origin host", `"https://evil.example/meshes/confirm/cfi_abc123"`},
		{"subdomain spoof", `"https://session-exchange.com.evil.example/meshes/confirm/cfi_abc123"`},
		{"http on non-loopback", `"http://session-exchange.com/meshes/confirm/cfi_abc123"`},
		{"javascript scheme", `"javascript://session-exchange.com/meshes/confirm/cfi_abc123"`},
		{"file scheme", `"file:///meshes/confirm/cfi_abc123"`},
		{"userinfo trick", `"https://session-exchange.com@evil.example/meshes/confirm/cfi_abc123"`},
		{"userinfo same host", `"https://user:pass@session-exchange.com/meshes/confirm/cfi_abc123"`},
		{"query string", `"https://session-exchange.com/meshes/confirm/cfi_abc123?next=https://evil.example"`},
		{"fragment", `"https://session-exchange.com/meshes/confirm/cfi_abc123#frag"`},
		{"wrong path", `"https://session-exchange.com/other/cfi_abc123"`},
		{"bad intent prefix", `"https://session-exchange.com/meshes/confirm/bad_abc123"`},
		{"path traversal", `"https://session-exchange.com/meshes/confirm/cfi_abc123/../x"`},
		{"backslash", `"https://session-exchange.com\\@evil.example/meshes/confirm/cfi_abc123"`},
		{"missing url", `null`},
		{"non-string", `12345`},
	}

	for _, tc := range badURLs {
		t.Run(tc.name, func(t *testing.T) {
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				if req.Method == "POST" {
					return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":` + tc.raw + `}}}`
				}
				t.Errorf("unexpected follow-up HTTP request %s %s", req.Method, req.URL.Path)
				return 500, `{}`
			}}
			setupCellCreateEnv(t, "session-exchange.com", rt)
			openURL = func(u string, noBrowser bool) (bool, string, func()) {
				t.Errorf("openURL must NEVER be called for rejected confirm_url (%s), got %q", tc.name, u)
				return false, "", func() {}
			}
			var out, errb strings.Builder
			rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
			if err != nil || rc != meshExitNeedsBrowser {
				t.Fatalf("rc=%d err=%v, want rc=%d err=nil", rc, err, meshExitNeedsBrowser)
			}
			if !strings.Contains(out.String(), "gave no confirmation link") {
				t.Errorf("stdout missing no-confirm-url fallback: %q", out.String())
			}
			if len(rt.reqs) != 1 {
				t.Errorf("expected exactly 1 HTTP request (no status polling), got %d", len(rt.reqs))
			}
		})
	}
}

func TestCellCreate409CellNameTaken(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		return 409, `{"error":{"code":"cell_name_taken","message":"already exists"}}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var out, errb strings.Builder
	_, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || ee.Status != 1 {
		t.Fatalf("err=%v, want ExitError(1)", err)
	}
	if !strings.Contains(ee.Text, "already have a cell named «alpha»") {
		t.Errorf("unexpected exit text: %q", ee.Text)
	}
}

func TestCellCreateInvalidNameAndTTL(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		t.Errorf("no HTTP request should be sent for invalid args")
		return 500, `{}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	for _, bad := range []string{"Alpha", "-bad", "bad-", "bad_name", strings.Repeat("a", 49)} {
		var out, errb strings.Builder
		_, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{"--", meshID, bad})
		var ee *cli.ExitError
		if !errors.As(err, &ee) || !strings.Contains(ee.Text, "a cell's name uses only a-z, 0-9 and '-'") {
			t.Errorf("name %q: err=%v, want bad-name ExitError", bad, err)
		}
	}

	for _, badTTL := range []string{"4", "61", "0", "-5"} {
		var out, errb strings.Builder
		_, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha", "--ttl", badTTL})
		var ee *cli.ExitError
		if !errors.As(err, &ee) || !strings.Contains(ee.Text, "--ttl takes 5 to 60 minutes") {
			t.Errorf("ttl %q: err=%v, want bad-ttl ExitError", badTTL, err)
		}
	}

	var out, errb strings.Builder
	_, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha", "--ttl", "notanint"})
	var ue *cli.UsageError
	if !errors.As(err, &ue) {
		t.Errorf("non-int ttl: err=%v, want UsageError", err)
	}
}

func TestCellCreate404Unsupported(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "GET" && req.URL.Path == "/meshes" {
			return 200, `{"meshes":[]}`
		}
		return 404, `{"error":{"code":"not_found"}}`
	}}
	setupCellCreateEnv(t, "session-exchange.com", rt)

	var out, errb strings.Builder
	_, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, "alpha"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "this server doesn't offer cells yet") {
		t.Fatalf("err=%v, want unsupported ExitError", err)
	}
}
