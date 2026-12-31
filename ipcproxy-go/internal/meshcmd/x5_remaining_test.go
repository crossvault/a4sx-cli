package meshcmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMeshReadsRejectArray200JSON(t *testing.T) {
	const mid = "msh_0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	setupX5Env(t, strings.TrimPrefix(srv.URL, "http://"))

	cases := []struct {
		name string
		run  func(cli.Streams) (int, error)
	}{
		{"list", func(s cli.Streams) (int, error) { return List(s, []string{"--json"}) }},
		{"members", func(s cli.Streams) (int, error) { return Members(s, []string{mid, "--json"}) }},
		{"me", func(s cli.Streams) (int, error) { return Me(s, []string{"--json"}) }},
		{"usage", func(s cli.Streams) (int, error) { return Usage(s, []string{"--json"}) }},
		{"show_by_name", func(s cli.Streams) (int, error) { return Show(s, []string{"demo", "--json"}) }},
	}

	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		rc, err := tc.run(cli.Streams{Out: &out, Err: &errBuf})
		if err != nil {
			if rc == 0 {
				combined := err.Error() + out.String() + errBuf.String()
				if !strings.Contains(combined, cli.HTTPNotServerText) {
					t.Fatalf("%s: expected %q in err/output, got err=%v out=%q errBuf=%q", tc.name, cli.HTTPNotServerText, err, out.String(), errBuf.String())
				}
				continue
			}
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if rc == 0 {
			t.Fatalf("%s: expected non-zero rc, got 0 (stdout=%q stderr=%q)", tc.name, out.String(), errBuf.String())
		}
		combined := out.String() + errBuf.String()
		if !strings.Contains(combined, cli.HTTPNotServerText) {
			t.Fatalf("%s: expected %q in output, got stdout=%q stderr=%q",
				tc.name, cli.HTTPNotServerText, out.String(), errBuf.String())
		}
	}
}

func TestWaitIntentStopsImmediatelyOn401(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"session_expired","message":"session expired"}}`))
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")
	setupX5Env(t, base)

	var out, errBuf bytes.Buffer
	rc, err := waitIntentTimeout(cli.Streams{Out: &out, Err: &errBuf}, base, "intent_test123", 10*time.Second, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rc != 1 {
		t.Fatalf("got rc=%d, want 1", rc)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 poll hit on 401, got %d", hits.Load())
	}
	got := errBuf.String()
	if !strings.Contains(got, "session expired") || !strings.Contains(got, "login") {
		t.Fatalf("expected expired session + login hint in stderr, got %q", got)
	}
}
