package meshcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func setupX5Env(t *testing.T, base string) {
	t.Helper()
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("A4SX_BASE", base)
	t.Setenv("A4SX_SESSION", "a4sx_sk_testtoken0123456789")
	cfgDir := filepath.Join(state, "agent-mdx")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
}

type deadlineCaptureRT struct {
	gotTimeout time.Duration
	hasDL      bool
}

func (d *deadlineCaptureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if dl, ok := req.Context().Deadline(); ok {
		d.hasDL = true
		d.gotTimeout = time.Until(dl)
	}
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"meshes":[]}`)),
	}, nil
}

func TestMeshReadsRejectCaptivePortalHTMLAndEmpty200(t *testing.T) {
	const mid = "msh_0123456789abcdef0123456789abcdef"
	mode := "html"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "html":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>Captive Portal</html>"))
		case "empty":
			w.WriteHeader(http.StatusOK)
		}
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
		{"peers", func(s cli.Streams) (int, error) { return Peers(s, []string{mid, "--json"}) }},
	}

	for _, m := range []string{"html", "empty"} {
		mode = m
		for _, tc := range cases {
			var out, errBuf bytes.Buffer
			rc, err := tc.run(cli.Streams{Out: &out, Err: &errBuf})
			if err != nil {
				t.Fatalf("%s/%s: unexpected err: %v", m, tc.name, err)
			}
			if rc == 0 {
				t.Fatalf("%s/%s: expected non-zero rc, got 0 (stdout=%q stderr=%q)", m, tc.name, out.String(), errBuf.String())
			}
			combined := out.String() + errBuf.String()
			if !strings.Contains(combined, cli.HTTPNotServerText) {
				t.Fatalf("%s/%s: expected %q in output, got stdout=%q stderr=%q",
					m, tc.name, cli.HTTPNotServerText, out.String(), errBuf.String())
			}
			if tc.name == "me" || tc.name == "usage" || tc.name == "peers" {
				var doc map[string]any
				if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
					t.Fatalf("%s/%s: stdout not valid JSON: %v (%q)", m, tc.name, jerr, out.String())
				}
				if doc["v"] != float64(1) {
					t.Fatalf("%s/%s: expected v=1, got %#v", m, tc.name, doc)
				}
				errObj, _ := doc["error"].(map[string]any)
				if errObj["code"] != "server_error" || errObj["message"] != cli.HTTPNotServerText {
					t.Fatalf("%s/%s: unexpected error object %#v", m, tc.name, doc["error"])
				}
			}
		}
	}
}

func TestMeshCallTimeoutsDefaultTo20sAndPreserveWait60s(t *testing.T) {
	setupX5Env(t, "example.invalid")
	oldRT := cli.Transport
	t.Cleanup(func() { cli.Transport = oldRT })

	rt := &deadlineCaptureRT{}
	cli.Transport = rt
	var out, errBuf bytes.Buffer
	s := cli.Streams{Out: &out, Err: &errBuf}

	// Non-wait callWithHuman must use ~20s.
	_, _, _, ok, err := callWithHuman(s, "GET", "/meshes", "list", nil, callOpts{wait: false})
	if err != nil || !ok {
		t.Fatalf("callWithHuman non-wait failed: ok=%v err=%v", ok, err)
	}
	if !rt.hasDL || rt.gotTimeout > 25*time.Second || rt.gotTimeout < 15*time.Second {
		t.Fatalf("expected ~20s timeout for non-wait callWithHuman, got hasDL=%v dur=%v", rt.hasDL, rt.gotTimeout)
	}

	// Wait callWithHuman must keep ~60s.
	rt.hasDL, rt.gotTimeout = false, 0
	_, _, _, ok, err = callWithHuman(s, "POST", "/meshes", "create", cli.Obj{}, callOpts{wait: true})
	if err != nil || !ok {
		t.Fatalf("callWithHuman wait failed: ok=%v err=%v", ok, err)
	}
	if !rt.hasDL || rt.gotTimeout > 65*time.Second || rt.gotTimeout < 50*time.Second {
		t.Fatalf("expected ~60s timeout for wait callWithHuman, got hasDL=%v dur=%v", rt.hasDL, rt.gotTimeout)
	}

	// Read-only call() must use ~20s.
	rt.hasDL, rt.gotTimeout = false, 0
	_, _, _, ok, err = call(s, "GET", "/meshes", "list", nil)
	if err != nil || !ok {
		t.Fatalf("call failed: ok=%v err=%v", ok, err)
	}
	if !rt.hasDL || rt.gotTimeout > 25*time.Second || rt.gotTimeout < 15*time.Second {
		t.Fatalf("expected ~20s timeout for call(), got hasDL=%v dur=%v", rt.hasDL, rt.gotTimeout)
	}
}

func TestMeshCreateDroppedPostShowsUncertainWarning(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_ = conn.Close()
	}()
	setupX5Env(t, ln.Addr().String())
	var out, errBuf bytes.Buffer
	rc, err := Create(cli.Streams{Out: &out, Err: &errBuf}, []string{"my-mesh", "--no-browser"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rc == 0 {
		t.Fatalf("expected non-zero rc on dropped POST")
	}
	if !strings.Contains(errBuf.String(), cli.HTTPDroppedMutatingText) {
		t.Fatalf("expected uncertain-outcome warning %q in stderr %q", cli.HTTPDroppedMutatingText, errBuf.String())
	}
}
