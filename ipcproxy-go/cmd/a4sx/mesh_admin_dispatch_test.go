package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type dispatchRT struct {
	handler func(req *http.Request) (int, string)
}

func (d *dispatchRT) RoundTrip(r *http.Request) (*http.Response, error) {
	st, body := d.handler(r)
	return &http.Response{
		StatusCode: st,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}, nil
}

func TestMeshAdminAll11CommandsRouteCleanly(t *testing.T) {
	isolateMain(t)
	cases := []struct {
		argv     []string
		wantProg string
	}{
		{[]string{"mesh", "create"}, "a4sx mesh create: error:"},
		{[]string{"mesh", "cell", "rename"}, "a4sx mesh cell rename: error:"},
		{[]string{"mesh", "cell", "approve"}, "a4sx mesh cell approve: error:"},
		{[]string{"mesh", "cell", "deny"}, "a4sx mesh cell deny: error:"},
		{[]string{"mesh", "cell", "revoke"}, "a4sx mesh cell revoke: error:"},
		{[]string{"mesh", "settings"}, "a4sx mesh settings: error:"},
		{[]string{"mesh", "policy"}, "a4sx mesh policy: error:"},
		{[]string{"mesh", "permit"}, "a4sx mesh permit: error:"},
		{[]string{"mesh", "invite"}, "a4sx mesh invite: error:"},
		{[]string{"mesh", "join"}, "a4sx mesh join: error:"},
		{[]string{"mesh", "requests"}, "a4sx mesh requests: error:"},
		{[]string{"mesh", "approve"}, "a4sx mesh approve: error:"},
	}

	for _, tc := range cases {
		var out, errb strings.Builder
		rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
		if rc != 2 {
			t.Errorf("%v: rc=%d, want 2 (out=%q err=%q)", tc.argv, rc, out.String(), errb.String())
			continue
		}
		if strings.Contains(errb.String(), "isn't in this a4sx build yet") {
			t.Errorf("%v fell into NotInBuild: %q", tc.argv, errb.String())
		}
		if !strings.Contains(errb.String(), tc.wantProg) {
			t.Errorf("%v stderr=%q, want prefix %q", tc.argv, errb.String(), tc.wantProg)
		}
	}
}

func TestMeshAdminDispatchEndToEnd(t *testing.T) {
	isolateMain(t)
	t.Setenv("A4SX_BASE", "session-exchange.com")
	t.Setenv("A4SX_SESSION", "ge_sess_dispatchtest123")
	for _, k := range []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	cfg := cli.CfgDir()
	_ = os.MkdirAll(cfg, 0o700)
	_ = os.WriteFile(filepath.Join(cfg, "amdx.json"), []byte(`{"base":"session-exchange.com"}`), 0o600)

	const mid = "msh_0123456789abcdef0123456789abcdef"
	oldRT := cli.Transport
	cli.Transport = &dispatchRT{handler: func(req *http.Request) (int, string) {
		switch {
		case req.Method == "POST" && req.URL.Path == "/meshes":
			return 201, `{"mesh_id":"` + mid + `","name":"demo","traffic_policy":"open"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+mid+"/requests":
			return 200, `{"requests":[]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+mid:
			return 200, `{"mesh_id":"` + mid + `","name":"demo","delivery":{"ttl_s":900,"offline":"drop"}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+mid+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_1","name":"c1","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+mid+"/members":
			return 200, `{"members":[]}`
		case req.Method == "DELETE" && req.URL.Path == "/meshes/"+mid+"/instances/ins_1":
			return 204, ``
		case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
			return 200, `{"card":{"mesh_id":"` + mid + `","name":"demo","join":"invite"},"role":"member"}`
		case req.Method == "POST" && req.URL.Path == "/meshes/join":
			return 200, `{"mesh_id":"` + mid + `","name":"demo","role":"member"}`
		}
		return 500, `{}`
	}}
	t.Cleanup(func() { cli.Transport = oldRT })

	// 2-word dispatch: mesh join --preview --json and --yes --json
	const inv = "a4sx_minv_dispatchtest1234567890"
	var out, errb strings.Builder
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "join", inv, "--preview", "--json"}); rc != 0 {
		t.Fatalf("mesh join --preview rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), mid) || strings.Contains(out.String(), inv) {
		t.Fatalf("mesh join --preview unexpected output: %q", out.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "join", inv, "--yes", "--json"}); rc != 0 {
		t.Fatalf("mesh join --yes rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), mid) || strings.Contains(out.String(), inv) {
		t.Fatalf("mesh join --yes unexpected output: %q", out.String())
	}

	// 2-word dispatch: mesh create --json
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "create", "demo", "--json"}); rc != 0 {
		t.Fatalf("mesh create rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), mid) {
		t.Fatalf("mesh create missing mesh_id: %q", out.String())
	}

	// 2-word dispatch: mesh requests --status pending --json
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "requests", mid, "--status", "pending", "--json"}); rc != 0 {
		t.Fatalf("mesh requests rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// 3-word dispatch: mesh cell revoke --yes
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "cell", "revoke", mid, "ins_1", "--yes"}); rc != 0 {
		t.Fatalf("mesh cell revoke rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "revoked the cell «c1»") {
		t.Fatalf("mesh cell revoke unexpected stdout: %q", out.String())
	}
}
