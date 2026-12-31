package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMeshSessionBlocksAllBlockedCommandsTable(t *testing.T) {
	isolateMain(t)
	lib, legacy := writeLegacyLib(t)
	t.Setenv("A4SX_MESH_SESSION", "1")
	t.Setenv("A4SX_BASE", "session-exchange.com")
	t.Setenv("A4SX_SESSION", "ge_sess_guardtest123456")

	const mid = "msh_0123456789abcdef0123456789abcdef"
	const inv = "a4sx_minv_0123456789abcdef012345"

	httpCalls := 0
	oldRT := cli.Transport
	cli.Transport = &dispatchRT{handler: func(req *http.Request) (int, string) {
		httpCalls++
		t.Errorf("blocked command under A4SX_MESH_SESSION=1 must NOT make HTTP call (%s %s)", req.Method, req.URL.Path)
		return 500, `{}`
	}}
	t.Cleanup(func() { cli.Transport = oldRT })

	cases := []struct {
		name    string
		argv    []string
		rerunOK bool
		jsonOut bool
	}{
		// the refused commands of inSessionOf
		{"mesh join invite", []string{"mesh", "join", inv, "--yes"}, false, false},
		{"mesh join stdin preview json", []string{"mesh", "join", "-", "--preview", "--json"}, false, true},
		{"mesh create", []string{"mesh", "create", "demo", "--json"}, false, true},
		{"mesh invite", []string{"mesh", "invite", mid}, false, false},
		{"mesh approve", []string{"mesh", "approve", mid, "jrq_1"}, false, false},
		{"mesh list", []string{"mesh", "list", "--json"}, true, true},
		{"mesh show", []string{"mesh", "show", mid, "--json"}, true, true},
		{"mesh peers", []string{"mesh", "peers", mid, "--json"}, true, true},
		{"mesh members", []string{"mesh", "members", mid, "--json"}, true, true},
		{"mesh show with secret arg", []string{"mesh", "show", inv}, true, false},
		{"mesh me", []string{"mesh", "me", "--json"}, false, true},
		{"mesh usage", []string{"mesh", "usage", "--json"}, false, true},
		{"mesh cells", []string{"mesh", "cells", "--json"}, true, true},
		{"mesh requests", []string{"mesh", "requests", mid, "--json"}, true, true},
		{"mesh settings", []string{"mesh", "settings", mid}, false, false},
		{"mesh policy", []string{"mesh", "policy", mid}, false, false},
		{"mesh permit", []string{"mesh", "permit", mid, "a", "b", "--both"}, false, false},
		{"mesh cell create", []string{"mesh", "cell", "create", mid, "c1"}, false, false},
		{"mesh cell rename", []string{"mesh", "cell", "rename", "c1", "c2"}, false, false},
		{"mesh cell approve", []string{"mesh", "cell", "approve", mid, "ins_1"}, false, false},
		{"mesh cell deny", []string{"mesh", "cell", "deny", mid, "ins_1"}, false, false},
		{"mesh cell revoke", []string{"mesh", "cell", "revoke", mid, "ins_1", "--yes"}, false, false},
		{"cell attach", []string{"cell", "attach", "--as", "c1"}, false, false},
		{"login", []string{"login"}, false, false},
		{"logout", []string{"logout"}, false, false},
		{"launch", []string{"launch", "--cell", "c1"}, false, false},
		{"uninstall", []string{"uninstall"}, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb strings.Builder
			rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
			if rc != 1 {
				t.Fatalf("%v: rc=%d, want 1 (out=%q err=%q)", tc.argv, rc, out.String(), errb.String())
			}
			stderr := errb.String()
			wantHead := cli.Prog + ": " + cli.MeshTextInSession + "."
			if !strings.Contains(stderr, wantHead) {
				t.Fatalf("%v: stderr %q missing %q", tc.argv, stderr, wantHead)
			}
			if tc.rerunOK {
				if !strings.Contains(stderr, "Fix: open a normal terminal outside the cell and run it there:") {
					t.Fatalf("%v: expected rerun Fix line in stderr: %q", tc.argv, stderr)
				}
			} else {
				if !strings.Contains(stderr, cli.MeshTextInSessionPerson) {
					t.Fatalf("%v: expected person refusal line in stderr: %q", tc.argv, stderr)
				}
			}
			wantDocs := "Docs: https://" + cli.PublicDomain + "/guide/meshes (`" + cli.Prog + " docs mesh`)"
			if !strings.Contains(stderr, wantDocs) {
				t.Fatalf("%v: stderr %q missing docs line %q", tc.argv, stderr, wantDocs)
			}
			if strings.Contains(stderr, inv) || strings.Contains(out.String(), inv) {
				t.Fatalf("%v: invite secret leaked in out=%q err=%q", tc.argv, out.String(), stderr)
			}
			if tc.jsonOut {
				var doc map[string]any
				if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &doc); err != nil {
					t.Fatalf("%v: expected valid JSON error on stdout, got %q: %v", tc.argv, out.String(), err)
				}
				errObj, _ := doc["error"].(map[string]any)
				if errObj["code"] != "in_mesh_session" {
					t.Fatalf("%v: JSON error code=%v, want in_mesh_session", tc.argv, errObj["code"])
				}
			} else if out.Len() != 0 {
				t.Fatalf("%v: unexpected stdout without --json: %q", tc.argv, out.String())
			}
		})
	}

	if httpCalls != 0 {
		t.Fatalf("blocked commands made %d HTTP calls, want 0", httpCalls)
	}
	if b, _ := os.ReadFile(lib); string(b) != legacy {
		t.Fatalf("blocked commands migrated legacy amdx.json: got %q", string(b))
	}

	// Verify allowed commands are NOT blocked by A4SX_MESH_SESSION=1.
	allowedCases := [][]string{
		{"--help"},
		{"mesh", "--help"},
		{"cell", "diagnose", "--help"},
		{"cell", "diagnose", "--json"},
		{"cc-plugin", "--help"},
		{"agy-plugin", "--help"},
		{"cd-plugin", "--help"},
		{"launch-hook", "--help"},
	}
	for _, argv := range allowedCases {
		var out, errb strings.Builder
		_ = run(cli.Streams{Out: &out, Err: &errb}, argv)
		if strings.Contains(errb.String(), cli.MeshTextInSession) {
			t.Errorf("allowed command %v was wrongly blocked under A4SX_MESH_SESSION=1: %q", argv, errb.String())
		}
	}

	// Verify real `launch-hook` invocation WITHOUT --help runs cleanly under A4SX_MESH_SESSION=1.
	noticeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(noticeDir, "info-001.json"),
		[]byte(`{"text":"[a4sx ipc-proxy notice] peer notice"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var lhOut, lhErr strings.Builder
	if rc := run(cli.Streams{Out: &lhOut, Err: &lhErr}, []string{"launch-hook", "info-notice", noticeDir}); rc != 0 {
		t.Fatalf("launch-hook info-notice under A4SX_MESH_SESSION=1: rc=%d out=%q err=%q", rc, lhOut.String(), lhErr.String())
	}
	if lhErr.Len() != 0 || !strings.Contains(lhOut.String(), "[a4sx ipc-proxy notice] peer notice") {
		t.Fatalf("launch-hook info-notice unexpected output: out=%q err=%q", lhOut.String(), lhErr.String())
	}
}
