package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestF7NoInternalCommandsLeakedInNotInBuild verifies unknown commands like `a4sx cell list`
// never leak internal `__version-plain` or `__watchdog-sha256` verbs.
func TestF7NoInternalCommandsLeakedInNotInBuild(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"cell", "list"})
	if rc != 2 {
		t.Fatalf("a4sx cell list: rc=%d, want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	got := errb.String()
	for _, secret := range []string{"__version-plain", "__watchdog-sha256"} {
		if strings.Contains(got, secret) {
			t.Errorf("a4sx cell list leaked internal command %q in stderr: %q", secret, got)
		}
	}
	if !strings.Contains(got, "a4sx mesh cells") {
		t.Errorf("a4sx cell list should suggest `a4sx mesh cells`, got: %q", got)
	}
	if strings.Contains(got, "Run it with the Python a4sx.") {
		t.Errorf("a4sx cell list should not tell user to run Python a4sx, got: %q", got)
	}
}

// TestF7SubcommandHelpForMeshCellCreateLaunchUninstall verifies each command prints
// its own dedicated usage help instead of falling back to top-level or parent help.
func TestF7SubcommandHelpForMeshCellCreateLaunchUninstall(t *testing.T) {
	isolateMain(t)
	cases := []struct {
		argv  []string
		want  []string
		notEq string
	}{
		{
			argv:  []string{"mesh", "cell", "create", "--help"},
			want:  []string{"usage: a4sx mesh cell create", "--ttl MIN", "--no-browser"},
			notEq: cli.SubHelpMesh,
		},
		{
			argv:  []string{"launch", "--help"},
			want:  []string{"usage: a4sx launch", "--cell", "--harness", "--mesh-reduced-isolation"},
			notEq: cli.GoHelpText(),
		},
		{
			argv:  []string{"uninstall", "--help"},
			want:  []string{"usage: a4sx uninstall", "--keep-plugin", "--delete-keys", "--yes"},
			notEq: cli.GoHelpText(),
		},
	}
	for _, tc := range cases {
		var out, errb bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
		if rc != 0 || errb.Len() != 0 {
			t.Fatalf("%v: rc=%d err=%q", tc.argv, rc, errb.String())
		}
		got := out.String()
		if got == tc.notEq {
			t.Fatalf("%v fell back to generic help:\n%s", tc.argv, got)
		}
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%v missing %q in:\n%s", tc.argv, w, got)
			}
		}
	}
}

// TestF7WindowsHelpOmitsUnixCompletionEval verifies Windows `a4sx --help` does not print
// Unix-only `eval "$(a4sx completion bash)"` syntax.
func TestF7WindowsHelpOmitsUnixCompletionEval(t *testing.T) {
	winHelp := cli.HelpTextForGo("windows")
	if strings.Contains(winHelp, `eval "$(a4sx completion bash)"`) {
		t.Errorf("Windows help still contains Unix eval completion syntax")
	}
	if !strings.Contains(winHelp, "Unix shells (bash/zsh)") {
		t.Errorf("Windows help missing honest Unix shell completion note")
	}
}

// TestF7MeshCellsHumanOutputWithoutJSON verifies `a4sx mesh cells` works without --json
// (does not exit 2 telling the user to run Python a4sx).
func TestF7MeshCellsHumanOutputWithoutJSON(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "cells"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx mesh cells: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "no cells are stored on this host") {
		t.Errorf("expected empty-cells human hint, got: %q", out.String())
	}
}

// TestF7MeshListHumanOutputWithoutJSON verifies `a4sx mesh list` works without --json
// for both empty and populated mesh lists.
func TestF7MeshListHumanOutputWithoutJSON(t *testing.T) {
	isolateMain(t)
	var meshes []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"account_id": "acc_f7", "email_verification_pending": false})
		case "/library/ensure":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/meshes":
			_ = json.NewEncoder(w).Encode(map[string]any{"meshes": meshes})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("A4SX_ALLOW_INSECURE_HTTP", "1")
	var loginOut, loginErr bytes.Buffer
	if rc := run(cli.Streams{Out: &loginOut, Err: &loginErr}, []string{"login", "--base", srv.URL, "--token", "ge_sess_test_f7_meshlist_0000000000"}); rc != 0 {
		t.Fatalf("a4sx login --token: rc=%d out=%q err=%q", rc, loginOut.String(), loginErr.String())
	}

	// Empty list
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "list"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx mesh list (empty): rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "no meshes you can see") {
		t.Errorf("expected empty-meshes hint, got: %q", out.String())
	}

	// Populated list
	meshes = []map[string]any{
		{
			"mesh_id":          "msh_0123456789abcdef0123456789abcdef",
			"name":             "team-mesh",
			"role":             "owner",
			"protocol":         "a4sx.cells",
			"protocol_version": "0.1",
			"visibility":       "private",
			"member_count":     2,
		},
	}
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "list"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx mesh list (populated): rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	got := out.String()
	for _, want := range []string{"msh_0123456789abcdef0123456789abcdef", "team-mesh", "owner", "a4sx.cells/0.1", "private", "2 members"} {
		if !strings.Contains(got, want) {
			t.Errorf("a4sx mesh list missing %q in %q", want, got)
		}
	}
}

// TestF7DocsMeshAndUninstallMultiHarnessWording verifies `a4sx docs mesh` and
// `a4sx docs uninstall` use multi-harness wording (Claude Code as an example,
// and Windows %USERPROFILE%\.claude noted alongside ~/.claude).
func TestF7DocsMeshAndUninstallMultiHarnessWording(t *testing.T) {
	isolateMain(t)

	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", "mesh"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx docs mesh: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "harness's own sign-in") || !strings.Contains(out.String(), "for example Claude Code") {
		t.Errorf("a4sx docs mesh missing multi-harness wording: %q", out.String())
	}

	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", "uninstall"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx docs uninstall: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Your coding harness") || !strings.Contains(out.String(), `%USERPROFILE%\.claude`) {
		t.Errorf("a4sx docs uninstall missing multi-harness / Windows path wording: %q", out.String())
	}
}
