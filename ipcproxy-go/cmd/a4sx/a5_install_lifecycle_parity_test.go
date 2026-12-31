package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestVersionSubcommandParity(t *testing.T) {
	isolateMain(t)
	withHealthz(t, `{"status":"ok","version":"0.999.0"}`)

	var out, errb strings.Builder
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("version online: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if want := "a4sx " + releaseVersion() + "  (server 0.999.0)\n"; out.String() != want {
		t.Fatalf("version online: got %q, want %q", out.String(), want)
	}

	withHealthz(t, "")
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("version offline: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if want := "a4sx " + releaseVersion() + "\n"; out.String() != want {
		t.Fatalf("version offline: got %q, want %q", out.String(), want)
	}

	// Allowed inside a mesh session, matching Python MESH_SESSION_ALLOWED.
	t.Setenv("A4SX_MESH_SESSION", "1")
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("version in session: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	t.Setenv("A4SX_MESH_SESSION", "")

	// `--version version` prints the version (exit 0), matching argparse.
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"--version", "version"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("--version version: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// Unknown flag or extra positional argument -> exit 2.
	for _, argv := range [][]string{{"version", "--bogus"}, {"version", "extra"}} {
		out.Reset()
		errb.Reset()
		if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc != 2 || out.Len() != 0 || errb.Len() == 0 {
			t.Fatalf("%v: rc=%d out=%q err=%q", argv, rc, out.String(), errb.String())
		}
	}
}

func TestUpdateUnstampedDevVersionEnforcesDowngrade(t *testing.T) {
	isolateMain(t)
	origVer := cli.Version
	t.Cleanup(func() { cli.Version = origVer })
	cli.Version = "0.0.0-go"

	var out, errb strings.Builder
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"update", "--version", "0.60.0", "--json"})
	if rc != 1 {
		t.Fatalf("expected downgrade refusal rc=1, got rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	var doc struct {
		V     int `json:"v"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(out.String()), &doc); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if doc.V != 1 || doc.Error.Code != "downgrade" {
		t.Fatalf("expected downgrade error, got %+v", doc)
	}
}

func TestUninstallAcceptsYesAndKeepsDeleteKeysSafe(t *testing.T) {
	isolateMain(t)
	origTTY := stdinIsTTYFunc
	t.Cleanup(func() { stdinIsTTYFunc = origTTY })
	stdinIsTTYFunc = func() bool { return false }

	dir := t.TempDir()
	var out, errb strings.Builder
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{
		"uninstall", "--yes", "--dir", dir, "--skip-stop-proxies", "--keep-plugin", "--json",
	})
	if rc == 2 || !strings.Contains(out.String(), `"manifest_missing"`) {
		t.Fatalf("uninstall --yes should be parsed and reach manifest check: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: io.Discard}, []string{
		"uninstall", "--yes", "--delete-keys", "--dir", dir, "--skip-stop-proxies", "--json",
	})
	if rc != 1 {
		t.Fatalf("uninstall --yes --delete-keys must refuse non-interactive: rc=%d out=%q", rc, out.String())
	}
	if !strings.Contains(out.String(), `"key_delete_denied"`) {
		t.Fatalf("expected key_delete_denied, got %q", out.String())
	}
}
