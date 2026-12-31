package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Item 1: `a4sx mesh --help` lists invite, join, peers, members, and each has its own subcommand help.
func TestE3MeshSubcommandHelpInviteJoinPeersMembers(t *testing.T) {
	isolateMain(t)

	var meshOut, meshErr bytes.Buffer
	if rc := run(cli.Streams{Out: &meshOut, Err: &meshErr}, []string{"mesh", "--help"}); rc != 0 || meshErr.Len() != 0 {
		t.Fatalf("mesh --help: rc=%d err=%q", rc, meshErr.String())
	}
	meshHelp := meshOut.String()
	for _, sub := range []string{"invite", "join", "peers", "members"} {
		if !strings.Contains(meshHelp, "  "+sub+" ") {
			t.Errorf("mesh --help omits %q:\n%s", sub, meshHelp)
		}
	}

	cases := []struct {
		argv  []string
		wants []string
	}{
		{
			[]string{"mesh", "invite", "--help"},
			[]string{"usage: a4sx mesh invite", "--role", "--email", "--max-uses", "--expires", "--note", "--public", "--list", "--revoke", "--no-browser", "--wait", "--json"},
		},
		{
			[]string{"mesh", "invite", "-h"},
			[]string{"usage: a4sx mesh invite"},
		},
		{
			[]string{"mesh", "join", "--help"},
			[]string{"usage: a4sx mesh join", "--request", "--message", "--workspace", "--preview", "--yes", "--no-browser", "--wait", "--json"},
		},
		{
			[]string{"mesh", "join", "-h"},
			[]string{"usage: a4sx mesh join"},
		},
		{
			[]string{"mesh", "peers", "--help"},
			[]string{"usage: a4sx mesh peers", "--cell", "--json", "--no-browser"},
		},
		{
			[]string{"mesh", "peers", "-h"},
			[]string{"usage: a4sx mesh peers"},
		},
		{
			[]string{"mesh", "members", "--help"},
			[]string{"usage: a4sx mesh members", "--status", "--json", "--no-browser"},
		},
		{
			[]string{"mesh", "members", "-h"},
			[]string{"usage: a4sx mesh members"},
		},
	}

	for _, tc := range cases {
		var out, errb bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
		if rc != 0 || errb.Len() != 0 {
			t.Fatalf("%v: rc=%d err=%q", tc.argv, rc, errb.String())
		}
		got := out.String()
		if got == cli.GoHelpText() || got == cli.SubHelpMesh {
			t.Fatalf("%v fell back to parent help:\n%s", tc.argv, got)
		}
		for _, want := range tc.wants {
			if !strings.Contains(got, want) {
				t.Errorf("%v missing %q in:\n%s", tc.argv, want, got)
			}
		}
	}
}

// Item 2: `a4sx cell attach --help` lists all 8 supported harnesses.
func TestE3CellAttachHelpListsAllEightHarnesses(t *testing.T) {
	isolateMain(t)

	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"cell", "attach", "--help"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("cell attach --help: rc=%d err=%q", rc, errb.String())
	}
	got := out.String()
	for _, h := range []string{
		"claude-code", "antigravity", "claude-desktop",
		"codex", "cursor", "opencode", "grok", "chatgpt",
	} {
		if !strings.Contains(got, h) {
			t.Errorf("cell attach --help missing harness %q:\n%s", h, got)
		}
	}
}

// Item 3a: native Go `a4sx docs` works without Python (topics list, specific topic, alias, unknown topic, --help, in-session).
func TestE3NativeGoDocsCommand(t *testing.T) {
	isolateMain(t)

	// `a4sx docs --help`
	var hOut, hErr bytes.Buffer
	if rc := run(cli.Streams{Out: &hOut, Err: &hErr}, []string{"docs", "--help"}); rc != 0 || hErr.Len() != 0 {
		t.Fatalf("docs --help: rc=%d err=%q", rc, hErr.String())
	}
	if !strings.Contains(hOut.String(), "usage: a4sx docs") {
		t.Fatalf("docs --help unexpected:\n%s", hOut.String())
	}

	// `a4sx docs` (no topic -> lists all 6 topics and URLs)
	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("docs: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	for _, want := range []string{"launch", "mesh", "router", "library", "connect", "uninstall", "https://session-exchange.com/guide/"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("docs output missing %q:\n%s", want, out.String())
		}
	}

	// `a4sx docs mesh` and alias `a4sx docs cells`
	for _, topic := range []string{"mesh", "cells"} {
		out.Reset()
		errb.Reset()
		if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", topic}); rc != 0 || errb.Len() != 0 {
			t.Fatalf("docs %s: rc=%d out=%q err=%q", topic, rc, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "Docs: https://session-exchange.com/guide/meshes") {
			t.Errorf("docs %s missing guide URL:\n%s", topic, out.String())
		}
	}

	// `a4sx docs` works inside a mesh session
	t.Setenv("A4SX_MESH_SESSION", "1")
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", "connect"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("docs connect in session: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Docs: https://session-exchange.com/guide/connect") {
		t.Errorf("docs connect in session missing URL:\n%s", out.String())
	}

	// unknown topic -> exit 2
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", "nonexistent"}); rc != 2 {
		t.Fatalf("docs nonexistent: rc=%d want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "no docs topic") {
		t.Errorf("docs nonexistent stderr missing hint: %q", errb.String())
	}
}

// Item 3b: native Go `a4sx doctor` works without Python (clean check, wide perms detection, --fix-permissions, outside path refusal, --help).
func TestE3NativeGoDoctorCommand(t *testing.T) {
	isolateMain(t)

	// `a4sx doctor --help`
	var hOut, hErr bytes.Buffer
	if rc := run(cli.Streams{Out: &hOut, Err: &hErr}, []string{"doctor", "--help"}); rc != 0 || hErr.Len() != 0 {
		t.Fatalf("doctor --help: rc=%d err=%q", rc, hErr.String())
	}
	if !strings.Contains(hOut.String(), "usage: a4sx doctor") || !strings.Contains(hOut.String(), "--fix-permissions") {
		t.Fatalf("doctor --help unexpected:\n%s", hOut.String())
	}

	// Create private config & state dirs -> doctor exits 0
	cfgDir := cli.CfgDir()
	stateDir := cli.StateA4sx()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor"}); rc != 0 {
		t.Fatalf("doctor (clean): rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "private to you") {
		t.Errorf("doctor (clean) stdout unexpected: %q", out.String())
	}

	// Outside path -> exit 2
	outside := t.TempDir()
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", outside}); rc != 2 {
		t.Fatalf("doctor outside path: rc=%d want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}

	// On Unix: create an overly permissive file in cfgDir -> doctor detects (rc=1), --fix-permissions fixes it (rc=0)
	if runtime.GOOS != "windows" {
		wideFile := filepath.Join(cfgDir, "config.json")
		if err := os.WriteFile(wideFile, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wideFile, 0o644); err != nil {
			t.Fatal(err)
		}

		out.Reset()
		errb.Reset()
		if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor"}); rc != 1 {
			t.Fatalf("doctor (wide file): rc=%d want 1 (out=%q err=%q)", rc, out.String(), errb.String())
		}
		if !strings.Contains(errb.String(), "--fix-permissions") {
			t.Errorf("doctor (wide file) stderr missing --fix-permissions hint: %q", errb.String())
		}

		out.Reset()
		errb.Reset()
		if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", "--fix-permissions"}); rc != 0 {
			t.Fatalf("doctor --fix-permissions: rc=%d want 0 (out=%q err=%q)", rc, out.String(), errb.String())
		}
		fi, err := os.Lstat(wideFile)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("wideFile still has group/other bits after --fix-permissions: %o", fi.Mode().Perm())
		}
	}
}
