package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
)

func TestEveryCommandHasAnInSessionDecision(t *testing.T) {
	for w := range commands {
		if _, ok := inSessionOf[w]; !ok {
			t.Errorf("%q: decide in inSessionOf what it does inside a mesh session", w)
		}
	}
	for w := range inSessionOf {
		if _, ok := commands[w]; !ok {
			t.Errorf("%q is in inSessionOf but isn't a command", w)
		}
	}
}

func inSessionRun(t *testing.T, words string, rest ...string) (string, bool) {
	t.Helper()
	t.Setenv("A4SX_MESH_SESSION", "1")
	var out, errb bytes.Buffer
	rc, done := refusedInSession(cli.Streams{Out: &out, Err: &errb}, words, rest)
	refused := rc == 1
	if refused != strings.Contains(errb.String(), cli.MeshTextInSession) || refused && !done {
		t.Fatalf("%s %q: rc %d, done %v, %q", words, rest, rc, done, errb.String())
	}
	return errb.String(), refused
}

func TestInSessionRefusals(t *testing.T) {
	for line, refused := range map[string]bool{
		"login": true, "logout": true, "launch": true, "cell attach": true, "agy-plugin|attach": true, "uninstall": true,
		"mesh me": true, "mesh cells": true, "mesh cell create": true, "mesh cell rename": true, "mesh cell revoke": true,

		"plugin|install|claude-code": false, "plugin|uninstall": false, "install": false, "update": false,
		"orchestrate": false, "cell detach": false, "cell autostart": false, "mesh cell stop": false,
		"mesh cell forget": false, "host-status": false, "agy-plugin|hook|session-start": false, "agy-plugin|mcp": false,
		"launch-hook|write-ask": false, "cd-plugin|mcp": false, "__version-plain": false, "__watchdog-sha256": false,
		"mcp-plugin|mcp|--harness|codex": false,
		"a-new-command":                  false, // TestEveryCommandHasAnInSessionDecision asks for the decision
	} {
		w := strings.Split(line, "|")
		if _, got := inSessionRun(t, w[0], w[1:]...); got != refused {
			t.Errorf("%s: refused %v, want %v", line, got, refused)
		}
	}
	t.Setenv("A4SX_MESH_SESSION", "")
	if _, done := refusedInSession(cli.Streams{}, "launch", nil); done {
		t.Error("refused outside a session")
	}
}

func TestHelpInASessionIsShownAndRunsNothing(t *testing.T) {
	isolateMain(t)
	t.Setenv("A4SX_MESH_SESSION", "1")
	old := launchDeps
	t.Cleanup(func() { launchDeps = old })
	launchDeps = func() launch.Deps { t.Error("launch ran"); return launch.Deps{SkipProxy: true} }
	lines := [][]string{{"launch", "--cell", "x", "--model", "--help"}, {"agy-plugin", "attach", "--as", "--help"},
		{"update", "--help"}, {"install", "-h"}, {"plugin", "install", "claude-code", "--help"},
		{"plugin", "install", "agy", "--plugin-root", "--help"}, {"plugin", "uninstall", "claude-desktop", "--help"}}
	for w, d := range inSessionOf {
		if d != sessionRuns && !switchedOff(w) {
			lines = append(lines, append(strings.Fields(w), "--help"))
		}
	}
	for _, argv := range lines {
		var out, errb bytes.Buffer
		if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc != 0 || errb.Len() != 0 || !strings.HasPrefix(out.String(), "usage: ") {
			t.Errorf("%q: rc %d, out %.80q, err %q", argv, rc, out.String(), errb.String())
		}
	}
}

func TestHelpIsNeverTheRefusedCommandItself(t *testing.T) {
	for w, d := range inSessionOf {
		if d == sessionRuns {
			continue
		}
		t.Setenv("A4SX_MESH_SESSION", "1")
		var out, errb bytes.Buffer
		if rc, done := refusedInSession(cli.Streams{Out: &out, Err: &errb}, w, []string{"--mesh", "--help"}); rc != 0 || !done || out.Len() == 0 {
			t.Errorf("%s --mesh --help: rc %d, done %v", w, rc, done)
		}
	}
}

func TestTheRerunLineShowsNoSecret(t *testing.T) {
	for _, rest := range [][]string{{"--token", "s3cret"}, {"--key=s3cret"}, {"a4sx_mcc_s3cret"}, {"https://u:s3cret@host/"}} {
		text, _ := inSessionRun(t, "mesh show", rest...)
		if strings.Contains(text, "s3cret") || !strings.Contains(text, cli.Prog+" mesh show\n") {
			t.Errorf("%q: %s", rest, text)
		}
	}
	if text, _ := inSessionRun(t, "mesh list", "my ring", "--protocol=x"); !strings.Contains(text, "mesh list 'my ring' --protocol=x\n") {
		t.Error(text)
	}
}
