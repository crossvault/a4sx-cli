package main

import (
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestSubcommandHelpExitsZeroWithoutMigrationOrNetwork(t *testing.T) {
	isolateMain(t)
	lib, legacy := writeLegacyLib(t)
	rt := withHealthz(t, "")

	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"mesh", "--help"}, "list the cells stored on this computer"},
		{[]string{"mesh", "-h"}, "usage: a4sx mesh"},
		{[]string{"mesh", "list", "--help"}, "--mine"},
		{[]string{"mesh", "show", "-h"}, "usage: a4sx mesh show"},
		{[]string{"mesh", "me", "--help"}, "usage: a4sx mesh me"},
		{[]string{"mesh", "usage", "--help"}, "usage: a4sx mesh usage"},
		{[]string{"mesh", "cells", "--help"}, "fetch fresh relay usage from the server"},
		{[]string{"mesh", "cell", "stop", "--help"}, "usage: a4sx mesh cell stop [-h] [--mesh MESH] <name>"},
		{[]string{"cell", "--help"}, "autostart             choose whether a cell comes back after a restart"},
		{[]string{"cell", "--help"}, "detach                detach a stopped cell from this computer"},
		{[]string{"cell", "-h"}, "usage: a4sx cell"},
		{[]string{"cell", "attach", "--help"}, "which harness the session runs: claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, or chatgpt (also: claude, agy)"},
		{[]string{"cell", "attach", "-h"}, "--target-session SID"},
		{[]string{"cell", "autostart", "--help"}, "Turn after-restart recovery on or off for a cell on this computer."},
		{[]string{"cell", "detach", "--help"}, "Detach a stopped cell from this computer (removes its local binding and its after-restart entry; keeps its stored key)."},
		{[]string{"cell", "detach", "-h"}, "usage: a4sx cell detach [-h] --as NAME [--mesh MESH_ID] [--json]"},
		{[]string{"cell", "diagnose", "-h"}, "usage: a4sx cell diagnose [-h] [--json] [--cell CELL] [peer]"},
		{[]string{"plugin", "--help"}, "usage: a4sx plugin"},
		{[]string{"plugin", "-h"}, "usage: a4sx plugin"},
		{[]string{"plugin", "install", "--help"}, "usage: a4sx plugin install"},
		{[]string{"agy-plugin", "--help"}, "usage: a4sx agy-plugin"},
		{[]string{"agy-plugin", "-h"}, "run the Antigravity MCP stdio server"},
		{[]string{"login", "--help"}, "usage: a4sx login"},
		{[]string{"login", "-h"}, "usage: a4sx login"},
		{[]string{"logout", "--help"}, "try to revoke this computer's stored credential on the server, then delete it."},
		{[]string{"logout", "-h"}, "does not sign out other devices"},
	}

	for _, tc := range cases {
		var out, errb strings.Builder
		rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
		if rc != 0 {
			t.Errorf("%v: rc=%d, want 0 (out=%q err=%q)", tc.argv, rc, out.String(), errb.String())
			continue
		}
		if errb.Len() != 0 {
			t.Errorf("%v: unexpected stderr %q", tc.argv, errb.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: stdout %q does not contain %q", tc.argv, out.String(), tc.want)
		}
	}

	if b, _ := os.ReadFile(lib); string(b) != legacy || len(rt.hosts) != 0 {
		t.Fatalf("subcommand help migrated config or contacted network: lib=%s hosts=%v", b, rt.hosts)
	}

	// Single source of truth: `a4sx cell attach --help` must match attachcmd.Help() verbatim.
	var attachOut, attachErr strings.Builder
	if rc := run(cli.Streams{Out: &attachOut, Err: &attachErr}, []string{"cell", "attach", "--help"}); rc != 0 || attachErr.Len() != 0 || attachOut.String() != attachcmd.Help() {
		t.Fatalf("cell attach --help diverged from attachcmd.Help(): rc=%d err=%q got=%q want=%q", rc, attachErr.String(), attachOut.String(), attachcmd.Help())
	}

	// `a4sx agy-plugin --help` must print agy-plugin-specific help, not top-level `a4sx` help.
	var agyOut, agyErr strings.Builder
	if rc := run(cli.Streams{Out: &agyOut, Err: &agyErr}, []string{"agy-plugin", "--help"}); rc != 0 || agyErr.Len() != 0 {
		t.Fatalf("agy-plugin --help: rc=%d err=%q", rc, agyErr.String())
	}
	if agyOut.String() == cli.GoHelpText() {
		t.Fatalf("agy-plugin --help printed top-level cli.GoHelpText() instead of agy-plugin help")
	}
	for _, want := range []string{"usage: a4sx agy-plugin", "hook", "mcp", "attach"} {
		if !strings.Contains(agyOut.String(), want) {
			t.Errorf("agy-plugin --help missing %q in %q", want, agyOut.String())
		}
	}

	// `a4sx install --help` and `a4sx update --help` must print subcommand-specific help, not top-level `a4sx` help.
	for _, sub := range []struct {
		argv  []string
		wants []string
	}{
		{[]string{"install", "--help"}, []string{"usage: a4sx install", "--dir", "--autostart", "--no-autostart", "--plugin", "--json"}},
		{[]string{"install", "-h"}, []string{"usage: a4sx install"}},
		{[]string{"update", "--help"}, []string{"usage: a4sx update", "--version", "--allow-downgrade", "--base", "--json"}},
		{[]string{"update", "-h"}, []string{"usage: a4sx update"}},
	} {
		var sOut, sErr strings.Builder
		if rc := run(cli.Streams{Out: &sOut, Err: &sErr}, sub.argv); rc != 0 || sErr.Len() != 0 {
			t.Fatalf("%v: rc=%d err=%q", sub.argv, rc, sErr.String())
		}
		if sOut.String() == cli.GoHelpText() {
			t.Fatalf("%v printed top-level cli.GoHelpText() instead of subcommand help", sub.argv)
		}
		for _, want := range sub.wants {
			if !strings.Contains(sOut.String(), want) {
				t.Errorf("%v missing %q in %q", sub.argv, want, sOut.String())
			}
		}
	}
}

func TestUpdateSubcommandHelpByOS(t *testing.T) {
	isolateMain(t)
	origOS := targetOSFunc
	t.Cleanup(func() { targetOSFunc = origOS })

	for _, goos := range []string{"windows", "linux", "darwin"} {
		targetOSFunc = func() string { return goos }
		var out, errb strings.Builder
		rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"update", "--help"})
		if rc != 0 || errb.Len() != 0 {
			t.Fatalf("goos=%s: rc=%d err=%q", goos, rc, errb.String())
		}
		got := out.String()
		if goos == "windows" {
			want := "On Windows, update through the desktop app (Settings \u2192 Host & Updates \u2192 Check for updates)."
			if !strings.Contains(got, want) {
				t.Errorf("goos=windows: stdout %q missing %q", got, want)
			}
			if strings.Contains(got, "signed release") {
				t.Errorf("goos=windows: stdout %q still mentions signed release", got)
			}
		} else {
			if got != cli.SubHelpUpdate {
				t.Errorf("goos=%s: stdout %q != cli.SubHelpUpdate %q", goos, got, cli.SubHelpUpdate)
			}
		}
	}
}

func TestApplyStampedVersionSources(t *testing.T) {
	origMarker := release.StampedVersionMarker
	origVer := version
	origCliVer := cli.Version
	t.Cleanup(func() {
		release.StampedVersionMarker = origMarker
		version = origVer
		cli.Version = origCliVer
	})

	// Case 1: main.version stamped directly via -X main.version=...
	release.StampedVersionMarker = "a4sx-release-stamp:unstamped"
	version = "0.59.194"
	cli.Version = "0.0.0-go"
	applyStampedVersion()
	if cli.Version != "0.59.194" {
		t.Fatalf("main.version stamp: cli.Version=%q, want 0.59.194", cli.Version)
	}

	// Case 2: release.StampedVersionMarker takes precedence
	release.StampedVersionMarker = "a4sx-release-stamp:0.59.195"
	version = "0.59.194"
	cli.Version = "0.0.0-go"
	applyStampedVersion()
	if cli.Version != "0.59.195" || version != "0.59.195" {
		t.Fatalf("marker stamp: cli.Version=%q version=%q, want 0.59.195", cli.Version, version)
	}

	// Case 3: placeholder 0.0.0-go is ignored
	release.StampedVersionMarker = "a4sx-release-stamp:unstamped"
	version = "0.0.0-go"
	cli.Version = "0.0.0-go"
	applyStampedVersion()
	if releaseVersion() == "0.0.0-go" {
		t.Fatalf("releaseVersion() returned placeholder 0.0.0-go")
	}
}

func TestMeshCreateSubcommandHelp(t *testing.T) {
	var meshOut, meshErr strings.Builder
	if rc := run(cli.Streams{Out: &meshOut, Err: &meshErr}, []string{"mesh", "--help"}); rc != 0 || meshErr.Len() != 0 {
		t.Fatalf("mesh --help: rc=%d err=%q", rc, meshErr.String())
	}
	if !strings.Contains(meshOut.String(), "  create                create a mesh\n") {
		t.Fatalf("mesh --help missing create subcommand line:\n%s", meshOut.String())
	}
	for _, argv := range [][]string{{"mesh", "create", "--help"}, {"mesh", "create", "-h"}} {
		var out, errb strings.Builder
		if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc != 0 || errb.Len() != 0 {
			t.Fatalf("%v: rc=%d err=%q", argv, rc, errb.String())
		}
		if out.String() != cli.SubHelpMeshCreate {
			t.Fatalf("%v mismatch:\ngot:\n%s\nwant:\n%s", argv, out.String(), cli.SubHelpMeshCreate)
		}
	}
}

func TestSubcommandHelpParityFixes(t *testing.T) {
	isolateMain(t)

	// 1. `mesh list --help` --mine matches Python amdx.py and Go's owner=me filter.
	var listOut, listErr strings.Builder
	if rc := run(cli.Streams{Out: &listOut, Err: &listErr}, []string{"mesh", "list", "--help"}); rc != 0 || listErr.Len() != 0 {
		t.Fatalf("mesh list --help: rc=%d err=%q", rc, listErr.String())
	}
	if !strings.Contains(listOut.String(), "only meshes you own") {
		t.Errorf("mesh list --help should describe --mine as owned meshes:\n%s", listOut.String())
	}
	if strings.Contains(listOut.String(), "only meshes you belong to") {
		t.Errorf("mesh list --help still contains stale 'only meshes you belong to':\n%s", listOut.String())
	}

	// 2. `cell --help` lists all registered cell subcommands.
	var cellOut, cellErr strings.Builder
	if rc := run(cli.Streams{Out: &cellOut, Err: &cellErr}, []string{"cell", "--help"}); rc != 0 || cellErr.Len() != 0 {
		t.Fatalf("cell --help: rc=%d err=%q", rc, cellErr.String())
	}
	for _, want := range []string{"attach", "autostart", "detach", "diagnose", "slow-down-replies", "status", "wake", "who"} {
		if !strings.Contains(cellOut.String(), "  "+want+" ") {
			t.Errorf("cell --help missing subcommand %q:\n%s", want, cellOut.String())
		}
	}

	// 3. `cli.SubHelpPlugin` matches `plugin --help` (pluginHelpText / mcpplugin.TextPluginCommandHelp).
	var pluginOut, pluginErr strings.Builder
	if rc := run(cli.Streams{Out: &pluginOut, Err: &pluginErr}, []string{"plugin", "--help"}); rc != 0 || pluginErr.Len() != 0 {
		t.Fatalf("plugin --help: rc=%d err=%q", rc, pluginErr.String())
	}
	if cli.SubHelpPlugin != pluginOut.String() {
		t.Errorf("cli.SubHelpPlugin diverged from plugin --help:\ngot:\n%s\nwant:\n%s", cli.SubHelpPlugin, pluginOut.String())
	}
}
