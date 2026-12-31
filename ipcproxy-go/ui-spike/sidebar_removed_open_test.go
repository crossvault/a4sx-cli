package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// A removed cell that runs again is in the sidebar again.
func TestRemovedCellShowsWhileItRuns(t *testing.T) {
	ui, _, _ := twinUI(t, twinCell("worker", "msh_a", "ins_a"))
	sidebarScanWas := sidebarScanLocalChatsFn
	sidebarScanLocalChatsFn = nil
	t.Cleanup(func() { sidebarScanLocalChatsFn = sidebarScanWas })
	snap := func(state string) {
		c := twinCell("worker", "msh_a", "ins_a")
		c["local"] = map[string]any{"state": state}
		ui.mu.Lock()
		ui.snap = &status.Snapshot{Host: "pc", Flows: map[string]status.Flow{"worker": {Harness: "claude"}}, Cells: map[string]any{"cells": []any{c}}}
		ui.mu.Unlock()
	}
	shown := func() bool {
		return slices.ContainsFunc(ui.collectSidebarChats(sidebarPrefs{}), func(it SidebarChatItem) bool { return it.ID == "cell:msh_a/worker" })
	}
	snap("running")
	if !shown() {
		t.Fatal("not shown before")
	}
	if res := ui.SidebarChatDelete("cell:msh_a/worker", true, "ins_a"); !res.OK {
		t.Fatalf("%+v", res)
	}
	if shown() {
		t.Error("the list from before the removal brought it back")
	}
	next := func(state string) {
		seq := ui.nextSnapSeq()
		snap(state)
		ui.mu.Lock()
		ui.snapStartedSeq = seq
		ui.mu.Unlock()
	}
	if next("stopped"); shown() {
		t.Error("removed and stopped, but shown")
	}
	if next("running"); !shown() {
		t.Error("it runs again, but isn't shown")
	}
	ui.cellsRemovedAt = nil // the app was started anew
	if !shown() {
		t.Error("it isn't shown after a new start of the app")
	}
}

// "Open in Claude Code" opens a terminal, and a failed or a second click leaves no copy of the chat behind.
func TestOpenChatPlainUsesATerminal(t *testing.T) {
	openWas, lookWas := openTerminalScrubbedFn, resumeLookPathFn
	resetSidebarResumeCooldown()
	t.Cleanup(func() { openTerminalScrubbedFn, resumeLookPathFn = openWas, lookWas; resetSidebarResumeCooldown() })
	ui, paths := newTestSidebarLaunchUI(t)
	hist, _ := writeTestClaudeHistory(t, t.TempDir(), "plain.jsonl")
	dir := t.TempDir()
	copies := func() (n int) {
		_ = filepath.WalkDir(paths.ClaudeDir, func(p string, _ os.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, ".jsonl") {
				n++
			}
			return nil
		})
		return n
	}
	bin := filepath.Join(dir, "claude.exe")
	resumeLookPathFn = func(string) (string, error) { return "", os.ErrNotExist }
	t.Setenv("USERPROFILE", dir)
	t.Setenv("LOCALAPPDATA", dir)
	if res := ui.OpenChatPlain("plain", hist, dir, "Claude Code"); res.OK || copies() != 0 {
		t.Errorf("without Claude Code: %+v, %d copies", res, copies())
	}
	resumeLookPathFn = func(string) (string, error) { return bin, nil }
	if res := ui.OpenChatPlain("plain", hist, filepath.Join(dir, "gone"), "Claude Code"); res.OK || res.Error != SidebarOpenPlainNoFolderErr || copies() != 0 {
		t.Errorf("without the folder: %+v, %d copies", res, copies())
	}
	openTerminalScrubbedFn = func(string, string, []string) error { return os.ErrPermission }
	if res := ui.OpenChatPlain("plain", hist, dir, "Claude Code"); res.OK || copies() != 0 {
		t.Errorf("no terminal: %+v, %d copies", res, copies())
	}
	var got []string
	openTerminalScrubbedFn = func(d, exe string, args []string) error { got = append([]string{d, exe}, args...); return nil }
	res := ui.OpenChatPlain("plain", hist, dir, "Claude Code")
	if !res.OK || !slices.Equal(got, []string{dir, bin, "--resume", res.SessionID}) || copies() != 1 {
		t.Errorf("%+v, terminal got %q, %d copies", res, got, copies())
	}
	if res := ui.OpenChatPlain("plain", hist, dir, "Claude Code"); res.OK || res.Error != SidebarOpenPlainAlreadyErr || copies() != 1 {
		t.Errorf("second click: %+v, %d copies", res, copies())
	}
}
