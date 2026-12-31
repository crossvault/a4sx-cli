package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

const againMesh = "msh_0123456789abcdef"

// againStore stores a cell in a state folder of the test's own; folder "" means that it never had a conversation.
func againStore(t *testing.T, name, id, folder string) {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), againMesh)
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"base": "https://example.invalid", "scopes": []string{"mesh:join"}, "meshes": []string{againMesh},
		"cells": []string{id}, "name": name, "instance_id": id})
	for file, data := range map[string][]byte{name + ".json": meta, name + ".key": []byte("made-up\n")} {
		if err := cli.WritePrivate(filepath.Join(dir, file), data); err != nil {
			t.Fatal(err)
		}
	}
	if folder != "" {
		againEntry(t, name, id, folder, "") // as an older a4sx writes it
	}
}

func againEntry(t *testing.T, name, id, folder, program string) {
	t.Helper()
	entry := map[string]any{"sid": "11111111-2222-3333-4444-555555555555", "cwd": folder, "at": 1_800_000_000}
	if program != "" {
		entry["program"] = program
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "cells": map[string]any{id: entry}})
	dir := launch.AgentStateDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, launch.CellLastSessionFile), raw); err != nil {
		t.Fatal(err)
	}
}

func againBind(t *testing.T, sid, name, id, harness string) {
	t.Helper()
	if _, err := ccattach.Bind(sid, ccattach.Entry{Name: name, MeshID: againMesh, InstanceID: id, Harness: harness}, "/", nil, nil); err != nil {
		t.Fatal(err)
	}
}

func againFolder(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// againRecord writes down a start as launch does: the record, and the cell's snapshot.
func againRecord(t *testing.T, name, id string, change func(*launch.StartRecord)) launch.StartRecord {
	t.Helper()
	r := launch.StartRecord{At: 1_800_000_000, Kind: launch.StartWindow, Version: "1.0.3", Mode: "default", Settings: "/settings", Flags: []string{"--local-login"}, Sandbox: true}
	change(&r)
	if r.FolderID == "" {
		r.FolderID = launch.FolderID(r.Folder)
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "cells": map[string]any{id: r}})
	dir := launch.AgentStateDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, "cell-last-start.json"), raw); err != nil {
		t.Fatal(err)
	}
	againSnapshot(t, name, againMesh, 77)
	return r
}

// againSnapshot writes the cell's snapshot as Go's launch does.
func againSnapshot(t *testing.T, name, mesh string, pid int) {
	t.Helper()
	if err := launch.WriteDiagnoseSnapshot(againOverlay(t, name), launch.DiagnoseSnapshot{Cell: name, MeshID: mesh, HarnessPID: pid}); err != nil {
		t.Fatal(err)
	}
}

// againPython writes it as the Python a4sx does, whichever program it starts. The record of Go's launch stays.
func againPython(t *testing.T, name string) {
	t.Helper()
	if err := cli.WritePrivate(filepath.Join(againOverlay(t, name), launch.DiagFile), []byte(`{"v":1,"agent":"`+name+`","cli":"1.0.5","at":"2026-12-24T12:00:00Z","launch":{"cell":"`+name+`"},"meshes":[]}`)); err != nil {
		t.Fatal(err)
	}
}

func againOverlay(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(cli.StateA4sx(), "harness", name, "claude")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAgainTerminalCells(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const id = "ins_00000000000000a1"
	work, other := againFolder(t), t.TempDir()
	againStore(t, "alpha", id, other)
	target := func() (againCell, openagain.Target) {
		t.Helper()
		cells := againCells([]string{id})
		ts := againTargets(cells, func(string) bool { return false })
		if len(cells) != 1 || len(ts) != 1 {
			t.Fatalf("%+v %+v", cells, ts)
		}
		return cells[0], ts[0]
	}
	in := func(r *launch.StartRecord) { r.Folder = work }
	r := againRecord(t, "alpha", id, in)
	c, tg := target()
	if tg.Held != "" || tg.Start == "" || c.Folder != work {
		t.Fatalf("%+v", tg)
	}
	dir, args, err := againLaunch(c, tg)
	want := []string{"launch", "--cell", "alpha", "--mesh", againMesh, "--hold-window", "--local-login", "--only-in-sandbox", "--only-in-mode", "default", "--only-in-folder", r.FolderID, "--only-with-settings", "SETTINGS"}
	if i := slices.Index(args, "--only-with-settings"); i > 0 {
		want[slices.Index(want, "SETTINGS")] = args[i+1] // made from the path; launch's own test reads it back
	}
	if err != nil || dir != work || !slices.Equal(args, want) {
		t.Fatalf("%q %q %v", dir, args, err)
	}

	// started in another way right after the look: a4sx still starts what was compared with the tick
	againRecord(t, "alpha", id, func(r *launch.StartRecord) { in(r); r.Mode, r.ModeFlag = "bypassPermissions", "bypassPermissions" })
	wide, now := target()
	if _, args, _ = againLaunch(wide, tg); !slices.Equal(args, want) {
		t.Errorf("%q", args)
	}
	if now.Asked = true; now.Start == tg.Start {
		t.Error("the same start?")
	}
	if _, args, _ = againLaunch(wide, now); !slices.Equal(args, []string{"launch", "--cell", "alpha", "--mesh", againMesh, "--hold-window", "--local-login", "--only-in-sandbox", "--", "--permission-mode", "bypassPermissions"}) {
		t.Errorf("asked for: %q", args)
	}

	for why, c := range map[string]struct {
		held   string
		change func(*launch.StartRecord)
	}{
		"more in the command": {openagain.HeldExtras, func(r *launch.StartRecord) { r.Other = true }},
		"no window":           {openagain.HeldBackground, func(r *launch.StartRecord) { r.Kind = launch.StartBackground }},
		"mode not known":      {openagain.HeldUnknown, func(r *launch.StartRecord) { r.Mode = launch.ModeUnknown }},
		"damaged":             {openagain.HeldUnknown, func(r *launch.StartRecord) { r.Kind = "x" }},
	} {
		againRecord(t, "alpha", id, func(r *launch.StartRecord) { in(r); c.change(r) })
		held := c.held
		c, tg := target()
		if tg.Held != held || tg.Start != "" || c.Folder != other {
			t.Errorf("%s: %+v in %s", why, tg, c.Folder)
		}
		if _, _, err := againLaunch(c, tg); err == nil {
			t.Errorf("%s: opened by itself", why)
		}
	}

	// "Open now" for a start that can't be repeated: the same command, only without the mode
	flags := func(r *launch.StartRecord) {
		in(r)
		r.Flags = []string{"--local-login", "--no-presets", "--auto-allow-ipc-messages", "--mesh-reduced-isolation", "--no-update-notice", "--model", "opus"}
	}
	againRecord(t, "alpha", id, func(r *launch.StartRecord) { flags(r); r.Mode, r.ModeFlag = "plan", "plan" })
	c, now = target()
	now.Asked = true
	_, known, err := againLaunch(c, now)
	i := slices.Index(known, "--")
	if err != nil || i < 0 || !slices.Equal(known[i:], []string{"--", "--permission-mode", "plan"}) {
		t.Fatalf("%q %v", known, err)
	}
	for why, change := range map[string]func(*launch.StartRecord){
		"mode not known": func(r *launch.StartRecord) { r.Mode = launch.ModeUnknown },
		"a policy may decide it": func(r *launch.StartRecord) {
			r.Mode, r.ModeWhy, r.ModeFlag = launch.ModeUnknown, launch.ModePolicy, "plan"
		},
		"settings not clear": func(r *launch.StartRecord) { r.Mode, r.ModeWhy = launch.ModeUnknown, launch.ModeSettings },
		"settings damaged": func(r *launch.StartRecord) {
			r.Mode, r.ModeWhy, r.BadFile = launch.ModeUnknown, launch.ModeDamaged, filepath.Join(work, "settings.json")
		},
		"a mode nobody knows": func(r *launch.StartRecord) { r.Mode, r.ModeFlag = launch.ModeUnknown, launch.ModeUnknown },
		"more in the command": func(r *launch.StartRecord) { r.Other = true },
		"no window":           func(r *launch.StartRecord) { r.Kind = launch.StartBackground },
	} {
		againRecord(t, "alpha", id, func(r *launch.StartRecord) { flags(r); change(r) })
		c, tg := target()
		if tg.Held == "" || tg.Start != "" {
			t.Errorf("%s: %+v", why, tg)
		}
		tg.Asked = true
		if _, args, err := againLaunch(c, tg); err != nil || !slices.Equal(args, known[:i]) {
			t.Errorf("%s: %q, not %q %v", why, args, known[:i], err)
		}
	}

	// a4sx refused this start since: it stays the same start, and the reason is at hand
	againRecord(t, "alpha", id, func(r *launch.StartRecord) {
		in(r)
		r.Refused = &launch.Refusal{At: 5, Why: launch.StartMode}
	})
	if c, no := target(); no.Held != "" || no.Start != tg.Start || no.Refused != "mode:5" || c.Refused == nil || tg.Refused != "" {
		t.Errorf("refused: %+v", no)
	}
	for _, bad := range []launch.Refusal{{At: 5, Why: "x"}, {Why: launch.StartMode}, {At: 5, Why: launch.StartMode, BadFile: "/settings.json"}, {At: 5, Why: launch.ModeDamaged, BadFile: "/etc/passwd"}} {
		againRecord(t, "alpha", id, func(r *launch.StartRecord) { in(r); r.Refused = &bad })
		if _, no := target(); no.Refused != "" || no.Held != openagain.HeldUnknown {
			t.Errorf("nothing that launch writes: %+v", no)
		}
	}

	// a4sx's own start of a chat whose mode nobody had named, and what came after it: still what was ticked
	againRecord(t, "alpha", id, func(r *launch.StartRecord) { in(r); r.Mode = launch.ModeUnnamed })
	_, unnamed := target()
	for refused, chat := range map[*launch.Refusal]string{nil: "", {At: 5, Why: launch.StartMode}: "", {At: 6, Why: launch.StartMode}: launch.ChatUnknown} {
		againRecord(t, "alpha", id, func(r *launch.StartRecord) {
			in(r)
			r.Agreed, r.Refused, r.Chat = launch.ModeUnnamed, refused, chat
		})
		held := map[bool]string{true: openagain.HeldChat}[chat != ""]
		if c, now := target(); now.Start != unnamed.Start || now.Start == tg.Start || now.Refused != refused.Mark() || now.Held != held || c.Last == nil {
			t.Errorf("agreed, %+v, %q: %+v", refused, chat, now)
		}
	}

	// which conversation it was isn't known: a4sx doesn't open one by itself, and nothing else about the start changes
	againRecord(t, "alpha", id, func(r *launch.StartRecord) { in(r); r.Chat = launch.ChatUnknown })
	if c, lost := target(); lost.Held != openagain.HeldChat || lost.Start != tg.Start || c.Folder != work {
		t.Errorf("the conversation isn't known: %+v", lost)
	}

	againRecord(t, "alpha", id, in)
	if err := os.RemoveAll(work); err != nil {
		t.Fatal(err)
	}
	if c, tg = target(); tg.Held != openagain.HeldFolder {
		t.Errorf("without its folder: %+v", tg)
	}
	for _, tg.Asked = range []bool{false, true} {
		if _, _, err := againLaunch(c, tg); !errors.Is(err, errAgainNoFolder) {
			t.Errorf("without its folder: %v", err)
		}
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, tg = target(); tg.Held != openagain.HeldSwapped {
		t.Errorf("another folder with its name: %+v", tg)
	}
	if _, _, err := againLaunch(c, tg); !errors.Is(err, errAgainGone) {
		t.Errorf("swapped folder launched automatically: %v, want %v", err, errAgainGone)
	}
}

// The Python a4sx starts other programs too, and leaves the record of Go's launch as it is: a4sx would open Claude Code
// instead of what ran there last.
func TestAgainOnlyWhatRanLast(t *testing.T) {
	const alpha = "ins_00000000000000a1"
	for _, c := range []struct {
		program        string // in the cell's entry; "": an older a4sx wrote it
		python         bool   // the Python a4sx made the last start
		itself, claude bool   // a4sx opens it by itself; Claude Code ran last
	}{{"", false, true, true}, {"claude-code", false, true, true}, {"", true, false, false}, {"opencode", true, false, false}, {"claude-code", true, false, true},
		{"opencode", false, false, false}, {"another", false, false, false}} {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		work := againFolder(t)
		againStore(t, "alpha", alpha, work)
		start := againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder = work }).Key()
		now := time.Unix(1_800_000_000, 0)
		sys := &againFake{}
		if err := openagain.New(cli.StateA4sx(), cli.StateHome(), sys, func() time.Time { return now }).SetChoice(true, []string{alpha}, map[string]string{alpha: start}); err != nil {
			t.Fatal(err)
		}
		before := sys.Targets([]string{alpha})[0]
		if againEntry(t, "alpha", alpha, work, c.program); c.python {
			againPython(t, "alpha")
		}
		e := openagain.New(cli.StateA4sx(), cli.StateHome(), sys, func() time.Time { return now }) // the next sign-in
		for end := now.Add(10 * time.Minute); now.Before(end); now = now.Add(5 * time.Second) {
			e.Tick()
		}
		now1 := againCells([]string{alpha})[0]
		_, _, err := againLaunch(now1, before) // looked up before the other start
		if now1.Claude != c.claude || now1.Folder != work {
			t.Errorf("%+v: %+v", c, now1)
		}
		if c.itself {
			if len(sys.opened) == 0 || err != nil || now1.Last == nil {
				t.Errorf("%+v: opened %q, %v, %+v", c, sys.opened, err, now1)
			}
		} else if len(sys.opened) != 0 || !errors.Is(err, errAgainGone) || now1.Last != nil || now1.Partly != nil || now1.Held != openagain.HeldUnknown {
			t.Errorf("%+v: opened %q, %v, %+v", c, sys.opened, err, now1)
		}
		before.Asked = true // the person's own click
		if _, args, err := againLaunch(now1, before); (err == nil) != c.claude || c.claude && !c.itself && !slices.Equal(args, launch.OpenArgs("alpha", againMesh)) {
			t.Errorf("%+v: %q %v", c, args, err)
		}
	}
}

// Two cells that work in one folder are two windows, each with its own start.
func TestAgainTwoCellsInOneFolder(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const one, two = "ins_00000000000000a1", "ins_00000000000000b2"
	work := againFolder(t)
	for name, id := range map[string]string{"one": one, "two": two} {
		againStore(t, name, id, work)
		againRecord(t, name, id, func(r *launch.StartRecord) { r.Folder, r.Flags = work, []string{"--model", name} })
	}
	cells := againCells([]string{one, two})
	ts := againTargets(cells, func(string) bool { return false })
	if len(ts) != 2 || ts[0].Key == ts[1].Key || ts[0].Start == ts[1].Start || ts[0].Held+ts[1].Held != "" {
		t.Fatalf("%+v", ts)
	}
	for i, name := range []string{"one", "two"} {
		if dir, args, err := againLaunch(cells[i], ts[i]); err != nil || dir != work || args[2] != name || !slices.Contains(args, name) {
			t.Errorf("%s: %s %q %v", name, dir, args, err)
		}
	}
}

// The person set the connection not to come back: a tick doesn't overrule that.
func TestAgainAConnectionThatStaysAway(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const one, two = "ins_00000000000000a1", "ins_00000000000000b2"
	for name, id := range map[string]string{"one": one, "two": two} {
		againStore(t, name, id, "")
		againBind(t, "sess-"+name, name, id, cli.ClaudeDesktopHarness)
	}
	held := func(ids ...string) string {
		t.Helper()
		ts := againTargets(againCells(ids), func(string) bool { return true })
		if len(ts) != 1 {
			t.Fatalf("%+v", ts)
		}
		return ts[0].Held
	}
	if got := held(one, two); got != "" {
		t.Errorf("held: %q", got)
	}
	path := filepath.Join(ccattach.Root(), "bindings.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	set := func(value string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		entry := doc["sessions"].(map[string]any)["sess-one"].(map[string]any)
		delete(entry, "comes_back_after_restart")
		if value != "" {
			entry["comes_back_after_restart"] = value == "true"
		}
		text, _ := json.Marshal(doc)
		if err := cli.WritePrivate(path, text); err != nil {
			t.Fatal(err)
		}
	}
	for value, want := range map[string]string{"true": "", "": "", "false": openagain.HeldOff} {
		if set(value); held(one) != want {
			t.Errorf("%q: %q", value, held(one))
		}
	}
	set("false")
	if held(one, two) != "" || held(two, one) != "" {
		t.Error("the other chat of the same program is still wanted")
	}
}
