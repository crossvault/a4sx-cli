package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// againFake opens nothing; its targets come from a4sx's real files.
type againFake struct{ opened []string }

func (*againFake) SessionKey() string                { return "s1" }
func (*againFake) StartedBySignIn() bool             { return true }
func (*againFake) Away() bool                        { return false }
func (*againFake) OwnStartOff(openagain.Target) bool { return true }
func (*againFake) Targets(ids []string) []openagain.Target {
	return againTargets(againCells(ids), func(kind string) bool { return kind == cli.ClaudeDesktopHarness })
}
func (*againFake) Look(openagain.Target) openagain.Look {
	return openagain.Look{State: openagain.Missing}
}
func (f *againFake) Open(t openagain.Target) error {
	f.opened = append(f.opened, t.Key)
	return errors.New("refused")
}

func TestOpenAgainIsOffByDefault(t *testing.T) {
	ui, item, _ := macLoginItemUI(t)
	ui.again.start() // must not fail
	for _, v := range []AgainView{ui.OpenAgain(), ui.SaveOpenAgain([]AgainPick{{Cell: "ins_1"}}), ui.OpenAgainNow("ins_1")} {
		if v.Available || v.Rows == nil || *item {
			t.Fatalf("%+v, login item %v", v, *item)
		}
	}
	if _, err := os.Stat(filepath.Join(cli.StateA4sx(), "open-again.json")); !os.IsNotExist(err) {
		t.Fatalf("something was saved: %v", err)
	}
}

// The list, saving and "Open now", on every system: the entry that starts a4sx at sign-in is a made-up one.
func TestOpenAgainWindow(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	ui, item, stays := newUI(status.Amdx{}, nil, false), new(bool), false
	picks := func(cells ...string) (out []AgainPick) {
		for _, c := range cells {
			out = append(out, AgainPick{Cell: c})
		}
		return out
	}
	const alpha, beta, gamma, delta = "ins_00000000000000a1", "ins_00000000000000b2", "ins_00000000000000c3", "ins_00000000000000d4"
	againStore(t, "alpha", alpha, t.TempDir())
	againStore(t, "beta", beta, "")
	againStore(t, "gamma", gamma, "")
	againStore(t, "delta", delta, "")
	againBind(t, "sess-beta-1", "beta", beta, cli.ClaudeDesktopHarness)
	againBind(t, "sess-gamma-1", "gamma", gamma, cli.CursorHarness)
	fake := &againFake{}
	made := func() {
		ui.again = newAgainUI(ui, fake)
		ui.again.atSignIn = func() map[string]any { return map[string]any{"enabled": *item} }
		ui.again.setSignIn = func(on bool) (st status.WatchdogStatus) {
			if *item = on && !stays; stays {
				st.Error = "sign_in_entry_still_off"
			}
			return st
		}
		ui.again.entry = func() (status.SignInEntry, error) { return status.SignInFine, nil }
	}
	made()

	row := func(v AgainView, id string) AgainRow {
		t.Helper()
		i := slices.IndexFunc(v.Rows, func(r AgainRow) bool { return r.Cell == id })
		if i < 0 {
			t.Fatalf("no row for %s: %+v", id, v)
		}
		return v.Rows[i]
	}
	v := ui.OpenAgain()
	if !v.Available || v.Error != "" || v.StartsAtLogin || len(v.Rows) != 4 {
		t.Fatalf("%+v", v)
	}
	for _, want := range []AgainRow{
		{Cell: alpha, Name: "alpha", Terminal: true, State: openagain.RowHeld, Why: openagain.HeldUnknown, Never: openagain.HeldUnknown, NoProgram: true, Changed: []string{}},
		{Cell: beta, Name: "beta", App: cli.ClaudeDesktopHarness, State: openagain.RowNotOpen, Changed: []string{}},
		{Cell: gamma, Name: "gamma", App: cli.CursorHarness, State: openagain.RowCant, Changed: []string{}},
		{Cell: delta, Name: "delta", State: openagain.RowCant, Changed: []string{}},
	} {
		if got := row(v, want.Cell); !reflect.DeepEqual(got, want) {
			t.Errorf("row %+v, want %+v", got, want)
		}
	}

	// saving a tick switches a4sx's own start on; taking the last one away leaves it as it is
	if v = ui.SaveOpenAgain(picks(beta)); v.Error != "" || !v.StartsAtLogin || !*item || !row(v, beta).Ticked || row(v, alpha).Ticked {
		t.Fatalf("saved: %+v", v)
	}
	if v = ui.SaveOpenAgain(nil); v.Error != "" || !*item || row(v, beta).Ticked {
		t.Fatalf("cleared: %+v", v)
	}
	// macOS keeps it off: the choice is saved, and the window says what's missing
	*item, stays = false, true
	if v = ui.SaveOpenAgain(picks(alpha)); v.Error != "sign_in" || v.Detail != "sign_in_entry_still_off" || !row(v, alpha).Ticked {
		t.Fatalf("still off: %+v", v)
	}
	if len(fake.opened) != 0 {
		t.Fatalf("saving opened %v", fake.opened)
	}

	if v = ui.OpenAgainNow(beta); v.Error != "not_opened" || v.Detail != "refused" || row(v, beta).State != openagain.RowFailed || row(v, beta).Said != "refused" {
		t.Fatalf("open now: %+v", v)
	}
	if v = ui.OpenAgainNow(gamma); v.Error != "not_opened" || !slices.Equal(fake.opened, []string{"program:claude-desktop"}) {
		t.Fatalf("a kind a4sx can't open: %+v, opened %v", v, fake.opened)
	}

	// a start that can't be made again: each reason has its own word, and starting it once more in the same way isn't one
	work := againFolder(t)
	in := func(r *launch.StartRecord) { r.Folder = work }
	unknown := func(why string) func(r *launch.StartRecord) {
		return func(r *launch.StartRecord) { r.Mode, r.ModeWhy = launch.ModeUnknown, why }
	}
	for _, c := range []struct {
		want   string
		change func(r *launch.StartRecord)
	}{
		{openagain.HeldPolicy, unknown(launch.ModePolicy)},
		{openagain.HeldSettings, unknown(launch.ModeSettings)},
		{openagain.HeldDamaged, func(r *launch.StartRecord) {
			unknown(launch.ModeDamaged)(r)
			r.BadFile, r.BadKey = filepath.Join(work, "settings.json"), "permissions"
		}},
		{openagain.HeldUnknown, unknown("")}, // written before there was a reason
		{openagain.HeldExtras, func(r *launch.StartRecord) { r.Other = true }},
		{openagain.HeldExtras, func(r *launch.StartRecord) { r.Settings = "" }},
		{openagain.HeldExtras, func(r *launch.StartRecord) { r.Mode, r.ModeFlag = launch.ModeUnknown, launch.ModeUnknown }},
		{openagain.HeldBackground, func(r *launch.StartRecord) { r.Kind = launch.StartBackground }},
		{openagain.HeldPolicy, func(r *launch.StartRecord) { unknown(launch.ModePolicy)(r); r.Other = true }},
		{openagain.HeldExtras, func(r *launch.StartRecord) { unknown(launch.ModeSettings)(r); r.Other = true }},
	} {
		againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { in(r); c.change(r) })
		if a := row(ui.OpenAgain(), alpha); a.State != openagain.RowHeld || a.Why != c.want || a.Never != c.want || a.Start != "" || !a.Terminal || a.NoProgram || (a.BadFile != "") != (c.want == openagain.HeldDamaged) || (a.BadKey != "") != (a.BadFile != "") {
			t.Errorf("not %s: %+v", c.want, a)
		}
	}
	// the app names a damaged file, and shows nothing that stands in it
	broken := filepath.Join(work, "settings.json")
	if err := os.WriteFile(broken, []byte("{\"env\": made-up-secret-4711"), 0o600); err != nil {
		t.Fatal(err)
	}
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { in(r); unknown(launch.ModeDamaged)(r); r.BadFile = broken })
	if shown, _ := json.Marshal(ui.OpenAgain()); !strings.Contains(string(shown), "settings.json") || strings.Contains(string(shown), "4711") {
		t.Errorf("%s", shown)
	}
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	if got := whyNotAgain(&launch.StartRecord{Kind: launch.StartWindow, Mode: "default", Settings: "x", Other: true}); got != openagain.HeldNoNumber {
		t.Errorf("a folder without a number: %s", got)
	}

	// a terminal cell: what the person sees at the tick is what the tick is for
	againRecord(t, "alpha", alpha, in)
	made()
	a := row(ui.OpenAgain(), alpha)
	if a.Start == "" || a.Folder != work || a.Mode != "default" || a.Never != "" || a.Unasked || !a.Sandbox || a.State == openagain.RowHeld && a.Why != openagain.HeldChanged {
		t.Fatalf("%+v", a)
	}
	if a = row(ui.SaveOpenAgain([]AgainPick{{Cell: alpha, Start: &a.Start}}), alpha); a.State == openagain.RowHeld || len(a.Changed) != 0 {
		t.Fatalf("ticked: %+v", a)
	}
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { in(r); r.Mode = launch.ModeUnnamed })
	if a = row(ui.OpenAgain(), alpha); a.Mode != launch.ModeUnnamed || a.Never != "" || a.Unasked || a.Start == "" || !slices.Equal(a.Changed, []string{"mode"}) {
		t.Fatalf("nobody named a mode: %+v", a)
	}
	if a = row(ui.SaveOpenAgain([]AgainPick{{Cell: alpha, Start: &a.Start}}), alpha); a.State == openagain.RowHeld || len(a.Changed) != 0 {
		t.Fatalf("ticked so: %+v", a)
	}
	for agreed, held := range map[string]bool{launch.ModeUnnamed: false, "": true} { // started by a4sx itself, and by the person
		againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { in(r); r.Agreed = agreed })
		if a = row(ui.OpenAgain(), alpha); (a.State == openagain.RowHeld) != held || (len(a.Changed) != 0) != held || a.Mode != "default" {
			t.Fatalf("the settings say default by now, agreed %q: %+v", agreed, a)
		}
	}
	againRecord(t, "alpha", alpha, in)
	a = row(ui.OpenAgain(), alpha)
	if a = row(ui.SaveOpenAgain([]AgainPick{{Cell: alpha, Start: &a.Start}}), alpha); a.State == openagain.RowHeld {
		t.Fatalf("ticked as the normal mode: %+v", a)
	}
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) {
		in(r)
		r.Mode, r.ModeFlag, r.Sandbox = "bypassPermissions", "bypassPermissions", false
	})
	for _, v = range []AgainView{ui.OpenAgain(), ui.SaveOpenAgain(picks(alpha))} {
		if a = row(v, alpha); a.State != openagain.RowHeld || a.Why != openagain.HeldChanged || !slices.Equal(a.Changed, []string{"mode", "sandbox"}) || !a.Unasked || a.Sandbox {
			t.Fatalf("started without asking since: %+v", a)
		}
	}
	if a = row(ui.SaveOpenAgain([]AgainPick{{Cell: alpha, Start: &a.Start}}), alpha); a.State == openagain.RowHeld || len(a.Changed) != 0 {
		t.Fatalf("ticked again: %+v", a)
	}

	againPython(t, "alpha") // the window still shows "Open now", and the Python a4sx has started something there meanwhile
	fake.opened = nil
	if v = ui.OpenAgainNow(alpha); v.Error != "not_opened" || !row(v, alpha).NoProgram || row(v, alpha).Start != "" {
		t.Errorf("nobody knows which program ran there last: %+v", v)
	}

	file := filepath.Join(cli.StateA4sx(), "open-again.json")
	for want, text := range map[string]string{"unreadable": "{", "newer": `{"v":99}`} {
		if err := cli.WritePrivate(file, []byte(text)); err != nil {
			t.Fatal(err)
		}
		made()
		if v = ui.OpenAgain(); v.Error != want {
			t.Errorf("%s: %+v", want, v)
		}
		if v = ui.SaveOpenAgain(picks(beta)); (want == "newer") != (v.Error == "newer") {
			t.Errorf("saving over %s: %+v", want, v)
		}
	}
	if raw, _ := os.ReadFile(file); string(raw) != `{"v":99}` && strings.Contains(string(raw), "99") {
		t.Errorf("a newer file was changed: %s", raw)
	}
}

// Saving a tick with every kind of entry that starts a4sx at sign-in. The entry is a made-up one; after is what the switch
// makes of it.
func TestSaveOpenAgainAndTheSignInEntry(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	const cell = "ins_00000000000000b2"
	againStore(t, "beta", cell, "")
	againBind(t, "sess-beta-1", "beta", cell, cli.ClaudeDesktopHarness)
	type entry struct {
		on bool
		is status.SignInEntry
	}
	fine, none := entry{true, status.SignInFine}, entry{}
	ours, other, alone := entry{true, status.SignInOurs}, entry{true, status.SignInOther}, entry{true, status.SignInAlone}
	for _, c := range []struct {
		name         string
		before       entry
		after        entry
		fails        string // what the switch itself says
		writes       int
		want, detail string
	}{
		{"has the flag", fine, none, "", 0, "", ""},
		{"none, or switched off, or its program is gone", none, fine, "", 1, "", ""},
		{"none, and it stays off", none, none, "refused", 1, "sign_in", "refused"},
		{"none, and the switch reports an error", none, fine, "refused", 1, "sign_in", "refused"},
		{"none, and an older a4sx writes it", none, ours, "", 1, "sign_in_old", ""},
		{"ours without the flag", ours, fine, "", 1, "", ""},
		{"ours, written, with an error on the side", ours, fine, "refused", 1, "", ""},
		{"ours, still without it afterwards", ours, ours, "refused", 1, "sign_in_old", "refused"},
		{"ours, gone afterwards", ours, none, "", 1, "sign_in", ""},
		{"another copy's", other, fine, "", 0, "sign_in_other", ""},
		{"another copy's, nothing installed", alone, fine, "", 0, "sign_in_old", ""},
	} {
		ui, now, writes := newUI(status.Amdx{}, nil, false), c.before, 0
		ui.again = newAgainUI(ui, &againFake{})
		ui.again.atSignIn = func() map[string]any { return map[string]any{"enabled": now.on} }
		ui.again.entry = func() (status.SignInEntry, error) { return now.is, nil }
		ui.again.setSignIn = func(on bool) status.WatchdogStatus {
			if !on {
				t.Errorf("%s: switched off", c.name)
			}
			writes++
			now = c.after
			return status.WatchdogStatus{Error: c.fails}
		}
		// without a tick nothing is written or said
		if v := ui.SaveOpenAgain(nil); v.Error != "" || writes != 0 {
			t.Errorf("%s, no tick: %q, %d writes", c.name, v.Error, writes)
		}
		v := ui.SaveOpenAgain([]AgainPick{{Cell: cell}})
		if v.Error != c.want || v.Detail != c.detail || writes != c.writes {
			t.Errorf("%s: %q (%q), %d writes; want %q (%q), %d", c.name, v.Error, v.Detail, writes, c.want, c.detail, c.writes)
		}
		if len(v.Rows) != 1 || !v.Rows[0].Ticked {
			t.Errorf("%s: the choice wasn't kept: %+v", c.name, v.Rows)
		}
	}
}

// The reason stands in the record that launch wrote, so it's there after a new start of the app too.
func TestARefusedStartInTheWindow(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const alpha = "ins_00000000000000a1"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	bad := filepath.Join(work, ".claude", "settings.json")
	start := againRecord(t, "alpha", alpha, func(r *launch.StartRecord) {
		r.Folder, r.Refused = work, &launch.Refusal{At: 7, Why: launch.ModeDamaged, BadFile: bad, BadKey: "permissions"}
	}).Key()
	if err := cli.EnsurePrivateDir(cli.StateA4sx(), cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "session": "s1", "sign_in": true, "cells": []string{alpha},
		"targets": map[string]any{"cell:" + alpha: map[string]any{"tries": 1, "done": "failed", "why": openagain.WhyRefused}}})
	if err := cli.WritePrivate(filepath.Join(cli.StateA4sx(), "open-again-run.json"), raw); err != nil {
		t.Fatal(err)
	}
	ui := newUI(status.Amdx{}, nil, false)
	ui.again = newAgainUI(ui, &againFake{})
	if err := ui.again.engine.SetChoice(true, []string{alpha}, map[string]string{alpha: start}); err != nil {
		t.Fatal(err)
	}
	rows := ui.again.rows()
	if len(rows) != 1 || rows[0].State != openagain.RowFailed || rows[0].Why != "refused" || rows[0].Said != "damaged" || rows[0].BadFile != cli.Tilde(bad) ||
		rows[0].BadKey != "permissions" || rows[0].Tries != 1 || rows[0].Start == "" {
		t.Fatalf("%+v", rows)
	}
}

// againRefuses is a system on which launch refuses each start of a4sx's, and writes that down.
type againRefuses struct {
	againFake
	refuse func()
}

func (f *againRefuses) Open(t openagain.Target) error {
	f.opened = append(f.opened, t.Start)
	f.refuse()
	return nil
}

// Ticked when nobody had named a mode, whether a4sx has started it since or not: a refusal ends the tries, and the row says
// why, not that something changed.
func TestARefusedStartAgainOfAnUnnamedModeIsTriedOnce(t *testing.T) {
	const alpha = "ins_00000000000000a1"
	for _, agreed := range []string{"", launch.ModeUnnamed} {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		work := againFolder(t)
		againStore(t, "alpha", alpha, work)
		record := func(refused *launch.Refusal) launch.StartRecord {
			return againRecord(t, "alpha", alpha, func(r *launch.StartRecord) {
				if r.Folder, r.Mode, r.Agreed, r.Refused = work, launch.ModeUnnamed, agreed, refused; agreed != "" {
					r.Mode = "default"
				}
			})
		}
		start := record(nil).AsTicked().Key()
		now := time.Unix(1_800_000_000, 0)
		sys := &againRefuses{refuse: func() { record(&launch.Refusal{At: now.UnixNano(), Why: launch.StartMode}) }}
		ui := newUI(status.Amdx{}, nil, false)
		ui.again = newAgainUI(ui, sys)
		ui.again.engine = openagain.New(cli.StateA4sx(), cli.StateHome(), sys, func() time.Time { return now })
		if err := ui.again.engine.SetChoice(true, []string{alpha}, map[string]string{alpha: start}); err != nil {
			t.Fatal(err)
		}
		for end := now.Add(30 * time.Minute); now.Before(end); now = now.Add(5 * time.Second) {
			ui.again.engine.Tick()
		}
		if len(sys.opened) != 1 || sys.opened[0] != start {
			t.Errorf("agreed %q: opened %q", agreed, sys.opened)
		}
		rows := ui.again.rows()
		if len(rows) != 1 || rows[0].State != openagain.RowFailed || rows[0].Why != openagain.WhyRefused || rows[0].Said != launch.StartMode || rows[0].Tries != 1 || len(rows[0].Changed) != 0 {
			t.Errorf("agreed %q: %+v", agreed, rows)
		}
	}
}

// The command in the window names the person's own sign-in when the last start used it, also when that can't be repeated.
func TestAnAgainRowKnowsTheSignInOfTheLastStart(t *testing.T) {
	const alpha = "ins_00000000000000a1"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	ui := newUI(status.Amdx{}, nil, false)
	ui.again = newAgainUI(ui, &againFake{})
	knows := func(want bool, how string) {
		t.Helper()
		if rows := ui.again.rows(); len(rows) != 1 || rows[0].LocalLogin != want {
			t.Errorf("%s: %+v", how, rows)
		}
	}
	knows(false, "no record")
	for _, mode := range []string{"plan", launch.ModeUnknown} {
		for _, flags := range [][]string{{"--local-login"}, {"--no-presets"}} {
			againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder, r.Mode, r.Flags = work, mode, flags })
			knows(flags[0] == "--local-login", mode+" "+flags[0])
		}
	}
}

// What the window says, with the page's own code.
func TestOpenAgainWords(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\nconst AGAIN_APPS = ")
	part, _, ok2 := strings.Cut(rest, "\nfunction renderAgainRow(")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: the window wasn't found")
	}
	wordsPath := filepath.Join("testdata", "words-open-again.json")
	words, err := os.ReadFile(wordsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repo-root approval texts absent in this checkout (%s)", wordsPath)
		}
		t.Fatal(err)
	}
	cellBackPath := filepath.Join("testdata", "words-cell-back.json")
	cellBack, err := os.ReadFile(cellBackPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repo-root approval texts absent in this checkout (%s)", cellBackPath)
		}
		t.Fatal(err)
	}
	_, noProgram, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\nfunction noProgramText(")
	if noProgram, _, _ = strings.Cut(noProgram, "\n"); !ok {
		t.Fatal("assets/app.js: noProgramText wasn't found")
	}
	runPageCode(t, `
const approved = { ...(`+string(words)+`).texts, ...(`+string(cellBack)+`).texts };
const MOVE_APP_FIRST = "move";
const AGAIN_APPS = `+part+`
function noProgramText(`+noProgram+`
const eq = (got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) { console.log("got", got, "want", want); process.exit(1); } };
const cd = { app: "claude-desktop", state: "open" };
eq(againHow(cd), "a4sx opens Claude Desktop. You choose the chat there.");
eq(againHow({ app: "", terminal: true, state: "open" }), "Opens in a new terminal window and continues its last conversation.");
eq(againHow({ app: "cursor", state: "cant" }), "a4sx can't open Cursor for you yet.");
eq(againHow({ app: "cursor", state: "open" }), "a4sx opens Cursor. You choose the chat there.");
eq(againHow({ app: "chatgpt", state: "open" }), "a4sx opens ChatGPT. You choose the chat there.");
eq(againHow({ app: "claude-attach", state: "cant" }), "a4sx can't reopen this attached Claude Code chat by itself yet. Open it yourself in your terminal with claude --resume.");
eq(againHow({ app: "codex", state: "cant" }), "a4sx can't reopen this Codex chat by itself yet. Open it yourself in your terminal with codex resume.");
eq(againHow({ app: "codex-cli", state: "cant" }), "a4sx can't reopen this Codex chat by itself yet. Open it yourself in your terminal with codex resume.");
eq(againHow({ app: "codex-desktop", state: "cant" }), "a4sx can't reopen this Codex Desktop chat by itself yet. Open Codex yourself and pick the chat there.");
eq(againHow({ app: "opencode", state: "cant" }), "a4sx can't reopen this OpenCode chat by itself yet. Open it yourself in your terminal with opencode --session.");
eq(againHow({ app: "grok", state: "cant" }), "a4sx can't reopen this Grok Build chat by itself yet. Open it yourself in your terminal with grok --resume.");
eq(againHow({ app: "grok-build", state: "cant" }), "a4sx can't reopen this Grok Build chat by itself yet. Open it yourself in your terminal with grok --resume.");
eq(againHow({ app: "chatgpt", state: "cant" }), "a4sx can't reopen a specific ChatGPT chat by itself. Open ChatGPT yourself and pick the chat there.");
eq(againHow({ app: "chatgpt-codex", state: "cant" }), "a4sx can't reopen a specific ChatGPT or Codex chat by itself. Open the app yourself and pick the chat there.");
eq(againHow({ app: "", state: "cant" }), "Start this chat once with a4sx, then you can choose it here.");
const term = { name: "a", app: "", terminal: true, state: "not_open", start: "x", folder: "~/work", mode: "default", sandbox: true };
eq(againHow(term), "Opens in a new terminal window in ~/work and continues its last conversation. Permission mode: normal, asks first. The chat comes back in this mode, even if you switch to another one. What its settings already allow, it does without asking.");
eq(againHow({ ...term, policy: true }), "Opens in a new terminal window in ~/work and continues its last conversation. Permission mode, as far as a4sx can tell: normal, asks first. The chat comes back in this mode, even if you switch to another one. What its settings already allow, it does without asking.");
eq(againHow({ ...term, start: "", folder: "", mode: "" }), "Opens in a new terminal window and continues its last conversation.");
const open = { ...term, mode: "unnamed" };
eq(againHow(open), "Opens in a new terminal window in ~/work and continues its last conversation. Its settings name no permission mode. Claude Code then chooses one itself, often auto mode. a4sx opens this chat in the normal mode, which asks first, even if you switch to another one. What its settings already allow, it does without asking.");
eq(againHow({ ...open, policy: true }).includes(" conversation. As far as a4sx can tell, its settings name no permission mode. Claude Code "), true);
eq(againOther(open), { text: "If you want another mode, start the chat once with it, then tick it again. For example:", line: "a4sx launch --cell a -- --permission-mode auto" });
eq([againOther(term), againOther({ ...open, mode: "" }), againOther(cd)], [null, null, null]);
eq(againUnasked(open), []);
eq(againOpened([{ ...open, opened: true }]), "Opened by a4sx after you signed in: «a» (normal, asks first)");
eq(againHow({ ...term, mode: "auto", unasked: true }), "Opens in a new terminal window in ~/work and continues its last conversation. Permission mode: auto. The chat comes back in this mode, even if you switch to another one. If auto mode isn't available to you then, Claude Code uses the normal mode.");
eq(againUnasked(term), []);
const lost = { ...term, start: "", folder: "", mode: "", no_program: true, never: "unknown", why: "unknown" };
const lostText = approved["approved:cellBackNoProgram"].replace("{name}", "a");
for (const state of ["held", "closed", "stopped", "failed", "not_open", "waiting"]) {
  eq([state, againLines({ ...lost, state }), againOpenNow({ ...lost, state }), againLocked({ ...lost, state })], [state, [lostText], false, true]);
  eq([state, againOpenNow({ ...term, state })], [state, true]);
}
for (const state of ["open", "opening", "unknown"]) eq([state, againLines({ ...lost, state })[0], againOpenNow({ ...lost, state })], [state, againState({ state }), false]);
eq(againErrorText({ error: "not_opened", detail: "no_program" }), approved["approved:cellOpenNoProgram"]);
eq(againLines(cd), [againHow(cd), againState(cd)]);
const wide = { ...term, mode: "bypassPermissions", unasked: true };
eq(againUnasked(wide).length, 1);
eq(againHow(wide), "Opens in a new terminal window in ~/work and continues its last conversation. Permission mode: bypass permissions. The chat comes back in this mode, even if you switch to another one.");
eq(againUnasked({ ...wide, sandbox: false }).length, 2);
eq(againState({ ...term, state: "held", why: "changed", changed: ["mode", "sandbox"] }), "«a» waits, because it was last started with other settings: permission mode, sandbox. Start it, or tick it again.");
const noIdea = againState({ ...term, state: "held", why: "unknown" });
for (const why of ["off", "folder", "swapped", "often", "chat", "asks", "older", "policy", "settings", "damaged", "extras", "no_number", "background"]) {
  const say = againState({ ...term, state: "held", why, bad_file: "~/settings.json" });
  if (!say || say === noIdea || say.includes("undefined")) eq(why, "a sentence of its own");
}
// what the person can't change by starting it again never tells them to
for (const why of ["policy", "no_number"]) if (/start it/i.test(againState({ ...term, state: "held", why }))) eq(why, "no circle");
eq(againState({ ...term, state: "held", why: "settings" }).endsWith("a4sx launch --cell a -- --permission-mode default"), true);
const bad = { ...term, state: "held", why: "damaged", bad_file: "~/w/.claude/settings.json", bad_key: "" };
eq(againState(bad), "a4sx can't read this Claude Code settings file: ~/w/.claude/settings.json. Repair it, then start the chat again, and you can choose it here.");
eq(againState({ ...bad, bad_key: "permissions" }), "a4sx can't read this Claude Code settings file: ~/w/.claude/settings.json. «permissions» stands there twice. Repair it, then start the chat again, and you can choose it here.");
eq(againNever({ ...term, state: "open", start: "", never: "policy" }), againState({ ...term, state: "held", why: "policy" }));
eq([againNever({ ...term, state: "held", start: "", why: "policy", never: "policy" }), againNever(term), againNever(cd)], ["", "", ""]);
eq(againOpened([term, cd]), "");
eq(againOpened([{ ...wide, opened: true }, { name: "b", app: "claude-desktop", opened: true }]), "Opened by a4sx after you signed in: «a» (bypass permissions), «b»");
eq([againLocked(term), againLocked({ ...term, start: "" }), againLocked({ ...cd, state: "cant" }), againLocked(cd)], [false, true, true, false]);
for (const state of ["open", "opening", "waiting", "closed", "stopped", "not_open", "held", "unknown"]) if (!againState({ state })) eq(state, "a sentence");
const todo = "a4sx didn't open this chat by itself: it would start differently than when you ticked it, or a4sx can't tell. Choose \"Open now\" to start it yourself. After that you can tick it again if a4sx offers it.";
const no = { ...term, state: "failed", tries: 1, why: "refused" };
for (const said of ["", "x", "constructor"]) eq(againState({ ...no, said }), todo);
const fronts = ["mode", "folder", "settings", "unknown"].map((said) => againState({ ...no, said }));
if (new Set(fronts).size !== 4 || !fronts.every((s) => s.endsWith(" " + todo))) eq(fronts, "four sentences");
eq(againState({ ...no, said: "sandbox" }), "a4sx didn't open this chat: it ran in a sandbox before, and a4sx finds none on this computer now. If you want it without one, start it yourself in a terminal: a4sx launch --cell a");
eq(againState({ ...no, said: "sandbox", local_login: true }), "a4sx didn't open this chat: it ran in a sandbox before, and a4sx finds none on this computer now. If you want it without one, start it yourself in a terminal: a4sx launch --cell a --local-login");
eq(againState({ ...no, said: "sandbox", local_login: false }), againState({ ...no, said: "sandbox" }));
eq(againState({ ...no, said: "mode" }), "Claude Code's settings now start it in another permission mode. " + todo);
eq(againState({ ...no, said: "damaged", bad_file: "~/s.json", bad_key: "" }), "a4sx can't read this Claude Code settings file: ~/s.json. " + todo);
eq(againState({ ...no, said: "damaged", bad_file: "~/s.json", bad_key: "permissions" }), "a4sx can't read this Claude Code settings file: ~/s.json. «permissions» stands there twice. " + todo);
eq(againState({ state: "failed", tries: 3, why: "no_start" }), "Couldn't open it after 3 tries: nothing started.");
eq(againState({ state: "failed", tries: 0, why: "error", said: "ended" }), "Couldn't open it: it closed again at once.");
eq(againState({ state: "failed", tries: 0, why: "error", said: "refused:-600" }), "Couldn't open it: the system refused it (-600).");
for (const said of ["", "open /Users/x: kein Zugriff", "refused:x", "constructor"]) eq(againSaid(said), "the system refused it");
eq(againSaid("not_safe"), "other people on this computer can change its files");
eq(againSaid("no_folder:terminal"), "its folder isn't there any more");
eq(againSaid("older"), "the a4sx on this computer can't do this");
eq(againState({ state: "held", why: "older" }), "The a4sx on this computer can't check how this cell would start, so the cell waits until you start it yourself. A newer a4sx may be able to.");
eq(againErrorText({ error: "not_opened", detail: "gone" }), "Couldn't open it: a4sx doesn't know this chat any more.");
for (const error of ["unreadable", "newer", "not_saved", "sign_in", "sign_in_other", "sign_in_old", "busy", "not_opened"]) if (!againErrorText({ error, detail: "x" })) eq(error, "a sentence");
eq(againErrorText({ error: "" }), "");
for (const [error, id] of [["sign_in_other", "signInOther"], ["sign_in_old", "signInOld"]]) eq(againErrorText({ error }), approved["approved:" + id]);
eq(againErrorText({ error: "sign_in", needs_move: true }), "Your choice is saved. move");
const v = { rows: [cd, cd], starts_at_login: false, needs_move: false };
eq(againNotes(v, 1).slice(1), ["Claude Desktop is one app: choosing one of its chats opens it for all of them.", "Saving also makes a4sx start when you sign in."]);
eq(againNotes({ ...v, rows: [cd] }, 0).length, 1);
eq(againNotes({ ...v, rows: [cd], needs_move: true }, 1)[1], "move");
eq(againNotes({ ...v, rows: [cd], starts_at_login: true }, 1).length, 1);
for (const proto of ["constructor", "toString", "__proto__"]) {
  eq(againAppName({ app: proto }), proto);
  eq(againMode({ mode: proto }).includes("Permission mode: " + proto + "."), true);
  eq(againOpened([{ name: "a", mode: proto, opened: true }]), "Opened by a4sx after you signed in: «a» (" + proto + ")");
  eq(againHeld({ name: "a", changed: [proto] }, "changed").includes(": " + proto + "."), true);
  eq(againHeld({ name: "a" }, proto), noIdea);
  eq(againState({ state: "failed", tries: 0, why: proto }), "Couldn't open it.");
  eq(againNotes({ rows: [{ app: proto, state: "open" }, { app: proto, state: "open" }] }, 0)[1], proto + " is one app: choosing one of its chats opens it for all of them.");
}
`)
}

// Pure-Go check (works without Node.js) that the openagain helpers in assets/app.js guard plain-object lookups with Object.hasOwn.
func TestOpenAgainHasOwnGuards(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")
	sliceFn := func(name, next string) string {
		t.Helper()
		_, rest, ok := strings.Cut(src, "\nfunction "+name+"(")
		if !ok {
			t.Fatalf("function %s not found in assets/app.js", name)
		}
		body, _, ok := strings.Cut(rest, "\nfunction "+next+"(")
		if !ok {
			t.Fatalf("boundary function %s after %s not found in assets/app.js", next, name)
		}
		return body
	}

	checks := []struct {
		name      string
		next      string
		mustHave  []string
		mustAvoid []string
	}{
		{
			name:      "againAppName",
			next:      "againHow",
			mustHave:  []string{"Object.hasOwn(AGAIN_APPS, row.app)"},
			mustAvoid: []string{"AGAIN_APPS[row.app] ||"},
		},
		{
			name:      "againMode",
			next:      "againOther",
			mustHave:  []string{"Object.hasOwn(AGAIN_MODES, row.mode)"},
			mustAvoid: []string{"AGAIN_MODES[row.mode] ||"},
		},
		{
			name:      "againOpened",
			next:      "againLocked",
			mustHave:  []string{"Object.hasOwn(AGAIN_MODES, r.mode)"},
			mustAvoid: []string{"AGAIN_MODES[r.mode] ||"},
		},
		{
			name:      "againHeld",
			next:      "againNever",
			mustHave:  []string{"Object.hasOwn(AGAIN_CHANGED, c)", "Object.hasOwn(reasons, why)"},
			mustAvoid: []string{"AGAIN_CHANGED[c] ||", "}[why]"},
		},
		{
			name:      "againState",
			next:      "againSaid",
			mustHave:  []string{"Object.hasOwn(fails, row.why)"},
			mustAvoid: []string{"}[row.why]"},
		},
		{
			name:      "againNotes",
			next:      "againTick",
			mustHave:  []string{"Object.create(null)", "Object.hasOwn(perApp, r.app)", "Object.hasOwn(AGAIN_APPS, app)"},
			mustAvoid: []string{"AGAIN_APPS[app] ||", "perApp[r.app] ||"},
		},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			body := sliceFn(tc.name, tc.next)
			for _, want := range tc.mustHave {
				if !strings.Contains(body, want) {
					t.Errorf("%s missing %q", tc.name, want)
				}
			}
			for _, bad := range tc.mustAvoid {
				if strings.Contains(body, bad) {
					t.Errorf("%s still contains unguarded lookup %q", tc.name, bad)
				}
			}
		})
	}
}

func TestOpenAgainSafeCode(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"terminal not opened:", "refused"},
		{"terminal not opened: no_display", "no_display"},
		{"terminal not opened: no_folder", "no_folder"},
		{"terminal not opened: no_terminal", "no_terminal"},
		{"terminal not opened: no_target", "no_target"},
		{"TERMINAL NOT OPENED: no_folder", "no_folder"},
		{"terminal not opened: no display", "no_display"},
		{"terminal not opened: no terminal", "no_terminal"},
		{"terminal not opened: not a folder: /Users/alice/secret", "no_folder"},
		{"terminal not opened: not a program: /tmp/bad", "no_target"},
		{"terminal not opened: a zero byte", "no_target"},
		{"terminal not opened: -600", "refused:-600"},
		{"signature:-67050", "not_signed"},
		{"signature:0", "not_signed"},
		{"not_signed:signature:-67050", "not_signed"},
		{"signature:notnum", "refused"},
		{"signature:", "refused"},
		{"session:123", "no_session"},
		{"refused:-600", "refused:-600"},
		{"refused:2", "refused:2"},
		{"refused:bad", "refused"},
		{"refused", "refused"},
		{"open /Users/alice/secret: permission denied", "refused"},
		{"gone", "gone"},
		{"no_folder:terminal", "no_folder"},
		{"no_display", "no_display"},
		{"no_terminal", "no_terminal"},
		{"not_here", "not_here"},
		{"not_signed", "not_signed"},
		{"no_answer", "no_answer"},
		{"ended", "ended"},
		{"no_session", "no_session"},
		{"no_target:terminal", "no_target"},
		{"not_safe", "not_safe"},
		{"older", "older"},
	}
	for _, tc := range cases {
		if got := openAgainSafeCode(tc.in); got != tc.want {
			t.Errorf("openAgainSafeCode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOpenAgainReportsPolicyWithoutMode(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramFiles", t.TempDir())
	}
	const alpha = "ins_00000000000000a1"
	work, settings := againFolder(t), t.TempDir()
	againStore(t, "alpha", alpha, work)
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) {
		r.Folder = work
		r.Settings = settings
	})
	ui := newUI(status.Amdx{}, nil, false)
	ui.again = newAgainUI(ui, &againFake{})
	ui.again.atSignIn = func() map[string]any { return map[string]any{"enabled": true} }
	ui.again.setSignIn = func(bool) status.WatchdogStatus { return status.WatchdogStatus{} }
	ui.again.entry = func() (status.SignInEntry, error) { return status.SignInFine, nil }

	alphaRow := func() AgainRow {
		t.Helper()
		v := ui.OpenAgain()
		if len(v.Rows) != 1 || v.Rows[0].Cell != alpha {
			t.Fatalf("unexpected rows: %+v", v)
		}
		return v.Rows[0]
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if got := alphaRow(); got.Policy || got.State != openagain.RowNotOpen {
		t.Fatalf("no policy: %+v", got)
	}
	remote := filepath.Join(settings, "remote-settings.json")
	write(remote, `{"env":{}}`)
	if got := alphaRow(); !got.Policy || got.State != openagain.RowNotOpen {
		t.Fatalf("settings remote-settings.json without mode: %+v", got)
	}
	write(remote, "\xef\xbb\xbf{}")
	if got := alphaRow(); got.Policy {
		t.Fatalf("BOM empty object remote-settings.json: %+v", got)
	}
	write(remote, "")
	if got := alphaRow(); got.Policy {
		t.Fatalf("empty remote-settings.json: %+v", got)
	}
	if err := os.Remove(remote); err != nil {
		t.Fatal(err)
	}
	overlayRemote := filepath.Join(cli.StateA4sx(), "harness", "alpha", "claude", "remote-settings.json")
	write(overlayRemote, `{"env":{}}`)
	if got := alphaRow(); !got.Policy || got.State != openagain.RowNotOpen {
		t.Fatalf("overlay remote-settings.json without mode: %+v", got)
	}
	if runtime.GOOS == "windows" {
		managed := filepath.Join(os.Getenv("ProgramFiles"), "ClaudeCode", "managed-settings.json")
		write(managed, `{"permissions":{"defaultMode":"plan"}}`)
		if got := alphaRow(); !got.Policy {
			t.Fatalf("managed defaultMode hid overlay remote-settings.json: %+v", got)
		}
		if err := os.Remove(overlayRemote); err != nil {
			t.Fatal(err)
		}
		if got := alphaRow(); got.Policy {
			t.Fatalf("managed defaultMode alone should be false: %+v", got)
		}
	}
}
