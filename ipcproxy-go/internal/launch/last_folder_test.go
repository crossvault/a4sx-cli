package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func lastSID(name, iid string) string {
	if rec := LoadLastSession(name, iid); rec != nil {
		return rec.SessionID
	}
	return ""
}

// The same ids as in amdx.
func TestSessionIDs(t *testing.T) {
	for _, id := range []string{"a", "_x", "11111111-2222-3333-4444-555555555555", "a.b"} {
		if !cellSIDRE.MatchString(id) {
			t.Errorf("refused: %q", id)
		}
	}
	for _, id := range []string{"", "-resume-me", "--some-long-option", ".hidden", "a/b", "a b", "a\n", strings.Repeat("a", 129)} {
		if cellSIDRE.MatchString(id) {
			t.Errorf("taken: %q", id)
		}
	}
}

func TestSaveStartKeepsWhatBelongsToTheFolder(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	here, there, iid := resolvedFolder(t.TempDir()), resolvedFolder(t.TempDir()), "ins_st000001"
	step := func(name, sid, cwd, wantSID, wantFolder string) {
		t.Helper()
		if err := saveStart("cellst", iid, sid, cwd); err != nil {
			t.Fatal(err)
		}
		if got, folder := lastSID("cellst", iid), LastFolder("cellst", iid); got != wantSID || folder != wantFolder {
			t.Errorf("%s: %q in %q", name, got, folder)
		}
	}
	step("the first start", "", here, "", here)
	step("continues one", "one", here, "one", here)
	step("nothing to continue, same folder", "", here, "one", here)
	step("no folder", "", "here", "one", here)
	step("another folder", "", there, "", there)
	step("no id for Claude Code", "--option", there, "", there)
	link := filepath.Join(t.TempDir(), "link")
	if os.Symlink(here, link) == nil {
		step("through a link", "two", link, "two", here)
	}

	// what Go wrote alone up to 1.0.3 may name its folder through a link
	if os.Symlink(here, link+"2") == nil {
		raw, _ := json.Marshal(map[string]any{iid: map[string]any{"session_id": "three", "cwd": link + "2", "updated": 7}})
		if err := cli.WritePrivate(filepath.Join(AgentStateDir("cellst"), CellLastSessionFile), raw); err != nil {
			t.Fatal(err)
		}
		step("the old shape", "", here, "three", here)
	}

	if err := os.RemoveAll(there); err != nil {
		t.Fatal(err)
	}
	step("a folder that's gone", "", there, "", "")
	if LastFolder("cellst", "") != "" || LastFolder("cellst", "ins_other001") != "" || LastFolder("nocell", iid) != "" {
		t.Error("a folder from nowhere")
	}
}

// What a whole start leaves behind when nobody types anything.
func TestAStartLeavesItsFolder(t *testing.T) {
	last := t.TempDir()
	_, here, _, _, _ := startThere(t, "foldercell", "")
	if got := LastFolder("foldercell", "ins_there0001"); got != here {
		t.Errorf("a first start: %q, want %q", got, here)
	}
	startThere(t, "foldercell", last) // goes to the last folder and continues
	if got := LastFolder("foldercell", "ins_there0001"); got != resolvedFolder(last) || lastSID("foldercell", "ins_there0001") != thereSID {
		t.Errorf("a start that continues: %q", got)
	}
	startThere(t, "foldercell", last, "--resume", "other-0001") // the person's own word, not proven to be this cell's
	if got := lastSID("foldercell", "ins_there0001"); got == "other-0001" {
		t.Error("the person's --resume was taken for the cell's conversation")
	}
	_, here, _, _, _ = startThere(t, "foldercell", last, "--new-session")
	if got := LastFolder("foldercell", "ins_there0001"); got != here || lastSID("foldercell", "ins_there0001") != "" {
		t.Errorf("a new one elsewhere: %q", got)
	}
	startThere(t, "foldercell", last, "--", "-p", "hi")
	if LastFolder("foldercell", "ins_there0001") != resolvedFolder(last) || lastSID("foldercell", "ins_there0001") != thereSID {
		t.Error("a scripted run left its own folder")
	}
	startThere(t, "foldercell", filepath.Join(t.TempDir(), "gone")) // a disk that isn't there today
	if lastSID("foldercell", "ins_there0001") != thereSID {
		t.Error("a start without the last folder forgot the conversation, though nobody typed in the new one")
	}
}

// An id that isn't one is refused wherever ids are read, also with a transcript of that name: the start then begins a
// new conversation and doesn't stop.
func TestAnIDThatIsNoneCountsNowhere(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	overlay, cwd := t.TempDir(), t.TempDir()
	const bad = "--resume-me-please"
	put := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(overlay, "projects", projectNonAlnum.ReplaceAllString(cwd, "-"), bad+".jsonl"), "{}\n")
	q, _ := json.Marshal(cwd)
	if err := ensurePrivateStateDir(AgentStateDir("cellbad")); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(AgentStateDir("cellbad"), CellLastSessionFile),
		[]byte(`{"v": 1, "cells": {"ins_bad00001": {"sid": "`+bad+`", "cwd": `+string(q)+`, "at": 1700000000}}}`)); err != nil {
		t.Fatal(err)
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "cellbad", InstanceID: "ins_bad00001"}}
	opts, _ := ParseFlags([]string{"--cell", cell.Name})
	if extra, sid, _ := DecideResumeArgs(opts, cell, overlay, cwd); len(extra) != 0 || sid != "" {
		t.Errorf("the start continues %q with %q", sid, extra)
	}
	if CellTranscript(overlay, bad, cwd) != "" {
		t.Error("its transcript was found")
	}
	_ = SaveLastSession(cell.Name, "ins_bad00002", bad, cwd)
	if lastSID(cell.Name, "ins_bad00002") != "" || LastFolder(cell.Name, "ins_bad00002") != "" {
		t.Error("it was saved")
	}
	w := NewSessionWatch(overlay, time.Now().Add(-time.Minute))
	w.SetHarnessPID(4242)
	put(filepath.Join(overlay, "sessions", "4242.json"), `{"sessionId": "`+bad+`", "pid": 4242}`)
	put(filepath.Join(overlay, ".claude.json"), `{"projects": {`+string(q)+`: {"lastSessionId": "`+bad+`"}}}`)
	w.SaveRunning(cell.Name, "ins_bad00003", cwd)
	if w.sid != "" || w.ResolveSID(cwd) != "" || lastSID(cell.Name, "ins_bad00003") != "" {
		t.Errorf("taken from the running session: %q", w.sid)
	}
}

// After /clear Claude Code goes on with a new id: the new conversation counts from its first line on.
func TestSaveRunningFollowsClear(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	overlay, cwd, iid := t.TempDir(), t.TempDir(), "ins_clear001"
	put := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, at := NewSessionWatch(overlay, time.Now().Add(-time.Minute)), time.Now().Add(-30*time.Second)
	w.SetHarnessPID(4242)
	for _, sid := range []string{"first", "second"} {
		before := lastSID("clearcell", iid)
		file := filepath.Join(overlay, "sessions", "4242.json")
		put(file, `{"sessionId": "`+sid+`", "pid": 4242}`)
		at = at.Add(time.Second)
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
		w.looked = time.Time{}
		w.SaveRunning("clearcell", iid, cwd)
		if got := lastSID("clearcell", iid); got != before {
			t.Errorf("%s, still empty: %q, want %q", sid, got, before)
		}
		put(filepath.Join(overlay, "projects", projectNonAlnum.ReplaceAllString(cwd, "-"), sid+".jsonl"), "{}\n")
		w.looked = time.Time{}
		w.SaveRunning("clearcell", iid, cwd)
		if got := lastSID("clearcell", iid); got != sid {
			t.Errorf("typed in %s: %q", sid, got)
		}
	}
}
