package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func lastArgs(name string) []string {
	args := []string{"--cell", name, "--local-login"}
	if runtime.GOOS == "darwin" {
		args = append(args, "--mesh-reduced-isolation")
	}
	return args
}

// A restart of the computer ends launch and Claude Code together: the conversation must be on record before that.
func TestLastSessionIsSavedWhileClaudeCodeRuns(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)
	iid, sid, cwd := "ins_run00001", "77777777-2222-3333-4444-555555555555", t.TempDir()
	writeStoredCellFixture(t, "msh_run1", "runcell", iid, "127.0.0.1:19999", "a4sx_cellkey_run_1234567890")
	stop, done := make(chan struct{}), make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- RunWithDeps(lastArgs("runcell"), cli.Streams{Out: &out, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true, Cwd: cwd, StopCh: stop,
			Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_WRITE_SID="+sid, "FAKE_CWD="+cwd, "FAKE_SLEEP_MS=20000")})
	}()
	var rec *LastSessionRecord
	for end := time.Now().Add(15 * time.Second); rec == nil && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		rec = LoadLastSession("runcell", iid)
	}
	select {
	case rc := <-done:
		t.Fatalf("launch had ended already (rc %d): %s", rc, errb.String())
	default:
	}
	close(stop)
	<-done
	if rec == nil || rec.SessionID != sid || rec.Cwd != resolvedFolder(cwd) {
		files, _ := filepath.Glob(filepath.Join(cli.StateA4sx(), "harness", "runcell", "claude", "*", "*"))
		t.Fatalf("not recorded while it ran: %+v\nstart: %+v\nfiles: %q\n%s", rec, LastStart("runcell", iid), files, errb.String())
	}
}

func TestSaveRunningWaitsForTheTranscript(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	overlay, cwd, iid := filepath.Join(t.TempDir(), "ov"), t.TempDir(), "ins_wait0001"
	old, fresh := "aaaaaaaa-0000-0000-0000-000000000001", "bbbbbbbb-0000-0000-0000-000000000002"
	if err := SaveLastSession("waitcell", iid, old, cwd); err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(overlay, "projects", projectNonAlnum.ReplaceAllString(cwd, "-"))
	for _, d := range []string{filepath.Join(overlay, "sessions"), proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w := NewSessionWatch(overlay, time.Now().Add(-2*time.Second))
	w.SetHarnessPID(4243)
	raw, _ := json.Marshal(map[string]any{"sessionId": fresh, "pid": 4243, "cwd": cwd})
	if err := os.WriteFile(filepath.Join(overlay, "sessions", "4243.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w.SaveRunning("waitcell", iid, cwd)
	if r := LoadLastSession("waitcell", iid); r == nil || r.SessionID != old {
		t.Fatalf("a session without a transcript replaced the last one: %+v", r)
	}
	if err := os.WriteFile(filepath.Join(proj, fresh+".jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.looked = time.Time{}
	w.SaveRunning("waitcell", iid, cwd)
	if r := LoadLastSession("waitcell", iid); r == nil || r.SessionID != fresh {
		t.Fatalf("not recorded: %+v", r)
	}
}

// The Python a4sx keeps the same file: each reads what the other wrote, and neither loses the other's entries.
func TestLastSessionFileIsSharedWithPython(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	dir, cwd := AgentStateDir("sharedcell"), t.TempDir()
	if err := ensurePrivateStateDir(dir); err != nil {
		t.Fatal(err)
	}
	path, sid := filepath.Join(dir, CellLastSessionFile), "cccccccc-0000-0000-0000-000000000003"
	write := func(v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if err := cli.WritePrivate(path, b); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]any{"v": 1, "cells": map[string]any{
		"ins_py000001": map[string]any{"sid": sid, "cwd": cwd, "at": 5, "program": "opencode"}, "ins_py000002": map[string]any{"cwd": cwd, "at": 6}, "ins_bad00001": "x"}})
	if r := LoadLastSession("sharedcell", "ins_py000001"); r == nil || r.SessionID != sid || r.Cwd != cwd || r.unresolved {
		t.Fatalf("Python's entry: %+v", r)
	}
	if r := LoadLastSession("sharedcell", "ins_py000002"); r != nil {
		t.Fatalf("a folder alone is no session: %+v", r)
	}
	if err := SaveLastSession("sharedcell", "ins_go000001", sid, cwd); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		V     int                       `json:"v"`
		Cells map[string]map[string]any `json:"cells"`
	}
	raw, _ := os.ReadFile(path)
	if err := json.Unmarshal(raw, &doc); err != nil || doc.V != 1 || len(doc.Cells) != 3 || doc.Cells["ins_go000001"]["sid"] != sid ||
		doc.Cells["ins_py000001"]["sid"] != sid || doc.Cells["ins_py000002"]["cwd"] != cwd {
		t.Fatalf("written: %v %s", err, raw)
	}
	if doc.Cells["ins_go000001"]["program"] != "claude-code" || doc.Cells["ins_py000001"]["program"] != "opencode" || doc.Cells["ins_py000002"]["program"] != nil {
		t.Errorf("the programs: %s", raw)
	}
	for iid, want := range map[string]bool{"ins_go000001": true, "ins_py000001": false, "ins_py000002": false, "ins_nobody01": false, "": false} {
		if RanClaudeLast("sharedcell", "", iid) != want {
			t.Errorf("Claude Code ran last in %q: %v", iid, !want)
		}
	}
	if err := saveStart("sharedcell", "ins_py000001", "", cwd); err != nil || !RanClaudeLast("sharedcell", "", "ins_py000001") {
		t.Errorf("Go's own start: %v", err)
	}
	// what Go wrote alone, up to 1.0.3
	write(map[string]any{"ins_old00001": map[string]any{"session_id": sid, "cwd": cwd, "updated": 7}})
	if r := LoadLastSession("sharedcell", "ins_old00001"); r == nil || r.SessionID != sid || !r.unresolved {
		t.Fatalf("Go's old entry: %+v", r)
	}
	_ = SaveLastSession("sharedcell", "ins_go000001", sid, cwd)
	if r := LoadLastSession("sharedcell", "ins_old00001"); r == nil || r.SessionID != sid {
		t.Fatalf("the old entry was lost: %+v", r)
	}
}
