package meshcmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCellLastSessionParity(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("A4SX_STATE_HOME", "")

	writeFile := func(name, content string) string {
		dir := filepath.Join(cli.StateA4sx(), "agents", name, "state")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, cellLastSessionFile)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	absDir := t.TempDir()
	iid := "ins_11111111111111111111111111111111"
	sid := "11111111-2222-3333-4444-555555555555"

	// Absent file -> nil
	if got := cellLastSession("absent", iid); got != nil {
		t.Fatalf("absent: got %#v, want nil", got)
	}

	// Valid entry -> {"id": sid, "cwd": absDir}
	writeFile("good", `{"v": 1, "cells": {"`+iid+`": {"sid": "`+sid+`", "cwd": "`+filepath.ToSlash(absDir)+`", "at": 1700000000}}}`)
	got := cellLastSession("good", iid)
	obj, ok := got.(cli.Obj)
	if !ok || len(obj) != 2 || obj[0].K != "id" || obj[0].V != sid || obj[1].K != "cwd" || obj[1].V != filepath.ToSlash(absDir) {
		t.Fatalf("good: got %#v, want {id:%q, cwd:%q}", got, sid, filepath.ToSlash(absDir))
	}

	// Missing iid -> nil
	if got := cellLastSession("good", "ins_other"); got != nil {
		t.Fatalf("other iid: got %#v, want nil", got)
	}

	// Relative cwd -> nil
	writeFile("relcwd", `{"v": 1, "cells": {"`+iid+`": {"sid": "`+sid+`", "cwd": "relative/dir"}}}`)
	if got := cellLastSession("relcwd", iid); got != nil {
		t.Fatalf("relative cwd: got %#v, want nil", got)
	}

	// Invalid sid -> nil
	writeFile("badsid", `{"v": 1, "cells": {"`+iid+`": {"sid": "../bad", "cwd": "`+filepath.ToSlash(absDir)+`"}}}`)
	if got := cellLastSession("badsid", iid); got != nil {
		t.Fatalf("invalid sid: got %#v, want nil", got)
	}

	// Invalid JSON -> nil
	writeFile("badjson", `{not json`)
	if got := cellLastSession("badjson", iid); got != nil {
		t.Fatalf("bad json: got %#v, want nil", got)
	}

	// Symlink -> nil (unix)
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(target, []byte(`{"v": 1, "cells": {"`+iid+`": {"sid": "`+sid+`", "cwd": "`+filepath.ToSlash(absDir)+`"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(cli.StateA4sx(), "agents", "linked", "state")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, cellLastSessionFile)); err != nil {
			t.Fatal(err)
		}
		if got := cellLastSession("linked", iid); got != nil {
			t.Fatalf("symlink: got %#v, want nil", got)
		}
	}
}
