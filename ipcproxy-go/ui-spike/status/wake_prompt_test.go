package status

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func seedStatusWakeCell(t *testing.T, meshID, name, iid string) {
	t.Helper()
	var dir string
	meta := cli.Obj{
		{K: "scopes", V: []any{"mesh:join"}},
		{K: "name", V: name},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
	}
	if meshID == "" {
		dir = filepath.Join(cli.CellsRoot(), "standalone")
		meta = append(meta, cli.Obj{{K: "meshes", V: []any{}}, {K: "standalone", V: true}}...)
	} else {
		dir = filepath.Join(cli.CellsRoot(), meshID)
		meta = append(meta, cli.Obj{{K: "meshes", V: []any{meshID}}}...)
	}
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, name+".key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, name+".json"), []byte(cli.DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
}

func TestReadWakePromptStateAndDismissValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("A4SX_STATE", "")
	t.Setenv("AMDX_STATE", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	meshID := "msh_" + strings.Repeat("b", 32)
	iid := "ins_" + strings.Repeat("c", 32)
	seedStatusWakeCell(t, meshID, "oc-one", iid)

	// Missing cells.json -> unset, not dismissed, readable.
	st := ReadWakePromptState(cli.StateA4sx(), iid)
	if st.AutoWakeState != "unset" || st.WakePromptDismissed || st.Unreadable {
		t.Fatalf("unexpected initial state: %+v", st)
	}

	// Input validation rejects bad names, meshes, and instance IDs.
	if bad := DismissCellWakePrompt("BAD NAME!", meshID, iid); bad.OK {
		t.Fatalf("expected invalid cell name to fail: %+v", bad)
	}
	if bad := DismissCellWakePrompt("oc-one", "not-a-mesh", iid); bad.OK {
		t.Fatalf("expected invalid mesh ID to fail: %+v", bad)
	}
	if bad := DismissCellWakePrompt("oc-one", meshID, "bad-iid"); bad.OK {
		t.Fatalf("expected invalid instance ID to fail: %+v", bad)
	}

	// Valid dismiss persists wake_prompt_dismissed=true and leaves auto_wake unset.
	res := DismissCellWakePrompt("oc-one", meshID, iid)
	if !res.OK {
		t.Fatalf("DismissCellWakePrompt failed: %+v", res)
	}
	st = ReadWakePromptState(cli.StateA4sx(), iid)
	if !st.WakePromptDismissed || st.AutoWakeState != "unset" || st.Unreadable {
		t.Fatalf("unexpected state after dismiss: %+v", st)
	}

	// Corrupt cells.json reports Unreadable=true and AutoWakeState="off".
	cellsPath := filepath.Join(cli.StateA4sx(), "cells.json")
	if err := os.WriteFile(cellsPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	st = ReadWakePromptState(cli.StateA4sx(), iid)
	if !st.Unreadable || st.AutoWakeState != "off" || st.WakePromptDismissed {
		t.Fatalf("expected fail-closed unreadable state, got %+v", st)
	}
}
