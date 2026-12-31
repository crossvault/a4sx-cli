package cli

import (
	"io"
	"path/filepath"
	"testing"
)

func TestValidWakeUntriedVersionAndRoundTrip(t *testing.T) {
	for _, ok := range []string{"2.6.8", "v2.6.8", "1.0.105", "0.181.0-rc.1"} {
		v, valid := ValidWakeUntriedVersion(ok)
		if !valid || v == "" {
			t.Fatalf("ValidWakeUntriedVersion(%q) = (%q, %v), want valid", ok, v, valid)
		}
	}
	for _, bad := range []string{"", " ", "unknown", "UNKNOWN", "*", "all", "on", "2.6", "2.6.8;id"} {
		if v, valid := ValidWakeUntriedVersion(bad); valid {
			t.Fatalf("ValidWakeUntriedVersion(%q) = (%q, true), want invalid", bad, v)
		}
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("APPDATA", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("A4SX_HOME", home)

	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iid    = "ins_66666666666666666666666666666666"
	)
	cellDir := filepath.Join(CellsRoot(), meshID)
	if err := EnsurePrivateDir(cellDir, StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(cellDir, "vc.key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	meta := Obj{
		{K: "scopes", V: []any{"mesh:join"}},
		{K: "name", V: "vc"},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
		{K: "meshes", V: []any{meshID}},
	}
	if err := WritePrivate(filepath.Join(cellDir, "vc.json"), []byte(DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := CellsListSet(Streams{Out: io.Discard, Err: io.Discard}, func(l *CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == iid {
				l.Cells[i].WakeAllowedUntriedVersion = "2.6.8"
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCellWakeAllowedUntriedVersion(CellsListPath(), iid)
	if err != nil || got != "2.6.8" {
		t.Fatalf("ReadCellWakeAllowedUntriedVersion = (%q, %v), want (2.6.8, nil)", got, err)
	}
	// Verify CellsList rewrite preserves wake_allowed_untried_version.
	if _, err := CellsList(Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	got2, err := ReadCellWakeAllowedUntriedVersion(CellsListPath(), iid)
	if err != nil || got2 != "2.6.8" {
		t.Fatalf("after CellsList preserve = (%q, %v), want (2.6.8, nil)", got2, err)
	}
	// Fail-closed on invalid hand-edited wake_allowed_untried_version.
	if err := WritePrivate(CellsListPath(), []byte(`{"v":1,"cells":[],"wake_allowed_untried_version":{"`+iid+`":"*"}}`+"\n")); err != nil {
		t.Fatal(err)
	}
	if bad, err := ReadCellWakeAllowedUntriedVersion(CellsListPath(), iid); err == nil || bad != "" {
		t.Fatalf("expected fail-closed error for wildcard version, got (%q, %v)", bad, err)
	}
}
