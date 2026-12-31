package cli

import (
	"io"
	"path/filepath"
	"testing"
)

func TestMovedOKAcceptsWSL(t *testing.T) {
	const at = "2026-12-25T09:00:00Z"
	for _, tc := range []struct {
		os   string
		want any
	}{
		{"linux", "linux"},
		{"wsl", "wsl"},
		{"windows", "windows"},
		{"macos", "macos"},
		{"darwin", "darwin"},
		{"plan9", nil},
		{"", nil},
	} {
		got := movedOK(Obj{{K: "at", V: at}, {K: "os", V: tc.os}})
		if got == nil {
			t.Fatalf("movedOK(os=%q) = nil, want object", tc.os)
		}
		gotAt, _ := got.Get("at")
		if gotAt != at {
			t.Fatalf("movedOK(os=%q).at = %v, want %q", tc.os, gotAt, at)
		}
		gotOS, _ := got.Get("os")
		if gotOS != tc.want {
			t.Fatalf("movedOK(os=%q).os = %#v, want %#v", tc.os, gotOS, tc.want)
		}
	}
	if got := movedOK(Obj{{K: "at", V: "not-a-timestamp"}, {K: "os", V: "wsl"}}); got != nil {
		t.Fatalf("movedOK(bad at) = %#v, want nil", got)
	}
}

func TestMovedAwayRoundTrip(t *testing.T) {
	const (
		at     = "2026-12-25T09:00:00Z"
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iid    = "ins_0123456789abcdef0123456789abcdef"
		name   = "box"
	)
	for _, tc := range []struct {
		os   string
		want any
	}{
		{"windows", "windows"},
		{"linux", "linux"},
		{"wsl", "wsl"},
		{"macos", "macos"},
		{"darwin", "darwin"},
		{"freebsd", nil},
	} {
		t.Run(tc.os, func(t *testing.T) {
			cellsEnv(t)
			cellDir := filepath.Join(CellsRoot(), meshID)
			if err := EnsurePrivateDir(cellDir, StateHome()); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(cellDir, name+".key")
			metaPath := filepath.Join(cellDir, name+".json")
			if err := WritePrivate(keyPath, []byte("dummy-key\n")); err != nil {
				t.Fatal(err)
			}
			meta := Obj{
				{K: "scopes", V: []any{meshPairScope}},
				{K: "meshes", V: []any{meshID}},
				{K: "name", V: name},
				{K: "instance_id", V: iid},
				{K: "cells", V: []any{iid}},
				{K: "moved_away", V: Obj{{K: "at", V: at}, {K: "os", V: tc.os}}},
			}
			if err := WritePrivate(metaPath, []byte(DumpsPy(meta, 1)+"\n")); err != nil {
				t.Fatal(err)
			}
			lst := CellsListRW(Streams{Out: io.Discard, Err: io.Discard}, false)
			if len(lst.Cells) != 1 {
				t.Fatalf("got %d cells, want 1", len(lst.Cells))
			}
			mv := lst.Cells[0].MovedAway
			if mv == nil {
				t.Fatalf("MovedAway = nil, want object")
			}
			gotAt, _ := mv.Get("at")
			gotOS, _ := mv.Get("os")
			if gotAt != at || gotOS != tc.want {
				t.Fatalf("MovedAway = {at:%#v os:%#v}, want {at:%#v os:%#v}", gotAt, gotOS, at, tc.want)
			}
			if err := SaveCellsList(lst); err != nil {
				t.Fatal(err)
			}
			again, err := CellsList(Streams{Out: io.Discard, Err: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			if len(again.Cells) != 1 || again.Cells[0].MovedAway == nil {
				t.Fatalf("after SaveCellsList+CellsList: %+v", again.Cells)
			}
			gotOS2, _ := again.Cells[0].MovedAway.Get("os")
			if gotOS2 != tc.want {
				t.Fatalf("round-trip MovedAway.os = %#v, want %#v", gotOS2, tc.want)
			}
		})
	}
}
