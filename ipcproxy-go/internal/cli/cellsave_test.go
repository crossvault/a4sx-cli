package cli

import (
	"io"
	"path/filepath"
	"testing"
)

func TestListBodyIncludesAllPersistedFlagsAndRelayPins(t *testing.T) {
	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iid    = "ins_0123456789abcdef0123456789abcdef"
		name   = "alpha"
	)
	cell := Cell{
		StoredCell:   StoredCell{MeshID: meshID, Name: name, InstanceID: iid},
		Follow:       true,
		AutoAllowIPC: true,
		SelfGuardOff: true,
	}
	pins := Obj{{K: iid, V: []any{"peer-a", "peer-b"}}}
	lst := CellList{Cells: []Cell{cell}, RelayPins: pins}
	cleanRaw := Obj{
		{K: "v", V: 1},
		{K: "default", V: nil},
		{K: "cells", V: []any{cell.record(cellsListFields)}},
		{K: "follow", V: []any{iid}},
		{K: "auto_allow_ipc", V: []any{iid}},
		{K: "self_guard_off", V: []any{iid}},
		{K: "relay_pins", V: pins},
	}
	if gotRaw, gotLst := rawListBody(cleanRaw), listBody(lst); gotRaw != gotLst {
		t.Fatalf("clean rawListBody != listBody:\nraw: %s\nlst: %s", gotRaw, gotLst)
	}

	// Overlapping auto_allow_ipc and auto_allow_ipc_off must be detected so cells.json is rewritten.
	overlapRaw := Obj{
		{K: "v", V: 1},
		{K: "default", V: nil},
		{K: "cells", V: []any{cell.record(cellsListFields)}},
		{K: "follow", V: []any{iid}},
		{K: "auto_allow_ipc", V: []any{iid}},
		{K: "auto_allow_ipc_off", V: []any{iid}},
		{K: "self_guard_off", V: []any{iid}},
		{K: "relay_pins", V: pins},
	}
	if rawListBody(overlapRaw) == listBody(lst) {
		t.Fatalf("expected rawListBody mismatch for overlapping auto_allow_ipc/auto_allow_ipc_off")
	}

	// Empty relay_pins object matches a list with nil RelayPins (no spurious rewrite).
	noPinsLst := CellList{Cells: []Cell{{StoredCell: StoredCell{MeshID: meshID, Name: name, InstanceID: iid}}}}
	noPinsRaw := Obj{
		{K: "v", V: 1},
		{K: "default", V: nil},
		{K: "cells", V: []any{noPinsLst.Cells[0].record(cellsListFields)}},
		{K: "relay_pins", V: Obj{}},
	}
	if rawListBody(noPinsRaw) != listBody(noPinsLst) {
		t.Fatalf("expected empty relay_pins object to match nil RelayPins")
	}

	// Changing or dropping follow / self_guard / relay_pins must be detected.
	for _, tc := range []struct {
		name string
		raw  Obj
	}{
		{"extra_follow", Obj{{K: "default", V: nil}, {K: "cells", V: []any{cell.record(cellsListFields)}}, {K: "follow", V: []any{iid, "ins_dead0000"}}}},
		{"missing_self_guard_off", Obj{{K: "default", V: nil}, {K: "cells", V: []any{cell.record(cellsListFields)}}, {K: "follow", V: []any{iid}}, {K: "auto_allow_ipc", V: []any{iid}}, {K: "relay_pins", V: pins}}},
		{"extra_self_guard", Obj{{K: "default", V: nil}, {K: "cells", V: []any{cell.record(cellsListFields)}}, {K: "follow", V: []any{iid}}, {K: "auto_allow_ipc", V: []any{iid}}, {K: "self_guard", V: []any{iid}}, {K: "self_guard_off", V: []any{iid}}, {K: "relay_pins", V: pins}}},
		{"stale_relay_pin", Obj{{K: "default", V: nil}, {K: "cells", V: []any{cell.record(cellsListFields)}}, {K: "follow", V: []any{iid}}, {K: "auto_allow_ipc", V: []any{iid}}, {K: "self_guard_off", V: []any{iid}}, {K: "relay_pins", V: Obj{{K: iid, V: []any{"peer-a", "BAD!"}}}}}},
		{"empty_relay_pins_matches_none", Obj{{K: "default", V: nil}, {K: "cells", V: []any{cell.record(cellsListFields)}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rawListBody(tc.raw) == listBody(lst) {
				t.Fatalf("%s: expected rawListBody != listBody", tc.name)
			}
		})
	}
}

func TestCellsListRewritesNormalizedFlagsAndRelayPins(t *testing.T) {
	cellsEnv(t)
	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iid    = "ins_0123456789abcdef0123456789abcdef"
		name   = "alpha"
	)
	cellDir := filepath.Join(CellsRoot(), meshID)
	if err := EnsurePrivateDir(cellDir, StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(cellDir, name+".key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	meta := Obj{
		{K: "scopes", V: []any{meshPairScope}},
		{K: "meshes", V: []any{meshID}},
		{K: "name", V: name},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
	}
	if err := WritePrivate(filepath.Join(cellDir, name+".json"), []byte(DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	cellRec := (Cell{StoredCell: StoredCell{MeshID: meshID, Name: name, InstanceID: iid}}).record(cellsListFields)
	dirty := Obj{
		{K: "v", V: 1},
		{K: "default", V: nil},
		{K: "cells", V: []any{cellRec}},
		{K: "follow", V: []any{iid}},
		{K: "auto_allow_ipc", V: []any{iid}},
		{K: "auto_allow_ipc_off", V: []any{iid}},
		{K: "self_guard", V: []any{iid}},
		{K: "self_guard_off", V: []any{iid}},
		{K: "relay_pins", V: Obj{{K: iid, V: []any{"peer-ok", "BAD_PEER"}}}},
	}
	if err := WritePrivate(CellsListPath(), []byte(DumpsPy(dirty, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := CellsList(Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	raw, broken := readCellsList()
	if broken || raw == nil {
		t.Fatalf("readCellsList broken=%v raw=%v", broken, raw)
	}
	if _, has := raw.Get("auto_allow_ipc_off"); has {
		t.Fatalf("expected auto_allow_ipc_off stripped on rewrite, got %v", raw)
	}
	if _, has := raw.Get("self_guard_off"); has {
		t.Fatalf("expected self_guard_off stripped on rewrite, got %v", raw)
	}
	rp, _ := raw.Get("relay_pins")
	rpo, ok := rp.(Obj)
	if !ok {
		t.Fatalf("relay_pins = %#v, want Obj", rp)
	}
	pins, _ := rpo.Get(iid)
	pa, ok := pins.([]any)
	if !ok || len(pa) != 1 || pa[0] != "peer-ok" {
		t.Fatalf("rewritten relay_pins[%s] = %#v, want [\"peer-ok\"]", iid, pins)
	}
}
