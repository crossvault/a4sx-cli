package cli

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func seedPolicyCell(t *testing.T, meshID, name, iid string) {
	t.Helper()
	var dir string
	meta := Obj{
		{K: "scopes", V: []any{meshPairScope}},
		{K: "name", V: name},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
	}
	if meshID == "" {
		dir = filepath.Join(CellsRoot(), standaloneDir)
		meta = append(meta, Obj{{K: "meshes", V: []any{}}, {K: "standalone", V: true}}...)
	} else {
		dir = filepath.Join(CellsRoot(), meshID)
		meta = append(meta, Obj{{K: "meshes", V: []any{meshID}}}...)
	}
	if err := EnsurePrivateDir(dir, StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(dir, name+".key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(filepath.Join(dir, name+".json"), []byte(DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
}

func TestAutoWakeAndSlowDownPersistenceAndTieBreaker(t *testing.T) {
	cellsEnv(t)
	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iidA   = "ins_0123456789abcdef0123456789abcdef"
		iidB   = "ins_fedcba9876543210fedcba9876543210"
	)
	seedPolicyCell(t, meshID, "alpha", iidA)
	seedPolicyCell(t, "", "beta", iidB)

	// Initial read with missing keys: unset for auto-wake, default ON (SlowDownRepliesOff=false).
	lst, err := CellsList(Streams{Out: io.Discard, Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range lst.Cells {
		if c.AutoWake || c.AutoWakeOff || c.SlowDownRepliesOff {
			t.Fatalf("expected unset/default flags for %s, got %+v", c.Name, c)
		}
	}
	raw, broken := readCellsList()
	if broken || raw == nil {
		t.Fatalf("readCellsList broken=%v raw=%v", broken, raw)
	}
	for _, k := range []string{"auto_wake", "auto_wake_off", "slow_down_replies_off"} {
		if _, has := raw.Get(k); has {
			t.Fatalf("empty list %q should be omitted from cells.json", k)
		}
	}

	// Persist existing fields alongside auto_wake / auto_wake_off / slow_down_replies_off.
	if _, err := CellsListSet(Streams{Out: io.Discard, Err: io.Discard}, func(l *CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == iidA {
				l.Cells[i].LocalLogin = true
				l.Cells[i].AutoAllowIPC = true
				l.Cells[i].SelfGuard = true
				l.Cells[i].AutoWake = true
				l.Cells[i].AutoWakeOff = false
				l.Cells[i].SlowDownRepliesOff = true
			} else if l.Cells[i].InstanceID == iidB {
				l.Cells[i].AutoWake = false
				l.Cells[i].AutoWakeOff = true
				l.Cells[i].SlowDownRepliesOff = false
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	lst = CellsListRW(Streams{Out: io.Discard, Err: io.Discard}, false)
	for _, c := range lst.Cells {
		switch c.InstanceID {
		case iidA:
			if !c.LocalLogin || !c.AutoAllowIPC || !c.SelfGuard {
				t.Fatalf("existing flags regressed for alpha: %+v", c)
			}
			if !c.AutoWake || c.AutoWakeOff || !c.SlowDownRepliesOff {
				t.Fatalf("unexpected wake/brake flags for alpha: %+v", c)
			}
		case iidB:
			if c.AutoWake || !c.AutoWakeOff || c.SlowDownRepliesOff {
				t.Fatalf("unexpected wake/brake flags for beta: %+v", c)
			}
		}
	}

	// Conflicting hand-edited cells.json: auto_wake_off MUST win over auto_wake (fail-closed)
	// and CellsList rewrite must strip the losing auto_wake entry.
	cellRecA := (Cell{StoredCell: StoredCell{MeshID: meshID, Name: "alpha", InstanceID: iidA}}).record(cellsListFields)
	cellRecB := (Cell{StoredCell: StoredCell{MeshID: "", Name: "beta", InstanceID: iidB}}).record(cellsListFields)
	conflict := Obj{
		{K: "v", V: 1},
		{K: "default", V: nil},
		{K: "cells", V: []any{cellRecA, cellRecB}},
		{K: "local_login", V: []any{iidA}},
		{K: "auto_allow_ipc", V: []any{iidA}},
		{K: "self_guard", V: []any{iidA}},
		{K: "auto_wake", V: []any{iidA, iidB}},
		{K: "auto_wake_off", V: []any{iidA}},
		{K: "slow_down_replies_off", V: []any{iidA}},
	}
	if err := WritePrivate(CellsListPath(), []byte(DumpsPy(conflict, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	// Verify ReadCellAutoWakePolicy agrees on conflict BEFORE rewrite.
	pol, err := ReadCellAutoWakePolicy(CellsListPath(), iidA)
	if err != nil {
		t.Fatalf("ReadCellAutoWakePolicy conflict err: %v", err)
	}
	if pol.State != "off" || pol.SlowDownReplies {
		t.Fatalf("conflict policy = %+v, want {State:off SlowDownReplies:false}", pol)
	}
	polB, err := ReadCellAutoWakePolicy(CellsListPath(), iidB)
	if err != nil || polB.State != "on" || !polB.SlowDownReplies {
		t.Fatalf("beta policy = %+v err=%v, want {State:on SlowDownReplies:true}", polB, err)
	}

	lst, err = CellsList(Streams{Out: io.Discard, Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, broken = readCellsList()
	if broken || raw == nil {
		t.Fatalf("readCellsList after rewrite broken=%v raw=%v", broken, raw)
	}
	aw := idList(raw, "auto_wake")
	awOff := idList(raw, "auto_wake_off")
	if aw[iidA] || !awOff[iidA] {
		t.Fatalf("expected auto_wake_off to win and strip auto_wake for %s; aw=%v awOff=%v", iidA, aw, awOff)
	}
	if !aw[iidB] || awOff[iidB] {
		t.Fatalf("expected %s to remain auto_wake=on; aw=%v awOff=%v", iidB, aw, awOff)
	}
	for _, c := range lst.Cells {
		if c.InstanceID == iidA {
			if !c.LocalLogin || !c.AutoAllowIPC || !c.SelfGuard {
				t.Fatalf("existing flags lost on conflict rewrite: %+v", c)
			}
			if c.AutoWake || !c.AutoWakeOff || !c.SlowDownRepliesOff {
				t.Fatalf("unexpected alpha flags after conflict rewrite: %+v", c)
			}
		}
	}
}

func TestReadCellAutoWakePolicyFailClosedAndNoCache(t *testing.T) {
	cellsEnv(t)
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		t.Fatal(err)
	}
	const iid = "ins_0123456789abcdef0123456789abcdef"
	p := CellsListPath()

	// Empty args / missing file -> unset, default slow-down ON, nil err.
	for _, tc := range []struct {
		name, path, id string
	}{
		{"empty_path", "", iid},
		{"empty_iid", p, ""},
		{"missing_file", p, iid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := ReadCellAutoWakePolicy(tc.path, tc.id)
			if err != nil || pol.State != "unset" || !pol.SlowDownReplies {
				t.Fatalf("got (%+v, %v), want ({unset true}, nil)", pol, err)
			}
		})
	}

	// Immediate back-to-back ON -> OFF -> ON flips (no mtime caching).
	for _, tc := range []struct {
		body    string
		want    string
		wantSDR bool
	}{
		{`{"v":1,"default":null,"cells":[],"auto_wake":["` + iid + `"]}`, "on", true},
		{`{"v":1,"default":null,"cells":[],"auto_wake_off":["` + iid + `"],"slow_down_replies_off":["` + iid + `"]}`, "off", false},
		{`{"v":1,"default":null,"cells":[],"auto_wake":["` + iid + `"]}`, "on", true},
		{`{"v":1,"default":null,"cells":[]}`, "unset", true},
	} {
		if err := WritePrivate(p, []byte(tc.body+"\n")); err != nil {
			t.Fatal(err)
		}
		pol, err := ReadCellAutoWakePolicy(p, iid)
		if err != nil || pol.State != tc.want || pol.SlowDownReplies != tc.wantSDR {
			t.Fatalf("body=%s -> (%+v, %v), want ({%s %v}, nil)", tc.body, pol, err, tc.want, tc.wantSDR)
		}
	}

	// Corrupt JSON / wrong types / invalid UTF-8 -> fail-closed OFF, SlowDownReplies=true, non-nil err.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"corrupt_json", []byte("{not json")},
		{"non_object", []byte("[]")},
		{"missing_cells", []byte(`{"auto_wake":["` + iid + `"]}`)},
		{"bad_cells_type", []byte(`{"cells":"nope"}`)},
		{"bad_auto_wake_type", []byte(`{"cells":[],"auto_wake":"on"}`)},
		{"bad_auto_wake_off_elem", []byte(`{"cells":[],"auto_wake_off":[123]}`)},
		{"bad_slow_down_type", []byte(`{"cells":[],"slow_down_replies_off":{}}`)},
		{"invalid_utf8", []byte{0xff, 0xfe, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := WritePrivate(p, tc.data); err != nil {
				t.Fatal(err)
			}
			pol, err := ReadCellAutoWakePolicy(p, iid)
			if err == nil || pol.State != "off" || !pol.SlowDownReplies {
				t.Fatalf("%s: got (%+v, %v), want ({off true}, non-nil err)", tc.name, pol, err)
			}
		})
	}

	// Non-regular path (directory) -> fail-closed OFF.
	t.Run("directory", func(t *testing.T) {
		dirPath := filepath.Join(t.TempDir(), "cells-dir")
		if err := os.Mkdir(dirPath, 0o700); err != nil {
			t.Fatal(err)
		}
		pol, err := ReadCellAutoWakePolicy(dirPath, iid)
		if err == nil || pol.State != "off" || !pol.SlowDownReplies {
			t.Fatalf("directory: got (%+v, %v), want ({off true}, non-nil err)", pol, err)
		}
	})

	// Non-private file -> fail-closed OFF.
	t.Run("non_private", func(t *testing.T) {
		np := filepath.Join(t.TempDir(), "cells-public.json")
		if err := WritePrivate(np, []byte(`{"v":1,"default":null,"cells":[],"auto_wake":["`+iid+`"]}`+"\n")); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			// Grant Everyone (S-1-1-0) read access so OwnedPrivateFile rejects the file.
			cmd := exec.Command("icacls", np, "/grant", "*S-1-1-0:(R)")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("icacls grant failed: %v: %s", err, out)
			}
		} else {
			if err := os.Chmod(np, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		pol, err := ReadCellAutoWakePolicy(np, iid)
		if err == nil || pol.State != "off" || !pol.SlowDownReplies {
			t.Fatalf("non_private: got (%+v, %v), want ({off true}, non-nil err)", pol, err)
		}
	})

	// Symlink (or junction on Windows) -> fail-closed OFF.
	t.Run("symlink_or_junction", func(t *testing.T) {
		linkDir := t.TempDir()
		if runtime.GOOS == "windows" {
			targetDir := filepath.Join(linkDir, "real-dir")
			junc := filepath.Join(linkDir, "junc-cells.json")
			if err := os.Mkdir(targetDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junc, targetDir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("mklink /J failed: %v: %s", err, out)
			}
			t.Cleanup(func() { _ = os.Remove(junc) })
			pol, err := ReadCellAutoWakePolicy(junc, iid)
			if err == nil || pol.State != "off" || !pol.SlowDownReplies {
				t.Fatalf("junction: got (%+v, %v), want ({off true}, non-nil err)", pol, err)
			}
			return
		}
		target := filepath.Join(linkDir, "real.json")
		if err := WritePrivate(target, []byte(`{"v":1,"default":null,"cells":[],"auto_wake":["`+iid+`"]}`+"\n")); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(linkDir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		pol, err := ReadCellAutoWakePolicy(link, iid)
		if err == nil || pol.State != "off" || !pol.SlowDownReplies {
			t.Fatalf("symlink: got (%+v, %v), want ({off true}, non-nil err)", pol, err)
		}
	})
}
