package cli

import (
	"errors"
	"io"
	"sort"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// cellsListFields is amdx's MESH_CELLS_LIST_FIELDS.
var cellsListFields = []string{"name", "instance_id", "mesh_id", "mesh_name", "base", "key", "created", "needs_approval"}

// CellsLock is amdx's _MeshCellsLock: the exclusive lock on <state>/a4sx/cells.json.lock around a read-modify-write
// of the cell list.
func CellsLock() (*FileLock, error) {
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		return nil, err
	}
	return Lock(CellsListPath() + ".lock")
}

func (c Cell) field(k string) any {
	switch k {
	case "name":
		return c.Name
	case "instance_id":
		return c.InstanceID
	case "mesh_id":
		return strOr(c.MeshID, c.MeshID != "")
	case "mesh_name":
		return strOr(c.MeshName, c.HasMeshName)
	case "base":
		return strOr(c.Base, c.HasBase)
	case "key":
		return CellRef(c.MeshID, c.Name)
	case "created":
		return strOr(c.Created, c.HasCreated)
	case "needs_approval":
		return c.NeedsApproval
	}
	return nil
}

func strOr(s string, has bool) any {
	if !has {
		return nil
	}
	return s
}

func (c Cell) record(keys []string) Obj {
	o := Obj{}
	for _, k := range keys {
		o = append(o, pyjson.KV{K: k, V: c.field(k)})
	}
	return o
}

func (l CellList) defaultCell() *Cell {
	if l.Default == "" {
		return nil
	}
	for i := range l.Cells {
		if l.Cells[i].InstanceID == l.Default && !l.Cells[i].Duplicate {
			return &l.Cells[i]
		}
	}
	return nil
}

// idsOf is _mesh_cells_local_login_ids over a list as read: the sorted instance ids whose flag is set.
func (l CellList) idsOf(flag func(Cell) bool) []any {
	set := map[string]bool{}
	for _, c := range l.Cells {
		if flag(c) {
			set[c.InstanceID] = true
		}
	}
	ids := make([]string, 0, len(set))
	for k := range set {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	out := make([]any, len(ids))
	for i, k := range ids {
		out[i] = k
	}
	return out
}

var defaultKeys = []string{"base", "mesh_id", "name", "instance_id"}

// listIDKeys are the top-level instance-id list keys persisted in cells.json.
var listIDKeys = []struct {
	k  string
	on func(Cell) bool
}{
	{"local_login", func(c Cell) bool { return c.LocalLogin }},
	{"local_login_off", func(c Cell) bool { return c.LocalLoginOff }},
	{"follow", func(c Cell) bool { return c.Follow }},
	{"auto_allow_ipc", func(c Cell) bool { return c.AutoAllowIPC }},
	{"auto_allow_ipc_off", func(c Cell) bool { return c.AutoAllowIPCOff }},
	{"self_guard", func(c Cell) bool { return c.SelfGuard }},
	{"self_guard_off", func(c Cell) bool { return c.SelfGuardOff }},
	{"auto_wake", func(c Cell) bool { return c.AutoWake }},
	{"auto_wake_off", func(c Cell) bool { return c.AutoWakeOff }},
	{"slow_down_replies_off", func(c Cell) bool { return c.SlowDownRepliesOff }},
	{"grok_allow_read", func(c Cell) bool { return c.GrokAllowRead }},
	{"grok_allow_send", func(c Cell) bool { return c.GrokAllowSend }},
	{"grok_perm_declined", func(c Cell) bool { return c.GrokPermDeclined }},
	{"wake_prompt_dismissed", func(c Cell) bool { return c.WakePromptDismissed }},
}

// SaveCellsList is amdx's _mesh_cells_list_save: cells.json written private (0600, or the private DACL at create
// time on Windows) through a fresh temp file and a rename; the default as the record of its cell.
func SaveCellsList(l CellList) error {
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		return err
	}
	var def any
	if dc := l.defaultCell(); dc != nil {
		def = dc.record(defaultKeys)
	}
	cells := make([]any, 0, len(l.Cells))
	for _, c := range l.Cells {
		cells = append(cells, c.record(cellsListFields))
	}
	body := Obj{{K: "v", V: 1}, {K: "default", V: def}, {K: "cells", V: cells}}
	for _, f := range listIDKeys {
		if ids := l.idsOf(f.on); len(ids) > 0 {
			body = append(body, pyjson.KV{K: f.k, V: ids})
		}
	}
	if len(l.RelayPins) > 0 {
		body = append(body, pyjson.KV{K: "relay_pins", V: l.RelayPins})
	}
	if wauv := wakeAllowedUntriedObj(l); len(wauv) > 0 {
		body = append(body, pyjson.KV{K: "wake_allowed_untried_version", V: wauv})
	}
	return WritePrivate(CellsListPath(), []byte(DumpsPy(body, 1)+"\n"))
}

// listBody is amdx's _mesh_cells_list_body of a list as read: what decides whether the file needs a rewrite.
// Includes all persisted top-level flag lists and relay_pins so normalized changes trigger a rewrite.
func listBody(l CellList) string {
	cells := make([]any, 0, len(l.Cells))
	for _, c := range l.Cells {
		cells = append(cells, c.record(cellsListFields))
	}
	var def any
	for _, c := range l.Cells {
		if l.Default != "" && c.InstanceID == l.Default {
			def = c.record(defaultKeys)
			break
		}
	}
	m := map[string]any{"default": def, "cells": cells}
	for _, f := range listIDKeys {
		if ids := l.idsOf(f.on); len(ids) > 0 {
			m[f.k] = ids
		}
	}
	if len(l.RelayPins) > 0 {
		m["relay_pins"] = l.RelayPins
	}
	if wauv := wakeAllowedUntriedObj(l); len(wauv) > 0 {
		m["wake_allowed_untried_version"] = wauv
	}
	return sortedDumps(m)
}

// rawListBody is _mesh_cells_list_body of the file as it was read.
func rawListBody(raw Obj) string {
	cv, _ := raw.Get("cells")
	var cells []any
	if arr, ok := cv.([]any); ok {
		for _, x := range arr {
			o, ok := x.(Obj)
			if !ok {
				continue
			}
			rec := Obj{}
			for _, k := range cellsListFields {
				v, _ := o.Get(k)
				rec = append(rec, pyjson.KV{K: k, V: v})
			}
			cells = append(cells, rec)
		}
	}
	if cells == nil {
		cells = []any{}
	}
	d, _ := raw.Get("default")
	m := map[string]any{"default": d, "cells": cells}
	for _, f := range listIDKeys {
		ids := idList(raw, f.k)
		if len(ids) == 0 {
			continue
		}
		ks := make([]string, 0, len(ids))
		for id := range ids {
			ks = append(ks, id)
		}
		sort.Strings(ks)
		a := make([]any, len(ks))
		for i, id := range ks {
			a[i] = id
		}
		m[f.k] = a
	}
	if rp, ok := raw.Get("relay_pins"); ok && rp != nil {
		if ro, isObj := rp.(Obj); !isObj || len(ro) > 0 {
			m["relay_pins"] = rp
		}
	}
	if wauv, ok := raw.Get("wake_allowed_untried_version"); ok && wauv != nil {
		if wo, isObj := wauv.(Obj); !isObj || len(wo) > 0 {
			m["wake_allowed_untried_version"] = wauv
		}
	}
	return sortedDumps(m)
}

// sortedDumps is json.dumps(v, sort_keys=True).
func sortedDumps(v any) string { return pyjson.DumpsSorted(toSorted(v)) }

func toSorted(v any) any {
	switch x := v.(type) {
	case Obj:
		m := map[string]any{}
		for _, kv := range x {
			m[kv.K] = toSorted(kv.V)
		}
		return m
	case map[string]any:
		m := map[string]any{}
		for k, e := range x {
			m[k] = toSorted(e)
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i, e := range x {
			a[i] = toSorted(e)
		}
		return a
	}
	return v
}

// wakeAllowedUntriedObj returns a sorted {instance_id: exact_version} Obj for cells with a valid consented version.
func wakeAllowedUntriedObj(l CellList) Obj {
	vals := map[string]string{}
	for _, c := range l.Cells {
		if ver, ok := ValidWakeUntriedVersion(c.WakeAllowedUntriedVersion); ok && MeshInsIDRE.MatchString(c.InstanceID) {
			vals[c.InstanceID] = ver
		}
	}
	if len(vals) == 0 {
		return nil
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(Obj, 0, len(keys))
	for _, k := range keys {
		out = append(out, pyjson.KV{K: k, V: vals[k]})
	}
	return out
}

// relayPins is the list read's `relay_pins`: per stored cell, the valid peer names (at most 64), none empty.
func relayPins(raw Obj, cells []Cell) Obj {
	if raw == nil {
		return nil
	}
	rp, _ := raw.Get("relay_pins")
	o, ok := rp.(Obj)
	if !ok {
		return nil
	}
	live := map[string]bool{}
	for _, c := range cells {
		live[c.InstanceID] = true
	}
	var out Obj
	for _, kv := range o {
		a, isList := kv.V.([]any)
		if !live[kv.K] || !isList {
			continue
		}
		var pins []any
		for _, p := range a {
			if s, ok := p.(string); ok && MeshCellNameRE.MatchString(s) {
				pins = append(pins, s)
			}
		}
		if len(pins) > 64 {
			pins = pins[:64]
		}
		if len(pins) > 0 {
			out = out.Set(kv.K, pins)
		}
	}
	return out
}

// CellsListSet is amdx's _mesh_cells_list_set: under the list's lock, read the list, apply update and write it.
func CellsListSet(s Streams, update func(*CellList)) (CellList, error) {
	l, err := CellsLock()
	if err != nil {
		return CellList{}, err
	}
	defer l.Unlock()
	lst := CellsListRW(Streams{Out: io.Discard, Err: io.Discard}, false) // _mesh_cells_list_read: no notes
	update(&lst)
	return lst, SaveCellsList(lst)
}

// ErrWakePromptCellNotFound reports that no local cell matched the wake-prompt dismissal target.
var ErrWakePromptCellNotFound = errors.New("cell_not_found")

// ErrWakePromptCellAmbiguous reports that more than one local cell matched the wake-prompt dismissal target.
var ErrWakePromptCellAmbiguous = errors.New("cell_ambiguous")

// ErrCellsListBroken reports that cells.json exists but could not be safely read (corrupt, symlink, or non-private).
var ErrCellsListBroken = errors.New("cells_list_broken")

// DismissCellWakePrompt records wake_prompt_dismissed=true for one local cell in cells.json under the exclusive
// list lock, using WritePrivate (0600 / private DACL atomic replace with symlink refusal).
// It refuses to overwrite a broken/unreadable/symlink cells.json and never alters auto_wake or auto_wake_off.
func DismissCellWakePrompt(cellName, meshID, instanceID string) error {
	l, err := CellsLock()
	if err != nil {
		return err
	}
	defer l.Unlock()
	if _, broken := readCellsList(); broken {
		return ErrCellsListBroken
	}
	lst := cellsList(Streams{Out: io.Discard, Err: io.Discard}, false)
	if lst.Broken {
		return ErrCellsListBroken
	}
	wantMesh := meshID
	if wantMesh == "standalone" {
		wantMesh = ""
	}
	matchIdx := -1
	matches := 0
	for i := range lst.Cells {
		c := lst.Cells[i]
		if instanceID != "" {
			if c.InstanceID != instanceID {
				continue
			}
			if cellName != "" && c.Name != cellName {
				continue
			}
		} else {
			if c.Name != cellName {
				continue
			}
			if meshID != "" && c.MeshID != wantMesh {
				continue
			}
		}
		matchIdx = i
		matches++
	}
	if matches == 0 {
		return ErrWakePromptCellNotFound
	}
	if matches > 1 {
		return ErrWakePromptCellAmbiguous
	}
	if lst.Cells[matchIdx].WakePromptDismissed {
		return nil
	}
	lst.Cells[matchIdx].WakePromptDismissed = true
	return SaveCellsList(lst)
}
