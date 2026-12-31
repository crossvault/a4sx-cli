package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The cell store this host keeps (amdx's _mesh_stored_cells, _mesh_standalone_cells and _mesh_cells_list):
// <state>/a4sx/keys/cells/<mesh id>/<name>.key with its <name>.json sidecar (no secret in it), the standalone cells
// under keys/cells/standalone/, and <state>/a4sx/cells.json (the default, and per-cell settings). Keys are never read
// here.

var (
	MeshIDRE             = regexp.MustCompile(`^msh_[A-Za-z0-9]{1,64}$`)
	MeshInsIDRE          = regexp.MustCompile(`^ins_[A-Za-z0-9]{1,64}$`)
	MeshCellNameRE       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$`)
	MeshRegNameRE        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	movedAtRE            = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T[0-9:]{8}(\.\d{1,6})?Z$`)
	wakeUntriedVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)
)

const (
	meshPairScope   = "mesh:join"
	standaloneDir   = "standalone"
	cellsListName   = "cells.json"
	meshFlowsMaxLen = 16 << 20 // MESH_FLOWS_MAX_BYTES
)

// cellOSShown lists the canonical OS keys matching amdx's MESH_CELL_OS_SHOWN and internal/launch/cell.go,
// plus legacy "darwin" for backwards compatibility with existing callers/tests.
var cellOSShown = map[string]bool{"linux": true, "wsl": true, "macos": true, "darwin": true, "windows": true}

// CellsRoot is amdx's _mesh_cells_root.
func CellsRoot() string { return filepath.Join(StateA4sx(), "keys", "cells") }

// CellsListPath is amdx's _mesh_cells_list_path.
func CellsListPath() string { return filepath.Join(StateA4sx(), cellsListName) }

// CellRef is amdx's _mesh_cell_ref: the key reference a cells.json entry holds.
func CellRef(meshID, name string) string {
	if meshID == "" {
		meshID = standaloneDir
	}
	return "cells/" + meshID + "/" + name + ".key"
}

// PrivateFileOK is amdx's _ipc_private_file_ok: a regular file (not followed) that is ours and grants nobody else
// write access (mask 0o022).
func PrivateFileOK(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return ownedPrivate(path, fi, 0o022)
}

// ReadSmall is amdx's _mesh_read_small: a regular file read without following a link, at most MESH_FLOWS_MAX_BYTES
// (16 MiB), as UTF-8.
func ReadSmall(path string) (string, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", ErrNotRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, meshFlowsMaxLen+1))
	if err != nil {
		return "", err
	}
	if len(b) > meshFlowsMaxLen {
		return "", errors.New("file too large")
	}
	if !utf8.Valid(b) { // bytes.decode(): strict UTF-8
		return "", errors.New("not UTF-8")
	}
	return string(b), nil
}

// KeyMeta is amdx's _mesh_key_meta: the sidecar of a stored key, or nil when absent or not a private file of ours.
func KeyMeta(keyPath string) Obj {
	meta := strings.TrimSuffix(keyPath, ".key") + ".json"
	if !strings.HasSuffix(keyPath, ".key") {
		meta = keyPath + ".json"
	}
	if !PrivateFileOK(meta) || !PrivateFileOK(keyPath) {
		return nil
	}
	raw, err := ReadSmall(meta)
	if err != nil {
		return nil
	}
	v, err := LoadsOrdered([]byte(raw))
	if err != nil {
		return nil
	}
	o, _ := v.(Obj)
	return o
}

func listEq(v any, want ...string) bool {
	a, ok := v.([]any)
	if !ok || len(a) != len(want) {
		return false
	}
	for i := range a {
		if s, ok := a[i].(string); !ok || s != want[i] {
			return false
		}
	}
	return true
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		return x != "0" && x != "0.0"
	case []any:
		return len(x) > 0
	case Obj:
		return len(x) > 0
	}
	return true
}

// metaIID is amdx's _mesh_cell_meta_iid: the instance id when the sidecar names exactly that one cell.
func metaIID(meta Obj, meshID, name string) string {
	if meta == nil {
		return ""
	}
	sc, _ := meta.Get("scopes")
	b, _ := meta.Get("binding")
	ms, _ := meta.Get("meshes")
	if !listEq(sc, meshPairScope) || truthy(b) || !listEq(ms, meshID) || GetStr(meta, "name") != name {
		return ""
	}
	iid := GetStr(meta, "instance_id")
	cs, _ := meta.Get("cells")
	if !MeshInsIDRE.MatchString(iid) || !listEq(cs, iid) {
		return ""
	}
	return iid
}

// StoredCell is one cell key on disk (amdx's _mesh_stored_cells / _mesh_standalone_cells entry).
type StoredCell struct {
	MeshID, Name, InstanceID, Key, MeshName, Created string // MeshID "": standalone; MeshName/Created "": None
	HasMeshName, HasCreated                          bool
}

func sortedDir(p string) []string {
	ents, err := os.ReadDir(p)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// StoredCells is amdx's _mesh_stored_cells (all meshes, all names).
func StoredCells() []StoredCell {
	root := CellsRoot()
	var out []StoredCell
	for _, mid := range sortedDir(root) {
		if !MeshIDRE.MatchString(mid) {
			continue
		}
		for _, f := range sortedDir(filepath.Join(root, mid)) {
			n := ""
			if strings.HasSuffix(f, ".key") {
				n = f[:len(f)-4]
			}
			if !MeshCellNameRE.MatchString(n) {
				continue
			}
			path := filepath.Join(root, mid, f)
			meta := KeyMeta(path)
			iid := metaIID(meta, mid, n)
			if iid == "" {
				continue
			}
			c := StoredCell{MeshID: mid, Name: n, InstanceID: iid, Key: path}
			if mn := GetStr(meta, "mesh_name"); MeshRegNameRE.MatchString(mn) {
				c.MeshName, c.HasMeshName = mn, true
			}
			if cr, ok := meta.Get("created"); ok {
				if s, ok := cr.(string); ok {
					c.Created, c.HasCreated = Clean(s, 32), true
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// StandaloneCells is amdx's _mesh_standalone_cells.
func StandaloneCells() []StoredCell {
	d := filepath.Join(CellsRoot(), standaloneDir)
	var out []StoredCell
	for _, f := range sortedDir(d) {
		n := ""
		if strings.HasSuffix(f, ".key") {
			n = f[:len(f)-4]
		}
		if !MeshCellNameRE.MatchString(n) {
			continue
		}
		path := filepath.Join(d, f)
		meta := KeyMeta(path)
		if meta == nil {
			continue
		}
		sc, _ := meta.Get("scopes")
		b, _ := meta.Get("binding")
		ms, _ := meta.Get("meshes")
		st, _ := meta.Get("standalone")
		if !listEq(sc, meshPairScope) || truthy(b) || !listEq(ms) || GetStr(meta, "name") != n || !pyjson.IsTrue(st) {
			continue
		}
		iid := GetStr(meta, "instance_id")
		cs, _ := meta.Get("cells")
		if !MeshInsIDRE.MatchString(iid) || !listEq(cs, iid) {
			continue
		}
		c := StoredCell{Name: n, InstanceID: iid, Key: path}
		if cr, ok := meta.Get("created"); ok {
			if s, ok := cr.(string); ok {
				c.Created, c.HasCreated = Clean(s, 32), true
			}
		}
		out = append(out, c)
	}
	return out
}

// Cell is one entry of the cell list (amdx's _mesh_cells_list entry).
type Cell struct {
	StoredCell
	Base                              string // "": None
	HasBase                           bool
	NeedsApproval                     bool
	ApprovalSeen                      string
	MovedAway                         Obj // {at, os}; nil: None
	LocalLogin, LocalLoginOff, Follow bool
	AutoAllowIPC, AutoAllowIPCOff     bool
	SelfGuard, SelfGuardOff           bool
	AutoWake, AutoWakeOff             bool
	CodexQueueWake, CodexQueueWakeOff bool
	SlowDownRepliesOff                bool
	GrokAllowRead                     bool
	GrokAllowSend                     bool
	GrokPermDeclined                  bool
	WakePromptDismissed               bool
	WakeAllowedUntriedVersion         string
	Duplicate                         bool
}

// AutoWakePolicy is the per-cell auto-wake and endless-reply slow-down setting read directly from cells.json
// without caching (fail-closed on unreadable, non-private, non-regular, symlink, or corrupt files).
type AutoWakePolicy struct {
	State               string // "on", "off", or "unset"
	SlowDownReplies     bool   // default true; false when instance_id is listed in slow_down_replies_off
	WakePromptDismissed bool   // true when instance_id is listed in wake_prompt_dismissed
}

// GrokPermPolicy is the per-cell Grok mesh-tool permission setting read directly from cells.json
// without caching (fail-closed to all-false on unreadable, non-private, non-regular, symlink, or corrupt files).
type GrokPermPolicy struct {
	AllowRead bool // true when instance_id is listed in grok_allow_read
	AllowSend bool // true when instance_id is listed in grok_allow_send
	Declined  bool // true when instance_id is listed in grok_perm_declined
}

// readCellsPolicyObj reads and validates cellsJSONPath using pf.OpenNoFollow and pf.OwnedPrivateFile
// with no mtime cache. Returns (nil, nil) when the file does not exist.
func readCellsPolicyObj(cellsJSONPath string) (Obj, error) {
	f, err := pf.OpenNoFollow(cellsJSONPath, policyOpenFlags, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	uid, err := pf.Uid()
	if err != nil {
		return nil, err
	}
	if !pf.OwnedPrivateFile(f, fi, uid, 0o077) {
		return nil, errors.New("cells policy file is not private")
	}
	b, err := io.ReadAll(io.LimitReader(f, meshFlowsMaxLen+1))
	if err != nil {
		return nil, err
	}
	if len(b) > meshFlowsMaxLen {
		return nil, errors.New("cells policy file too large")
	}
	if !utf8.Valid(b) {
		return nil, errors.New("cells policy file is not UTF-8")
	}
	v, err := LoadsOrdered(b)
	if err != nil {
		return nil, err
	}
	raw, ok := v.(Obj)
	if !ok {
		return nil, errors.New("cells policy file must be a JSON object")
	}
	cellsVal, hasCells := raw.Get("cells")
	if !hasCells {
		return nil, errors.New("cells policy file missing cells list")
	}
	if _, ok := cellsVal.([]any); !ok {
		return nil, errors.New("cells policy file has invalid cells list")
	}
	return raw, nil
}

// ReadCellAutoWakePolicy reads cellsJSONPath using pf.OpenNoFollow and pf.OwnedPrivateFile with no mtime cache
// so ON->OFF flips apply immediately without restarting the proxy.
//
// Fail-closed behavior:
//   - If cellsJSONPath is empty, instanceID is empty, or the file does not exist: returns ("unset", true), nil.
//   - If the file exists but is a symlink/reparse point, non-regular, not privately owned (0o077 mask on POSIX;
//     private DACL on Windows), oversized, unreadable, or malformed JSON: returns ("off", true), non-nil error.
//   - If instanceID appears in both auto_wake and auto_wake_off: auto_wake_off always wins ("off").
func ReadCellAutoWakePolicy(cellsJSONPath, instanceID string) (AutoWakePolicy, error) {
	unset := AutoWakePolicy{State: "unset", SlowDownReplies: true}
	failClosed := AutoWakePolicy{State: "off", SlowDownReplies: true}
	if cellsJSONPath == "" || instanceID == "" {
		return unset, nil
	}
	raw, err := readCellsPolicyObj(cellsJSONPath)
	if err != nil {
		return failClosed, err
	}
	if raw == nil {
		return unset, nil
	}
	awOff, err := strictIDList(raw, "auto_wake_off")
	if err != nil {
		return failClosed, err
	}
	awOn, err := strictIDList(raw, "auto_wake")
	if err != nil {
		return failClosed, err
	}
	sdrOff, err := strictIDList(raw, "slow_down_replies_off")
	if err != nil {
		return failClosed, err
	}
	wpd, err := strictIDList(raw, "wake_prompt_dismissed")
	if err != nil {
		return failClosed, err
	}
	p := AutoWakePolicy{
		State:               "unset",
		SlowDownReplies:     !sdrOff[instanceID],
		WakePromptDismissed: wpd[instanceID],
	}
	// Fail-closed tie-breaker: auto_wake_off always wins over auto_wake.
	if awOff[instanceID] {
		p.State = "off"
	} else if awOn[instanceID] {
		p.State = "on"
	}
	return p, nil
}

// ReadCellCodexQueueWakePolicy reads the per-cell codex_queue_wake opt-in setting directly from
// cellsJSONPath via pf.OpenNoFollow + pf.OwnedPrivateFile with no mtime cache.
//
// Fail-closed, strictly default OFF:
//   - Empty path, empty instanceID, or missing file: returns (false, nil).
//   - Symlink/reparse point, non-regular, non-private, oversized, unreadable, or malformed JSON:
//     returns (false, err).
//   - codex_queue_wake_off always wins over codex_queue_wake.
func ReadCellCodexQueueWakePolicy(cellsJSONPath, instanceID string) (bool, error) {
	if cellsJSONPath == "" || instanceID == "" {
		return false, nil
	}
	raw, err := readCellsPolicyObj(cellsJSONPath)
	if err != nil {
		return false, err
	}
	if raw == nil {
		return false, nil
	}
	cqOff, err := strictIDList(raw, "codex_queue_wake_off")
	if err != nil {
		return false, err
	}
	cqOn, err := strictIDList(raw, "codex_queue_wake")
	if err != nil {
		return false, err
	}
	if cqOff[instanceID] {
		return false, nil
	}
	return cqOn[instanceID], nil
}

// ReadCellGrokPermPolicy reads per-cell Grok tool-permission ticks directly from cellsJSONPath
// without caching (fail-closed to all-false on symlink, non-regular, non-private, or malformed files).
func ReadCellGrokPermPolicy(cellsJSONPath, instanceID string) (GrokPermPolicy, error) {
	var zero GrokPermPolicy
	if cellsJSONPath == "" || instanceID == "" {
		return zero, nil
	}
	raw, err := readCellsPolicyObj(cellsJSONPath)
	if err != nil {
		return zero, err
	}
	if raw == nil {
		return zero, nil
	}
	allowRead, err := strictIDList(raw, "grok_allow_read")
	if err != nil {
		return zero, err
	}
	allowSend, err := strictIDList(raw, "grok_allow_send")
	if err != nil {
		return zero, err
	}
	declined, err := strictIDList(raw, "grok_perm_declined")
	if err != nil {
		return zero, err
	}
	return GrokPermPolicy{
		AllowRead: allowRead[instanceID],
		AllowSend: allowSend[instanceID],
		Declined:  declined[instanceID],
	}, nil
}

// ValidWakeUntriedVersion normalizes and strictly validates an exact semver-like version string
// (e.g. "2.6.8", "1.0.105", "0.181.0"). Rejects "", "unknown", wildcards, whitespace, and control chars.
func ValidWakeUntriedVersion(ver string) (string, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if v == "" || len(v) > 64 || strings.EqualFold(v, "unknown") {
		return "", false
	}
	if !wakeUntriedVersionRE.MatchString(v) {
		return "", false
	}
	return v, true
}

// ReadCellWakeAllowedUntriedVersion reads the exact untried version string explicitly consented
// for instanceID from cellsJSONPath without caching (fail-closed to "" on symlink, non-regular,
// non-private, malformed, or invalid version strings).
func ReadCellWakeAllowedUntriedVersion(cellsJSONPath, instanceID string) (string, error) {
	if cellsJSONPath == "" || instanceID == "" {
		return "", nil
	}
	raw, err := readCellsPolicyObj(cellsJSONPath)
	if err != nil {
		return "", err
	}
	if raw == nil {
		return "", nil
	}
	v, ok := raw.Get("wake_allowed_untried_version")
	if !ok || v == nil {
		return "", nil
	}
	obj, ok := v.(Obj)
	if !ok {
		return "", fmt.Errorf("cells policy key %q must be a JSON object", "wake_allowed_untried_version")
	}
	ev, has := obj.Get(instanceID)
	if !has || ev == nil {
		return "", nil
	}
	s, ok := ev.(string)
	if !ok {
		return "", fmt.Errorf("cells policy key %q[%q] must be a string", "wake_allowed_untried_version", instanceID)
	}
	ver, valid := ValidWakeUntriedVersion(s)
	if !valid {
		return "", fmt.Errorf("cells policy key %q[%q] is not a valid version string", "wake_allowed_untried_version", instanceID)
	}
	return ver, nil
}

func versionMap(raw Obj, key string) map[string]string {
	out := map[string]string{}
	if raw == nil {
		return out
	}
	v, _ := raw.Get(key)
	o, ok := v.(Obj)
	if !ok {
		return out
	}
	for _, kv := range o {
		if !MeshInsIDRE.MatchString(kv.K) {
			continue
		}
		if s, ok := kv.V.(string); ok {
			if ver, valid := ValidWakeUntriedVersion(s); valid {
				out[kv.K] = ver
			}
		}
	}
	return out
}

func strictIDList(raw Obj, key string) (map[string]bool, error) {
	v, ok := raw.Get(key)
	if !ok {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("cells policy key %q must be a JSON array", key)
	}
	out := make(map[string]bool, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok {
			return nil, fmt.Errorf("cells policy key %q must contain only strings", key)
		}
		if MeshInsIDRE.MatchString(s) {
			out[s] = true
		}
	}
	return out, nil
}

// CellList is amdx's _mesh_cells_list(write=False): the default cell's instance id ("" for None) and the cells.
type CellList struct {
	Default   string
	Cells     []Cell
	RelayPins Obj  // {instance id: [peer names]}, only for the cells stored here (nil: none)
	Broken    bool // true when cells.json existed on disk but could not be read or parsed
}

func idList(raw Obj, key string) map[string]bool {
	out := map[string]bool{}
	v, _ := raw.Get(key)
	a, _ := v.([]any)
	for _, x := range a {
		if s, ok := x.(string); ok && MeshInsIDRE.MatchString(s) {
			out[s] = true
		}
	}
	return out
}

func movedOK(v any) Obj {
	o, ok := v.(Obj)
	if !ok {
		return nil
	}
	at := GetStr(o, "at")
	if !movedAtRE.MatchString(at) {
		return nil
	}
	var osv any
	if s := GetStr(o, "os"); cellOSShown[s] {
		osv = s
	}
	return Obj{{K: "at", V: at}, {K: "os", V: osv}}
}

// CellsList is amdx's _mesh_cells_list(): cells.json checked against the stored keys, with its notes on stderr (a
// list that couldn't be read, several keys naming one cell), written back under the list's lock when the check
// changed it (the first read migrates the cells stored before it existed). A failed write is left for the next read:
// the keys stay the truth.
// A state dir that isn't private and real, or a lock that can't be taken, is refused (_MeshCellsLock raises): never
// an unlocked read.
func CellsList(s Streams) (CellList, error) {
	l, err := CellsLock()
	if err != nil {
		return CellList{}, err
	}
	defer l.Unlock()
	return cellsList(s, true), nil
}

// CellsListRW is _mesh_cells_list(write=False): no lock, never a write. write true is CellsList (it can refuse).
func CellsListRW(s Streams, write bool) CellList {
	if write {
		panic("cli.CellsListRW: write=true") // a programming error: CellsList is the locked form, and it can refuse
	}
	return cellsList(s, false)
}

// testCellsRead runs as cellsList returns, after its write, still inside CellsList's lock (tests: is it held?).
var testCellsRead func()

// ReadCellsListRaw returns cells.json as an object (nil: no file) and whether it is unreadable/malformed.
func ReadCellsListRaw() (raw Obj, broken bool) { return readCellsList() }

// readCellsList is cells.json as an object (nil: no file), and whether there is one that can't be read as a list.
func readCellsList() (raw Obj, broken bool) {
	p := CellsListPath()
	if _, err := os.Lstat(p); err == nil {
		ok := false
		if PrivateFileOK(p) {
			if txt, err := ReadSmall(p); err == nil {
				if v, err := LoadsOrdered([]byte(txt)); err == nil {
					if o, isO := v.(Obj); isO {
						if c, _ := o.Get("cells"); c != nil {
							if _, isA := c.([]any); isA {
								raw, ok = o, true
							}
						}
					}
				}
			}
		}
		if !ok {
			raw, broken = nil, true
		}
	}
	return raw, broken
}

// CellsNamed counts the cells of this name in the list (it writes and prints nothing); ok false: it can't be read.
func CellsNamed(name string) (n int, ok bool) {
	if _, broken := readCellsList(); broken {
		return 0, false
	}
	for _, c := range append(StoredCells(), StandaloneCells()...) {
		if c.Name == name {
			n++
		}
	}
	return n, true
}

func cellsList(s Streams, write bool) CellList {
	if testCellsRead != nil {
		defer testCellsRead()
	}
	p := CellsListPath()
	raw, broken := readCellsList()
	type key struct{ mid, name string }
	disk := map[key]StoredCell{}
	var order []key
	for _, c := range append(StoredCells(), StandaloneCells()...) {
		k := key{c.MeshID, c.Name}
		if _, dup := disk[k]; !dup {
			order = append(order, k)
		}
		disk[k] = c
	}
	local := idList(raw, "local_login")
	off := idList(raw, "local_login_off")
	for k := range local {
		delete(off, k)
	}
	follow := idList(raw, "follow")
	aaOn, aaOff := idList(raw, "auto_allow_ipc"), idList(raw, "auto_allow_ipc_off")
	for k := range aaOn {
		delete(aaOff, k)
	}
	sgOn, sgOff := idList(raw, "self_guard"), idList(raw, "self_guard_off")
	for k := range sgOn {
		delete(sgOff, k)
	}
	awOn, awOff := idList(raw, "auto_wake"), idList(raw, "auto_wake_off")
	for k := range awOff {
		delete(awOn, k) // fail-closed: auto_wake_off always wins over auto_wake
	}
	cqOn, cqOff := idList(raw, "codex_queue_wake"), idList(raw, "codex_queue_wake_off")
	for k := range cqOff {
		delete(cqOn, k) // fail-closed: codex_queue_wake_off always wins over codex_queue_wake
	}
	sdrOff := idList(raw, "slow_down_replies_off")
	grokAllowRead := idList(raw, "grok_allow_read")
	grokAllowSend := idList(raw, "grok_allow_send")
	grokPermDeclined := idList(raw, "grok_perm_declined")
	wpd := idList(raw, "wake_prompt_dismissed")
	wakeAllowedUntried := versionMap(raw, "wake_allowed_untried_version")
	type pair struct {
		e   Obj
		row StoredCell
	}
	var cells []pair
	seen := map[key]bool{}
	if raw != nil {
		v, _ := raw.Get("cells")
		for _, x := range v.([]any) {
			e, ok := x.(Obj)
			if !ok {
				continue
			}
			mv, _ := e.Get("mesh_id")
			mid, _ := mv.(string)
			if mv == "" {
				mid = "\x00" // ("", name) is no stored cell's key: the standalone cell's is (None, name)
			}
			name, isStr := mustStr(e, "name")
			k := key{mid, name}
			row, have := disk[k]
			if !isStr || !have || seen[k] || GetStr(e, "instance_id") != row.InstanceID || GetStr(e, "key") != CellRef(mid, name) {
				continue
			}
			if mv != nil {
				if _, ok := mv.(string); !ok {
					continue
				}
			}
			seen[k] = true
			cells = append(cells, pair{e, row})
		}
	}
	for _, k := range order {
		if !seen[k] {
			cells = append(cells, pair{nil, disk[k]})
		}
	}
	var out []Cell
	for _, pr := range cells {
		meta := KeyMeta(pr.row.Key)
		c := Cell{StoredCell: pr.row}
		if b, ok := meta.Get("base"); ok {
			if bs, ok := b.(string); ok {
				c.Base, c.HasBase = Clean(bs, 256), true
			}
		}
		if !c.HasBase && pr.e != nil {
			if b, ok := pr.e.Get("base"); ok {
				if bs, ok := b.(string); ok {
					c.Base, c.HasBase = Clean(bs, 256), true
				}
			}
		}
		var ena, mna any
		if pr.e != nil {
			ena, _ = pr.e.Get("needs_approval")
		}
		mna, _ = meta.Get("needs_approval")
		c.NeedsApproval = pyjson.IsTrue(ena) || pyjson.IsTrue(mna)
		if as := GetStr(meta, "approval_seen"); c.NeedsApproval && (as == "reserved" || as == "pending" || as == "refused") {
			c.ApprovalSeen = as
		}
		mvd, _ := meta.Get("moved_away")
		c.MovedAway = movedOK(mvd)
		iid := c.InstanceID
		c.LocalLogin, c.LocalLoginOff, c.Follow = local[iid], off[iid], follow[iid]
		c.AutoAllowIPC, c.AutoAllowIPCOff = aaOn[iid], aaOff[iid]
		c.SelfGuard, c.SelfGuardOff = sgOn[iid], sgOff[iid]
		c.AutoWake, c.AutoWakeOff = awOn[iid], awOff[iid]
		c.CodexQueueWake, c.CodexQueueWakeOff = cqOn[iid], cqOff[iid]
		c.SlowDownRepliesOff = sdrOff[iid]
		c.GrokAllowRead = grokAllowRead[iid]
		c.GrokAllowSend = grokAllowSend[iid]
		c.GrokPermDeclined = grokPermDeclined[iid]
		c.WakePromptDismissed = wpd[iid]
		c.WakeAllowedUntriedVersion = wakeAllowedUntried[iid]
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].MeshID < out[j].MeshID
	})
	ids := map[string]int{}
	for _, c := range out {
		ids[c.InstanceID]++
	}
	for i := range out {
		out[i].Duplicate = ids[out[i].InstanceID] > 1
	}
	def := ""
	if raw != nil {
		if d, ok := raw.Get("default"); ok {
			if dobj, ok := d.(Obj); ok {
				for _, c := range out {
					if c.Duplicate {
						continue
					}
					if eqField(dobj, "base", c.Base, c.HasBase) && eqField(dobj, "mesh_id", c.MeshID, c.MeshID != "") &&
						eqField(dobj, "name", c.Name, true) && eqField(dobj, "instance_id", c.InstanceID, true) {
						def = c.InstanceID
						break
					}
				}
			}
		}
	}
	if broken {
		if shouldWarnBrokenCellsList(s.Err, p) {
			fmt.Fprintln(s.Err, fmt.Sprintf(CellsListBrokenText, Prog, Tilde(p)))
		}
	} else {
		clearBrokenCellsListWarned(p)
	}
	var dups []string
	seenDup := map[string]bool{}
	for _, c := range out {
		if c.Duplicate && !seenDup[c.InstanceID] {
			seenDup[c.InstanceID] = true
			dups = append(dups, c.InstanceID)
		}
	}
	sort.Strings(dups)
	if len(dups) > 0 {
		fmt.Fprintln(s.Err, fmt.Sprintf(CellsListDupsText, Prog, strings.Join(dups, ", "), Prog, Prog))
	}
	lst := CellList{Default: def, Cells: out, RelayPins: relayPins(raw, out), Broken: broken}
	if write && (broken || (raw != nil && rawListBody(raw) != listBody(lst)) || (raw == nil && len(out) > 0)) {
		_ = SaveCellsList(lst)
	}
	return lst
}

func mustStr(o Obj, k string) (string, bool) {
	v, ok := o.Get(k)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// eqField is d.get(k) == c.get(k) for a string-or-None field.
func eqField(d Obj, k, val string, has bool) bool {
	v, ok := d.Get(k)
	if !ok || v == nil {
		return !has
	}
	s, isStr := v.(string)
	return isStr && has && s == val
}

// PrivateDirOK is pf_owned_private for a folder (lstat'ed, not followed): ours and no access for anyone else.
func PrivateDirOK(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}
	return ownedPrivate(path, fi, 0o077)
}

var (
	cellsListBrokenWarnMu sync.Mutex
	cellsListBrokenWarned = map[string]bool{}
)

// shouldWarnBrokenCellsList deduplicates CellsListBrokenText per path within a process
// so repeated read-only inspections (such as `a4sx cell diagnose`) print the warning at most once.
func shouldWarnBrokenCellsList(errW io.Writer, path string) bool {
	if errW == nil || errW == io.Discard {
		return false
	}
	cellsListBrokenWarnMu.Lock()
	defer cellsListBrokenWarnMu.Unlock()
	if cellsListBrokenWarned[path] {
		return false
	}
	cellsListBrokenWarned[path] = true
	return true
}

func clearBrokenCellsListWarned(path string) {
	cellsListBrokenWarnMu.Lock()
	delete(cellsListBrokenWarned, path)
	cellsListBrokenWarnMu.Unlock()
}

// ResetCellsListBrokenWarned clears the per-path broken-cells.json warning cache (for tests).
func ResetCellsListBrokenWarned() {
	cellsListBrokenWarnMu.Lock()
	clear(cellsListBrokenWarned)
	cellsListBrokenWarnMu.Unlock()
}
