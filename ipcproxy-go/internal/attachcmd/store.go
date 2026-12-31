package attachcmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	meshConsoleCells = "/meshes?tab=cells"

	//  generated into internal/cli/texts_gen.go (gen/cli_texts_attach.py)
	storeUncheckedClaimText      = cli.StoreUncheckedClaimText
	storeUncheckedNotRevokedText = cli.StoreUncheckedNotRevokedText
	storeKeptNotRevokedText      = cli.StoreKeptNotRevokedText
	storeUnreadableWhy           = cli.StoreUnreadableWhy
)

// storedKeyState is amdx's _mesh_stored_key_gone three-state outcome (#2954):
// unknown (keep & refuse), live (keep & refuse), or gone (definitely gone, safe to replace).
type storedKeyState int

const (
	storedKeyUnknown storedKeyState = iota
	storedKeyLive
	storedKeyGone
)

// lstatKey and readKey are os.Lstat and cli.ReadSmall (wrapped in tests to simulate denied lstat/read).
var (
	lstatKey = os.Lstat
	readKey  = cli.ReadSmall
)

// storedKeyGoneCheck is amdx's _mesh_stored_key_gone (#2954): 200 is live; 401, 404 mesh_not_found,
// 403 mesh_inactive, and 403 cell_moved are definitely gone; everything else (0/network error, 409,
// 429, 5xx, 403 member_inactive, any other 403/404) is unknown so the stored key is never replaced on it.
func storedKeyGoneCheck(st int, body any) storedKeyState {
	if st == 200 {
		return storedKeyLive
	}
	if st == 401 {
		return storedKeyGone
	}
	code, _ := cli.ServerError(body)
	if (st == 404 && code == "mesh_not_found") ||
		(st == 403 && (code == "mesh_inactive" || code == "cell_moved")) {
		return storedKeyGone
	}
	return storedKeyUnknown
}

// deployHost is amdx's _deploy_host: the registry's host name (and port) alone, no scheme, userinfo, or path.
func deployHost(base string) string {
	s := base
	if i := strings.LastIndex(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return cli.Clean(s, 120)
}

// storedKeyWhy is amdx's _mesh_stored_key_why.
func storedKeyWhy(st int, base string) string {
	host := deployHost(base)
	if st == 0 {
		return "no answer from " + host
	}
	return fmt.Sprintf("%s answered HTTP %d", host, st)
}

// storedKeyCheck is amdx's _mesh_stored_key_check (#2954): ask the registry about the cell key stored at path
// (a cell of mesh mid), only at the server that issued it. Gone without asking: an empty file, a symlink,
// anything but a regular file, or no file at all. Any other read/lstat error is unknown: the stored key stays.
func storedKeyCheck(path, mid string, fi os.FileInfo, lstatErr error) (storedKeyState, string, error) {
	if lstatErr != nil {
		if errors.Is(lstatErr, os.ErrNotExist) {
			return storedKeyGone, "", nil
		}
		return storedKeyUnknown, storeUnreadableWhy, nil
	}
	if !fi.Mode().IsRegular() { // Lstat: a symlink (or FIFO/dir/etc.) is never followed
		return storedKeyGone, "", nil
	}
	raw, err := readKey(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, cli.ErrNotRegular) {
			return storedKeyGone, "", nil
		}
		return storedKeyUnknown, storeUnreadableWhy, nil
	}
	old := strings.TrimSpace(raw)
	if old == "" {
		return storedKeyGone, "", nil
	}
	kb, err := keyBase(path)
	if err != nil {
		return storedKeyUnknown, "", err
	}
	r := cli.Call(cli.Request{Method: "GET", Base: kb, Path: "/meshes/" + cli.Q(mid),
		Token: old, Timeout: 30 * time.Second})
	return storedKeyGoneCheck(r.Status, r.Body), storedKeyWhy(r.Status, kb), nil
}

// storedKeyUncheckedExit is amdx's _mesh_stored_key_unchecked_exit(..., claim=True) (#2954).
func storedKeyUncheckedExit(base, key, name, mid, why string) error {
	if revokeNew(base, key) {
		return cli.Exit(cli.Prog + ": " + cli.Format(storeUncheckedClaimText,
			"name", name, "mesh", mid, "prog", cli.Prog, "why", why))
	}
	return cli.Exit(cli.Prog + ": " + cli.Format(storeUncheckedNotRevokedText,
		"name", name, "mesh", mid, "why", why,
		"url", cli.SchemeFor(base)+"://"+base+meshConsoleCells))
}

// cellKeyPath is amdx's _mesh_cell_key_path / _mesh_standalone_key_path.
func cellKeyPath(meshID, name string) string {
	if meshID == "" {
		return filepath.Join(cli.CellsRoot(), "standalone", name+".key")
	}
	return filepath.Join(cli.CellsRoot(), meshID, name+".key")
}

// revokeNew is amdx's _mesh_cell_revoke_new: revoke a new cell's key with the key itself (best effort), which removes
// the cell; true when the server confirmed it.
func revokeNew(base, key string) bool {
	r := cli.Call(cli.Request{Method: "POST", Base: base, Path: cellSelfRevoke, Token: key, Timeout: 10 * time.Second})
	if c, _ := cli.ServerError(r.Body); r.Status == 404 && (c == "not_found" || c == "") {
		r = cli.Call(cli.Request{Method: "POST", Base: base, Path: "/library/keys/self/revoke", Token: key,
			Timeout: 10 * time.Second})
	}
	return r.Status == 200 || r.Status == 204
}

// unstore is amdx's _mesh_cell_unstore: unlink exactly the new cell's key file (when it holds this key) and its
// sidecar (when it names this cell), nothing else.
func unstore(path, key, iid string) {
	if raw, err := cli.ReadSmall(path); err == nil && strings.TrimSpace(raw) == key {
		_ = os.Remove(path)
	}
	side := strings.TrimSuffix(path, ".key") + ".json"
	if raw, err := cli.ReadSmall(side); err == nil {
		if v, err := cli.LoadsOrdered([]byte(raw)); err == nil && cli.GetStr(v, "instance_id") == iid {
			_ = os.Remove(side)
		}
	}
}

// storeKey is amdx's _mesh_store_key: every folder down to the key's a private folder of ours; the sidecar, then the
// key, written private through exclusively created temp files and a rename (under the cell list's lock where one can
// be taken).
func storeKey(path, token string, meta cli.Obj) error {
	base := cli.StateHome()
	if err := os.MkdirAll(base, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := cli.EnsurePrivateDir(filepath.Dir(path), base); err != nil {
		return err
	}
	if l, err := cli.CellsLock(); err == nil {
		defer l.Unlock()
	}
	if err := cli.WritePrivate(strings.TrimSuffix(path, ".key")+".json", []byte(cli.DumpsPy(meta, 1)+"\n")); err != nil {
		return err
	}
	return cli.WritePrivate(path, []byte(token+"\n"))
}

// storeApproved is amdx's _cell_attach_store: the approved claim's key stored and listed (the person's yes is the
// browser approval); the list entry, or the refusal (a key that arrived and isn't kept is revoked). current: asked right
// before anything is written; false: errNotCurrent, and the caller gives the key back.
// testSlowStore, when set (tests only), runs before the store: a slow disk, to show the deadline no longer ends it.
var testSlowStore func()

func storeApproved(s cli.Streams, base string, reply any, current func() bool) (*cli.Cell, error) {
	if testSlowStore != nil {
		testSlowStore()
	}
	key := cli.GetStr(reply, "token")
	got := claimReply(reply)
	if got == nil {
		if !revokeReply(base, reply) {
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAttachTextNotOneKept, "url", consoleURL(base)))
		}
		return nil, cli.Exit(fmt.Sprintf(cli.StoreNotOneCellText, cli.Prog))
	}
	mid, iid, cname := got.MeshID, got.InstanceID, got.Name
	if !cli.MeshCellNameRE.MatchString(cname) {
		if !revokeReply(base, reply) {
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAttachTextLongNameKept, "name", cli.Clean(cname, 64),
				"url", consoleURL(base)))
		}
		return nil, cli.Exit(fmt.Sprintf(cli.StoreLongNameText, cli.Prog, cli.Clean(cname, 64)))
	}
	path := cellKeyPath(mid, cname)
	if fi, err := lstatKey(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		state := storedKeyLive
		why := ""
		if mid != "" { // #2954: replace a stored key only when the registry definitely says it's gone
			var cerr error
			state, why, cerr = storedKeyCheck(path, mid, fi, err)
			if cerr != nil {
				revokeNew(base, key)
				return nil, cerr
			}
			if state == storedKeyUnknown {
				return nil, storedKeyUncheckedExit(base, key, cname, mid, why)
			}
		}
		if state == storedKeyLive || mid == "" { // standalone keys can't be checked: keep untouched
			where := mid
			if mid == "" {
				where = "standalone"
			}
			if !revokeNew(base, key) { // checked: "revoked" only when the server confirmed it
				return nil, cli.Exit(cli.Prog + ": " + cli.Format(storeKeptNotRevokedText,
					"name", cname, "where", where, "prog", cli.Prog,
					"url", cli.SchemeFor(base)+"://"+base+meshConsoleCells))
			}
			return nil, cli.Exit(fmt.Sprintf(cli.StoreHeldText, cli.Prog, cname, where, cli.Prog, cname))
		}
	}
	mname := ""
	if got.HasMeshName && cli.MeshRegNameRE.MatchString(got.MeshName) {
		mname = got.MeshName
	}
	created := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	meshes := []any{}
	if mid != "" {
		meshes = []any{mid}
	}
	meta := cli.Obj{{K: "v", V: 1}, {K: "scopes", V: []any{"mesh:join"}}, {K: "token_id", V: got.TokenID},
		{K: "base", V: base}, {K: "created", V: created}, {K: "meshes", V: meshes}, {K: "cells", V: []any{iid}},
		{K: "name", V: cname}, {K: "instance_id", V: iid}, {K: "via", V: "claim"}}
	if mname != "" {
		meta = append(meta, pyjson.KV{K: "mesh_name", V: mname})
	}
	if mid == "" {
		meta = append(meta, pyjson.KV{K: "standalone", V: true})
	}
	if got.NeedsApproval {
		meta = append(meta, pyjson.KV{K: "needs_approval", V: true})
	}
	meta = append(meta, pyjson.KV{K: "approved_by", V: person(got.ApprovedBy)})
	entry := cli.Cell{StoredCell: cli.StoredCell{MeshID: mid, Name: cname, InstanceID: iid, Key: path,
		MeshName: mname, HasMeshName: mname != "", Created: created, HasCreated: true},
		Base: base, HasBase: true, NeedsApproval: got.NeedsApproval}
	fail := func(e error) (*cli.Cell, error) {
		unstore(path, key, iid)
		revokeNew(base, key)
		return nil, cli.Exit(fmt.Sprintf(cli.StoreFailedText, cli.Prog, cli.Clean(e.Error(), 200)))
	}
	if current != nil && !current() {
		return nil, errNotCurrent
	}
	if err := storeKey(path, key, meta); err != nil {
		return fail(err)
	}
	if err := listCell(s, entry); err != nil {
		return fail(err)
	}
	return &entry, nil
}

// listCell puts a cell whose key was just stored into this host's cell list, in place of an older entry of the same
// instance; the first cell becomes the default.
func listCell(s cli.Streams, entry cli.Cell) error {
	_, err := cli.CellsListSet(s, func(l *cli.CellList) {
		var keep []cli.Cell
		for _, c := range l.Cells {
			if c.InstanceID != entry.InstanceID {
				keep = append(keep, c)
			}
		}
		l.Cells = append(keep, entry)
		if l.Default == "" {
			l.Default = entry.InstanceID
		}
	})
	return err
}

// keyBase is amdx's _mesh_key_base: the server a stored key was issued by (its sidecar's base), else the base now.
func keyBase(path string) (string, error) {
	meta := cli.KeyMeta(path)
	if b := cli.GetStr(meta, "base"); strings.TrimSpace(b) != "" {
		return cli.NormBase(b, strings.TrimSuffix(path, ".key")+".json", "")
	}
	return cli.RegBase()
}
