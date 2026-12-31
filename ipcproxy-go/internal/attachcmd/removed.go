package attachcmd

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const removedBudget = 5 * time.Second // CELL_REMOVED_CHECK_S

var (
	stopCodeRE  = regexp.MustCompile(`^[a-z_]{1,40}$`)
	viewNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	removedStop = map[string]bool{"instance_revoked": true, "auth_invalid": true, "member_inactive": true}
)

// refusalStop is amdx's _cell_refusal_stop: whether a cell's proxy (its /v1/status answer r) stopped its mesh mode on
// a refusal of the cell's key or of the cell: its own code, or the one its peer view keeps (mesh_stopped, or the
// publish error of a proxy that stopped in its bootstrap).
func refusalStop(e cli.Cell, r cli.Obj) bool {
	if r == nil || cli.GetStr(r, "mesh") != "stopped" {
		return false
	}
	if removedStop[cli.GetStr(r, "mesh_why")] {
		return true
	}
	stopped, publishErr := peerViewCodes(e)
	return removedStop[stopped] || removedStop[publishErr]
}

// peerViewCodes is amdx's _cell_mesh_stopped and _cell_publish_error: the fixed codes the cell's proxy keeps in its
// peer view (publish.mesh_stopped, publish.error), any age.
func peerViewCodes(e cli.Cell) (string, string) {
	if !cli.MeshIDRE.MatchString(e.MeshID) {
		return "", ""
	}
	root := filepath.Join(cli.StateA4sx(), "keys")
	ents, err := os.ReadDir(root)
	if err != nil {
		return "", ""
	}
	var ags []string
	for _, x := range ents {
		ags = append(ags, x.Name())
	}
	sort.Strings(ags)
	stopped, perr := "", ""
	for _, ag := range ags {
		if !viewNameRE.MatchString(ag) || ag != e.Name {
			continue
		}
		d := filepath.Join(root, ag, "mesh", e.MeshID)
		if !cli.PrivateDirOK(d) {
			continue
		}
		raw, err := cli.ReadSmall(filepath.Join(d, "peers.json"))
		if err != nil {
			continue
		}
		doc, err := cli.LoadsOrdered([]byte(raw))
		if err != nil {
			continue
		}
		if v, _ := cli.Get(doc, "v"); pyjson.Dumps(v) != "1" || cli.GetStr(doc, "mesh_id") != e.MeshID {
			continue
		}
		at, ok := parseTS(cli.GetStr(doc, "at"))
		if !ok || time.Since(at) < -300*time.Second {
			continue
		}
		if p, _ := cli.Get(doc, "peers"); p == nil {
			continue
		} else if _, isList := p.([]any); !isList {
			continue
		}
		pub, _ := cli.Get(doc, "publish")
		if c := cli.GetStr(pub, "mesh_stopped"); stopped == "" && stopCodeRE.MatchString(c) {
			stopped = c
		}
		if c := cli.GetStr(pub, "error"); perr == "" && stopCodeRE.MatchString(c) {
			perr = c
		}
	}
	return stopped, perr
}

func parseTS(s string) (time.Time, bool) {
	for _, f := range []string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05.999999Z", time.RFC3339Nano} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// removedText is amdx's _cca_removed_text, asked only on a refusal signal: CCA_TEXT_REMOVED when the server says the
// cell was removed (_cell_removed_by_registry), else "" (also when it can't be told).
func removedText(e cli.Cell, signal bool) string {
	if !signal || !cli.MeshIDRE.MatchString(e.MeshID) {
		return ""
	}
	path := e.Key
	if path == "" {
		if x := entryByIID(e.InstanceID); x != nil {
			path = x.Key
		}
	}
	if path == "" || !removedByRegistry(path, e.InstanceID, e.MeshID, removedBudget) {
		return ""
	}
	mesh := e.MeshName
	if mesh == "" {
		mesh = e.MeshID
	}
	return cli.Format(cli.CCATextRemoved, "cell", cli.Clean(e.Name, 64), "mesh", cli.Clean(mesh, 64),
		"cmd", cli.Prog+" cell attach --mesh "+e.MeshID+" --json")
}

// removedByRegistry is amdx's _cell_removed_by_registry: the cell's own G1 row (asked with its key) is revoked, or
// its key is refused and the sign-in's complete list no longer has it. Both calls share budget; any failure: false.
func removedByRegistry(keyPath, iid, mid string, budget time.Duration) bool {
	end := time.Now().Add(budget)
	reg := registryStatus(keyPath, iid, budget)
	if reg == "removed" {
		return true
	}
	left := time.Until(end)
	return reg == "refused" && left > 200*time.Millisecond && signinSaysRemoved(keyPath, iid, mid, left)
}

// registryStatus is amdx's _cell_registry_status (its state only): asked with the cell's own key at the base its
// sidecar names. A 403 cell_moved is "moved" (the Python CLI also writes the note into the sidecar; this build
// doesn't).
func registryStatus(keyPath, iid string, timeout time.Duration) string {
	base, err := cellBaseCheck(keyPath)
	if err != nil {
		return "unknown"
	}
	raw, err := cli.ReadSmall(keyPath)
	if err != nil {
		return "unknown"
	}
	key := strings.TrimSpace(raw)
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/me/mesh/cells", Token: key, Timeout: timeout})
	key = ""
	if c, _ := cli.ServerError(r.Body); r.Status == 403 && c == "cell_moved" {
		return "moved"
	}
	if r.Status == 401 {
		return "refused"
	}
	var mine []cli.Obj
	if r.Status == 200 {
		rows, _ := cli.Get(r.Body, "cells")
		for _, x := range listOf(rows) {
			if o, ok := x.(cli.Obj); ok && cli.GetStr(o, "instance_id") == iid {
				mine = append(mine, o)
			}
		}
	}
	if len(mine) == 1 {
		switch st := cli.GetStr(mine[0], "status"); st {
		case "active", "pending", "reserved":
			return st
		case "revoked":
			return "removed"
		}
	}
	return "unknown"
}

// cellBaseCheck is amdx's _mesh_cell_base_check: the base the key's sidecar names (or this CLI's); another server
// than this CLI's base: an error, the key goes nowhere.
func cellBaseCheck(path string) (string, error) {
	cur, err := cli.RegBase()
	if err != nil {
		return "", err
	}
	saved := cli.GetStr(cli.KeyMeta(path), "base")
	if saved == "" {
		return cur, nil
	}
	if !strings.EqualFold(strings.TrimSpace(saved), strings.TrimSpace(cur)) {
		return "", os.ErrInvalid
	}
	return saved, nil
}

// signinSaysRemoved is amdx's _cell_signin_says_removed: the sign-in's G1 list names this mesh cell as revoked, or a
// complete list at the cell's own server with rows of its mesh no longer has it, or (no row of that mesh) the
// sign-in's member read of the mesh says it is the account that holds it. Only a verdict, never a guess.
func signinSaysRemoved(keyPath, iid, mid string, timeout time.Duration) bool {
	if !cli.HaveToken() {
		return false
	}
	end := time.Now().Add(timeout)
	base, err := cli.RegBase()
	if err != nil {
		return false
	}
	session, err := cli.MeshSession(cli.Streams{Out: io.Discard, Err: io.Discard})
	if err != nil {
		return false
	}
	kb, err := keyBase(keyPath)
	if err != nil || !cli.SameBase(kb, base) {
		return false
	}
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/me/mesh/cells", Token: session, Timeout: timeout})
	rowsV, _ := cli.Get(r.Body, "cells")
	rows, isList := rowsV.([]any)
	if r.Status != 200 || !isList {
		return false
	}
	for _, x := range rows {
		if o, ok := x.(cli.Obj); ok && cli.GetStr(o, "instance_id") == iid {
			return cli.GetStr(o, "status") == "revoked"
		}
	}
	for _, x := range rows {
		if o, ok := x.(cli.Obj); ok && cli.GetStr(o, "mesh_id") == mid {
			return true
		}
	}
	left := time.Until(end)
	if left <= 200*time.Millisecond {
		return false
	}
	cr := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid), Token: session, Timeout: left})
	return cr.Status == 200 && cli.GetStr(cr.Body, "my_member_id") != ""
}
