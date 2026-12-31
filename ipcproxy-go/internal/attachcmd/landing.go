package attachcmd

import (
	"errors"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// errNotCurrent (storeApproved): the session no longer waits for this claim.
var errNotCurrent = errors.New("not-current")

// blanks are letters and symbols that show nothing (amdx's CELL_ATTACH_BLANKS).
const blanks = "\u115f\u1160\u2800\u3164\uffa0\U0001d159"

// person is amdx's _cell_attach_person: the approver's display name (chosen by them) as it may be printed: printable
// characters only, no «» that could end the quote, at most 64; "" when nothing is left that can be seen.
func person(s string) string {
	name := strings.TrimSpace(cli.Clean(strings.NewReplacer("«", "", "»", "").Replace(s), 64))
	for _, r := range name {
		if unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) && !strings.ContainsRune(blanks, r) {
			return name
		}
	}
	return ""
}

// endCmds is amdx's _cell_attach_end_cmds: the commands that end this cell here, as they can be typed. With --mesh unless
// the cell list can be read and holds exactly one cell of this name (an ambiguous name is refused).
func endCmds(name, mid string) (stop, forget string) {
	tail := " --mesh " + mid
	if n, ok := cli.CellsNamed(name); ok && n == 1 {
		tail = ""
	}
	cmd := cli.Prog + " mesh cell "
	return cmd + "stop " + name + tail, cmd + "forget " + name + tail
}

// nowText is amdx's _cell_attach_now_text: who approved the cell, from its sidecar, or that the server named nobody. ""
// for a cell whose sidecar doesn't record it (stored another way, or by an older version). named: the text names the
// approver, and the mesh.
func nowText(e cli.Cell) (text string, named bool) {
	if !cli.MeshIDRE.MatchString(e.MeshID) || !cli.MeshCellNameRE.MatchString(e.Name) {
		return "", false
	}
	path := cellKeyPath(e.MeshID, e.Name)
	meta := cli.KeyMeta(path)
	v, _ := cli.Get(meta, "approved_by")
	by, recorded := v.(string)
	if !recorded || cli.GetStr(meta, "instance_id") != e.InstanceID {
		return "", false
	}
	who := person(by)
	if who == "" { // the server this computer attached the cell to, never an address from an answer
		base, err := keyBase(path)
		if err != nil {
			return "", false
		}
		stop, forget := endCmds(e.Name, e.MeshID)
		return cli.Format(cli.CellAttachTextApproverUnknown, "url", cli.SchemeFor(base)+"://"+base+meshConsoleCells) + " " +
			cli.Format(cli.CellAttachTextApproverEnd, "stop", stop, "forget", forget), false
	}
	mesh := e.MeshName
	if mesh == "" {
		mesh = e.MeshID
	}
	return cli.Format(cli.CellAttachTextNow, "name", e.Name, "mesh", cli.Clean(mesh, 68), "person", who), true
}

// sameWant: a waiting claim answers this call only when no --mesh was given, or the one the claim was started for.
func sameWant(wantMesh *string, cs cli.Obj) bool {
	return wantMesh == nil || cli.GetStr(cs, "mesh_id") == *wantMesh
}

// claimCurrent is amdx's _cell_attach_claim_current: the session still waits for exactly this claim: its status file is
// there and names it. A newer `cell attach` names another one, and the attached answer and `--as` delete the file. Missing,
// marked as ended, or unreadable for 2 s: no.
func claimCurrent(sid, claimID string) bool {
	for n := 0; n < 3; n++ {
		if n > 0 {
			time.Sleep(100 * time.Millisecond) // Windows: it can't be opened while it is being replaced
		}
		c, err := ccattach.ReadClaimStatusSure(sid)
		if err != nil {
			return false
		}
		if c != nil {
			u := cli.GetStr(c, "verification_url")
			return u != "" && u[strings.LastIndex(u, "#")+1:] == claimID
		}
	}
	return false
}

// claimReplaced: the status file names another claim (Claude Desktop: only whose status it is, see pollMainFrom).
func claimReplaced(sid, claimID string) bool {
	u := cli.GetStr(ccattach.ReadClaimStatus(sid), "verification_url")
	return u != "" && u[strings.LastIndex(u, "#")+1:] != claimID
}

func keptPath(sid string) (string, error) {
	p, err := ccattach.ClaimStatusPath(sid)
	return strings.TrimSuffix(p, ".json") + ".kept", err
}

// giveBack is amdx's _cell_attach_give_back: the approval of a claim that no longer counts: its key goes back. When the
// server doesn't confirm that, the next `cell attach` of this session says so (keptSay).
func giveBack(sid, base string, reply any) {
	if revokeReply(base, reply) {
		return
	}
	if p, err := keptPath(sid); err == nil {
		_ = cli.WritePrivate(p, []byte(pyjson.Dumps(cli.Obj{{K: "v", V: 1}, {K: "base", V: base}})))
	}
}

// keptSay is amdx's _cell_attach_kept_say: put what giveBack left into this run's answer, once.
func (c *ctx) keptSay(sid string) {
	p, err := keptPath(sid)
	if err != nil {
		return
	}
	if base := cli.GetStr(ccattach.Read(p), "base"); base != "" {
		c.pluginSay = append(c.pluginSay, cli.Format(cli.CellAttachTextLateKept, "url", consoleURL(base)))
		_ = os.Remove(p)
	}
}

// consoleURL is amdx's _deploy_console_url.
func consoleURL(base string) string { return cli.SchemeFor(base) + "://" + base + meshConsoleCells }

// revokeReply is amdx's _cell_attach_revoke: give the key of an approval that isn't kept back (it is only in memory).
func revokeReply(base string, reply any) bool {
	key := cli.GetStr(reply, "token")
	return key != "" && targetRevokeNew(base, key)
}

// wrongMesh is amdx's _cell_attach_wrong_mesh: with --mesh the cell must be in exactly that mesh, compared by id
// (never a name). Else it is revoked before anything is stored, and this is what to say. An answer that isn't a key
// for one cell is storeApproved's.
func wrongMesh(base string, reply any, want string) string {
	if want == "" {
		return ""
	}
	got := claimReply(reply)
	if got == nil || got.MeshID == want {
		return ""
	}
	removed := revokeReply(base, reply)
	if got.MeshID == "" {
		text := cli.CellAttachTextNoMeshKept
		if removed {
			text = cli.CellAttachTextNoMesh
		}
		return cli.Format(text, "want", want, "url", cli.SchemeFor(base)+"://"+base+meshConsoleCells)
	}
	text := cli.CellAttachTextWrongMeshKept
	if removed {
		text = cli.CellAttachTextWrongMesh
	}
	return cli.Format(text, "got", got.MeshID, "want", want)
}
