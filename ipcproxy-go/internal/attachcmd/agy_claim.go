package attachcmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	targetStartProxyHarness    = startProxyHarness
	rebindLinuxSystemdMeshFunc = defaultRebindLinuxSystemdMesh
)

func defaultRebindLinuxSystemdMesh(cellName, oldMeshID, newMeshID string) {
	if runtime.GOOS != "linux" || cellName == "" || newMeshID == "" || oldMeshID == newMeshID {
		return
	}
	_, _ = install.RebindLinuxCellUnitsMesh("", cellName, oldMeshID, newMeshID, nil)
}

func prevMeshForInstance(prevCells []cli.Cell, instanceID string) string {
	if instanceID == "" {
		return ""
	}
	for _, c := range prevCells {
		if c.InstanceID == instanceID {
			if m := strings.TrimSpace(c.MeshID); m != "" {
				return m
			}
			return "standalone"
		}
	}
	return ""
}

// agyBindingBySID returns the bindings.json entry for sid, or nil when absent.
func agyBindingBySID(sid string) cli.Obj {
	d, err := ccattach.Dir()
	if err != nil {
		return nil
	}
	b := ccattach.Read(filepath.Join(d, "bindings.json"))
	sv, _ := b.Get("sessions")
	so, _ := sv.(cli.Obj)
	v, ok := so.Get(sid)
	if !ok {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

// pendingAgy emits the Antigravity-specific `approve_in_browser` response (no Claude Code fields or secrets).
func (c *ctx) pendingAgy(sid string, cs cli.Obj) int {
	left := 0
	if t, err := time.Parse("2006-01-02T15:04:05Z", cli.GetStr(cs, "expires_at")); err == nil {
		left = int(time.Until(t).Seconds())
	}
	if left < 0 {
		left = 0
	}
	urlV, _ := cs.Get("verification_url")
	codeV, _ := cs.Get("user_code")
	say := []any{cli.CCATextApproveLead, urlV, cli.Format(cli.MeshTextClaimCode, "code", pyStrOrNone(codeV)),
		cli.CellAttachTextKeepPrivate}
	if m, _ := cs.Get("machine"); truthy(m) {
		hv, _ := cs.Get("host")
		host := ""
		if s, ok := hv.(string); ok {
			host = cli.Clean(s, 64)
		}
		if host != "" {
			say = append(say, cli.Format(cli.MeshTextClaimCheckMachine, "host", host))
		} else {
			say = append(say, cli.MeshTextClaimCheckMachineNoHost)
		}
	}
	say = append(say, cli.CCATextBoundaryShort)
	mv, _ := cs.Get("mesh_id")
	doc := cli.Obj{
		{K: "v", V: 1},
		{K: "state", V: "approve_in_browser"},
		{K: "session_id", V: sid},
		{K: "harness", V: cli.AgyAttachHarness},
		{K: "verification_url", V: urlV},
		{K: "user_code", V: codeV},
		{K: "expires_in", V: left},
		{K: "mesh_id", V: mv},
		{K: "say", V: say},
		{K: "next", V: cli.CCATextNextApprove},
	}
	return c.emit(doc)
}

func readAgyJoinInput(s cli.Streams) (string, error) {
	if isTerminal(codeStdin) {
		v, err := readHidden(s.Err, cli.JoinTextRead)
		if err != nil {
			return "", cli.Exit(fmt.Sprintf(cli.JoinNothingSentText, cli.Prog))
		}
		return v, nil
	}
	line, err := bufio.NewReader(io.LimitReader(codeStdin, inviteReadMax)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", cli.Exit(fmt.Sprintf(cli.JoinNothingSentText, cli.Prog))
	}
	return line, nil
}

// joinAgy handles `--join -` and `--join <code>` for Antigravity cells:
// redeems `a4sx_mcc_` cell-move codes via storeByCode/CellByCode and attaches the moved cell,
// or starts a browser-only §20 claim with an invite secret (`a4sx_minv_...`).
func (c *ctx) joinAgy(wantMesh, name, conv *string, joinVal string, force bool) (int, error) {
	if joinVal != "-" {
		store, err := CellByCode(c.s, joinVal)
		if err != nil {
			return 0, err
		}
		wm := ""
		if wantMesh != nil {
			wm = *wantMesh
		}
		prevCells := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
		cell, err := store(wm, func(*cli.Cell) {})
		if err != nil {
			return 0, err
		}
		oldMeshID := prevMeshForInstance(prevCells, cell.InstanceID)
		if oldMeshID != "" && cell.MeshID != "" && oldMeshID != cell.MeshID {
			rebindLinuxSystemdMeshFunc(cell.Name, oldMeshID, cell.MeshID)
		}
		return c.attachExistingAgy(*cell, conv, force)
	}
	raw, err := readAgyJoinInput(c.s)
	if err != nil {
		return 0, err
	}
	cleaned := cleanCellCode(raw)
	if cellCodeArgvRE.MatchString(cleaned) {
		code, err := checkCellCode(cleaned)
		if err != nil {
			return 0, err
		}
		wm := ""
		if wantMesh != nil {
			wm = *wantMesh
		}
		prevCells := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
		cell, err := storeByCode(c.s, code, wm, func(*cli.Cell) {})
		if err != nil {
			return 0, err
		}
		oldMeshID := prevMeshForInstance(prevCells, cell.InstanceID)
		if oldMeshID != "" && cell.MeshID != "" && oldMeshID != cell.MeshID {
			rebindLinuxSystemdMeshFunc(cell.Name, oldMeshID, cell.MeshID)
		}
		return c.attachExistingAgy(*cell, conv, force)
	}
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	secret, err := joinSecretOf(cleaned, base)
	if err != nil {
		return 0, err
	}
	return c.claimAgy(wantMesh, name, conv, secret)
}

// claimAgy runs the browser-only §20 claim flow for a new Antigravity cell when --mesh or --join is provided.
func (c *ctx) claimAgy(wantMesh, name, conv *string, joinSecret string) (int, error) {
	explicitConv := conv != nil && *conv != ""
	var sid string
	if explicitConv {
		sid = *conv
	} else if host, ok := resolveVerifiedAgyHost(); ok {
		if dir, derr := ccattach.Dir(); derr == nil {
			if hostSID := agyplugin.ActiveHostSession(dir, host); hostSID != "" {
				sid = hostSID
				explicitConv = true
			}
		}
	}
	if explicitConv {
		// the same rule as in a Claude Code session: a conversation that is a cell in another mesh stays there
		if wantMesh != nil || c.createMesh != nil {
			if b := agyBindingBySID(sid); b != nil {
				if other := boundOtherMesh(b, name, wantMesh); other != "" {
					return c.fail(other), nil
				}
			} else if other := pendingOtherMesh(sid, wantMesh); other != "" {
				return c.fail(other), nil
			}
		}
		c.keptSay(sid)
		if cs := ccattach.ReadClaimStatus(sid); cs != nil {
			st := cli.GetStr(cs, "state")
			if st == "approve_in_browser" && ccattach.PollerLive(cs) && sameWant(wantMesh, cs) {
				return c.pendingAgy(sid, cs), nil
			}
			_ = ccattach.DropClaimStatus(sid)
			if st == "attached" {
				if b := agyBindingBySID(sid); b != nil {
					if e := entryByIID(cli.GetStr(b, "instance_id")); e != nil {
						p := "starting"
						if targetProxyState(e.InstanceID) != nil {
							p = "running"
						}
						return c.attachedAgy(sid, *e, p, false, true, false, nil), nil
					}
				}
			}
			if st == "denied" || st == "expired" || st == "standalone" || st == "failed" {
				return c.emit(cli.Obj{
					{K: "v", V: 1},
					{K: "state", V: st},
					{K: "harness", V: cli.AgyAttachHarness},
					{K: "say", V: []any{textOf(cs)}},
				}), nil
			}
		}
	} else {
		sid = "agy-" + hexOf(randBytes(16))
	}
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	wantMesh, err = c.ensureMesh(wantMesh)
	if err != nil {
		return 1, err
	}
	nm, wm := "", ""
	if name != nil {
		nm = *name
	}
	if wantMesh != nil {
		wm = *wantMesh
	}
	cwd, _ := os.Getwd()
	cl, err := claimStartCall(c.s, base, nm, joinSecret, wm, nil, false)
	joinSecret = ""
	if err != nil {
		return 0, err
	}
	if cl.JoinUnsupported {
		return c.fail(cli.Format(cli.CellAttachTextJoinUnsupported, "prog", cli.NativeCmd())), nil
	}
	url := cli.SchemeFor(base) + "://" + base + "/meshes/claim#" + cl.ID
	expires := time.Now().Add(time.Duration(cl.TTL) * time.Second).UTC().Format("2006-01-02T15:04:05Z")
	var hostV, meshV any
	if cl.Host != "" {
		hostV = cl.Host
	}
	if wantMesh != nil {
		meshV = *wantMesh
	}
	statusDoc := cli.Obj{
		{K: "state", V: "approve_in_browser"},
		{K: "harness", V: cli.AgyAttachHarness},
		{K: "verification_url", V: url},
		{K: "user_code", V: cl.UserCode},
		{K: "expires_at", V: expires},
		{K: "cell", V: nil},
		{K: "mesh_id", V: meshV},
		{K: "mesh_name", V: nil},
		{K: "poller_pid", V: nil},
		{K: "poller_start", V: nil},
		{K: "machine", V: cl.Machine},
		{K: "host", V: hostV},
		{K: "text", V: nil},
	}
	if _, err := ccattach.WriteClaimStatus(sid, statusDoc, ""); err != nil {
		zero(cl.Secret)
		return 0, err
	}
	job := cli.Obj{
		{K: "claim_id", V: cl.ID},
		{K: "poll_secret", V: string(cl.Secret)},
		{K: "ttl", V: cl.TTL},
		{K: "base", V: base},
		{K: "want_mesh", V: meshV},
		{K: "session_id", V: sid},
		{K: "cwd", V: cwd},
		{K: "harness", V: cli.AgyAttachHarness},
	}
	data := []byte(pyjson.Dumps(job))
	zero(cl.Secret)
	exe, err := os.Executable()
	if err != nil {
		zero(data)
		return 0, err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	sp, err := ccattach.ClaimStatusPath(sid)
	if err != nil {
		zero(data)
		return 0, err
	}
	logPath := strings.TrimSuffix(sp, ".json") + ".log"
	pid, err := targetSpawnPoller([]string{exe, "cell", "attach", pollFlag}, data, logPath, os.Environ())
	zero(data)
	if err != nil {
		_ = ccattach.DropClaimStatus(sid)
		return 0, cli.Exit(cli.Prog + ": " + cli.Clean(err.Error(), 200))
	}
	var startV any
	if f := targetProcFacts(pid); f != nil {
		startV = f.Start
	}
	_, _ = ccattach.WriteClaimStatus(sid, cli.Obj{{K: "poller_pid", V: pid}, {K: "poller_start", V: startV}},
		"approve_in_browser")
	cs := ccattach.ReadClaimStatus(sid)
	if st := cli.GetStr(cs, "state"); st != "approve_in_browser" {
		if st == "attached" {
			if b := agyBindingBySID(sid); b != nil {
				if e := entryByIID(cli.GetStr(b, "instance_id")); e != nil {
					p := "starting"
					if targetProxyState(e.InstanceID) != nil {
						p = "running"
					}
					return c.attachedAgy(sid, *e, p, false, true, false, nil), nil
				}
			}
		}
		_ = ccattach.DropClaimStatus(sid)
		if st == "" {
			st = "failed"
		}
		return c.emit(cli.Obj{
			{K: "v", V: 1},
			{K: "state", V: st},
			{K: "harness", V: cli.AgyAttachHarness},
			{K: "say", V: []any{textOf(cs)}},
		}), nil
	}
	return c.pendingAgy(sid, cs), nil
}
