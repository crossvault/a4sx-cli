package attachcmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// isConversationScopedMCPHarness reports whether a pull-only MCP harness accepts --conversation <thread_id>.
func isConversationScopedMCPHarness(h string) bool {
	switch h {
	case cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness, cli.ChatGPTHarness:
		return true
	default:
		return false
	}
}

const (
	// Kept verbatim with cellcmd.AutoWakeSetupConsentText.
	textAutoWakeSetupConsentFmt    = "New messages from other cells can start work in this chat by themselves. That uses your %s plan or credit. You can turn this off at any time in the cell's settings."
	textAutoWakeUnsupportedHarness = "--wake works with opencode, codex, grok and cursor."
)

func wakeProgramLabel(harness string) string {
	switch harness {
	case cli.OpenCodeHarness:
		return "OpenCode"
	case cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness:
		return "Codex"
	case cli.GrokHarness, cli.GrokBuildHarness:
		return "Grok"
	case cli.CursorHarness:
		return "Cursor"
	default:
		return "AI"
	}
}

// isAutoWakeMCPHarness reports whether h is one of the 4 programs that support per-cell auto-wake.
func isAutoWakeMCPHarness(h string) bool {
	switch h {
	case cli.OpenCodeHarness,
		cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness,
		cli.GrokHarness, cli.GrokBuildHarness,
		cli.CursorHarness:
		return true
	default:
		return false
	}
}

func setCellAutoWake(s cli.Streams, iid string, on bool) (wasOn bool, err error) {
	_, err = cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == iid {
				wasOn = l.Cells[i].AutoWake && !l.Cells[i].AutoWakeOff
				l.Cells[i].AutoWake = on
				l.Cells[i].AutoWakeOff = !on
			}
		}
	})
	return wasOn, err
}

// isPullMCPHarness reports whether h is one of the canonical pull-only MCP harness IDs.
func isPullMCPHarness(h string) bool {
	switch h {
	case cli.ClaudeDesktopHarness,
		cli.ChatGPTHarness,
		cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness,
		cli.OpenCodeHarness,
		cli.CursorHarness,
		cli.GrokHarness, cli.GrokBuildHarness:
		return true
	default:
		return false
	}
}

func canonicalMCPJobHarness(h string) string {
	s := strings.TrimSpace(h)
	if s == "" || s == cli.MCPAttachHarness || s == "mcp_attach" {
		return cli.ClaudeDesktopHarness
	}
	if isPullMCPHarness(s) {
		return s
	}
	return cli.ClaudeDesktopHarness
}

// cdBindingSessionID returns a disjoint, deterministic bindings.json session key for a
// Claude Desktop / mcp-attach cell so it never collides with Claude Code or Antigravity bindings.
func cdBindingSessionID(iid string) string {
	return mcpBindingSessionID(cli.ClaudeDesktopHarness, iid)
}

// mcpBindingSessionID returns a disjoint, deterministic bindings.json session key for any
// pull-only MCP harness (`<harness>-<instance_id>`).
func mcpBindingSessionID(harness, iid string) string {
	return canonicalMCPJobHarness(harness) + "-" + iid
}

func mcpClaimSessionID(harness string, wantMesh, conv, join *string) string {
	h := canonicalMCPJobHarness(harness)
	prefix := "mcp-claim-" + h + "-"
	if h == cli.ClaudeDesktopHarness {
		prefix = "cd-claim-"
	}
	if conv != nil && *conv != "" {
		return prefix + "conv-" + *conv
	}
	if wantMesh != nil && *wantMesh != "" {
		return prefix + *wantMesh
	}
	if join != nil {
		return prefix + "join"
	}
	return prefix + "default"
}

// runMCPAttach implements `a4sx cell attach --harness <pull-harness> [--mesh MESH_ID] [--as NAME] [--conversation ID] [--join -] [--json]`
// (§41.K.4 + G3 Part B): attaches an existing stored cell or starts a browser-only §20 claim (no `target` field,
// zero secrets in argv), writes a disjoint binding with harness=<harness> / proxy_kind="mcp-attach",
// and starts the mcp-attach proxy with `--harness-kind mcp-attach --harness <harness>` and scrubbed env.
func (c *ctx) runMCPAttach(harness string, wantMesh, name, conv, join *string) (int, error) {
	harness = canonicalMCPJobHarness(harness)
	if conv != nil && (!agyattach.ConvIDRe.MatchString(*conv) || cdplugin.IsSyntheticMCPBindingKey(*conv)) {
		return c.fail(agyplugin.TextAgyBadConversation), nil
	}
	if join != nil && *join != "-" {
		return c.fail(cli.CellAttachTextJoinArgv), nil
	}
	if join != nil && wantMesh != nil {
		return c.fail(cli.Format(cli.JoinTextWith, "flag", "--mesh")), nil
	}
	if wantMesh != nil && !cli.MeshIDRE.MatchString(*wantMesh) {
		return c.fail(cli.AttachBadMeshText), nil
	}
	if name != nil && !cli.MeshCellNameRE.MatchString(*name) {
		return c.fail(fmt.Sprintf(cli.AttachBadAsText, cli.PyRepr(cli.Clean(*name, 64)))), nil
	}
	if long := tooLong(cli.MCPAttachHarness); long != "" {
		return c.fail(long), nil
	}
	if err := os.MkdirAll(cli.StateHome(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return 0, err
	}
	if name != nil && c.createMesh == nil {
		rows, err := cellsNamed(*name, wantMesh)
		if err != nil {
			return 0, err
		}
		if len(rows) > 1 {
			return 0, several(*name, rows)
		}
		if len(rows) == 1 {
			return c.attachExistingMCP(harness, conv, rows[0]), nil
		}
		if wantMesh == nil && join == nil {
			return c.fail(cli.Format(agyplugin.TextAgyCellNotFound, "name", *name)), nil
		}
	}
	if wantMesh == nil && c.createMesh == nil && join == nil {
		return c.fail(agyplugin.TextAgyMissingCell), nil
	}
	sid := mcpClaimSessionID(harness, wantMesh, conv, join)
	if c.createMesh == nil {
		if cs := ccattach.ReadClaimStatus(sid); cs != nil && name == nil {
			st := cli.GetStr(cs, "state")
			if st == "approve_in_browser" && ccattach.PollerLive(cs) {
				return c.pendingMCP(harness, sid, cs, false), nil
			}
			_ = ccattach.DropClaimStatus(sid)
			if st == "attached" {
				if rc, ok := c.claimedMCP(harness, cs, wantMesh, conv); ok {
					return rc, nil
				}
			}
			if st == "denied" || st == "expired" || st == "standalone" || st == "failed" {
				return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: st}, {K: "say", V: []any{textOf(cs)}}}), nil
			}
		}
	}
	cwd, _ := os.Getwd()
	return c.claimMCP(harness, sid, cwd, name, wantMesh, conv, join)
}

func (c *ctx) attachExistingMCP(harness string, conv *string, e cli.Cell) int {
	if e.MeshID == "" {
		return c.fail(cli.Format(cli.CellAttachTextStandalone, "name", e.Name, "prog", cli.Prog))
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID != e.InstanceID {
			continue
		}
		if r.HarnessKind == cli.MCPAttachHarness && r.Why == "" {
			continue
		}
		if r.HarnessKind == cli.CellAttachHarness || r.HarnessKind == cli.AgyAttachHarness ||
			(r.HarnessKind != "" && r.HarnessKind != cli.MCPAttachHarness) {
			return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", cli.Prog))
		}
		return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", cli.Prog))
	}
	if live := ccattach.ProxyState(e.InstanceID); live != nil && liveHarness(live, e.InstanceID) != cli.MCPAttachHarness {
		return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", cli.Prog))
	}
	sid := mcpBindingSessionID(harness, e.InstanceID)
	if conv != nil && *conv != "" {
		sid = *conv
	}
	rebound := boundElsewhere(e.InstanceID, sid)
	cwd, _ := os.Getwd()
	snap := &ccattach.Displaced{}
	written, err := ccattach.Bind(sid, ccattach.Entry{
		Name:       e.Name,
		InstanceID: e.InstanceID,
		MeshID:     e.MeshID,
		MeshName:   e.MeshName,
		Harness:    harness,
		ProxyKind:  cli.MCPAttachHarness,
	}, cwd, nil, snap)
	if err != nil {
		return c.fail(cli.Clean(err.Error(), 300))
	}
	undo := func() { ccattach.BindUndo(snap, written) }
	proxyState := "running"
	live := ccattach.ProxyState(e.InstanceID)
	if live != nil && liveHarness(live, e.InstanceID) != cli.MCPAttachHarness {
		undo()
		return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", cli.Prog))
	}
	// Explicit user `a4sx cell attach --harness <pull-harness>` clears any prior `stopped` sentinel (#3502 r2 C3(d)).
	ccattach.StopMark(e.InstanceID, false)
	switchDisplay, stuck := false, false
	if live != nil {
		curDisp := strings.TrimSpace(cli.GetStr(live, "harness"))
		if curDisp == "" {
			if pv, _ := live.Get("pid"); pv != nil {
				if pid, ok := intOf(pv); ok {
					if f := cli.Proc(pid); f != nil && f.Mine && f.Start == cli.GetStr(live, "proc_start") {
						if mc, _ := cli.ArgvFlagValue(f.Argv, "--mesh-cell"); mc == e.InstanceID {
							if hd, _ := cli.ArgvFlagValue(f.Argv, "--harness"); strings.TrimSpace(hd) != "" {
								curDisp = strings.TrimSpace(hd)
							}
						}
					}
				}
			}
		}
		if curDisp != "" && curDisp != harness {
			stopForeign(live, e.InstanceID)
			switchDisplay = true
			if d, derr := ccattach.Dir(); derr == nil && stillRuns(d, live, e.InstanceID) {
				stuck = true
				failStillRuns(d, live, e)
			}
		}
	}
	var (
		prevAutoWake, prevAutoWakeOff bool
		hadAutoWake                   bool
	)
	if c.autoWake != nil && isAutoWakeMCPHarness(harness) {
		on := *c.autoWake == "on"
		lstBefore := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false)
		for _, cell := range lstBefore.Cells {
			if cell.InstanceID == e.InstanceID {
				prevAutoWake, prevAutoWakeOff = cell.AutoWake, cell.AutoWakeOff
				hadAutoWake = true
				break
			}
		}
		wasOn, awErr := setCellAutoWake(c.s, e.InstanceID, on)
		if awErr != nil {
			undo()
			return c.fail(cli.Clean(awErr.Error(), 300))
		}
		if on && !wasOn {
			c.pluginSay = append(c.pluginSay, fmt.Sprintf(textAutoWakeSetupConsentFmt, wakeProgramLabel(harness)))
			if harness == cli.OpenCodeHarness {
				c.pluginSay = append(c.pluginSay, cli.OpenCodeAutoWakeWarningText)
			}
		}
	}
	if stuck {
		proxyState = startLabel(false)
	} else if live == nil || switchDisplay || foreign(live, e.InstanceID) {
		_, ok, busy := startProxyHarnessInDirWithOpts(c.s, e, cli.MCPAttachHarness, harness, "", nil)
		proxyState = startLabel(ok || busy)
	}
	if hadAutoWake {
		origUndo := undo
		undo = func() {
			_, _ = cli.CellsListSet(c.s, func(l *cli.CellList) {
				for i := range l.Cells {
					if l.Cells[i].InstanceID == e.InstanceID {
						l.Cells[i].AutoWake = prevAutoWake
						l.Cells[i].AutoWakeOff = prevAutoWakeOff
					}
				}
			})
			origUndo()
		}
	}
	return c.attachedMCP(harness, sid, e, proxyState, rebound, true, undo)
}

func (c *ctx) claimMCP(harness, sid, cwd string, name, wantMesh, conv, join *string) (int, error) {
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	secret := ""
	if join != nil && *join == "-" {
		secret, err = joinSecretNow(c.s, base)
		if err != nil {
			return 0, err
		}
	}
	if wantMesh == nil && c.createMesh != nil {
		wantMesh, err = c.ensureMesh(wantMesh)
		if err != nil {
			return 1, err
		}
		sid = mcpClaimSessionID(harness, wantMesh, conv, join)
	}
	nm, wm := "", ""
	if name != nil {
		nm = *name
	}
	if wantMesh != nil {
		wm = *wantMesh
	}
	// Browser-only §20 claim: no `target` field, zero secrets in argv.
	cl, err := claimStartCall(c.s, base, nm, secret, wm, nil, false)
	secret = ""
	if err != nil {
		return 0, err
	}
	if cl.JoinUnsupported {
		return c.fail(cli.Format(cli.CellAttachTextJoinUnsupported, "prog", cli.Prog)), nil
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
		{K: "harness", V: harness},
		{K: "proxy_kind", V: cli.MCPAttachHarness},
		{K: "text", V: nil},
	}
	if _, err := ccattach.WriteClaimStatus(sid, statusDoc, ""); err != nil {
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
		{K: "harness", V: harness},
		{K: "proxy_kind", V: cli.MCPAttachHarness},
	}
	if conv != nil && *conv != "" {
		job = append(job, pyjson.KV{K: "conversation_id", V: *conv})
	}
	if c.autoWake != nil && isAutoWakeMCPHarness(harness) {
		job = append(job, pyjson.KV{K: "auto_wake", V: *c.autoWake})
	}
	data := []byte(pyjson.Dumps(job))
	zero(cl.Secret)
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	sp, err := ccattach.ClaimStatusPath(sid)
	if err != nil {
		return 0, err
	}
	logPath := strings.TrimSuffix(sp, ".json") + ".log"
	rawEnv := os.Environ()
	pollerEnv := cli.ScrubUITokenEnv(agyattach.ScrubProxyEnv(rawEnv))
	if harness == cli.OpenCodeHarness {
		pollerEnv = appendOpenCodeServerEnv(pollerEnv, rawEnv)
	}
	var uiTokFile *os.File
	uiTokForwarded := false
	if uiTok := cli.ReadUITokenFromPipeEnv(); uiTok != "" {
		if tf, terr := makeUITokenPipeFn(uiTok); terr == nil {
			uiTokFile = tf
			pollerEnv = append(pollerEnv, cli.UITokenEnvName()+"="+inheritFD(0, tf))
			uiTokForwarded = true
		} else if lf, lerr := openLogAppend(logPath); lerr == nil {
			fmt.Fprintf(lf, "%s ui token pipe failed: %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), cli.Clean(terr.Error(), 200))
			lf.Close()
		}
	}
	var pid int
	if uiTokFile != nil {
		pid, err = targetSpawnPollerWithFiles([]string{exe, "cell", "attach", pollFlag}, data, logPath, pollerEnv, []*os.File{uiTokFile})
		uiTokFile.Close() // the token pipe stays with the poller child only
	} else {
		pid, err = targetSpawnPoller([]string{exe, "cell", "attach", pollFlag}, data, logPath, pollerEnv)
	}
	for i := range data {
		data[i] = 0
	}
	if err != nil {
		_ = ccattach.DropClaimStatus(sid)
		return 0, cli.Exit(cli.Prog + ": " + cli.Clean(err.Error(), 200))
	}
	var startV any
	if f := targetProcFacts(pid); f != nil {
		startV = f.Start
	}
	_, _ = ccattach.WriteClaimStatus(sid, cli.Obj{{K: "poller_pid", V: pid}, {K: "poller_start", V: startV}}, "approve_in_browser")
	cs := ccattach.ReadClaimStatus(sid)
	if st := cli.GetStr(cs, "state"); st != "approve_in_browser" {
		if st == "attached" {
			if rc, ok := c.claimedMCP(harness, cs, wantMesh, conv); ok {
				return rc, nil
			}
		}
		_ = ccattach.DropClaimStatus(sid)
		if st == "" {
			st = "failed"
		}
		return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: st}, {K: "say", V: []any{textOf(cs)}}}), nil
	}
	return c.pendingMCP(harness, sid, cs, uiTokForwarded), nil
}

// claimedMCP is the attached answer for a claim that ended attached; false when its cell isn't stored here.
func (c *ctx) claimedMCP(harness string, cs cli.Obj, wantMesh, conv *string) (int, bool) {
	name := cli.GetStr(cs, "cell")
	rows := cellsNamedRO(name, wantMesh)
	if name == "" || len(rows) != 1 {
		return 0, false
	}
	p := "starting"
	if targetProxyState(rows[0].InstanceID) != nil {
		p = "running"
	}
	sid := mcpBindingSessionID(harness, rows[0].InstanceID)
	if conv != nil && *conv != "" {
		sid = *conv
	}
	uiReady, _ := cs.Get("ui_approval_ready")
	return c.attachedMCPWithUI(harness, sid, rows[0], p, false, true, nil, truthy(uiReady)), true
}

func (c *ctx) pendingMCP(harness, sid string, cs cli.Obj, uiTokForwarded bool) int {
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
	if c.autoWake != nil && *c.autoWake == "on" && isAutoWakeMCPHarness(harness) {
		say = append(say, fmt.Sprintf(textAutoWakeSetupConsentFmt, wakeProgramLabel(harness)))
		if harness == cli.OpenCodeHarness {
			say = append(say, cli.OpenCodeAutoWakeWarningText)
		}
	}
	say = append(say, cli.CCATextBoundaryShort)
	mv, _ := cs.Get("mesh_id")
	doc := cli.Obj{
		{K: "v", V: 1},
		{K: "state", V: "approve_in_browser"},
		{K: "session_id", V: sid},
		{K: "harness", V: harness},
		{K: "proxy_kind", V: cli.MCPAttachHarness},
		{K: "verification_url", V: urlV},
		{K: "user_code", V: codeV},
		{K: "expires_in", V: left},
		{K: "mesh_id", V: mv},
		{K: "say", V: say},
		{K: "next", V: cli.CCATextNextApprove},
	}
	if uiTokForwarded {
		doc = doc.Set("ui_approval_pending", true)
	}
	return c.emit(doc)
}

func (c *ctx) attachedMCP(harness, sid string, e cli.Cell, proxy string, rebound, fresh bool, undo func()) int {
	return c.attachedMCPWithUI(harness, sid, e, proxy, rebound, fresh, undo, false)
}

func (c *ctx) attachedMCPWithUI(harness, sid string, e cli.Cell, proxy string, rebound, fresh bool, undo func(), uiReady bool) int {
	var r0 cli.Obj
	if proxy != "failed" {
		r0 = ccattach.Status(ccattach.ProxyState(e.InstanceID), nil, 2*time.Second)
	}
	why := ccattach.MeshWhy(r0)
	if gone := removedText(e, proxy == "failed" || (why != "" && refusalStop(e, r0))); gone != "" {
		if undo != nil {
			undo()
		}
		return c.fail(gone)
	}
	if m := cli.GetStr(r0, "mesh"); proxy == "running" && !(r0 != nil && (m == "up" || m == "off")) {
		proxy = "starting"
	}
	if why != "" {
		return c.emit(cli.Obj{
			{K: "v", V: 1},
			{K: "state", V: "failed"},
			{K: "session_id", V: sid},
			{K: "cell", V: e.Name},
			{K: "mesh_id", V: entryMesh(e)},
			{K: "mesh_name", V: entryMeshName(e)},
			{K: "harness", V: harness},
			{K: "proxy_kind", V: cli.MCPAttachHarness},
			{K: "proxy", V: proxy},
			{K: "mesh", V: "stopped"},
			{K: "say", V: []any{cli.Format(cli.CCATextMeshStopped, "cell", e.Name, "why", why)}},
		})
	}
	mesh := e.MeshName
	if mesh == "" {
		mesh = e.MeshID
	}
	var say []any
	if rebound {
		say = append(say, cli.Format(cli.CellAttachTextRebound, "cell", e.Name))
	}
	say = append(say, cli.Format(agyplugin.TextChatAttachDone, "cell", e.Name, "mesh", mesh))
	if now, _ := nowText(e); fresh && now != "" {
		say = append(say, now)
	}
	doc := cli.Obj{
		{K: "v", V: 1},
		{K: "state", V: "attached"},
		{K: "session_id", V: sid},
		{K: "cell", V: e.Name},
		{K: "instance_id", V: e.InstanceID},
		{K: "mesh_id", V: entryMesh(e)},
		{K: "mesh_name", V: entryMeshName(e)},
		{K: "harness", V: harness},
		{K: "proxy_kind", V: cli.MCPAttachHarness},
		{K: "proxy", V: proxy},
		{K: "say", V: say},
	}
	if last.UITokenApplied || uiReady {
		doc = doc.Set("ui_approval_ready", true)
	}
	if harness != cli.ClaudeDesktopHarness {
		if canon, ok := mcpplugin.NormalizePullHarness(harness); ok {
			st, serr := mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{Harness: canon})
			doc = doc.Set("mcp_config_installed", serr == nil && st.EntryPresent && !st.SymlinkDetected)
		}
	}
	if proxy == "failed" {
		doc = doc.Set("proxy", "starting")
		w := last.Why
		if w == "" {
			w = "?"
		}
		lg := last.Log
		if lg == "" {
			lg = "-"
		}
		arr := listOf(say)
		if last.Old {
			arr = append(arr, w)
		} else {
			arr = append(arr, cli.Format(cli.CellAttachTextProxyFailed, "cell", e.Name, "why", w, "log", lg))
		}
		arr = append(arr, cli.Format(cli.CellAttachTextRetry, "cell", e.Name, "prog", cli.Prog))
		doc = doc.Set("say", arr)
	}
	return c.emit(doc)
}
