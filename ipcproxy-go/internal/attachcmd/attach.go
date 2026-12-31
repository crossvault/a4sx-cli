package attachcmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	pollFlag  = "--_poll"
	jobMax    = 1 << 16
	attachFlg = "cell attach" // what _mesh_claim_wait's texts get as their {flag}
)

// Plugin is what `cell attach` needs of the Claude Code plugin (M2a owns it: `plugin install claude-code`): its
// state ("installed", "not_installed", "stale"), the install or refresh (its failure line, "" when it went fine or
// wasn't needed) and the Day-0 watch command.
type Plugin interface {
	Status() string
	Ensure(budget time.Duration) string
	WatchCommand() (string, bool)
}

// ThePlugin is the plugin M2a registers (cmd/a4sx wires it); until then, defaultPlugin.
var ThePlugin Plugin = defaultPlugin{}

// findHost finds the Claude Code session this process runs in; the tests have none, wherever they are started.
var findHost = ccattach.FindHost

// resolveVerifiedAgyHost resolves the verified Antigravity ancestor (overridable in attachcmd tests).
var resolveVerifiedAgyHost = agyplugin.ResolveVerifiedAgyHost

// findHost is the Claude Code session this runs in (overridable in attachcmd tests).

type defaultPlugin struct{}

func (defaultPlugin) Status() string               { return "not_installed" }
func (defaultPlugin) Ensure(time.Duration) string  { return "" }
func (defaultPlugin) WatchCommand() (string, bool) { return WatchCommand() }

// WatchCommand is the Day-0 watch command of this binary: `"<this a4sx>" cc-plugin watch` (forward slashes on
// Windows), as the plugin's commands name it.
func WatchCommand() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	if cli.Win() {
		exe = strings.ReplaceAll(exe, `\`, "/")
	}
	return `"` + exe + `" cc-plugin watch`, true
}

type ctx struct {
	s          cli.Streams
	json       bool
	pluginSay  []string
	before     bool    // this chat was connected before this run
	createMesh *string // --create-mesh NAME, created right before server claim
	autoWake   *string // --wake on|off for opencode/codex/grok/cursor attach
}

func (c *ctx) ensureMesh(wantMesh *string) (*string, error) {
	if wantMesh != nil || c.createMesh == nil {
		return wantMesh, nil
	}
	mid, err := meshcmd.CreateMeshID(c.s, *c.createMesh)
	if err != nil {
		return nil, err
	}
	return &mid, nil
}

// emit is amdx's _cell_attach_emit: one JSON object (--json) or the same texts on stderr; 0 for
// approve_in_browser and attached, else 1. The plugin refresh's failure line, if any, ends `say`.
func (c *ctx) emit(doc cli.Obj) int {
	state := cli.GetStr(doc, "state")
	if say, ok := doc.Get("say"); ok && len(c.pluginSay) > 0 {
		if arr, isList := say.([]any); isList {
			for _, x := range c.pluginSay {
				dup := false
				for _, y := range arr {
					if y == x {
						dup = true
					}
				}
				if !dup {
					arr = append(arr, x)
				}
			}
			doc = doc.Set("say", arr)
		}
	}
	if c.json {
		c.s.PrintJSON(doc)
	} else {
		v, _ := doc.Get("say")
		for _, x := range listOf(v) {
			line, _ := x.(string)
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				fmt.Fprintln(c.s.Err, line)
			} else {
				fmt.Fprintln(c.s.Err, cli.Prog+": "+line)
			}
		}
	}
	if state == "approve_in_browser" || state == "attached" {
		return 0
	}
	return 1
}

// fail is amdx's _cell_attach_fail.
func (c *ctx) fail(text string) int {
	if c.json {
		c.s.PrintJSON(cli.Obj{{K: "v", V: 1}, {K: "state", V: "failed"}, {K: "say", V: []any{text}}})
		return 1
	}
	fmt.Fprintln(c.s.Err, cli.Prog+": "+text)
	return 1
}

// failCode emits a structured refusal with a machine code in --json and verbatim human text.
func (c *ctx) failCode(code, text string) int {
	if c.json {
		c.s.PrintJSON(cli.Obj{{K: "v", V: 1}, {K: "state", V: "failed"}, {K: "error", V: code}, {K: "say", V: []any{text}}})
		return 1
	}
	if strings.HasPrefix(text, cli.Prog+": ") {
		fmt.Fprintln(c.s.Err, text)
	} else {
		fmt.Fprintln(c.s.Err, cli.Prog+": "+text)
	}
	return 1
}

// Help returns the canonical usage help for `a4sx cell attach`.
func Help() string {
	return cli.SubHelpCellAttach
}

func writeTargetPendingCtx(sid string, entry *cli.Cell) {
	if entry == nil || !ccattach.IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return
	}
	d, err := ccattach.Dir()
	if err != nil {
		return
	}
	mdir := filepath.Join(d, "modes")
	if err := cli.EnsurePrivateDir(mdir, cli.StateHome()); err != nil {
		return
	}
	meshLabel := entry.MeshName
	if meshLabel == "" {
		meshLabel = entry.MeshID
	}
	ctxLine := cli.Format(ccplugin.TextHContext, "cell", cli.Clean(entry.Name, 64), "mesh", cli.Clean(meshLabel, 64))
	_ = cli.WritePrivate(filepath.Join(mdir, sid+".pending_ctx"), []byte(ctxLine+"\n"))
}

// normalizeAttachHarness maps the shared `cell attach --harness` vocabulary to its canonical harness kind
// (`claude-attach` or `agy-attach`), accepting documented aliases (`claude-code`, `claude`, `antigravity`, `agy`).
// It rejects any non-ASCII byte (>= 0x80) or control character (< 0x20 other than '\t', or 0x7f),
// trims only ASCII space and tab (" \t"), and lowercases ASCII 'A'..'Z' only.
func normalizeAttachHarness(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 0x80 || (b < 0x20 && b != '\t') || b == 0x7f {
			return "", false
		}
	}
	trimmed := strings.Trim(raw, " \t")
	buf := make([]byte, len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		buf[i] = b
	}
	switch string(buf) {
	case "", cli.CellAttachHarness, targetHarness, "claude":
		return cli.CellAttachHarness, true
	case cli.AgyAttachHarness, "agy", "antigravity":
		return cli.AgyAttachHarness, true
	default:
		return "", false
	}
}

// normalizeMCPAttachHarness maps pull-only MCP `--harness` values (and their documented aliases)
// to their canonical user-facing display harness ID. Raw internal proxy kinds (`mcp-attach`,
// `mcp_attach`) and non-ASCII/control bytes are rejected.
func normalizeMCPAttachHarness(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 0x80 || (b < 0x20 && b != '	') || b == 0x7f {
			return "", false
		}
	}
	trimmed := strings.Trim(raw, " 	")
	buf := make([]byte, len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		buf[i] = b
	}
	switch string(buf) {
	case "claude-desktop":
		return cli.ClaudeDesktopHarness, true
	case "chatgpt", "chatgpt-desktop":
		return cli.ChatGPTHarness, true
	case "codex":
		return cli.CodexHarness, true
	case "codex-cli":
		return cli.CodexCLIHarness, true
	case "codex-desktop":
		return cli.CodexDesktopHarness, true
	case "opencode", "open-code":
		return cli.OpenCodeHarness, true
	case "cursor", "cursor-ide":
		return cli.CursorHarness, true
	case "grok", "grok-cli", "grok-desktop":
		return cli.GrokHarness, true
	case "grok-build":
		return cli.GrokBuildHarness, true
	default:
		return "", false
	}
}

// Cmd is `cell attach [--mesh MESH_ID] [--as NAME] [--join -] [--harness KIND] [--conversation ID] [--target-pid PID] [--target-session SID] [--json]`
// (amdx's cmd_cell_attach, §41.I.1, §20.17, plus §41.J agy-attach support).
func Cmd(s cli.Streams, argv []string) (int, error) {
	for _, arg := range argv {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			_, _ = io.WriteString(s.Out, Help())
			return 0, nil
		}
	}
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " cell attach", Bools: []string{"--json", "--force", pollFlag},
		Vals: []string{"--mesh", "--create-mesh", "--as", "--join", "--harness", "--conversation", "--target-pid", "--target-session", "--wake"}}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool(pollFlag) {
		return pollMain(s), nil
	}
	c := &ctx{s: s, json: a.Bool("--json")}
	if !c.json {
		if isl, err := cli.Island(); err == nil && isl != "" {
			meshcmd.SayTwoRulesFiles(s, isl)
		}
	}
	h := a.Val("--harness")
	conv := a.Val("--conversation")
	join := a.Val("--join")
	wantMesh := a.Val("--mesh")
	createMesh := a.Val("--create-mesh")
	targetPid := a.Val("--target-pid")
	targetSession := a.Val("--target-session")
	autoWake := a.Val("--wake")
	if autoWake != nil {
		if *autoWake != "on" && *autoWake != "off" {
			return 0, &cli.UsageError{
				Prog: cli.Prog + " cell attach",
				Msg:  fmt.Sprintf(cli.ArgPrefixText, "--wake", fmt.Sprintf(cli.ArgInvalidChoiceText, cli.PyRepr(*autoWake), "'on', 'off'")),
			}
		}
		c.autoWake = autoWake
	}
	if createMesh != nil {
		if join != nil {
			return c.fail(cli.Format(cli.JoinTextWith, "flag", "--create-mesh")), nil
		}
		if wantMesh != nil {
			return c.fail(cli.Format(cli.JoinTextWith, "flag", "--mesh")), nil
		}
		if !meshcmd.MeshRegNameRE.MatchString(*createMesh) {
			return c.finishAgy(1, cli.Exit(fmt.Sprintf(cli.MeshCreateBadNameText, cli.Prog)))
		}
		c.createMesh = createMesh
	}
	if h != nil {
		if mcpHarness, ok := normalizeMCPAttachHarness(*h); ok {
			if c.autoWake != nil && !isAutoWakeMCPHarness(mcpHarness) {
				return c.fail(textAutoWakeUnsupportedHarness), nil
			}
			if conv != nil && !isConversationScopedMCPHarness(mcpHarness) {
				return c.fail(agyplugin.TextAgyConvNeedsHarness), nil
			}
			if targetPid != nil || targetSession != nil {
				return c.fail(textTargetClaudeOnly), nil
			}
			return c.finishAgy(c.runMCPAttach(mcpHarness, wantMesh, a.Val("--as"), conv, join))
		}
		if c.autoWake != nil {
			return c.fail(textAutoWakeUnsupportedHarness), nil
		}
		norm, ok := normalizeAttachHarness(*h)
		if !ok {
			return c.fail(agyplugin.TextAgyBadHarness), nil
		}
		if norm == cli.AgyAttachHarness {
			if targetPid != nil || targetSession != nil {
				return c.fail(textTargetClaudeOnly), nil
			}
			return c.finishAgy(c.runAgy(wantMesh, a.Val("--as"), conv, join, a.Bool("--force")))
		}
	}
	if conv != nil {
		return c.fail(agyplugin.TextAgyConvNeedsHarness), nil
	}
	if c.autoWake != nil {
		return c.fail(textAutoWakeUnsupportedHarness), nil
	}
	rc, err := c.run(join, wantMesh, a.Val("--as"), targetPid, targetSession)
	var x *cli.ExitError
	if errors.As(err, &x) && x.Text != "" && c.json {
		return c.fail(strings.TrimSpace(strings.TrimPrefix(x.Text, cli.Prog+": "))), nil
	}
	return rc, err
}

// RunAgyAttach implements `a4sx agy-plugin attach --cell NAME [--conversation ID] [--mesh MESH_ID] [--json]`.
func RunAgyAttach(argv []string, out, errOut io.Writer) int {
	s := cli.Streams{Out: out, Err: errOut}
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " agy-plugin attach", Bools: []string{"--json", "--force"},
		Vals: []string{"--cell", "--as", "--conversation", "--mesh"}}, argv)
	if err != nil {
		var ue *cli.UsageError
		if errors.As(err, &ue) {
			fmt.Fprintln(errOut, ue.Error())
			return 2
		}
		return cli.Finish(s, 1, err)
	}
	cell := a.Val("--cell")
	as := a.Val("--as")
	c := &ctx{s: s, json: a.Bool("--json")}
	if cell != nil && as != nil {
		return c.fail(agyplugin.TextAgyBothCellAndAs)
	}
	if cell == nil {
		cell = as
	}
	rc, err := c.finishAgy(c.runAgy(a.Val("--mesh"), cell, a.Val("--conversation"), nil, a.Bool("--force")))
	return cli.Finish(s, rc, err)
}

func (c *ctx) finishAgy(rc int, err error) (int, error) {
	var x *cli.ExitError
	if errors.As(err, &x) && x.Text != "" && c.json {
		return c.fail(strings.TrimSpace(strings.TrimPrefix(x.Text, cli.Prog+": "))), nil
	}
	return rc, err
}

func (c *ctx) runAgy(wantMesh, name, conv, join *string, force bool) (int, error) {
	if join != nil && *join != "-" && !cellCodeArgvRE.MatchString(cleanCellCode(*join)) {
		return c.fail(cli.CellAttachTextJoinArgv), nil
	}
	if join != nil && wantMesh != nil {
		return c.fail(cli.Format(cli.JoinTextWith, "flag", "--mesh")), nil
	}
	if wantMesh != nil && !cli.MeshIDRE.MatchString(*wantMesh) {
		return c.fail(cli.AttachBadMeshText), nil
	}
	if name == nil || strings.TrimSpace(*name) == "" {
		if (wantMesh == nil && c.createMesh == nil && join == nil) || name != nil {
			return c.fail(agyplugin.TextAgyMissingCell), nil
		}
	} else if !cli.MeshCellNameRE.MatchString(*name) {
		return c.fail(fmt.Sprintf(cli.AttachBadAsText, cli.PyRepr(cli.Clean(*name, 64)))), nil
	}
	// Note (N7): ConvIDRe is used strictly as a bindings.json JSON map key, never as a filename
	// (Windows reserved device names like CON match ConvIDRe, so never derive a path from it).
	if conv != nil && *conv != "" && !agyattach.ConvIDRe.MatchString(*conv) {
		return c.fail(agyplugin.TextAgyBadConversation), nil
	}
	if long := tooLong(cli.AgyAttachHarness); long != "" {
		return c.fail(long), nil
	}
	if err := os.MkdirAll(cli.StateHome(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return 0, err
	}
	if name == nil {
		if join != nil {
			return c.joinAgy(wantMesh, nil, conv, *join, force)
		}
		return c.claimAgy(wantMesh, nil, conv, "")
	}
	if c.createMesh != nil {
		return c.claimAgy(wantMesh, name, conv, "")
	}
	rows, err := cellsNamed(*name, wantMesh)
	if err != nil {
		return 0, err
	}
	if len(rows) > 1 {
		return 0, several(*name, rows)
	}
	if len(rows) == 0 {
		if join != nil {
			return c.joinAgy(wantMesh, name, conv, *join, force)
		}
		if wantMesh != nil {
			return c.claimAgy(wantMesh, name, conv, "")
		}
		return c.fail(cli.Format(agyplugin.TextAgyCellNotFound, "name", *name)), nil
	}
	return c.attachExistingAgy(rows[0], conv, force)
}

func (c *ctx) attachExistingAgy(e cli.Cell, conv *string, force bool) (int, error) {
	nativeProg := cli.NativeCmd()
	if e.MeshID == "" {
		return c.fail(cli.Format(cli.CellAttachTextStandalone, "name", e.Name, "prog", nativeProg)), nil
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID != e.InstanceID {
			continue
		}
		if r.HarnessKind == cli.AgyAttachHarness && r.Why == "" {
			continue
		}
		if r.HarnessKind == cli.CellAttachHarness || (r.HarnessKind != "" && r.HarnessKind != cli.AgyAttachHarness) {
			return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", nativeProg)), nil
		}
		return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", nativeProg)), nil
	}
	// N3: check live proxy harness BEFORE Bind so a concurrent CC hook never sees a transient rebind.
	if live := ccattach.ProxyState(e.InstanceID); live != nil && liveHarness(live, e.InstanceID) != cli.AgyAttachHarness {
		return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", nativeProg)), nil
	}
	var sid string
	var rebound bool
	var moved bool
	var fresh bool
	var undo func()
	cwd, _ := os.Getwd()
	explicitConv := conv != nil && *conv != ""
	bindExplicit := func(host agyplugin.HostIdentity, dir, targetSID string) (int, bool) {
		sid = targetSID
		fresh = true
		var sessionUndo func()
		var rerr error
		moved, sessionUndo, rerr = agyplugin.RegisterSessionForExplicitBindWithUndo(dir, host, e.InstanceID, sid, cwd, "attach", force)
		if rerr != nil {
			if errors.Is(rerr, agyplugin.ErrCellAlreadyBound) {
				return c.failCode("cell_already_bound", cli.Format(agyplugin.TextAgyAlreadyBoundExplicit, "prog", cli.Prog, "cell", e.Name)), false
			}
			return c.fail(cli.Clean(rerr.Error(), 300)), false
		}
		rebound = boundElsewhere(e.InstanceID, sid)
		if err := ccattach.DropClaimStatus(sid); err != nil { // a link that still waits no longer counts
			if sessionUndo != nil {
				sessionUndo()
			}
			return c.fail(cli.Clean(err.Error(), 300)), false
		}
		c.keptSay(sid)
		snap := &ccattach.Displaced{}
		written, err := ccattach.Bind(sid, ccattach.Entry{Name: e.Name, InstanceID: e.InstanceID, MeshID: e.MeshID,
			MeshName: e.MeshName, Harness: cli.AgyAttachHarness}, cwd, nil, snap)
		if err != nil {
			if sessionUndo != nil {
				sessionUndo()
			}
			return c.fail(cli.Clean(err.Error(), 300)), false
		}
		undo = func() {
			ccattach.BindUndo(snap, written)
			if sessionUndo != nil {
				sessionUndo()
			}
		}
		return 0, true
	}
	var host agyplugin.HostIdentity
	if explicitConv {
		var ok bool
		host, ok = resolveVerifiedAgyHost()
		if !ok {
			return c.failCode("no_antigravity_host", cli.Format(agyplugin.TextAgyNoAntigravityHost, "prog", cli.Prog)), nil
		}
		dir, derr := ccattach.Dir()
		if derr != nil {
			return c.fail(cli.Clean(derr.Error(), 300)), nil
		}
		if rc, ok := bindExplicit(host, dir, *conv); !ok {
			return rc, nil
		}
	} else {
		preSID, _ := latestBound(e.InstanceID)
		var ok bool
		host, ok = resolveVerifiedAgyHost()
		if !ok {
			return c.failCode("no_antigravity_host", cli.Format(agyplugin.TextAgyNoAntigravityHost, "prog", cli.Prog)), nil
		}
		dir, derr := ccattach.Dir()
		if derr != nil {
			return c.fail(cli.Clean(derr.Error(), 300)), nil
		}
		if preSID == "" {
			hostSID := agyplugin.ActiveHostSession(dir, host)
			if hostSID == "" {
				return c.fail(cli.Format(agyplugin.TextAgyAttachNoConversation, "cell", e.Name)), nil
			}
			if rc, ok := bindExplicit(host, dir, hostSID); !ok {
				return rc, nil
			}
		} else {
			var sessionUndo func()
			var rerr error
			sid, sessionUndo, rerr = agyplugin.RegisterSessionForLatestBoundWithUndo(dir, host, e.InstanceID, cwd, "attach")
			if rerr != nil {
				if errors.Is(rerr, agyplugin.ErrNoBoundConversation) {
					return c.fail(cli.Format(agyplugin.TextAgyAttachNoConversation, "cell", e.Name)), nil
				}
				if errors.Is(rerr, agyplugin.ErrCellAlreadyBound) {
					return c.failCode("cell_already_bound", cli.Format(agyplugin.TextAgyAlreadyBoundRestart, "prog", cli.Prog, "cell", e.Name)), nil
				}
				return c.fail(cli.Clean(rerr.Error(), 300)), nil
			}
			if err := ccattach.DropClaimStatus(sid); err != nil { // a link that still waits no longer counts
				if sessionUndo != nil {
					sessionUndo()
				}
				return c.fail(cli.Clean(err.Error(), 300)), nil
			}
			undo = sessionUndo
		}
	}
	prevEnvHost, hadEnvHost := os.LookupEnv(agyattach.EnvHostEnv)
	_ = os.Setenv(agyattach.EnvHostEnv, host.Header())
	defer func() {
		if hadEnvHost {
			_ = os.Setenv(agyattach.EnvHostEnv, prevEnvHost)
		} else {
			_ = os.Unsetenv(agyattach.EnvHostEnv)
		}
	}()
	proxy := "running"
	live := ccattach.ProxyState(e.InstanceID)
	if live != nil && liveHarness(live, e.InstanceID) != cli.AgyAttachHarness {
		if undo != nil {
			undo()
		}
		return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", nativeProg)), nil
	}
	if live != nil && !foreign(live, e.InstanceID) {
		if replaceStaleAgyProxy(e.InstanceID, agyattach.HasPushEnv(os.Environ()), host, false) {
			old := live
			live = ccattach.ProxyState(e.InstanceID)
			proxy = afterReplace(old, e)
		}
	}
	if live == nil || foreign(live, e.InstanceID) {
		_, ok, busy := targetStartProxyHarness(c.s, e, cli.AgyAttachHarness)
		proxy = startLabel(ok || busy)
	}
	return c.attachedAgy(sid, e, proxy, rebound, fresh, moved, undo), nil
}

// attachedAgy emits the Antigravity-specific `attached` response (no Claude Code texts, plugin status, or watch command).
func (c *ctx) attachedAgy(sid string, e cli.Cell, proxy string, rebound, fresh, moved bool, undo func()) int {
	var r0 cli.Obj
	var liveSt cli.Obj
	if proxy != "failed" {
		liveSt = ccattach.ProxyState(e.InstanceID)
		r0 = ccattach.Status(liveSt, nil, 2*time.Second)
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
		return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: "failed"}, {K: "session_id", V: sid}, {K: "cell", V: e.Name},
			{K: "mesh_id", V: entryMesh(e)}, {K: "mesh_name", V: entryMeshName(e)}, {K: "harness", V: cli.AgyAttachHarness},
			{K: "proxy", V: proxy}, {K: "mesh", V: "stopped"},
			{K: "say", V: []any{cli.Format(cli.CCATextMeshStopped, "cell", e.Name, "why", why)}}})
	}
	mesh := e.MeshName
	if mesh == "" {
		mesh = e.MeshID
	}
	var say []any
	if moved {
		say = append(say, cli.Format(agyplugin.TextAgyAttachForceMoved, "cell", e.Name))
	} else {
		if rebound {
			say = append(say, cli.Format(cli.CellAttachTextRebound, "cell", e.Name))
		}
		t := agyplugin.TextAgyAttachDone
		if !fresh {
			t = agyplugin.TextAgyAttachAgain
		}
		say = append(say, cli.Format(t, "cell", e.Name, "mesh", mesh))
	}
	now, named := nowText(e)
	if moved && !(fresh && named) { // that line names no mesh
		say = append(say, cli.Format(agyplugin.TextAgyAttachDone, "cell", e.Name, "mesh", mesh))
	}
	if fresh && now != "" {
		say = append(say, now)
	}
	doc := cli.Obj{{K: "v", V: 1}, {K: "state", V: "attached"}, {K: "session_id", V: sid}, {K: "cell", V: e.Name},
		{K: "mesh_id", V: entryMesh(e)}, {K: "mesh_name", V: entryMeshName(e)}, {K: "harness", V: cli.AgyAttachHarness},
		{K: "proxy", V: proxy}}
	if v, ok := r0.Get("push_ready"); ok {
		if b, ok := v.(bool); ok {
			doc = append(doc, pyjson.KV{K: "push_ready", V: b})
		}
	} else if v, ok := liveSt.Get("push_ready"); ok {
		if b, ok := v.(bool); ok {
			doc = append(doc, pyjson.KV{K: "push_ready", V: b})
		}
	}
	doc = append(doc, pyjson.KV{K: "say", V: say})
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
		arr = append(arr, cli.Format(cli.CellAttachTextRetry, "cell", e.Name, "prog", cli.NativeCmd()))
		doc = doc.Set("say", arr)
	}
	upsertManifestForAttach(e, cli.AgyAttachHarness)
	return c.emit(doc)
}

func (c *ctx) run(join, wantMesh, name, targetPid, targetSession *string) (int, error) {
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
	if targetPid != nil || targetSession != nil {
		return c.runTarget(name, wantMesh, join, targetPid, targetSession)
	}
	host := findHost()
	if host == nil && name != nil && join == nil && c.createMesh == nil {
		if rc, done, err := c.restart(*name, wantMesh); done || err != nil {
			return rc, err
		}
	}
	if host == nil {
		return c.fail(cli.CellAttachTextNoSession), nil
	}
	if long := tooLong(cli.CellAttachHarness); long != "" { // before anything is written, asked for or approved in the browser
		return c.fail(long), nil
	}
	// 1. --mesh (or --create-mesh) names another mesh than this session's cell: stop before anything is written (the plugin too)
	if other := otherMesh(host, name, wantMesh, c.createMesh != nil); other != "" {
		return c.fail(other), nil
	}
	if err := os.MkdirAll(cli.StateHome(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return 0, err
	}
	c.plugin()
	sid, hasReg := session(host)
	c.keptSay(sid)
	cwd, _ := os.Getwd()
	if !hasReg {
		if err := ccattach.Register(host, sid, "day0", cwd); err != nil {
			return 0, err
		}
	}
	// again: a poller may have bound it during the plugin step
	if other := otherMesh(host, name, wantMesh, c.createMesh != nil); other != "" {
		return c.fail(other), nil
	}
	// 2. bound already (and no other cell asked for): the attached answer, the proxy started when it is down
	if b := ccattach.Binding(host); b != nil && (name == nil || cli.GetStr(b, "cell") == *name) {
		e := entryByIID(cli.GetStr(b, "instance_id"))
		if e == nil {
			e = &cli.Cell{StoredCell: cli.StoredCell{Name: cli.GetStr(b, "cell"), MeshID: cli.GetStr(b, "mesh_id"),
				InstanceID: cli.GetStr(b, "instance_id")}}
		}
		_ = ccattach.DropClaimStatus(sid)
		c.before = true
		if liveOurs(e.InstanceID) != nil {
			return c.attached(sid, *e, "running", false, true, nil, nil), nil
		}
		_, ok, busy := targetStartProxy(c.s, *e)
		return c.attached(sid, *e, startLabel(ok || busy), false, true, nil, nil), nil
	}
	// 3. a claim for this session: waiting (shown again, no new claim), or its end (shown once)
	if cs := ccattach.ReadClaimStatus(sid); cs != nil && name == nil {
		st := cli.GetStr(cs, "state")
		// started for another mesh, or for any: a new claim
		if st == "approve_in_browser" && ccattach.PollerLive(cs) && sameWant(wantMesh, cs) {
			return c.pending(sid, cs), nil
		}
		_ = ccattach.DropClaimStatus(sid)
		if st == "denied" || st == "expired" || st == "standalone" || st == "failed" {
			return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: st}, {K: "say", V: []any{textOf(cs)}}}), nil
		}
	}
	// 4. --as a stored cell: bind it now and start its proxy
	if name != nil && c.createMesh == nil {
		rows, err := cellsNamed(*name, wantMesh)
		if err != nil {
			return 0, err
		}
		if len(rows) > 1 {
			return 0, several(*name, rows)
		}
		if len(rows) == 1 {
			return c.as(sid, cwd, rows[0], host), nil
		}
	}
	return c.claim(sid, host, cwd, name, wantMesh, join, nil)
}

// otherMesh is amdx's _cell_attach_other_mesh: why --mesh stops here, or "": the session is a cell in another mesh
// already (and --as names no other cell), or its open claim was made for another mesh. It compares ids stored on this
// computer only (--mesh takes nothing but an id), so it needs no server; it writes nothing.
func otherMesh(h *ccattach.Host, name, wantMesh *string, creatingMesh bool) string {
	if (wantMesh == nil && !creatingMesh) || !isDir(ccattach.Root()) {
		return ""
	}
	sid, hasReg := session(h)
	b := ccattach.Binding(h)
	if b == nil && !hasReg { // a resumed session, not registered yet: its id is bound already
		b = agyBindingBySID(sid)
	}
	if b != nil {
		return boundOtherMesh(b, name, wantMesh)
	}
	if name == nil {
		return pendingOtherMesh(sid, wantMesh)
	}
	return ""
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// boundOtherMesh is the refusal when the binding b is a cell in another mesh than wantMesh, else "" (also when --as
// names another cell than b's).
func boundOtherMesh(b cli.Obj, name, wantMesh *string) string {
	if name != nil && *name != cli.GetStr(b, "cell") {
		return ""
	}
	cell, mid, mesh := cli.GetStr(b, "cell"), cli.GetStr(b, "mesh_id"), cli.GetStr(b, "mesh_name")
	if e := entryByIID(cli.GetStr(b, "instance_id")); e != nil {
		cell, mid, mesh = e.Name, e.MeshID, e.MeshName
	}
	if wantMesh != nil && mid == *wantMesh {
		return ""
	}
	if mesh == "" {
		mesh = mid
	}
	if cell == "" {
		cell = "?"
	}
	if mesh = cli.Clean(mesh, 64); mesh == "" {
		mesh = "?"
	}
	return cli.Format(cli.CellAttachTextOtherMesh, "cell", cli.Clean(cell, 64), "mesh", mesh)
}

// pendingOtherMesh is the refusal when sid's open claim was made for another mesh than wantMesh (or for none), else "".
func pendingOtherMesh(sid string, wantMesh *string) string {
	if !isDir(filepath.Join(ccattach.Root(), "claims")) {
		return ""
	}
	cs := ccattach.ReadClaimStatus(sid)
	if cs != nil && cli.GetStr(cs, "state") == "approve_in_browser" &&
		(wantMesh == nil || cli.GetStr(cs, "mesh_id") != *wantMesh) &&
		ccattach.PollerLive(cs) {
		return cli.CellAttachTextPendingOther
	}
	return ""
}

// afterReplace is the label once replaceStaleAgyProxy stopped old: "failed" (and why) when it is still there.
func afterReplace(old cli.Obj, e cli.Cell) string {
	if d, err := ccattach.Dir(); err == nil && old != nil && stillRuns(d, old, e.InstanceID) {
		failStillRuns(d, old, e)
		return startLabel(false)
	}
	return "running"
}

func startLabel(ok bool) string {
	if ok {
		return "starting"
	}
	return "failed"
}

func textOf(cs cli.Obj) string {
	v, _ := cs.Get("text")
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return pyjson.Dumps(v)
}

// cellsNamed is _mesh_cells_list()'s cells of that name (and mesh): the locked read, so it can refuse.
func cellsNamed(name string, mesh *string) ([]cli.Cell, error) {
	lst, err := cli.CellsList(cli.Streams{Out: io.Discard, Err: io.Discard})
	if err != nil {
		return nil, err
	}
	var out []cli.Cell
	for _, x := range lst.Cells {
		if x.Name == name && (mesh == nil || x.MeshID == *mesh) {
			out = append(out, x)
		}
	}
	return out, nil
}

// cellsNamedRO is cellsNamed through the unlocked read-only list read (no lock, never a write).
func cellsNamedRO(name string, mesh *string) []cli.Cell {
	var out []cli.Cell
	for _, x := range cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells {
		if x.Name == name && (mesh == nil || x.MeshID == *mesh) {
			out = append(out, x)
		}
	}
	return out
}

func several(name string, rows []cli.Cell) error {
	var ids []string
	for _, r := range rows {
		m := r.MeshID
		if m == "" {
			m = "standalone"
		}
		ids = append(ids, m)
	}
	return cli.Exit(fmt.Sprintf(cli.AttachSeveralNamedText, cli.Prog, name) + strings.Join(ids, ", "))
}

// session is amdx's _cell_attach_session: (session id, whether a registration exists): the host's latest
// registration, else Claude Code's own record when its start matches, else a synthetic day0-… id.
func session(h *ccattach.Host) (string, bool) {
	if sid := ccattach.SessionFor(h); sid != "" {
		return sid, true
	}
	cfgd := os.Getenv("CLAUDE_CONFIG_DIR")
	if cfgd == "" {
		cfgd = filepath.Join(cli.Home(), ".claude")
	}
	rec := ccattach.Read(filepath.Join(cfgd, "sessions", itoa(h.Pid)+".json"))
	if sid := cli.GetStr(rec, "sessionId"); ccattach.IDRE.MatchString(sid) && ccattach.CCRecordMatches(rec, h.Start) {
		return sid, false
	}
	return "day0-" + hexOf(randBytes(16)), false
}

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, d[x>>4], d[x&15])
	}
	return string(out)
}

func entryByIID(iid string) *cli.Cell {
	var rows []cli.Cell
	for _, c := range cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells {
		if c.InstanceID == iid {
			rows = append(rows, c)
		}
	}
	if len(rows) == 1 {
		return &rows[0]
	}
	return nil
}

// plugin is amdx's _cell_attach_plugin: install or refresh the plugin (never blocks the attach; a failure's line
// goes into `say`).
func (c *ctx) plugin() {
	c.pluginSay = nil
	if line := ThePlugin.Ensure(ccplugin.CellAttachPluginBudget); line != "" {
		c.pluginSay = append(c.pluginSay, line)
	}
}

// common is amdx's _cell_attach_common: the Day-0 watch command and the plugin's state.
func common(doc cli.Obj) cli.Obj {
	var watch any
	if w, ok := ThePlugin.WatchCommand(); ok {
		watch = w
	}
	return doc.Set("day0_watch_command", watch).Set("plugin", ThePlugin.Status())
}

func entryMesh(e cli.Cell) any {
	if e.MeshID == "" {
		return nil
	}
	return e.MeshID
}

func entryMeshName(e cli.Cell) any {
	if !e.HasMeshName {
		return nil
	}
	return e.MeshName
}

// attached is amdx's _cell_attach_attached. session false (restart from the person's own terminal): the "again"
// text, no Day-0 watch command and no Monitor line.
func (c *ctx) attached(sid string, e cli.Cell, proxy string, rebound, sess bool, undo func(), targetMeta *targetJSONMeta) int {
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
		return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: "failed"}, {K: "session_id", V: sid}, {K: "cell", V: e.Name},
			{K: "mesh_id", V: entryMesh(e)}, {K: "mesh_name", V: entryMeshName(e)}, {K: "proxy", V: proxy},
			{K: "mesh", V: "stopped"}, {K: "say", V: []any{cli.Format(cli.CCATextMeshStopped, "cell", e.Name, "why", why)}}})
	}
	mesh := e.MeshName
	if mesh == "" {
		mesh = e.MeshID
	}
	var say []any
	if rebound {
		say = append(say, cli.Format(cli.CellAttachTextRebound, "cell", e.Name))
	}
	t := cli.CellAttachTextDone
	if !sess {
		t = cli.CellAttachTextAgain
	}
	say = append(say, cli.Format(t, "cell", e.Name, "mesh", mesh))
	if c.before && proxy != "failed" {
		say = append(say, cli.CellAttachTextSecondChat)
	}
	if now, _ := nowText(e); sess && now != "" { // its question about an unknown approver stays the last word
		say = append(say, now)
	}
	doc := cli.Obj{{K: "v", V: 1}, {K: "state", V: "attached"}, {K: "session_id", V: sid}, {K: "cell", V: e.Name},
		{K: "mesh_id", V: entryMesh(e)}, {K: "mesh_name", V: entryMeshName(e)}, {K: "proxy", V: proxy}, {K: "say", V: say}}
	doc = common(doc)
	if targetMeta != nil {
		if targetMeta.hasPluginLoaded {
			doc = doc.Set("plugin_loaded", targetMeta.pluginLoaded)
		}
		if targetMeta.hasInboundState {
			doc = doc.Set("inbound_host_state", targetMeta.inboundHostState)
		}
	}
	if !sess {
		doc = drop(doc, "day0_watch_command")
	}
	var st cli.Obj
	if sess && proxy != "failed" {
		st = ccattach.ProxyState(e.InstanceID)
	}
	r := ccattach.Status(st, findHost(), 2*time.Second)
	if w, _ := r.Get("watching"); pyjson.IsTrue(w) {
		if m := cli.GetStr(r, "mesh"); m == "up" || m == "connecting" || m == "off" {
			doc = drop(doc, "day0_watch_command")
		}
	}
	if sess {
		if v, has := doc.Get("day0_watch_command"); !has {
			doc = doc.Set("next", cli.CCATextNextDone)
		} else {
			doc = doc.Set("next", cli.Format(cli.CCATextNextWatch, "cmd", pyStrOrNone(v)))
		}
	}
	if st != nil {
		if d0, _ := st.Get("day0_ws"); truthy(d0) {
			if code, rr, _, err := ccattach.HTTP(st, "POST", "/v1/day0", cli.Obj{{K: "session_id", V: sid}}, nil,
				5*time.Second); err == nil && code == 200 {
				if u := cli.GetStr(rr, "url"); u != "" {
					doc = doc.Set("day0_ws_url", u)
				}
			}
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
		say, _ := doc.Get("say")
		arr := listOf(say)
		if last.Old {
			arr = append(arr, w)
		} else {
			arr = append(arr, cli.Format(cli.CellAttachTextProxyFailed, "cell", e.Name, "why", w, "log", lg))
		}
		arr = append(arr, cli.Format(cli.CellAttachTextRetry, "cell", e.Name, "prog", cli.Prog))
		doc = doc.Set("say", arr)
	}
	upsertManifestForAttach(e, cli.CellAttachHarness)
	return c.emit(doc)
}

func upsertManifestForAttach(e cli.Cell, harness string) {
	if !ccattach.IIDRE.MatchString(e.InstanceID) {
		return
	}
	ccattach.StopMark(e.InstanceID, false)
	_ = orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: e.InstanceID,
		CellName:   e.Name,
		Harness:    harness,
	})
}

func pyStrOrNone(v any) string {
	if v == nil {
		return "None"
	}
	if s, ok := v.(string); ok {
		return s
	}
	return pyjson.Dumps(v)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	}
	if n, ok := intOf(v); ok {
		return n != 0
	}
	return true
}

func drop(o cli.Obj, k string) cli.Obj {
	out := cli.Obj{}
	for _, kv := range o {
		if kv.K != k {
			out = append(out, kv)
		}
	}
	return out
}

var (
	quotedWord = regexp.MustCompile(`"[^"]+"`)
	barePart   = regexp.MustCompile(`^[A-Za-z0-9_.:+-]*$`)
	shortPart  = regexp.MustCompile(`^[A-Za-z0-9_.~+-]+$`)
)

// barePath is amdx's _cell_attach_bare_path: path so that it works in PowerShell, cmd and Git Bash alike: without quotes.
// PowerShell takes a quoted path for a text, not for a program. On Windows a folder with a space or the like is named by
// its short form. In quotes (cmd and Git Bash only) when that doesn't help.
func barePath(path string, short func(string) string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if barePart.MatchString(p) {
			continue
		}
		if parts[i] = short(strings.Join(parts[:i+1], "/")); !shortPart.MatchString(parts[i]) {
			return `"` + path + `"`
		}
	}
	return strings.Join(parts, "/")
}

// nextApprove is amdx's _cell_attach_next_approve: the plugin's watch says by itself when the cell is there; the command
// is only the way without it, with this a4sx's full path.
func nextApprove() string {
	if w, ok := ThePlugin.WatchCommand(); ok {
		if run, cut := strings.CutSuffix(w, " cc-plugin watch"); cut {
			return cli.Format(cli.CCATextNextApproveChat, "cmd", quotedWord.ReplaceAllStringFunc(run, func(q string) string {
				return barePath(strings.Trim(q, `"`), shortName)
			})+" cell attach --json")
		}
	}
	return cli.CCATextNextApprove
}

// linkFromChat is amdx's CELL_ATTACH_LINK_FROM_CHAT: the end of the link an open Claude Code chat shows; the claim page
// then speaks of the chat. It is only shown: the claim status keeps the link without it, as claimCurrent compares what
// stands behind its "#" with the claim's id.
const linkFromChat = "&from=claude-code"

// pending is amdx's _cell_attach_pending: the approve_in_browser answer for a claim that waits.
func (c *ctx) pending(sid string, cs cli.Obj) int {
	left := 0
	if t, err := time.Parse("2006-01-02T15:04:05Z", cli.GetStr(cs, "expires_at")); err == nil {
		left = int(time.Until(t).Seconds())
	}
	if left < 0 {
		left = 0
	}
	urlV, _ := cs.Get("verification_url")
	codeV, _ := cs.Get("user_code")
	if u, ok := urlV.(string); ok {
		if _, outside := cs.Get("plugin_loaded"); !outside { // attached from outside (--target-pid)
			urlV = u + linkFromChat
		}
	}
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
	doc := cli.Obj{{K: "v", V: 1}, {K: "state", V: "approve_in_browser"}, {K: "session_id", V: sid},
		{K: "verification_url", V: urlV}, {K: "user_code", V: codeV}, {K: "expires_in", V: left},
		{K: "mesh_id", V: mv}, {K: "say", V: say}, {K: "next", V: nextApprove()}}
	doc = common(doc)
	if v, ok := cs.Get("plugin_loaded"); ok {
		doc = doc.Set("plugin_loaded", truthy(v))
	}
	if v, ok := cs.Get("inbound_host_state"); ok {
		doc = doc.Set("inbound_host_state", v)
	}
	return c.emit(doc)
}

// as is amdx's _cell_attach_as: bind the stored cell e to this session and start its proxy.
func (c *ctx) as(sid, cwd string, e cli.Cell, h *ccattach.Host) int {
	if e.MeshID == "" {
		return c.fail(cli.Format(cli.CellAttachTextStandalone, "name", e.Name, "prog", cli.Prog))
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID == e.InstanceID && !r.Attached {
			return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", cli.Prog))
		}
	}
	rebound := boundElsewhere(e.InstanceID, sid)
	if err := ccattach.DropClaimStatus(sid); err != nil { // a link that still waits no longer counts
		return c.fail(cli.Clean(err.Error(), 300))
	}
	snap := &ccattach.Displaced{}
	written, err := ccattach.Bind(sid, ccattach.Entry{Name: e.Name, InstanceID: e.InstanceID, MeshID: e.MeshID,
		MeshName: e.MeshName}, cwd, h, snap)
	if err != nil {
		return c.fail(cli.Clean(err.Error(), 300))
	}
	undo := func() { ccattach.BindUndo(snap, written) }
	if liveOurs(e.InstanceID) != nil {
		return c.attached(sid, e, "running", rebound, true, undo, nil)
	}
	_, ok, busy := targetStartProxy(c.s, e)
	return c.attached(sid, e, startLabel(ok || busy), rebound, true, undo, nil)
}

// boundElsewhere is amdx's _cell_attach_bound_elsewhere: bindings.json binds this cell to another session now.
func boundElsewhere(iid, sid string) bool {
	d, err := ccattach.Dir()
	if err != nil {
		return false
	}
	b := ccattach.Read(filepath.Join(d, "bindings.json"))
	sv, _ := b.Get("sessions")
	so, _ := sv.(cli.Obj)
	for _, kv := range so {
		if kv.K != sid && cli.GetStr(kv.V, "instance_id") == iid {
			if _, ok := kv.V.(cli.Obj); ok {
				return true
			}
		}
	}
	return false
}

func latestBound(iid string) (string, string) {
	if fi, err := os.Stat(ccattach.Root()); err != nil || !fi.IsDir() {
		return "", ""
	}
	d, err := ccattach.Dir()
	if err != nil {
		return "", ""
	}
	b := ccattach.Read(filepath.Join(d, "bindings.json"))
	sv, _ := b.Get("sessions")
	so, _ := sv.(cli.Obj)
	sid, o := ccattach.NewestBinding(so, iid)
	if o == nil {
		return "", ""
	}
	h := cli.GetStr(o, "harness")
	if h != cli.AgyAttachHarness && !isPullMCPHarness(h) {
		h = cli.CellAttachHarness
	}
	return sid, h
}

// restart is amdx's _cell_attach_restart: `cell attach --as NAME` from the person's own terminal for a stored cell a
// session is bound to already: (re)start only its proxy and answer `attached` for that session. done false: not
// that case (the caller then says T-ATTACH-NO-SESSION).
func (c *ctx) restart(name string, wantMesh *string) (int, bool, error) {
	rows := cellsNamedRO(name, wantMesh) // #3349 N3: _mesh_cells_list(write=False), as Python's restart reads it
	if len(rows) > 1 {
		return 0, true, several(name, rows)
	}
	if len(rows) == 0 || rows[0].MeshID == "" {
		return 0, false, nil
	}
	e := rows[0]
	sid, harness := latestBound(e.InstanceID)
	if sid == "" {
		return 0, false, nil
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID != e.InstanceID {
			continue
		}
		if harness == cli.AgyAttachHarness {
			if r.HarnessKind == cli.AgyAttachHarness && r.Why == "" {
				continue
			}
			nativeProg := cli.NativeCmd()
			if r.HarnessKind == cli.CellAttachHarness {
				return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", nativeProg)), true, nil
			}
			return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", nativeProg)), true, nil
		}
		if isPullMCPHarness(harness) {
			if r.HarnessKind == cli.MCPAttachHarness && r.Why == "" {
				continue
			}
			if r.HarnessKind == cli.CellAttachHarness || r.HarnessKind == cli.AgyAttachHarness {
				return c.fail(cli.Format(agyplugin.TextAgyRunningOtherHarness, "name", e.Name, "prog", cli.Prog)), true, nil
			}
			return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", cli.Prog)), true, nil
		}
		if !r.Attached {
			return c.fail(cli.Format(cli.CellAttachTextRunningElsewhere, "name", e.Name, "prog", cli.Prog)), true, nil
		}
	}
	if !isPullMCPHarness(harness) {
		if err := ccattach.DropClaimStatus(sid); err != nil { // a link that still waits no longer counts
			return c.fail(cli.Clean(err.Error(), 300)), true, nil
		}
	}
	proxy := "running"
	wantKind := harness
	if isPullMCPHarness(harness) {
		wantKind = cli.MCPAttachHarness
	}
	if harness == cli.AgyAttachHarness {
		if host, ok := resolveVerifiedAgyHost(); ok {
			prevEnvHost, hadEnvHost := os.LookupEnv(agyattach.EnvHostEnv)
			_ = os.Setenv(agyattach.EnvHostEnv, host.Header())
			defer func() {
				if hadEnvHost {
					_ = os.Setenv(agyattach.EnvHostEnv, prevEnvHost)
				} else {
					_ = os.Unsetenv(agyattach.EnvHostEnv)
				}
			}()
			old := ccattach.ProxyState(e.InstanceID)
			if replaceStaleAgyProxy(e.InstanceID, agyattach.HasPushEnv(os.Environ()), host, false) {
				proxy = afterReplace(old, e)
			}
		}
	}
	if live := ccattach.ProxyState(e.InstanceID); live == nil || (liveHarness(live, e.InstanceID) == wantKind && foreign(live, e.InstanceID)) {
		if long := tooLong(wantKind); long != "" {
			return c.fail(long), true, nil
		}
		var ok, busy bool
		if isPullMCPHarness(harness) {
			_, ok, busy = startProxyHarnessInDirWithOpts(c.s, e, cli.MCPAttachHarness, harness, "", nil)
		} else {
			_, ok, busy = startProxyHarness(c.s, e, harness)
		}
		proxy = startLabel(ok || busy)
	}
	if harness == cli.AgyAttachHarness {
		return c.attachedAgy(sid, e, proxy, false, false, false, nil), true, nil
	}
	if isPullMCPHarness(harness) {
		return c.attachedMCP(harness, sid, e, proxy, false, false, nil), true, nil
	}
	return c.attached(sid, e, proxy, false, false, nil, nil), true, nil
}

// claim is amdx's _cell_attach_claim: a new claim: POST it (with the invite for `--join -`), start the detached
// poller with the poll secret on its stdin, write the claim status, answer approve_in_browser. Never opens the
// browser (§41.I.1.4).
func (c *ctx) claim(sid string, h *ccattach.Host, cwd string, name, wantMesh, join *string, targetInfo *targetAttachInfo) (int, error) {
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
	var targetPayload cli.Obj
	if targetInfo != nil {
		targetPayload = targetInfo.payload
	}
	cl, err := claimStartCall(c.s, base, nm, secret, wm, targetPayload, targetInfo != nil)
	secret = ""
	if err != nil {
		return 0, err
	}
	if cl.JoinUnsupported {
		return c.fail(cli.Format(cli.CellAttachTextJoinUnsupported, "prog", cli.Prog)), nil
	}
	if cl.TargetVersionUnchecked {
		return c.fail(textTargetVersionUnchecked), nil
	}
	if cl.TargetUnsupported {
		return c.fail(textTargetServerOld), nil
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
	statusDoc := cli.Obj{{K: "state", V: "approve_in_browser"},
		{K: "verification_url", V: url}, {K: "user_code", V: cl.UserCode}, {K: "expires_at", V: expires},
		{K: "cell", V: nil}, {K: "mesh_id", V: meshV}, {K: "mesh_name", V: nil}, {K: "poller_pid", V: nil},
		{K: "poller_start", V: nil}, {K: "machine", V: cl.Machine}, {K: "host", V: hostV}, {K: "text", V: nil}}
	if targetInfo != nil {
		statusDoc = append(statusDoc,
			pyjson.KV{K: "plugin_loaded", V: targetInfo.pluginLoaded},
			pyjson.KV{K: "inbound_host_state", V: nullableStr(targetInfo.inboundHostState)},
		)
	}
	if _, err := ccattach.WriteClaimStatus(sid, statusDoc, ""); err != nil {
		return 0, err
	}
	job := cli.Obj{{K: "claim_id", V: cl.ID}, {K: "poll_secret", V: string(cl.Secret)}, {K: "ttl", V: cl.TTL},
		{K: "base", V: base}, {K: "want_mesh", V: meshV}, {K: "session_id", V: sid}, {K: "host_pid", V: h.Pid},
		{K: "proc_start", V: h.Start}, {K: "cwd", V: cwd}}
	if targetInfo != nil {
		job = append(job,
			pyjson.KV{K: "target_mode", V: true},
			pyjson.KV{K: "cc_config", V: targetInfo.ccConfig},
		)
	}
	data := []byte(pyjson.Dumps(job))
	zero(cl.Secret)
	// The poller is this very binary, its path resolved (never a PATH lookup)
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
	pid, err := targetSpawnPoller([]string{exe, "cell", "attach", pollFlag}, data, logPath, os.Environ())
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
	_, _ = ccattach.WriteClaimStatus(sid, cli.Obj{{K: "poller_pid", V: pid}, {K: "poller_start", V: startV}},
		"approve_in_browser")
	cs := ccattach.ReadClaimStatus(sid)
	if st := cli.GetStr(cs, "state"); st != "approve_in_browser" {
		if st == "attached" {
			if b := ccattach.Binding(h); b != nil {
				if e := entryByIID(cli.GetStr(b, "instance_id")); e != nil {
					p := "starting"
					if targetProxyState(e.InstanceID) != nil {
						p = "running"
					}
					var tmeta *targetJSONMeta
					if targetInfo != nil {
						pl, hasPL := cs.Get("plugin_loaded")
						ih, hasIH := cs.Get("inbound_host_state")
						tmeta = &targetJSONMeta{
							hasPluginLoaded:  hasPL,
							pluginLoaded:     truthy(pl),
							hasInboundState:  hasIH,
							inboundHostState: ih,
						}
					}
					return c.attached(sid, *e, p, false, true, nil, tmeta), nil
				}
			}
		}
		_ = ccattach.DropClaimStatus(sid)
		if st == "" {
			st = "failed"
		}
		return c.emit(cli.Obj{{K: "v", V: 1}, {K: "state", V: st}, {K: "say", V: []any{textOf(cs)}}}), nil
	}
	return c.pending(sid, cs), nil
}

// pollMain is amdx's _cell_attach_poll_main: the detached poller. Its job (the claim and its poll secret) arrives on
// stdin only. It polls until the person answers in the browser, stores the cell, binds the session, starts the
// proxy, writes the claim status and exits. It never prints the secret; its stderr is A/claims/<key>.log.
func pollMain(s cli.Streams) int {
	uiTok := takePollerUIToken()
	return pollMainFromWithUIToken(s, os.Stdin, uiTok)
}

func pollMainFrom(s cli.Streams, in io.Reader) int {
	uiTok := takePollerUIToken()
	return pollMainFromWithUIToken(s, in, uiTok)
}

func pollMainFromWithUIToken(s cli.Streams, in io.Reader, uiTok string) int {
	// The job from stdin only, at most jobMax bytes, checked strictly; never echoed
	raw, _ := io.ReadAll(io.LimitReader(in, jobMax+1))
	j, ok := parseJob(raw)
	zero(raw)
	if !ok {
		zero(j.secret)
		fmt.Fprintln(s.Err, fmt.Sprintf(cli.PollNoJobText, cli.Prog))
		return 2
	}
	sid, base, cwd := j.sessionID, j.base, j.cwd
	ttl := j.ttl
	if ttl < 1 {
		ttl = 1
	}
	if ttl > claimTTLMax {
		ttl = claimTTLMax
	}
	cl := &claim{ID: j.claimID, Secret: j.secret, TTL: ttl}
	// Pull-only MCP harnesses (Claude Desktop, Cursor, Codex, OpenCode, ChatGPT, Grok) differ on purpose:
	// each link adds a cell of its own and never takes over a conversation, so an older link still counts.
	addsCell := isPullMCPHarness(j.harness)
	waitedFor := func() bool {
		if addsCell {
			return !claimReplaced(sid, j.claimID)
		}
		return claimCurrent(sid, j.claimID)
	}
	counts := func() bool { return addsCell || claimCurrent(sid, j.claimID) }
	// A hard deadline of its own (the claim's ttl and a grace), whatever the server does. It
	// guards the claim wait only: once the wait has returned it does nothing, so it never
	// ends the store, the bind or the proxy start halfway, and never touches the secret while the wait still uses it.
	var waitMu sync.Mutex
	waitOver := false
	deadline := time.AfterFunc(time.Duration(ttl)*time.Second+pollGrace, func() {
		waitMu.Lock()
		defer waitMu.Unlock()
		if waitOver {
			return
		}
		// #3349 N1: the secret isn't zeroed here; the wait may still be reading it, and the process ends now
		if !waitedFor() {
			os.Exit(1)
		}
		_, _ = ccattach.WriteClaimStatus(sid, cli.Obj{{K: "state", V: "expired"},
			{K: "text", V: cli.Format(cli.CellAttachTextExpired, "prog", cli.Prog)}}, "approve_in_browser")
		os.Exit(1)
	})
	done := func(state, text string, kv ...pyjson.KV) int {
		if !waitedFor() { // the status is a newer claim's, or nobody waits for this one any more
			return 1
		}
		doc := cli.Obj{{K: "state", V: state}, {K: "text", V: text}}
		doc = append(doc, kv...)
		if _, err := ccattach.WriteClaimStatus(sid, doc, ""); err != nil {
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.PollStatusUnwritableText, cli.Prog, cli.Clean(err.Error(), 200)))
		}
		if state == "attached" {
			return 0
		}
		return 1
	}
	var h *ccattach.Host
	if j.hasHost {
		h = &ccattach.Host{Pid: j.hostPid, Start: j.procStart}
	}
	reply, err := claimWait(s, base, cl, attachFlg)
	waitMu.Lock()
	waitOver = true
	deadline.Stop()
	zero(cl.Secret) // The secret is done with
	waitMu.Unlock()
	if err == nil && !counts() {
		giveBack(sid, base, reply)
		return 1
	}
	if err == nil {
		if text := wrongMesh(base, reply, j.wantMesh); text != "" {
			return done("failed", text)
		}
	}
	if err == nil && j.targetMode && !targetReverify(j.hostPid, j.procStart, sid, j.ccConfig) {
		if key := cli.GetStr(reply, "token"); key != "" {
			targetRevokeNew(base, key)
		}
		return done("failed", cli.Format(textTargetNotLive, "pid", itoa(j.hostPid)))
	}
	var entry *cli.Cell
	if err == nil {
		entry, err = targetStoreApproved(s, base, reply, counts)
	}
	if err == nil && j.autoWake != "" && isAutoWakeMCPHarness(canonicalMCPJobHarness(j.harness)) {
		_, _ = setCellAutoWake(s, entry.InstanceID, j.autoWake == "on")
	}
	if errors.Is(err, errNotCurrent) { // the look above was a request to the server ago
		giveBack(sid, base, reply)
		return 1
	}
	if err != nil {
		text := strings.TrimSpace(strings.TrimPrefix(exitText(err), cli.Prog+": "))
		state := "failed"
		switch text {
		case cli.MeshTextClaimDenied:
			state = "denied"
		case cli.Format(cli.MeshTextClaimExpired, "prog", cli.Prog, "flag", attachFlg):
			state, text = "expired", cli.Format(cli.CellAttachTextExpired, "prog", cli.Prog)
		case cli.Format(cli.MeshTextClaim404, "prog", cli.Prog, "flag", attachFlg):
			state, text = "expired", cli.Format(cli.CellAttachTextClaimGone, "prog", cli.Prog)
		}
		return done(state, text)
	}
	if entry.MeshID == "" {
		return done("standalone", cli.Format(cli.CellAttachTextStandalone, "name", entry.Name, "prog", cli.Prog),
			pyjson.KV{K: "cell", V: entry.Name})
	}
	if j.targetMode && h != nil && ccattach.SessionFor(h) != sid {
		if err := ccattach.RegisterWithConfig(h, sid, "day0", cwd, j.ccConfig); err != nil {
			return done("failed", cli.Clean(err.Error(), 300), pyjson.KV{K: "cell", V: entry.Name})
		}
	}
	isMCP := j.proxyKind == cli.MCPAttachHarness || isPullMCPHarness(j.harness)
	mcpHarness := canonicalMCPJobHarness(j.harness)
	bindSID := sid
	bindEntry := ccattach.Entry{Name: entry.Name, InstanceID: entry.InstanceID, MeshID: entry.MeshID,
		MeshName: entry.MeshName}
	if isMCP {
		if j.convID != "" {
			bindSID = j.convID
		} else {
			bindSID = mcpBindingSessionID(mcpHarness, entry.InstanceID)
		}
		bindEntry.Harness = mcpHarness
		bindEntry.ProxyKind = cli.MCPAttachHarness
	} else if j.harness == cli.AgyAttachHarness {
		bindEntry.Harness = cli.AgyAttachHarness
	}
	var bindErr error
	if j.targetMode && j.ccConfig != "" {
		_, bindErr = ccattach.BindWithConfigAndVerify(bindSID, bindEntry, cwd, h, nil, j.ccConfig,
			func(sess *ccattach.Sessions, binds *ccattach.Bindings) bool {
				return targetReverifyLockedFn(j.hostPid, j.procStart, sid, j.ccConfig, sess, binds)
			})
	} else {
		_, bindErr = ccattach.Bind(bindSID, bindEntry, cwd, h, nil)
	}
	if bindErr != nil {
		if j.targetMode && errors.Is(bindErr, ccattach.ErrTargetVerifyFailed) {
			return done("failed", cli.Format(textTargetNotLive, "pid", itoa(j.hostPid)), pyjson.KV{K: "cell", V: entry.Name})
		}
		return done("failed", cli.Clean(bindErr.Error(), 300), pyjson.KV{K: "cell", V: entry.Name})
	}
	if j.targetMode {
		writeTargetPendingCtx(sid, entry)
	}
	if isMCP {
		startProxyHarnessInDirWithUIToken(s, *entry, cli.MCPAttachHarness, mcpHarness, "", nil, uiTok)
	} else if j.harness == cli.AgyAttachHarness {
		targetStartProxyHarness(s, *entry, cli.AgyAttachHarness)
	} else {
		targetStartProxy(s, *entry)
	}
	why := ccattach.MeshWhy(ccattach.Status(targetProxyState(entry.InstanceID), nil, 2*time.Second))
	if why != "" {
		return done("failed", cli.Format(cli.CCATextMeshStopped, "cell", entry.Name, "why", why),
			pyjson.KV{K: "cell", V: entry.Name}, pyjson.KV{K: "mesh_id", V: entry.MeshID},
			pyjson.KV{K: "mesh_name", V: entryMeshName(*entry)})
	}
	mesh := entry.MeshName
	if mesh == "" {
		mesh = entry.MeshID
	}
	extra := []pyjson.KV{
		{K: "cell", V: entry.Name},
		{K: "mesh_id", V: entry.MeshID},
		{K: "mesh_name", V: entryMeshName(*entry)},
	}
	doneText := cli.Format(cli.CellAttachTextDone, "cell", entry.Name, "mesh", mesh)
	if j.harness == cli.AgyAttachHarness {
		doneText = cli.Format(agyplugin.TextAgyAttachDone, "cell", entry.Name, "mesh", mesh)
		extra = append(extra, pyjson.KV{K: "harness", V: cli.AgyAttachHarness})
	}
	if isMCP && last.UITokenApplied {
		extra = append(extra,
			pyjson.KV{K: "instance_id", V: entry.InstanceID},
			pyjson.KV{K: "ui_approval_ready", V: true},
		)
	}
	if j.targetMode {
		extra = append(extra,
			pyjson.KV{K: "plugin_loaded", V: targetPluginLoaded(j.hostPid, j.procStart, sid)},
			pyjson.KV{K: "inbound_host_state", V: nullableStr(targetInboundHostState(j.ccConfig, cwd))},
		)
	}
	manifestHarness := cli.CellAttachHarness
	if isMCP {
		manifestHarness = mcpHarness
	} else if j.harness == cli.AgyAttachHarness {
		manifestHarness = cli.AgyAttachHarness
	}
	upsertManifestForAttach(*entry, manifestHarness)
	return done("attached", doneText, extra...)
}
