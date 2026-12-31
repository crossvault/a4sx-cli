package cellcmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const cellRelayPinsDefaultMax = 8

func cellWhere(c cli.Cell) string {
	if c.MeshID == "" {
		return "standalone"
	}
	if c.MeshName != "" {
		return "mesh «" + c.MeshName + "»"
	}
	return "mesh " + c.MeshID
}

func usageChoiceError(prog, argName, got string, choices []string) error {
	quoted := make([]string, len(choices))
	for i, ch := range choices {
		quoted[i] = "'" + ch + "'"
	}
	return &cli.UsageError{
		Prog: prog,
		Msg: fmt.Sprintf(
			cli.ArgPrefixText,
			argName,
			fmt.Sprintf(cli.ArgInvalidChoiceText, cli.PyRepr(got), strings.Join(quoted, ", ")),
		),
	}
}

// MeshCellDefault is `mesh cell default <name> [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_default).
func MeshCellDefault(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog: cli.Prog + " mesh cell default",
		Vals: []string{"--mesh"},
		Pos:  []string{"name"},
	}, argv)
	if err != nil {
		return 0, err
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		l.Default = c.InstanceID
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.DefaultWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	s.Println(fmt.Sprintf(cli.DefaultDoneText, c.Name, cellWhere(c), cli.Prog))
	return 0, nil
}

// MeshCellPin is `mesh cell pin <name> <peer> [--mesh MESH_ID]` (amdx's cmd_mesh_cell_pin, add=True).
func MeshCellPin(s cli.Streams, argv []string) (int, error) {
	return meshCellPin(s, argv, true)
}

// MeshCellUnpin is `mesh cell unpin <name> <peer> [--mesh MESH_ID]` (amdx's cmd_mesh_cell_pin, add=False).
func MeshCellUnpin(s cli.Streams, argv []string) (int, error) {
	return meshCellPin(s, argv, false)
}

func formatPinList(pins []string) string {
	if len(pins) == 0 {
		return "none"
	}
	out := make([]string, len(pins))
	for i, p := range pins {
		out[i] = "«" + p + "»"
	}
	return strings.Join(out, ", ")
}

func cellRelayPinsOf(lst cli.CellList, iid string) []string {
	if lst.RelayPins == nil {
		return nil
	}
	v, ok := lst.RelayPins.Get(iid)
	if !ok {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range arr {
		if ps, ok := x.(string); ok {
			out = append(out, ps)
		}
	}
	return out
}

func setRelayPinsObj(obj cli.Obj, iid string, pins []string) cli.Obj {
	out := make(cli.Obj, 0, len(obj)+1)
	replaced := false
	for _, kv := range obj {
		if kv.K == iid {
			replaced = true
			if len(pins) > 0 {
				vals := make([]any, len(pins))
				for i, p := range pins {
					vals[i] = p
				}
				out = append(out, pyjson.KV{K: iid, V: vals})
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced && len(pins) > 0 {
		vals := make([]any, len(pins))
		for i, p := range pins {
			vals[i] = p
		}
		out = append(out, pyjson.KV{K: iid, V: vals})
	}
	return out
}

func meshCellPin(s cli.Streams, argv []string, add bool) (int, error) {
	verb := "pin"
	if !add {
		verb = "unpin"
	}
	a, err := cli.Parse(cli.Spec{
		Prog: cli.Prog + " mesh cell " + verb,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "peer"},
	}, argv)
	if err != nil {
		return 0, err
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	peer := *a.P("peer")
	if !cli.MeshCellNameRE.MatchString(peer) {
		return 0, cli.Exit(fmt.Sprintf(cli.PinBadPeerText, cli.Prog, cli.PyRepr(cli.Clean(peer, 64)), cli.Prog))
	}
	lst := cli.CellsListRW(s, false)
	have := cellRelayPinsOf(lst, c.InstanceID)
	var next []string
	if add {
		for _, p := range have {
			if p == peer {
				s.Println(cli.Format(cli.MeshTextPinAdded, "cell", c.Name, "peer", peer, "pins", formatPinList(have)))
				return 0, nil
			}
		}
		if peer == c.Name {
			return 0, cli.Exit(fmt.Sprintf(cli.PinSelfText, cli.Prog, peer))
		}
		if len(have) >= cellRelayPinsDefaultMax {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(
				cli.MeshTextPinFullUnknown,
				"cell", c.Name,
				"n", fmt.Sprint(len(have)),
				"cap", fmt.Sprint(cellRelayPinsDefaultMax*2),
				"peer", peer,
				"prog", cli.Prog,
			))
		}
		next = append(append([]string(nil), have...), peer)
	} else {
		found := false
		for _, p := range have {
			if p == peer {
				found = true
				continue
			}
			next = append(next, p)
		}
		if !found {
			s.Println(cli.Format(cli.MeshTextPinNot, "cell", c.Name, "peer", peer, "pins", formatPinList(have)))
			return 0, nil
		}
	}
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		l.RelayPins = setRelayPinsObj(l.RelayPins, c.InstanceID, next)
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	tmpl := cli.MeshTextPinRemoved
	if add {
		tmpl = cli.MeshTextPinAdded
	}
	s.Println(cli.Format(tmpl, "cell", c.Name, "peer", peer, "pins", formatPinList(next)))
	return 0, nil
}

// MeshCellLocalLogin is `mesh cell local-login <name> on|off [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_local_login).
func MeshCellLocalLogin(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh cell local-login"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state"},
	}, argv)
	if err != nil {
		return 0, err
	}
	state := *a.P("state")
	if state != "on" && state != "off" {
		return 0, usageChoiceError(prog, "state", state, []string{"on", "off"})
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	on := state == "on"
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].LocalLogin = on
				l.Cells[i].LocalLoginOff = !on
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	tmpl := cli.MeshTextCellLocalOff
	if on {
		tmpl = cli.MeshTextCellLocalOn
	}
	s.Println(cli.Format(tmpl, "name", c.Name, "where", cellWhere(c), "brand", cli.BrandSlug, "prog", cli.Prog))
	return 0, nil
}

func readConfigObj() cli.Obj {
	raw, err := cli.ReadSmall(cli.ConfigPath())
	if err != nil {
		return nil
	}
	v, err := loadsPy([]byte(raw))
	if err != nil {
		return nil
	}
	obj, _ := v.(cli.Obj)
	return obj
}

func configAutoAllowHost() string {
	cfg := readConfigObj()
	if ipc, ok := get(cfg, "ipc").(cli.Obj); ok {
		if v, ok := get(ipc, "auto_allow_messages").(bool); ok {
			if v {
				return "on"
			}
			return "off"
		}
	}
	return cli.MeshTextCellAutoAllowHostDefault
}

func expandUserPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || (cli.Win() && strings.HasPrefix(p, `~\`)) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// readConfigSelfGuardRaw matches Python's _read_config_self_guard_raw: reads ipc.self_guard bool from path.
// Returns (on, bad); bad=true means unreadable/malformed or wrong-typed ipc/self_guard (fail-closed -> on).
func readConfigSelfGuardRaw(path string) (on, bad bool) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return false, false
		}
		return false, true
	}
	raw, err := cli.ReadSmall(path)
	if err != nil {
		return false, true
	}
	raw = strings.TrimPrefix(raw, "\ufeff")
	v, err := loadsPy([]byte(raw))
	if err != nil {
		return false, true
	}
	cfg, ok := v.(cli.Obj)
	if !ok {
		return false, true
	}
	ipcRaw := get(cfg, "ipc")
	if ipcRaw == nil {
		return false, false
	}
	ipc, ok := ipcRaw.(cli.Obj)
	if !ok {
		return false, true
	}
	sgRaw := get(ipc, "self_guard")
	if sgRaw == nil {
		return false, false
	}
	b, ok := sgRaw.(bool)
	if !ok {
		return false, true
	}
	return b, false
}

func configSelfGuardOn() bool {
	on, bad := readConfigSelfGuardRaw(cli.ConfigPath())
	return bad || on
}

// sessionOwnCellIID matches Python's _session_own_cell_iid: resolves this session's own cell instance_id.
func sessionOwnCellIID() string {
	doc, _ := snapshot()
	if doc == nil {
		return ""
	}
	var launchMid string
	if lObj, ok := get(doc, "launch").(cli.Obj); ok {
		launchMid = cli.GetStr(lObj, "mesh_id")
	}
	var meshes []cli.Obj
	if raw, ok := get(doc, "meshes").([]any); ok {
		for _, x := range raw {
			if m, ok := x.(cli.Obj); ok {
				meshes = append(meshes, m)
			}
		}
	}
	if launchMid != "" {
		for _, m := range meshes {
			if cli.GetStr(m, "mesh_id") == launchMid {
				if iid := cli.GetStr(m, "instance_id"); iid != "" {
					return iid
				}
			}
		}
	} else if len(meshes) == 1 {
		if iid := cli.GetStr(meshes[0], "instance_id"); iid != "" {
			return iid
		}
	}
	return ""
}

// selfGuardInSessionOn matches Python's _self_guard_in_session_on: inside a session, ANY source saying on wins;
// unreadable config or cells.json counts as on.
func selfGuardInSessionOn(cfgPath string) bool {
	if os.Getenv("A4SX_SELF_GUARD") == "1" {
		return true
	}
	var paths []string
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		p = expandUserPath(p)
		for _, seen := range paths {
			if seen == p {
				return
			}
		}
		paths = append(paths, p)
	}
	addPath(cli.ConfigPath())
	addPath(os.Getenv("A4SX_CONFIG"))
	addPath(cfgPath)
	for _, cp := range paths {
		if on, bad := readConfigSelfGuardRaw(cp); bad || on {
			return true
		}
	}
	if _, broken := cli.ReadCellsListRaw(); broken {
		return true
	}
	ownIID := sessionOwnCellIID()
	lst := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false)
	for _, c := range lst.Cells {
		if !c.SelfGuard {
			continue
		}
		if ownIID == "" || c.InstanceID == ownIID {
			return true
		}
	}
	return false
}

// MeshCellAutoAllow is `mesh cell auto-allow <name> [on|off|unset] [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_auto_allow).
func MeshCellAutoAllow(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh cell auto-allow"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state?"},
	}, argv)
	if err != nil {
		return 0, err
	}
	statePtr := a.P("state")
	if statePtr != nil && *statePtr != "on" && *statePtr != "off" && *statePtr != "unset" {
		return 0, usageChoiceError(prog, "state", *statePtr, []string{"on", "off", "unset"})
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	where := cellWhere(c)
	if statePtr == nil {
		if c.AutoAllowIPC {
			s.Println(cli.Format(cli.MeshTextCellAutoAllowShow, "name", c.Name, "where", where, "prog", cli.Prog, "state", "on"))
		} else if c.AutoAllowIPCOff {
			s.Println(cli.Format(cli.MeshTextCellAutoAllowShow, "name", c.Name, "where", where, "prog", cli.Prog, "state", "off"))
		} else {
			s.Println(cli.Format(cli.MeshTextCellAutoAllowShowUnset, "name", c.Name, "where", where, "prog", cli.Prog, "host", configAutoAllowHost()))
		}
		return 0, nil
	}
	state := *statePtr
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].AutoAllowIPC = state == "on"
				l.Cells[i].AutoAllowIPCOff = state == "off"
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	tmpl := cli.MeshTextCellAutoAllowUnset
	if state == "on" {
		tmpl = cli.MeshTextCellAutoAllowOn
	} else if state == "off" {
		tmpl = cli.MeshTextCellAutoAllowOff
	}
	s.Println(cli.Format(tmpl, "name", c.Name, "where", where, "prog", cli.Prog))
	return 0, nil
}

// MeshCellSelfGuard is `mesh cell self-guard <name> [on|off|unset] [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_self_guard).
func MeshCellSelfGuard(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh cell self-guard"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state?"},
	}, argv)
	if err != nil {
		return 0, err
	}
	statePtr := a.P("state")
	if statePtr != nil && *statePtr != "on" && *statePtr != "off" && *statePtr != "unset" {
		return 0, usageChoiceError(prog, "state", *statePtr, []string{"on", "off", "unset"})
	}
	if os.Getenv(sessionEnv) == "1" && statePtr != nil && *statePtr != "on" && selfGuardInSessionOn("") {
		return 0, cli.Exit(fmt.Sprintf(cli.SelfGuardRefusedInSessionText, cli.Prog))
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	if statePtr == nil {
		if c.SelfGuard {
			s.Println(fmt.Sprintf(cli.SelfGuardShowStateText, c.Name, "on"))
		} else if c.SelfGuardOff {
			s.Println(fmt.Sprintf(cli.SelfGuardShowStateText, c.Name, "off"))
		} else {
			host := "off"
			if configSelfGuardOn() {
				host = "on"
			}
			s.Println(fmt.Sprintf(cli.SelfGuardShowConfigText, c.Name, host))
		}
		return 0, nil
	}
	state := *statePtr
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].SelfGuard = state == "on"
				l.Cells[i].SelfGuardOff = state == "off"
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	s.Println(fmt.Sprintf(cli.SelfGuardSetText, c.Name, state))
	return 0, nil
}

// MeshCellFollow is `mesh cell follow <name> on|off [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_follow).
func MeshCellFollow(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh cell follow"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state"},
	}, argv)
	if err != nil {
		return 0, err
	}
	state := *a.P("state")
	if state != "on" && state != "off" {
		return 0, usageChoiceError(prog, "state", state, []string{"on", "off"})
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	on := state == "on"
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].Follow = on
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	tmpl := cli.MeshTextCellFollowOff
	if on {
		tmpl = cli.MeshTextCellFollowOn
	}
	s.Println(cli.Format(tmpl, "name", c.Name, "where", cellWhere(c), "prog", cli.Prog))
	return 0, nil
}

// AutoWakeSetupConsentText is the one-time setup notice shown when waking is turned on.
// Replace {program} via AutoWakeSetupConsent(program).
const AutoWakeSetupConsentText = "New messages from other cells can start work in this chat by themselves. That uses your {program} plan or credit. You can turn this off at any time in the cell's settings."

// AutoWakeSetupConsent formats the verbatim one-time consent notice for the given program label.
func AutoWakeSetupConsent(program string) string {
	p := strings.TrimSpace(program)
	if p == "" {
		p = "AI"
	}
	return strings.ReplaceAll(AutoWakeSetupConsentText, "{program}", p)
}

const (
	textCellAutoWakeShow        = "«{name}» ({where}): waking is {state}."
	textCellAutoWakeShowUnset   = "«{name}» ({where}): waking isn't set for this cell; the program's default counts."
	textCellAutoWakeShowBroken  = "«{name}» ({where}): waking is off, because the settings file couldn't be read."
	textCellAutoWakeOn          = "«{name}» ({where}): new messages now start work in this chat by themselves."
	textCellAutoWakeOff         = "«{name}» ({where}): new messages now wait until you ask for them."
	textCellAutoWakeUnset       = "«{name}» ({where}): this cell has no setting of its own any more; the program's default counts."
	textCellSlowDownShow        = "«{name}» ({where}): slow down endless replies is {state}."
	textCellSlowDownShowDefault = "«{name}» ({where}): slow down endless replies is on (default)."
	textCellSlowDownOn          = "«{name}» ({where}): slow down endless replies is now on."
	textCellSlowDownOff         = "«{name}» ({where}): slow down endless replies is now off."
	textCellSlowDownUnset       = "«{name}» ({where}): slow down endless replies is back to default (on)."
)

// CellWake is `cell wake <name> [on|off|unset] [--mesh MESH_ID|standalone]`.
func CellWake(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " cell wake"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state?"},
	}, argv)
	if err != nil {
		return 0, err
	}
	statePtr := a.P("state")
	if statePtr != nil && *statePtr != "on" && *statePtr != "off" && *statePtr != "unset" {
		return 0, usageChoiceError(prog, "state", *statePtr, []string{"on", "off", "unset"})
	}
	var c cli.Cell
	if statePtr == nil {
		// Read-only show: never rewrite or mask a corrupt/non-private cells.json before ReadCellAutoWakePolicy.
		c, err = pickFrom(cli.CellsListRW(s, false).Cells, *a.P("name"), a.Val("--mesh"))
	} else {
		c, err = pick(s, *a.P("name"), a.Val("--mesh"))
	}
	if err != nil {
		return 0, err
	}
	where := cellWhere(c)
	if statePtr == nil {
		pol, polErr := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), c.InstanceID)
		if polErr != nil {
			s.Println(cli.Format(textCellAutoWakeShowBroken, "name", c.Name, "where", where))
			return 0, nil
		}
		if pol.State == "on" || pol.State == "off" {
			s.Println(cli.Format(textCellAutoWakeShow, "name", c.Name, "where", where, "state", pol.State))
		} else {
			s.Println(cli.Format(textCellAutoWakeShowUnset, "name", c.Name, "where", where))
		}
		return 0, nil
	}
	state := *statePtr
	if state == "on" && programLabelForCell(c.InstanceID) == "Cursor" {
		s.Println(cli.Format(textCellAutoWakeOff, "name", c.Name, "where", where))
		return 0, nil
	}
	wasOn := c.AutoWake && !c.AutoWakeOff
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].AutoWake = state == "on"
				l.Cells[i].AutoWakeOff = state == "off"
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	switch state {
	case "on":
		s.Println(cli.Format(textCellAutoWakeOn, "name", c.Name, "where", where))
		if !wasOn {
			progLabel := programLabelForCell(c.InstanceID)
			s.Println(AutoWakeSetupConsent(progLabel))
			if progLabel == "OpenCode" {
				s.Println(cli.OpenCodeAutoWakeWarningText)
			}
		}
	case "off":
		s.Println(cli.Format(textCellAutoWakeOff, "name", c.Name, "where", where))
	default:
		s.Println(cli.Format(textCellAutoWakeUnset, "name", c.Name, "where", where))
	}
	return 0, nil
}

// CellSlowDownReplies is `cell slow-down-replies <name> [on|off|unset] [--mesh MESH_ID|standalone]`.
// ON is the default per cell; only opting out writes to `slow_down_replies_off` in cells.json.
func CellSlowDownReplies(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " cell slow-down-replies"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Vals: []string{"--mesh"},
		Pos:  []string{"name", "state?"},
	}, argv)
	if err != nil {
		return 0, err
	}
	statePtr := a.P("state")
	if statePtr != nil && *statePtr != "on" && *statePtr != "off" && *statePtr != "unset" {
		return 0, usageChoiceError(prog, "state", *statePtr, []string{"on", "off", "unset"})
	}
	if statePtr == nil {
		c, err := pickFrom(cli.CellsListRW(s, false).Cells, *a.P("name"), a.Val("--mesh"))
		if err != nil {
			return 0, err
		}
		where := cellWhere(c)
		pol, polErr := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), c.InstanceID)
		if polErr != nil || pol.SlowDownReplies {
			s.Println(cli.Format(textCellSlowDownShowDefault, "name", c.Name, "where", where))
		} else {
			s.Println(cli.Format(textCellSlowDownShow, "name", c.Name, "where", where, "state", "off"))
		}
		return 0, nil
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	where := cellWhere(c)
	state := *statePtr
	if _, err := cli.CellsListSet(s, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID == c.InstanceID {
				l.Cells[i].SlowDownRepliesOff = state == "off"
			}
		}
	}); err != nil {
		return 0, cli.Exit(fmt.Sprintf(cli.PinWriteFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	switch state {
	case "on":
		s.Println(cli.Format(textCellSlowDownOn, "name", c.Name, "where", where))
	case "off":
		s.Println(cli.Format(textCellSlowDownOff, "name", c.Name, "where", where))
	default:
		s.Println(cli.Format(textCellSlowDownUnset, "name", c.Name, "where", where))
	}
	return 0, nil
}

func programLabelForCell(iid string) string {
	// Best-effort lookup from attach bindings.json; falls back to generic "AI".
	raw, err := cli.ReadSmall(filepath.Join(cli.StateA4sx(), "attach", "bindings.json"))
	if err != nil {
		return "AI"
	}
	v, err := loadsPy([]byte(raw))
	if err != nil {
		return "AI"
	}
	obj, _ := v.(cli.Obj)
	sess, _ := get(obj, "sessions").(cli.Obj)
	for _, kv := range sess {
		ent, _ := kv.V.(cli.Obj)
		if cli.GetStr(ent, "instance_id") != iid {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(cli.GetStr(ent, "harness"))) {
		case cli.OpenCodeHarness, "open-code":
			return "OpenCode"
		case cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness:
			return "Codex"
		case cli.GrokHarness, cli.GrokBuildHarness:
			return "Grok"
		case cli.CursorHarness:
			return "Cursor"
		}
	}
	return "AI"
}
