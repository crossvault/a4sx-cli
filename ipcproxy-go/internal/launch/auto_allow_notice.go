package launch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// autoAllowState holds the resolved inbound auto-allow decision and the permission mode for notice output.
type autoAllowState struct {
	Active  bool   // whether crossSessionInbound is accepted without asking
	Default bool   // true when active via the bypass-class mesh default (not explicit flag/cell/config)
	Source  string // explicit opt-in source when active explicitly
	Mode    string // effective Claude Code permission mode (from startModeWhy)
}

// meshLabelForNotice returns the mesh name (else mesh ID, else "MESH") sanitized for CLI notice text.
func meshLabelForNotice(meshName, meshID string) string {
	if v := strings.TrimSpace(cli.Clean(meshName, 64)); v != "" {
		return v
	}
	if v := strings.TrimSpace(cli.Clean(meshID, 64)); v != "" {
		return v
	}
	return "MESH"
}

// DefaultAcceptNotice formats the approved Claude Code unattended-action warning for a cell that runs with
// permission prompts skipped (mirroring cli/amdx.py _ipc_default_accept_notice).
func DefaultAcceptNotice(cellName, meshName, meshID string) string {
	mesh := meshLabelForNotice(meshName, meshID)
	name := strings.TrimSpace(cli.Clean(cellName, 64))
	if name == "" {
		return cli.Format(TextAutoAllowDefaultNoCell, "prog", cli.Prog, "mesh", mesh)
	}
	return cli.Format(TextAutoAllowDefault, "prog", cli.Prog, "mesh", mesh, "cell", name)
}

func effectiveModeFlag(opts *Options) string {
	if opts == nil {
		return ""
	}
	cp := *opts
	modes, _ := cutPassthrough(&cp)
	if len(modes) == 0 {
		return ""
	}
	return modes[len(modes)-1]
}

func cfgAutoAllowMessages(cfg map[string]any) (val bool, set bool) {
	ipc, _ := cfg["ipc"].(map[string]any)
	if ipc == nil {
		return false, false
	}
	b, ok := ipc["auto_allow_messages"].(bool)
	return b, ok
}

// resolveAutoAllow computes whether peer messages are delivered without asking and why,
// matching cli/amdx.py (_ipc_auto_allow_choice / _ipc_auto_allow_default).
func resolveAutoAllow(opts *Options, cell *cli.Cell, cfg map[string]any, isMesh bool, cwd, overlay string) autoAllowState {
	mode, _ := startModeWhy(effectiveModeFlag(opts), cwd, overlay)
	if opts != nil && opts.AgreedUnnamed && mode == ModeUnnamed {
		mode = "default"
	}
	st := autoAllowState{Mode: mode}
	if opts != nil && opts.NoAutoAllowIPC {
		return st
	}
	if opts != nil && opts.AutoAllowIPC {
		st.Active = true
		st.Source = "--auto-allow-ipc-messages"
		return st
	}
	if cell != nil && cell.AutoAllowIPC {
		st.Active = true
		st.Source = cli.Format(TextAutoAllowSrcCell, "prog", cli.Prog, "name", cli.Clean(cell.Name, 64))
		return st
	}
	if cell != nil && cell.AutoAllowIPCOff {
		return st
	}
	if v, ok := cfgAutoAllowMessages(cfg); ok {
		if v {
			st.Active = true
			st.Source = "config ipc.auto_allow_messages"
		}
		return st
	}
	if isMesh && mode == "bypassPermissions" && !inboundHeld(cwd, overlay) {
		st.Active = true
		st.Default = true
	}
	return st
}

// inboundHeld reports whether the person, the repository or the organization wants to be asked about messages of other
// sessions, or whether that can't be told (cli/amdx.py _mesh_inbound_scan). The default yields to it, because our settings
// would outrank the person's; only a flag, the cell's own setting or the host's doesn't.
func inboundHeld(cwd, overlay string) bool {
	managed, err := managedSettings()
	_, known := rootLocalSettings(cwd)
	return err != nil || !known || policyUnread(overlay, "crosssessioninbound") ||
		slices.ContainsFunc(append(ownSettings(cwd), managed...), holdsInbound)
}

// holdsInbound: a file that is there and can't be read, or says something other than "accept", counts.
func holdsInbound(path string) bool {
	const most = 1 << 20
	fi, err := os.Stat(path)
	if err != nil {
		return !notThere(err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > most { // a pipe would never answer
		return true
	}
	raw, err := cli.ReadRegularText(filepath.Clean(path), most+1)
	var layer map[string]json.RawMessage
	if err != nil || len(raw) > most || json.Unmarshal([]byte(strings.TrimPrefix(raw, "\ufeff")), &layer) != nil || layer == nil {
		return true
	}
	says, there := layer["crossSessionInbound"]
	return there && string(says) != `"accept"`
}

// sayAutoAllowNotice writes the exact approved Python-parity auto-allow / unattended-action warning to errW
// at most once per (warning_id, mesh, setting) on interactive terminals via the shared shown-warnings.json marker.
func sayAutoAllowNotice(errW io.Writer, st autoAllowState, isMesh bool, cell *cli.Cell, cwd string, cfg map[string]any) {
	if errW == nil || !st.Active {
		return
	}
	var name, meshName, meshID string
	if cell != nil {
		name, meshName, meshID = cell.Name, cell.MeshName, cell.MeshID
	}
	meshKey := WarningMeshKey(meshID, meshName)
	var line string
	if st.Default && st.Source == "" {
		line = fmt.Sprintf("%s: %s", cli.Prog, DefaultAcceptNotice(name, meshName, meshID))
	} else {
		allowed := cli.Format(TextAutoAllowAllowedFlows, "prog", cli.Prog)
		if isMesh {
			allowed = TextAutoAllowAllowedMesh
		}
		tmpl := TextAutoAllowOn
		switch {
		case WorksUnasked(st.Mode):
			tmpl = TextAutoAllowBypass
		case st.Mode == ModeUnnamed || st.Mode == ModeUnknown || st.Mode == "":
			tmpl = TextAutoAllowCantTell
		}
		line = fmt.Sprintf("%s: %s", cli.Prog, cli.Format(tmpl, "src", st.Source, "allowed", allowed))
	}
	aaKey := ShownWarningKey("cc_auto_allow", meshKey, AutoAllowWarningSettingKey(st))
	EmitWarningOnce(errW, aaKey, line)
	if WritesAsked(true, cfg) {
		waLine := fmt.Sprintf("%s: %s", cli.Prog, cli.Format(TextWritesAsked, "cwd", cli.Tilde(cwd), "prog", cli.Prog))
		waKey := ShownWarningKey("cc_writes_asked", meshKey, "writes_outside_cwd_ask")
		EmitWarningOnce(errW, waKey, waLine)
	}
}
