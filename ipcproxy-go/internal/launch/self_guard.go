package launch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	SelfGuardEnv        = "A4SX_SELF_GUARD"
	selfGuardNoticeFile = "self-guard-notice.json"
)

// SelfGuardDecision holds the resolved self_guard state for a cell launch.
// Any cell on this computer with self_guard=on (or an unreadable config/cells file)
// keeps shared config.json and profiles.json denied for every cell started after that.
type SelfGuardDecision struct {
	On            bool
	AnyCellOn     bool
	CfgUnreadable bool
	Source        string // "unreadable", "cell", "config", "default"
}

// CfgFilesFree reports whether config.json and profiles.json are writable in this launch.
func (d SelfGuardDecision) CfgFilesFree() bool { return !d.On && !d.AnyCellOn }

// ResolveSelfGuard resolves effective self_guard for cell given host config and the cell list.
func ResolveSelfGuard(cell cli.Cell, cfg map[string]any, cfgUnreadable bool, cells cli.CellList) SelfGuardDecision {
	cfgOn := false
	if !cfgUnreadable && cfg != nil {
		if ipcMap, ok := cfg["ipc"].(map[string]any); ok {
			if b, ok := ipcMap["self_guard"].(bool); ok && b {
				cfgOn = true
			}
		}
	}
	anyCellOn := cfgUnreadable || cells.Broken || cfgOn
	for _, c := range cells.Cells {
		if c.SelfGuard {
			anyCellOn = true
			break
		}
	}
	switch {
	case cfgUnreadable:
		return SelfGuardDecision{On: true, AnyCellOn: true, CfgUnreadable: true, Source: "unreadable"}
	case cell.SelfGuard:
		return SelfGuardDecision{On: true, AnyCellOn: true, Source: "cell"}
	case cell.SelfGuardOff:
		return SelfGuardDecision{On: false, AnyCellOn: anyCellOn, Source: "cell"}
	case cfgOn:
		return SelfGuardDecision{On: true, AnyCellOn: true, Source: "config"}
	default:
		return SelfGuardDecision{On: false, AnyCellOn: anyCellOn, Source: "default"}
	}
}

type selfGuardNoticeState struct {
	V int `json:"v"`
}

func selfGuardNoticeSeen() bool {
	p := filepath.Join(cli.StateA4sx(), selfGuardNoticeFile)
	raw, err := cli.ReadRegularNoFollow(p, 1<<20)
	if err != nil {
		return false
	}
	var st selfGuardNoticeState
	if json.Unmarshal([]byte(raw), &st) != nil {
		return false
	}
	return st.V == 1
}

func markSelfGuardNoticeSeen() {
	dir := cli.StateA4sx()
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		return
	}
	raw, err := json.Marshal(selfGuardNoticeState{V: 1})
	if err != nil {
		return
	}
	_ = cli.WritePrivate(filepath.Join(dir, selfGuardNoticeFile), raw)
}

// SelfGuardNoticeText formats the once-per-computer notice
// or the unreadable-config warning when d.CfgUnreadable is true.
func SelfGuardNoticeText(cellName, cwd string, d SelfGuardDecision) string {
	if d.CfgUnreadable {
		return TextSelfGuardUnreadable
	}
	if d.On {
		return ""
	}
	folder := cli.Tilde(cwd)
	if folder == "" {
		folder = "."
	}
	return fmt.Sprintf(TextSelfGuardNoticeOnce, folder, cli.Prog, cli.Prog, cellName)
}

// isTTY reports whether w is backed by an interactive terminal. Overridden in unit tests.
var isTTY = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	return fileIsTTY(f)
}

// SaySelfGuard emits the unreadable-config notice or the once-per-computer self_guard=off notice.
// When self_guard is off, the notice is only printed on an interactive terminal (TTY) so non-TTY
// starts do not silently consume self-guard-notice.json before a human ever sees it.
func SaySelfGuard(w io.Writer, cell cli.Cell, cwd string, d SelfGuardDecision) {
	if w == nil {
		return
	}
	if d.CfgUnreadable {
		fmt.Fprintf(w, "%s: %s\n", cli.Prog, SelfGuardNoticeText(cell.Name, cwd, d))
		return
	}
	if d.On || !isTTY(w) || selfGuardNoticeSeen() {
		return
	}
	fmt.Fprintf(w, "%s: %s\n", cli.Prog, SelfGuardNoticeText(cell.Name, cwd, d))
	markSelfGuardNoticeSeen()
}
