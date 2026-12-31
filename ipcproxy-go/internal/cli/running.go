package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var meshNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)

// CellAttachHarness is amdx's CELL_ATTACH_HARNESS: the --harness-kind of an attached Claude Code session's proxy.
const CellAttachHarness = "claude-attach"

// AgyAttachHarness is the --harness-kind of an attached Antigravity session's proxy (§41.J).
const AgyAttachHarness = "agy-attach"

// MCPAttachHarness is the --harness-kind of an attached pull-capable MCP host proxy (§41.K).
const MCPAttachHarness = "mcp-attach"

// ClaudeDesktopHarness is the user-facing harness name for Claude Desktop (§41.K).
const ClaudeDesktopHarness = "claude-desktop"

// CodexCLIHarness is the user-facing harness name for Codex CLI (§38.4 / §41.I.3).
const CodexCLIHarness = "codex-cli"

// CodexDesktopHarness is the user-facing harness name for Codex Desktop (§38.4 / §41.I.3).
const CodexDesktopHarness = "codex-desktop"

// GrokBuildHarness is the user-facing harness name for Grok Build (§38.4 / §41.I.3).
const GrokBuildHarness = "grok-build"

// CursorHarness is the user-facing harness name for Cursor (§38.4 / §41.I.3).
const CursorHarness = "cursor"

// ChatGPTHarness is the user-facing harness name for ChatGPT Desktop / MCP.
const ChatGPTHarness = "chatgpt"

// CodexHarness is the user-facing harness name for Codex (CLI / Desktop).
const CodexHarness = "codex"

// OpenCodeHarness is the user-facing harness name for OpenCode.
const OpenCodeHarness = "opencode"

// GrokHarness is the user-facing harness name for Grok (CLI / Desktop / Build).
const GrokHarness = "grok"

// ConfigPath is amdx's _config_path(): A4SX_CONFIG, else CFG_DIR/config.json.
func ConfigPath() string {
	if p := strings.TrimSpace(os.Getenv(EnvPrefix + "CONFIG")); p != "" {
		return expandUser(p)
	}
	return filepath.Join(CfgDir(), "config.json")
}

func expandUser(p string) string {
	if p == "~" {
		return Home()
	}
	if strings.HasPrefix(p, "~/") || (Win() && strings.HasPrefix(p, `~\`)) {
		return filepath.Join(Home(), p[2:])
	}
	return p
}

// Island is amdx's _mesh_island(create=False): config.json's ipc.island, else CFG_DIR/mesh/default-island; "" when
// there is none yet. An invalid one is the refusal.
func Island() (string, error) {
	isl := ""
	if raw, err := ReadSmall(ConfigPath()); err == nil {
		if v, err := LoadsOrdered([]byte(raw)); err == nil {
			ipc, _ := Get(v, "ipc")
			isl = GetStr(ipc, "island")
		}
	}
	if isl == "" {
		d := filepath.Join(CfgDir(), "mesh")
		if !PrivateDirOK(d) { // _mesh_secure_tree(create=False): a mesh dir that isn't ours and 0700 isn't read
			return "", nil
		}
		raw, err := ReadSmall(filepath.Join(d, "default-island"))
		if err != nil {
			return "", nil
		}
		isl = strings.TrimSpace(raw)
	}
	if !meshNameRE.MatchString(isl) {
		return "", Exit(fmt.Sprintf(InvalidIslandText, Prog, PyRepr(Clean(isl, 64))))
	}
	return isl, nil
}

func PyRepr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`) // repr doubles a backslash
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// RunningCell is one row of amdx's _mesh_running_cells.
type RunningCell struct {
	InstanceID, Name string // Name "": None
	ProxyPid         int
	ProxyStart       string
	LauncherPid      int // 0: None
	LauncherStart    string
	HarnessPid       int // 0: None
	StateDir         string
	Attached         bool
	HarnessKind      string
	HarnessDisplay   string
	Why              string
	Orphan           bool // our a4sx of a launch that is gone (macOS): only the proxy is left to stop
}

// RunningCells is amdx's _mesh_running_cells: one row per live ipc-proxy in the island's registry that was started
// for a cell (--mesh-cell in its argv).
func RunningCells() []RunningCell {
	isl, err := Island()
	if err != nil || isl == "" {
		return nil
	}
	d, _ := pf.DefaultRegistry(isl)
	fi, err := os.Lstat(d)
	if err != nil || !fi.IsDir() || !ownedPrivate(d, fi, 0o077) {
		return nil
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) > 256 {
		names = names[:256]
	}
	var out []RunningCell
	for _, n := range names {
		raw, err := ReadSmall(filepath.Join(d, n))
		if err != nil {
			continue
		}
		v, err := LoadsOrdered([]byte(raw))
		if err != nil {
			continue
		}
		pv, _ := Get(v, "pid")
		pid, ok := intOf(pv)
		if !ok {
			continue
		}
		proxy := Proc(pid)
		ps, _ := Get(v, "proc_start")
		if proxy == nil || proxy.Start != pyStrOf(ps) {
			continue
		}
		iid, _ := ArgvFlagValue(proxy.Argv, "--mesh-cell")
		if !MeshInsIDRE.MatchString(iid) {
			continue
		}
		row := classifyRunningCell(iid, GetStr(v, "name"), pid, proxy)
		out = append(out, row)
	}
	return out
}

// orphansGoToInit: on macOS the parent is launchd (1) only once the launch is gone. Elsewhere 1 can be the launch itself (a
// container). A variable only for the tests.
var orphansGoToInit = runtime.GOOS == "darwin"

func classifyRunningCell(iid, name string, pid int, proxy *ProcFacts) RunningCell {
	row := RunningCell{InstanceID: iid, Name: name, ProxyPid: pid, ProxyStart: proxy.Start}
	if st, ok := ArgvFlagValue(proxy.Argv, "--state"); ok && st != "" {
		row.StateDir = st
	}
	if hp, ok := ArgvFlagValue(proxy.Argv, "--harness-pid"); ok && isDigits(hp) {
		row.HarnessPid, _ = strconv.Atoi(hp)
	}
	if hk, _ := ArgvFlagValue(proxy.Argv, "--harness-kind"); hk != "" {
		row.HarnessKind = hk
	}
	if hd, _ := ArgvFlagValue(proxy.Argv, "--harness"); hd != "" {
		row.HarnessDisplay = hd
	}
	if row.HarnessKind == CellAttachHarness {
		if proxy.Mine {
			row.Attached = true
		} else {
			row.Why = RunWhyOtherUserText
		}
		return row
	}
	if row.HarnessKind == AgyAttachHarness {
		if !proxy.Mine {
			row.Why = RunWhyOtherUserText
		}
		return row
	}
	switch row.HarnessKind {
	case MCPAttachHarness, "mcp_attach", ClaudeDesktopHarness, ChatGPTHarness, CodexHarness, CodexCLIHarness, CodexDesktopHarness, OpenCodeHarness, GrokHarness, GrokBuildHarness, CursorHarness:
		if proxy.Mine {
			row.Attached = true
		} else {
			row.Why = RunWhyOtherUserText
		}
		return row
	}
	lp := proxy.PPid
	var launcher *ProcFacts
	if lp > 1 {
		launcher = Proc(lp)
	}
	switch {
	case launcher == nil:
		row.Why = RunWhyParentUnreadableText
		row.Orphan = orphansGoToInit && lp == 1 && proxy.Mine && row.HarnessPid > 0
	case !launcher.Mine || !proxy.Mine:
		row.Why = RunWhyOtherUserText
	case !ArgvIsCellLaunch(launcher.Argv):
		row.Why = fmt.Sprintf(RunWhyNotLaunchText, strconv.Itoa(lp), Prog)
	case !StartedAfter(proxy.Start, launcher.Start):
		row.Why = fmt.Sprintf(RunWhyReusedText, strconv.Itoa(lp))
	default:
		row.LauncherPid, row.LauncherStart = lp, launcher.Start
	}
	return row
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// intOf is a JSON integer that isn't a bool (isinstance(x, int) and not bool).
func intOf(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	}
	if n, ok := v.(interface{ Int64() (int64, error) }); ok {
		if s, isNum := v.(interface{ String() string }); isNum && strings.ContainsAny(s.String(), ".eE") {
			return 0, false
		}
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

// pyStrOf is str(x) for a JSON scalar ("None" for null).
func pyStrOf(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return DumpsPy(v, -1)
}

var pythonRE = regexp.MustCompile(`^py(?:thon[0-9.]*)?w?(?:\.exe)?$`)
var joinRE = regexp.MustCompile(`(?s)^--jo(?:in?)?(?:=.*)?$`)

// ArgvIsCellLaunch is amdx's _argv_is_cell_launch: argv is an a4sx `launch` of a cell.
func ArgvIsCellLaunch(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	base := func(s string) string {
		return strings.ToLower(filepath.Base(strings.ReplaceAll(s, `\`, "/")))
	}
	isProg := func(s string) bool {
		b := base(s)
		for _, ext := range []string{".py", ".exe", ".cmd", ".bat"} {
			b = strings.TrimSuffix(b, ext)
		}
		return b == Prog || b == "amdx" || b == LegacySlug
	}
	at := -1
	if isProg(argv[0]) {
		at = 0
	} else if pythonRE.MatchString(base(argv[0])) {
		j := 1
		for j < len(argv) && strings.HasPrefix(argv[j], "-") && argv[j] != "-" {
			if argv[j] == "-X" || argv[j] == "-W" {
				j += 2
			} else {
				j++
			}
		}
		if j < len(argv) && isProg(argv[j]) {
			at = j
		}
	}
	if at < 0 {
		return false
	}
	rest := argv[at+1:]
	for i, s := range rest {
		if s == "--" {
			rest = rest[:i]
			break
		}
	}
	li := -1
	for i, s := range rest {
		if s == "launch" {
			li = i
			break
		}
	}
	if li < 0 {
		return false
	}
	for _, s := range rest[li+1:] {
		if s == "--cell" || s == "--new-cell" || strings.HasPrefix(s, "--cell=") || joinRE.MatchString(s) {
			return true
		}
	}
	return false
}

// StartedAfter is amdx's _started_after (not strict): a child's start is not before its parent's. macOS starts
// (`ps -o lstart=`) compare as whole seconds.
func StartedAfter(child, parent string) bool {
	c, ok1 := startSeconds(child)
	p, ok2 := startSeconds(parent)
	return ok1 && ok2 && c >= p
}
