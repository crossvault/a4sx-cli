package launch

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

const (
	AgentHostDir       = "agent-host"
	AgentHostTokenFile = "connection-token"
	CellConsentFile    = "cell-consent.json"
	MeshKeyFile        = "mesh-join.key"
	MeshSessionEnv     = "A4SX_MESH_SESSION"
	SuCopiesDir        = "copies"
	SuLockFile         = "install.lock"
	SuStartEntryFile   = "start-entry.py"
	VSCodeExtStorageID = "crossvaultgmbh.a4sx"
)

var (
	HookCarriers        = []string{"skills", "agents", "commands", "hooks", "plugins"}
	OverlayGuarded      = append([]string{"settings.json", "settings.local.json", SettingsFile, MCPFile, LaunchLineFile, DiagFile, OverlayMarker, ".claude.json", "sessions", "CLAUDE.md", "output-styles", "keybindings.json"}, HookCarriers...)
	vscodeUserDataNames = []string{"Code", "Code - Insiders", "Code - OSS", "VSCodium", "VSCodium - Insiders", "Antigravity", "Cursor", "Windsurf", "Positron"}
	vscodeServerDirs    = []string{".vscode-server", ".vscode-server-insiders", ".vscodium-server", ".antigravity-server", ".cursor-server", ".windsurf-server", ".positron-server"}
	vscodeFlatpak       = [][2]string{{"com.visualstudio.code", "Code"}, {"com.vscodium.codium", "VSCodium"}}
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// PathForms returns deduplicated abspath and realpath forms of p (POSIX /c/... and /C/... on Windows).
func PathForms(p string) (out []string) {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	for _, f := range []string{abs, evalSymlinksBestEffort(p)} {
		if cli.Win() {
			out = appendUnique(out, WinRuleForms(f)...)
		} else {
			out = appendUnique(out, f)
		}
	}
	return out
}

// WinRuleForms converts a Windows path into Claude Code's POSIX matcher forms (/c/... and /C/...).
func WinRuleForms(f string) []string {
	if len(f) >= 2 && f[1] == ':' && ((f[0] >= 'a' && f[0] <= 'z') || (f[0] >= 'A' && f[0] <= 'Z')) {
		rest := strings.ReplaceAll(f[2:], `\`, "/")
		return []string{"/" + strings.ToLower(f[:1]) + rest, "/" + strings.ToUpper(f[:1]) + rest}
	}
	return []string{strings.ReplaceAll(f, `\`, "/")}
}

func VSCodeUserDataRoots() []string {
	home := cli.Home()
	var bases, roots []string
	switch {
	case cli.Win():
		bases = []string{envOr("APPDATA", filepath.Join(home, "AppData", "Roaming"))}
	case runtime.GOOS == "darwin":
		bases = []string{filepath.Join(home, "Library", "Application Support")}
	default:
		if xdg := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdg) {
			bases = append(bases, xdg)
		}
		bases = append(bases, filepath.Join(home, ".config"))
	}
	if ap := os.Getenv("VSCODE_APPDATA"); filepath.IsAbs(ap) {
		bases = append([]string{ap}, bases...)
	}
	for _, b := range bases {
		for _, n := range vscodeUserDataNames {
			roots = append(roots, filepath.Join(b, n))
		}
	}
	if !cli.Win() && runtime.GOOS != "darwin" {
		for _, fp := range vscodeFlatpak {
			roots = append(roots, filepath.Join(home, ".var", "app", fp[0], "config", fp[1]))
		}
	}
	if port := os.Getenv("VSCODE_PORTABLE"); filepath.IsAbs(port) {
		roots = append(roots, filepath.Join(port, "user-data"))
	}
	for _, d := range vscodeServerDirs {
		roots = append(roots, filepath.Join(home, d, "data"))
	}
	if ag := os.Getenv("VSCODE_AGENT_FOLDER"); filepath.IsAbs(ag) {
		roots = append(roots, filepath.Join(ag, "data"))
	}
	return appendUnique(nil, roots...)
}

func VSCodeExtStorageDirs() (out []string) {
	for _, root := range VSCodeUserDataRoots() {
		user := filepath.Join(root, "User")
		out = append(out, filepath.Join(user, "globalStorage", VSCodeExtStorageID), filepath.Join(user, "profiles", "builtin", "agents", "globalStorage", VSCodeExtStorageID))
		for _, n := range sortedDirNames(filepath.Join(user, "profiles")) {
			p := filepath.Join(user, "profiles", n)
			out = append(out, filepath.Join(p, "globalStorage", VSCodeExtStorageID))
			for _, x := range sortedDirNames(p) {
				if fi, err := os.Stat(filepath.Join(p, x, "globalStorage")); err == nil && fi.IsDir() {
					out = append(out, filepath.Join(p, x, "globalStorage", VSCodeExtStorageID))
				}
			}
		}
	}
	return appendUnique(nil, out...)
}

func VSCodeProfilesDirs() (out []string) {
	for _, r := range VSCodeUserDataRoots() {
		out = append(out, filepath.Join(r, "User", "profiles"))
	}
	return out
}

func VSCodeProfileGlobs() (out []string) {
	for _, r := range VSCodeUserDataRoots() {
		out = append(out, filepath.Join(r, "User", "profiles", "*", "globalStorage", VSCodeExtStorageID), filepath.Join(r, "User", "profiles", "*", "*", "globalStorage", VSCodeExtStorageID))
	}
	return out
}

func suRoot() string {
	if cli.Win() {
		return filepath.Join(envOr("LOCALAPPDATA", filepath.Join(cli.Home(), "AppData", "Local")), cli.BrandSlug)
	}
	if data := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(data) {
		return filepath.Join(data, cli.BrandSlug)
	}
	return filepath.Join(cli.Home(), ".local", "share", cli.BrandSlug)
}

func stateTreeOtherDirs(name string, includeBin bool) (dirs []string) {
	st := cli.StateA4sx()
	skipSt := []string{"harness"}
	if !includeBin {
		skipSt = []string{"harness", "bin"}
	}
	type dirSkip struct {
		dir  string
		keep []string
	}
	for _, dk := range []dirSkip{
		{st, skipSt},
		{filepath.Join(st, "harness"), []string{name}},
		{filepath.Join(st, "harness", name), []string{"claude"}},
	} {
		for _, e := range sortedDirNames(dk.dir) {
			if !slices.Contains(dk.keep, e) {
				dirs = appendUnique(dirs, filepath.Join(dk.dir, e))
			}
		}
	}
	known := []string{"agents", "bin", "keys", AgentHostDir, "browser"}
	if !includeBin {
		known = []string{"agents", "keys", AgentHostDir, "browser"}
	}
	for _, k := range known {
		dirs = appendUnique(dirs, filepath.Join(st, k))
	}
	return dirs
}

func GoInstallProtectedPaths(exePath string) (dirs, files []string) {
	home, st := cli.Home(), cli.StateA4sx()
	if cli.Win() {
		dirs = append(dirs, filepath.Join(envOr("LOCALAPPDATA", filepath.Join(home, "AppData", "Local")), "Programs", cli.BrandSlug))
		if binDir := cli.Env("BIN_DIR"); filepath.IsAbs(binDir) {
			for _, n := range []string{"a4sx", "a4sx.exe", "a4sx.cmd", "amdx", "amdx.cmd", "a4sx-ipc-proxy", "a4sx-ipc-proxy.exe"} {
				files = append(files, filepath.Join(binDir, n))
			}
		}
	} else {
		if xdg := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) {
			dirs = append(dirs, filepath.Join(xdg, cli.BrandSlug, "app"))
		}
		dirs = append(dirs, filepath.Join(home, ".local", "share", cli.BrandSlug, "app"))
		binDirs := []string{filepath.Join(home, ".local", "bin"), "/usr/local/bin"}
		if bd := cli.Env("BIN_DIR"); filepath.IsAbs(bd) {
			binDirs = append([]string{bd}, binDirs...)
		}
		for _, bd := range binDirs {
			for _, name := range []string{"a4sx", "amdx", "a4sx-ipc-proxy"} {
				files = append(files, filepath.Join(bd, name))
			}
		}
		files = append(files, "/usr/local/libexec/a4sx/a4sx-ipc-proxy")
	}
	if pbin := cli.Env("IPC_PROXY_BIN"); filepath.IsAbs(pbin) {
		files = append(files, pbin)
	}
	dirs = append(dirs, filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh"), filepath.Join(home, ".gemini", "antigravity", "plugins", "a4sx-mesh"),
		filepath.Join(st, "claude-code-plugin"), filepath.Join(st, "agy-plugin"), filepath.Join(st, "attach"))
	if exePath != "" {
		aliasExe := filepath.Clean(exePath)
		if abs, err := filepath.Abs(aliasExe); err == nil {
			aliasExe = abs
		}
		realExe := realPath(exePath)
		files = append(files, walkExeSymlinkChain(aliasExe)...)
		if realExe != "" {
			files = append(files, realExe)
		}
		aliasDir, realDir := filepath.Dir(aliasExe), filepath.Dir(realExe)
		isInstallDir := func(d string) bool {
			if d == "" || d == filepath.Dir(d) {
				return false
			}
			b := strings.ToLower(filepath.Base(d))
			return b == cli.BrandSlug || b == "app" || b == "native"
		}
		if isInstallDir(aliasDir) || (aliasDir != "" && aliasDir != filepath.Dir(aliasDir) && isInstallDir(realDir) && normCase(realPath(aliasDir)) == normCase(realDir)) {
			dirs = append(dirs, aliasDir)
		}
		if isInstallDir(realDir) {
			dirs = append(dirs, realDir)
		}
	}
	return appendUnique(nil, dirs...), appendUnique(nil, files...)
}

// walkExeSymlinkChain follows file symlinks from aliasExe hop-by-hop (up to 40 steps),
// returning aliasExe and every intermediate symlink target so chained symlinks are all protected.
func walkExeSymlinkChain(aliasExe string) (out []string) {
	cur := aliasExe
	seen := make(map[string]bool, 8)
	for step := 0; step < 40 && cur != ""; step++ {
		out = appendUnique(out, cur)
		key := normCase(cur)
		if seen[key] {
			break
		}
		seen[key] = true
		target, err := os.Readlink(cur)
		if err != nil || target == "" {
			break
		}
		if cli.Win() {
			target = strings.TrimPrefix(strings.TrimPrefix(target, `\??\`), `\\?\`)
		}
		var next string
		if filepath.IsAbs(target) {
			next = filepath.Clean(target)
		} else {
			lexNext := filepath.Clean(filepath.Join(filepath.Dir(cur), target))
			realNext := filepath.Clean(filepath.Join(realPath(filepath.Dir(cur)), target))
			if lexNext != realNext && normCase(realPath(lexNext)) == normCase(realPath(realNext)) {
				out = appendUnique(out, lexNext)
			}
			next = realNext
		}
		if next == "" {
			break
		}
		cur = next
	}
	if cur != "" {
		out = appendUnique(out, cur)
	}
	return out
}

func addGoInstall(dirs, files []string, exePath string, includeGo bool) ([]string, []string) {
	if !includeGo {
		return dirs, files
	}
	gd, gf := GoInstallProtectedPaths(exePath)
	return appendUnique(dirs, gd...), appendUnique(files, gf...)
}

func isSelfGuardFreeCfgFile(name string) bool {
	low := strings.ToLower(name)
	return low == "config.json" || low == "profiles.json"
}

// cfgDirProtectedExceptSettings returns (dirs, files) protecting every entry in CFG_DIR
// except config.json and profiles.json, always including cells.json, session, and apikey even before they exist.
func cfgDirProtectedExceptSettings(cfgDir string) (dirs, files []string) {
	des, _ := os.ReadDir(cfgDir)
	names := make([]string, 0, len(des))
	byName := make(map[string]os.DirEntry, len(des))
	for _, de := range des {
		if isSelfGuardFreeCfgFile(de.Name()) {
			continue
		}
		names = append(names, de.Name())
		byName[de.Name()] = de
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(cfgDir, n)
		if byName[n].IsDir() {
			dirs = append(dirs, p)
		} else {
			files = append(files, p)
		}
	}
	for _, must := range []string{"cells.json", "session", "apikey"} {
		p := filepath.Join(cfgDir, must)
		if !slices.Contains(files, p) && !slices.Contains(dirs, p) {
			files = append(files, p)
		}
	}
	return dirs, files
}

func ProtectedPathsWithGuard(overlay, name, island, configPath, cwd, exePath string, includeGo, selfGuardOn, cfgFilesFree bool) ([]string, []string, error) {
	regDir, err := registryDir(island)
	if err != nil {
		return nil, nil, err
	}
	var dirs, cfgProtectedFiles []string
	if cfgFilesFree && !selfGuardOn {
		cd, cf := cfgDirProtectedExceptSettings(cli.CfgDir())
		dirs = append(append(dirs, cd...), filepath.Dir(regDir))
		cfgProtectedFiles = cf
	} else {
		dirs = []string{cli.CfgDir(), filepath.Dir(regDir)}
	}
	if o := proxy.OtherFlows(island, cli.FlowsFile(island)); o != "" { // the second rules file: its a4sx folder, if it is there
		d := filepath.Dir(filepath.Dir(filepath.Dir(o)))
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			dirs = append(dirs, d)
		}
	}
	dirs = appendUnique(appendUnique(dirs, stateTreeOtherDirs(name, true)...), VSCodeExtStorageDirs()...)
	r, inside := evalSymlinksBestEffort(suRoot()), false
	rPrefix := normCase(r) + string(os.PathSeparator)
	for _, x := range []string{overlay, cwd} {
		inside = inside || (x != "" && strings.HasPrefix(normCase(evalSymlinksBestEffort(x))+string(os.PathSeparator), rPrefix))
	}
	var extraFiles []string
	if !inside {
		dirs = append(dirs, r)
	} else {
		dirs, extraFiles = append(dirs, filepath.Join(r, SuCopiesDir)), []string{filepath.Join(r, SuLockFile), filepath.Join(r, SuStartEntryFile)}
	}
	user, bases := UserClaudeDir(), []string{UserClaudeDir(), overlay}
	if cwd != "" && selfGuardOn {
		bases = append(bases, filepath.Join(cwd, ".claude"))
	}
	for _, base := range bases {
		for _, sub := range HookCarriers {
			dirs = append(dirs, filepath.Join(base, sub))
		}
	}
	cfgFile := configPath
	if cfgFile == "" {
		cfgFile = filepath.Join(cli.CfgDir(), "config.json")
	}
	var files []string
	if !(cfgFilesFree && !selfGuardOn) {
		files = append(files, cfgFile)
	} else {
		files = append(files, cfgProtectedFiles...)
	}
	files = append(files, filepath.Join(overlay, SettingsFile), filepath.Join(overlay, LaunchLineFile), filepath.Join(overlay, OverlayMarker), filepath.Join(overlay, "settings.json"), filepath.Join(user, "settings.json"))
	if cwd != "" && selfGuardOn {
		files = append(files, filepath.Join(cwd, ".claude", "settings.json"), filepath.Join(cwd, ".claude", "settings.local.json"))
	}
	if c := filepath.Join(cli.StateA4sx(), CellConsentFile); !slices.Contains(dirs, c) {
		files = append(files, c)
	}
	files = append(append(files, filepath.Join(cli.StateA4sx(), AgentHostDir, AgentHostTokenFile)), extraFiles...)
	d, f := addGoInstall(dirs, files, exePath, includeGo)
	return d, f, nil
}

// vscodeSettingsPaths returns every VS Code user settings.json path `agent-host setup-vscode` can write (#2216).
func vscodeSettingsPaths() []string {
	home, _ := os.UserHomeDir()
	var base string
	switch runtime.GOOS {
	case "windows":
		if x := os.Getenv("APPDATA"); filepath.IsAbs(x) {
			base = x
		} else {
			base = filepath.Join(home, "AppData", "Roaming")
		}
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support")
	default:
		if x := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(x) {
			base = x
		} else {
			base = filepath.Join(home, ".config")
		}
	}
	flavors := []string{"Code", "Code - Insiders", "VSCodium", "Code - OSS"}
	out := make([]string, 0, len(flavors))
	for _, f := range flavors {
		out = append(out, filepath.Join(base, f, "User", "settings.json"))
	}
	return out
}

func meshReadDeniedEntries(name string, cfg map[string]any, includeBin bool) ([]string, []string) {
	keyRoot := filepath.Join(cli.StateA4sx(), "keys")
	dirs := appendUnique([]string{keyRoot}, stateTreeOtherDirs(name, includeBin)...)
	_, oldCfg := cli.CfgDirs()
	files := append([]string{cli.SessionFile(), filepath.Join(cli.CfgDir(), "apikey"), filepath.Join(oldCfg, "session"), filepath.Join(oldCfg, "apikey"), filepath.Join(keyRoot, MeshKeyFile), filepath.Join(cli.StateA4sx(), AgentHostDir, AgentHostTokenFile)}, vscodeSettingsPaths()...)
	if r, ok := cfg["reasoning"].(map[string]any); ok {
		if ref, ok := r["key_ref"].(string); ok && strings.HasPrefix(ref, "file:") {
			if p := strings.TrimSpace(ref[5:]); p != "" {
				files = append(files, expandUser(p))
			}
		}
	}
	return dirs, files
}

// MeshReadDenied returns (dirs, files) for Claude Code Read deny rules (excludes <state>/a4sx/bin).
func MeshReadDenied(name string, cfg map[string]any) ([]string, []string) {
	return meshReadDeniedEntries(name, cfg, false)
}

// MeshSandboxReadDenied returns (dirs, files) for sandbox.filesystem.denyRead (keeps <state>/a4sx/bin).
func MeshSandboxReadDenied(name string, cfg map[string]any) ([]string, []string) {
	return meshReadDeniedEntries(name, cfg, true)
}

func sortedDirNames(dir string) []string {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]string, len(des))
	for i, de := range des {
		out[i] = de.Name()
	}
	sort.Strings(out)
	return out
}

func appendUnique(dst []string, items ...string) []string {
	for _, s := range items {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}
