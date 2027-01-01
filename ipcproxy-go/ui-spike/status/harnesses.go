package status

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

const (
	// HarnessProbeTimeout bounds each individual harness CLI version probe.
	HarnessProbeTimeout = 2 * time.Second
	// HarnessCacheTTL bounds in-memory caching of harness detection results.
	HarnessCacheTTL = 60 * time.Second
	// WakeModeAuto indicates the harness wakes automatically on incoming mesh messages.
	WakeModeAuto = "auto"
	// WakeModePullOnly indicates the harness does not auto-wake; its person asks it to check.
	WakeModePullOnly = "pull_only"
)

// HarnessWakeMode returns the honest wake capability ("auto" or "pull_only") for a harness label
// on the current OS, or "" when the harness is unknown.
func HarnessWakeMode(harness string) string {
	return HarnessWakeModeForOS(harness, runtime.GOOS)
}

// HarnessWakeModeForOS returns the honest wake capability ("auto" or "pull_only") for a harness label
// on the given GOOS. Antigravity push auto-wake is supported on Windows and Linux; macOS (pending
// real-Mac verification) and other OSes fail closed to pull_only.
func HarnessWakeModeForOS(harness, goos string) string {
	n := strings.ToLower(strings.TrimSpace(harness))
	if n == "" {
		return ""
	}
	if n == "claude-desktop" || n == "mcp-attach" || n == "mcp_attach" {
		return WakeModePullOnly
	}
	if IsClaudeHarness(n) {
		return WakeModeAuto
	}
	if IsAgyHarness(n) {
		if goos == "windows" || goos == "linux" {
			return WakeModeAuto
		}
		return WakeModePullOnly
	}
	if IsChatGPTHarness(n) || IsCodexHarness(n) || IsOpenCodeHarness(n) || IsCursorHarness(n) || IsGrokHarness(n) {
		return WakeModePullOnly
	}
	return ""
}

// HarnessInfo describes one local AI harness's install state, version, a4sx plugin status, and wake capability.
type HarnessInfo struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Installed       bool   `json:"installed"`
	Version         string `json:"version,omitempty"`
	PluginInstalled bool   `json:"plugin_installed"`
	WakeMode        string `json:"wake_mode,omitempty"`
	AgentCLIFound   bool   `json:"agent_cli_found,omitempty"`
	PartOf          string `json:"part_of,omitempty"` // it's there only as a part of this other program, which has a row of its own
}

// HostSetup summarizes local host setup state (installed harnesses + reboot watchdog).
type HostSetup struct {
	Harnesses []HarnessInfo  `json:"harnesses"`
	Watchdog  WatchdogStatus `json:"watchdog"`
	CheckedAt string         `json:"checked_at,omitempty"`
}

// HarnessDetector performs read-only, bounded, parallel, 60s-cached detection of local harnesses.
type HarnessDetector struct {
	Timeout time.Duration
	TTL     time.Duration
	GOOS    string
	HomeDir string
	A4SXDir string

	// Optional test seams; production uses safe read-only OS defaults.
	Now          func() time.Time
	Getenv       func(string) string
	LookPath     func(string) (string, error)
	Stat         func(string) (os.FileInfo, error)
	ReadDir      func(string) ([]os.DirEntry, error)
	ReadFile     func(string) ([]byte, error)
	EvalSymlinks func(string) (string, error)
	RunVersionFn func(ctx context.Context, bin string, args ...string) (string, error)
	IsElevated   func() bool
	// ReadPEFileVersion reads the numeric FileVersion resource of a Windows PE binary without executing it.
	ReadPEFileVersion func(string) string
	// StorePackages lists the full names of the current user's Microsoft Store packages (Windows only).
	StorePackages func() ([]string, error)
	// StorePackageTitle is the name Windows shows for one of them.
	StorePackageTitle func(fullName string) string

	mu       sync.Mutex
	hasCache bool
	cachedAt time.Time
	cached   []HarnessInfo
}

// NewHarnessDetector constructs a HarnessDetector with 2s per-probe timeout and 60s cache TTL.
func NewHarnessDetector() *HarnessDetector {
	return &HarnessDetector{
		Timeout: HarnessProbeTimeout,
		TTL:     HarnessCacheTTL,
	}
}

var defaultHarnessDetector = NewHarnessDetector()

// DetectHarnesses returns cached (60s TTL) local harness detection results.
func DetectHarnesses(ctx context.Context, force bool) []HarnessInfo {
	return defaultHarnessDetector.Get(ctx, force)
}

func (d *HarnessDetector) goos() string {
	if d != nil && d.GOOS != "" {
		return d.GOOS
	}
	return runtime.GOOS
}

func (d *HarnessDetector) timeout() time.Duration {
	if d != nil && d.Timeout > 0 {
		return d.Timeout
	}
	return HarnessProbeTimeout
}

func (d *HarnessDetector) ttl() time.Duration {
	if d != nil && d.TTL > 0 {
		return d.TTL
	}
	return HarnessCacheTTL
}

func (d *HarnessDetector) now() time.Time {
	if d != nil && d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *HarnessDetector) getenv(k string) string {
	if d != nil && d.Getenv != nil {
		return d.Getenv(k)
	}
	return os.Getenv(k)
}

func (d *HarnessDetector) homeDir() string {
	if d != nil && d.HomeDir != "" {
		return d.HomeDir
	}
	h, _ := os.UserHomeDir()
	return h
}

func (d *HarnessDetector) a4sxDir() string {
	if d != nil && d.A4SXDir != "" {
		return d.A4SXDir
	}
	if d != nil && (d.GOOS != "" || d.HomeDir != "" || d.Getenv != nil) {
		if v := strings.TrimSpace(d.getenv("XDG_STATE_HOME")); v != "" {
			return filepath.Join(filepath.Clean(v), "a4sx")
		}
		if d.goos() == "windows" {
			if local := strings.TrimSpace(d.localAppData()); local != "" {
				return filepath.Join(filepath.Clean(local), "a4sx")
			}
			return ""
		}
		if h := strings.TrimSpace(d.homeDir()); h != "" {
			return filepath.Join(filepath.Clean(h), ".local", "state", "a4sx")
		}
		return ""
	}
	return A4SX()
}

func (d *HarnessDetector) lookPath(name string) (string, bool) {
	fn := exec.LookPath
	if d != nil && d.LookPath != nil {
		fn = d.LookPath
	}
	p, err := fn(name)
	if err != nil || strings.TrimSpace(p) == "" {
		return "", false
	}
	return p, true
}

func (d *HarnessDetector) dirExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	fn := os.Stat
	if d != nil && d.Stat != nil {
		fn = d.Stat
	}
	st, err := fn(p)
	return err == nil && st != nil && st.IsDir()
}

func (d *HarnessDetector) fileExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	fn := os.Stat
	if d != nil && d.Stat != nil {
		fn = d.Stat
	}
	st, err := fn(p)
	return err == nil && st != nil && !st.IsDir()
}

func (d *HarnessDetector) readDir(p string) ([]os.DirEntry, error) {
	if d != nil && d.ReadDir != nil {
		return d.ReadDir(p)
	}
	return os.ReadDir(p)
}

func (d *HarnessDetector) readSmallFile(p string, maxBytes int64) ([]byte, bool) {
	if strings.TrimSpace(p) == "" {
		return nil, false
	}
	lstatFn := os.Lstat
	if d != nil && d.Stat != nil {
		lstatFn = d.Stat
	}
	st, err := lstatFn(p)
	if err != nil || st == nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, false
	}
	if d != nil && d.ReadFile != nil {
		b, err := d.ReadFile(p)
		if err != nil || int64(len(b)) > maxBytes {
			return nil, false
		}
		return b, true
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if fst, err := f.Stat(); err != nil || !fst.Mode().IsRegular() || fst.Size() > maxBytes {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, false
	}
	return b, true
}

func (d *HarnessDetector) peFileVersion(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	if d != nil && d.ReadPEFileVersion != nil {
		return d.ReadPEFileVersion(path)
	}
	return readPEFileVersion(path)
}

// IsElevated reports whether the current process is running elevated (Admin/root).
func IsElevated() bool {
	return isElevated()
}

func (d *HarnessDetector) elevated() bool {
	if d != nil && d.IsElevated != nil {
		return d.IsElevated()
	}
	return isElevated()
}

func (d *HarnessDetector) runVersion(ctx context.Context, bin string, args ...string) string {
	if strings.TrimSpace(bin) == "" {
		return ""
	}
	// S1: Never execute user-writable harness binaries when running elevated (root/Admin);
	// fall back to stat-only installed detection without spawning subprocesses.
	if d.elevated() {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()

	var raw string
	if d != nil && d.RunVersionFn != nil {
		out, err := d.RunVersionFn(runCtx, bin, args...)
		if err != nil && strings.TrimSpace(out) == "" {
			return ""
		}
		raw = out
	} else {
		cmd := exec.CommandContext(runCtx, bin, args...)
		hideConsole(cmd)
		cmd.WaitDelay = 500 * time.Millisecond
		buf := &limitedBuffer{limit: 4096}
		cmd.Stdout = buf
		cmd.Stderr = buf
		cmd.Stdin = nil
		err := cmd.Run()
		raw = buf.buf.String()
		if err != nil && strings.TrimSpace(raw) == "" {
			return ""
		}
	}
	return extractVersionString(raw)
}

var (
	harnessSemverRx = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b`)
	harnessShortVer = regexp.MustCompile(`\bv?(\d+\.\d+)\b`)
	plistShortVerRx = regexp.MustCompile(`(?s)<key>\s*CFBundleShortVersionString\s*</key>\s*<string>\s*([^<\s]+)\s*</string>`)
	appDirVersionRx = regexp.MustCompile(`(?i)^app-(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)$`)
)

func extractVersionString(raw string) string {
	clean := strings.TrimSpace(ansiEscapeRx.ReplaceAllString(raw, ""))
	if clean == "" {
		return ""
	}
	// Check first non-empty line first to avoid picking up runtime/node versions on later lines.
	lines := strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n")
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if m := harnessSemverRx.FindStringSubmatch(t); m != nil {
			return m[1]
		}
		if m := harnessShortVer.FindStringSubmatch(t); m != nil {
			return m[1]
		}
		break
	}
	if m := harnessSemverRx.FindStringSubmatch(clean); m != nil {
		return m[1]
	}
	return ""
}

func (d *HarnessDetector) readPackageJSONVersion(path string) string {
	b, ok := d.readSmallFile(path, 64<<10)
	if !ok {
		return ""
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &pkg) != nil {
		return ""
	}
	return extractVersionString(pkg.Version)
}

func (d *HarnessDetector) readPlistVersion(path string) string {
	b, ok := d.readSmallFile(path, 64<<10)
	if !ok {
		return ""
	}
	if m := plistShortVerRx.FindSubmatch(b); m != nil {
		return extractVersionString(string(m[1]))
	}
	return ""
}

// Invalidate clears the cached harness list so the next Get re-probes.
func (d *HarnessDetector) Invalidate() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.hasCache = false
	d.mu.Unlock()
}

// Get returns detected harnesses (in canonical order), using the 60s cache unless force is true.
func (d *HarnessDetector) Get(ctx context.Context, force bool) []HarnessInfo {
	if d == nil {
		return nil
	}
	now := d.now()
	ttl := d.ttl()

	d.mu.Lock()
	if !force && d.hasCache && now.Sub(d.cachedAt) < ttl {
		out := make([]HarnessInfo, len(d.cached))
		copy(out, d.cached)
		d.mu.Unlock()
		return out
	}
	d.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	probes := []func(context.Context) HarnessInfo{
		d.probeAntigravity,
		d.probeClaudeCode,
		d.probeClaudeDesktop,
		d.probeChatGPT,
		d.probeOpenCode,
		d.probeCodex,
		d.probeCursor,
		d.probeGrok,
	}
	results := make([]HarnessInfo, len(probes))
	var wg sync.WaitGroup
	wg.Add(len(probes))
	for i, fn := range probes {
		go func(idx int, probe func(context.Context) HarnessInfo) {
			defer wg.Done()
			results[idx] = probe(ctx)
		}(i, fn)
	}
	wg.Wait()

	d.mu.Lock()
	d.hasCache = true
	d.cachedAt = d.now()
	d.cached = make([]HarnessInfo, len(results))
	copy(d.cached, results)
	d.mu.Unlock()
	return results
}

func (d *HarnessDetector) firstBin(names []string, extraPaths []string) string {
	for _, n := range names {
		if p, ok := d.lookPath(n); ok {
			return p
		}
	}
	for _, p := range extraPaths {
		if d.fileExists(p) {
			return p
		}
	}
	return ""
}

func (d *HarnessDetector) localAppData() string {
	if v := strings.TrimSpace(d.getenv("LOCALAPPDATA")); v != "" {
		return v
	}
	if h := d.homeDir(); h != "" {
		return filepath.Join(h, "AppData", "Local")
	}
	return ""
}

func (d *HarnessDetector) appData() string {
	if v := strings.TrimSpace(d.getenv("APPDATA")); v != "" {
		return v
	}
	if h := d.homeDir(); h != "" {
		return filepath.Join(h, "AppData", "Roaming")
	}
	return ""
}

func (d *HarnessDetector) pluginDirExists(p, stopAt string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	if d != nil && d.Stat != nil {
		st, err := d.Stat(p)
		return err == nil && st != nil && st.Mode()&os.ModeSymlink == 0 && st.IsDir()
	}
	if err := mcpplugin.CheckParentChainNoSymlink(p, stopAt); err != nil {
		return false
	}
	st, err := os.Lstat(p)
	return err == nil && st != nil && st.Mode()&os.ModeSymlink == 0 && st.IsDir()
}

func (d *HarnessDetector) readConfigFileNoFollow(p, stopAt string, maxBytes int64) ([]byte, bool) {
	if strings.TrimSpace(p) == "" {
		return nil, false
	}
	if d != nil && (d.Stat != nil || d.ReadFile != nil) {
		return d.readSmallFile(p, maxBytes)
	}
	if err := mcpplugin.CheckParentChainNoSymlink(p, stopAt); err != nil {
		return nil, false
	}
	b, exists, err := mcpplugin.ReadRegularFileNoFollow(p, maxBytes)
	if err != nil || !exists {
		return nil, false
	}
	return b, true
}

func (d *HarnessDetector) pullHarnessConfigPath(harness string) (cfgPath, stopAt string) {
	home := strings.TrimSpace(d.homeDir())
	if home != "" {
		home = filepath.Clean(home)
	}
	goos := d.goos()
	cfgPath = mcpplugin.HarnessConfigPath(harness, home, goos, d.getenv)
	if cfgPath == "" {
		return "", ""
	}
	switch harness {
	case mcpplugin.HarnessCodex:
		if ch := strings.TrimSpace(d.getenv("CODEX_HOME")); ch != "" {
			return cfgPath, filepath.Clean(ch)
		}
	case mcpplugin.HarnessOpenCode:
		if oc := strings.TrimSpace(d.getenv("OPENCODE_CONFIG")); oc != "" {
			if !filepath.IsAbs(cfgPath) || mcpplugin.IsWindowsDevicePath(cfgPath) {
				return "", ""
			}
			if home != "" {
				if absH, err1 := filepath.Abs(home); err1 == nil {
					if absC, err2 := filepath.Abs(cfgPath); err2 == nil {
						if pathWithinDir(absH, absC) {
							return cfgPath, filepath.Clean(absH)
						}
					}
				}
			}
			return cfgPath, ""
		}
		if xdg := strings.TrimSpace(d.getenv("XDG_CONFIG_HOME")); xdg != "" {
			return cfgPath, filepath.Clean(xdg)
		}
	case mcpplugin.HarnessChatGPT:
		switch goos {
		case "windows":
			if ch := strings.TrimSpace(d.getenv("CODEX_HOME")); ch != "" {
				return cfgPath, filepath.Clean(ch)
			}
		case "darwin":
			return cfgPath, home
		default:
			if xdg := strings.TrimSpace(d.getenv("XDG_CONFIG_HOME")); xdg != "" {
				return cfgPath, filepath.Clean(xdg)
			}
		}
	case mcpplugin.HarnessGrok:
		if gh := strings.TrimSpace(d.getenv("GROK_HOME")); gh != "" {
			return cfgPath, filepath.Clean(gh)
		}
	}
	return cfgPath, home
}

func (d *HarnessDetector) probeAntigravity(ctx context.Context) HarnessInfo {
	home := d.homeDir()
	goos := d.goos()
	info := HarnessInfo{ID: "antigravity", Name: "Antigravity", WakeMode: HarnessWakeModeForOS("antigravity", goos)}

	// Plugin detection (read-only directory existence checks; never read secrets or follow symlinks).
	if home != "" {
		for _, p := range []string{
			filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh"),
			filepath.Join(home, ".gemini", "antigravity", "plugins", "a4sx-mesh"),
		} {
			if d.pluginDirExists(p, home) {
				info.PluginInstalled = true
				break
			}
		}
	}

	switch goos {
	case "windows":
		local := d.localAppData()
		var appDir string
		if local != "" {
			appDir = filepath.Join(local, "Programs", "Antigravity")
			if v := d.readPackageJSONVersion(filepath.Join(appDir, "resources", "app", "package.json")); v != "" {
				info.Installed = true
				info.Version = v
				return info
			}
			exe := filepath.Join(appDir, "Antigravity.exe")
			if d.fileExists(exe) {
				info.Installed = true
				info.Version = d.peFileVersion(exe)
			}
		}
		var extra []string
		if appDir != "" {
			extra = []string{
				filepath.Join(appDir, "bin", "antigravity.cmd"),
				filepath.Join(appDir, "bin", "agy.cmd"),
			}
		}
		if bin := d.firstBin([]string{"agy", "antigravity"}, extra); bin != "" {
			info.Installed = true
			if info.Version == "" {
				info.Version = d.runVersion(ctx, bin, "--version")
			}
		}
	case "darwin":
		for _, app := range []string{
			"/Applications/Antigravity.app",
			filepath.Join(home, "Applications", "Antigravity.app"),
		} {
			if d.dirExists(app) {
				info.Installed = true
				if v := d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist")); v != "" {
					info.Version = v
				} else if v := d.readPackageJSONVersion(filepath.Join(app, "Contents", "Resources", "app", "package.json")); v != "" {
					info.Version = v
				}
				break
			}
		}
		if !info.Installed || info.Version == "" {
			if bin := d.firstBin([]string{"agy", "antigravity"}, nil); bin != "" {
				info.Installed = true
				if info.Version == "" {
					info.Version = d.runVersion(ctx, bin, "--version")
				}
			}
		}
	default:
		if bin := d.firstBin([]string{"agy", "antigravity"}, []string{
			filepath.Join(home, ".local", "bin", "agy"),
			filepath.Join(home, ".local", "bin", "antigravity"),
			"/usr/share/antigravity/antigravity",
			"/opt/Antigravity/antigravity",
			"/opt/antigravity/antigravity",
		}); bin != "" {
			info.Installed = true
			info.Version = d.runVersion(ctx, bin, "--version")
		}
	}
	return info
}

func (d *HarnessDetector) probeClaudeCode(ctx context.Context) HarnessInfo {
	info := HarnessInfo{ID: "claude-code", Name: "Claude Code", WakeMode: WakeModeAuto}
	home := d.homeDir()
	goos := d.goos()

	// Plugin detection (read-only directory existence checks; never read credentials, tokens, or symlinks).
	if a4sxDir := strings.TrimSpace(d.a4sxDir()); a4sxDir != "" {
		cleanA4SX := filepath.Clean(a4sxDir)
		if d.pluginDirExists(filepath.Join(cleanA4SX, "claude-code-plugin", "a4sx-mesh"), cleanA4SX) {
			info.PluginInstalled = true
		}
	}
	if !info.PluginInstalled {
		claudeCfg := strings.TrimSpace(d.getenv("CLAUDE_CONFIG_DIR"))
		claudeStop := ""
		if claudeCfg != "" {
			claudeCfg = filepath.Clean(claudeCfg)
			claudeStop = claudeCfg
		} else if home != "" {
			claudeCfg = filepath.Join(home, ".claude")
			claudeStop = home
		}
		if claudeCfg != "" {
			for _, p := range []string{
				filepath.Join(claudeCfg, "plugins", "marketplaces", "a4sx"),
				filepath.Join(claudeCfg, "plugins", "cache", "a4sx", "a4sx-mesh"),
				filepath.Join(claudeCfg, "plugins", "marketplaces", "a4sx-mesh"),
				filepath.Join(claudeCfg, "plugins", "cache", "a4sx-mesh"),
			} {
				if d.pluginDirExists(p, claudeStop) {
					info.PluginInstalled = true
					break
				}
			}
		}
	}

	var extra []string
	if goos == "windows" {
		if home != "" {
			extra = append(extra, filepath.Join(home, ".local", "bin", "claude.exe"))
		}
		if ad := d.appData(); ad != "" {
			extra = append(extra, filepath.Join(ad, "npm", "claude.cmd"))
		}
		if local := d.localAppData(); local != "" {
			extra = append(extra,
				filepath.Join(local, "Programs", "claude", "claude.exe"),
				filepath.Join(local, "Microsoft", "WinGet", "Links", "claude.exe"),
			)
		}
	} else {
		extra = []string{
			filepath.Join(home, ".local", "bin", "claude"),
			"/opt/homebrew/bin/claude",
			"/usr/local/bin/claude",
		}
	}
	if bin := d.firstBin([]string{"claude"}, extra); bin != "" {
		info.Installed = true
		info.Version = d.runVersion(ctx, bin, "--version")
	}
	return info
}

func (d *HarnessDetector) probeClaudeDesktop(_ context.Context) HarnessInfo {
	info := HarnessInfo{ID: "claude-desktop", Name: "Claude Desktop", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	// Check Claude Desktop MCP config strictly for top-level mcpServers key names containing "a4sx".
	// Never read, store, or return any server args/env/tokens.
	var cfgPath, stopAt string
	switch goos {
	case "windows":
		if ad := strings.TrimSpace(d.getenv("APPDATA")); ad != "" {
			stopAt = filepath.Clean(ad)
			cfgPath = filepath.Join(stopAt, "Claude", "claude_desktop_config.json")
		} else if home != "" {
			stopAt = home
			cfgPath = filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
		}
	case "darwin":
		if home != "" {
			stopAt = home
			cfgPath = filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
		}
	default:
		if xdg := strings.TrimSpace(d.getenv("XDG_CONFIG_HOME")); xdg != "" {
			stopAt = filepath.Clean(xdg)
			cfgPath = filepath.Join(stopAt, "Claude", "claude_desktop_config.json")
		} else if home != "" {
			stopAt = home
			cfgPath = filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
		}
	}
	if cfgPath != "" && d.configHasA4SXMCPServerIn(cfgPath, stopAt) {
		info.PluginInstalled = true
	}

	switch goos {
	case "windows":
		local := d.localAppData()
		anthDir := filepath.Join(local, "AnthropicClaude")
		if d.fileExists(filepath.Join(anthDir, "Claude.exe")) {
			info.Installed = true
		}
		if entries, err := d.readDir(anthDir); err == nil {
			var vers []string
			for _, e := range entries {
				if e.IsDir() {
					if m := appDirVersionRx.FindStringSubmatch(e.Name()); m != nil {
						info.Installed = true
						vers = append(vers, m[1])
					}
				}
			}
			if len(vers) > 0 {
				sort.Strings(vers)
				info.Version = vers[len(vers)-1]
			}
		}
		if !info.Installed {
			for _, p := range []string{
				filepath.Join(local, "Programs", "Claude", "Claude.exe"),
				filepath.Join(local, "Microsoft", "WindowsApps", "Claude.exe"),
			} {
				if d.fileExists(p) {
					info.Installed = true
					break
				}
			}
		}
		if !info.Installed {
			pkg, found := d.storePackage("claude-desktop")
			info.Version, info.Installed = pkg.Version, found
		}
	case "darwin":
		for _, app := range []string{
			"/Applications/Claude.app",
			filepath.Join(home, "Applications", "Claude.app"),
		} {
			if d.dirExists(app) {
				info.Installed = true
				info.Version = d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist"))
				break
			}
		}
	default:
		if bin := d.firstBin([]string{"claude-desktop"}, []string{"/usr/bin/claude-desktop"}); bin != "" {
			info.Installed = true
		}
	}
	return info
}

var harnessUTF8BOM = []byte{0xef, 0xbb, 0xbf}

func hasA4SXJSONServerKey(raw []byte, topKey string) bool {
	trimmed := bytes.TrimPrefix(raw, harnessUTF8BOM)
	var doc map[string]json.RawMessage
	if json.Unmarshal(trimmed, &doc) != nil {
		return false
	}
	section, ok := doc[topKey]
	if !ok {
		return false
	}
	var servers map[string]json.RawMessage
	if json.Unmarshal(section, &servers) != nil {
		return false
	}
	for k, v := range servers {
		if !strings.Contains(strings.ToLower(k), "a4sx") {
			continue
		}
		vt := bytes.TrimSpace(v)
		if len(vt) > 0 && !bytes.Equal(vt, []byte("null")) {
			return true
		}
	}
	return false
}

func (d *HarnessDetector) configHasA4SXMCPServerIn(path, stopAt string) bool {
	b, ok := d.readConfigFileNoFollow(path, stopAt, 256<<10)
	if !ok {
		return false
	}
	return hasA4SXJSONServerKey(b, "mcpServers")
}

func (d *HarnessDetector) openCodeConfigHasA4SXMCPServer(path, stopAt string) bool {
	b, ok := d.readConfigFileNoFollow(path, stopAt, 256<<10)
	if !ok {
		return false
	}
	if hasA4SXJSONServerKey(b, "mcp") {
		return true
	}
	// OpenCode v2 stores servers under "mcp"."servers".
	trimmed := bytes.TrimPrefix(b, harnessUTF8BOM)
	var doc map[string]json.RawMessage
	if json.Unmarshal(trimmed, &doc) != nil {
		return false
	}
	rawMCP, ok := doc["mcp"]
	if !ok {
		return false
	}
	return hasA4SXJSONServerKey(rawMCP, "servers")
}

func stripTOMLCommentLine(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func tomlHeaderHasA4SXMCPServer(line string) bool {
	s := strings.TrimSpace(stripTOMLCommentLine(line))
	if len(s) < 3 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if strings.HasPrefix(inner, "[") && strings.HasSuffix(inner, "]") {
		return false
	}
	left, right, ok := strings.Cut(inner, ".")
	if !ok || strings.TrimSpace(left) != "mcp_servers" {
		return false
	}
	rest := strings.TrimSpace(right)
	if rest == "" {
		return false
	}
	var key string
	switch {
	case len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"':
		u, err := strconv.Unquote(rest)
		if err != nil {
			return false
		}
		key = u
	case len(rest) >= 2 && rest[0] == '\'' && rest[len(rest)-1] == '\'':
		key = rest[1 : len(rest)-1]
	default:
		if strings.Contains(rest, ".") {
			return false
		}
		key = rest
	}
	return strings.Contains(strings.ToLower(key), "a4sx")
}

func codexTOMLHasA4SXMCPServer(raw []byte) bool {
	text := strings.ReplaceAll(string(bytes.TrimPrefix(raw, harnessUTF8BOM)), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	inTripleDouble := false
	inTripleSingle := false
	for _, line := range lines {
		if !inTripleDouble && !inTripleSingle {
			if tomlHeaderHasA4SXMCPServer(line) {
				return true
			}
		}
		scan := line
		if !inTripleDouble && !inTripleSingle {
			scan = stripTOMLCommentLine(line)
		}
		for j := 0; j+2 < len(scan); j++ {
			if !inTripleSingle && scan[j:j+3] == `"""` {
				inTripleDouble = !inTripleDouble
				j += 2
			} else if !inTripleDouble && scan[j:j+3] == `'''` {
				inTripleSingle = !inTripleSingle
				j += 2
			}
		}
	}
	return false
}

func (d *HarnessDetector) codexConfigHasA4SXMCPServer(path, stopAt string) bool {
	b, ok := d.readConfigFileNoFollow(path, stopAt, 256<<10)
	if !ok {
		return false
	}
	return codexTOMLHasA4SXMCPServer(b)
}

func (d *HarnessDetector) probeOpenCode(ctx context.Context) HarnessInfo {
	info := HarnessInfo{ID: "opencode", Name: "OpenCode", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessOpenCode); cfgPath != "" &&
		d.openCodeConfigHasA4SXMCPServer(cfgPath, stopAt) {
		info.PluginInstalled = true
	}
	if !info.PluginInstalled {
		if xdg := strings.TrimSpace(d.getenv("XDG_CONFIG_HOME")); xdg != "" {
			cleanXDG := filepath.Clean(xdg)
			if d.pluginDirExists(filepath.Join(cleanXDG, "opencode", "plugins", "a4sx-mesh"), cleanXDG) {
				info.PluginInstalled = true
			}
		} else if home != "" && d.pluginDirExists(filepath.Join(home, ".config", "opencode", "plugins", "a4sx-mesh"), home) {
			info.PluginInstalled = true
		}
		if !info.PluginInstalled && home != "" && d.pluginDirExists(filepath.Join(home, ".opencode", "plugins", "a4sx-mesh"), home) {
			info.PluginInstalled = true
		}
	}

	var extra []string
	if goos == "windows" {
		if home != "" {
			extra = append(extra,
				filepath.Join(home, ".opencode", "bin", "opencode.exe"),
				filepath.Join(home, ".local", "bin", "opencode.exe"),
			)
		}
		if ad := d.appData(); ad != "" {
			extra = append(extra, filepath.Join(ad, "npm", "opencode.cmd"))
		}
		if local := d.localAppData(); local != "" {
			extra = append(extra, filepath.Join(local, "Microsoft", "WinGet", "Links", "opencode.exe"))
		}
	} else {
		extra = []string{
			filepath.Join(home, ".opencode", "bin", "opencode"),
			filepath.Join(home, ".local", "bin", "opencode"),
			"/opt/homebrew/bin/opencode",
			"/usr/local/bin/opencode",
		}
	}
	if bin := d.firstBin([]string{"opencode"}, extra); bin != "" {
		info.Installed = true
		info.Version = d.runVersion(ctx, bin, "--version")
	}
	return info
}

func (d *HarnessDetector) probeCodex(ctx context.Context) HarnessInfo {
	info := HarnessInfo{ID: "codex", Name: "Codex", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessCodex); cfgPath != "" &&
		d.codexConfigHasA4SXMCPServer(cfgPath, stopAt) {
		info.PluginInstalled = true
	}
	if !info.PluginInstalled {
		if ch := strings.TrimSpace(d.getenv("CODEX_HOME")); ch != "" {
			cleanCH := filepath.Clean(ch)
			if d.pluginDirExists(filepath.Join(cleanCH, "plugins", "a4sx-mesh"), cleanCH) {
				info.PluginInstalled = true
			}
		} else if home != "" && d.pluginDirExists(filepath.Join(home, ".codex", "plugins", "a4sx-mesh"), home) {
			info.PluginInstalled = true
		}
	}

	var extra []string
	if goos == "windows" {
		if ad := d.appData(); ad != "" {
			extra = append(extra, filepath.Join(ad, "npm", "codex.cmd"))
		}
		if home != "" {
			extra = append(extra, filepath.Join(home, ".local", "bin", "codex.exe"))
		}
		if local := d.localAppData(); local != "" {
			extra = append(extra, filepath.Join(local, "Microsoft", "WinGet", "Links", "codex.exe"))
		}
	} else {
		extra = []string{
			filepath.Join(home, ".local", "bin", "codex"),
			"/opt/homebrew/bin/codex",
			"/usr/local/bin/codex",
		}
	}
	if bin := d.firstBin([]string{"codex"}, extra); bin != "" {
		info.Installed = true
		info.Version = d.runVersion(ctx, bin, "--version")
	} else {
		pkg, found := d.storePackage("codex")
		info.Version, info.Installed = pkg.Version, found
		if pkg.IsChatGPT {
			info.PartOf = "chatgpt"
		}
		if _, ver, found := d.newChatGPTOnMac(); found {
			info.Version, info.Installed, info.PartOf = ver, true, "chatgpt"
		}
	}
	return info
}

func (d *HarnessDetector) probeCursor(ctx context.Context) HarnessInfo {
	info := HarnessInfo{ID: "cursor", Name: "Cursor", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	// Check whether cursor-agent CLI is present separately from the desktop app.
	var agentCandidates []string
	if home != "" {
		agentCandidates = append(agentCandidates,
			filepath.Join(home, ".local", "bin", "cursor-agent"),
			filepath.Join(home, ".cursor", "bin", "cursor-agent"),
		)
	}
	if goos == "windows" {
		if local := d.localAppData(); local != "" {
			agentCandidates = append(agentCandidates,
				filepath.Join(local, "Programs", "cursor", "resources", "app", "bin", "cursor-agent.cmd"),
				filepath.Join(local, "Programs", "cursor-agent", "cursor-agent.exe"),
				filepath.Join(local, "cursor-agent", "cursor-agent.exe"),
			)
		}
	} else if goos == "linux" {
		agentCandidates = append(agentCandidates, "/usr/local/bin/cursor-agent")
	}
	if agentBin := d.firstBin([]string{"cursor-agent"}, agentCandidates); agentBin != "" {
		info.AgentCLIFound = true
	}

	if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessCursor); cfgPath != "" &&
		d.configHasA4SXMCPServerIn(cfgPath, stopAt) {
		info.PluginInstalled = true
	} else if home != "" {
		if d.pluginDirExists(filepath.Join(home, ".cursor", "plugins", "a4sx-mesh"), home) {
			info.PluginInstalled = true
		} else if extDir := filepath.Join(home, ".cursor", "extensions"); d.pluginDirExists(extDir, home) {
			if entries, err := d.readDir(extDir); err == nil {
				for _, e := range entries {
					if strings.Contains(strings.ToLower(e.Name()), "a4sx") {
						info.PluginInstalled = true
						break
					}
				}
			}
		}
	}

	switch goos {
	case "windows":
		local := d.localAppData()
		appDir := filepath.Join(local, "Programs", "cursor")
		if v := d.readPackageJSONVersion(filepath.Join(appDir, "resources", "app", "package.json")); v != "" {
			info.Installed = true
			info.Version = v
			return info
		}
		if d.fileExists(filepath.Join(appDir, "Cursor.exe")) {
			info.Installed = true
		}
		if bin := d.firstBin([]string{"cursor"}, []string{
			filepath.Join(appDir, "resources", "app", "bin", "cursor.cmd"),
		}); bin != "" {
			info.Installed = true
			if info.Version == "" && strings.EqualFold(filepath.Ext(bin), ".cmd") {
				info.Version = d.readPackageJSONVersion(filepath.Join(filepath.Dir(bin), "..", "package.json"))
			}
			if info.Version == "" {
				info.Version = d.runVersion(ctx, bin, "--version")
			}
		}
	case "darwin":
		for _, app := range []string{
			"/Applications/Cursor.app",
			filepath.Join(home, "Applications", "Cursor.app"),
		} {
			if d.dirExists(app) {
				info.Installed = true
				if v := d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist")); v != "" {
					info.Version = v
				} else if v := d.readPackageJSONVersion(filepath.Join(app, "Contents", "Resources", "app", "package.json")); v != "" {
					info.Version = v
				}
				break
			}
		}
		if !info.Installed || info.Version == "" {
			if bin := d.firstBin([]string{"cursor"}, nil); bin != "" {
				info.Installed = true
				if info.Version == "" {
					info.Version = d.runVersion(ctx, bin, "--version")
				}
			}
		}
		// Check PATH first, then Homebrew's Apple Silicon and Intel prefixes for
		// Finder/Dock launches that inherit a minimal PATH.
		if agentBin := d.firstBin([]string{"cursor-agent"}, []string{
			"/opt/homebrew/bin/cursor-agent",
			"/usr/local/bin/cursor-agent",
		}); agentBin != "" {
			info.AgentCLIFound = true
		}
	default:
		if bin := d.firstBin([]string{"cursor"}, []string{
			filepath.Join(home, ".local", "bin", "cursor"),
		}); bin != "" {
			info.Installed = true
			info.Version = d.runVersion(ctx, bin, "--version")
		}
	}
	return info
}

// newChatGPTOnMac finds the ChatGPT app that brings Codex with it. It has the bundle id of the former Codex app, which is no
// ChatGPT: so its name must say so, too.
func (d *HarnessDetector) newChatGPTOnMac() (app, version string, found bool) {
	if d.goos() != "darwin" {
		return "", "", false
	}
	for _, dir := range []string{"/Applications", filepath.Join(d.homeDir(), "Applications")} {
		for _, name := range []string{"ChatGPT.app", "Codex.app"} {
			app := filepath.Join(dir, name)
			if !d.dirExists(app) {
				continue
			}
			b, ok := d.readSmallFile(filepath.Join(app, "Contents", "Info.plist"), 64<<10)
			if !ok {
				continue
			}
			id, title := plistString(b, "CFBundleIdentifier"), plistString(b, "CFBundleDisplayName")
			if title == "" {
				title = plistString(b, "CFBundleName")
			}
			if IsNewChatGPTApp(id, title, name) {
				return app, d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist")), true
			}
		}
	}
	return "", "", false
}

// IsNewChatGPTApp reports whether a Mac app with this bundle id, title and folder is the ChatGPT app that brings Codex with it.
func IsNewChatGPTApp(bundleID, title, folder string) bool {
	return bundleID == "com.openai.codex" && (isNowChatGPT(title) || strings.EqualFold(folder, "ChatGPT.app"))
}

func plistString(plist []byte, key string) string {
	_, rest, ok := bytes.Cut(plist, []byte("<key>"+key+"</key>"))
	rest, isString := bytes.CutPrefix(bytes.TrimSpace(rest), []byte("<string>"))
	val, _, closed := bytes.Cut(rest, []byte("</string>"))
	if !ok || !isString || !closed {
		return ""
	}
	return strings.TrimSpace(string(val))
}

func (d *HarnessDetector) probeChatGPT(_ context.Context) HarnessInfo {
	info := HarnessInfo{ID: "chatgpt", Name: "ChatGPT", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	// Read-only MCP config check (zero exec, zero network).
	// On Windows, the ChatGPT app shares Codex's config.toml ([mcp_servers.a4sx-mesh]);
	// macOS and Linux keep their separate ChatGPT mcp.json files.
	if goos == "windows" {
		if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessChatGPT); cfgPath != "" &&
			d.codexConfigHasA4SXMCPServer(cfgPath, stopAt) {
			info.PluginInstalled = true
		}
	} else if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessChatGPT); cfgPath != "" &&
		d.configHasA4SXMCPServerIn(cfgPath, stopAt) {
		info.PluginInstalled = true
	} else if home != "" && d.configHasA4SXMCPServerIn(filepath.Join(home, ".chatgpt", "mcp.json"), home) {
		info.PluginInstalled = true
	}

	switch goos {
	case "windows":
		pkg, found := d.storePackage("chatgpt")
		info.Version, info.Installed = pkg.Version, found
		local := d.localAppData()
		for _, p := range []string{
			filepath.Join(local, "Programs", "ChatGPT", "ChatGPT.exe"),
			filepath.Join(local, "Microsoft", "WindowsApps", "ChatGPT.exe"),
		} {
			if d.fileExists(p) {
				if !info.Installed { // an older one from OpenAI's site
					info.Installed = true
				}
				break
			}
		}
	case "darwin":
		if _, ver, found := d.newChatGPTOnMac(); found {
			info.Installed, info.Version = true, ver
			break
		}
		for _, app := range []string{
			"/Applications/ChatGPT.app",
			filepath.Join(home, "Applications", "ChatGPT.app"),
		} {
			if d.dirExists(app) {
				info.Installed = true
				info.Version = d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist"))
				break
			}
		}
	default:
		for _, p := range []string{
			filepath.Join(home, ".local", "bin", "chatgpt"),
			"/usr/bin/chatgpt",
			"/opt/ChatGPT/chatgpt",
		} {
			if d.fileExists(p) {
				info.Installed = true
				break
			}
		}
	}
	return info
}

func (d *HarnessDetector) probeGrok(_ context.Context) HarnessInfo {
	info := HarnessInfo{ID: "grok", Name: "Grok Build", WakeMode: WakeModePullOnly}
	home := d.homeDir()
	goos := d.goos()

	// Grok Build reads its MCP servers from GROK_HOME/config.toml ([mcp_servers.<name>]), the file
	// `a4sx plugin install grok` writes; it never reads ~/.grok/mcp.json.
	if cfgPath, stopAt := d.pullHarnessConfigPath(mcpplugin.HarnessGrok); cfgPath != "" &&
		d.codexConfigHasA4SXMCPServer(cfgPath, stopAt) {
		info.PluginInstalled = true
	} else {
		grokHome := strings.TrimSpace(d.getenv("GROK_HOME"))
		if grokHome != "" {
			cleanGH := filepath.Clean(grokHome)
			if d.pluginDirExists(filepath.Join(cleanGH, "plugins", "a4sx-mesh"), cleanGH) {
				info.PluginInstalled = true
			}
		} else if home != "" && d.pluginDirExists(filepath.Join(home, ".grok", "plugins", "a4sx-mesh"), home) {
			info.PluginInstalled = true
		}
	}

	// Safe local path/PATH checks only (zero exec, zero network).
	var extra []string
	switch goos {
	case "windows":
		if home != "" {
			extra = append(extra,
				filepath.Join(home, ".grok", "bin", "grok.exe"),
				filepath.Join(home, ".local", "bin", "grok.exe"),
			)
		}
		if ad := d.appData(); ad != "" {
			extra = append(extra, filepath.Join(ad, "npm", "grok.cmd"))
		}
		if local := d.localAppData(); local != "" {
			extra = append(extra,
				filepath.Join(local, "Programs", "Grok", "Grok.exe"),
				filepath.Join(local, "Microsoft", "WinGet", "Links", "grok.exe"),
			)
		}
	case "darwin":
		for _, app := range []string{
			"/Applications/Grok.app",
			filepath.Join(home, "Applications", "Grok.app"),
		} {
			if d.dirExists(app) {
				info.Installed = true
				info.Version = d.readPlistVersion(filepath.Join(app, "Contents", "Info.plist"))
				break
			}
		}
		extra = []string{
			filepath.Join(home, ".grok", "bin", "grok"),
			filepath.Join(home, ".local", "bin", "grok"),
			"/opt/homebrew/bin/grok",
			"/usr/local/bin/grok",
		}
	default:
		extra = []string{
			filepath.Join(home, ".grok", "bin", "grok"),
			filepath.Join(home, ".local", "bin", "grok"),
			"/usr/local/bin/grok",
			"/usr/bin/grok",
		}
	}
	if !info.Installed {
		if bin := d.firstBin([]string{"grok"}, extra); bin != "" {
			info.Installed = true
		} else if bin, ok := d.lookPath("grok-build"); ok && !d.isCursorGrokBuildWrapper(bin) {
			info.Installed = true
		}
	}
	return info
}

// IsCursorGrokBuildWrapper: this `grok-build` is Cursor's own command, not the Grok program.
func IsCursorGrokBuildWrapper(binPath string) bool {
	return NewHarnessDetector().isCursorGrokBuildWrapper(binPath)
}

// isCursorGrokBuildWrapper reports whether a `grok-build` binary/wrapper on PATH belongs to
// Anysphere Cursor (whose product.json sets nameDisplay="Grok Build" and ships grok-build /
// grok-build.cmd alongside cursor / cursor.cmd launching Cursor) rather than the standalone
// Grok Build CLI. On Linux/macOS, PATH entries are often symlinks (e.g. /usr/local/bin/grok-build),
// so symlinks are resolved first before checking sibling files and script contents.
func (d *HarnessDetector) isCursorGrokBuildWrapper(binPath string) bool {
	if strings.TrimSpace(binPath) == "" {
		return false
	}
	clean := filepath.Clean(binPath)
	resolved := clean
	if d != nil && d.EvalSymlinks != nil {
		if r, err := d.EvalSymlinks(clean); err == nil && strings.TrimSpace(r) != "" {
			resolved = filepath.Clean(r)
		}
	} else if r, err := filepath.EvalSymlinks(clean); err == nil && strings.TrimSpace(r) != "" {
		resolved = filepath.Clean(r)
	}
	for _, candidate := range uniqueStrings([]string{resolved, clean}) {
		if d.isCursorGrokBuildCandidate(candidate) {
			return true
		}
	}
	return false
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		seen := false
		for _, prev := range out {
			if prev == s {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, s)
		}
	}
	return out
}

func (d *HarnessDetector) isCursorGrokBuildCandidate(clean string) bool {
	dir := filepath.Dir(clean)
	// Fast check: Cursor ships bin/grok-build(.cmd) right next to cursor(.cmd/.exe) inside its
	// app dir (resources/app/bin/grok-build.cmd -> ../../../Cursor.exe or ../product.json).
	hasSiblingCursor := false
	for _, sib := range []string{"cursor", "cursor.cmd", "cursor.exe"} {
		if d.fileExists(filepath.Join(dir, sib)) {
			hasSiblingCursor = true
			break
		}
	}
	if hasSiblingCursor {
		if d.fileExists(filepath.Join(dir, "..", "..", "..", "Cursor.exe")) ||
			d.fileExists(filepath.Join(dir, "..", "..", "..", "Cursor")) {
			return true
		}
		if b := d.readLimitedFile(filepath.Join(dir, "..", "product.json"), 128*1024); len(b) > 0 {
			low := strings.ToLower(string(b))
			if strings.Contains(low, `"namelong": "cursor"`) || strings.Contains(low, `"namelong":"cursor"`) ||
				strings.Contains(low, `"applicationname": "cursor"`) || strings.Contains(low, `"applicationname":"cursor"`) {
				return true
			}
		}
	}
	// Content check for small wrapper scripts (grok-build.cmd and POSIX bin/grok-build shell script).
	if b := d.readLimitedFile(clean, 16*1024); len(b) > 0 {
		low := strings.ToLower(string(b))
		if (strings.Contains(low, "cursor.exe") || strings.Contains(low, "cursor.app")) &&
			(strings.Contains(low, `out\cli.js`) || strings.Contains(low, "out/cli.js") || strings.Contains(low, "electron_run_as_node")) {
			return true
		}
		if strings.Contains(low, `app_name="cursor"`) || strings.Contains(low, `serverdatafolder=".cursor-server"`) {
			return true
		}
	}
	return false
}

func (d *HarnessDetector) readLimitedFile(path string, maxBytes int64) []byte {
	if d != nil && d.ReadFile != nil {
		b, err := d.ReadFile(path)
		if err != nil {
			return nil
		}
		if int64(len(b)) > maxBytes {
			return b[:maxBytes]
		}
		return b
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil
	}
	return b
}
