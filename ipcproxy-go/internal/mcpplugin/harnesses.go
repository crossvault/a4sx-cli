package mcpplugin

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// HarnessCursor is the canonical harness ID for Cursor IDE.
	HarnessCursor = "cursor"
	// HarnessCodex is the canonical harness ID for Codex (CLI / Desktop).
	HarnessCodex = "codex"
	// HarnessOpenCode is the canonical harness ID for OpenCode.
	HarnessOpenCode = "opencode"
	// HarnessChatGPT is the canonical harness ID for ChatGPT Desktop / MCP.
	HarnessChatGPT = "chatgpt"
	// HarnessGrok is the canonical harness ID for Grok (CLI / Desktop / Build).
	HarnessGrok = "grok"

	// CodexServerName is the TOML table key under [mcp_servers] for Codex.
	CodexServerName = "a4sx-mesh"
	// OpenCodeServerName is the JSON key under "mcp" for OpenCode.
	OpenCodeServerName = "a4sx-mesh"
	// GrokServerName is the TOML table key under [mcp_servers] for Grok Build. Grok Build reads its own MCP
	// servers from GROK_HOME/config.toml (default ~/.grok/config.toml) only; it never reads ~/.grok/mcp.json.
	GrokServerName = "a4sx-mesh"
)

// NormalizePullHarness maps a pull-only harness name or alias to its canonical
// plugin harness ID ("cursor", "codex", "opencode", "chatgpt", "grok").
func NormalizePullHarness(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "cursor", "cursor-ide":
		return HarnessCursor, true
	case "codex", "codex-cli", "codex-desktop":
		return HarnessCodex, true
	case "opencode", "open-code":
		return HarnessOpenCode, true
	case "chatgpt", "chatgpt-desktop":
		return HarnessChatGPT, true
	case "grok", "grok-cli", "grok-desktop", "grok-build":
		return HarnessGrok, true
	default:
		return "", false
	}
}

func effectiveGOOS(goos string) string {
	if goos == "" {
		return runtime.GOOS
	}
	return goos
}

// ChatGPTUsesSharedCodexConfig reports whether ChatGPT shares Codex's config.toml
// and MCP server entry on goos (Windows only; macOS and Linux remain separate).
func ChatGPTUsesSharedCodexConfig(goos string) bool {
	return effectiveGOOS(goos) == "windows"
}

// chatGPTTargetIsCodexTOML reports whether this ChatGPT call works on Codex's
// config.toml. A .json file named with --config keeps the JSON form, so TOML
// lines are never appended to it.
func chatGPTTargetIsCodexTOML(goos, configPath string) bool {
	if !ChatGPTUsesSharedCodexConfig(goos) {
		return false
	}
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(configPath)))
	return ext != ".json" && ext != ".jsonc"
}

func legacyWindowsChatGPTConfigPath(homeDir string, getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	if appData := strings.TrimSpace(getenv("APPDATA")); appData != "" {
		return filepath.Join(filepath.Clean(appData), "ChatGPT", "mcp.json")
	}
	home := strings.TrimSpace(homeDir)
	if home == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			home = strings.TrimSpace(uh)
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(home), "AppData", "Roaming", "ChatGPT", "mcp.json")
}

// HarnessConfigPath resolves the default MCP config file path for a pull-only
// harness on goos (defaulting to runtime.GOOS), using homeDir (or os.UserHomeDir)
// and getenv (or os.Getenv).
func HarnessConfigPath(harness, homeDir, goos string, getenv func(string) string) string {
	canon, ok := NormalizePullHarness(harness)
	if !ok {
		return ""
	}
	goos = effectiveGOOS(goos)
	if getenv == nil {
		getenv = os.Getenv
	}
	home := strings.TrimSpace(homeDir)
	if home == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			home = strings.TrimSpace(uh)
		}
	}
	if home != "" {
		home = filepath.Clean(home)
	}

	switch canon {
	case HarnessCursor:
		if home == "" {
			return ""
		}
		return filepath.Join(home, ".cursor", "mcp.json")
	case HarnessCodex:
		if ch := strings.TrimSpace(getenv("CODEX_HOME")); ch != "" {
			return filepath.Join(filepath.Clean(ch), "config.toml")
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, ".codex", "config.toml")
	case HarnessOpenCode:
		if oc := strings.TrimSpace(getenv("OPENCODE_CONFIG")); oc != "" {
			return filepath.Clean(oc)
		}
		if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(filepath.Clean(xdg), "opencode", "opencode.json")
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, ".config", "opencode", "opencode.json")
	case HarnessChatGPT:
		switch goos {
		case "windows":
			if ch := strings.TrimSpace(getenv("CODEX_HOME")); ch != "" {
				return filepath.Join(filepath.Clean(ch), "config.toml")
			}
			if home == "" {
				return ""
			}
			return filepath.Join(home, ".codex", "config.toml")
		case "darwin":
			if home == "" {
				return ""
			}
			return filepath.Join(home, "Library", "Application Support", "com.openai.chat", "mcp.json")
		default:
			if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
				return filepath.Join(filepath.Clean(xdg), "chatgpt", "mcp.json")
			}
			if home == "" {
				return ""
			}
			return filepath.Join(home, ".config", "chatgpt", "mcp.json")
		}
	case HarnessGrok:
		if gh := strings.TrimSpace(getenv("GROK_HOME")); gh != "" {
			return filepath.Join(filepath.Clean(gh), "config.toml")
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, ".grok", "config.toml")
	default:
		return ""
	}
}

// HarnessInstallOpts configures InstallHarness.
type HarnessInstallOpts struct {
	Harness    string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Args       []string
	Version    string
	Force      bool
	GOOS       string
	Getenv     func(string) string
	Now        func() time.Time
}

// HarnessUninstallOpts configures UninstallHarness.
type HarnessUninstallOpts struct {
	Harness    string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Restore    bool
	Force      bool
	BackupPath string
	GOOS       string
	Getenv     func(string) string
	Now        func() time.Time
}

// HarnessStatusOpts configures CheckHarnessStatus.
type HarnessStatusOpts struct {
	Harness    string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Args       []string
	GOOS       string
	Getenv     func(string) string
}

func resolveHarnessRootDir(homeDir, cfgPath string) string {
	h := strings.TrimSpace(homeDir)
	if h == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			h = strings.TrimSpace(uh)
		}
	}
	if h == "" || strings.TrimSpace(cfgPath) == "" {
		return ""
	}
	absH, err1 := filepath.Abs(h)
	absC, err2 := filepath.Abs(cfgPath)
	if err1 != nil || err2 != nil {
		return ""
	}
	if _, ok := relWithin(absH, absC); !ok {
		return ""
	}
	return filepath.Clean(absH)
}

func relWithin(base, target string) (string, bool) {
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		lb := strings.ToLower(cleanBase)
		lt := strings.ToLower(cleanTarget)
		if lb == lt {
			return ".", true
		}
		sep := string(filepath.Separator)
		prefix := lb
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(lt, prefix) {
			if len(cleanBase) == len(lb) && len(cleanTarget) == len(lt) {
				return cleanTarget[len(prefix):], true
			}
			rel, err := filepath.Rel(lb, lt)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
				return "", false
			}
			return rel, true
		}
		return "", false
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

func buildHarnessTarget(canon, homeDir, configOverride, stateDir, exePath, version string, args []string, goos string, getenv func(string) string, now func() time.Time) Target {
	cfgPath := strings.TrimSpace(configOverride)
	if cfgPath == "" {
		cfgPath = HarnessConfigPath(canon, homeDir, goos, getenv)
	}
	srvName := DefaultServerName
	switch canon {
	case HarnessCodex:
		srvName = CodexServerName
	case HarnessOpenCode:
		srvName = OpenCodeServerName
	case HarnessGrok:
		srvName = GrokServerName
	}
	return Target{
		Harness:    canon,
		ServerName: srvName,
		ConfigPath: cfgPath,
		RootDir:    resolveHarnessRootDir(homeDir, cfgPath),
		StateDir:   stateDir,
		ExePath:    exePath,
		Args:       args,
		Version:    version,
		Now:        now,
	}
}

// InstallHarness installs or updates the a4sx MCP server entry for any pull-only harness.
func InstallHarness(opts HarnessInstallOpts) (InstallResult, error) {
	canon, ok := NormalizePullHarness(opts.Harness)
	if !ok {
		return InstallResult{}, wrapPathErr(ErrInvalidHarness, opts.Harness)
	}
	if canon == HarnessChatGPT && chatGPTTargetIsCodexTOML(opts.GOOS, opts.ConfigPath) {
		target := buildHarnessTarget(HarnessCodex, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, opts.Version, opts.Args, opts.GOOS, opts.Getenv, opts.Now)
		res, err := installCodexTOML(InstallOpts{Target: target, Force: opts.Force})
		if err != nil {
			return res, err
		}
		res.SharedWithCodex = strings.TrimSpace(opts.ConfigPath) == ""
		return res, nil
	}
	target := buildHarnessTarget(canon, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, opts.Version, opts.Args, opts.GOOS, opts.Getenv, opts.Now)
	switch canon {
	case HarnessCodex, HarnessGrok:
		return installCodexTOML(InstallOpts{Target: target, Force: opts.Force})
	case HarnessOpenCode:
		return installOpenCodeJSON(InstallOpts{Target: target, Force: opts.Force})
	default:
		return Install(InstallOpts{Target: target, Force: opts.Force})
	}
}

// preValidateLegacyWindowsChatGPT verifies read-only that the legacy Windows
// %APPDATA%\ChatGPT\mcp.json can be cleaned before mutating Codex's config.toml,
// avoiding half-removed state on malformed JSON, symlinks, or foreign entries.
func preValidateLegacyWindowsChatGPT(legacyTarget Target, force bool) error {
	configPath := legacyTarget.ConfigPath
	if err := CheckParentChainNoSymlink(configPath, legacyTarget.RootDir); err != nil {
		return err
	}
	manifest, _, hasRec, recErr := ReadManifest(legacyTarget.StateDir, legacyTarget.Harness)
	if recErr != nil {
		return recErr
	}
	rawExisting, existed, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize)
	if err != nil {
		return err
	}
	if !existed {
		return nil
	}
	pc, err := parseConfigJSON(rawExisting, configPath)
	if err != nil {
		return err
	}
	rawEntry, hasEntry := pc.rawServers[legacyTarget.ServerName]
	if !pc.hasServers || !hasEntry {
		return nil
	}
	if !force {
		recordHere := hasRec && sameExecutablePath(manifest.ConfigPath, configPath)
		var own ownership
		if exe, err := resolveExePath(legacyTarget.ExePath); err == nil {
			own.programs = append(own.programs, exe)
		}
		if recordHere && manifest.ServerName == legacyTarget.ServerName {
			own.programs = append(own.programs, manifest.Command)
			own.recorded = true
		}
		if !own.coversJSON(rawEntry, true) {
			return wrapPathErr(ErrForeignEntry, configPath)
		}
	}
	return nil
}

// UninstallHarness removes the a4sx MCP server entry (or restores backup) for any pull-only harness.
func UninstallHarness(opts HarnessUninstallOpts) (UninstallResult, error) {
	canon, ok := NormalizePullHarness(opts.Harness)
	if !ok {
		return UninstallResult{}, wrapPathErr(ErrInvalidHarness, opts.Harness)
	}
	if canon == HarnessChatGPT && chatGPTTargetIsCodexTOML(opts.GOOS, opts.ConfigPath) {
		defaultCfg := strings.TrimSpace(opts.ConfigPath) == ""
		var legacyPath string
		var legacyTarget Target
		if defaultCfg && !opts.Restore {
			if legacyPath = legacyWindowsChatGPTConfigPath(opts.HomeDir, opts.Getenv); legacyPath != "" {
				legacyTarget = Target{
					Harness:    HarnessChatGPT,
					ServerName: DefaultServerName,
					ConfigPath: legacyPath,
					RootDir:    resolveHarnessRootDir(opts.HomeDir, legacyPath),
					StateDir:   opts.StateDir,
					ExePath:    opts.ExePath,
					Now:        opts.Now,
				}
				if legacyErr := preValidateLegacyWindowsChatGPT(legacyTarget, opts.Force); legacyErr != nil {
					return UninstallResult{}, fmt.Errorf("couldn't clean the old ChatGPT settings file (%s); it was kept and nothing was changed: %w", legacyPath, legacyErr)
				}
			}
		}
		target := buildHarnessTarget(HarnessCodex, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", nil, opts.GOOS, opts.Getenv, opts.Now)
		res, err := uninstallCodexTOML(UninstallOpts{
			Target:     target,
			Restore:    opts.Restore,
			Force:      opts.Force,
			BackupPath: opts.BackupPath,
		})
		if err != nil {
			return res, err
		}
		res.SharedWithCodex = defaultCfg
		if defaultCfg && !opts.Restore && legacyPath != "" {
			legacyRes, legacyErr := Uninstall(UninstallOpts{
				Target: legacyTarget,
				Force:  opts.Force,
			})
			if legacyErr != nil {
				if res.Removed {
					return res, fmt.Errorf("removed from %s, but couldn't clean the old ChatGPT settings file (%s); it was kept: %w", res.ConfigPath, legacyPath, legacyErr)
				}
				return res, fmt.Errorf("couldn't clean the old ChatGPT settings file (%s); it was kept: %w", legacyPath, legacyErr)
			}
			if !res.Removed && legacyRes.Removed {
				res.Removed = true
				res.ConfigPath = legacyRes.ConfigPath
				res.BackupPath = legacyRes.BackupPath
				res.SharedWithCodex = false
			}
		}
		return res, nil
	}
	target := buildHarnessTarget(canon, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", nil, opts.GOOS, opts.Getenv, opts.Now)
	switch canon {
	case HarnessCodex, HarnessGrok:
		return uninstallCodexTOML(UninstallOpts{
			Target:     target,
			Restore:    opts.Restore,
			Force:      opts.Force,
			BackupPath: opts.BackupPath,
		})
	case HarnessOpenCode:
		return uninstallOpenCodeJSON(UninstallOpts{
			Target:     target,
			Restore:    opts.Restore,
			Force:      opts.Force,
			BackupPath: opts.BackupPath,
		})
	default:
		return Uninstall(UninstallOpts{
			Target:     target,
			Restore:    opts.Restore,
			Force:      opts.Force,
			BackupPath: opts.BackupPath,
		})
	}
}

// CheckHarnessStatus inspects the MCP config for any pull-only harness read-only.
func CheckHarnessStatus(opts HarnessStatusOpts) (Status, error) {
	canon, ok := NormalizePullHarness(opts.Harness)
	if !ok {
		return Status{}, wrapPathErr(ErrInvalidHarness, opts.Harness)
	}
	if canon == HarnessChatGPT && chatGPTTargetIsCodexTOML(opts.GOOS, opts.ConfigPath) {
		target := buildHarnessTarget(HarnessCodex, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", opts.Args, opts.GOOS, opts.Getenv, nil)
		st, err := checkCodexTOMLStatus(StatusOpts{Target: target})
		st.Harness = canon
		st.SharedWithCodex = strings.TrimSpace(opts.ConfigPath) == ""
		return st, err
	}
	target := buildHarnessTarget(canon, opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", opts.Args, opts.GOOS, opts.Getenv, nil)
	switch canon {
	case HarnessCodex, HarnessGrok:
		return checkCodexTOMLStatus(StatusOpts{Target: target})
	case HarnessOpenCode:
		return checkOpenCodeJSONStatus(StatusOpts{Target: target})
	default:
		return CheckStatus(StatusOpts{Target: target})
	}
}
