// Package cursorplugin manages Cursor's ~/.cursor/mcp.json a4sx_mesh server entry
// and provides read-only workspace discovery from Cursor's globalStorage/storage.json.
package cursorplugin

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

const (
	HarnessName        = "cursor"
	ServerName         = mcpplugin.DefaultServerName
	ConfigDirName      = ".cursor"
	ConfigFileName     = "mcp.json"
	MaxStorageFileSize = mcpplugin.MaxConfigFileSize
)

// ConfigPath returns ~/.cursor/mcp.json for the given home directory across
// Windows, macOS, and Linux. When home is empty, os.UserHomeDir is used.
func ConfigPath(home string) string {
	h := strings.TrimSpace(home)
	if h == "" {
		var err error
		h, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return ""
		}
	}
	return filepath.Join(filepath.Clean(h), ConfigDirName, ConfigFileName)
}

// InstallOpts configures InstallConfig.
type InstallOpts struct {
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Args       []string
	Version    string
	Force      bool
	Now        func() time.Time
}

// UninstallOpts configures UninstallConfig.
type UninstallOpts struct {
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Restore    bool
	Force      bool
	BackupPath string
	Now        func() time.Time
}

// RestoreOpts configures RestoreConfig.
type RestoreOpts struct {
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	BackupPath string
	Force      bool
	Now        func() time.Time
}

// StatusOpts configures Status.
type StatusOpts struct {
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Args       []string
}

func resolveTarget(homeDir, configOverride, stateDir, exePath, version string, args []string, now func() time.Time) mcpplugin.Target {
	cfgPath := strings.TrimSpace(configOverride)
	rootDir := ""
	if cfgPath == "" {
		h := strings.TrimSpace(homeDir)
		if h == "" {
			if uh, err := os.UserHomeDir(); err == nil {
				h = strings.TrimSpace(uh)
			}
		}
		if h != "" {
			rootDir = filepath.Clean(h)
			cfgPath = ConfigPath(rootDir)
		}
	} else if h := strings.TrimSpace(homeDir); h != "" {
		absH, err1 := filepath.Abs(h)
		absC, err2 := filepath.Abs(cfgPath)
		if err1 == nil && err2 == nil {
			relBase, relTarget := absH, absC
			if runtime.GOOS == "windows" {
				relBase = strings.ToLower(relBase)
				relTarget = strings.ToLower(relTarget)
			}
			if rel, err := filepath.Rel(relBase, relTarget); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				rootDir = filepath.Clean(absH)
			}
		}
	}
	return mcpplugin.Target{
		Harness:    HarnessName,
		ServerName: ServerName,
		ConfigPath: cfgPath,
		RootDir:    rootDir,
		StateDir:   stateDir,
		ExePath:    exePath,
		Args:       args,
		Version:    version,
		Now:        now,
	}
}

// InstallConfig installs or updates the a4sx_mesh MCP server entry in Cursor's mcp.json.
func InstallConfig(opts InstallOpts) (mcpplugin.InstallResult, error) {
	return mcpplugin.Install(mcpplugin.InstallOpts{
		Target: resolveTarget(opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, opts.Version, opts.Args, opts.Now),
		Force:  opts.Force,
	})
}

// UninstallConfig removes only a4sx_mesh from Cursor's mcp.json, or restores the pre-edit backup when opts.Restore is true.
func UninstallConfig(opts UninstallOpts) (mcpplugin.UninstallResult, error) {
	return mcpplugin.Uninstall(mcpplugin.UninstallOpts{
		Target:     resolveTarget(opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", nil, opts.Now),
		Restore:    opts.Restore,
		Force:      opts.Force,
		BackupPath: opts.BackupPath,
	})
}

// RestoreConfig restores Cursor's mcp.json from its verified pre-edit backup.
func RestoreConfig(opts RestoreOpts) (mcpplugin.RestoreResult, error) {
	return mcpplugin.Restore(mcpplugin.RestoreOpts{
		Target:     resolveTarget(opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", nil, opts.Now),
		BackupPath: opts.BackupPath,
		Force:      opts.Force,
	})
}

// Status inspects Cursor's mcp.json and install manifest read-only, including command_sha256 drift.
func Status(opts StatusOpts) (mcpplugin.Status, error) {
	return mcpplugin.CheckStatus(mcpplugin.StatusOpts{
		Target: resolveTarget(opts.HomeDir, opts.ConfigPath, opts.StateDir, opts.ExePath, "", opts.Args, nil),
	})
}
