package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// ManifestVersion is the schema version of install-manifest.json.
	ManifestVersion = 1

	// ManifestFileName is the install record stored inside InstallDir.
	ManifestFileName = "install-manifest.json"

	// RunKeyPath is the Windows per-user autostart registry key.
	RunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

	// RunValueName is the registry value name under RunKeyPath.
	RunValueName = "a4sx"

	// WatchdogTaskPrefix is the closed-allowlist per-user Scheduled Task folder+prefix.
	// Full task names have the shape \a4sx\host-watchdog-<12-hex-user-hash> so multiple
	// Windows users on the same machine never collide.
	WatchdogTaskPrefix = `\a4sx\host-watchdog-`

	maxManifestBytes = 1 << 20
)

var (
	ErrUnsafePath       = errors.New("unsafe_path")
	ErrManifestMissing  = errors.New("manifest_missing")
	ErrManifestInvalid  = errors.New("manifest_invalid")
	ErrKeyDeleteDenied  = errors.New("key_delete_denied")
	ErrStopProxiesReq   = errors.New("stop_proxies_required")
	ErrUnsupportedOS    = errors.New("unsupported_os")
	ErrTaskNameDenied   = errors.New("task_name_denied")
	ErrUnsafeTask       = errors.New("unsafe_task")
	ErrDowngradeRefused = errors.New("downgrade_refused")
	ErrVersionUnknown   = errors.New("version_unknown")
	ErrBundleIncomplete = errors.New("bundle_incomplete")
	ErrChecksumMismatch = errors.New("checksum_mismatch")
	ErrSourceUntrusted  = errors.New("source_untrusted")
)

// ReplaceError reports that the installed program could not be moved aside to <name>.prev. The installed one is unchanged.
type ReplaceError struct {
	Err     error // the rename's own error
	OldRuns bool  // the .prev file is a program that still runs: the reason, not a guess
	Prev    PrevLook
}

// PrevLook is what the system answered about a .prev file, as error numbers; 0: it could be opened.
type PrevLook struct {
	Write int // for writing
	Alone int // for reading, with nobody else having it open (Windows only)
}

func (e *ReplaceError) Error() string { return e.Err.Error() }

func (e *ReplaceError) Unwrap() error { return e.Err }

// RestoreError reports that the install failed AND the version before could not be put back: the new one stays.
type RestoreError struct {
	Err  error // why the install failed
	Undo error
}

func (e *RestoreError) Error() string { return e.Err.Error() }

func (e *RestoreError) Unwrap() error { return e.Err }

// InstallRollbackError wraps an install failure along with whether rolling back
// partial changes succeeded completely (so callers never claim "Nothing was changed."
// when rollback was incomplete).
type InstallRollbackError struct {
	Cause      error
	InstallDir string
	RollbackOK bool
}

func (e *InstallRollbackError) Error() string {
	if e == nil || e.Cause == nil {
		return "install_failed"
	}
	return e.Cause.Error()
}

func (e *InstallRollbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// DowngradeError reports that an existing installation has a newer CLI or app version
// than the source bundle being installed, so nothing was replaced.
type DowngradeError struct {
	Component  string // "cli" or "app"
	Installed  string
	Source     string
	InstallDir string
	MissingApp bool // true when installed CLI is newer than source and app is missing
}

func (e *DowngradeError) Error() string {
	if e == nil {
		return ErrDowngradeRefused.Error()
	}
	return fmt.Sprintf("%s: installed %s %s > source %s in %s", ErrDowngradeRefused, e.Component, e.Installed, e.Source, e.InstallDir)
}

func (e *DowngradeError) Unwrap() error {
	return ErrDowngradeRefused
}

// RegistryEntry records one registry value written by Install.
type RegistryEntry struct {
	Hive  string `json:"hive"`
	Key   string `json:"key"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Manifest records every artifact created by Install so Uninstall removes only what Install wrote.
// Its schema MUST remain strictly identical to CLI 1.0.1/1.0.2 (no extra fields, and at most the
// 3 binaries a4sx, a4sx-mesh, a4sx-watchdog in Files) because released 1.0.1/1.0.2 CLIs parse
// install-manifest.json with DisallowUnknownFields and a closed 3-file allowlist.
// Desktop metadata (cli_version, app_version, file_hashes, a4sx-ipc-proxy) lives in DesktopInstallFileName.
type Manifest struct {
	V                 int             `json:"v"`
	InstalledAt       string          `json:"installed_at"`
	InstallDir        string          `json:"install_dir"`
	ExePath           string          `json:"exe_path"`
	Files             []string        `json:"files"`
	ShortcutPath      string          `json:"shortcut_path,omitempty"`
	PluginDir         string          `json:"plugin_dir,omitempty"`
	MarketplaceDir    string          `json:"marketplace_dir,omitempty"`
	PluginRegistered  bool            `json:"plugin_registered,omitempty"`
	PluginPreExisting bool            `json:"plugin_pre_existing,omitempty"`
	RegistryValues    []RegistryEntry `json:"registry_values,omitempty"`
	ScheduledTask     string          `json:"scheduled_task,omitempty"`
}

func isValidLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllowedBinaryBaseName(name string) bool {
	switch name {
	case ExeName(), ProxyExeName(), TrayExeName(), WatchdogExeName():
		return true
	default:
		if runtime.GOOS == "windows" {
			return strings.EqualFold(name, ExeName()) ||
				strings.EqualFold(name, ProxyExeName()) ||
				strings.EqualFold(name, TrayExeName()) ||
				strings.EqualFold(name, WatchdogExeName())
		}
		return false
	}
}

// ManifestScope defines the closed allowlist of directories/paths that a manifest
// is permitted to reference during Uninstall (preventing tampered-manifest deletions).
type ManifestScope struct {
	InstallDir   string
	StartMenuDir string
	StateDir     string
}

func sameCleanPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// ValidateManifestScope strictly validates every entry in m against the exact closed
// allowlist of paths and HKCU Run value name that Install creates. Any hostile, tampered,
// or out-of-scope path or registry entry is refused with ErrManifestInvalid.
func ValidateManifestScope(m *Manifest, scope ManifestScope) error {
	if m == nil || m.V != ManifestVersion || scope.InstallDir == "" {
		return ErrManifestInvalid
	}
	absInstall, err := filepath.Abs(scope.InstallDir)
	if err != nil {
		return ErrManifestInvalid
	}
	wantExe := filepath.Join(absInstall, ExeName())
	wantTrayExe := filepath.Join(absInstall, TrayExeName())
	wantWatchdog := filepath.Join(absInstall, WatchdogExeName())

	if !sameCleanPath(m.InstallDir, absInstall) {
		return fmt.Errorf("%w: install_dir %q != %q", ErrManifestInvalid, m.InstallDir, absInstall)
	}
	if !sameCleanPath(m.ExePath, wantExe) {
		return fmt.Errorf("%w: exe_path %q != %q", ErrManifestInvalid, m.ExePath, wantExe)
	}
	for _, f := range m.Files {
		if !sameCleanPath(f, wantExe) && !sameCleanPath(f, wantTrayExe) && !sameCleanPath(f, wantWatchdog) {
			return fmt.Errorf("%w: file %q outside allowlist", ErrManifestInvalid, f)
		}
	}

	// Validate shortcut_path if present: must be exactly <StartMenuDir>\a4sx.lnk.
	if m.ShortcutPath != "" {
		smDir := scope.StartMenuDir
		if smDir == "" {
			smDir, _ = DefaultStartMenuDir()
		}
		if smDir == "" {
			return fmt.Errorf("%w: shortcut_path %q", ErrManifestInvalid, m.ShortcutPath)
		}
		absSM, err := filepath.Abs(smDir)
		if err != nil {
			return ErrManifestInvalid
		}
		wantLnk := filepath.Join(absSM, "a4sx.lnk")
		if !sameCleanPath(m.ShortcutPath, wantLnk) {
			return fmt.Errorf("%w: shortcut_path %q != %q", ErrManifestInvalid, m.ShortcutPath, wantLnk)
		}
	}

	// Validate marketplace_dir and plugin_dir if present: must match ccplugin's computed tree under StateDir.
	if m.MarketplaceDir != "" || m.PluginDir != "" {
		stateDir := scope.StateDir
		if stateDir == "" {
			stateDir = ccplugin.StateHome()
		}
		if stateDir == "" {
			return fmt.Errorf("%w: state_dir", ErrManifestInvalid)
		}
		absState, err := filepath.Abs(stateDir)
		if err != nil {
			return ErrManifestInvalid
		}
		wantMkt := filepath.Join(absState, "a4sx", "claude-code-plugin")
		wantPlugin := filepath.Join(wantMkt, "a4sx-mesh")
		if m.MarketplaceDir != "" && !sameCleanPath(m.MarketplaceDir, wantMkt) {
			return fmt.Errorf("%w: marketplace_dir %q != %q", ErrManifestInvalid, m.MarketplaceDir, wantMkt)
		}
		if m.PluginDir != "" && !sameCleanPath(m.PluginDir, wantPlugin) {
			return fmt.Errorf("%w: plugin_dir %q != %q", ErrManifestInvalid, m.PluginDir, wantPlugin)
		}
	}

	// Validate registry_values: ONLY {HKCU, RunKeyPath, RunValueName} is permitted.
	for _, entry := range m.RegistryValues {
		if !strings.EqualFold(entry.Hive, "HKCU") ||
			!strings.EqualFold(entry.Key, RunKeyPath) ||
			!strings.EqualFold(entry.Name, RunValueName) {
			return fmt.Errorf("%w: reg %s\\%s\\%s",
				ErrManifestInvalid, entry.Hive, entry.Key, entry.Name)
		}
	}

	// Validate scheduled_task if present: ONLY a per-user WatchdogTaskPrefix name is permitted.
	if m.ScheduledTask != "" {
		if err := ValidateTaskName(m.ScheduledTask); err != nil {
			return fmt.Errorf("%w: scheduled_task %q", ErrManifestInvalid, m.ScheduledTask)
		}
	}
	return nil
}

// WriteManifest atomically writes m to path using a private temporary file.
func WriteManifest(path string, m *Manifest) error {
	if m == nil || m.V != ManifestVersion || m.InstallDir == "" || m.ExePath == "" {
		return ErrManifestInvalid
	}
	if isReparseOrSymlink(path) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	tmp, err := createPrivateTemp(dir, "a4sx-manifest-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := pf.Replace(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ReadManifest loads and validates install-manifest.json, refusing symlinks and unknown fields.
func ReadManifest(path string) (*Manifest, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrManifestMissing
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	if fi.Size() > maxManifestBytes {
		return nil, ErrManifestInvalid
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrManifestMissing
		}
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, path)
		}
		return nil, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	if ffi.Size() > maxManifestBytes {
		return nil, ErrManifestInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxManifestBytes {
		return nil, ErrManifestInvalid
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrManifestInvalid
	}
	if m.V != ManifestVersion || m.InstallDir == "" || m.ExePath == "" {
		return nil, ErrManifestInvalid
	}
	return &m, nil
}
