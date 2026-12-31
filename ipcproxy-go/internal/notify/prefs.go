package notify

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	uiPrefsFileName = "ui-prefs.json"
	uiPrefsMaxBytes = 64 * 1024
)

var (
	errEmptyPrefsDir = errors.New("empty prefs dir")
	errSymlinkRefuse = errors.New("symlink refused")
)

// ReadPref reads the explicit notify_enabled preference from <a4sxDir>/ui-prefs.json
// without following symlinks or reparse points.
//
// Returns:
//   - (true, true)   when ui-prefs.json explicitly sets "notify_enabled": true
//   - (false, true)  when ui-prefs.json explicitly sets "notify_enabled": false
//   - (false, false) when ui-prefs.json is missing, symlinked, non-regular, oversized,
//     malformed, or omits notify_enabled (meaning the user has not been asked yet).
func ReadPref(a4sxDir string) (enabled bool, explicit bool) {
	a4sxDir = strings.TrimSpace(a4sxDir)
	if a4sxDir == "" {
		return false, false
	}
	prefsPath := filepath.Join(a4sxDir, uiPrefsFileName)
	fi, err := os.Lstat(prefsPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(prefsPath) || !fi.Mode().IsRegular() {
		return false, false
	}
	raw, err := cli.ReadRegularNoFollow(prefsPath, uiPrefsMaxBytes)
	if err != nil {
		return false, false
	}
	var doc struct {
		NotifyEnabled *bool `json:"notify_enabled"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc.NotifyEnabled == nil {
		return false, false
	}
	return *doc.NotifyEnabled, true
}

// Enabled reports whether desktop OS notifications are explicitly opted in.
// Always false unless ui-prefs.json sets "notify_enabled": true.
func Enabled(a4sxDir string) bool {
	enabled, explicit := ReadPref(a4sxDir)
	return explicit && enabled
}

// ShouldPromptForConsent reports whether the user has not yet been asked about desktop notifications.
// Implements the "asked once" rule: once notify_enabled is saved as true or false, this returns false.
func ShouldPromptForConsent(a4sxDir string) bool {
	_, explicit := ReadPref(a4sxDir)
	return !explicit
}

// SavePref atomically persists "notify_enabled" in <a4sxDir>/ui-prefs.json (0600),
// preserving any existing keys in ui-prefs.json and refusing symlinked targets.
func SavePref(a4sxDir string, enabled bool) error {
	a4sxDir = strings.TrimSpace(a4sxDir)
	if a4sxDir == "" {
		return errEmptyPrefsDir
	}
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		return err
	}
	prefsPath := filepath.Join(a4sxDir, uiPrefsFileName)
	doc := make(map[string]any)
	if fi, err := os.Lstat(prefsPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(prefsPath) || !fi.Mode().IsRegular() {
			return errSymlinkRefuse
		}
		if raw, rerr := cli.ReadRegularNoFollow(prefsPath, uiPrefsMaxBytes); rerr == nil {
			_ = json.Unmarshal([]byte(raw), &doc)
		}
	}
	doc["notify_enabled"] = enabled

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')

	tmp, err := os.CreateTemp(a4sxDir, ".ui-prefs-*.tmp")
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
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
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
	if err := os.Rename(tmpPath, prefsPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
