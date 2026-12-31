package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	uiPrefsFilename = "ui-prefs.json"
	uiPrefsMaxBytes = 64 * 1024
)

// uiPrefs holds small, non-secret desktop UI preferences persisted under <state>/a4sx/ui-prefs.json.
type uiPrefs struct {
	StartHidden         bool  `json:"start_hidden"`
	BackToLastGood      bool  `json:"back_to_last_good,omitempty"`
	NotifyEnabled       *bool `json:"notify_enabled,omitempty"`
	ExperimentalUpdates bool  `json:"experimental_updates,omitempty"`
	OldLayout           bool  `json:"old_layout,omitempty"`
}

func uiPrefsPath(a4sxDir string) string {
	return filepath.Join(a4sxDir, uiPrefsFilename)
}

// loadUIPrefs reads ui-prefs.json from a4sxDir; missing, non-regular, oversized, or malformed files return default prefs.
func loadUIPrefs(a4sxDir string) uiPrefs {
	if strings.TrimSpace(a4sxDir) == "" {
		return uiPrefs{}
	}
	f, err := openUIPrefsFile(uiPrefsPath(a4sxDir))
	if err != nil {
		return uiPrefs{}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > uiPrefsMaxBytes {
		return uiPrefs{}
	}
	b, err := io.ReadAll(io.LimitReader(f, uiPrefsMaxBytes+1))
	if err != nil || len(b) > uiPrefsMaxBytes {
		return uiPrefs{}
	}
	var prefs uiPrefs
	if err := json.Unmarshal(b, &prefs); err != nil {
		return uiPrefs{}
	}
	return prefs
}

// saveUIPrefs atomically persists ui-prefs.json inside a4sxDir with 0600 permissions.
func saveUIPrefs(a4sxDir string, prefs uiPrefs) error {
	if strings.TrimSpace(a4sxDir) == "" {
		return errors.New(status.InternalError("state directory is empty"))
	}
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		return err
	}
	var payload any = prefs
	if !prefs.BackToLastGood {
		if _, wasExplicit := updatejournal.BackToLastGoodPref(a4sxDir); wasExplicit {
			falseVal := false
			payload = struct {
				StartHidden         bool  `json:"start_hidden"`
				BackToLastGood      *bool `json:"back_to_last_good"`
				NotifyEnabled       *bool `json:"notify_enabled,omitempty"`
				ExperimentalUpdates bool  `json:"experimental_updates,omitempty"`
				OldLayout           bool  `json:"old_layout,omitempty"`
			}{
				StartHidden:         prefs.StartHidden,
				BackToLastGood:      &falseVal,
				NotifyEnabled:       prefs.NotifyEnabled,
				ExperimentalUpdates: prefs.ExperimentalUpdates,
				OldLayout:           prefs.OldLayout,
			}
		}
	}
	b, err := json.MarshalIndent(payload, "", "  ")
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
	if err := os.Rename(tmpPath, uiPrefsPath(a4sxDir)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func hasFlagIn(args []string, f string) (string, bool) {
	prefix := f + "="
	for i, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix), true
		}
		if a == f {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				return args[i+1], true
			}
			return "", true
		}
	}
	return "", false
}

// shouldStartHidden determines whether the app should start tray-only (without creating a WebView window).
// Precedence: explicit --show (false) > explicit --hidden (true) > persisted prefs.StartHidden.
//
// On a Mac prefs.StartHidden doesn't count. Only the sign-in switch up to 0.1.4 set it there, nothing in the window shows
// it, and it kept the window away when somebody opened the app by hand.
func shouldStartHidden(args []string, prefs uiPrefs, goos string) bool {
	if _, show := hasFlagIn(args, "--show"); show {
		return false
	}
	if _, hidden := hasFlagIn(args, "--hidden"); hidden {
		return true
	}
	return prefs.StartHidden && goos != "darwin"
}
