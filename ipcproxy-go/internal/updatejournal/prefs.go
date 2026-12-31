package updatejournal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	// RollbackJournalEnv enables the v2 post-update rollback journal when set to "1".
	// Off by default.
	RollbackJournalEnv = "A4SX_ROLLBACK_JOURNAL"

	uiPrefsFileName = "ui-prefs.json"
	uiPrefsMaxBytes = 64 * 1024
)

func resolveDefaultStateA4sx() string {
	if v := strings.TrimSpace(os.Getenv("A4SX_STATE_DIR")); v != "" {
		return filepath.Join(v, cli.BrandSlug)
	}
	return cli.StateA4sx()
}

// BackToLastGoodPref reads the optional explicit back_to_last_good preference from
// <a4sxDir>/ui-prefs.json without following symlinks or reparse points.
//
// Returns:
//   - (true, true)   when ui-prefs.json explicitly sets "back_to_last_good": true
//   - (false, true)  when ui-prefs.json explicitly sets "back_to_last_good": false
//   - (false, false) when ui-prefs.json is missing, symlinked, non-regular, oversized,
//     malformed, or omits the back_to_last_good key.
func BackToLastGoodPref(a4sxDir string) (enabled bool, explicit bool) {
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
		BackToLastGood *bool `json:"back_to_last_good"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc.BackToLastGood == nil {
		return false, false
	}
	return *doc.BackToLastGood, true
}

func stateDirsForJournal(journalPath string) []string {
	var dirs []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		d = filepath.Clean(d)
		for _, existing := range dirs {
			if existing == d {
				return
			}
		}
		dirs = append(dirs, d)
	}
	if jp := strings.TrimSpace(journalPath); jp != "" {
		jDir := filepath.Dir(jp)
		if strings.EqualFold(filepath.Base(jDir), "orchestrator") {
			add(filepath.Dir(jDir))
		}
	}
	add(resolveDefaultStateA4sx())
	return dirs
}

// RollbackEnabledForJournal reports whether v2 post-update rollback journaling is active
// for journalPath (or the default state dir when journalPath is empty):
//   - Always false when A4SX_ROLLBACK_JOURNAL != "1" (inert by default).
//   - When A4SX_ROLLBACK_JOURNAL == "1":
//   - defaults to true when ui-prefs.json is absent or omits back_to_last_good;
//   - respects explicit "back_to_last_good": false (returns false);
//   - returns true when "back_to_last_good": true.
func RollbackEnabledForJournal(journalPath string) bool {
	if os.Getenv(RollbackJournalEnv) != "1" {
		return false
	}
	for _, dir := range stateDirsForJournal(journalPath) {
		enabled, explicit := BackToLastGoodPref(dir)
		if explicit {
			return enabled
		}
	}
	return true
}
