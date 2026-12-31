package main

import (
	"os"
	"strings"
	"sync/atomic"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	envAppLayout4         = "A4SX_APP_LAYOUT4"
	layout4WindowMinWidth = 300
)

// oldLayout is the person's choice "Back to the old view", read once when the app starts: the window's smallest size and
// the page have to agree, so a change counts from the next start.
var oldLayout atomic.Bool

// layout4Enabled reports whether the app shows its new layout (29 Dec 2026: on). The person can go back to the old
// view in Settings for the first two versions. A4SX_APP_LAYOUT4 decides before that choice: 1/true on, 0/false off.
func layout4Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envAppLayout4))) {
	case "1", "true":
		return true
	case "0", "false":
		return false
	}
	return !oldLayout.Load()
}

// windowMinWidth returns the minimum logical window width: 300px in the new layout, 540px in the old view.
func windowMinWidth() int {
	if layout4Enabled() {
		return layout4WindowMinWidth
	}
	return defaultWindowMinWidth
}

// OldLayout reports the saved choice, which can differ from what this run shows.
func (u *UI) OldLayout() bool { return loadUIPrefs(u.statePrefsDir()).OldLayout }

// SetOldLayout saves the choice for the next start.
func (u *UI) SetOldLayout(on bool) map[string]any {
	prefs := loadUIPrefs(u.statePrefsDir())
	prefs.OldLayout = on
	if err := saveUIPrefs(u.statePrefsDir(), prefs); err != nil {
		return map[string]any{"old_layout": u.OldLayout(), "error": "Couldn't save this setting.", "error_detail": status.SanitizeOutputWithLimit(err.Error(), 256)}
	}
	return map[string]any{"old_layout": on}
}
