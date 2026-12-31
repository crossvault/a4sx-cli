// Package status is the M3 spike's data layer: it prefers live per-cell state from each proxy's loopback
// GET /v1/status (using the attach state file's bearer token, never exposed outside the HTTP request) and the
// native Go a4sx CLI, falling back cleanly to proxy.log and Python amdx.py only when needed. It has no UI imports.
package status

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// StateHome is where a4sx keeps its state: %LOCALAPPDATA% on Windows, else $XDG_STATE_HOME or ~/.local/state
// (amdx _state_home; $XDG_STATE_HOME wins on every OS).
func StateHome() string {
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return v
		}
		return filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(home, ".local", "state")
}

// A4SX is <state>/a4sx.
func A4SX() string { return filepath.Join(StateHome(), "a4sx") }

// envDefaultOn reports whether an environment flag is enabled (default ON; 0/false/no/off turns it OFF).
func envDefaultOn(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// envDefaultOff reports whether an environment flag is explicitly enabled (default OFF).
func envDefaultOff(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// EnvHelpMeBundle gates the privacy-first "Help me" redacted support bundle (default OFF
// until the packed-archive & redaction code is reviewed; then flip default ON with =0 kill switch).
const EnvHelpMeBundle = "A4SX_HELP_ME_BUNDLE"

// HelpMeBundleEnabled reports whether the "Help me" support bundle feature is enabled.
func HelpMeBundleEnabled() bool {
	return envDefaultOff(EnvHelpMeBundle)
}

// EnvSelfRepair gates self-repair (default ON; =0/false/no/off turns it OFF).
const EnvSelfRepair = "A4SX_SELF_REPAIR"

// SelfRepairEnabled reports whether self-repair actions are enabled (default ON; =0 turns it off).
func SelfRepairEnabled() bool {
	return envDefaultOn(EnvSelfRepair)
}

// ChatGPTAddChatEnabled reports whether the ChatGPT/Codex "+ Add a chat"
// session_index.jsonl discovery and per-chat attach flow is enabled (default ON; =0 turns it off).
func ChatGPTAddChatEnabled() bool {
	return envDefaultOn("A4SX_CHATGPT_ADD_CHAT")
}

// CellsLifecycleEnabled reports whether W1b cells lifecycle & permissions UI
// controls (TTL picker, detach cell, no-replies toggle, explain --cap, peer access filter)
// are enabled (default ON; =0 turns it off).
func CellsLifecycleEnabled() bool {
	return envDefaultOn("A4SX_CELLS_LIFECYCLE_UI")
}

// CodexHomeDir is $CODEX_HOME or ~/.codex.
func CodexHomeDir() string {
	if d := strings.TrimSpace(os.Getenv("CODEX_HOME")); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".codex")
}

// ClaudeSessionsDir is $CLAUDE_CONFIG_DIR/sessions or ~/.claude/sessions (only its <pid>.json records are read).
func ClaudeSessionsDir() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "sessions")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude", "sessions")
}

// AntigravityBrainDir is ~/.gemini/antigravity/brain (metadata-only discovery of active conversations).
func AntigravityBrainDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".gemini", "antigravity", "brain")
}

// readJSON reads a small JSON file (at most limit bytes) into v; false when it is missing, too big or not JSON.
func readJSON(path string, limit int64, v any) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}
