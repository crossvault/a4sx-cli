package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// ShownWarningsFile is the shared private marker file in <state_home>/a4sx/ used by both
// Go (ipcproxy-go/internal/launch) and Python (cli/amdx.py) to persist show-once warnings
// per person and computer. Keys include warning ID, mesh, and relevant setting so that
// switching mesh or changing the setting shows the warning again.
const ShownWarningsFile = "shown-warnings.json"

type shownWarningsState struct {
	V     int            `json:"v"`
	Shown map[string]int `json:"shown"`
}

func shownWarningsPath() string {
	return filepath.Join(cli.StateA4sx(), ShownWarningsFile)
}

func cleanKeyPart(s string, fallback string) string {
	c := strings.TrimSpace(cli.Clean(s, 96))
	c = strings.ReplaceAll(c, "|", "_")
	if c == "" {
		return fallback
	}
	return c
}

// WarningMeshKey returns the stable mesh identifier for show-once warning keys
// (mesh ID preferred, else mesh name, else "standalone").
func WarningMeshKey(meshID, meshName string) string {
	if v := cleanKeyPart(meshID, ""); v != "" {
		return v
	}
	if v := cleanKeyPart(meshName, ""); v != "" {
		return v
	}
	return "standalone"
}

// ShownWarningKey builds the canonical cross-CLI key "<warning_id>|<mesh_key>|<setting>".
func ShownWarningKey(warningID, meshKey, setting string) string {
	return cleanKeyPart(warningID, "warn") + "|" + cleanKeyPart(meshKey, "standalone") + "|" + cleanKeyPart(setting, "default")
}

// AutoAllowWarningSettingKey returns the normalized setting component for the Claude Code
// unattended-action / auto-allow warning so Go and Python share identical marker keys.
func AutoAllowWarningSettingKey(st autoAllowState) string {
	if st.Default && st.Source == "" {
		mode := cleanKeyPart(st.Mode, "bypassPermissions")
		return "default:" + mode
	}
	srcKind := "other"
	switch {
	case strings.Contains(st.Source, "--auto-allow-ipc-messages"):
		srcKind = "flag"
	case strings.Contains(st.Source, "auto-allow "):
		srcKind = "cell"
	case strings.Contains(st.Source, "config "):
		srcKind = "config"
	case st.Source != "":
		srcKind = cleanKeyPart(st.Source, "other")
	}
	askKind := "cant_tell"
	switch {
	case WorksUnasked(st.Mode):
		askKind = "unasked"
	case st.Mode == ModeUnnamed || st.Mode == ModeUnknown || st.Mode == "":
		askKind = "cant_tell"
	default:
		askKind = "asks"
	}
	return "explicit:" + srcKind + ":" + askKind
}

// readShownWarnings returns the parsed shown map and whether it is safe to update.
// Fail-safe: any error, symlink, non-regular file, or bad schema returns (nil, err)
// or (empty, nil) for missing/corrupt so the caller ALWAYS shows the warning rather
// than suppressing it silently.
func readShownWarnings() (shown map[string]int, writable bool, err error) {
	path := shownWarningsPath()
	raw, rerr := cli.ReadRegularNoFollow(path, 1<<20)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return map[string]int{}, true, nil
		}
		// Unreadable, symlink, FIFO, or permission error: never suppress and never overwrite.
		return nil, false, rerr
	}
	var st shownWarningsState
	if jerr := json.Unmarshal([]byte(raw), &st); jerr != nil || st.V != 1 || st.Shown == nil {
		// Corrupt or unknown schema: show again; allow recovery write if state dir is writable.
		return map[string]int{}, true, jerr
	}
	return st.Shown, true, nil
}

// ShownWarningSeen reports whether key has already been recorded as shown.
// Fail-safe: returns false on any read, permission, symlink, or parse error.
func ShownWarningSeen(key string) bool {
	if key == "" {
		return false
	}
	shown, _, err := readShownWarnings()
	if err != nil || shown == nil {
		return false
	}
	return shown[key] == 1
}

// MarkShownWarning persists key in <state_home>/a4sx/shown-warnings.json with 0600 permissions.
// Fail-safe: refuses to overwrite an unreadable/symlinked file and returns any write error.
func MarkShownWarning(key string) error {
	if key == "" {
		return nil
	}
	shown, writable, rerr := readShownWarnings()
	if !writable {
		if rerr != nil {
			return rerr
		}
		return errors.New("shown warnings file is not writable")
	}
	if shown == nil {
		shown = map[string]int{}
	}
	shown[key] = 1
	dir := cli.StateA4sx()
	if _, serr := os.Stat(dir); errors.Is(serr, os.ErrNotExist) {
		if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(shownWarningsState{V: 1, Shown: shown})
	if err != nil {
		return err
	}
	return cli.WritePrivate(filepath.Join(dir, ShownWarningsFile), append(raw, '\n'))
}

// EmitWarningOnce writes line to w at most once per (key, person, computer) on an interactive
// terminal (TTY). Non-TTY writers still receive the line without consuming the marker so a
// human sees it on their first interactive start. If the state file is unreadable or unwritable,
// the line is always written (fail-safe).
func EmitWarningOnce(w io.Writer, key, line string) bool {
	if w == nil || line == "" {
		return false
	}
	if !isTTY(w) {
		fmt.Fprintln(w, line)
		return true
	}
	if ShownWarningSeen(key) {
		return false
	}
	fmt.Fprintln(w, line)
	_ = MarkShownWarning(key)
	return true
}
