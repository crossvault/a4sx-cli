package status

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// darwinOpenPath pins macOS `open` to the system binary instead of resolving PATH.
	darwinOpenPath = "/usr/bin/open"

	// TextMacAutomationDenied explains how to fix macOS -1743 Automation denial when focusing a window.
	TextMacAutomationDenied = "macOS blocked a4sx from focusing this window. Allow it in System Settings > Privacy & Security > Automation."
)

// isDarwinAutomationDenied reports whether osascript stderr indicates macOS denied Automation (Apple Events)
// permission (error -1743 / "Not authorized to send Apple events").
func isDarwinAutomationDenied(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "(-1743)") ||
		strings.Contains(low, "error -1743") ||
		strings.Contains(low, "not authorized to send apple events")
}

// buildMacOpenFolderCommand returns the executable and argv used to open a folder on goos.
func buildOpenFolderCommand(goos, dir string) (string, []string, error) {
	switch goos {
	case "windows":
		exe, err := windowsExplorerPath()
		if err != nil {
			return "", nil, err
		}
		return exe, []string{dir}, nil
	case "darwin":
		return darwinOpenPath, []string{dir}, nil
	default:
		return "xdg-open", []string{dir}, nil
	}
}

// buildOpenURLCommand returns the executable and argv used to open a URL on goos.
func buildOpenURLCommand(goos, u string) (string, []string, error) {
	switch goos {
	case "windows":
		exe, err := windowsRundll32Path()
		if err != nil {
			return "", nil, err
		}
		return exe, []string{"url.dll,FileProtocolHandler", u}, nil
	case "darwin":
		return darwinOpenPath, []string{u}, nil
	default:
		return "xdg-open", []string{u}, nil
	}
}

// formatMacLstart formats a Unix epoch second the way macOS `ps -o lstart=` does under LC_ALL=C TZ=UTC
// (e.g. "Thu Nov 12 16:21:47 2026" or "Mon Jan  5 09:04:03 2026"), matching ipcproxy-go/internal/pf.
func formatMacLstart(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.ANSIC)
}

// parseMacProcArgs2 parses a macOS KERN_PROCARGS2 sysctl buffer:
// 4-byte little-endian argc, NUL-terminated exec path, NUL padding, then argc NUL-terminated argv strings
// (the environment follows and is never read).
func parseMacProcArgs2(raw []byte) (string, []string, error) {
	if len(raw) < 4 {
		return "", nil, errors.New("short process arguments")
	}
	argc := int(uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24)
	rest := raw[4:]
	i := 0
	for i < len(rest) && rest[i] != 0 {
		i++
	}
	if i >= len(rest) {
		return "", nil, errors.New("no exec path in process arguments")
	}
	exe := string(rest[:i])
	for i < len(rest) && rest[i] == 0 {
		i++
	}
	if argc < 0 || argc > 65536 {
		return "", nil, errors.New("invalid argc in process arguments")
	}
	// Walk strictly argc NUL-terminated argv entries right after the exec path padding;
	// stop immediately at argc entries, an empty boundary, or any envp-shaped entry
	// (which can be reached if a process overwrites argv[0] with NULs) — never scan or split envp.
	args := make([]string, 0, argc)
	rem := rest[i:]
	for n := 0; n < argc; n++ {
		idx := bytes.IndexByte(rem, 0)
		if idx < 0 {
			return "", nil, errors.New("truncated process arguments")
		}
		if idx == 0 {
			break
		}
		arg := string(rem[:idx])
		if looksLikeEnvEntry(arg) {
			break
		}
		args = append(args, arg)
		rem = rem[idx+1:]
	}
	return exe, args, nil
}

func looksLikeEnvEntry(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	key := s[:eq]
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i == 0 && c >= '0' && c <= '9' {
			return false
		}
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// allowedDarwinFocusApps is the static allowlist of macOS System Events process names that may be activated
// as a harness fallback when direct PID / ancestor activation does not find a GUI process.
var allowedDarwinFocusApps = map[string]bool{
	"Antigravity":        true,
	"ChatGPT":            true,
	"Claude":             true,
	"Codex":              true,
	"Cursor":             true,
	"Visual Studio Code": true,
	"iTerm2":             true,
	"Terminal":           true,
	"Warp":               true,
	"Ghostty":            true,
}

// darwinHarnessProcessNames returns the ordered allowlisted macOS process names for a harness.
func darwinHarnessProcessNames(harness string) []string {
	h := strings.ToLower(strings.TrimSpace(harness))
	if h == "" {
		return nil
	}
	switch {
	case IsAgyHarness(h):
		return []string{"Antigravity"}
	case IsCursorHarness(h):
		return []string{"Cursor"}
	case IsChatGPTHarness(h):
		return []string{"ChatGPT"}
	case IsCodexHarness(h):
		return []string{"Codex", "iTerm2", "Terminal", "Warp", "Ghostty"}
	case IsClaudeHarness(h):
		return []string{"Claude", "Visual Studio Code", "iTerm2", "Terminal"}
	case IsOpenCodeHarness(h), IsGrokHarness(h):
		return []string{"iTerm2", "Terminal", "Warp", "Ghostty"}
	default:
		return nil
	}
}

// buildMacFocusPIDScript validates pid as a positive 32-bit integer and returns a fixed AppleScript snippet
// for `/usr/bin/osascript -e` with zero shell interpolation.
func buildMacFocusPIDScript(pid int) (string, error) {
	if pid <= 0 || pid > math.MaxInt32 {
		return "", errors.New("invalid target PID")
	}
	return fmt.Sprintf(`tell application "System Events" to set frontmost of first process whose unix id is %d to true`, pid), nil
}

// buildMacFocusAppScript validates appName against the static allowlist and returns a fixed AppleScript snippet
// for `/usr/bin/osascript -e` that only activates an already-running process (never launches closed apps).
func buildMacFocusAppScript(appName string) (string, error) {
	if !allowedDarwinFocusApps[appName] {
		return "", errors.New("unsupported macOS application name")
	}
	return fmt.Sprintf(`tell application "System Events" to set frontmost of first process whose name is %q to true`, appName), nil
}
