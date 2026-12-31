package status

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

const (
	// DesktopAutostartID matches Wails AutostartOptions.Identifier ("a4sx-mesh") used by the desktop app.
	DesktopAutostartID    = "a4sx-mesh"
	desktopExeNameWindows = "a4sx-mesh.exe"
	desktopExeNameUnix    = "a4sx-mesh"
	darwinLaunchctlPath   = "/bin/launchctl"
)

// darwinLaunchctlReloadCommands returns the pinned /bin/launchctl argv sequences to
// reload a LaunchAgent plist, matching internal/install/launchagent_darwin.go:
// bootout gui/<uid>/<label>, then bootstrap gui/<uid> <plistPath>.
func darwinLaunchctlReloadCommands(uid int, label, plistPath string) [2][]string {
	domain := fmt.Sprintf("gui/%d", uid)
	service := fmt.Sprintf("gui/%d/%s", uid, label)
	return [2][]string{
		{"bootout", service},
		{"bootstrap", domain, plistPath},
	}
}

// SelfHealDesktopAutostart checks our own desktop autostart entry at startup.
// If the entry is ours, switched on, and the executable it points to no longer exists
// (os.ErrNotExist), it rewrites the entry to the current executable path while preserving
// existing flags and formatting. If the old executable still exists (or stat returns a
// non-NotExist error), or if the entry is missing, disabled, or foreign, it changes nothing.
// On Windows it also changes nothing when other people can change the current app's folder: what is started at every
// sign-in must pass the same check as an installation.
func SelfHealDesktopAutostart(currentExe string) (bool, error) {
	exe := strings.TrimSpace(currentExe)
	if exe == "" {
		var err error
		exe, err = install.DesktopLaunchExecPath()
		if err != nil {
			return false, err
		}
	}
	exe = resolveAutostartExecutable(exe)
	if exe == "" {
		return false, nil
	}
	return selfHealDesktopAutostartOS(exe)
}

func resolveAutostartExecutable(exe string) string {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(exe)
}

// windowsRunStore abstracts HKCU\...\Run and Explorer\StartupApproved\Run for unit testing.
type windowsRunStore interface {
	ReadRunValue(name string) (val string, exists bool, err error)
	WriteRunValue(name, val string) error
	ReadStartupApproved(name string) (data []byte, exists bool, err error)
}

// isWindowsStartupDisabled reports whether a Windows Explorer\StartupApproved\Run binary
// value marks the entry as disabled in Task Manager / Startup Apps.
// Windows uses 0x02/0x06 (even) for enabled and 0x03/0x07 (odd, bit 0 set) for disabled.
func isWindowsStartupDisabled(data []byte) bool {
	return len(data) > 0 && data[0]&1 == 1
}

func healWindowsRunAutostartAll(
	store windowsRunStore,
	valueNames []string,
	currentExe string,
	statFn func(string) (os.FileInfo, error),
	trustedFn func(exe string) bool,
) (bool, error) {
	var (
		anyHealed bool
		errs      []error
	)
	for _, name := range valueNames {
		healed, err := healWindowsRunAutostart(store, name, currentExe, statFn, trustedFn)
		if healed {
			anyHealed = true
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return anyHealed, errors.Join(errs...)
}

func healWindowsRunAutostart(
	store windowsRunStore,
	valueName, currentExe string,
	statFn func(string) (os.FileInfo, error),
	trustedFn func(exe string) bool,
) (bool, error) {
	if store == nil || strings.TrimSpace(valueName) == "" {
		return false, nil
	}
	cur := strings.TrimSpace(currentExe)
	if cur == "" || hasControlRune(cur) || !isWindowsAbsPath(cur) {
		return false, nil
	}
	if statFn == nil {
		statFn = os.Stat
	}

	rawCmd, exists, err := store.ReadRunValue(valueName)
	if err != nil || !exists {
		return false, err
	}

	// Fail closed on non-ErrNotExist StartupApproved read errors, and change nothing
	// when Windows StartupApproved explicitly switched this entry off.
	approved, hasApproved, aerr := store.ReadStartupApproved(valueName)
	if aerr != nil {
		return false, aerr
	}
	if hasApproved && isWindowsStartupDisabled(approved) {
		return false, nil
	}

	oldExe, argsTail, ok := splitWindowsRunCommand(rawCmd)
	if !ok || oldExe == "" || !isWindowsAbsPath(oldExe) {
		return false, nil
	}
	// Verify the entry is ours (basename matches a4sx-mesh.exe case-insensitively).
	if !strings.EqualFold(windowsBaseName(oldExe), desktopExeNameWindows) {
		return false, nil
	}
	if strings.EqualFold(cleanWinPath(oldExe), cleanWinPath(cur)) {
		return false, nil
	}

	// Only rewrite when the old executable genuinely no longer exists (os.ErrNotExist).
	// If it still exists, or stat fails with any other error (e.g. permission/network), change nothing.
	if _, statErr := statFn(oldExe); !errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	}

	if trustedFn == nil || !trustedFn(cur) {
		return false, nil
	}
	newCmd := formatWindowsRunCommand(cur, argsTail)
	if err := store.WriteRunValue(valueName, newCmd); err != nil {
		return false, err
	}
	return true, nil
}

// splitWindowsRunCommand parses the first executable token and preserves any remaining
// argument tail verbatim, matching Wails quoteWindowsArg / CommandLineToArgvW quoting.
func splitWindowsRunCommand(cmd string) (exe, argsTail string, ok bool) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		var b strings.Builder
		backslashes := 0
		for i := 1; i < len(s); i++ {
			c := s[i]
			switch c {
			case '\\':
				backslashes++
			case '"':
				for j := 0; j < backslashes/2; j++ {
					b.WriteByte('\\')
				}
				if backslashes%2 == 1 {
					b.WriteByte('"')
					backslashes = 0
					continue
				}
				// Closing quote of executable token.
				return b.String(), strings.TrimSpace(s[i+1:]), true
			default:
				for j := 0; j < backslashes; j++ {
					b.WriteByte('\\')
				}
				backslashes = 0
				b.WriteByte(c)
			}
		}
		// Unterminated quote: refuse to guess.
		return "", "", false
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], strings.TrimSpace(s[idx+1:]), true
	}
	return s, "", true
}

func formatWindowsRunCommand(exe, argsTail string) string {
	quoted := quoteWindowsRunArg(exe)
	if tail := strings.TrimSpace(argsTail); tail != "" {
		return quoted + " " + tail
	}
	return quoted
}

// quoteWindowsRunArg matches Wails v3 quoteWindowsArg / CommandLineToArgvW quoting rules.
func quoteWindowsRunArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \"\t") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			backslashes++
		case '"':
			for j := 0; j < 2*backslashes; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('\\')
			b.WriteByte('"')
			backslashes = 0
		default:
			for j := 0; j < backslashes; j++ {
				b.WriteByte('\\')
			}
			backslashes = 0
			b.WriteByte(c)
		}
	}
	for j := 0; j < backslashes; j++ {
		b.WriteByte('\\')
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

func isWindowsAbsPath(p string) bool {
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	if len(p) >= 3 && strings.HasPrefix(p, `\\`) && p[2] != '\\' {
		return true
	}
	return false
}

func windowsBaseName(p string) string {
	norm := strings.ReplaceAll(strings.TrimRight(p, `\/`), `\`, "/")
	if norm == "" {
		return ""
	}
	return path.Base(norm)
}

func cleanWinPath(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	// Collapse redundant separators (preserving leading UNC \\).
	unc := strings.HasPrefix(norm, `\\`)
	parts := strings.Split(norm, `\`)
	var out []string
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." && len(out) > 0 && !(len(out) == 1 && len(out[0]) == 2 && out[0][1] == ':') {
			out = out[:len(out)-1]
			continue
		}
		out = append(out, seg)
	}
	res := strings.Join(out, `\`)
	if unc {
		return `\\` + res
	}
	if len(res) == 2 && res[1] == ':' {
		return res + `\`
	}
	return res
}

func healLinuxDesktopAutostart(
	desktopPath, currentExe string,
	statFn func(string) (os.FileInfo, error),
) (bool, error) {
	if strings.TrimSpace(desktopPath) == "" {
		return false, nil
	}
	cur := strings.TrimSpace(currentExe)
	if cur == "" || !strings.HasPrefix(cur, "/") || !isValidDesktopExecToken(cur) {
		return false, nil
	}
	if statFn == nil {
		statFn = os.Stat
	}

	fi, err := os.Lstat(desktopPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return false, nil
	}

	raw, err := os.ReadFile(desktopPath)
	if err != nil {
		return false, err
	}
	content := string(raw)
	lines := strings.Split(content, "\n")

	inDesktopEntry := false
	execIdx := -1
	execVal := ""
	for i, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inDesktopEntry = (line == "[Desktop Entry]")
			continue
		}
		if !inDesktopEntry {
			continue
		}
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "Hidden":
			if strings.EqualFold(val, "true") {
				return false, nil
			}
		case "X-GNOME-Autostart-enabled":
			if strings.EqualFold(val, "false") {
				return false, nil
			}
		case "Exec":
			if execIdx < 0 {
				execIdx = i
				execVal = val
			}
		}
	}
	if execIdx < 0 || execVal == "" {
		return false, nil
	}

	oldExe, argsTail, ok := splitDesktopExecLine(execVal)
	if !ok || oldExe == "" || !strings.HasPrefix(oldExe, "/") {
		return false, nil
	}
	if !isOurDesktopAutostartExe(oldExe) {
		return false, nil
	}
	if path.Clean(oldExe) == path.Clean(cur) {
		return false, nil
	}

	if _, statErr := statFn(oldExe); !errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	}

	newExec := quoteDesktopExecToken(cur)
	if tail := strings.TrimSpace(argsTail); tail != "" {
		newExec += " " + tail
	}
	lines[execIdx] = "Exec=" + newExec
	updated := strings.Join(lines, "\n")
	if err := writeAutostartFileAtomic(desktopPath, []byte(updated), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func isOurDesktopAutostartExe(exe string) bool {
	base := path.Base(path.Clean(exe))
	if base == desktopExeNameUnix {
		return true
	}
	low := strings.ToLower(base)
	if !strings.HasSuffix(low, ".appimage") {
		return false
	}
	return low == desktopExeNameUnix+".appimage" || strings.HasPrefix(base, desktopExeNameUnix+"-")
}

func linuxAutostartDesktopPath() (string, error) {
	cfg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if cfg == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		cfg = filepath.Join(home, ".config")
	}
	return filepath.Join(cfg, "autostart", DesktopAutostartID+".desktop"), nil
}

// AppImageAutostartStatus reads whether the XDG autostart .desktop entry for our desktop app
// (including AppImage launches) is currently enabled.
func AppImageAutostartStatus() (enabled bool, desktopPath string, err error) {
	p, err := linuxAutostartDesktopPath()
	if err != nil {
		return false, "", err
	}
	return readLinuxDesktopAutostartStatus(p)
}

// SetAppImageAutostart writes or removes the XDG autostart .desktop entry pointing at appImagePath
// so Linux AppImage installs never persist an ephemeral /tmp/.mount_* path.
func SetAppImageAutostart(appName, appImagePath string, on bool, args []string) error {
	p, err := linuxAutostartDesktopPath()
	if err != nil {
		return err
	}
	if on {
		return writeLinuxDesktopAutostart(p, appName, appImagePath, args)
	}
	return disableLinuxDesktopAutostart(p)
}

func readLinuxDesktopAutostartStatus(desktopPath string) (enabled bool, foundPath string, err error) {
	if strings.TrimSpace(desktopPath) == "" {
		return false, "", nil
	}
	fi, err := os.Lstat(desktopPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return false, "", errors.New("autostart desktop entry is not a regular file")
	}
	raw, err := os.ReadFile(desktopPath)
	if err != nil {
		return false, "", err
	}
	inDesktopEntry := false
	execVal := ""
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inDesktopEntry = (line == "[Desktop Entry]")
			continue
		}
		if !inDesktopEntry {
			continue
		}
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "Hidden":
			if strings.EqualFold(val, "true") {
				return false, "", nil
			}
		case "X-GNOME-Autostart-enabled":
			if strings.EqualFold(val, "false") {
				return false, "", nil
			}
		case "Exec":
			if execVal == "" {
				execVal = val
			}
		}
	}
	oldExe, _, ok := splitDesktopExecLine(execVal)
	if !ok || oldExe == "" || !strings.HasPrefix(oldExe, "/") || !isOurDesktopAutostartExe(oldExe) {
		return false, "", nil
	}
	return true, desktopPath, nil
}

func writeLinuxDesktopAutostart(desktopPath, appName, exe string, args []string) error {
	if strings.TrimSpace(desktopPath) == "" {
		return errors.New("empty autostart desktop path")
	}
	cur := strings.TrimSpace(exe)
	if cur == "" || !strings.HasPrefix(cur, "/") || !isValidDesktopExecToken(cur) {
		return errors.New("invalid autostart executable path")
	}
	if !isOurDesktopAutostartExe(cur) {
		return errors.New("refusing to write autostart entry for unrecognized executable")
	}
	execParts := []string{quoteDesktopExecToken(cur)}
	for _, a := range args {
		if !isValidDesktopExecToken(a) {
			return errors.New("invalid autostart argument")
		}
		execParts = append(execParts, quoteDesktopExecToken(a))
	}
	name := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(appName, "\r", " "), "\n", " "))
	if name == "" {
		name = desktopExeNameUnix
	}
	body := fmt.Sprintf("[Desktop Entry]\nType=Application\nName=%s\nExec=%s\nX-GNOME-Autostart-enabled=true\nHidden=false\nNoDisplay=false\nTerminal=false\n",
		name, strings.Join(execParts, " "))
	if err := os.MkdirAll(filepath.Dir(desktopPath), 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(desktopPath); err == nil && (!fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0) {
		return errors.New("autostart desktop entry is not a regular file")
	}
	return writeAutostartFileAtomic(desktopPath, []byte(body), 0o644)
}

func disableLinuxDesktopAutostart(desktopPath string) error {
	if strings.TrimSpace(desktopPath) == "" {
		return nil
	}
	enabled, foundPath, err := readLinuxDesktopAutostartStatus(desktopPath)
	if err != nil {
		return err
	}
	if foundPath == "" && !enabled {
		// Check whether a disabled entry belonging to us still exists and should be removed.
		fi, serr := os.Lstat(desktopPath)
		if serr != nil {
			if errors.Is(serr, os.ErrNotExist) {
				return nil
			}
			return serr
		}
		if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("autostart desktop entry is not a regular file")
		}
		raw, rerr := os.ReadFile(desktopPath)
		if rerr != nil {
			return rerr
		}
		inDesktopEntry := false
		for _, rawLine := range strings.Split(string(raw), "\n") {
			line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				inDesktopEntry = (line == "[Desktop Entry]")
				continue
			}
			if !inDesktopEntry {
				continue
			}
			k, v, hasEq := strings.Cut(line, "=")
			if hasEq && strings.TrimSpace(k) == "Exec" {
				if exe, _, ok := splitDesktopExecLine(v); ok && strings.HasPrefix(exe, "/") && isOurDesktopAutostartExe(exe) {
					foundPath = desktopPath
				}
				break
			}
		}
		if foundPath == "" {
			return nil
		}
	}
	if err := os.Remove(foundPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func isValidDesktopExecToken(s string) bool {
	for _, r := range s {
		if r == '\t' || r == ' ' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func splitDesktopExecLine(val string) (exe, argsTail string, ok bool) {
	s := strings.TrimSpace(val)
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i++
				continue
			}
			if s[i] == '"' {
				return strings.ReplaceAll(b.String(), "%%", "%"), strings.TrimSpace(s[i+1:]), true
			}
			b.WriteByte(s[i])
		}
		return "", "", false
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return strings.ReplaceAll(s[:idx], "%%", "%"), strings.TrimSpace(s[idx+1:]), true
	}
	return strings.ReplaceAll(s, "%%", "%"), "", true
}

// quoteDesktopExecToken matches Wails v3 quoteExec per the freedesktop.org Desktop Entry spec,
// also escaping literal '%' as '%%' so desktop launchers never interpret path characters as field codes.
func quoteDesktopExecToken(s string) string {
	needQuote := false
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '%':
			b.WriteString("%%")
		case '"', '`', '$', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
			needQuote = true
		case ' ', '\t':
			b.WriteRune(r)
			needQuote = true
		default:
			b.WriteRune(r)
		}
	}
	if needQuote {
		return `"` + b.String() + `"`
	}
	return b.String()
}

type parsedLaunchAgentPlist struct {
	label       string
	programArgs []string
	runAtLoad   bool
	hasRunLoad  bool
	disabled    bool
}

func parseLaunchAgentPlist(data []byte) (parsedLaunchAgentPlist, bool) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	dec.Strict = false

	var out parsedLaunchAgentPlist
	depth := 0
	inTopDict := false
	inProgArgs := false
	captureKey := false
	lastKey := ""

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, out.label != "" && len(out.programArgs) > 0
			}
			return parsedLaunchAgentPlist{}, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				depth++
				if depth == 1 {
					inTopDict = true
				}
			case "key":
				if inTopDict && depth == 1 {
					captureKey = true
				}
			case "array":
				if inTopDict && depth == 1 && lastKey == "ProgramArguments" {
					inProgArgs = true
				}
			case "string":
				if inTopDict && depth == 1 {
					var s string
					if err := dec.DecodeElement(&s, &t); err != nil {
						return parsedLaunchAgentPlist{}, false
					}
					if inProgArgs {
						out.programArgs = append(out.programArgs, s)
					} else if lastKey == "Label" {
						out.label = s
						lastKey = ""
					}
				}
			case "true":
				if inTopDict && depth == 1 {
					switch lastKey {
					case "RunAtLoad":
						out.runAtLoad = true
						out.hasRunLoad = true
					case "Disabled":
						out.disabled = true
					}
					lastKey = ""
				}
			case "false":
				if inTopDict && depth == 1 {
					switch lastKey {
					case "RunAtLoad":
						out.runAtLoad = false
						out.hasRunLoad = true
					case "Disabled":
						out.disabled = false
					}
					lastKey = ""
				}
			}
		case xml.CharData:
			if captureKey {
				lastKey = strings.TrimSpace(string(t))
				captureKey = false
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "array":
				if inProgArgs {
					inProgArgs = false
					lastKey = ""
				}
			case "dict":
				if depth == 1 {
					inTopDict = false
				}
				if depth > 0 {
					depth--
				}
			}
		}
	}
}

func buildLaunchAgentPlist(label, exe string, args []string) []byte {
	progArgs := make([]string, 0, 1+len(args))
	progArgs = append(progArgs, exe)
	progArgs = append(progArgs, args...)
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	sb.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	sb.WriteString(`<plist version="1.0">` + "\n")
	sb.WriteString("  <dict>\n")
	sb.WriteString("    <key>Label</key>\n")
	sb.WriteString("    <string>" + xmlEscapeText(label) + "</string>\n")
	sb.WriteString("    <key>ProgramArguments</key>\n")
	sb.WriteString("    <array>\n")
	for _, a := range progArgs {
		sb.WriteString("      <string>" + xmlEscapeText(a) + "</string>\n")
	}
	sb.WriteString("    </array>\n")
	sb.WriteString("    <key>RunAtLoad</key>\n")
	sb.WriteString("    <true/>\n")
	sb.WriteString("    <key>KeepAlive</key>\n")
	sb.WriteString("    <false/>\n")
	sb.WriteString("  </dict>\n")
	sb.WriteString("</plist>\n")
	return []byte(sb.String())
}

func xmlEscapeText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// healDarwinLaunchAgentAutostart self-heals a legacy/unbundled Wails LaunchAgent plist
// (~/Library/LaunchAgents/a4sx-mesh.plist) when the app moved to a new path.
// On macOS 13+ bundled .app installs, Wails uses SMAppService.mainAppService (tracked by
// bundle identifier via LaunchServices without a hardcoded path plist), so this file is
// normally absent and this check is an immediate no-op.
func healDarwinLaunchAgentAutostart(
	plistPath, expectedLabel, currentExe string,
	statFn func(string) (os.FileInfo, error),
	reloadFn func(string) error,
) (bool, error) {
	if strings.TrimSpace(plistPath) == "" || strings.TrimSpace(expectedLabel) == "" {
		return false, nil
	}
	cur := strings.TrimSpace(currentExe)
	if cur == "" || !strings.HasPrefix(cur, "/") || hasControlRune(cur) || isMacMoveToAppsPath(cur) {
		return false, nil
	}
	if statFn == nil {
		statFn = os.Stat
	}

	fi, err := os.Lstat(plistPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return false, nil
	}

	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return false, err
	}
	parsed, ok := parseLaunchAgentPlist(raw)
	if !ok {
		return false, nil
	}
	if parsed.label != expectedLabel || parsed.disabled || !parsed.hasRunLoad || !parsed.runAtLoad {
		return false, nil
	}
	oldExe := strings.TrimSpace(parsed.programArgs[0])
	if oldExe == "" || !strings.HasPrefix(oldExe, "/") {
		return false, nil
	}
	if !isOurDesktopAutostartExe(oldExe) {
		return false, nil
	}
	if path.Clean(oldExe) == path.Clean(cur) {
		return false, nil
	}

	if _, statErr := statFn(oldExe); !errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	}

	updated := buildLaunchAgentPlist(parsed.label, cur, parsed.programArgs[1:])
	if err := writeAutostartFileAtomic(plistPath, updated, 0o644); err != nil {
		return false, err
	}
	if reloadFn != nil {
		_ = reloadFn(plistPath)
	}
	return true, nil
}

func writeAutostartFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	n, err := tmp.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		cleanup()
		return fmt.Errorf("replace autostart entry: %w", err)
	}
	return nil
}
