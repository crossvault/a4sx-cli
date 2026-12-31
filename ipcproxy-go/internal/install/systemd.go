package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// WatchdogSystemdUnitName is the per-user Linux systemd service for a4sx-watchdog.
	WatchdogSystemdUnitName = "a4sx-watchdog.service"

	// UpdateSystemdServiceName is the optional per-user Linux self-update oneshot service.
	UpdateSystemdServiceName = "a4sx-update.service"

	// UpdateSystemdTimerName is the optional per-user Linux daily self-update timer.
	UpdateSystemdTimerName = "a4sx-update.timer"

	// DefaultSystemdRestartSec is the systemd RestartSec delay (seconds).
	DefaultSystemdRestartSec = 5

	// SystemdRefusedExitCode is EX_CONFIG (78): systemd RestartPreventExitStatus=78 halts
	// restart loops on permanent configuration, rights, or sign-in refusals.
	SystemdRefusedExitCode = 78

	maxSystemdUnitBytes = 64 << 10
)

var (
	// ErrUnsafeSystemdUnit indicates a symlink, root invocation, invalid unit name, or unsafe path.
	ErrUnsafeSystemdUnit = errors.New("unsafe_systemd_unit")

	// ErrSystemdUnavailable indicates systemctl --user or XDG_RUNTIME_DIR is unavailable.
	ErrSystemdUnavailable = errors.New("systemd_unavailable")

	systemdUnitNameRe = regexp.MustCompile(`^a4sx-(?:(?:watchdog|update|(?:grok|agy|cell)-[A-Za-z0-9._-]{1,80})\.service|update\.timer)$`)
)

// SystemdRunner abstracts systemctl --user and loginctl calls for Linux unit tests.
type SystemdRunner interface {
	DaemonReload() error
	EnableNow(unit string) error
	DisableNow(unit string) error
	TryRestart(unit string) error
	IsActive(unit string) (bool, error)
	CheckLinger(username string) (bool, error)
}

// DeferredSystemdRunner is an optional extension of SystemdRunner that schedules
// asynchronous restarts outside the caller's cgroup (e.g. via systemd-run --user).
type DeferredSystemdRunner interface {
	ScheduleRestart(unit string, delay time.Duration) error
	ScheduleIdleRestart(unit, stateHome, cellName string) error
}

var (
	readSelfCgroupFunc = readSelfCgroup
	isProcessAliveFunc = isProcessAlive
)

// LinuxWatchdogOptions configures installing, uninstalling, or restarting a4sx-watchdog.service.
type LinuxWatchdogOptions struct {
	ExePath    string        // installed a4sx-watchdog or a4sx binary path
	Args       []string      // optional arguments (e.g. ["orchestrate"] when using a4sx directly)
	ConfigHome string        // optional XDG_CONFIG_HOME override (tests)
	Username   string        // optional Linux username override for loginctl linger check (tests)
	Runner     SystemdRunner // optional systemctl/loginctl override (tests)
}

// LinuxWatchdogResult summarizes a Linux systemd --user watchdog operation.
type LinuxWatchdogResult struct {
	UnitName      string
	UnitPath      string
	Installed     bool
	Removed       bool
	Restarted     bool
	LingerEnabled bool
	LingerKnown   bool
	LingerHint    string
}

// ValidateSystemdUnitName enforces the closed a4sx-*.service allowlist.
func ValidateSystemdUnitName(name string) error {
	if !systemdUnitNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("%w: invalid_unit_name", ErrUnsafeSystemdUnit)
	}
	return nil
}

// SystemdEscapeArg escapes a single systemd ExecStart argument (quoted, escaping \, ", %, $).
func SystemdEscapeArg(s string) (string, error) {
	if strings.ContainsAny(s, "\n\r\x00") {
		return "", fmt.Errorf("%w: control_char", ErrUnsafeSystemdUnit)
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(s) + `"`, nil
}

// SystemdEscapeEnv escapes a systemd Environment= assignment (quoted, escaping \, ", %).
// It does NOT double $ because systemd only unescapes $$ in ExecStart, not Environment=.
func SystemdEscapeEnv(s string) (string, error) {
	if strings.ContainsAny(s, "\n\r\x00") {
		return "", fmt.Errorf("%w: control_char", ErrUnsafeSystemdUnit)
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`)
	return `"` + r.Replace(s) + `"`, nil
}

// SystemdUserDir resolves <configHome>/systemd/user (defaulting to $XDG_CONFIG_HOME or ~/.config),
// refusing any symlink along the chain. If create is true, missing directories are created 0700.
func SystemdUserDir(configHome string, create bool) (string, error) {
	cfgRoot := strings.TrimSpace(configHome)
	if cfgRoot == "" {
		cfgRoot = strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	}
	if cfgRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		cfgRoot = filepath.Join(home, ".config")
	}
	cfgRoot, err := filepath.Abs(cfgRoot)
	if err != nil {
		return "", err
	}
	systemdDir := filepath.Join(cfgRoot, "systemd")
	userDir := filepath.Join(systemdDir, "user")
	for _, d := range []string{cfgRoot, systemdDir, userDir} {
		fi, lerr := os.Lstat(d)
		if lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return "", fmt.Errorf("%w: non_dir_or_symlink", ErrUnsafeSystemdUnit)
			}
			continue
		}
		if !os.IsNotExist(lerr) {
			return "", lerr
		}
		if !create {
			return userDir, nil
		}
		if err := os.Mkdir(d, 0o700); err != nil {
			if !os.IsExist(err) {
				return "", err
			}
			fi, lerr := os.Lstat(d)
			if lerr != nil {
				return "", lerr
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return "", fmt.Errorf("%w: non_dir_or_symlink", ErrUnsafeSystemdUnit)
			}
		}
	}
	return userDir, nil
}

// SystemdUnitPath returns the path to unitName inside the user systemd directory.
func SystemdUnitPath(configHome, unitName string, createDir bool) (string, error) {
	if err := ValidateSystemdUnitName(unitName); err != nil {
		return "", err
	}
	dir, err := SystemdUserDir(configHome, createDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, unitName), nil
}

// WatchdogSystemdUnitInstalled reports whether a4sx-watchdog.service exists as a regular non-symlink file.
func WatchdogSystemdUnitInstalled(configHome string) bool {
	p, err := SystemdUnitPath(configHome, WatchdogSystemdUnitName, false)
	if err != nil || p == "" {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0
}

// RenderWatchdogSystemdUnit renders a hardened systemd --user unit for a4sx-watchdog.
// It uses Restart=always with RestartPreventExitStatus=78 so crashes, kills, and clean exits
// during upgrades always recover while permanent config/auth refusals do not spin.
func RenderWatchdogSystemdUnit(exePath string, args ...string) (string, error) {
	if strings.TrimSpace(exePath) == "" || !filepath.IsAbs(exePath) {
		return "", fmt.Errorf("%w: exe_not_absolute", ErrUnsafeSystemdUnit)
	}
	parts := make([]string, 0, 1+len(args))
	escExe, err := SystemdEscapeArg(exePath)
	if err != nil {
		return "", err
	}
	parts = append(parts, escExe)
	for _, a := range args {
		esc, err := SystemdEscapeArg(a)
		if err != nil {
			return "", err
		}
		parts = append(parts, esc)
	}
	execStart := strings.Join(parts, " ")
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=a4sx host watchdog\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("StartLimitIntervalSec=120\n")
	b.WriteString("StartLimitBurst=10\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("StandardInput=null\n")
	b.WriteString("UMask=0077\n")
	b.WriteString("ExecStart=" + execStart + "\n")
	b.WriteString("Restart=always\n")
	b.WriteString(fmt.Sprintf("RestartSec=%d\n", DefaultSystemdRestartSec))
	b.WriteString(fmt.Sprintf("RestartPreventExitStatus=%d\n", SystemdRefusedExitCode))
	b.WriteString("KillMode=process\n")
	b.WriteString("TimeoutStopSec=15\n")
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

func resolveLinuxUsername(override string) string {
	if u := strings.TrimSpace(override); u != "" {
		return u
	}
	if cu, err := user.Current(); err == nil && cu.Username != "" {
		return cu.Username
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return u
	}
	return ""
}

func writePrivateUnitFile(unitPath, body string) error {
	if fi, err := os.Lstat(unitPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: symlink_or_non_regular", ErrUnsafeSystemdUnit)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(unitPath)
	tmp, err := createPrivateTemp(dir, "a4sx-unit-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(body); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, unitPath); err != nil {
		return err
	}
	keep = true
	return nil
}

// InstallLinuxWatchdogUnit installs and enables a4sx-watchdog.service under the user systemd directory.
func InstallLinuxWatchdogUnit(opts LinuxWatchdogOptions) (*LinuxWatchdogResult, error) {
	if euidFunc() == 0 {
		return nil, ErrLaunchAgentRefusedAsRoot
	}
	if err := validateTaskExeSecurity(opts.ExePath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeSystemdUnit, err)
	}
	body, err := RenderWatchdogSystemdUnit(opts.ExePath, opts.Args...)
	if err != nil {
		return nil, err
	}
	unitPath, err := SystemdUnitPath(opts.ConfigHome, WatchdogSystemdUnitName, true)
	if err != nil {
		return nil, err
	}
	if err := writePrivateUnitFile(unitPath, body); err != nil {
		return nil, err
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultSystemdRunner()
	}
	if err := runner.DaemonReload(); err != nil {
		return nil, err
	}
	if err := runner.EnableNow(WatchdogSystemdUnitName); err != nil {
		return nil, err
	}
	res := &LinuxWatchdogResult{
		UnitName:  WatchdogSystemdUnitName,
		UnitPath:  unitPath,
		Installed: true,
	}
	uname := resolveLinuxUsername(opts.Username)
	if uname != "" {
		if linger, lerr := runner.CheckLinger(uname); lerr == nil {
			res.LingerKnown = true
			res.LingerEnabled = linger
			if !linger {
				res.LingerHint = fmt.Sprintf("loginctl enable-linger %s", uname)
			}
		}
	}
	return res, nil
}

// UninstallLinuxWatchdogUnit disables and removes a4sx-watchdog.service idempotently.
func UninstallLinuxWatchdogUnit(opts LinuxWatchdogOptions) (*LinuxWatchdogResult, error) {
	if euidFunc() == 0 {
		return nil, ErrLaunchAgentRefusedAsRoot
	}
	unitPath, err := SystemdUnitPath(opts.ConfigHome, WatchdogSystemdUnitName, false)
	if err != nil {
		return nil, err
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultSystemdRunner()
	}
	_ = runner.DisableNow(WatchdogSystemdUnitName)
	removed := false
	if fi, lerr := os.Lstat(unitPath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: symlink_or_non_regular", ErrUnsafeSystemdUnit)
		}
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		removed = true
	} else if !os.IsNotExist(lerr) {
		return nil, lerr
	}
	_ = runner.DaemonReload()
	return &LinuxWatchdogResult{
		UnitName: WatchdogSystemdUnitName,
		UnitPath: unitPath,
		Removed:  removed,
	}, nil
}

// RestartLinuxWatchdogIfActive cleanly restarts a4sx-watchdog.service after an update if it is active.
func RestartLinuxWatchdogIfActive(opts LinuxWatchdogOptions) (bool, error) {
	if !WatchdogSystemdUnitInstalled(opts.ConfigHome) {
		return false, nil
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultSystemdRunner()
	}
	active, err := runner.IsActive(WatchdogSystemdUnitName)
	if err != nil || !active {
		return false, err
	}
	if err := runner.TryRestart(WatchdogSystemdUnitName); err != nil {
		return false, err
	}
	return true, nil
}

// RebindLinuxCellUnitsMesh updates `--mesh <oldMeshID>` to `--mesh <newMeshID>` in any existing
// per-cell Linux systemd --user unit whose ExecStart tokens match exact cellName AND exact
// oldMeshID, preserving all other harness flags, working directory, and approvals so moving a
// cell to another mesh needs no re-setup.
//
// If oldMeshID is empty (unknown) or equals newMeshID, nothing is modified and nothing is restarted.
func RebindLinuxCellUnitsMesh(configHome, cellName, oldMeshID, newMeshID string, runner SystemdRunner) ([]string, error) {
	cellName = strings.TrimSpace(cellName)
	oldMeshID = strings.TrimSpace(oldMeshID)
	if oldMeshID == "" {
		oldMeshID = "standalone"
	}
	newMeshID = strings.TrimSpace(newMeshID)
	if cellName == "" || newMeshID == "" || oldMeshID == newMeshID {
		return nil, nil
	}
	escNewMesh, err := SystemdEscapeArg(newMeshID)
	if err != nil {
		return nil, err
	}
	escNewMeshEq, err := SystemdEscapeArg("--mesh=" + newMeshID)
	if err != nil {
		return nil, err
	}
	userDir, err := SystemdUserDir(configHome, false)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(userDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var updated []string
	var updatedNames []string
	for _, ent := range entries {
		name := ent.Name()
		if name == WatchdogSystemdUnitName || ValidateSystemdUnitName(name) != nil {
			continue
		}
		unitPath := filepath.Join(userDir, name)
		fi, lerr := os.Lstat(unitPath)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxSystemdUnitBytes {
			continue
		}
		f, oerr := pf.OpenNoFollow(unitPath, os.O_RDONLY, 0)
		if oerr != nil {
			continue
		}
		ffi, ferr := f.Stat()
		if ferr != nil || !ffi.Mode().IsRegular() || ffi.Size() > maxSystemdUnitBytes {
			_ = f.Close()
			continue
		}
		rawBytes, rerr := io.ReadAll(io.LimitReader(f, maxSystemdUnitBytes+1))
		_ = f.Close()
		if rerr != nil || int64(len(rawBytes)) > maxSystemdUnitBytes {
			continue
		}
		orig := string(rawBytes)
		next, changed := rewriteExecStartMesh(orig, cellName, oldMeshID, escNewMesh, escNewMeshEq)
		if !changed {
			continue
		}
		if err := writePrivateUnitFile(unitPath, next); err != nil {
			return updated, err
		}
		updated = append(updated, unitPath)
		updatedNames = append(updatedNames, name)
	}
	if len(updatedNames) > 0 {
		if runner == nil {
			runner = defaultSystemdRunner()
		}
		_ = runner.DaemonReload()
		for _, u := range updatedNames {
			if active, aerr := runner.IsActive(u); aerr == nil && active {
				_ = runner.TryRestart(u)
			}
		}
	}
	return updated, nil
}

type systemdExecToken struct {
	rawStart int
	rawEnd   int
	value    string
}

func unescapeSystemdBackslash(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case 'a':
		return '\a'
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	case 'v':
		return '\v'
	case 's':
		return ' '
	default:
		return c
	}
}

func unescapeSystemdPercentDollar(s string) string {
	if !strings.ContainsAny(s, "%$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if (s[i] == '%' || s[i] == '$') && i+1 < len(s) && s[i+1] == s[i] {
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// UnitStart is what a unit starts, word by word (nil when its text has no line that can be read), and in which folder ("":
// it names none).
func UnitStart(unitText string) (words []string, dir string) {
	for _, ln := range strings.Split(unitText, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if body, ok := strings.CutPrefix(ln, "ExecStart="); ok {
			toks, _ := parseSystemdExecStartTokens(body)
			words = nil
			for _, t := range toks {
				words = append(words, t.value)
			}
		} else if d, ok := strings.CutPrefix(ln, "WorkingDirectory="); ok {
			dir = strings.ReplaceAll(d, "%%", "%")
		}
	}
	return words, dir
}

// parseSystemdExecStartTokens splits the RHS of an ExecStart= line into tokens with exact byte spans,
// handling systemd single/double quotes, backslash escapes, and %% / $$ unescaping.
func parseSystemdExecStartTokens(raw string) ([]systemdExecToken, bool) {
	var toks []systemdExecToken
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		var buf strings.Builder
		var quote byte
		for i < n {
			ch := raw[i]
			if quote == 0 {
				if ch == ' ' || ch == '\t' {
					break
				}
				if ch == '"' || ch == '\'' {
					quote = ch
					i++
					continue
				}
				if ch == '\\' {
					if i+1 >= n {
						return nil, false
					}
					buf.WriteByte(unescapeSystemdBackslash(raw[i+1]))
					i += 2
					continue
				}
				buf.WriteByte(ch)
				i++
			} else {
				if ch == quote {
					quote = 0
					i++
					continue
				}
				if ch == '\\' {
					if i+1 >= n {
						return nil, false
					}
					buf.WriteByte(unescapeSystemdBackslash(raw[i+1]))
					i += 2
					continue
				}
				buf.WriteByte(ch)
				i++
			}
		}
		if quote != 0 {
			return nil, false
		}
		toks = append(toks, systemdExecToken{
			rawStart: start,
			rawEnd:   i,
			value:    unescapeSystemdPercentDollar(buf.String()),
		})
	}
	return toks, true
}

type tokenReplacement struct {
	start int
	end   int
	text  string
}

func rewriteExecStartMesh(unitText, cellName, oldMeshID, escapedNewMesh, escapedNewMeshEq string) (string, bool) {
	lines := strings.Split(unitText, "\n")
	changed := false
	for i, ln := range lines {
		if !strings.HasPrefix(ln, "ExecStart=") {
			continue
		}
		cr := ""
		body := strings.TrimPrefix(ln, "ExecStart=")
		if strings.HasSuffix(body, "\r") {
			body = strings.TrimSuffix(body, "\r")
			cr = "\r"
		}
		toks, ok := parseSystemdExecStartTokens(body)
		if !ok || len(toks) < 2 {
			continue
		}
		cellMatch := false
		var reps []tokenReplacement
		for k := 1; k < len(toks); k++ {
			v := toks[k].value
			if v == "--" {
				break
			}
			switch {
			case v == "--cell" || v == "--as":
				if k+1 < len(toks) {
					if toks[k+1].value == cellName {
						cellMatch = true
					}
					k++
				}
			case v == "--cell="+cellName || v == "--as="+cellName:
				cellMatch = true
			case v == "--mesh":
				if k+1 < len(toks) {
					if toks[k+1].value == oldMeshID {
						reps = append(reps, tokenReplacement{
							start: toks[k+1].rawStart,
							end:   toks[k+1].rawEnd,
							text:  escapedNewMesh,
						})
					}
					k++
				}
			case v == "--mesh="+oldMeshID:
				reps = append(reps, tokenReplacement{
					start: toks[k].rawStart,
					end:   toks[k].rawEnd,
					text:  escapedNewMeshEq,
				})
			}
		}
		if !cellMatch || len(reps) == 0 {
			continue
		}
		newBody := body
		for r := len(reps) - 1; r >= 0; r-- {
			rep := reps[r]
			newBody = newBody[:rep.start] + rep.text + newBody[rep.end:]
		}
		if newBody != body {
			lines[i] = "ExecStart=" + newBody + cr
			changed = true
		}
	}
	if !changed {
		return unitText, false
	}
	return strings.Join(lines, "\n"), true
}

var (
	a4sxExecTokenRe    = regexp.MustCompile(`(^|[\s/"'=])(a4sx(?:-(?:watchdog|recover|mesh|ipc-proxy))?|amdx\.py)([\s"']|$)`)
	unattendedCellName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	systemdEnvKeyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func isA4sxCellUnitName(name string) bool {
	if err := ValidateSystemdUnitName(name); err != nil {
		return false
	}
	return strings.HasSuffix(name, ".service") && (strings.HasPrefix(name, "a4sx-cell-") ||
		strings.HasPrefix(name, "a4sx-grok-") ||
		strings.HasPrefix(name, "a4sx-agy-"))
}

func isA4sxManagedUnitName(name string) bool {
	if err := ValidateSystemdUnitName(name); err != nil {
		return false
	}
	if name == WatchdogSystemdUnitName || name == UpdateSystemdServiceName || name == UpdateSystemdTimerName {
		return true
	}
	return isA4sxCellUnitName(name)
}

func isA4sxOwnedSystemdUnit(content string) bool {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "managed by a4sx") ||
				strings.Contains(lower, "written by a4sx") ||
				strings.Contains(lower, "generated by a4sx") {
				return true
			}
			continue
		}
		if strings.HasPrefix(line, "Description=") {
			desc := strings.TrimSpace(strings.TrimPrefix(line, "Description="))
			if strings.HasPrefix(desc, "a4sx ") || desc == "a4sx" {
				return true
			}
			continue
		}
		if strings.HasPrefix(line, "ExecStart=") {
			rhs := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
			if a4sxExecTokenRe.MatchString(rhs) {
				return true
			}
			continue
		}
	}
	return false
}

// NormalizeUnattendedProgram normalizes a Linux unattended cell program name to its
// canonical program ID and harness name for Claude Code, Codex, OpenCode, and Grok Build.
func NormalizeUnattendedProgram(program string) (canonical string, harness string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(program)) {
	case "claude-code", "claude", "claude-stream":
		return "claude-code", "claude-stream", true
	case "codex", "codex-cli", "codex-desktop":
		return "codex", "codex", true
	case "opencode", "open-code":
		return "opencode", "opencode", true
	case "grok", "grok-build", "grok-cli", "grok-desktop":
		return "grok", "grok", true
	default:
		return "", "", false
	}
}

// CellSystemdUnitName returns the validated systemd --user unit filename for an unattended cell.
func CellSystemdUnitName(program, cellName string) (string, error) {
	canon, _, ok := NormalizeUnattendedProgram(program)
	if !ok {
		return "", fmt.Errorf("%w: unsupported_program", ErrUnsafeSystemdUnit)
	}
	cellName = strings.TrimSpace(cellName)
	if !unattendedCellName.MatchString(cellName) || strings.Contains(cellName, "..") {
		return "", fmt.Errorf("%w: invalid_cell_name", ErrUnsafeSystemdUnit)
	}
	prefix := "a4sx-cell-"
	if canon == "grok" {
		prefix = "a4sx-grok-"
	}
	unit := prefix + cellName + ".service"
	if err := ValidateSystemdUnitName(unit); err != nil {
		return "", err
	}
	return unit, nil
}

// LinuxCellUnitOptions configures rendering and installing a hardened systemd --user cell unit.
type LinuxCellUnitOptions struct {
	Program    string            // claude-code | codex | opencode | grok
	CellName   string            // cell name
	MeshID     string            // mesh id (defaults to "standalone")
	ExePath    string            // absolute path to cell runner or a4sx binary
	Args       []string          // optional explicit ExecStart args; defaults to launch --cell <cell> --mesh <mesh> --harness <harness>
	WorkDir    string            // optional WorkingDirectory (absolute path)
	Env        map[string]string // optional extra Environment= entries
	EnvFile    string            // optional EnvironmentFile=-<path>
	ConfigHome string            // optional XDG_CONFIG_HOME override (tests)
	Username   string            // optional Linux username override for loginctl linger check (tests)
	NoStart    bool              // write unit file only without calling systemctl enable --now
	Runner     SystemdRunner     // optional systemctl/loginctl override (tests)
}

// LinuxCellUnitResult summarizes a Linux systemd --user unattended cell unit install.
type LinuxCellUnitResult struct {
	Program       string
	Harness       string
	CellName      string
	MeshID        string
	UnitName      string
	UnitPath      string
	Installed     bool
	Started       bool
	LingerEnabled bool
	LingerKnown   bool
	LingerHint    string
}

// RenderCellSystemdUnit renders a hardened systemd --user unit for an unattended Linux cell.
// It enforces Restart=on-failure, RestartPreventExitStatus=78 (EX_CONFIG), StandardInput=null,
// UMask=0077, and non-interactive environment variables so a cell never hangs on an invisible prompt.
func RenderCellSystemdUnit(opts LinuxCellUnitOptions) (string, error) {
	canon, harness, ok := NormalizeUnattendedProgram(opts.Program)
	if !ok {
		return "", fmt.Errorf("%w: unsupported_program", ErrUnsafeSystemdUnit)
	}
	cellName := strings.TrimSpace(opts.CellName)
	if !unattendedCellName.MatchString(cellName) || strings.Contains(cellName, "..") {
		return "", fmt.Errorf("%w: invalid_cell_name", ErrUnsafeSystemdUnit)
	}
	meshID := strings.TrimSpace(opts.MeshID)
	if meshID == "" {
		meshID = "standalone"
	}
	if strings.ContainsAny(meshID, "\n\r\x00") {
		return "", fmt.Errorf("%w: control_char", ErrUnsafeSystemdUnit)
	}
	if strings.TrimSpace(opts.ExePath) == "" || !filepath.IsAbs(opts.ExePath) {
		return "", fmt.Errorf("%w: exe_not_absolute", ErrUnsafeSystemdUnit)
	}
	args := opts.Args
	if len(args) == 0 {
		args = []string{"launch", "--cell", cellName, "--mesh", meshID, "--harness", harness}
	}
	parts := make([]string, 0, 1+len(args))
	escExe, err := SystemdEscapeArg(opts.ExePath)
	if err != nil {
		return "", err
	}
	parts = append(parts, escExe)
	for _, a := range args {
		esc, err := SystemdEscapeArg(a)
		if err != nil {
			return "", err
		}
		parts = append(parts, esc)
	}

	var b strings.Builder
	b.WriteString("# Managed by a4sx\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=a4sx unattended " + canon + " cell (" + cellName + ")\n")
	b.WriteString("After=network-online.target " + WatchdogSystemdUnitName + "\n")
	b.WriteString("Wants=" + WatchdogSystemdUnitName + "\n")
	b.WriteString("StartLimitIntervalSec=120\n")
	b.WriteString("StartLimitBurst=10\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("StandardInput=null\n")
	b.WriteString("UMask=0077\n")
	if wd := strings.TrimSpace(opts.WorkDir); wd != "" {
		if !filepath.IsAbs(wd) || strings.ContainsAny(wd, "\n\r\x00") {
			return "", fmt.Errorf("%w: invalid_workdir", ErrUnsafeSystemdUnit)
		}
		b.WriteString("WorkingDirectory=" + strings.ReplaceAll(wd, "%", "%%") + "\n")
	}
	b.WriteString(`Environment="A4SX_NON_INTERACTIVE=1"` + "\n")
	b.WriteString(`Environment="CI=1"` + "\n")
	b.WriteString(`Environment="TERM=dumb"` + "\n")
	if len(opts.Env) > 0 {
		keys := make([]string, 0, len(opts.Env))
		for k := range opts.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !systemdEnvKeyRe.MatchString(k) {
				return "", fmt.Errorf("%w: invalid_env_key", ErrUnsafeSystemdUnit)
			}
			escPair, err := SystemdEscapeEnv(k + "=" + opts.Env[k])
			if err != nil {
				return "", err
			}
			b.WriteString("Environment=" + escPair + "\n")
		}
	}
	if ef := strings.TrimSpace(opts.EnvFile); ef != "" {
		if !filepath.IsAbs(ef) || strings.ContainsAny(ef, "\n\r\x00") {
			return "", fmt.Errorf("%w: invalid_env_file", ErrUnsafeSystemdUnit)
		}
		b.WriteString("EnvironmentFile=-" + strings.ReplaceAll(ef, "%", "%%") + "\n")
	}
	b.WriteString("ExecStart=" + strings.Join(parts, " ") + "\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString(fmt.Sprintf("RestartSec=%d\n", DefaultSystemdRestartSec))
	b.WriteString(fmt.Sprintf("RestartPreventExitStatus=%d\n", SystemdRefusedExitCode))
	b.WriteString("KillMode=process\n")
	b.WriteString("TimeoutStopSec=15\n")
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

// InstallLinuxCellUnit writes and optionally enables a hardened systemd --user cell unit.
func InstallLinuxCellUnit(opts LinuxCellUnitOptions) (*LinuxCellUnitResult, error) {
	if euidFunc() == 0 {
		return nil, ErrLaunchAgentRefusedAsRoot
	}
	if err := validateTaskExeSecurity(opts.ExePath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeSystemdUnit, err)
	}
	canon, harness, ok := NormalizeUnattendedProgram(opts.Program)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported_program", ErrUnsafeSystemdUnit)
	}
	unitName, err := CellSystemdUnitName(canon, opts.CellName)
	if err != nil {
		return nil, err
	}
	meshID := strings.TrimSpace(opts.MeshID)
	if meshID == "" {
		meshID = "standalone"
	}
	body, err := RenderCellSystemdUnit(opts)
	if err != nil {
		return nil, err
	}
	unitPath, err := SystemdUnitPath(opts.ConfigHome, unitName, true)
	if err != nil {
		return nil, err
	}
	if err := writePrivateUnitFile(unitPath, body); err != nil {
		return nil, err
	}
	started := false
	runner := opts.Runner
	if runner == nil && !opts.NoStart {
		runner = defaultSystemdRunner()
	}
	if !opts.NoStart {
		if err := runner.DaemonReload(); err != nil {
			return nil, err
		}
		if err := runner.EnableNow(unitName); err != nil {
			return nil, err
		}
		started = true
	}
	res := &LinuxCellUnitResult{
		Program:   canon,
		Harness:   harness,
		CellName:  strings.TrimSpace(opts.CellName),
		MeshID:    meshID,
		UnitName:  unitName,
		UnitPath:  unitPath,
		Installed: true,
		Started:   started,
	}
	uname := resolveLinuxUsername(opts.Username)
	if uname != "" && runner != nil {
		if linger, lerr := runner.CheckLinger(uname); lerr == nil {
			res.LingerKnown = true
			res.LingerEnabled = linger
			if !linger {
				res.LingerHint = fmt.Sprintf("loginctl enable-linger %s", uname)
			}
		}
	}
	return res, nil
}

// LinuxCellRestartOptions configures safe post-update restarting of Linux cell units.
type LinuxCellRestartOptions struct {
	ConfigHome       string                                // optional XDG_CONFIG_HOME override (tests)
	StateHome        string                                // optional XDG_STATE_HOME override (tests)
	OwnUnit          string                                // optional own-unit override (tests); auto-detected if empty
	OwnCell          string                                // optional own-cell override (tests); defaults to A4SX_CELL
	SelfRestartDelay time.Duration                         // delay before restarting own cell after output (default 2s)
	BusyCheck        func(cellName, stateHome string) bool // optional busy-state probe (tests); defaults to IsLinuxCellUnitBusy
	Runner           SystemdRunner                         // optional systemctl override (tests)
}

// LinuxCellRestartResult summarizes safe post-update Linux cell restarts.
type LinuxCellRestartResult struct {
	Restarted []string // other idle active cell units restarted immediately
	Deferred  []string // busy active cell units marked pending-restart and deferred until idle
	OwnUnit   string   // active own cell unit (if invoked from inside a cell); caller schedules LAST after printing output
}

func cellNameFromSystemdUnit(unit string) string {
	for _, prefix := range []string{"a4sx-cell-", "a4sx-grok-", "a4sx-agy-"} {
		if strings.HasPrefix(unit, prefix) && strings.HasSuffix(unit, ".service") {
			return strings.TrimSuffix(strings.TrimPrefix(unit, prefix), ".service")
		}
	}
	return ""
}

// DetectCurrentLinuxCellUnit returns the a4sx cell systemd unit name that owns the current
// process (from /proc/self/cgroup or A4SX_SYSTEMD_UNIT), or "" if not running inside one.
func DetectCurrentLinuxCellUnit() string {
	if raw := readSelfCgroupFunc(); raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
			cgPath := line
			if len(parts) == 3 {
				cgPath = parts[2]
			}
			for _, seg := range strings.Split(cgPath, "/") {
				seg = strings.TrimSpace(seg)
				if isA4sxCellUnitName(seg) {
					return seg
				}
			}
		}
	}
	if envUnit := strings.TrimSpace(os.Getenv("A4SX_SYSTEMD_UNIT")); isA4sxCellUnitName(envUnit) {
		return envUnit
	}
	return ""
}

func resolveLinuxStateHome(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state")
	}
	return ""
}

func extractUnitEnv(unitContent, key string) string {
	prefix := key + "="
	for _, rawLine := range strings.Split(unitContent, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if !strings.HasPrefix(line, "Environment=") {
			continue
		}
		rhs := strings.TrimSpace(strings.TrimPrefix(line, "Environment="))
		if len(rhs) >= 2 && rhs[0] == '"' && rhs[len(rhs)-1] == '"' {
			rhs = rhs[1 : len(rhs)-1]
			rhs = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `%%`, `%`).Replace(rhs)
		}
		if strings.HasPrefix(rhs, prefix) {
			return strings.TrimPrefix(rhs, prefix)
		}
	}
	return ""
}

func isBusySessionStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "busy", "running", "working", "in_turn", "inprogress", "active":
		return true
	default:
		return false
	}
}

// IsLinuxCellUnitBusy reports whether an unattended Linux cell currently has an active turn
// or busy marker so `a4sx update` does not interrupt a turn in progress.
func IsLinuxCellUnitBusy(cellName, stateHome string) bool {
	cellName = strings.TrimSpace(cellName)
	stateHome = strings.TrimSpace(stateHome)
	if cellName == "" || stateHome == "" || !unattendedCellName.MatchString(cellName) || strings.Contains(cellName, "..") {
		return false
	}
	// 1. Explicit cell busy marker: <stateHome>/a4sx/unattended/<cell>.busy
	busyMarker := filepath.Join(stateHome, "a4sx", "unattended", cellName+".busy")
	if fi, err := os.Lstat(busyMarker); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && fi.Size() <= 4096 {
		if raw, rerr := os.ReadFile(busyMarker); rerr == nil {
			text := strings.TrimSpace(string(raw))
			if text == "" {
				return true
			}
			if pid, perr := strconv.Atoi(text); perr == nil && pid > 0 {
				if isProcessAliveFunc(pid) {
					return true
				}
			} else {
				var doc struct {
					PID int `json:"pid"`
				}
				if jerr := json.Unmarshal(raw, &doc); jerr == nil && doc.PID > 0 {
					if isProcessAliveFunc(doc.PID) {
						return true
					}
				} else {
					return true
				}
			}
		}
	}
	// 2. Harness session status records: <stateHome>/a4sx/harness/<cell>/*/sessions/*.json
	harnessDir := filepath.Join(stateHome, "a4sx", "harness", cellName)
	matches, _ := filepath.Glob(filepath.Join(harnessDir, "*", "sessions", "*.json"))
	for _, p := range matches {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || fi.Size() > maxSystemdUnitBytes {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec struct {
			Status string `json:"status"`
			PID    int    `json:"pid"`
		}
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		if !isBusySessionStatus(rec.Status) {
			continue
		}
		if rec.PID > 0 && !isProcessAliveFunc(rec.PID) {
			continue
		}
		return true
	}
	return false
}

func writePendingRestartMarker(stateHome, cellName, unit string) error {
	stateHome = strings.TrimSpace(stateHome)
	cellName = strings.TrimSpace(cellName)
	if stateHome == "" || cellName == "" || !unattendedCellName.MatchString(cellName) || strings.Contains(cellName, "..") {
		return nil
	}
	a4sxDir := filepath.Join(stateHome, "a4sx")
	unattendedDir := filepath.Join(a4sxDir, "unattended")
	for _, d := range []string{stateHome, a4sxDir, unattendedDir} {
		if fi, err := os.Lstat(d); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("%w: non_dir_or_symlink", ErrUnsafeSystemdUnit)
			}
		} else if os.IsNotExist(err) {
			if mkErr := os.Mkdir(d, 0o700); mkErr != nil && !os.IsExist(mkErr) {
				return mkErr
			}
		} else {
			return err
		}
	}
	markerPath := filepath.Join(unattendedDir, cellName+".pending-restart")
	payload, err := json.Marshal(map[string]string{
		"unit":         unit,
		"cell":         cellName,
		"requested_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	return writePrivateUnitFile(markerPath, string(payload)+"\n")
}

// RestartLinuxCellUnits safely restarts active a4sx-owned per-cell systemd --user units
// after a binary update:
//   - Other idle active cells are restarted immediately.
//   - Busy active cells (mid-turn) are NOT interrupted; a pending-restart marker is written
//     and an asynchronous idle-wait restart is scheduled.
//   - The own cell unit (if `a4sx update` was invoked from inside a cell) is NOT restarted
//     here; it is returned in OwnUnit so the caller can print/flush its result and then
//     schedule the own-cell restart LAST via ScheduleLinuxCellSelfRestart.
func RestartLinuxCellUnits(opts LinuxCellRestartOptions) (*LinuxCellRestartResult, error) {
	res := &LinuxCellRestartResult{}
	userDir, err := SystemdUserDir(opts.ConfigHome, false)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return res, err
	}
	entries, err := os.ReadDir(userDir)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return res, err
	}
	type cellCandidate struct {
		name      string
		cellName  string
		stateHome string
	}
	defaultStateHome := resolveLinuxStateHome(opts.StateHome)
	var candidates []cellCandidate
	for _, ent := range entries {
		name := ent.Name()
		if !isA4sxCellUnitName(name) {
			continue
		}
		unitPath := filepath.Join(userDir, name)
		fi, lerr := os.Lstat(unitPath)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxSystemdUnitBytes {
			continue
		}
		f, oerr := pf.OpenNoFollow(unitPath, os.O_RDONLY, 0)
		if oerr != nil {
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, maxSystemdUnitBytes+1))
		_ = f.Close()
		if rerr != nil || len(raw) > maxSystemdUnitBytes {
			continue
		}
		body := string(raw)
		if !isA4sxOwnedSystemdUnit(body) {
			continue
		}
		unitState := strings.TrimSpace(opts.StateHome)
		if unitState == "" {
			unitState = extractUnitEnv(body, "XDG_STATE_HOME")
		}
		if unitState == "" {
			unitState = defaultStateHome
		}
		candidates = append(candidates, cellCandidate{
			name:      name,
			cellName:  cellNameFromSystemdUnit(name),
			stateHome: unitState,
		})
	}
	if len(candidates) == 0 {
		return res, nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].name < candidates[j].name })

	ownUnit := strings.TrimSpace(opts.OwnUnit)
	if ownUnit == "" {
		ownUnit = DetectCurrentLinuxCellUnit()
	}
	ownCell := strings.TrimSpace(opts.OwnCell)
	if ownCell == "" && ownUnit == "" {
		ownCell = strings.TrimSpace(os.Getenv("A4SX_CELL"))
	}

	runner := opts.Runner
	if runner == nil {
		runner = defaultSystemdRunner()
	}
	busyCheck := opts.BusyCheck
	if busyCheck == nil {
		busyCheck = IsLinuxCellUnitBusy
	}
	deferredRunner, hasDeferredRunner := runner.(DeferredSystemdRunner)

	var firstErr error
	for _, c := range candidates {
		active, aerr := runner.IsActive(c.name)
		if aerr != nil {
			if firstErr == nil {
				firstErr = aerr
			}
			continue
		}
		if !active {
			continue
		}
		if (ownUnit != "" && c.name == ownUnit) || (ownUnit == "" && ownCell != "" && c.cellName == ownCell) {
			res.OwnUnit = c.name
			continue
		}
		if busyCheck(c.cellName, c.stateHome) {
			_ = writePendingRestartMarker(c.stateHome, c.cellName, c.name)
			if hasDeferredRunner {
				if serr := deferredRunner.ScheduleIdleRestart(c.name, c.stateHome, c.cellName); serr != nil && firstErr == nil {
					firstErr = serr
				}
			}
			res.Deferred = append(res.Deferred, c.name)
			continue
		}
		if rerr := runner.TryRestart(c.name); rerr != nil {
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		res.Restarted = append(res.Restarted, c.name)
	}
	return res, firstErr
}

// ScheduleLinuxCellSelfRestart schedules an asynchronous delayed restart of the caller's own
// cell systemd unit so `a4sx update` finishes printing and flushing its result before the
// cell unit is restarted.
func ScheduleLinuxCellSelfRestart(unit string, opts LinuxCellRestartOptions) error {
	if !isA4sxCellUnitName(unit) {
		return fmt.Errorf("%w: invalid_cell_unit", ErrUnsafeSystemdUnit)
	}
	delay := opts.SelfRestartDelay
	if delay <= 0 {
		delay = 2 * time.Second
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultSystemdRunner()
	}
	if dr, ok := runner.(DeferredSystemdRunner); ok {
		return dr.ScheduleRestart(unit, delay)
	}
	return nil
}

// RestartLinuxCellUnitsIfActive restarts active idle a4sx-owned per-cell systemd --user units.
func RestartLinuxCellUnitsIfActive(configHome string, runner SystemdRunner) ([]string, error) {
	res, err := RestartLinuxCellUnits(LinuxCellRestartOptions{
		ConfigHome: configHome,
		Runner:     runner,
	})
	if res == nil {
		return nil, err
	}
	return res.Restarted, err
}
