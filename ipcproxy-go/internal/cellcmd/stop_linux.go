//go:build linux

package cellcmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

const (
	grokWorkerHarness       = "grok-worker"
	agyHarness              = "agy"
	grokWorkerSystemdPrefix = "a4sx-grok-worker-"
	agySystemdPrefix        = "a4sx-agy-"
)

var (
	systemdA4sxUnitRE = regexp.MustCompile(`^a4sx-[A-Za-z0-9._@-]+\.service$`)
	systemdA4sxInRE   = regexp.MustCompile(`a4sx-[A-Za-z0-9._@-]+\.service`)
	unitSafeNameRE    = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
	unitShortIIDRE    = regexp.MustCompile(`[^a-zA-Z0-9]`)
)

// systemctlFn runs `systemctl --user <args...>` and returns trimmed stdout and whether the command
// succeeded (ran with exit code 0). If ran is false, systemctl could not be invoked (missing binary,
// no XDG_RUNTIME_DIR, timeout, or exec error).
type systemctlFn func(args ...string) (out string, ran bool, ok bool)

func isLinuxStop() bool { return true }

func defaultSystemctl(timeout time.Duration) systemctlFn {
	return func(args ...string) (string, bool, bool) {
		if os.Getenv("XDG_RUNTIME_DIR") == "" {
			return "", false, false
		}
		sc, err := exec.LookPath("systemctl")
		if err != nil {
			return "", false, false
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		full := append([]string{"--user"}, args...)
		cmd := exec.CommandContext(ctx, sc, full...)
		cmd.Stdin = nil
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && ctx.Err() == nil {
				return string(out), true, false
			}
			return "", false, false
		}
		return string(out), true, true
	}
}

func linuxSafeUnitName(cellName string, maxLen int) string {
	s := strings.Trim(unitSafeNameRE.ReplaceAllString(cellName, "-"), "-")
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	if s == "" {
		return "cell"
	}
	return s
}

func linuxShortUnitIID(iid string) string {
	body := strings.TrimPrefix(strings.TrimSpace(iid), "ins_")
	s := unitShortIIDRE.ReplaceAllString(body, "")
	if len(s) > 8 {
		s = s[:8]
	}
	if s == "" {
		return "0"
	}
	return s
}

func linuxAgyUnitName(cellName, iid string) string {
	iid = strings.TrimSpace(iid)
	if iid != "" {
		return agySystemdPrefix + linuxSafeUnitName(cellName, 32) + "-" + linuxShortUnitIID(iid) + ".service"
	}
	return agySystemdPrefix + linuxSafeUnitName(cellName, 48) + ".service"
}

func linuxGrokWorkerUnitName(cellName, iid string) string {
	return grokWorkerSystemdPrefix + linuxSafeUnitName(cellName, 32) + "-" + linuxShortUnitIID(iid) + ".service"
}

func linuxCellSystemdUnits(c cli.Cell) []string {
	var units []string
	add := func(u string) {
		for _, prev := range units {
			if prev == u {
				return
			}
		}
		units = append(units, u)
	}
	name := strings.TrimSpace(c.Name)
	iid := strings.TrimSpace(c.InstanceID)
	if name == "" {
		return units
	}
	if iid != "" {
		add(linuxAgyUnitName(name, iid))
	}
	add(linuxAgyUnitName(name, ""))
	if iid != "" {
		add(linuxGrokWorkerUnitName(name, iid))
	}
	return units
}

func linuxPIDSystemdUnitFromFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 65536)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if m := systemdA4sxInRE.FindString(parts[2]); m != "" {
			return m
		}
	}
	return ""
}

func linuxPIDSystemdUnit(pid int) string {
	if pid <= 0 {
		return ""
	}
	return linuxPIDSystemdUnitFromFile(fmt.Sprintf("/proc/%d/cgroup", pid))
}

func linuxSystemdUserDirExisting() string {
	cfgRoot := os.Getenv("XDG_CONFIG_HOME")
	if cfgRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		cfgRoot = filepath.Join(home, ".config")
	}
	abs, err := filepath.Abs(cfgRoot)
	if err != nil {
		return ""
	}
	userDir := filepath.Join(abs, "systemd", "user")
	fi, err := os.Lstat(userDir)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return ""
	}
	return userDir
}

func linuxSystemctlUnitMainPID(unit string, sc systemctlFn) int {
	if unit == "" || !systemdA4sxUnitRE.MatchString(unit) {
		return 0
	}
	if sc == nil {
		sc = defaultSystemctl(10 * time.Second)
	}
	out, ran, ok := sc("show", "-p", "MainPID", "--value", unit)
	if !ran || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func linuxUnitForLaunchPID(pid int, c cli.Cell, sc systemctlFn, cgroupPath string) string {
	candidates := linuxCellSystemdUnits(c)
	var unit string
	if cgroupPath != "" {
		unit = linuxPIDSystemdUnitFromFile(cgroupPath)
	} else {
		unit = linuxPIDSystemdUnit(pid)
	}
	if unit != "" {
		for _, cand := range candidates {
			if unit == cand {
				return unit
			}
		}
		if linuxSystemctlUnitMainPID(unit, sc) == pid {
			return unit
		}
		return ""
	}
	if len(candidates) == 0 {
		return ""
	}
	udir := linuxSystemdUserDirExisting()
	for _, cand := range candidates {
		if udir != "" && sc == nil {
			fi, err := os.Stat(filepath.Join(udir, cand))
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
		}
		if linuxSystemctlUnitMainPID(cand, sc) == pid {
			return cand
		}
	}
	return ""
}

func linuxSystemctlStopUnit(unit string, sc systemctlFn) bool {
	if unit == "" || !systemdA4sxUnitRE.MatchString(unit) {
		return false
	}
	if sc == nil {
		sc = defaultSystemctl(20 * time.Second)
	}
	_, ran, ok := sc("stop", unit)
	return ran && ok
}

func linuxCellEnabledAutostartUnits(c cli.Cell, detectedUnit, unitDir string, sc systemctlFn) []string {
	var candidates []string
	add := func(u string) {
		for _, prev := range candidates {
			if prev == u {
				return
			}
		}
		candidates = append(candidates, u)
	}
	if detectedUnit != "" && systemdA4sxUnitRE.MatchString(detectedUnit) {
		add(detectedUnit)
	}
	for _, u := range linuxCellSystemdUnits(c) {
		add(u)
	}
	udir := unitDir
	if udir == "" {
		udir = linuxSystemdUserDirExisting()
	}
	var enabled []string
	for _, u := range candidates {
		unitExists := false
		if udir != "" {
			if fi, err := os.Lstat(filepath.Join(udir, u)); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
				unitExists = true
			}
		}
		if !unitExists && u != detectedUnit && sc == nil {
			continue
		}
		var state string
		hasState := false
		q := sc
		if q == nil {
			q = defaultSystemctl(10 * time.Second)
		}
		out, ran, _ := q("is-enabled", u)
		if ran {
			state = strings.ToLower(strings.TrimSpace(out))
			hasState = true
		}
		switch state {
		case "enabled", "enabled-runtime", "linked", "linked-runtime":
			enabled = append(enabled, u)
		default:
			if !hasState && udir != "" && unitExists {
				wantsLink := filepath.Join(udir, "default.target.wants", u)
				if _, err := os.Lstat(wantsLink); err == nil {
					enabled = append(enabled, u)
				}
			}
		}
	}
	return enabled
}

// grokWorkerStartCmd is the command that starts a stopped Grok worker again: the one its autostart runs, because this
// client can't start one; and in its folder, because in another one it is refused. Without --grok-worker-as-allowed: a start
// with that counts as automatic, and is refused while the cell is stopped. When the unit can't be read or shown, the flags
// alone.
func grokWorkerStartCmd(name, meshArg, unitDir, unit string) string {
	if unitDir == "" {
		unitDir = linuxSystemdUserDirExisting()
	}
	var b []byte
	if unitDir != "" {
		b, _ = os.ReadFile(filepath.Join(unitDir, unit))
	}
	args, dir := install.UnitStart(string(b))
	var words []string
	for _, a := range args {
		if a != "--grok-worker-as-allowed" {
			words = append(words, shellQuote(a))
		}
	}
	cmd := strings.Join(words, " ")
	if dir != "" {
		cmd = "cd " + shellQuote(dir) + " && " + cmd
	}
	if i := slices.Index(args, "--cell"); i < 0 || i+1 >= len(args) || args[i+1] != name || !slices.Contains(args, "--grok-worker") ||
		strings.ContainsFunc(cmd, func(r rune) bool { return r == '`' || !unicode.IsPrint(r) }) {
		return strings.Join([]string{cli.Prog, "launch", "--cell", name, "--mesh", meshArg, "--harness", "grok", "--grok-worker"}, " ")
	}
	return cmd
}

func linuxCellStopAutostartNote(c cli.Cell, detectedUnit, unitDir string, sc systemctlFn) string {
	enabled := linuxCellEnabledAutostartUnits(c, detectedUnit, unitDir, sc)
	if len(enabled) > 0 {
		u := enabled[0]
		meshArg := strings.TrimSpace(c.MeshID)
		if meshArg == "" {
			meshArg = "standalone"
		}
		restartHint := ""
		switch {
		case strings.HasPrefix(u, agySystemdPrefix): // this client starts no Antigravity cell
			restartHint = fmt.Sprintf(
				" To start it again yourself, with the Python a4sx: `%s launch --cell %s --mesh %s --harness %s --agy-auth own-signin --agy-signin-home %s` "+
					"(plain `systemctl --user start %s` is refused while stopped).",
				cli.Prog, c.Name, meshArg, agyHarness, AgySigninHome(c.InstanceID), u,
			)
		case strings.HasPrefix(u, grokWorkerSystemdPrefix):
			restartHint = fmt.Sprintf(
				" To start it again yourself: `%s` "+
					"(plain `systemctl --user start %s` is refused while stopped).",
				grokWorkerStartCmd(c.Name, meshArg, unitDir, u), u,
			)
		}
		return fmt.Sprintf(
			"Autostart (%s) is still enabled: «%s» will stay stopped until you start it manually, "+
				"and will start again on next sign-in/reboot once restarted.%s "+
				"To switch autostart off: `systemctl --user disable --now %s`.",
			u, c.Name, restartHint, u,
		)
	}
	return fmt.Sprintf("Autostart is off: «%s» will not come back at the next restart of this computer.", c.Name)
}

func isUnattendedLinuxCell(t cli.RunningCell, unit string) bool {
	hk := strings.TrimSpace(t.HarnessKind)
	if hk == grokWorkerHarness || hk == agyHarness {
		return true
	}
	return hk == "" && unit != "" && (strings.HasPrefix(unit, grokWorkerSystemdPrefix) || strings.HasPrefix(unit, agySystemdPrefix))
}

func stopSignalLinux(s cli.Streams, c cli.Cell, t cli.RunningCell, sc systemctlFn, cgroupPath, unitDir string) (int, error) {
	pid := t.LauncherPid
	unit := linuxUnitForLaunchPID(pid, c, sc, cgroupPath)
	// Never stop a systemd unit if the verified launch pid is no longer the same process.
	if unit != "" {
		if p := cli.Proc(pid); p == nil || p.Start != t.LauncherStart {
			unit = ""
		}
	}
	iid := strings.TrimSpace(c.InstanceID)
	wroteStopMark := false
	if isUnattendedLinuxCell(t, unit) && iid != "" && cli.MeshInsIDRE.MatchString(iid) {
		if !ccattach.Stopped(iid) {
			if err := setStopMarkLocked(iid, true); err == nil {
				wroteStopMark = true
			}
		}
	}
	unitStopped := unit != "" && linuxSystemctlStopUnit(unit, sc)
	if unitStopped {
		if p := cli.Proc(pid); p != nil && p.Start == t.LauncherStart {
			_ = cli.SignalVerified(pid, t.LauncherStart)
		}
	} else {
		if e := cli.SignalVerified(pid, t.LauncherStart); e != "" {
			if wroteStopMark {
				_ = setStopMarkLocked(iid, false)
			}
			return 0, refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", strconv.Itoa(pid), "err", e))
		}
	}
	s.Println(cli.Format(cli.MeshTextStopSent, "name", c.Name, "pid", strconv.Itoa(pid)))
	end := time.Now().Add(stopWait)
	for time.Now().Before(end) {
		if p := cli.Proc(pid); p == nil || p.Start != t.LauncherStart {
			s.Println(cli.Format(cli.MeshTextStopDone, "name", c.Name))
			if note := linuxCellStopAutostartNote(c, unit, unitDir, sc); note != "" {
				s.Println(note)
			}
			return 0, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Eprintln(cli.Prog + ": " + cli.Format(cli.MeshTextStopStill, "prog", cli.Prog, "name", c.Name,
		"pid", strconv.Itoa(pid), "s", strconv.Itoa(int(stopWait/time.Second))))
	return 1, nil
}

func stopSignalPlatformPOSIX(s cli.Streams, c cli.Cell, t cli.RunningCell) (int, error) {
	return stopSignalLinux(s, c, t, nil, "", "")
}
