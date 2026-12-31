//go:build linux

package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type linuxSystemdRunner struct{}

func defaultSystemdRunner() SystemdRunner {
	mustNotUseRealSideEffect("SystemdRunner (systemctl --user)")
	return linuxSystemdRunner{}
}

func readSelfCgroup() string {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	return string(raw)
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func (linuxSystemdRunner) runSystemctl(args ...string) (string, error) {
	if strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")) == "" {
		return "", fmt.Errorf("%w: XDG_RUNTIME_DIR_unset", ErrSystemdUnavailable)
	}
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return "", fmt.Errorf("%w: systemctl_not_found", ErrSystemdUnavailable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sc, append([]string{"--user"}, args...)...)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (r linuxSystemdRunner) DaemonReload() error {
	_, err := r.runSystemctl("daemon-reload")
	return err
}

func (r linuxSystemdRunner) EnableNow(unit string) error {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return err
	}
	_, err := r.runSystemctl("enable", "--now", unit)
	return err
}

func (r linuxSystemdRunner) DisableNow(unit string) error {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return err
	}
	_, err := r.runSystemctl("disable", "--now", unit)
	return err
}

func (r linuxSystemdRunner) TryRestart(unit string) error {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return err
	}
	_, err := r.runSystemctl("try-restart", unit)
	return err
}

func (r linuxSystemdRunner) IsActive(unit string) (bool, error) {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return false, err
	}
	out, err := r.runSystemctl("is-active", unit)
	if err != nil {
		if strings.TrimSpace(out) == "inactive" || strings.TrimSpace(out) == "failed" {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(out) == "active", nil
}

const systemdDelayedRestartScript = `sleep "$1"; exec "$2" --user try-restart "$3"`

const systemdIdleRestartScript = `unit="$1"; state="$2"; cell="$3"; sc="$4"
bf="$state/a4sx/unattended/$cell.busy"
pf="$state/a4sx/unattended/$cell.pending-restart"
i=0
while [ "$i" -lt 1800 ]; do
  b=0
  if [ -f "$bf" ] && [ ! -L "$bf" ]; then
    p="$(tr -cd 0-9 < "$bf" | head -c 16)"
    if [ -z "$p" ] || kill -0 "$p" 2>/dev/null; then
      b=1
    fi
  fi
  if [ "$b" -eq 0 ]; then
    for sf in "$state/a4sx/harness/$cell"/*/sessions/*.json; do
      [ -f "$sf" ] && [ ! -L "$sf" ] || continue
      if grep -Eqi '"status"[[:space:]]*:[[:space:]]*"(busy|running|working|in_turn|inprogress|active)"' "$sf" 2>/dev/null; then
        b=1
        break
      fi
    done
  fi
  if [ "$b" -eq 0 ]; then
    rm -f "$pf" 2>/dev/null || true
    exec "$sc" --user try-restart "$unit"
  fi
  sleep 1
  i=$((i + 1))
done`

func (linuxSystemdRunner) ScheduleRestart(unit string, delay time.Duration) error {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return err
	}
	if strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")) == "" {
		return fmt.Errorf("%w: XDG_RUNTIME_DIR_unset", ErrSystemdUnavailable)
	}
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("%w: systemctl_not_found", ErrSystemdUnavailable)
	}
	delaySec := int(delay.Seconds())
	if delaySec < 1 {
		delaySec = 1
	}
	if sr, serr := exec.LookPath("systemd-run"); serr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		transientName := fmt.Sprintf("a4sx-self-restart-%d", time.Now().UnixNano())
		cmd := exec.CommandContext(ctx, sr, "--user",
			"--on-active="+strconv.Itoa(delaySec)+"s",
			"--collect",
			"--no-block",
			"--unit="+transientName,
			sc, "--user", "try-restart", unit,
		)
		cmd.Stdin = nil
		if _, runErr := cmd.CombinedOutput(); runErr == nil {
			return nil
		}
	}
	cmd := exec.Command("/bin/sh", "-c", systemdDelayedRestartScript, "_", strconv.Itoa(delaySec), sc, unit)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

func (linuxSystemdRunner) ScheduleIdleRestart(unit, stateHome, cellName string) error {
	if err := ValidateSystemdUnitName(unit); err != nil {
		return err
	}
	if !unattendedCellName.MatchString(cellName) || strings.Contains(cellName, "..") {
		return fmt.Errorf("%w: invalid_cell_name", ErrUnsafeSystemdUnit)
	}
	if strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")) == "" {
		return fmt.Errorf("%w: XDG_RUNTIME_DIR_unset", ErrSystemdUnavailable)
	}
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("%w: systemctl_not_found", ErrSystemdUnavailable)
	}
	if sr, serr := exec.LookPath("systemd-run"); serr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		transientName := fmt.Sprintf("a4sx-idle-restart-%d", time.Now().UnixNano())
		cmd := exec.CommandContext(ctx, sr, "--user",
			"--collect",
			"--no-block",
			"--unit="+transientName,
			"/bin/sh", "-c", systemdIdleRestartScript, "_", unit, stateHome, cellName, sc,
		)
		cmd.Stdin = nil
		if _, runErr := cmd.CombinedOutput(); runErr == nil {
			return nil
		}
	}
	cmd := exec.Command("/bin/sh", "-c", systemdIdleRestartScript, "_", unit, stateHome, cellName, sc)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

func (linuxSystemdRunner) CheckLinger(username string) (bool, error) {
	lc, err := exec.LookPath("loginctl")
	if err != nil {
		return false, fmt.Errorf("%w: loginctl_not_found", ErrSystemdUnavailable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, lc, "show-user", username, "-p", "Linger", "--value")
	cmd.Stdin = nil
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(string(out)), "yes"), nil
}
