//go:build linux

package install

import (
	"io"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// UninstallAllLinuxUnits disables, stops, and removes a4sx-watchdog.service and any
// a4sx-owned per-cell systemd --user units (a4sx-cell-*.service, a4sx-grok-*.service,
// a4sx-agy-*.service) under <configHome>/systemd/user (defaulting to $XDG_CONFIG_HOME
// or ~/.config), then runs `systemctl --user daemon-reload`.
//
// Symlinks, non-regular files, and unrelated user units (even if they share an a4sx-*
// prefix) are never disabled or removed. systemctl errors (e.g. unit not loaded, no D-Bus,
// or missing systemctl) are ignored cleanly so uninstall always completes.
func UninstallAllLinuxUnits(configHome string, runner SystemdRunner) ([]string, error) {
	if euidFunc() == 0 {
		return nil, nil
	}
	userDir, err := SystemdUserDir(configHome, false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	checkPathNotRealForTest("systemd user dir", userDir)

	entries, err := os.ReadDir(userDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	type unitTarget struct {
		name string
		path string
	}
	var watchdog *unitTarget
	var cellUnits []unitTarget

	for _, ent := range entries {
		name := ent.Name()
		if !isA4sxManagedUnitName(name) {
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
		if !isA4sxOwnedSystemdUnit(string(raw)) {
			continue
		}
		t := unitTarget{name: name, path: unitPath}
		if name == WatchdogSystemdUnitName {
			watchdog = &t
		} else {
			cellUnits = append(cellUnits, t)
		}
	}

	targets := make([]unitTarget, 0, len(cellUnits)+1)
	if watchdog != nil {
		targets = append(targets, *watchdog)
	}
	targets = append(targets, cellUnits...)
	if len(targets) == 0 {
		return nil, nil
	}

	if runner == nil {
		runner = defaultSystemdRunner()
	}

	var removed []string
	var firstErr error
	for _, t := range targets {
		_ = runner.DisableNow(t.name)
		// Re-verify right before unlink so a concurrent symlink swap is never followed.
		fi, lerr := os.Lstat(t.path)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			if firstErr == nil {
				firstErr = lerr
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		if rerr := os.Remove(t.path); rerr != nil && !os.IsNotExist(rerr) {
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		removed = append(removed, t.name)
	}

	_ = runner.DaemonReload()
	return removed, firstErr
}
