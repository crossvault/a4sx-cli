//go:build linux

package install

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type failingSystemdRunner struct {
	calls      []string
	disableErr error
	reloadErr  error
}

func (f *failingSystemdRunner) DaemonReload() error {
	f.calls = append(f.calls, "daemon-reload")
	return f.reloadErr
}
func (f *failingSystemdRunner) EnableNow(unit string) error {
	f.calls = append(f.calls, "enable --now "+unit)
	return nil
}
func (f *failingSystemdRunner) DisableNow(unit string) error {
	f.calls = append(f.calls, "disable --now "+unit)
	return f.disableErr
}
func (f *failingSystemdRunner) TryRestart(unit string) error {
	f.calls = append(f.calls, "try-restart "+unit)
	return nil
}
func (f *failingSystemdRunner) IsActive(unit string) (bool, error) {
	f.calls = append(f.calls, "is-active "+unit)
	return false, nil
}
func (f *failingSystemdRunner) CheckLinger(username string) (bool, error) {
	f.calls = append(f.calls, "linger "+username)
	return false, nil
}

func TestUninstallAllLinuxUnits_RemovesWatchdogAndCellUnitsPreservesUnrelatedAndSymlinks(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-config")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}

	wdBody, err := RenderWatchdogSystemdUnit("/opt/a4sx/a4sx-watchdog")
	if err != nil {
		t.Fatalf("RenderWatchdogSystemdUnit: %v", err)
	}
	cellBody := "# Managed by a4sx\n[Unit]\nDescription=a4sx cell alpha\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"alpha\"\n"
	grokBody := "[Unit]\nDescription=a4sx Grok Build worker cell (my-worker)\n\n[Service]\nEnvironment=A4SX_EXPERIMENTAL=grok\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"my-worker\" \"--mesh\" \"msh_1\" \"--harness\" \"grok\" \"--grok-worker\"\n"
	agyBody := "[Unit]\nDescription=a4sx Antigravity cell (worker01)\n\n[Service]\nEnvironment=A4SX_EXPERIMENTAL=agy\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"worker01\" \"--mesh\" \"msh_1\" \"--harness\" \"agy\"\n"

	unrelatedBody := "[Unit]\nDescription=My personal background daemon\n\n[Service]\nExecStart=/usr/bin/my-daemon --run\n"
	fakePrefixUnrelatedBody := "[Unit]\nDescription=Custom user tool that happens to share prefix\n\n[Service]\nExecStart=/usr/local/bin/my-custom-tool --serve\n"

	for name, body := range map[string]string{
		WatchdogSystemdUnitName:                       wdBody,
		"a4sx-cell-alpha.service":                     cellBody,
		"a4sx-grok-worker-my-worker-abcdef12.service": grokBody,
		"a4sx-agy-worker01.service":                   agyBody,
		"unrelated-app.service":                       unrelatedBody,
		"a4sx-cell-custom.service":                    fakePrefixUnrelatedBody,
	} {
		if err := os.WriteFile(filepath.Join(userDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Symlink targets outside userDir that even contain a4sx markers: MUST NEVER be touched.
	decoyTarget := filepath.Join(tmp, "decoy-target.service")
	if err := os.WriteFile(decoyTarget, []byte(cellBody), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, linkName := range []string{"a4sx-cell-link.service", "a4sx-agy-link.service"} {
		if err := os.Symlink(decoyTarget, filepath.Join(userDir, linkName)); err != nil {
			t.Fatal(err)
		}
	}

	runner := &fakeSystemdRunner{
		activeUnits: map[string]bool{
			WatchdogSystemdUnitName:                       true,
			"a4sx-cell-alpha.service":                     true,
			"a4sx-grok-worker-my-worker-abcdef12.service": true,
			"a4sx-agy-worker01.service":                   true,
		},
	}

	removed, err := UninstallAllLinuxUnits(cfgHome, runner)
	if err != nil {
		t.Fatalf("UninstallAllLinuxUnits: %v", err)
	}

	wantRemoved := []string{
		WatchdogSystemdUnitName,
		"a4sx-agy-worker01.service",
		"a4sx-cell-alpha.service",
		"a4sx-grok-worker-my-worker-abcdef12.service",
	}
	if !reflect.DeepEqual(removed, wantRemoved) {
		t.Fatalf("removed = %v, want %v", removed, wantRemoved)
	}

	// Verify disable --now was called for each removed unit (watchdog first) and daemon-reload at end.
	wantCalls := []string{
		"disable --now " + WatchdogSystemdUnitName,
		"disable --now a4sx-agy-worker01.service",
		"disable --now a4sx-cell-alpha.service",
		"disable --now a4sx-grok-worker-my-worker-abcdef12.service",
		"daemon-reload",
	}
	if !reflect.DeepEqual(runner.calls, wantCalls) {
		t.Fatalf("runner.calls = %v, want %v", runner.calls, wantCalls)
	}

	// All 4 a4sx-owned unit files must be gone.
	for _, name := range wantRemoved {
		if _, err := os.Lstat(filepath.Join(userDir, name)); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed, stat err = %v", name, err)
		}
	}

	// Unrelated units, non-a4sx prefixed unit, symlinks, and symlink target must all remain intact.
	for _, keep := range []string{
		filepath.Join(userDir, "unrelated-app.service"),
		filepath.Join(userDir, "a4sx-cell-custom.service"),
		filepath.Join(userDir, "a4sx-cell-link.service"),
		filepath.Join(userDir, "a4sx-agy-link.service"),
		decoyTarget,
	} {
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("expected %s to be preserved, got err = %v", keep, err)
		}
	}
}

func TestUninstallAllLinuxUnits_IgnoresSystemctlErrorsAndNoDBus(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-config")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}

	wdBody, err := RenderWatchdogSystemdUnit("/opt/a4sx/a4sx-watchdog")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, WatchdogSystemdUnitName), []byte(wdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &failingSystemdRunner{
		disableErr: errors.New("Failed to connect to bus: No medium found"),
		reloadErr:  ErrSystemdUnavailable,
	}

	removed, err := UninstallAllLinuxUnits(cfgHome, runner)
	if err != nil {
		t.Fatalf("expected nil error when systemctl fails with no-dbus, got %v", err)
	}
	if len(removed) != 1 || removed[0] != WatchdogSystemdUnitName {
		t.Fatalf("removed = %v, want [%s]", removed, WatchdogSystemdUnitName)
	}
	if _, statErr := os.Lstat(filepath.Join(userDir, WatchdogSystemdUnitName)); !os.IsNotExist(statErr) {
		t.Fatalf("expected unit file removed despite systemctl error, statErr = %v", statErr)
	}
	if len(runner.calls) != 2 || runner.calls[0] != "disable --now "+WatchdogSystemdUnitName || runner.calls[1] != "daemon-reload" {
		t.Fatalf("unexpected runner calls: %v", runner.calls)
	}
}

func TestUninstallAllLinuxUnits_MissingOrEmptyDirDoesNotInvokeSystemctl(t *testing.T) {
	tmp := t.TempDir()
	runner := &fakeSystemdRunner{}

	// Missing directory
	removed, err := UninstallAllLinuxUnits(filepath.Join(tmp, "missing-cfg"), runner)
	if err != nil || len(removed) != 0 {
		t.Fatalf("missing dir: removed=%v err=%v", removed, err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected zero systemctl calls for missing dir, got %v", runner.calls)
	}

	// Directory with only unrelated unit
	cfgHome := filepath.Join(tmp, "only-unrelated")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "foo.service"), []byte("[Service]\nExecStart=/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err = UninstallAllLinuxUnits(cfgHome, runner)
	if err != nil || len(removed) != 0 {
		t.Fatalf("unrelated only: removed=%v err=%v", removed, err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected zero systemctl calls when no a4sx units exist, got %v", runner.calls)
	}
}

func TestUninstall_WiresLinuxSystemdUnitCleanup(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	instDir := filepath.Join(tmp, "inst")
	stateDir := filepath.Join(tmp, "state")
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	for _, d := range []string{srcDir, stateDir, cfgHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	srcExe := filepath.Join(srcDir, "a4sx")
	if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	runner := &fakeSystemdRunner{lingerYes: true}
	if _, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ExePath:    res.ExePath,
		Args:       []string{"orchestrate"},
		ConfigHome: cfgHome,
		Username:   "tester",
		Runner:     runner,
	}); err != nil {
		t.Fatalf("InstallLinuxWatchdogUnit: %v", err)
	}

	userDir := filepath.Join(cfgHome, "systemd", "user")
	grokUnit := filepath.Join(userDir, "a4sx-grok-worker-w1-12345678.service")
	if err := os.WriteFile(grokUnit, []byte("[Unit]\nDescription=a4sx Grok Build worker cell (w1)\n[Service]\nExecStart=\""+res.ExePath+"\" \"launch\" \"--cell\" \"w1\" \"--harness\" \"grok\" \"--grok-worker\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepUnit := filepath.Join(userDir, "user-backup.service")
	if err := os.WriteFile(keepUnit, []byte("[Unit]\nDescription=User backup\n[Service]\nExecStart=/usr/bin/backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner.calls = nil
	ures, err := Uninstall(UninstallOptions{
		InstallDir:        instDir,
		StateDir:          stateDir,
		SkipStopProxies:   true,
		Reg:               newMemReg(),
		SystemdConfigHome: cfgHome,
		SystemdRunner:     runner,
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	wantUnits := []string{WatchdogSystemdUnitName, "a4sx-grok-worker-w1-12345678.service"}
	if !reflect.DeepEqual(ures.RemovedSystemdUnits, wantUnits) {
		t.Fatalf("RemovedSystemdUnits = %v, want %v", ures.RemovedSystemdUnits, wantUnits)
	}
	if WatchdogSystemdUnitInstalled(cfgHome) {
		t.Fatalf("expected a4sx-watchdog.service removed by Uninstall")
	}
	if _, err := os.Lstat(grokUnit); !os.IsNotExist(err) {
		t.Fatalf("expected grok worker unit removed by Uninstall, err = %v", err)
	}
	if _, err := os.Lstat(keepUnit); err != nil {
		t.Fatalf("expected unrelated user unit preserved, err = %v", err)
	}
	joined := strings.Join(runner.calls, ",")
	if !strings.Contains(joined, "disable --now "+WatchdogSystemdUnitName) ||
		!strings.Contains(joined, "disable --now a4sx-grok-worker-w1-12345678.service") ||
		!strings.Contains(joined, "daemon-reload") {
		t.Fatalf("unexpected systemctl calls during Uninstall: %v", runner.calls)
	}
}
