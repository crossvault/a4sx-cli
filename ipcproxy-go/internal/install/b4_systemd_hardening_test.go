//go:build linux

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallAllLinuxUnits_RemovesAutoUpdateServiceAndTimer(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	svcBody := "# Managed by a4sx (unattended Linux self-update)\n[Unit]\nDescription=a4sx unattended self-update\n[Service]\nType=oneshot\nExecStart=\"/usr/local/bin/a4sx\" \"update\" \"--json\"\n"
	timerBody := "# Managed by a4sx (unattended Linux self-update timer)\n[Unit]\nDescription=a4sx unattended daily self-update timer\n[Timer]\nOnCalendar=daily\n"
	if err := os.WriteFile(filepath.Join(userDir, "a4sx-update.service"), []byte(svcBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "a4sx-update.timer"), []byte(timerBody), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeSystemdRunner{
		activeUnits: map[string]bool{
			"a4sx-update.service": true,
			"a4sx-update.timer":   true,
		},
	}

	// RestartLinuxCellUnitsIfActive MUST NOT restart update units as cell units.
	restarted, err := RestartLinuxCellUnitsIfActive(cfgHome, runner)
	if err != nil {
		t.Fatalf("RestartLinuxCellUnitsIfActive: %v", err)
	}
	if len(restarted) != 0 {
		t.Fatalf("expected update units not restarted as cell units, got %v", restarted)
	}

	// UninstallAllLinuxUnits MUST disable and remove both a4sx-update.service and a4sx-update.timer.
	removed, err := UninstallAllLinuxUnits(cfgHome, runner)
	if err != nil {
		t.Fatalf("UninstallAllLinuxUnits: %v", err)
	}
	joined := strings.Join(removed, ",")
	if !strings.Contains(joined, "a4sx-update.service") || !strings.Contains(joined, "a4sx-update.timer") {
		t.Fatalf("expected both a4sx-update.service and a4sx-update.timer removed, got %v", removed)
	}
	for _, name := range []string{"a4sx-update.service", "a4sx-update.timer"} {
		if _, serr := os.Lstat(filepath.Join(userDir, name)); !os.IsNotExist(serr) {
			t.Fatalf("expected %s deleted, stat err=%v", name, serr)
		}
	}
}

func TestRenderCellSystemdUnit_EscapesPercentInWorkDirAndEnvFile(t *testing.T) {
	unit, err := RenderCellSystemdUnit(LinuxCellUnitOptions{
		Program:  "codex",
		CellName: "bot-pct",
		ExePath:  "/usr/local/bin/a4sx",
		WorkDir:  "/home/user/100%work",
		EnvFile:  "/home/user/creds%u.env",
	})
	if err != nil {
		t.Fatalf("RenderCellSystemdUnit: %v", err)
	}
	if !strings.Contains(unit, "WorkingDirectory=/home/user/100%%work\n") {
		t.Fatalf("WorkingDirectory did not escape %%: %s", unit)
	}
	if !strings.Contains(unit, "EnvironmentFile=-/home/user/creds%%u.env\n") {
		t.Fatalf("EnvironmentFile did not escape %%: %s", unit)
	}
}
