//go:build linux

package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type recordingDeferredSystemdRunner struct {
	activeUnits         map[string]bool
	tryRestarted        []string
	scheduledIdle       []string
	scheduledSelf       []string
	scheduledSelfDelays []time.Duration
}

func (r *recordingDeferredSystemdRunner) DaemonReload() error              { return nil }
func (r *recordingDeferredSystemdRunner) EnableNow(string) error           { return nil }
func (r *recordingDeferredSystemdRunner) DisableNow(string) error          { return nil }
func (r *recordingDeferredSystemdRunner) CheckLinger(string) (bool, error) { return true, nil }
func (r *recordingDeferredSystemdRunner) IsActive(u string) (bool, error) {
	return r.activeUnits[u], nil
}
func (r *recordingDeferredSystemdRunner) TryRestart(u string) error {
	r.tryRestarted = append(r.tryRestarted, u)
	return nil
}
func (r *recordingDeferredSystemdRunner) ScheduleRestart(u string, d time.Duration) error {
	r.scheduledSelf = append(r.scheduledSelf, u)
	r.scheduledSelfDelays = append(r.scheduledSelfDelays, d)
	return nil
}
func (r *recordingDeferredSystemdRunner) ScheduleIdleRestart(u, _, _ string) error {
	r.scheduledIdle = append(r.scheduledIdle, u)
	return nil
}

func TestRenderCellSystemdUnit_DollarInEnvNotDoubledButExecStartDoubled(t *testing.T) {
	unit, err := RenderCellSystemdUnit(LinuxCellUnitOptions{
		Program:  "codex",
		CellName: "bot-dollar",
		ExePath:  "/opt/a$b/a4sx",
		Env: map[string]string{
			"HOME":           "/home/user/$team",
			"XDG_STATE_HOME": "/var/state/$cell/100%",
		},
	})
	if err != nil {
		t.Fatalf("RenderCellSystemdUnit: %v", err)
	}
	if !strings.Contains(unit, `Environment="HOME=/home/user/$team"`+"\n") {
		t.Fatalf("Environment HOME should keep single $: %s", unit)
	}
	if strings.Contains(unit, `Environment="HOME=/home/user/$$team"`) {
		t.Fatalf("Environment HOME must NOT double $: %s", unit)
	}
	if !strings.Contains(unit, `Environment="XDG_STATE_HOME=/var/state/$cell/100%%"`+"\n") {
		t.Fatalf("Environment XDG_STATE_HOME should escape %% but keep single $: %s", unit)
	}
	if !strings.Contains(unit, `ExecStart="/opt/a$$b/a4sx"`) {
		t.Fatalf("ExecStart MUST double $ to $$: %s", unit)
	}
}

func TestRestartLinuxCellUnits_BusyDeferredAndOwnCellLast(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	stateHome := filepath.Join(tmp, "xdg-state")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unattendedDir := filepath.Join(stateHome, "a4sx", "unattended")
	if err := os.MkdirAll(unattendedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sessionsDir := filepath.Join(stateHome, "a4sx", "harness", "gamma", "claude", "sessions")
	if err := os.MkdirAll(sessionsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	writeUnit := func(name string) {
		body := "# Managed by a4sx\n[Unit]\nDescription=a4sx unattended codex cell\n[Service]\nEnvironment=\"XDG_STATE_HOME=" + stateHome + "\"\nExecStart=\"/usr/local/bin/a4sx\" \"launch\"\n"
		if err := os.WriteFile(filepath.Join(userDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeUnit("a4sx-cell-alpha.service") // idle
	writeUnit("a4sx-cell-beta.service")  // busy via .busy marker with live PID
	writeUnit("a4sx-cell-gamma.service") // busy via harness session JSON with status=running
	writeUnit("a4sx-cell-stale.service") // stale .busy with dead PID -> treated as idle
	writeUnit("a4sx-cell-self.service")  // own cell (via /proc/self/cgroup)

	if err := os.WriteFile(filepath.Join(unattendedDir, "beta.busy"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionsDir, "4242.json"), []byte(`{"status":"running","pid":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unattendedDir, "stale.busy"), []byte("99999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origCgroup := readSelfCgroupFunc
	origAlive := isProcessAliveFunc
	t.Cleanup(func() {
		readSelfCgroupFunc = origCgroup
		isProcessAliveFunc = origAlive
	})
	readSelfCgroupFunc = func() string {
		return "0::/user.slice/user-1000.slice/user@1000.service/app.slice/a4sx-cell-self.service\n"
	}
	isProcessAliveFunc = func(pid int) bool {
		return pid == 1
	}

	runner := &recordingDeferredSystemdRunner{
		activeUnits: map[string]bool{
			"a4sx-cell-alpha.service": true,
			"a4sx-cell-beta.service":  true,
			"a4sx-cell-gamma.service": true,
			"a4sx-cell-stale.service": true,
			"a4sx-cell-self.service":  true,
		},
	}

	res, err := RestartLinuxCellUnits(LinuxCellRestartOptions{
		ConfigHome: cfgHome,
		StateHome:  stateHome,
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("RestartLinuxCellUnits: %v", err)
	}
	if !slices.Equal(res.Restarted, []string{"a4sx-cell-alpha.service", "a4sx-cell-stale.service"}) {
		t.Fatalf("Restarted = %v, want [alpha stale]", res.Restarted)
	}
	if !slices.Equal(res.Deferred, []string{"a4sx-cell-beta.service", "a4sx-cell-gamma.service"}) {
		t.Fatalf("Deferred = %v, want [beta gamma]", res.Deferred)
	}
	if res.OwnUnit != "a4sx-cell-self.service" {
		t.Fatalf("OwnUnit = %q, want a4sx-cell-self.service", res.OwnUnit)
	}
	if !slices.Equal(runner.tryRestarted, []string{"a4sx-cell-alpha.service", "a4sx-cell-stale.service"}) {
		t.Fatalf("tryRestarted = %v, busy or own cells must NOT be try-restarted immediately", runner.tryRestarted)
	}
	if !slices.Equal(runner.scheduledIdle, []string{"a4sx-cell-beta.service", "a4sx-cell-gamma.service"}) {
		t.Fatalf("scheduledIdle = %v, want [beta gamma]", runner.scheduledIdle)
	}
	if len(runner.scheduledSelf) != 0 {
		t.Fatalf("own cell must not be scheduled until caller invokes ScheduleLinuxCellSelfRestart, got %v", runner.scheduledSelf)
	}
	for _, cell := range []string{"beta", "gamma"} {
		if _, serr := os.Stat(filepath.Join(unattendedDir, cell+".pending-restart")); serr != nil {
			t.Fatalf("expected pending-restart marker for %s: %v", cell, serr)
		}
	}

	if err := ScheduleLinuxCellSelfRestart(res.OwnUnit, LinuxCellRestartOptions{Runner: runner}); err != nil {
		t.Fatalf("ScheduleLinuxCellSelfRestart: %v", err)
	}
	if !slices.Equal(runner.scheduledSelf, []string{"a4sx-cell-self.service"}) {
		t.Fatalf("scheduledSelf = %v, want [a4sx-cell-self.service]", runner.scheduledSelf)
	}
	if len(runner.scheduledSelfDelays) != 1 || runner.scheduledSelfDelays[0] != 2*time.Second {
		t.Fatalf("scheduledSelfDelays = %v, want [2s]", runner.scheduledSelfDelays)
	}
}
