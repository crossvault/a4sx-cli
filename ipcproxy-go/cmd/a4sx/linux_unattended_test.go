package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

type cmdFakeSystemdRunner struct {
	calls     []string
	active    bool
	lingerYes bool
}

func (f *cmdFakeSystemdRunner) DaemonReload() error {
	f.calls = append(f.calls, "daemon-reload")
	return nil
}
func (f *cmdFakeSystemdRunner) EnableNow(u string) error {
	f.calls = append(f.calls, "enable --now "+u)
	f.active = true
	return nil
}
func (f *cmdFakeSystemdRunner) DisableNow(u string) error {
	f.calls = append(f.calls, "disable --now "+u)
	f.active = false
	return nil
}
func (f *cmdFakeSystemdRunner) TryRestart(u string) error {
	f.calls = append(f.calls, "try-restart "+u)
	return nil
}
func (f *cmdFakeSystemdRunner) IsActive(u string) (bool, error) {
	f.calls = append(f.calls, "is-active "+u)
	return f.active, nil
}
func (f *cmdFakeSystemdRunner) CheckLinger(user string) (bool, error) {
	f.calls = append(f.calls, "linger "+user)
	return f.lingerYes, nil
}

func TestLinuxInstallAutostartAndUpdateRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcExe := filepath.Join(srcDir, "a4sx")
	if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho 0.25.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	fakeSD := &cmdFakeSystemdRunner{lingerYes: false}
	origTargetOS := targetOSFunc
	origInstallHooks := installHooks
	origUpdateHooks := updateHooks
	origUpdateRun := updateRunFunc
	origExecPath := executablePathFunc
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		installHooks = origInstallHooks
		updateHooks = origUpdateHooks
		updateRunFunc = origUpdateRun
		executablePathFunc = origExecPath
	})

	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{
		sourceExe:              srcExe,
		skipStartMenu:          true,
		linuxSystemdConfigHome: cfgHome,
		linuxSystemdUsername:   "linuxbot",
		systemdRunner:          fakeSD,
	}

	var out, errBuf bytes.Buffer
	rc, err := cmdInstall(cli.Streams{Out: &out, Err: &errBuf}, []string{"--dir", dstDir, "--autostart", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdInstall --autostart failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("parse install json: %v\n%s", err, out.String())
	}
	if doc["autostart"] != true || doc["systemd_unit"] != install.WatchdogSystemdUnitName {
		t.Fatalf("unexpected install json: %+v", doc)
	}
	if doc["linger_enabled"] != false {
		t.Fatalf("expected linger_enabled=false, got %+v", doc["linger_enabled"])
	}
	if !strings.Contains(doc["linger_hint"].(string), "loginctl enable-linger linuxbot") {
		t.Fatalf("expected linger_hint, got %v", doc["linger_hint"])
	}

	// Update on Linux should cleanly restart the active systemd watchdog unit.
	installedExe := filepath.Join(dstDir, "a4sx")
	executablePathFunc = func() (string, error) { return installedExe, nil }
	updateHooks = updateTestHooks{
		linuxSystemdConfigHome: cfgHome,
		systemdRunner:          fakeSD,
	}
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  "9.9.9",
			ExePath:  installedExe,
			PrevPath: installedExe + ".prev",
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("a", 64)},
		}, nil
	}

	out.Reset()
	errBuf.Reset()
	rc, err = cmdUpdate(cli.Streams{Out: &out, Err: &errBuf}, []string{"--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdUpdate failed: rc=%d err=%v out=%s", rc, err, out.String())
	}
	var udoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &udoc); err != nil {
		t.Fatalf("parse update json: %v\n%s", err, out.String())
	}
	if udoc["systemd_watchdog_restarted"] != true || udoc["restart_required"] != false {
		t.Fatalf("expected systemd_watchdog_restarted=true restart_required=false, got %+v", udoc)
	}

	// --no-autostart removes the unit idempotently.
	out.Reset()
	errBuf.Reset()
	rc, err = cmdInstall(cli.Streams{Out: &out, Err: &errBuf}, []string{"--no-autostart", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdInstall --no-autostart failed: rc=%d err=%v", rc, err)
	}
	if install.WatchdogSystemdUnitInstalled(cfgHome) {
		t.Fatalf("expected watchdog unit removed after --no-autostart")
	}
}

func TestLinuxUninstallRemovesWatchdogAndCellSystemdUnits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux systemd uninstall test")
	}
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcExe := filepath.Join(srcDir, "a4sx")
	if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho 0.25.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	fakeSD := &cmdFakeSystemdRunner{lingerYes: true}
	origTargetOS := targetOSFunc
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
	})

	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{
		sourceExe:              srcExe,
		skipStartMenu:          true,
		linuxSystemdConfigHome: cfgHome,
		linuxSystemdUsername:   "linuxbot",
		systemdRunner:          fakeSD,
	}

	var out, errBuf bytes.Buffer
	rc, err := cmdInstall(cli.Streams{Out: &out, Err: &errBuf}, []string{"--dir", dstDir, "--autostart", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdInstall --autostart failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}

	userDir := filepath.Join(cfgHome, "systemd", "user")
	cellUnit := filepath.Join(userDir, "a4sx-cell-alpha.service")
	grokUnit := filepath.Join(userDir, "a4sx-grok-worker-w1-deadbeef.service")
	agyUnit := filepath.Join(userDir, "a4sx-agy-w2.service")
	unrelatedUnit := filepath.Join(userDir, "my-other-app.service")
	decoyTarget := filepath.Join(tmp, "decoy.service")
	symlinkUnit := filepath.Join(userDir, "a4sx-cell-symlink.service")

	_ = os.WriteFile(cellUnit, []byte("# Managed by a4sx\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"alpha\"\n"), 0o600)
	_ = os.WriteFile(grokUnit, []byte("[Unit]\nDescription=a4sx Grok Build worker cell (w1)\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"w1\" \"--harness\" \"grok\" \"--grok-worker\"\n"), 0o600)
	_ = os.WriteFile(agyUnit, []byte("[Unit]\nDescription=a4sx Antigravity cell (w2)\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"w2\" \"--harness\" \"agy\"\n"), 0o600)
	_ = os.WriteFile(unrelatedUnit, []byte("[Unit]\nDescription=Other\n[Service]\nExecStart=/bin/sleep 60\n"), 0o600)
	_ = os.WriteFile(decoyTarget, []byte("# Managed by a4sx\n"), 0o600)
	if err := os.Symlink(decoyTarget, symlinkUnit); err != nil {
		t.Fatal(err)
	}

	fakeSD.calls = nil
	uninstallHooks = uninstallTestHooks{
		reg:                    newTestMemReg(),
		stopWatchdog:           func() error { return nil },
		linuxSystemdConfigHome: cfgHome,
		systemdRunner:          fakeSD,
	}

	out.Reset()
	errBuf.Reset()
	rc, err = cmdUninstall(cli.Streams{Out: &out, Err: &errBuf}, []string{"--dir", dstDir, "--skip-stop-proxies", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdUninstall failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}

	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("parse uninstall json: %v\n%s", err, out.String())
	}
	rawUnits, ok := doc["removed_systemd_units"].([]any)
	if !ok || len(rawUnits) != 4 {
		t.Fatalf("expected 4 removed_systemd_units in json, got %+v", doc["removed_systemd_units"])
	}

	if install.WatchdogSystemdUnitInstalled(cfgHome) {
		t.Fatalf("expected a4sx-watchdog.service removed")
	}
	for _, gone := range []string{cellUnit, grokUnit, agyUnit} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("expected %s removed, err=%v", gone, err)
		}
	}
	for _, keep := range []string{unrelatedUnit, symlinkUnit, decoyTarget} {
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("expected %s preserved, err=%v", keep, err)
		}
	}
	joined := strings.Join(fakeSD.calls, ",")
	for _, wantCall := range []string{
		"disable --now " + install.WatchdogSystemdUnitName,
		"disable --now a4sx-cell-alpha.service",
		"disable --now a4sx-grok-worker-w1-deadbeef.service",
		"disable --now a4sx-agy-w2.service",
		"daemon-reload",
	} {
		if !strings.Contains(joined, wantCall) {
			t.Errorf("expected systemctl call %q in %v", wantCall, fakeSD.calls)
		}
	}
}

func TestLinuxDefaultMachineAutostartEnabled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX systemd unit test")
	}
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	otherCfgHome := filepath.Join(tmp, "xdg-other")
	installDir := filepath.Join(tmp, "install")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Linux install-manifest.json has no Windows RegistryValues or ScheduledTask.
	manifest := `{"v":1,"install_dir":"` + installDir + `","exe_path":"` + filepath.Join(installDir, "a4sx") + `"}`
	if err := os.WriteFile(filepath.Join(installDir, install.ManifestFileName), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	origTargetOS := targetOSFunc
	origInstallHooks := installHooks
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		installHooks = origInstallHooks
	})
	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{}
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	if defaultMachineAutostartEnabled(installDir) {
		t.Fatal("expected defaultMachineAutostartEnabled=false when systemd unit is absent")
	}

	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(userDir, install.WatchdogSystemdUnitName)
	if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=a4sx host watchdog\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !defaultMachineAutostartEnabled(installDir) {
		t.Fatal("expected defaultMachineAutostartEnabled=true when a4sx-watchdog.service is installed under XDG_CONFIG_HOME")
	}

	// Hook override (installHooks.linuxSystemdConfigHome) must also be respected when XDG_CONFIG_HOME points elsewhere.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "empty-xdg"))
	otherUserDir := filepath.Join(otherCfgHome, "systemd", "user")
	if err := os.MkdirAll(otherUserDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherUserDir, install.WatchdogSystemdUnitName), []byte("[Unit]\nDescription=a4sx host watchdog\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installHooks.linuxSystemdConfigHome = otherCfgHome
	if !defaultMachineAutostartEnabled(installDir) {
		t.Fatal("expected defaultMachineAutostartEnabled=true when a4sx-watchdog.service is installed under installHooks.linuxSystemdConfigHome")
	}
}

func TestLinuxUpdateRestartsActiveCellUnits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	dstDir := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installedExe := filepath.Join(dstDir, "a4sx")
	if err := os.WriteFile(installedExe, []byte("#!/bin/sh\necho 0.25.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runnerExe := filepath.Join(tmp, "cell-runner.sh")
	if err := os.WriteFile(runnerExe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	fakeSD := &cmdFakeSystemdRunner{active: true, lingerYes: true}
	for _, tc := range []struct {
		program string
		cell    string
	}{
		{"claude-code", "cc-bot"},
		{"codex", "codex-bot"},
		{"opencode", "oc-bot"},
		{"grok", "grok-bot"},
	} {
		if _, err := install.InstallLinuxCellUnit(install.LinuxCellUnitOptions{
			Program:    tc.program,
			CellName:   tc.cell,
			MeshID:     "msh_alpha",
			ExePath:    runnerExe,
			ConfigHome: cfgHome,
			Runner:     fakeSD,
		}); err != nil {
			t.Fatalf("InstallLinuxCellUnit(%s): %v", tc.program, err)
		}
	}

	origTargetOS := targetOSFunc
	origUpdateHooks := updateHooks
	origUpdateRun := updateRunFunc
	origExecPath := executablePathFunc
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		updateHooks = origUpdateHooks
		updateRunFunc = origUpdateRun
		executablePathFunc = origExecPath
	})

	targetOSFunc = func() string { return "linux" }
	executablePathFunc = func() (string, error) { return installedExe, nil }
	updateHooks = updateTestHooks{
		linuxSystemdConfigHome: cfgHome,
		systemdRunner:          fakeSD,
	}
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  "9.9.9",
			ExePath:  installedExe,
			PrevPath: installedExe + ".prev",
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("b", 64)},
		}, nil
	}

	fakeSD.calls = nil
	var out, errBuf bytes.Buffer
	rc, err := cmdUpdate(cli.Streams{Out: &out, Err: &errBuf}, []string{"--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdUpdate failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("parse update json: %v\n%s", err, out.String())
	}
	rawCells, ok := doc["systemd_cells_restarted"].([]any)
	if !ok || len(rawCells) != 4 {
		t.Fatalf("expected 4 systemd_cells_restarted, got %+v", doc["systemd_cells_restarted"])
	}
	if doc["restart_required"] != false {
		t.Fatalf("expected restart_required=false, got %+v", doc["restart_required"])
	}
	joined := strings.Join(fakeSD.calls, ",")
	for _, want := range []string{
		"try-restart a4sx-cell-cc-bot.service",
		"try-restart a4sx-cell-codex-bot.service",
		"try-restart a4sx-cell-oc-bot.service",
		"try-restart a4sx-grok-grok-bot.service",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, fakeSD.calls)
		}
	}
}

type orderedDeferredSystemdRunner struct {
	active map[string]bool
	events *[]string
}

func (r *orderedDeferredSystemdRunner) DaemonReload() error              { return nil }
func (r *orderedDeferredSystemdRunner) EnableNow(string) error           { return nil }
func (r *orderedDeferredSystemdRunner) DisableNow(string) error          { return nil }
func (r *orderedDeferredSystemdRunner) CheckLinger(string) (bool, error) { return true, nil }
func (r *orderedDeferredSystemdRunner) IsActive(u string) (bool, error)  { return r.active[u], nil }
func (r *orderedDeferredSystemdRunner) TryRestart(u string) error {
	*r.events = append(*r.events, "try-restart:"+u)
	return nil
}
func (r *orderedDeferredSystemdRunner) ScheduleRestart(u string, _ time.Duration) error {
	*r.events = append(*r.events, "schedule-self-restart:"+u)
	return nil
}
func (r *orderedDeferredSystemdRunner) ScheduleIdleRestart(u, _, _ string) error {
	*r.events = append(*r.events, "schedule-idle-restart:"+u)
	return nil
}

type eventRecordingWriter struct {
	buf    bytes.Buffer
	events *[]string
	logged bool
}

func (w *eventRecordingWriter) Write(p []byte) (int, error) {
	if !w.logged && len(p) > 0 {
		w.logged = true
		*w.events = append(*w.events, "stdout-written")
	}
	return w.buf.Write(p)
}

func TestLinuxUpdate_OwnCellRestartsLastAfterOutputAndBusyCellDeferred(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX test")
	}
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "xdg-cfg")
	stateHome := filepath.Join(tmp, "xdg-state")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a4sx-cell-idle.service", "a4sx-cell-busy.service", "a4sx-cell-self.service"} {
		body := "# Managed by a4sx\n[Unit]\nDescription=a4sx cell\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\"\n"
		if err := os.WriteFile(filepath.Join(userDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var events []string
	fakeSD := &orderedDeferredSystemdRunner{
		active: map[string]bool{
			"a4sx-cell-idle.service": true,
			"a4sx-cell-busy.service": true,
			"a4sx-cell-self.service": true,
		},
		events: &events,
	}

	origTargetOS := targetOSFunc
	origUpdateHooks := updateHooks
	origUpdateRun := updateRunFunc
	origExecPath := executablePathFunc
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		updateHooks = origUpdateHooks
		updateRunFunc = origUpdateRun
		executablePathFunc = origExecPath
	})

	targetOSFunc = func() string { return "linux" }
	executablePathFunc = func() (string, error) { return "/usr/local/bin/a4sx", nil }
	updateHooks = updateTestHooks{
		linuxSystemdConfigHome: cfgHome,
		linuxSystemdStateHome:  stateHome,
		linuxOwnUnit:           "a4sx-cell-self.service",
		linuxCellBusyCheck: func(cellName, _ string) bool {
			return cellName == "busy"
		},
		systemdRunner: fakeSD,
	}
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  "9.9.9",
			ExePath:  "/usr/local/bin/a4sx",
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("c", 64)},
		}, nil
	}

	outW := &eventRecordingWriter{events: &events}
	var errBuf bytes.Buffer
	rc, err := cmdUpdate(cli.Streams{Out: outW, Err: &errBuf}, []string{"--json"})
	if err != nil || rc != 0 {
		t.Fatalf("cmdUpdate failed: rc=%d err=%v out=%s err=%s", rc, err, outW.buf.String(), errBuf.String())
	}

	// Verify exact event ordering: idle restarted & busy deferred BEFORE stdout, own cell scheduled LAST after stdout!
	want := []string{
		"schedule-idle-restart:a4sx-cell-busy.service",
		"try-restart:a4sx-cell-idle.service",
		"stdout-written",
		"schedule-self-restart:a4sx-cell-self.service",
	}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("event order = %v, want %v", events, want)
	}

	var doc map[string]any
	if err := json.Unmarshal(outW.buf.Bytes(), &doc); err != nil {
		t.Fatalf("parse json: %v\n%s", err, outW.buf.String())
	}
	if doc["systemd_self_restart_scheduled"] != "a4sx-cell-self.service" {
		t.Fatalf("expected systemd_self_restart_scheduled, got %+v", doc)
	}
	if doc["restart_required"] != false {
		t.Fatalf("expected restart_required=false, got %+v", doc)
	}
}
