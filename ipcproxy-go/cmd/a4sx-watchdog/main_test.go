package main

import (
	"context"
	"debug/pe"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	install.GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	orchestrator.GuardSideEffectsForTest()
	code := watch.Verify(m.Run())
	done()
	os.Exit(code)
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	dir, err := install.DefaultInstallDir()
	if err != nil {
		t.Fatalf("DefaultInstallDir: %v", err)
	}
	testiso.Check(t, cli.Home(), cli.StateHome(), dir, orchestrator.DefaultDir())
}

const (
	imageSubsystemWindowsGUI = 2
	imageSubsystemWindowsCUI = 3
)

func readPESubsystem(exePath string) (uint16, error) {
	f, err := pe.Open(exePath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return oh.Subsystem, nil
	case *pe.OptionalHeader32:
		return oh.Subsystem, nil
	default:
		return 0, fmt.Errorf("unexpected PE optional header type %T", f.OptionalHeader)
	}
}

func TestWindowsWatchdogBinaryIsGUISubsystem(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go binary not on PATH: %v", err)
	}
	tmp := t.TempDir()
	guiExe := filepath.Join(tmp, "a4sx-watchdog.exe")

	cmd := exec.Command(goBin, "build", "-ldflags", "-H=windowsgui -s -w", "-o", guiExe, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build windowsgui a4sx-watchdog.exe failed: %v\n%s", err, out)
	}

	sub, err := readPESubsystem(guiExe)
	if err != nil {
		t.Fatalf("readPESubsystem(%s): %v", guiExe, err)
	}
	if sub != imageSubsystemWindowsGUI {
		t.Fatalf("a4sx-watchdog.exe PE subsystem = %d, want %d (IMAGE_SUBSYSTEM_WINDOWS_GUI)", sub, imageSubsystemWindowsGUI)
	}

	// Non-vacuous control: verify building without -H=windowsgui produces WINDOWS_CUI (3).
	cuiExe := filepath.Join(tmp, "a4sx-watchdog-cui.exe")
	cmdCUI := exec.Command(goBin, "build", "-ldflags", "-s -w", "-o", cuiExe, ".")
	cmdCUI.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	if out, err := cmdCUI.CombinedOutput(); err != nil {
		t.Fatalf("go build CUI control failed: %v\n%s", err, out)
	}
	cuiSub, err := readPESubsystem(cuiExe)
	if err != nil {
		t.Fatalf("readPESubsystem(cui): %v", err)
	}
	if cuiSub != imageSubsystemWindowsCUI {
		t.Fatalf("control CUI PE subsystem = %d, want %d (IMAGE_SUBSYSTEM_WINDOWS_CUI)", cuiSub, imageSubsystemWindowsCUI)
	}
}

func TestWatchdogRunsOrchestratorInProcessAndLogsToFile(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "host-manifest.json")
	lockPath := filepath.Join(tmp, "orchestrator.lock")
	journalPath := filepath.Join(tmp, "update-state.json")
	logPath := filepath.Join(tmp, "watchdog.log")

	cfg := orchestrator.HostConfig{
		V:           orchestrator.HostConfigVersion,
		LockPath:    lockPath,
		JournalPath: journalPath,
		Targets: []orchestrator.HostTargetConfig{
			{
				InstanceID: "ins_watchdog01",
				CellName:   "winpc-agy",
				Harness:    "antigravity",
			},
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	probed := false
	fixedNow := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	rc := runWatchdog(
		[]string{"--config", cfgPath, "--once"},
		logPath,
		orchestrator.HostRunOptions{
			Now: func() time.Time { return fixedNow },
			Probe: orchestrator.ProbeFunc(func(_ context.Context, target orchestrator.Target) orchestrator.ProbeResult {
				if target.InstanceID == "ins_watchdog01" {
					probed = true
				}
				return orchestrator.ProbeResult{
					LocalHealthy: true,
					WANOnline:    true,
					PushReady:    true,
					Impl:         "go",
				}
			}),
			Starter: orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
				t.Error("starter must not be called for healthy target")
				return nil
			}),
		},
	)
	if rc != 0 {
		t.Fatalf("runWatchdog rc = %d, want 0", rc)
	}
	if !probed {
		t.Fatal("expected in-process orchestrator probe to run")
	}

	logRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read watchdog.log: %v", err)
	}
	logText := string(logRaw)
	if !strings.Contains(logText, "watchdog: start") {
		t.Fatalf("watchdog.log missing start entry:\n%s", logText)
	}
	if !strings.Contains(logText, "watchdog_exit state=idle targets=1") {
		t.Fatalf("watchdog.log missing exit summary:\n%s", logText)
	}
}

func TestWatchdogAlreadyRunningProducesZeroLogChurn(t *testing.T) {
	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "orchestrator.lock")
	journalPath := filepath.Join(tmp, "update-state.json")
	logPath := filepath.Join(tmp, "watchdog.log")

	lock, already, err := orchestrator.AcquireLock(lockPath)
	if err != nil || already {
		t.Fatalf("AcquireLock: already=%v err=%v", already, err)
	}
	defer lock.Unlock()

	rc := runWatchdog(
		[]string{"orchestrate", "--no-tray"},
		logPath,
		orchestrator.HostRunOptions{
			LockPath:    lockPath,
			JournalPath: journalPath,
		},
	)
	if rc != 0 {
		t.Fatalf("runWatchdog already_running rc = %d, want 0", rc)
	}
	// M2: 2-minute Task Scheduler repetitions when already_running must NOT create/grow watchdog.log.
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(logPath)
		t.Fatalf("expected no watchdog.log write on already_running, got err=%v content=%q", err, string(raw))
	}
}

func TestWatchdogLogRotationAt1MiB(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "host-manifest.json")
	lockPath := filepath.Join(tmp, "orchestrator.lock")
	journalPath := filepath.Join(tmp, "update-state.json")
	logPath := filepath.Join(tmp, "watchdog.log")

	cfg := orchestrator.HostConfig{
		V:           orchestrator.HostConfigVersion,
		LockPath:    lockPath,
		JournalPath: journalPath,
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate watchdog.log at the 1 MiB rotation threshold.
	big := make([]byte, maxWatchdogLogBytes)
	for i := range big {
		big[i] = 'A'
	}
	if err := os.WriteFile(logPath, big, 0o600); err != nil {
		t.Fatal(err)
	}

	rc := runWatchdog([]string{"--config", cfgPath, "--once"}, logPath, orchestrator.HostRunOptions{})
	if rc != 0 {
		t.Fatalf("runWatchdog rc = %d, want 0", rc)
	}

	backupInfo, err := os.Stat(logPath + ".1")
	if err != nil {
		t.Fatalf("expected rotated backup %s.1: %v", logPath, err)
	}
	if backupInfo.Size() != maxWatchdogLogBytes {
		t.Fatalf("backup size = %d, want %d", backupInfo.Size(), maxWatchdogLogBytes)
	}
	curInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat new watchdog.log: %v", err)
	}
	if curInfo.Size() >= maxWatchdogLogBytes {
		t.Fatalf("new watchdog.log size = %d, expected rotated fresh file", curInfo.Size())
	}
}

func TestWatchdogMatchesOrchestrateAutostartGateParity(t *testing.T) {
	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "orchestrator.lock")
	journalPath := filepath.Join(tmp, "update-state.json")
	logPath := filepath.Join(tmp, "watchdog.log")

	started := false
	opts := orchestrator.HostRunOptions{
		LockPath:              lockPath,
		JournalPath:           journalPath,
		MachineAutostartCheck: func(string) bool { return false },
		Starter: orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
			started = true
			return nil
		}),
	}

	// Both orchestrator.RunHost (used by `a4sx orchestrate`) and runWatchdog must honor
	// the machine-level autostart gate identically when no explicit --config is passed.
	res, err := orchestrator.RunHost(opts)
	if err != nil {
		t.Fatalf("RunHost: %v", err)
	}
	if !res.AutostartDisabled {
		t.Fatal("expected RunHost AutostartDisabled=true when machine autostart is off")
	}

	rc := runWatchdog([]string{"--once"}, logPath, opts)
	wantRC := autostartDisabledExitCode(watchdogGOOS)
	if rc != wantRC {
		t.Fatalf("runWatchdog autostart disabled rc = %d, want %d", rc, wantRC)
	}
	if started {
		t.Fatal("starter must not be invoked when machine autostart is disabled")
	}
	logRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read watchdog.log: %v", err)
	}
	if !strings.Contains(string(logRaw), "watchdog: autostart_disabled") {
		t.Fatalf("expected autostart_disabled in watchdog.log:\n%s", string(logRaw))
	}
}

func TestParseWatchdogArgs(t *testing.T) {
	cfg, explicit, once, err := parseWatchdogArgs([]string{"orchestrate", "--no-tray", "--once", "--config=/tmp/h.json"})
	if err != nil {
		t.Fatalf("parseWatchdogArgs: %v", err)
	}
	if cfg != "/tmp/h.json" || !explicit || !once {
		t.Fatalf("unexpected parsed args: cfg=%q explicit=%v once=%v", cfg, explicit, once)
	}

	// N1: --log CLI flag is rejected (log path is confined to orchestrator.DefaultWatchdogLogPath).
	if _, _, _, err := parseWatchdogArgs([]string{"--log", "/tmp/evil.log"}); err == nil {
		t.Fatal("expected error for removed --log flag")
	}
	if _, _, _, err := parseWatchdogArgs([]string{"--unknown"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

// --cells-json is switched off: refused as any unknown argument, nothing printed. Switched on, it prints the list and
// no watchdog runs.
func TestCellsJSONIsOff(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "watchdog.log")
	look := func() (int, string) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = w
		rc := runWatchdog([]string{"--cells-json"}, logPath, orchestrator.HostRunOptions{})
		os.Stdout = old
		_ = w.Close()
		b, _ := io.ReadAll(r)
		return rc, string(b)
	}
	if rc, out := look(); rc != 2 || out != "" {
		t.Fatalf("off: rc %d, printed %q", rc, out)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	cellsJSON = true
	defer func() { cellsJSON = false }()
	if rc, out := look(); rc != 0 || out != "{\"cells\":[],\"incomplete\":false}\n" {
		t.Fatalf("on: rc %d, printed %q", rc, out)
	}
	if _, err := os.Lstat(logPath); err == nil {
		t.Fatal("a look wrote the watchdog's log")
	}
}

func TestWatchdogAutostartDisabledExits78OnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux exit code 78 test")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "watchdog.log")
	opts := orchestrator.HostRunOptions{
		LockPath:              filepath.Join(tmp, "orchestrator.lock"),
		JournalPath:           filepath.Join(tmp, "update-state.json"),
		MachineAutostartCheck: func(string) bool { return false },
	}
	rc := runWatchdog([]string{"--once"}, logPath, opts)
	if rc != install.SystemdRefusedExitCode {
		t.Fatalf("runWatchdog autostart_disabled on linux rc = %d, want %d (RestartPreventExitStatus)", rc, install.SystemdRefusedExitCode)
	}

	origGOOS := watchdogGOOS
	t.Cleanup(func() { watchdogGOOS = origGOOS })
	for _, tc := range []struct {
		goos string
		want int
	}{
		{goos: "linux", want: install.SystemdRefusedExitCode},
		{goos: "darwin", want: 0},
		{goos: "windows", want: 0},
	} {
		watchdogGOOS = tc.goos
		if got := runWatchdog([]string{"--once"}, logPath, opts); got != tc.want {
			t.Fatalf("runWatchdog autostart_disabled on %s rc = %d, want %d", tc.goos, got, tc.want)
		}
	}
}

func TestOpenWatchdogLogRejectsDirectoryAndWritesRegularFile(t *testing.T) {
	tmp := t.TempDir()
	dirPath := filepath.Join(tmp, "not-a-file")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	w, closeFn := openWatchdogLog(dirPath)
	closeFn()
	if w != nil {
		t.Fatal("openWatchdogLog must return nil writer for a directory")
	}

	logPath := filepath.Join(tmp, "watchdog.log")
	w, closeFn = openWatchdogLog(logPath)
	if w == nil {
		t.Fatal("openWatchdogLog returned nil writer for valid regular log path")
	}
	if _, err := io.WriteString(w, "ok\n"); err != nil {
		closeFn()
		t.Fatalf("write watchdog log: %v", err)
	}
	closeFn()
}
