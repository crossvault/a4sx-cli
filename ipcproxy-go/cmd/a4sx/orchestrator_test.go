package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func resetOrchestratorHooks(t *testing.T) {
	t.Helper()
	prev := orchestratorHooks
	prevInstall := installHooks
	t.Cleanup(func() {
		orchestratorHooks = prev
		installHooks = prevInstall
	})
	orchestratorHooks = orchestratorTestHooks{}
	if runtime.GOOS == "darwin" {
		installHooks.macLaunchAgentsDir = filepath.Join(t.TempDir(), "LaunchAgents")
	}
}

func writeTestOrchConfig(t *testing.T, dir string, cfg orchestratorConfig) string {
	t.Helper()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "host-manifest.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOrchestratorCommandsSkipLegacyConfigMigration(t *testing.T) {
	isolateW5Env(t)
	resetOrchestratorHooks(t)

	lib := cli.LibFile()
	if err := os.MkdirAll(filepath.Dir(lib), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"base": "` + cli.LegacyPublicDomain + `"}`
	if err := os.WriteFile(lib, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, argv := range [][]string{
		{"orchestrate", "--once", "--no-tray", "--json"},
		{"host-status", "--json"},
	} {
		rc, out, errOut := runCapture(argv)
		if rc != 0 {
			t.Fatalf("command %v failed rc=%d out=%q err=%q", argv, rc, out, errOut)
		}
		got, err := os.ReadFile(lib)
		if err != nil {
			t.Fatalf("read %s: %v", lib, err)
		}
		if string(got) != legacy {
			t.Fatalf("command %v unexpectedly migrated amdx.json: got %q", argv, string(got))
		}
	}
}

func TestOrchestrateOnceJSONIsDeterministic(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)

	fixedNow := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	orchestratorHooks.now = func() time.Time { return fixedNow }
	orchestratorHooks.stoppedCheck = func(target orchestrator.Target) bool {
		return target.InstanceID == "ins_stopped02"
	}
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, target orchestrator.Target) orchestrator.ProbeResult {
		return orchestrator.ProbeResult{
			LocalHealthy: true,
			WANOnline:    false, // WAN offline must still report LocalHealthy=true
			PushReady:    true,
			MeshState:    "connecting",
			Impl:         "go",
		}
	})
	orchestratorHooks.starter = orchestrator.StartFunc(func(_ context.Context, _ orchestrator.Target) error {
		t.Error("starter must not be called for healthy or user-stopped targets")
		return nil
	})

	cfgPath := writeTestOrchConfig(t, root, orchestratorConfig{
		V: 1,
		Targets: []orchestratorTargetCfg{
			{
				InstanceID: "ins_healthy01",
				CellName:   "winpc-agy",
				Harness:    "antigravity",
			},
			{
				InstanceID: "ins_stopped02",
				CellName:   "paused-cell",
				Harness:    "claude-attach",
			},
		},
	})

	rc1, out1, err1 := runCapture([]string{"orchestrate", "--config", cfgPath, "--no-tray", "--once", "--json"})
	if rc1 != 0 || err1 != "" {
		t.Fatalf("run #1 rc=%d out=%q err=%q", rc1, out1, err1)
	}
	rc2, out2, err2 := runCapture([]string{"orchestrate", "--config", cfgPath, "--no-tray", "--once", "--json"})
	if rc2 != 0 || err2 != "" {
		t.Fatalf("run #2 rc=%d out=%q err=%q", rc2, out2, err2)
	}
	if out1 != out2 {
		t.Fatalf("--once --json output is not deterministic:\nrun1=%s\nrun2=%s", out1, out2)
	}

	m := decodeJSONMap(t, out1)
	if m["ok"] != true || m["once"] != true || m["no_tray"] != true || m["already_running"] != false || m["rolled_back"] != false {
		t.Fatalf("unexpected top-level flags: %v", m)
	}
	snap, ok := m["snapshot"].(map[string]any)
	if !ok {
		t.Fatalf("missing snapshot object: %v", m)
	}
	targets, ok := snap["targets"].([]any)
	if !ok || len(targets) != 2 {
		t.Fatalf("expected 2 targets in snapshot, got %v", snap["targets"])
	}
	t0 := targets[0].(map[string]any)
	if t0["instance_id"] != "ins_healthy01" || t0["state"] != "healthy" || t0["local_healthy"] != true || t0["wan_online"] != false || t0["push_ready"] != true {
		t.Fatalf("unexpected target[0]: %v", t0)
	}
	t1 := targets[1].(map[string]any)
	if t1["instance_id"] != "ins_stopped02" || t1["state"] != "stopped_by_user" {
		t.Fatalf("unexpected target[1]: %v", t1)
	}
}

func TestOrchestrateSingleInstanceLockAndHostStatus(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)

	lockPath := filepath.Join(root, "orch", "orchestrator.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	orchestratorHooks.lockPath = lockPath

	held, err := cli.TryLock(lockPath)
	if err != nil {
		t.Fatalf("TryLock setup: %v", err)
	}

	probeCalled := false
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
		probeCalled = true
		return orchestrator.ProbeResult{LocalHealthy: true}
	})

	rc, out, errOut := runCapture([]string{"orchestrate", "--once", "--json"})
	if rc != 0 || errOut != "" {
		held.Unlock()
		t.Fatalf("expected clean exit 0 when locked, got rc=%d out=%q err=%q", rc, out, errOut)
	}
	m := decodeJSONMap(t, out)
	if m["already_running"] != true || m["ok"] != true {
		held.Unlock()
		t.Fatalf("expected already_running=true, got %v", m)
	}
	if probeCalled {
		held.Unlock()
		t.Fatal("supervisor must not run when single-instance lock is already held")
	}

	// host-status must detect orchestrator_running=true while lock is held.
	rcHS, outHS, errHS := runCapture([]string{"host-status", "--json"})
	if rcHS != 0 || errHS != "" {
		held.Unlock()
		t.Fatalf("host-status while locked failed rc=%d out=%q err=%q", rcHS, outHS, errHS)
	}
	hs := decodeJSONMap(t, outHS)
	if hs["orchestrator_running"] != true {
		held.Unlock()
		t.Fatalf("expected orchestrator_running=true, got %v", hs)
	}
	if hsSnap, ok := hs["snapshot"].(map[string]any); !ok || hsSnap["running"] != true {
		held.Unlock()
		t.Fatalf("expected snapshot.running=true while orchestrator_running=true, got %v", hs["snapshot"])
	}

	held.Unlock()

	// After releasing lock, host-status must report orchestrator_running=false and snapshot.running=false.
	rcHS2, outHS2, errHS2 := runCapture([]string{"host-status", "--json"})
	if rcHS2 != 0 || errHS2 != "" {
		t.Fatalf("host-status after unlock failed rc=%d out=%q err=%q", rcHS2, outHS2, errHS2)
	}
	hs2 := decodeJSONMap(t, outHS2)
	if hs2["orchestrator_running"] != false {
		t.Fatalf("expected orchestrator_running=false after unlock, got %v", hs2)
	}
	if hsSnap2, ok := hs2["snapshot"].(map[string]any); !ok || hsSnap2["running"] != false {
		t.Fatalf("expected snapshot.running=false after unlock, got %v", hs2["snapshot"])
	}
}

func TestOrchestrateBootAttemptAutoRollbackOnMaxAttempts(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)
	prevMachineCheck := machineAutostartCheckFunc
	t.Cleanup(func() { machineAutostartCheckFunc = prevMachineCheck })
	machineAutostartCheckFunc = func(string) bool { return true }

	installDir := filepath.Join(root, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetExe := filepath.Join(installDir, install.ExeName())
	prevExe := targetExe + ".prev"
	if err := os.WriteFile(targetExe, []byte("broken-v0.60.12"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevExe, []byte("good-v0.60.11"), 0o700); err != nil {
		t.Fatal(err)
	}

	journalPath := filepath.Join(root, "orch", "update-state.json")
	fixedNow := time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC)
	jStore := &orchestrator.JournalStore{
		Now:         func() time.Time { return fixedNow },
		InstallDir:  installDir,
		MaxAttempts: 2,
		VerifyPrev: func(gotPrev, gotVer string) error {
			if gotVer != "0.60.11" {
				t.Errorf("VerifyPrev version = %q, want 0.60.11", gotVer)
			}
			return nil
		},
	}
	if _, err := jStore.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe); err != nil {
		t.Fatalf("BeginPending: %v", err)
	}

	orchestratorHooks.journalPath = journalPath
	orchestratorHooks.journalStore = jStore
	orchestratorHooks.now = func() time.Time { return fixedNow }

	// host-status must be strictly read-only and never increment attempts.
	rcHS, outHS, _ := runCapture([]string{"host-status", "--json"})
	if rcHS != 0 {
		t.Fatalf("host-status failed: %d %s", rcHS, outHS)
	}
	jCheck, err := orchestrator.LoadJournal(journalPath)
	if err != nil || jCheck.Attempts != 0 {
		t.Fatalf("host-status mutated journal attempts: err=%v attempts=%d", err, jCheck.Attempts)
	}

	// orchestrate --once MUST NOT increment boot/pending_verify attempts.
	for i := 0; i < 3; i++ {
		rcOnce, outOnce, errOnce := runCapture([]string{"orchestrate", "--once", "--json"})
		if rcOnce != 0 || errOnce != "" {
			t.Fatalf("--once #%d failed rc=%d out=%q err=%q", i+1, rcOnce, outOnce, errOnce)
		}
		jOnce, err := orchestrator.LoadJournal(journalPath)
		if err != nil || jOnce.Attempts != 0 || jOnce.State != orchestrator.StatePendingVerify {
			t.Fatalf("--once #%d mutated journal: err=%v state=%q attempts=%d", i+1, err, jOnce.State, jOnce.Attempts)
		}
	}

	// Normal orchestrate loop increments boot attempts: attempts 1 and 2 stay pending_verify (<= MaxAttempts=2).
	for attempt := 1; attempt <= 2; attempt++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		orchestratorHooks.baseCtx = ctx
		rc, out, errOut := runCapture([]string{"orchestrate", "--no-tray", "--json"})
		if rc != 0 || errOut != "" {
			t.Fatalf("attempt %d failed rc=%d out=%q err=%q", attempt, rc, out, errOut)
		}
		m := decodeJSONMap(t, out)
		if m["rolled_back"] != false {
			t.Fatalf("attempt %d unexpectedly rolled back: %v", attempt, m)
		}
		jm := m["journal"].(map[string]any)
		if jm["state"] != "pending_verify" || int(jm["attempts"].(float64)) != attempt {
			t.Fatalf("attempt %d journal = %v", attempt, jm)
		}
	}

	// Attempt 3 exceeds MaxAttempts=2 -> auto-rollback! Supervisor must NOT run.
	probeRan := false
	orchestratorHooks.baseCtx = context.Background()
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
		probeRan = true
		return orchestrator.ProbeResult{LocalHealthy: true}
	})
	rc3, out3, err3 := runCapture([]string{"orchestrate", "--no-tray", "--json"})
	if rc3 != 0 || err3 != "" {
		t.Fatalf("rollback attempt failed rc=%d out=%q err=%q", rc3, out3, err3)
	}
	m3 := decodeJSONMap(t, out3)
	if m3["rolled_back"] != true {
		t.Fatalf("expected rolled_back=true, got %v", m3)
	}
	if probeRan {
		t.Fatal("supervisor must not run after auto-rollback")
	}

	restored, err := os.ReadFile(targetExe)
	if err != nil || string(restored) != "good-v0.60.11" {
		t.Fatalf("targetExe not restored: err=%v got=%q", err, string(restored))
	}
	failedBytes, err := os.ReadFile(targetExe + ".failed")
	if err != nil || string(failedBytes) != "broken-v0.60.12" {
		t.Fatalf("failed exe not preserved: err=%v got=%q", err, string(failedBytes))
	}
	finalJ, err := orchestrator.LoadJournal(journalPath)
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}
	if finalJ.State != orchestrator.StateRolledBack || !finalJ.HasBadVersion("0.60.12") {
		t.Fatalf("unexpected final journal state: %+v", finalJ)
	}
}

func TestOrchestrateLoopCleanContextDrain(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	stopped := []string{}
	tickCh := make(chan time.Time)

	orchestratorHooks.baseCtx = ctx
	orchestratorHooks.tickCh = tickCh
	orchestratorHooks.stoppedCheck = func(orchestrator.Target) bool { return false }
	probes := 0
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
		probes++
		if probes == 1 {
			// Let the first probe complete with ctx active so Supervisor records StatusHealthy,
			// then trigger a second tick which cancels ctx so Run drains the healthy target.
			go func() { tickCh <- time.Now() }()
		} else {
			cancel()
		}
		return orchestrator.ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up", Impl: "go"}
	})
	orchestratorHooks.stopper = orchestrator.StopFunc(func(_ context.Context, target orchestrator.Target) error {
		mu.Lock()
		stopped = append(stopped, target.InstanceID)
		mu.Unlock()
		return nil
	})

	cfgPath := writeTestOrchConfig(t, root, orchestratorConfig{
		V: 1,
		Targets: []orchestratorTargetCfg{
			{InstanceID: "ins_drain01", CellName: "drain-cell", Harness: "antigravity"},
		},
	})

	rc, out, errOut := runCapture([]string{"orchestrate", "--config", cfgPath, "--no-tray", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("loop drain failed rc=%d out=%q err=%q", rc, out, errOut)
	}
	m := decodeJSONMap(t, out)
	if m["ok"] != true || m["once"] != false {
		t.Fatalf("unexpected loop output: %v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(stopped) != 1 || stopped[0] != "ins_drain01" {
		t.Fatalf("expected graceful drain to stop ins_drain01, got %v", stopped)
	}
}

func TestOrchestrateConfigValidationErrors(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)

	// Missing explicit --config
	missingCfg := filepath.Join(root, "nope.json")
	rc, out, _ := runCapture([]string{"orchestrate", "--config", missingCfg, "--once", "--json"})
	if rc == 0 {
		t.Fatalf("expected non-zero rc for missing --config, got %q", out)
	}
	if !strings.Contains(out, `"config_missing"`) {
		t.Fatalf("expected config_missing error code, got %q", out)
	}
	rcTxt, _, errTxt := runCapture([]string{"orchestrate", "--config", missingCfg, "--once"})
	if rcTxt == 0 || !strings.Contains(errTxt, "no orchestrator config was found at "+missingCfg) {
		t.Fatalf("expected stamped human message for config_missing, got rc=%d err=%q", rcTxt, errTxt)
	}

	// Unknown JSON field is tolerated (forward-compatible for rolled-back binaries).
	newerCfg := filepath.Join(root, "newer.json")
	if err := os.WriteFile(newerCfg, []byte(`{"v":1,"future_field":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rcNew, outNew, errNew := runCapture([]string{"orchestrate", "--config", newerCfg, "--once", "--json"})
	if rcNew != 0 || errNew != "" {
		t.Fatalf("expected unknown future field accepted, got rc=%d out=%q err=%q", rcNew, outNew, errNew)
	}

	// Unsupported schema version rejected with config_invalid.
	badVer := filepath.Join(root, "badver.json")
	if err := os.WriteFile(badVer, []byte(`{"v":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rc2, out2, _ := runCapture([]string{"orchestrate", "--config", badVer, "--once", "--json"})
	if rc2 == 0 || !strings.Contains(out2, `"config_invalid"`) {
		t.Fatalf("expected config_invalid for bad version, got rc=%d out=%q", rc2, out2)
	}
	rc2Txt, _, err2Txt := runCapture([]string{"orchestrate", "--config", badVer, "--once"})
	if rc2Txt == 0 || !strings.Contains(err2Txt, "the orchestrator config "+badVer+" is not valid") {
		t.Fatalf("expected stamped human message for config_invalid, got rc=%d err=%q", rc2Txt, err2Txt)
	}

	// Invalid instance_id rejected
	badIID := filepath.Join(root, "badiid.json")
	if err := os.WriteFile(badIID, []byte(`{"v":1,"targets":[{"instance_id":"../evil","autostart":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rc3, out3, _ := runCapture([]string{"orchestrate", "--config", badIID, "--once", "--json"})
	if rc3 == 0 || !strings.Contains(out3, `"config_invalid"`) {
		t.Fatalf("expected config_invalid for invalid instance_id, got rc=%d out=%q", rc3, out3)
	}
}

func TestBuildJournalStoreVerifyPrevFailsClosedOnEmptyVersion(t *testing.T) {
	resetOrchestratorHooks(t)
	store := buildJournalStore(t.TempDir())
	if store == nil || store.VerifyPrev == nil {
		t.Fatal("buildJournalStore returned nil VerifyPrev")
	}
	for _, emptyVer := range []string{"", "   "} {
		if err := store.VerifyPrev(filepath.Join(t.TempDir(), "a4sx.prev"), emptyVer); err == nil {
			t.Fatalf("VerifyPrev(prevVersion=%q) must fail closed, got nil", emptyVer)
		}
	}
}

func TestDefaultOrchestratorStartStopPassHarnessAndAttachDir(t *testing.T) {
	prevStart := orchestratorStartHarnessFunc
	prevLive := orchestratorHasLiveSession
	prevState := orchestratorProxyStateFunc
	prevProc := procLookupFunc
	prevSig := signalVerifiedFunc
	t.Cleanup(func() {
		orchestratorStartHarnessFunc = prevStart
		orchestratorHasLiveSession = prevLive
		orchestratorProxyStateFunc = prevState
		procLookupFunc = prevProc
		signalVerifiedFunc = prevSig
	})
	orchestratorHasLiveSession = func(orchestrator.Target) bool { return true }

	var gotStartDir, gotStartIID, gotStartHarness string
	orchestratorStartHarnessFunc = func(attachDir, iid, harness string) {
		gotStartDir = attachDir
		gotStartIID = iid
		gotStartHarness = harness
	}

	var gotStopDir, gotStopIID string
	var gotSigPID int
	var gotSigStart string
	orchestratorProxyStateFunc = func(attachDir, iid string) cli.Obj {
		gotStopDir = attachDir
		gotStopIID = iid
		return cli.Obj{
			{K: "pid", V: 4242},
			{K: "proc_start", V: "start-tok-4242"},
		}
	}
	procLookupFunc = func(pid int) *cli.ProcFacts {
		if pid != 4242 {
			return nil
		}
		return &cli.ProcFacts{Mine: true, Start: "start-tok-4242"}
	}
	signalVerifiedFunc = func(pid int, start string) string {
		gotSigPID = pid
		gotSigStart = start
		return ""
	}

	target := orchestrator.Target{
		InstanceID: "ins_livepass01",
		Harness:    "agy-attach",
		AttachDir:  filepath.Join(t.TempDir(), "custom-attach"),
	}
	if err := defaultOrchestratorStarter(context.Background(), target); err != nil {
		t.Fatalf("defaultOrchestratorStarter: %v", err)
	}
	if gotStartDir != target.AttachDir || gotStartIID != target.InstanceID || gotStartHarness != target.Harness {
		t.Fatalf("starter got (dir=%q, iid=%q, harness=%q), want (%q, %q, %q)",
			gotStartDir, gotStartIID, gotStartHarness, target.AttachDir, target.InstanceID, target.Harness)
	}

	if err := defaultOrchestratorStopper(context.Background(), target); err != nil {
		t.Fatalf("defaultOrchestratorStopper: %v", err)
	}
	if gotStopDir != target.AttachDir || gotStopIID != target.InstanceID {
		t.Fatalf("stopper got (dir=%q, iid=%q), want (%q, %q)",
			gotStopDir, gotStopIID, target.AttachDir, target.InstanceID)
	}
	if gotSigPID != 4242 || gotSigStart != "start-tok-4242" {
		t.Fatalf("stopper signal got (pid=%d, start=%q), want (4242, start-tok-4242)", gotSigPID, gotSigStart)
	}
}

func TestOrchestrateRecoversBoundAgyAttachAndOpencodeAndRespectsStopped(t *testing.T) {
	isolateW5Env(t)
	resetOrchestratorHooks(t)

	prevStart := orchestratorStartHarnessFunc
	t.Cleanup(func() {
		orchestratorStartHarnessFunc = prevStart
	})

	attachDir := ccattach.Root()
	if err := cli.EnsurePrivateDir(attachDir, cli.StateHome()); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	pid := os.Getpid()
	pstart, err := pf.ProcStart(pid)
	if err != nil || pstart == "" {
		t.Fatalf("ProcStart(%d): err=%v start=%q", pid, err, pstart)
	}
	// s1 and s3 have live host sessions; s5 (agy-attach ghost) does NOT.
	sessionsDoc := fmt.Sprintf(`{"v":1,"seq":2,"regs":[{"host_pid":%d,"proc_start":%q,"session_id":"s1","seq":1},{"host_pid":%d,"proc_start":%q,"session_id":"s3","seq":2}]}`, pid, pstart, pid, pstart)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), []byte(sessionsDoc), 0o600); err != nil {
		t.Fatalf("write sessions.json: %v", err)
	}
	bindings := `{
  "v": 1,
  "seq": 5,
  "sessions": {
    "s1": {"instance_id": "ins_agylogon001", "cell": "winpc-agy", "harness": "agy-attach", "comes_back_after_restart": true, "seq": 1},
    "s2": {"instance_id": "ins_oclogon0002", "cell": "winpc-oc", "harness": "opencode", "comes_back_after_restart": true, "seq": 2},
    "s3": {"instance_id": "ins_stopcell003", "cell": "stopped-agy", "harness": "agy-attach", "comes_back_after_restart": true, "seq": 3},
    "s4": {"instance_id": "ins_legacy00004", "cell": "stale-agy", "harness": "agy-attach", "seq": 4},
    "s5": {"instance_id": "ins_ghostagy005", "cell": "ghost-agy", "harness": "agy-attach", "comes_back_after_restart": true, "seq": 5}
  }
}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindings), 0o600); err != nil {
		t.Fatalf("write bindings.json: %v", err)
	}
	stoppedDir := ccattach.ProxyDirOf(attachDir, "ins_stopcell003")
	if err := cli.EnsurePrivateDir(stoppedDir, cli.StateHome()); err != nil {
		t.Fatalf("mkdir stoppedDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stoppedDir, "stopped"), []byte("1\n"), 0o600); err != nil {
		t.Fatalf("write stopped sentinel: %v", err)
	}

	started := map[string]string{}
	orchestratorStartHarnessFunc = func(_, iid, harness string) {
		started[iid] = harness
	}

	// C1: Without machine-level autostart opt-in, manual `a4sx orchestrate --once` starts NOTHING.
	rcOff, outOff, errOff := runCapture([]string{"orchestrate", "--once", "--no-tray", "--json"})
	if rcOff != 0 || errOff != "" {
		t.Fatalf("orchestrate --once (machine off) failed rc=%d out=%q err=%q", rcOff, outOff, errOff)
	}
	mOff := decodeJSONMap(t, outOff)
	if mOff["autostart_enabled"] != false {
		t.Fatalf("expected autostart_enabled=false when machine opt-in is off, got %v", mOff)
	}
	if len(started) != 0 {
		t.Fatalf("C1 violation: manual orchestrate without machine opt-in started cells: %v", started)
	}
	rcOffHuman, outOffHuman, _ := runCapture([]string{"orchestrate", "--once", "--no-tray"})
	if rcOffHuman != 0 || !strings.Contains(outOffHuman, "turned off for this computer") {
		t.Fatalf("expected OrchestrateTextTurnedOff in human mode, got rc=%d out=%q", rcOffHuman, outOffHuman)
	}

	// C2: `host-status --json` shows comes_back_after_restart=true in read-only mode without starting anything.
	rcHS, outHS, errHS := runCapture([]string{"host-status", "--json"})
	if rcHS != 0 || errHS != "" {
		t.Fatalf("host-status failed rc=%d out=%q err=%q", rcHS, outHS, errHS)
	}
	if len(started) != 0 {
		t.Fatalf("host-status must never start cells: %v", started)
	}
	hsDoc := decodeJSONMap(t, outHS)
	hsTargets := hsDoc["snapshot"].(map[string]any)["targets"].([]any)
	if len(hsTargets) != 3 {
		t.Fatalf("expected 3 targets (2 agy-attach + 1 opencode) in host-status snapshot, got %v", hsTargets)
	}
	for _, raw := range hsTargets {
		tm := raw.(map[string]any)
		if tm["comes_back_after_restart"] != true {
			t.Fatalf("C2 violation: host-status missing comes_back_after_restart=true on %v", tm)
		}
	}

	// Now enable machine-level opt-in (LaunchAgent plist on macOS; install-manifest.json on Windows/Linux).
	if runtime.GOOS == "darwin" {
		if err := os.MkdirAll(installHooks.macLaunchAgentsDir, 0o700); err != nil {
			t.Fatalf("mkdir macLaunchAgentsDir: %v", err)
		}
		plistPath, err := install.LaunchAgentPlistPath(installHooks.macLaunchAgentsDir, install.WatchdogLaunchAgentLabel)
		if err != nil {
			t.Fatalf("LaunchAgentPlistPath: %v", err)
		}
		if err := os.WriteFile(plistPath, []byte("<plist/>"), 0o600); err != nil {
			t.Fatalf("write LaunchAgent plist: %v", err)
		}
	} else {
		installDir, err := install.DefaultInstallDir()
		if err != nil {
			t.Fatalf("DefaultInstallDir: %v", err)
		}
		if err := os.MkdirAll(installDir, 0o700); err != nil {
			t.Fatalf("mkdir installDir: %v", err)
		}
		if err := install.WriteManifest(filepath.Join(installDir, install.ManifestFileName), &install.Manifest{
			V:             install.ManifestVersion,
			InstalledAt:   "2026-12-20T00:00:00Z",
			InstallDir:    installDir,
			ExePath:       filepath.Join(installDir, install.ExeName()),
			Files:         []string{filepath.Join(installDir, install.ExeName())},
			ScheduledTask: `\a4sx\host-watchdog-0123456789ab`,
		}); err != nil {
			t.Fatalf("WriteManifest: %v", err)
		}
	}

	rc, out, errOut := runCapture([]string{"orchestrate", "--once", "--no-tray", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("orchestrate --once failed rc=%d out=%q err=%q", rc, out, errOut)
	}

	if started["ins_agylogon001"] != "agy-attach" {
		t.Fatalf("expected ins_agylogon001 started as agy-attach, got %q (all=%v)", started["ins_agylogon001"], started)
	}
	if _, ok := started["ins_stopcell003"]; ok {
		t.Fatalf("stopped cell ins_stopcell003 must not be started: %v", started)
	}
	if _, ok := started["ins_ghostagy005"]; ok {
		t.Fatalf("C5 violation: ghost agy-attach cell without live session was started: %v", started)
	}

	m := decodeJSONMap(t, out)
	snap := m["snapshot"].(map[string]any)
	targets := snap["targets"].([]any)
	if len(targets) != 3 {
		t.Fatalf("expected 3 discovered bound targets (2 agy-attach + 1 opencode), got %v", targets)
	}
	states := map[string]string{}
	for _, raw := range targets {
		tm := raw.(map[string]any)
		states[tm["instance_id"].(string)] = tm["state"].(string)
	}
	if states["ins_agylogon001"] != "starting" || states["ins_stopcell003"] != "stopped_by_user" {
		t.Fatalf("unexpected target states: %v", states)
	}
}

func TestCellAutostartCommand(t *testing.T) {
	isolateW5Env(t)
	resetOrchestratorHooks(t)
	prevMachine := machineAutostartCheckFunc
	t.Cleanup(func() { machineAutostartCheckFunc = prevMachine })

	// --help prints stamped SubHelpCellAutostart without migration.
	rc, out, _ := runCapture([]string{"cell", "autostart", "--help"})
	if rc != 0 || !strings.Contains(out, "usage: a4sx cell autostart") {
		t.Fatalf("cell autostart --help failed: rc=%d out=%q", rc, out)
	}

	// Missing args -> exit 2 with stamped CellAutostartTextMissingArgs.
	rc, _, errOut := runCapture([]string{"cell", "autostart"})
	if rc != 2 || !strings.Contains(errOut, "cell autostart needs --as <name> and on or off") {
		t.Fatalf("cell autostart missing args: rc=%d err=%q", rc, errOut)
	}

	// Seed an opencode cell and an agy-attach cell in cli.CellsRoot() + bindings.json.
	const meshID = "msh_0123456789abcdef"
	kd := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, iid string }{
		{"occell", "ins_ocautostart0001"},
		{"agycell", "ins_agyautostart002"},
	} {
		if err := cli.WritePrivate(filepath.Join(kd, tc.name+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
			t.Fatal(err)
		}
		meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q],"mesh_name":"gotest-isl"}`,
			tc.name, meshID, tc.iid, tc.iid)
		if err := cli.WritePrivate(filepath.Join(kd, tc.name+".json"), []byte(meta)); err != nil {
			t.Fatal(err)
		}
	}
	attachDir := ccattach.Root()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bindDoc := `{
  "v": 1,
  "seq": 2,
  "sessions": {
    "s_oc": {"instance_id": "ins_ocautostart0001", "cell": "occell", "harness": "opencode", "comes_back_after_restart": false, "seq": 1},
    "s_agy": {"instance_id": "ins_agyautostart002", "cell": "agycell", "harness": "agy-attach", "comes_back_after_restart": false, "seq": 2}
  }
}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Not found cell -> refusal with CellAutostartTextNotFound.
	rc, _, errOut = runCapture([]string{"cell", "autostart", "--as", "ghostcell", "on"})
	if rc != 1 || !strings.Contains(errOut, "has no local setup on this computer yet") {
		t.Fatalf("expected not found refusal: rc=%d err=%q", rc, errOut)
	}

	// OpenCode cell is now recoverable and toggles comes_back_after_restart cleanly.
	rc, _, errOut = runCapture([]string{"cell", "autostart", "--as", "occell", "on"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected opencode autostart on to succeed: rc=%d err=%q", rc, errOut)
	}

	// Attached cell (agy-attach) -> CellAutostartTextOnAttached.
	machineAutostartCheckFunc = func(string) bool { return true }
	rc, out, errOut = runCapture([]string{"cell", "autostart", "--as", "agycell", "on"})
	if rc != 0 || errOut != "" || !strings.Contains(out, "as soon as you open its Antigravity session again.") {
		t.Fatalf("on (attached): rc=%d out=%q err=%q", rc, out, errOut)
	}

	// Off -> CellAutostartTextOff + persists comes_back_after_restart=false in bindings.json.
	rc, out, errOut = runCapture([]string{"cell", "autostart", "--as", "agycell", "off"})
	if rc != 0 || errOut != "" || !strings.Contains(out, "won't come back after a restart on this computer.") {
		t.Fatalf("off: rc=%d out=%q err=%q", rc, out, errOut)
	}
	b := ccattach.ReadBindings(attachDir)
	if v, ok := b.Get("s_agy").Get("comes_back_after_restart"); !ok || v != false {
		t.Fatalf("expected comes_back_after_restart=false persisted, got %v", b.Get("s_agy"))
	}

	// C2: Re-binding via ccattach.Bind MUST preserve comes_back_after_restart=false!
	if _, err := ccattach.Bind("s_agy_rebind", ccattach.Entry{
		Name:       "agycell",
		InstanceID: "ins_agyautostart002",
		MeshID:     meshID,
		MeshName:   "gotest-isl",
		Harness:    cli.AgyAttachHarness,
	}, t.TempDir(), nil, nil); err != nil {
		t.Fatalf("ccattach.Bind rebind: %v", err)
	}
	bAfter := ccattach.ReadBindings(attachDir)
	if v, ok := bAfter.Get("s_agy_rebind").Get("comes_back_after_restart"); !ok || v != false {
		t.Fatalf("C2 violation: re-bind overwrote comes_back_after_restart=false: %v", bAfter.Get("s_agy_rebind"))
	}
}

// C5: After an agy-attach session exits, defaultOrchestratorStarter MUST NOT respawn the proxy.
func TestDefaultOrchestratorStarterSkipsAgyRespawnWhenSessionExited(t *testing.T) {
	isolateW5Env(t)
	prevStart := orchestratorStartHarnessFunc
	prevLive := orchestratorHasLiveSession
	t.Cleanup(func() {
		orchestratorStartHarnessFunc = prevStart
		orchestratorHasLiveSession = prevLive
	})

	attachDir := ccattach.Root()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Binding exists with comes_back_after_restart=true, but sessions.json has NO live host PID.
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(`{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_exited": {"instance_id": "ins_agyexited001", "cell": "winpc-agy", "harness": "agy-attach", "comes_back_after_restart": true, "seq": 1}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), []byte(`{"v":1,"seq":1,"regs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	called := false
	orchestratorHasLiveSession = orchestrator.HasLiveSessionForTarget
	orchestratorStartHarnessFunc = func(_, _, _ string) { called = true }

	err := defaultOrchestratorStarter(context.Background(), orchestrator.Target{
		InstanceID: "ins_agyexited001",
		Harness:    cli.AgyAttachHarness,
		AttachDir:  attachDir,
	})
	if !errors.Is(err, orchestrator.ErrStartSkipped) {
		t.Fatalf("defaultOrchestratorStarter expected ErrStartSkipped, got: %v", err)
	}
	if called {
		t.Fatal("C5 violation: defaultOrchestratorStarter respawned agy-attach proxy after session exited")
	}
}

func TestHostStatusReportsWaitingForConversation(t *testing.T) {
	root := isolateW5Env(t)
	resetOrchestratorHooks(t)

	fixedNow := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	orchestratorHooks.now = func() time.Time { return fixedNow }
	orchestratorHooks.stoppedCheck = func(orchestrator.Target) bool { return false }
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
		return orchestrator.ProbeResult{
			LocalHealthy:           true,
			WANOnline:              true,
			PushReady:              true,
			WaitingForConversation: true,
			MeshState:              "up",
			Impl:                   "go",
		}
	})

	cfgPath := writeTestOrchConfig(t, root, orchestratorConfig{
		V: 1,
		Targets: []orchestratorTargetCfg{
			{
				InstanceID: "ins_agywait01",
				CellName:   "devlaptop-agy",
				Harness:    "agy-attach",
			},
		},
	})

	rc, outJSON, errJSON := runCapture([]string{"host-status", "--config", cfgPath, "--json"})
	if rc != 0 || errJSON != "" {
		t.Fatalf("host-status --json failed rc=%d out=%q err=%q", rc, outJSON, errJSON)
	}
	m := decodeJSONMap(t, outJSON)
	targets := m["snapshot"].(map[string]any)["targets"].([]any)
	t0 := targets[0].(map[string]any)
	if t0["state"] != "healthy" || t0["waiting_for_conversation"] != true || t0["state_label"] != "waiting for its conversation" {
		t.Fatalf("host-status --json target[0] = %v, want waiting_for_conversation=true state_label=%q", t0, "waiting for its conversation")
	}

	rcTxt, outTxt, errTxt := runCapture([]string{"host-status", "--config", cfgPath})
	if rcTxt != 0 || errTxt != "" {
		t.Fatalf("host-status text failed rc=%d out=%q err=%q", rcTxt, outTxt, errTxt)
	}
	if !strings.Contains(outTxt, "devlaptop-agy: waiting for its conversation") {
		t.Fatalf("host-status text missing waiting-for-conversation label; got:\n%s", outTxt)
	}
}

func TestColdBootHostManifestPlusBindingsStartsProxyOnTickOne(t *testing.T) {
	isolateW5Env(t)
	resetOrchestratorHooks(t)
	prevMachine := machineAutostartCheckFunc
	prevStart := orchestratorStartHarnessFunc
	t.Cleanup(func() {
		machineAutostartCheckFunc = prevMachine
		orchestratorStartHarnessFunc = prevStart
	})
	machineAutostartCheckFunc = func(string) bool { return true }
	orchestratorHooks.stoppedCheck = func(orchestrator.Target) bool { return false }
	orchestratorHooks.probe = orchestrator.ProbeFunc(func(_ context.Context, _ orchestrator.Target) orchestrator.ProbeResult {
		return orchestrator.ProbeResult{LocalHealthy: false, Err: orchestrator.ErrProxyNotRunning}
	})

	// Persist host-manifest.json with one cell (no Autostart field, as written by cell attach).
	if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: "ins_coldboot01",
		CellName:   "winpc-agy",
		Harness:    cli.AgyAttachHarness,
	}); err != nil {
		t.Fatalf("UpsertHostManifestTarget: %v", err)
	}

	// Persist bindings.json with comes_back_after_restart=true.
	attachDir := ccattach.Root()
	if err := cli.EnsurePrivateDir(attachDir, cli.StateHome()); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	bindings := `{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_cold": {"instance_id": "ins_coldboot01", "cell": "winpc-agy", "harness": "agy-attach", "comes_back_after_restart": true, "seq": 1}
  }
}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindings), 0o600); err != nil {
		t.Fatalf("write bindings.json: %v", err)
	}

	// 1. Even before a live session exists in sessions.json, host-status must show comes_back_after_restart=true.
	rcHS0, outHS0, errHS0 := runCapture([]string{"host-status", "--json"})
	if rcHS0 != 0 || errHS0 != "" {
		t.Fatalf("host-status (pre-live) failed rc=%d out=%q err=%q", rcHS0, outHS0, errHS0)
	}
	hs0 := decodeJSONMap(t, outHS0)
	t0 := hs0["snapshot"].(map[string]any)["targets"].([]any)
	if len(t0) != 1 || t0[0].(map[string]any)["comes_back_after_restart"] != true {
		t.Fatalf("expected host-status to reflect comes_back_after_restart=true from bindings.json, got %v", t0)
	}

	// 2. With a live Antigravity session registered in sessions.json, RunHost (`orchestrate --once`)
	// must report comes_back_after_restart=true AND start the proxy on tick 1.
	pid := os.Getpid()
	pstart, err := pf.ProcStart(pid)
	if err != nil || pstart == "" {
		t.Fatalf("ProcStart(%d): err=%v start=%q", pid, err, pstart)
	}
	sessionsDoc := fmt.Sprintf(`{"v":1,"seq":1,"regs":[{"host_pid":%d,"proc_start":%q,"session_id":"s_cold","seq":1}]}`, pid, pstart)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), []byte(sessionsDoc), 0o600); err != nil {
		t.Fatalf("write sessions.json: %v", err)
	}

	started := map[string]string{}
	orchestratorStartHarnessFunc = func(_, iid, harness string) {
		started[iid] = harness
	}

	rc, out, errOut := runCapture([]string{"orchestrate", "--once", "--no-tray", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("orchestrate --once failed rc=%d out=%q err=%q", rc, out, errOut)
	}
	if started["ins_coldboot01"] != cli.AgyAttachHarness {
		t.Fatalf("expected winpc-agy proxy started on tick 1 with agy-attach, got %v", started)
	}
	doc := decodeJSONMap(t, out)
	targets := doc["snapshot"].(map[string]any)["targets"].([]any)
	if len(targets) != 1 {
		t.Fatalf("expected 1 target in snapshot, got %v", targets)
	}
	tm := targets[0].(map[string]any)
	if tm["comes_back_after_restart"] != true || tm["state"] != "starting" {
		t.Fatalf("expected comes_back_after_restart=true state=starting, got %v", tm)
	}
}

// A damaged or newer update journal is no reason to hide the cells: host-status shows them with one sentence, and
// changes nothing.
func TestHostStatusShowsTheCellsOverAnUnusableJournal(t *testing.T) {
	for raw, want := range map[string]string{
		`{"v": 1, "state": "id`:        "a4sx couldn't read the record of the last update and left it as it was. The next update tries again.",
		`{"v": 2, "state": "resting"}`: "This was updated by a newer a4sx.",
	} {
		root := isolateW5Env(t)
		resetOrchestratorHooks(t)
		jp := filepath.Join(root, "orch", "update-state.json")
		if err := os.MkdirAll(filepath.Dir(jp), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jp, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		orchestratorHooks.journalPath = jp
		orchestratorHooks.stoppedCheck = func(orchestrator.Target) bool { return false }
		orchestratorHooks.probe = orchestrator.ProbeFunc(func(context.Context, orchestrator.Target) orchestrator.ProbeResult {
			return orchestrator.ProbeResult{LocalHealthy: true, WaitingForConversation: true}
		})
		cfg := writeTestOrchConfig(t, root, orchestratorConfig{V: 1, Targets: []orchestratorTargetCfg{
			{InstanceID: "ins_shown01", CellName: "shown-cell", Harness: "agy-attach"}}})

		rc, out, errOut := runCapture([]string{"host-status", "--config", cfg})
		if rc != 0 || strings.TrimSpace(errOut) != want || !strings.Contains(out, "shown-cell") {
			t.Errorf("%s: rc %d, %q %q", raw, rc, out, errOut)
		}
		rc, out, _ = runCapture([]string{"host-status", "--config", cfg, "--json"})
		m := decodeJSONMap(t, out)
		if code, _ := m["journal_warning"].(string); rc != 0 || code == "" || !strings.Contains(out, "shown-cell") {
			t.Errorf("%s --json: rc %d, %s", raw, rc, out)
		}
		entries, _ := os.ReadDir(filepath.Dir(jp))
		if now, _ := os.ReadFile(jp); string(now) != raw || len(entries) != 1 {
			t.Errorf("%s: changed to %q, %d files", raw, now, len(entries))
		}
	}
}
