package status

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestW13CellStartedAfterLaunchLockAndPreClickPIDs(t *testing.T) {
	island, err := cli.Island()
	if err != nil || island == "" {
		island = "testisland"
	}
	a4sxDir := t.TempDir()
	cell := "w13-lock-cell"
	stateDir := filepath.Join(a4sxDir, "agents", cell, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(stateDir, "launch-"+island+".lock")
	infoPath := filepath.Join(stateDir, "launch-"+island+".json")

	now := time.Now().Truncate(time.Second)
	clickedAt := now.Add(850 * time.Millisecond) // same whole second as now
	overlayDir := filepath.Join(a4sxDir, "harness", cell, "claude")
	if err := os.MkdirAll(overlayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	diagPath := filepath.Join(overlayDir, "a4sx-diagnose.json")

	writeInfo := func(pid int, started int64) {
		raw, _ := json.Marshal(map[string]any{"v": 1, "pid": pid, "started": started})
		if err := os.WriteFile(infoPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeDiag := func(doc map[string]any) {
		raw, _ := json.Marshal(doc)
		if err := os.WriteFile(diagPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	freshUpdated := now.UTC().Format(time.RFC3339)
	validDiag := map[string]any{
		"cell":        cell,
		"harness_pid": os.Getpid(),
		"proxy_pid":   os.Getpid(),
		"updated":     freshUpdated,
	}

	// 1. Unlocked lock file must NOT count as running even with a valid diagnose file.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	writeInfo(os.Getpid(), now.Unix())
	writeDiag(validDiag)
	if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
		t.Fatalf("unlocked launch lock file must not count as running")
	}

	// 2. Acquire real exclusive lock (simulating a live a4sx launch process).
	// On Windows, LockFileEx conflicts across distinct handles in the same process too,
	// so holding lockFile here tests real lock contention via isLaunchLockHeld.
	lockFile, err := pf.OpenNoFollow(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := pf.LockNB(lockFile.Fd()); err != nil {
		t.Fatalf("acquire test lock: %v", err)
	}

	// Stale launch timestamp (older than clickedAt.Truncate(time.Second)) must NOT count.
	writeInfo(os.Getpid(), now.Add(-2*time.Second).Unix())
	writeDiag(validDiag)
	if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
		t.Fatalf("stale launch record older than clickedAt.Truncate(time.Second) must not count")
	}

	// Whole-second launch timestamp equal to clickedAt.Truncate(time.Second) with diagnose checks.
	writeInfo(os.Getpid(), now.Unix())
	if runtime.GOOS == "windows" {
		// Missing a4sx-diagnose.json must NOT count.
		_ = os.Remove(diagPath)
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("missing a4sx-diagnose.json must not count as launched")
		}
		// Stale diagnose timestamp must NOT count even with live PIDs.
		writeDiag(map[string]any{
			"cell":        cell,
			"harness_pid": os.Getpid(),
			"proxy_pid":   os.Getpid(),
			"updated":     now.Add(-2 * time.Second).UTC().Format(time.RFC3339),
		})
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("stale a4sx-diagnose.json updated timestamp must not count as launched")
		}
		// Dead/missing harness_pid must NOT count.
		writeDiag(map[string]any{
			"cell":        cell,
			"harness_pid": 99999999,
			"proxy_pid":   os.Getpid(),
			"updated":     freshUpdated,
		})
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("dead harness_pid in a4sx-diagnose.json must not count as launched")
		}
		// Dead/missing proxy_pid must NOT count.
		writeDiag(map[string]any{
			"cell":        cell,
			"harness_pid": os.Getpid(),
			"proxy_pid":   99999999,
			"updated":     freshUpdated,
		})
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("dead proxy_pid in a4sx-diagnose.json must not count as launched")
		}
		// proxy_exit present (even 0) must NOT count.
		writeDiag(map[string]any{
			"cell":        cell,
			"harness_pid": os.Getpid(),
			"proxy_pid":   os.Getpid(),
			"proxy_exit":  0,
			"updated":     freshUpdated,
		})
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("proxy_exit present in a4sx-diagnose.json must not count as launched")
		}
		// All conditions satisfied must count!
		writeDiag(validDiag)
		if !CellStartedAfterExcluding(a4sxDir, cell, clickedAt, nil) {
			t.Fatalf("expected held launch lock + valid fresh a4sx-diagnose.json to count on Windows")
		}
		// Pre-click PID snapshot must exclude an already-running PID even in the same second.
		pre := CellLaunchPIDs(a4sxDir, cell)
		if !pre[os.Getpid()] {
			t.Fatalf("CellLaunchPIDs missing held launch PID %d: %v", os.Getpid(), pre)
		}
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, pre) {
			t.Fatalf("pre-click PID must be excluded even when started == clickedAt.Truncate(time.Second)")
		}
		// Also reject pre-click PID even if timestamp were newer.
		writeInfo(os.Getpid(), now.Add(2*time.Second).Unix())
		if CellStartedAfterExcluding(a4sxDir, cell, clickedAt, pre) {
			t.Fatalf("pre-click PID must be excluded regardless of timestamp")
		}
	}
}

func buildGoBinForTest(t *testing.T, moduleDir, outDir, name, pkg string) string {
	t.Helper()
	exe := filepath.Join(outDir, name)
	if runtime.GOOS == "windows" && filepath.Ext(exe) == "" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", exe, pkg)
	cmd.Dir = moduleDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	return exe
}

func buildFakeClaudeForTest(t *testing.T, outDir string) string {
	t.Helper()
	srcDir := filepath.Join(outDir, "fakeclaude-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const src = `package main

import (
	"os"
	"time"
)

func main() {
	if ready := os.Getenv("FAKE_CLAUDE_READY"); ready != "" {
		_ = os.WriteFile(ready, []byte("ready"), 0o600)
	}
	stop := os.Getenv("FAKE_CLAUDE_STOP")
	if stop == "" {
		os.Exit(0)
	}
	for {
		if _, err := os.Stat(stop); err == nil {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fakeclaude\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return buildGoBinForTest(t, srcDir, outDir, "claude", ".")
}

func setupIsolatedRealLaunchCell(t *testing.T, root, cellName, base, claudePath string) (a4sxDir, workDir, cfgPath string) {
	t.Helper()
	stateHome := filepath.Join(root, "state")
	a4sxDir = filepath.Join(stateHome, "a4sx")
	cellsDir := filepath.Join(a4sxDir, "keys", "cells", "standalone")
	if err := os.MkdirAll(stateHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(cellsDir, stateHome); err != nil {
		t.Fatal(err)
	}
	workDir = filepath.Join(root, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(cellsDir, cellName+".key")
	metaPath := filepath.Join(cellsDir, cellName+".json")
	if err := cli.WritePrivate(keyPath, []byte("a4sx_cellkey_w13_real_test_1234567890\n")); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.MarshalIndent(map[string]any{
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{},
		"name":        cellName,
		"instance_id": "ins_w13real0001",
		"cells":       []string{"ins_w13real0001"},
		"base":        base,
		"mesh_name":   "testmesh",
		"standalone":  true,
	}, "", "  ")
	if err := cli.WritePrivate(metaPath, meta); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(root, "config.json")
	cfgRaw, _ := json.MarshalIndent(map[string]any{
		"harness": map[string]any{
			"claude_path": claudePath,
		},
	}, "", "  ")
	if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	return a4sxDir, workDir, cfgPath
}

func isolatedRealLaunchEnv(root, cfgPath string, extra ...string) []string {
	stateHome := filepath.Join(root, "state")
	env := append(os.Environ(),
		"HOME="+root,
		"USERPROFILE="+root,
		"APPDATA="+filepath.Join(root, "AppData", "Roaming"),
		"LOCALAPPDATA="+stateHome,
		"XDG_STATE_HOME="+stateHome,
		"XDG_CONFIG_HOME="+filepath.Join(root, "xdg-cfg"),
		"XDG_RUNTIME_DIR="+filepath.Join(root, "run"),
		"A4SX_CONFIG="+cfgPath,
	)
	return append(env, extra...)
}

func pathWithoutA4sxProxy() string {
	var kept []string
	proxyName := "a4sx-ipc-proxy"
	if runtime.GOOS == "windows" {
		proxyName += ".exe"
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, proxyName)); err == nil {
			continue
		}
		kept = append(kept, dir)
	}
	return strings.Join(kept, string(os.PathListSeparator))
}

func shortTempRoot(t *testing.T) string {
	t.Helper()
	// Windows AF_UNIX socket paths require the profile folder path to be <= 53 bytes.
	// Using os.MkdirTemp("", "w") avoids appending the long Go subtest name while still
	// respecting the process temp directory (no hardcoded path).
	root, err := os.MkdirTemp("", "w")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func TestW13RealA4sxLaunchDetection(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", "hostpath", "hostpath.go")); err != nil {
		t.Skip("ui-spike/hostpath/hostpath.go is not present on private/app-018")
	}
	moduleDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	a4sxBin := buildGoBinForTest(t, moduleDir, binDir, "a4sx", "./cmd/a4sx")
	proxyOut := filepath.Join(binDir, "a4sx-ipc-proxy")
	if runtime.GOOS == "windows" {
		proxyOut += ".exe"
	}
	testiso.BuildProxy(t, proxyOut)
	fakeClaude := buildFakeClaudeForTest(t, binDir)

	t.Run("positive_real_launch_with_live_diagnose", func(t *testing.T) {
		root := shortTempRoot(t)
		cellName := "w13-real-cell"
		a4sxDir, workDir, cfgPath := setupIsolatedRealLaunchCell(t, root, cellName, "127.0.0.1:18080", fakeClaude)
		readyFile := filepath.Join(root, "claude.ready")
		stopFile := filepath.Join(root, "claude.stop")
		preClickPIDs := CellLaunchPIDs(a4sxDir, cellName)
		clickedAt := time.Now()

		cmd := exec.Command(a4sxBin, "launch", "--cell", cellName, "--local-login", "--config", cfgPath)
		cmd.Dir = workDir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdout = &bytes.Buffer{}
		cmd.Env = isolatedRealLaunchEnv(root, cfgPath,
			"FAKE_CLAUDE_READY="+readyFile,
			"FAKE_CLAUDE_STOP="+stopFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start real a4sx launch: %v", err)
		}
		defer func() {
			_ = os.WriteFile(stopFile, []byte("stop"), 0o600)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}()

		// Wait until CellStartedAfterExcluding detects the REAL lock + JSON + live fresh a4sx-diagnose.json.
		deadline := time.Now().Add(15 * time.Second)
		detected := false
		for time.Now().Before(deadline) {
			if CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
				detected = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !detected {
			diagPath := filepath.Join(a4sxDir, "harness", cellName, "claude", "a4sx-diagnose.json")
			diagRaw, _ := os.ReadFile(diagPath)
			t.Fatalf("CellStartedAfterExcluding did not detect real a4sx launch; diag=%s stderr=%s", string(diagRaw), stderr.String())
		}

		// Verify the PID snapshot catches the real a4sx PID and excludes it if pre-click.
		livePIDs := CellLaunchPIDs(a4sxDir, cellName)
		if !livePIDs[cmd.Process.Pid] {
			t.Fatalf("CellLaunchPIDs=%v does not contain real a4sx PID %d", livePIDs, cmd.Process.Pid)
		}
		if CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, livePIDs) {
			t.Fatalf("expected CellStartedAfterExcluding to return false when real a4sx PID is in preClickPIDs")
		}

		// Stop the stand-in claude binary so real a4sx exits cleanly and releases its lock.
		_ = os.WriteFile(stopFile, []byte("stop"), 0o600)
		_ = cmd.Wait()
		if CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
			t.Fatalf("expected CellStartedAfterExcluding to return false after real a4sx exited")
		}
	})

	t.Run("negative_claude_cannot_start", func(t *testing.T) {
		root := shortTempRoot(t)
		cellName := "w14-no-claude"
		missingClaude := filepath.Join(root, "does-not-exist-claude.exe")
		a4sxDir, workDir, cfgPath := setupIsolatedRealLaunchCell(t, root, cellName, "127.0.0.1:18080", missingClaude)
		preClickPIDs := CellLaunchPIDs(a4sxDir, cellName)
		clickedAt := time.Now()

		cmd := exec.Command(a4sxBin, "launch", "--cell", cellName, "--local-login", "--config", cfgPath)
		cmd.Dir = workDir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdout = &bytes.Buffer{}
		cmd.Env = isolatedRealLaunchEnv(root, cfgPath)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start real a4sx launch: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		sawLaunched := false
		timeout := time.After(15 * time.Second)
	poll:
		for {
			if CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
				sawLaunched = true
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("expected non-zero exit when claude_path is missing; stderr=%s", stderr.String())
				}
				break poll
			case <-timeout:
				_ = cmd.Process.Kill()
				<-done
				t.Fatalf("real a4sx launch timed out; stderr=%s", stderr.String())
			case <-time.After(25 * time.Millisecond):
			}
		}
		if strings.Contains(stderr.String(), "too long") {
			t.Fatalf("unexpected profile path length error: %s", stderr.String())
		}
		if sawLaunched || CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
			t.Fatalf("must not count as Launched when stand-in Claude Code cannot be started; stderr=%s", stderr.String())
		}
	})

	t.Run("negative_fails_after_acquiring_lock", func(t *testing.T) {
		root := shortTempRoot(t)
		cellName := "w14-fail-after-lock"
		a4sxDir, workDir, cfgPath := setupIsolatedRealLaunchCell(t, root, cellName, "127.0.0.1:1", fakeClaude)
		// Run a copy of a4sx in a directory WITHOUT a4sx-ipc-proxy so it acquires the
		// launch lock and then fails immediately with proxy-missing before starting claude.
		noProxyDir := t.TempDir()
		a4sxNoProxy := buildGoBinForTest(t, moduleDir, noProxyDir, "a4sx", "./cmd/a4sx")
		stopFile := filepath.Join(root, "claude.stop")
		_ = os.WriteFile(stopFile, []byte("stop"), 0o600)
		preClickPIDs := CellLaunchPIDs(a4sxDir, cellName)
		clickedAt := time.Now()

		cmd := exec.Command(a4sxNoProxy, "launch", "--cell", cellName, "--local-login", "--config", cfgPath)
		cmd.Dir = workDir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdout = &bytes.Buffer{}
		cmd.Env = isolatedRealLaunchEnv(root, cfgPath, "FAKE_CLAUDE_STOP="+stopFile, "PATH="+pathWithoutA4sxProxy())
		if err := cmd.Start(); err != nil {
			t.Fatalf("start real a4sx launch: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		sawLaunched := false
		timeout := time.After(15 * time.Second)
	poll:
		for {
			if CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
				sawLaunched = true
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("expected non-zero exit when a4sx fails after lock; stderr=%s", stderr.String())
				}
				break poll
			case <-timeout:
				_ = cmd.Process.Kill()
				<-done
				t.Fatalf("real a4sx launch timed out; stderr=%s", stderr.String())
			case <-time.After(25 * time.Millisecond):
			}
		}
		if strings.Contains(stderr.String(), "too long") {
			t.Fatalf("unexpected profile path length error: %s", stderr.String())
		}
		if !strings.Contains(stderr.String(), "a4sx-ipc-proxy") {
			t.Fatalf("expected failure after lock due to missing a4sx-ipc-proxy; stderr=%s", stderr.String())
		}
		if sawLaunched || CellStartedAfterExcluding(a4sxDir, cellName, clickedAt, preClickPIDs) {
			t.Fatalf("must not count as Launched when a4sx launch fails after acquiring the lock; stderr=%s", stderr.String())
		}
	})
}
