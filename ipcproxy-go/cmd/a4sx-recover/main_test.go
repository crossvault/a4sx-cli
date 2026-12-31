package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func buildStubExecutable(t *testing.T, exitCode int, label string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	goMod := "module recoverstub\n\ngo 1.21\n"
	src := `package main

import (
	"fmt"
	"os"
	"strings"
)

const label = ` + strconv.Quote(label) + `

func main() {
	if len(os.Args) > 1 {
		fmt.Printf("%s:%s\n", label, strings.Join(os.Args[1:], ","))
	} else {
		fmt.Println(label)
	}
	os.Exit(` + strconv.Itoa(exitCode) + `)
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	outName := "stub"
	if runtime.GOOS == "windows" {
		outName += ".exe"
	}
	outPath := filepath.Join(srcDir, outName)
	cmd := exec.Command("go", "build", "-trimpath", "-o", outPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build stub: %v\n%s", err, string(out))
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type desktopBundleFixture struct {
	root        string
	installDir  string
	journalPath string
	v2Path      string
	names       []string
	prevBytes   map[string][]byte
	newBytes    map[string][]byte
	prevSHA     map[string]string
	targetSHA   map[string]string
}

func setupPendingDesktopBundle(t *testing.T, prevWatchdog, newWatchdog []byte, maxAttempts int) *desktopBundleFixture {
	t.Helper()
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	orchDir := filepath.Join(root, "state", "a4sx", "orchestrator")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(orchDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	names := []string{
		"a4sx-mesh" + ext,
		"a4sx" + ext,
		"a4sx-ipc-proxy" + ext,
		"a4sx-watchdog" + ext,
	}

	prevBytes := map[string][]byte{
		names[0]: []byte("mesh-v0.1.5-good"),
		names[1]: []byte("cli-v0.1.5-good"),
		names[2]: []byte("proxy-v0.1.5-good"),
		names[3]: prevWatchdog,
	}
	newBytes := map[string][]byte{
		names[0]: []byte("mesh-v0.1.6-broken"),
		names[1]: []byte("cli-v0.1.6-broken"),
		names[2]: []byte("proxy-v0.1.6-broken"),
		names[3]: newWatchdog,
	}

	const prevToken = "0123456789abcdef"
	prevSHA := make(map[string]string, len(names))
	targetSHA := make(map[string]string, len(names))
	entries := make([]updatejournal.FileEntry, 0, len(names))

	for _, name := range names {
		prevName := name + ".prev." + prevToken
		if err := os.WriteFile(filepath.Join(installDir, name), newBytes[name], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(installDir, prevName), prevBytes[name], 0o755); err != nil {
			t.Fatal(err)
		}
		pHash := sha256Bytes(prevBytes[name])
		tHash := sha256Bytes(newBytes[name])
		prevSHA[name] = pHash
		targetSHA[name] = tHash
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      name,
			PrevRelPath:  prevName,
			PrevSHA256:   pHash,
			TargetSHA256: tHash,
		})
	}

	journalPath := filepath.Join(orchDir, "update-state.json")
	_, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		PrevVersion:   "0.1.5",
		TargetVersion: "0.1.6",
		Files:         entries,
		MaxAttempts:   maxAttempts,
		VerifyWindow:  90 * time.Second,
	})
	if err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	return &desktopBundleFixture{
		root:        root,
		installDir:  installDir,
		journalPath: journalPath,
		v2Path:      updatejournal.V2Path(journalPath),
		names:       names,
		prevBytes:   prevBytes,
		newBytes:    newBytes,
		prevSHA:     prevSHA,
		targetSHA:   targetSHA,
	}
}

func assertAllBinariesSHA(t *testing.T, fx *desktopBundleFixture, want map[string]string) {
	t.Helper()
	for _, name := range fx.names {
		raw, err := os.ReadFile(filepath.Join(fx.installDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		got := sha256Bytes(raw)
		if got != want[name] {
			t.Fatalf("%s sha256 = %s, want %s", name, got, want[name])
		}
	}
}

func readV1StateAndBadVersions(t *testing.T, v1Path string) (string, []string) {
	t.Helper()
	raw, err := os.ReadFile(v1Path)
	if err != nil {
		t.Fatalf("read v1 journal: %v", err)
	}
	var doc struct {
		State       string `json:"state"`
		BadVersions []struct {
			Version string `json:"version"`
		} `json:"bad_versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal v1 journal: %v", err)
	}
	var bad []string
	for _, b := range doc.BadVersions {
		bad = append(bad, b.Version)
	}
	return doc.State, bad
}

func TestMain(m *testing.M) {
	os.Exit(testiso.Main(m))
}

func TestSwitchOffPassesThroughWithoutJournalMutation(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "")

	goodWD := buildStubExecutable(t, 0, "wd-v0.1.5")
	badWD := buildStubExecutable(t, 43, "wd-v0.1.6-crash")
	fx := setupPendingDesktopBundle(t, goodWD, badWD, 3)

	v1Before, err := os.ReadFile(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	v2Before, err := os.ReadFile(fx.v2Path)
	if err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rc := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--", "--once", "--no-tray",
	}, &out, &errBuf)
	if rc != 43 {
		t.Fatalf("switch OFF exit code = %d, want 43", rc)
	}
	if !strings.Contains(out.String(), "wd-v0.1.6-crash:--once,--no-tray") {
		t.Fatalf("expected watchdog stdout passthrough, got %q", out.String())
	}

	v1After, err := os.ReadFile(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	v2After, err := os.ReadFile(fx.v2Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v1Before, v1After) || !bytes.Equal(v2Before, v2After) {
		t.Fatalf("switch OFF mutated journal files")
	}
	assertAllBinariesSHA(t, fx, fx.targetSHA)
}

func TestSwitchOnCleanExitDoesNotIncrementAttempts(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	prevWD := buildStubExecutable(t, 0, "wd-v0.1.5")
	newGoodWD := buildStubExecutable(t, 0, "wd-v0.1.6-ok")
	fx := setupPendingDesktopBundle(t, prevWD, newGoodWD, 3)

	var out, errBuf bytes.Buffer
	rc := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--once",
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("clean exit rc = %d, want 0 (stderr=%s)", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "wd-v0.1.6-ok") {
		t.Fatalf("expected stdout from watchdog, got %q", out.String())
	}

	j, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if j.State != updatejournal.StatePendingVerify {
		t.Fatalf("state = %s, want pending_verify", j.State)
	}
	if j.Attempts != 0 {
		t.Fatalf("attempts = %d, want 0 after clean exit", j.Attempts)
	}
	assertAllBinariesSHA(t, fx, fx.targetSHA)
}

func TestSwitchOnCrashingWatchdogRollsBackAll4BinariesOnMaxAttempts(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	prevWD := buildStubExecutable(t, 0, "wd-v0.1.5-restored")
	badWD := buildStubExecutable(t, 43, "wd-v0.1.6-crash")
	fx := setupPendingDesktopBundle(t, prevWD, badWD, 3)

	// Attempts 1..3 (up to MaxAttempts=3): increment attempts, stay on vN+1, return watchdog exit 43.
	for attempt := 1; attempt <= 3; attempt++ {
		var out, errBuf bytes.Buffer
		rc := runRecover([]string{
			"--journal", fx.journalPath,
			"--install-dir", fx.installDir,
			"--json",
		}, &out, &errBuf)
		if rc != 43 {
			t.Fatalf("attempt %d: rc = %d, want 43 (out=%s stderr=%s)", attempt, rc, out.String(), errBuf.String())
		}
		var res recoverResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("attempt %d: parse json: %v (raw=%q)", attempt, err, out.String())
		}
		if res.Action != "attempt_recorded" || res.Attempts != attempt || res.RolledBack {
			t.Fatalf("attempt %d: unexpected result %+v", attempt, res)
		}
		j, err := updatejournal.Load(fx.journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if j.State != updatejournal.StatePendingVerify || j.Attempts != attempt {
			t.Fatalf("attempt %d: journal state=%s attempts=%d", attempt, j.State, j.Attempts)
		}
		assertAllBinariesSHA(t, fx, fx.targetSHA)
	}

	// Attempt 4 exceeds MaxAttempts (3) -> executes rollback -> restores ALL 4 binaries -> returns 0.
	var out4, err4 bytes.Buffer
	rc4 := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--json",
	}, &out4, &err4)
	if rc4 != 0 {
		t.Fatalf("attempt 4 rollback: rc = %d, want 0 (out=%s stderr=%s)", rc4, out4.String(), err4.String())
	}
	var res4 recoverResult
	if err := json.Unmarshal(out4.Bytes(), &res4); err != nil {
		t.Fatalf("attempt 4: parse json: %v", err)
	}
	if !res4.OK || !res4.RolledBack || res4.Action != "rolled_back" || res4.JournalState != string(updatejournal.StateRolledBack) {
		t.Fatalf("attempt 4: unexpected result %+v", res4)
	}

	// All 4 binaries (including a4sx-watchdog itself!) restored byte-for-byte to PrevSHA256.
	assertAllBinariesSHA(t, fx, fx.prevSHA)

	// Both v2 and lockstep v1 record state=rolled_back and "0.1.6" in bad_versions.
	j2, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if j2.State != updatejournal.StateRolledBack || !j2.HasBadVersion("0.1.6") {
		t.Fatalf("v2 journal = state:%s bad:%+v", j2.State, j2.BadVersions)
	}
	v1State, v1Bad := readV1StateAndBadVersions(t, fx.journalPath)
	if v1State != string(updatejournal.StateRolledBack) || len(v1Bad) == 0 || v1Bad[0] != "0.1.6" {
		t.Fatalf("v1 journal = state:%s bad:%v", v1State, v1Bad)
	}

	// Subsequent run launches restored vN watchdog cleanly (exit 0).
	var out5, err5 bytes.Buffer
	rc5 := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
	}, &out5, &err5)
	if rc5 != 0 {
		t.Fatalf("post-rollback run: rc = %d, want 0 (stderr=%s)", rc5, err5.String())
	}
	if !strings.Contains(out5.String(), "wd-v0.1.5-restored") {
		t.Fatalf("expected restored vN watchdog output, got %q", out5.String())
	}
}

func TestSwitchOnResumesInterruptedRollingBackState(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	prevWD := buildStubExecutable(t, 0, "wd-v0.1.5-resumed")
	badWD := buildStubExecutable(t, 43, "wd-v0.1.6-crash")
	fx := setupPendingDesktopBundle(t, prevWD, badWD, 3)

	// Simulate crash mid-rollback: state persisted as rolling_back, first 2 binaries
	// already restored while a4sx-ipc-proxy and a4sx-watchdog are still vN+1.
	j, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	j.State = updatejournal.StateRollingBack
	j.LastReason = "interrupted_power_cut"
	v2Raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.v2Path, v2Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	v1Raw, err := json.MarshalIndent(j.ToV1(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.journalPath, v1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Partially restore only a4sx-mesh to simulate power-cut mid-swap.
	if err := os.WriteFile(filepath.Join(fx.installDir, fx.names[0]), fx.prevBytes[fx.names[0]], 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rc := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--once",
		"--json",
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("resume rolling_back: rc = %d, want 0 (out=%s stderr=%s)", rc, out.String(), errBuf.String())
	}
	var res recoverResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("parse json: %v", err)
	}
	if !res.OK || !res.ResumedRollingBack || res.Action != "resumed_and_started" || res.WatchdogExitCode != 0 {
		t.Fatalf("unexpected resume result: %+v", res)
	}
	if !strings.Contains(res.WatchdogStdout, "wd-v0.1.5-resumed") {
		t.Fatalf("expected restored watchdog stdout, got %q", res.WatchdogStdout)
	}

	assertAllBinariesSHA(t, fx, fx.prevSHA)
	j2, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if j2.State != updatejournal.StateRolledBack || !j2.HasBadVersion("0.1.6") {
		t.Fatalf("post-resume v2 journal: state=%s bad=%+v", j2.State, j2.BadVersions)
	}
	v1State, v1Bad := readV1StateAndBadVersions(t, fx.journalPath)
	if v1State != string(updatejournal.StateRolledBack) || len(v1Bad) == 0 || v1Bad[0] != "0.1.6" {
		t.Fatalf("post-resume v1 journal: state=%s bad=%v", v1State, v1Bad)
	}
}

func TestSwitchOnHeldUpdateLockDefersWithoutCorruptingFiles(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	prevWD := buildStubExecutable(t, 0, "wd-v0.1.5-after-lock")
	badWD := buildStubExecutable(t, 43, "wd-v0.1.6-crash")
	fx := setupPendingDesktopBundle(t, prevWD, badWD, 1)

	// First attempt consumes MaxAttempts=1; next attempt will exceed MaxAttempts.
	var out1, err1 bytes.Buffer
	if rc1 := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--json",
	}, &out1, &err1); rc1 != 43 {
		t.Fatalf("attempt 1 rc = %d, want 43", rc1)
	}

	// Hold update.lock externally (simulating concurrent updater).
	lk, err := update.AcquireLock(fx.installDir)
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}

	var out, errBuf bytes.Buffer
	rc := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--json",
	}, &out, &errBuf)
	if rc != 43 {
		_ = lk.Release()
		t.Fatalf("held lock rc = %d, want 43 (out=%s)", rc, out.String())
	}
	var res recoverResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		_ = lk.Release()
		t.Fatalf("parse json: %v", err)
	}
	if res.OK || !res.DeferredLockBusy || res.RolledBack || res.Action != "deferred_lock_busy" {
		_ = lk.Release()
		t.Fatalf("unexpected held-lock result: %+v", res)
	}

	// Binaries must be completely untouched while lock is held.
	assertAllBinariesSHA(t, fx, fx.targetSHA)
	j, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		_ = lk.Release()
		t.Fatal(err)
	}
	if j.State != updatejournal.StatePendingVerify {
		_ = lk.Release()
		t.Fatalf("state while locked = %s, want pending_verify", j.State)
	}

	// Also verify StateRollingBack defers cleanly (exit 0) when lock is held.
	j.State = updatejournal.StateRollingBack
	v2Raw, _ := json.MarshalIndent(j, "", "  ")
	if err := os.WriteFile(fx.v2Path, v2Raw, 0o600); err != nil {
		_ = lk.Release()
		t.Fatal(err)
	}
	var outRB, errRB bytes.Buffer
	rcRB := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--json",
	}, &outRB, &errRB)
	if rcRB != 0 {
		_ = lk.Release()
		t.Fatalf("rolling_back held lock rc = %d, want 0 (out=%s)", rcRB, outRB.String())
	}
	var resRB recoverResult
	if err := json.Unmarshal(outRB.Bytes(), &resRB); err != nil {
		_ = lk.Release()
		t.Fatalf("parse json: %v", err)
	}
	if !resRB.OK || !resRB.DeferredLockBusy || resRB.Action != "deferred_lock_busy" {
		_ = lk.Release()
		t.Fatalf("unexpected rolling_back held-lock result: %+v", resRB)
	}
	assertAllBinariesSHA(t, fx, fx.targetSHA)

	// Release lock -> next invocation finishes rollback cleanly.
	if err := lk.Release(); err != nil {
		t.Fatal(err)
	}
	var outDone, errDone bytes.Buffer
	rcDone := runRecover([]string{
		"--journal", fx.journalPath,
		"--install-dir", fx.installDir,
		"--json",
	}, &outDone, &errDone)
	if rcDone != 0 {
		t.Fatalf("post-unlock run rc = %d, want 0 (out=%s stderr=%s)", rcDone, outDone.String(), errDone.String())
	}
	assertAllBinariesSHA(t, fx, fx.prevSHA)
}

func TestT4Boundary2RecoverRespectsBackToLastGoodFalse(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(orchDir, "update-state.json")

	// Disable back_to_last_good explicitly in ui-prefs.json.
	if err := os.WriteFile(filepath.Join(a4sxDir, "ui-prefs.json"), []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wdLive := filepath.Join(installDir, watchdogBinaryName())
	wdPrev := filepath.Join(installDir, watchdogBinaryName()+".prev.0123456789abcdef")
	if err := os.WriteFile(wdPrev, buildStubExecutable(t, 0, "wd-v1-ok"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wdLive, buildStubExecutable(t, 43, "wd-v2-crash"), 0o700); err != nil {
		t.Fatal(err)
	}

	prevSHA, _ := updatejournal.HashFileNoFollow(wdPrev)
	newSHA, _ := updatejournal.HashFileNoFollow(wdLive)
	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		MaxAttempts:   1,
		Files: []updatejournal.FileEntry{
			{RelPath: watchdogBinaryName(), PrevRelPath: filepath.Base(wdPrev), PrevSHA256: prevSHA, TargetSHA256: newSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	var stdout, stderr bytes.Buffer
	rc := runRecover([]string{"--once", "--json", "--journal", journalPath, "--install-dir", installDir, "--watchdog", wdLive}, &stdout, &stderr)
	if rc != 43 {
		t.Fatalf("expected passthrough exit 43 when back_to_last_good=false, got rc=%d out=%s err=%s", rc, stdout.String(), stderr.String())
	}
	var res recoverResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("unmarshal: %v (%q)", err, stdout.String())
	}
	if res.SwitchEnabled || res.Action != "passthrough" || res.RolledBack {
		t.Fatalf("expected passthrough with SwitchEnabled=false, got %+v", res)
	}
	j, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if j.State != updatejournal.StatePendingVerify || j.Attempts != 0 {
		t.Fatalf("journal must stay untouched when back_to_last_good=false, got %+v", j)
	}
}

func TestT4Boundary3RecoverRollbackRestoresDesktopInstallJSON(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")

	tmp := t.TempDir()
	orchDir := filepath.Join(tmp, "a4sx", "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(orchDir, "update-state.json")

	wdLive := filepath.Join(installDir, watchdogBinaryName())
	wdPrev := filepath.Join(installDir, watchdogBinaryName()+".prev.0123456789abcdef")
	if err := os.WriteFile(wdPrev, buildStubExecutable(t, 0, "wd-v1-ok"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wdLive, buildStubExecutable(t, 43, "wd-v2-crash"), 0o700); err != nil {
		t.Fatal(err)
	}

	prevSHA, _ := updatejournal.HashFileNoFollow(wdPrev)
	newSHA, _ := updatejournal.HashFileNoFollow(wdLive)
	recPath := filepath.Join(installDir, install.RecoverExeName())
	recSHA := strings.Repeat("c", 64)

	desktopPath := filepath.Join(installDir, install.DesktopInstallFileName)
	if err := install.WriteDesktopInstall(desktopPath, &install.DesktopInstall{
		V:             install.DesktopInstallVersion,
		CLIVersion:    "1.0.2",
		AppVersion:    "0.1.6-beta",
		FileHashes:    map[string]string{watchdogBinaryName(): newSHA},
		RecoverFile:   recPath,
		RecoverSHA256: recSHA,
	}); err != nil {
		t.Fatalf("WriteDesktopInstall: %v", err)
	}

	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6-beta",
		PrevVersion:   "0.1.5-beta",
		MaxAttempts:   1,
		Files: []updatejournal.FileEntry{
			{RelPath: watchdogBinaryName(), PrevRelPath: filepath.Base(wdPrev), PrevSHA256: prevSHA, TargetSHA256: newSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	// Attempt 1 records failure; attempt 2 exceeds MaxAttempts=1 and triggers rollback.
	for i := 0; i < 2; i++ {
		var stdout, stderr bytes.Buffer
		rc := runRecover([]string{"--once", "--json", "--journal", journalPath, "--install-dir", installDir, "--watchdog", wdLive}, &stdout, &stderr)
		if i == 1 && rc != 0 {
			t.Fatalf("attempt 2 expected rollback rc=0, got rc=%d out=%s err=%s", rc, stdout.String(), stderr.String())
		}
	}

	gotD, err := install.ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatalf("ReadDesktopInstall after recover rollback: %v", err)
	}
	if err := install.ValidateDesktopInstallScope(gotD, installDir); err != nil {
		t.Fatalf("ValidateDesktopInstallScope after recover rollback: %v", err)
	}
	if gotD.AppVersion != "0.1.5-beta" {
		t.Fatalf("desktop-install.json AppVersion = %q, want 0.1.5-beta", gotD.AppVersion)
	}
	if gotD.FileHashes[watchdogBinaryName()] != prevSHA {
		t.Fatalf("desktop-install.json FileHashes[watchdog] = %q, want %q", gotD.FileHashes[watchdogBinaryName()], prevSHA)
	}
	if gotD.RecoverSHA256 != recSHA || gotD.RecoverFile != recPath {
		t.Fatalf("recover metadata changed after rollback: %+v", gotD)
	}
}

func TestSwitchOnSetsADamagedJournalAsideAndStartsTheWatchdog(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")
	fx := setupPendingDesktopBundle(t, buildStubExecutable(t, 0, "wd-v0.1.5"), buildStubExecutable(t, 0, "wd-v0.1.6-ok"), 3)
	v2 := updatejournal.V2Path(fx.journalPath)
	if err := os.WriteFile(v2, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if rc := runRecover([]string{"--journal", fx.journalPath, "--install-dir", fx.installDir, "--once"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "wd-v0.1.6-ok") {
		t.Fatalf("rc %d, %s %s", rc, out.String(), errBuf.String())
	}
	if aside, _ := filepath.Glob(v2 + ".damaged-*"); len(aside) != 1 {
		t.Fatalf("set aside: %v", aside)
	}
}

// The old copies are gone while going back was interrupted: there is nothing to resume, and the watchdog starts.
func TestSwitchOnStartsTheWatchdogWithoutAWayBack(t *testing.T) {
	t.Setenv(rollbackJournalEnv, "1")
	fx := setupPendingDesktopBundle(t, buildStubExecutable(t, 0, "wd-old"), buildStubExecutable(t, 0, "wd-new"), 3)
	j, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	j.State = updatejournal.StateRollingBack
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.v2Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fx.installDir, j.Files[1].PrevRelPath)); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if rc := runRecover([]string{"--journal", fx.journalPath, "--install-dir", fx.installDir, "--once", "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("rc = %d (out=%s stderr=%s)", rc, out.String(), errBuf.String())
	}
	var res recoverResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Action != "watchdog_ok" || res.ResumedRollingBack || !strings.Contains(res.WatchdogStdout, "wd-new") {
		t.Fatalf("%+v", res)
	}
	if j, err = updatejournal.Load(fx.journalPath); err != nil || j.State != updatejournal.StateIdle {
		t.Fatalf("journal %+v, %v", j, err)
	}
}

func TestNormalizeV1JournalPath(t *testing.T) {
	if got := normalizeV1JournalPath("  "); got != "" {
		t.Fatalf("blank path = %q, want empty", got)
	}
	if got := normalizeV1JournalPath("state/update-state-v2.json"); got != "state/update-state.json" {
		t.Fatalf("lowercase v2 path = %q, want state/update-state.json", got)
	}
	if got := normalizeV1JournalPath("state/update-state.json"); got != "state/update-state.json" {
		t.Fatalf("v1 path = %q, want state/update-state.json", got)
	}
	upper := normalizeV1JournalPath(`C:\state\update-state-V2.JSON`)
	wantUpper := `C:\state\update-state-V2.JSON`
	if runtime.GOOS == "windows" {
		wantUpper = `C:\state\update-state.json`
	}
	if upper != wantUpper {
		t.Fatalf("uppercase v2 path = %q, want %q", upper, wantUpper)
	}
}

func TestArgErrorEmitsJSONWhenRequested(t *testing.T) {
	var out, errBuf bytes.Buffer
	rc := runRecover([]string{"--json", "--journal"}, &out, &errBuf)
	if rc != 2 {
		t.Fatalf("rc = %d, want 2", rc)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr with --json, got %q", errBuf.String())
	}
	var res recoverResult
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &res); err != nil {
		t.Fatalf("invalid json stdout %q: %v", out.String(), err)
	}
	if res.OK || res.Action != "arg_error" || res.Error != "missing_journal_value" {
		t.Fatalf("unexpected arg error result: %+v", res)
	}
}
