package status

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func setupRolledBackJournalFixture(t *testing.T, a4sxDir, installDir, prevVer, targetVer string, now time.Time) *updatejournal.JournalV2 {
	t.Helper()
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(a4sxDir, "orchestrator"), 0o700); err != nil {
		t.Fatal(err)
	}

	prevBin := filepath.Join(installDir, "a4sx-mesh.prev.0123456789abcdef")
	liveBin := filepath.Join(installDir, "a4sx-mesh")
	if err := os.WriteFile(prevBin, []byte("binary-"+prevVer), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveBin, []byte("binary-"+targetVer), 0o700); err != nil {
		t.Fatal(err)
	}
	prevSHA, err := updatejournal.HashFileNoFollow(prevBin)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := updatejournal.HashFileNoFollow(liveBin)
	if err != nil {
		t.Fatal(err)
	}

	st := &updatejournal.Store{Now: func() time.Time { return now }}
	v1Path := DesktopJournalPath(a4sxDir)
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   v1Path,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: targetVer,
		PrevVersion:   prevVer,
		Files: []updatejournal.FileEntry{
			{
				RelPath:      "a4sx-mesh",
				PrevRelPath:  "a4sx-mesh.prev.0123456789abcdef",
				PrevSHA256:   prevSHA,
				TargetSHA256: targetSHA,
			},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	rb, err := st.ExecuteRollback(v1Path, "startup_failed")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	return rb
}

func TestRollbackNoticeGatedByBackToLastGood(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	installDir := filepath.Join(tmp, "install")
	now := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	setupRolledBackJournalFixture(t, a4sxDir, installDir, "0.1.5", "0.1.6", now)

	// 1. Default (ui-prefs.json missing / back_to_last_good=false) -> notice MUST be nil.
	if BackToLastGoodEnabled(a4sxDir) {
		t.Fatal("BackToLastGoodEnabled must default to false when ui-prefs.json is absent")
	}
	if n := ReadRollbackNotice(a4sxDir, false); n != nil {
		t.Fatalf("ReadRollbackNotice(false) = %+v, want nil", n)
	}

	// Stub snapshot CLI/host probes to verify TakeInDir gating end-to-end.
	oldJSON := snapshotJSONFn
	oldHarnesses := snapshotHarnessesFn
	oldWatchdog := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = oldJSON
		snapshotHarnessesFn = oldHarnesses
		snapshotWatchdogFn = oldWatchdog
	})
	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) { return map[string]any{}, nil }
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus { return WatchdogStatus{} }

	snapOff := TakeInDir(Amdx{}, a4sxDir, filepath.Join(tmp, "claude"), &http.Client{})
	if snapOff.RollbackNotice != nil {
		t.Fatalf("TakeInDir with back_to_last_good off populated RollbackNotice: %+v", snapOff.RollbackNotice)
	}

	// 2. Enable back_to_last_good in ui-prefs.json -> exact approved message appears!
	if err := os.WriteFile(filepath.Join(a4sxDir, "ui-prefs.json"), []byte(`{"start_hidden":false,"back_to_last_good":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !BackToLastGoodEnabled(a4sxDir) {
		t.Fatal("BackToLastGoodEnabled should be true after enabling in ui-prefs.json")
	}
	const wantMsg = "a4sx 0.1.6 didn't start, so a4sx went back to 0.1.5. Your cells and settings are unchanged."
	notice := ReadRollbackNotice(a4sxDir, true)
	if notice == nil {
		t.Fatal("ReadRollbackNotice(true) = nil, want non-nil notice")
	}
	if notice.TargetVersion != "0.1.6" || notice.PrevVersion != "0.1.5" || notice.Message != wantMsg {
		t.Fatalf("RollbackNotice = %+v, want target=0.1.6 prev=0.1.5 msg=%q", notice, wantMsg)
	}
	snapOn := TakeInDir(Amdx{}, a4sxDir, filepath.Join(tmp, "claude"), &http.Client{})
	if snapOn.RollbackNotice == nil || snapOn.RollbackNotice.Message != wantMsg {
		t.Fatalf("TakeInDir with back_to_last_good on: RollbackNotice = %+v, want %q", snapOn.RollbackNotice, wantMsg)
	}

	// 3. Dismissing this (TargetVersion, RolledBackAt) hides the notice cleanly.
	if err := DismissRollbackNotice(a4sxDir, notice.TargetVersion, notice.RolledBackAt); err != nil {
		t.Fatalf("DismissRollbackNotice: %v", err)
	}
	if n := ReadRollbackNotice(a4sxDir, true); n != nil {
		t.Fatalf("ReadRollbackNotice after dismiss = %+v, want nil", n)
	}
	snapDismissed := TakeInDir(Amdx{}, a4sxDir, filepath.Join(tmp, "claude"), &http.Client{})
	if snapDismissed.RollbackNotice != nil {
		t.Fatalf("TakeInDir after dismiss still has RollbackNotice: %+v", snapDismissed.RollbackNotice)
	}

	// 4. A subsequent rollback event (new RolledBackAt / TargetVersion) shows again.
	setupRolledBackJournalFixture(t, a4sxDir, installDir, "0.1.5", "0.1.7", now.Add(time.Hour))
	notice2 := ReadRollbackNotice(a4sxDir, true)
	const wantMsg2 = "a4sx 0.1.7 didn't start, so a4sx went back to 0.1.5. Your cells and settings are unchanged."
	if notice2 == nil || notice2.Message != wantMsg2 {
		t.Fatalf("subsequent rollback notice = %+v, want %q", notice2, wantMsg2)
	}
}

func TestWriteDesktopHealthyHeartbeatMatchesOrchestratorSchema(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(tmp, "a4sx-mesh")
	if err := os.WriteFile(exePath, []byte("desktop-binary-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	wantSHA, err := updatejournal.HashFileNoFollow(exePath)
	if err != nil {
		t.Fatal(err)
	}
	startedAt := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	bootAt := startedAt.Add(5 * time.Second)

	markerPath, err := WriteDesktopHealthyHeartbeat(a4sxDir, "v0.1.6", exePath, bootAt)
	if err != nil {
		t.Fatalf("WriteDesktopHealthyHeartbeat: %v", err)
	}
	wantPath := filepath.Join(a4sxDir, "orchestrator", orchestrator.DefaultDesktopHealthyMarkerName)
	if markerPath != wantPath {
		t.Fatalf("markerPath = %q, want %q", markerPath, wantPath)
	}

	// Verify private file permissions (0600 on POSIX) and regular non-symlink read via cli.ReadRegularNoFollow.
	fi, err := os.Lstat(markerPath)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", markerPath, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("marker is not a regular non-symlink file: %v", fi.Mode())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("marker perm = %#o, want 0600", fi.Mode().Perm())
	}

	raw, err := cli.ReadRegularNoFollow(markerPath, 4096)
	if err != nil {
		t.Fatalf("ReadRegularNoFollow: %v", err)
	}

	// Strict DisallowUnknownFields decode matching internal/orchestrator/updatejournal_wire.go desktopHealthyMarker.
	var decoded struct {
		V       int       `json:"v"`
		Version string    `json:"version"`
		SHA256  string    `json:"sha256"`
		At      time.Time `json:"at"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict orchestrator schema decode failed: %v (raw=%s)", err, raw)
	}

	// Assert every single condition verified by orchestrator.checkDesktopHealthyMarker.
	if decoded.V != 1 {
		t.Fatalf("v = %d, want 1", decoded.V)
	}
	if decoded.Version != "0.1.6" {
		t.Fatalf("version = %q, want %q", decoded.Version, "0.1.6")
	}
	if decoded.SHA256 != wantSHA {
		t.Fatalf("sha256 = %q, want %q", decoded.SHA256, wantSHA)
	}
	if decoded.At.IsZero() || decoded.At.Before(startedAt) || !decoded.At.Equal(bootAt) {
		t.Fatalf("at = %v, want %v (>= %v)", decoded.At, bootAt, startedAt)
	}
}

// TestNewVersionWritesCompatibleStateThenRollsBackPreservingCellsAndSettings proves
// A new version starts, writes compatible local
// prefs/state before ConfirmHealthy, fails, and rolls back -> the restored older version
// reads all cells, keys, settings, and v1 update-state.json intact, proving the second
// sentence of the approved notice: "Your cells and settings are unchanged."
func TestNewVersionWritesCompatibleStateThenRollsBackPreservingCellsAndSettings(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	keysDir := filepath.Join(a4sxDir, "keys")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{keysDir, orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Pre-update state belonging to older version 0.1.5: cells.json, key file, ui-prefs.json, and 0.1.5 binaries.
	cellsPath := filepath.Join(a4sxDir, "cells.json")
	keyPath := filepath.Join(keysDir, "cell01.key")
	prefsPath := filepath.Join(a4sxDir, "ui-prefs.json")
	cellsOrig := `{"cells":[{"name":"cell01","mesh_id":"msh_prod01","instance_id":"inst_01"}]}` + "\n"
	keyOrig := "ed25519-private-key-bytes-for-cell01\n"
	prefsOrig := "{\n  \"start_hidden\": true\n}\n"

	for p, body := range map[string]string{
		cellsPath: cellsOrig,
		keyPath:   keyOrig,
		prefsPath: prefsOrig,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	prevMeshBytes := []byte("a4sx-mesh-0.1.5-binary")
	prevCLIBytes := []byte("a4sx-cli-1.0.2-binary")
	newMeshBytes := []byte("a4sx-mesh-0.1.6-broken-binary")
	newCLIBytes := []byte("a4sx-cli-1.0.3-broken-binary")

	prevMeshPath := filepath.Join(installDir, "a4sx-mesh.prev.abcdef0123456789")
	prevCLIPath := filepath.Join(installDir, "a4sx.prev.abcdef0123456789")
	liveMeshPath := filepath.Join(installDir, "a4sx-mesh")
	liveCLIPath := filepath.Join(installDir, "a4sx")
	for p, b := range map[string][]byte{
		prevMeshPath: prevMeshBytes,
		prevCLIPath:  prevCLIBytes,
		liveMeshPath: newMeshBytes,
		liveCLIPath:  newCLIBytes,
	} {
		if err := os.WriteFile(p, b, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	prevMeshSHA, err := updatejournal.HashFileNoFollow(prevMeshPath)
	if err != nil {
		t.Fatal(err)
	}
	prevCLISHA, err := updatejournal.HashFileNoFollow(prevCLIPath)
	if err != nil {
		t.Fatal(err)
	}
	newMeshSHA, err := updatejournal.HashFileNoFollow(liveMeshPath)
	if err != nil {
		t.Fatal(err)
	}
	newCLISHA, err := updatejournal.HashFileNoFollow(liveCLIPath)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Updater arms v2 + lockstep v1 journal for 0.1.5 -> 0.1.6.
	now := time.Date(2026, 12, 23, 15, 30, 0, 0, time.UTC)
	st := &updatejournal.Store{Now: func() time.Time { return now }}
	v1Path := DesktopJournalPath(a4sxDir)
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   v1Path,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		Files: []updatejournal.FileEntry{
			{RelPath: "a4sx-mesh", PrevRelPath: "a4sx-mesh.prev.abcdef0123456789", PrevSHA256: prevMeshSHA, TargetSHA256: newMeshSHA},
			{RelPath: "a4sx", PrevRelPath: "a4sx.prev.abcdef0123456789", PrevSHA256: prevCLISHA, TargetSHA256: newCLISHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	// 3. New version 0.1.6 starts, writes forward/backward-compatible prefs (adding back_to_last_good
	// without breaking older readers or touching cells/keys), then fails before ConfirmHealthy.
	if err := cli.WritePrivate(prefsPath, []byte("{\n  \"start_hidden\": true,\n  \"back_to_last_good\": true\n}\n")); err != nil {
		t.Fatalf("new version write compatible ui-prefs: %v", err)
	}

	// 4. Watchdog executes automatic rollback to 0.1.5.
	rb, err := st.ExecuteRollback(v1Path, "startup_crash")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if rb.State != updatejournal.StateRolledBack {
		t.Fatalf("journal state = %q, want rolled_back", rb.State)
	}

	// 5. Restored older version 0.1.5 verifies:
	// (a) Binaries are byte-identical to 0.1.5.
	if got, err := os.ReadFile(liveMeshPath); err != nil || !bytes.Equal(got, prevMeshBytes) {
		t.Fatalf("restored a4sx-mesh mismatch: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(liveCLIPath); err != nil || !bytes.Equal(got, prevCLIBytes) {
		t.Fatalf("restored a4sx mismatch: err=%v got=%q", err, string(got))
	}

	// (b) Older 0.1.5 uiPrefs struct (which only knew start_hidden) decodes ui-prefs.json cleanly!
	prefsRaw, err := os.ReadFile(prefsPath)
	if err != nil {
		t.Fatalf("read ui-prefs.json: %v", err)
	}
	var legacyPrefs struct {
		StartHidden bool `json:"start_hidden"`
	}
	if err := json.Unmarshal(prefsRaw, &legacyPrefs); err != nil {
		t.Fatalf("older 0.1.5 failed to decode ui-prefs.json written by 0.1.6: %v", err)
	}
	if !legacyPrefs.StartHidden {
		t.Fatalf("older 0.1.5 lost start_hidden setting after rollback")
	}

	// (c) cells.json and private key file are byte-identical and parse cleanly.
	gotCells, err := os.ReadFile(cellsPath)
	if err != nil || string(gotCells) != cellsOrig {
		t.Fatalf("cells.json altered across rollback: err=%v got=%q", err, string(gotCells))
	}
	var cellsDoc struct {
		Cells []struct {
			Name       string `json:"name"`
			MeshID     string `json:"mesh_id"`
			InstanceID string `json:"instance_id"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(gotCells, &cellsDoc); err != nil || len(cellsDoc.Cells) != 1 || cellsDoc.Cells[0].Name != "cell01" {
		t.Fatalf("cells.json unreadable after rollback: err=%v doc=%+v", err, cellsDoc)
	}
	if gotKey, err := os.ReadFile(keyPath); err != nil || string(gotKey) != keyOrig {
		t.Fatalf("key file altered across rollback: err=%v got=%q", err, string(gotKey))
	}

	// (d) Older v1 watchdog decodes lockstep update-state.json with DisallowUnknownFields()!
	v1Raw, err := cli.ReadRegularNoFollow(v1Path, updatejournal.MaxJournalBytes)
	if err != nil {
		t.Fatalf("read v1 update-state.json: %v", err)
	}
	var v1Doc updatejournal.JournalV1
	v1Dec := json.NewDecoder(bytes.NewReader([]byte(v1Raw)))
	v1Dec.DisallowUnknownFields()
	if err := v1Dec.Decode(&v1Doc); err != nil {
		t.Fatalf("older v1 watchdog failed to decode lockstep update-state.json: %v", err)
	}
	if v1Doc.State != string(updatejournal.StateRolledBack) || v1Doc.TargetVersion != "0.1.6" || v1Doc.PrevVersion != "0.1.5" {
		t.Fatalf("unexpected v1 journal after rollback: %+v", v1Doc)
	}

	// (e) Approved notice renders with exact second sentence proven by the checks above.
	notice := ReadRollbackNotice(a4sxDir, true)
	const wantMsg = "a4sx 0.1.6 didn't start, so a4sx went back to 0.1.5. Your cells and settings are unchanged."
	if notice == nil || notice.Message != wantMsg {
		t.Fatalf("RollbackNotice = %+v, want %q", notice, wantMsg)
	}
}

func TestT4Boundary1WriteDesktopHealthyRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	if err := os.MkdirAll(orchDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(tmp, "a4sx-mesh")
	if err := os.WriteFile(exePath, []byte("mesh-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.json")
	if err := os.WriteFile(victim, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	markerPath := DesktopHealthyMarkerPath(a4sxDir)
	if err := os.Symlink(victim, markerPath); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteDesktopHealthyHeartbeat(a4sxDir, "0.1.6", exePath, time.Now().UTC()); err == nil {
		t.Fatal("WriteDesktopHealthyHeartbeat must refuse a pre-existing symlink")
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "keep-me" {
		t.Fatalf("symlink victim was modified: err=%v got=%q", err, string(got))
	}
}

func TestT4Boundary2RollbackNoticeRespectsEnvDefaultAndExplicitFalse(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	installDir := filepath.Join(tmp, "install")
	now := time.Date(2026, 12, 23, 19, 0, 0, 0, time.UTC)

	setupRolledBackJournalFixture(t, a4sxDir, installDir, "0.1.5-beta", "0.1.6-beta", now)

	// 1. A4SX_ROLLBACK_JOURNAL=1 + missing ui-prefs.json -> defaults enabled and shows notice!
	t.Setenv(updatejournal.RollbackJournalEnv, "1")
	if !BackToLastGoodEnabled(a4sxDir) {
		t.Fatal("BackToLastGoodEnabled must default to true when A4SX_ROLLBACK_JOURNAL=1 and ui-prefs.json is absent")
	}
	notice := ReadRollbackNotice(a4sxDir, BackToLastGoodEnabled(a4sxDir))
	const wantMsg = "a4sx 0.1.6-beta didn't start, so a4sx went back to 0.1.5-beta. Your cells and settings are unchanged."
	if notice == nil || notice.Message != wantMsg || notice.TargetVersion != "0.1.6-beta" || notice.PrevVersion != "0.1.5-beta" {
		t.Fatalf("notice = %+v, want %q", notice, wantMsg)
	}

	// 2. A4SX_ROLLBACK_JOURNAL=1 + explicit back_to_last_good=false -> disabled, notice hidden!
	if err := os.WriteFile(filepath.Join(a4sxDir, "ui-prefs.json"), []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if BackToLastGoodEnabled(a4sxDir) {
		t.Fatal("BackToLastGoodEnabled must respect explicit back_to_last_good=false even when A4SX_ROLLBACK_JOURNAL=1")
	}
	if n := ReadRollbackNotice(a4sxDir, BackToLastGoodEnabled(a4sxDir)); n != nil {
		t.Fatalf("expected nil notice when back_to_last_good=false, got %+v", n)
	}
}
