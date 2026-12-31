package updatejournal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// legacyV1Journal mirrors ipcproxy-go/internal/orchestrator.Journal field-for-field
// to prove older v1 watchdogs decode lockstep update-state.json with DisallowUnknownFields().
type legacyV1Journal struct {
	V             int               `json:"v"`
	State         string            `json:"state"`
	TargetVersion string            `json:"target_version,omitempty"`
	PrevVersion   string            `json:"prev_version,omitempty"`
	TargetExe     string            `json:"target_exe,omitempty"`
	PrevExe       string            `json:"prev_exe,omitempty"`
	Attempts      int               `json:"attempts"`
	MaxAttempts   int               `json:"max_attempts"`
	StartedAt     time.Time         `json:"started_at,omitempty"`
	UpdatedAt     time.Time         `json:"updated_at,omitempty"`
	CommittedAt   time.Time         `json:"committed_at,omitempty"`
	RolledBackAt  time.Time         `json:"rolled_back_at,omitempty"`
	LastReason    string            `json:"last_reason,omitempty"`
	BadVersions   []BadVersionEntry `json:"bad_versions,omitempty"`
}

func decodeLegacyV1Strict(t *testing.T, v1Path string) legacyV1Journal {
	t.Helper()
	raw, err := os.ReadFile(v1Path)
	if err != nil {
		t.Fatalf("read v1 journal %s: %v", v1Path, err)
	}
	if len(raw) > MaxJournalBytes {
		t.Fatalf("v1 journal exceeds MaxJournalBytes: %d", len(raw))
	}
	var j legacyV1Journal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		t.Fatalf("legacy v1 DisallowUnknownFields decode failed: %v\nraw:\n%s", err, string(raw))
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		t.Fatalf("v1 journal has trailing data: %v", err)
	}
	if j.V != 1 {
		t.Fatalf("v1 journal version = %d, want 1", j.V)
	}
	switch j.State {
	case "idle", "pending_verify", "committed", "rolled_back":
	default:
		t.Fatalf("v1 journal state %q is invalid for legacy v1 watchdog", j.State)
	}
	return j
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeFileChecked(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	h, err := HashFileNoFollow(path)
	if err != nil {
		t.Fatalf("HashFileNoFollow(%s): %v", path, err)
	}
	if h != sha256Bytes(data) {
		t.Fatalf("HashFileNoFollow mismatch: got %s, want %s", h, sha256Bytes(data))
	}
	return h
}

type fourBinFixture struct {
	installDir string
	v1Path     string
	names      []string
	prevNames  []string
	prevData   map[string][]byte
	targetData map[string][]byte
	entries    []FileEntry
}

func newFourBinFixture(t *testing.T) *fourBinFixture {
	t.Helper()
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatalf("mkdir installDir: %v", err)
	}
	stateDir := filepath.Join(root, "state", "orchestrator")
	v1Path := filepath.Join(stateDir, "update-state.json")

	names := []string{"a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
	prevNames := make([]string, len(names))
	prevData := make(map[string][]byte, len(names))
	targetData := make(map[string][]byte, len(names))
	entries := make([]FileEntry, len(names))

	for i, name := range names {
		prevName := name + ".prev.0123456789abcdef"
		prevNames[i] = prevName
		pBytes := []byte("v0.1.5-good-" + name + "-payload")
		tBytes := []byte("v0.1.6-new-" + name + "-payload")
		prevData[name] = pBytes
		targetData[name] = tBytes

		prevHash := writeFileChecked(t, filepath.Join(installDir, name), pBytes)
		entries[i] = FileEntry{
			RelPath:      name,
			PrevRelPath:  prevName,
			PrevSHA256:   prevHash,
			TargetSHA256: sha256Bytes(tBytes),
		}
	}

	return &fourBinFixture{
		installDir: installDir,
		v1Path:     v1Path,
		names:      names,
		prevNames:  prevNames,
		prevData:   prevData,
		targetData: targetData,
		entries:    entries,
	}
}

func (f *fourBinFixture) performSwap(t *testing.T) {
	t.Helper()
	for i, name := range f.names {
		live := filepath.Join(f.installDir, name)
		prev := filepath.Join(f.installDir, f.prevNames[i])
		if err := os.Rename(live, prev); err != nil {
			t.Fatalf("rename %s -> %s: %v", live, prev, err)
		}
		writeFileChecked(t, live, f.targetData[name])
	}
}

func (f *fourBinFixture) spec() PendingSpec {
	return PendingSpec{
		JournalPath:   f.v1Path,
		Kind:          KindDesktopFiles,
		InstallDir:    f.installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		Files:         f.entries,
	}
}

func TestV2PathAndLockPath(t *testing.T) {
	p := filepath.Join("/tmp", "state", "update-state.json")
	if got, want := V2Path(p), filepath.Join("/tmp", "state", "update-state-v2.json"); got != want {
		t.Fatalf("V2Path = %q, want %q", got, want)
	}
	if got, want := LockPath(p), filepath.Join("/tmp", "state", "update-state.lock"); got != want {
		t.Fatalf("LockPath = %q, want %q", got, want)
	}
}

func TestHappyPathBeginConfirmCleanupAndV1Compat(t *testing.T) {
	fx := newFourBinFixture(t)

	// Missing journal -> CanCleanupPrev == true.
	ok, err := CanCleanupPrev(fx.v1Path)
	if err != nil || !ok {
		t.Fatalf("missing journal CanCleanupPrev = (%v, %v), want (true, nil)", ok, err)
	}

	j, err := BeginPendingSet(fx.spec())
	if err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	if j.State != StatePendingVerify {
		t.Fatalf("state = %q, want pending_verify", j.State)
	}
	v1 := decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "pending_verify" || v1.TargetVersion != "0.1.6" || v1.PrevVersion != "0.1.5" {
		t.Fatalf("unexpected v1 pending_verify: %+v", v1)
	}

	// Perform swap retaining .prev.* backups.
	fx.performSwap(t)

	// While pending_verify, CanCleanupPrev MUST be false.
	ok, err = CanCleanupPrev(fx.v1Path)
	if err != nil || ok {
		t.Fatalf("pending CanCleanupPrev = (%v, %v), want (false, nil)", ok, err)
	}

	// Refuses a second BeginPendingSet while pending_verify.
	if _, err := BeginPendingSet(fx.spec()); !errors.Is(err, ErrPendingUpdate) {
		t.Fatalf("second BeginPendingSet err = %v, want ErrPendingUpdate", err)
	}

	// Insufficient soak does not commit.
	committed, paths, err := ConfirmHealthy(fx.v1Path, 5*time.Second, 10*time.Second)
	if err != nil || committed || len(paths) != 0 {
		t.Fatalf("short soak ConfirmHealthy = (%v, %v, %v), want (false, nil, nil)", committed, paths, err)
	}

	// Sufficient soak commits and returns all 4 backup paths.
	committed, paths, err = ConfirmHealthy(fx.v1Path, 10*time.Second, 10*time.Second)
	if err != nil || !committed {
		t.Fatalf("ConfirmHealthy = (%v, %v, %v), want committed", committed, paths, err)
	}
	if len(paths) != 4 {
		t.Fatalf("cleanupPaths len = %d, want 4 (%v)", len(paths), paths)
	}

	// Both v1 and v2 are now committed and CanCleanupPrev == true.
	ok, err = CanCleanupPrev(fx.v1Path)
	if err != nil || !ok {
		t.Fatalf("committed CanCleanupPrev = (%v, %v), want (true, nil)", ok, err)
	}
	v1 = decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "committed" || v1.PrevExe != "" {
		t.Fatalf("unexpected v1 committed: %+v", v1)
	}
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			t.Fatalf("remove cleanupPath %s: %v", p, err)
		}
	}
}

func TestRollbackFourBinaryMatchedSetAndV1Compat(t *testing.T) {
	fx := newFourBinFixture(t)
	spec := fx.spec()
	spec.MaxAttempts = 2

	if _, err := BeginPendingSet(spec); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)

	// 3 failed boot attempts (with MaxAttempts=2: attempts 1,2 -> false; attempt 3 -> true).
	for i := 1; i <= 3; i++ {
		j, shouldRollback, err := RecordBootAttempt(fx.v1Path, true)
		if err != nil {
			t.Fatalf("RecordBootAttempt #%d: %v", i, err)
		}
		if j.Attempts != i {
			t.Fatalf("attempt #%d: j.Attempts = %d", i, j.Attempts)
		}
		want := i > spec.MaxAttempts
		if shouldRollback != want {
			t.Fatalf("attempt #%d: shouldRollback = %v, want %v", i, shouldRollback, want)
		}
	}

	j, err := ExecuteRollback(fx.v1Path, "max_attempts_exceeded")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if j.State != StateRolledBack {
		t.Fatalf("state = %q, want rolled_back", j.State)
	}
	if !j.HasBadVersion("0.1.6") {
		t.Fatalf("0.1.6 missing from v2 bad_versions: %+v", j.BadVersions)
	}

	// All 4 live binaries MUST match exact PrevSHA256 and zero .failed.* leftovers.
	for _, entry := range fx.entries {
		got, err := HashFileNoFollow(filepath.Join(fx.installDir, entry.RelPath))
		if err != nil {
			t.Fatalf("hash restored %s: %v", entry.RelPath, err)
		}
		if got != entry.PrevSHA256 {
			t.Fatalf("%s hash = %s, want PrevSHA256 %s", entry.RelPath, got, entry.PrevSHA256)
		}
	}
	ents, _ := os.ReadDir(fx.installDir)
	for _, ent := range ents {
		if strings.Contains(ent.Name(), ".failed.") {
			t.Fatalf("leftover .failed temp file: %s", ent.Name())
		}
	}

	// Older v1 watchdog decoding update-state.json with DisallowUnknownFields() succeeds.
	v1 := decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "rolled_back" {
		t.Fatalf("v1 state = %q, want rolled_back", v1.State)
	}
	if len(v1.BadVersions) != 1 || v1.BadVersions[0].Version != "0.1.6" {
		t.Fatalf("v1 bad_versions = %+v, want [0.1.6]", v1.BadVersions)
	}

	bad, err := IsBadVersion(fx.v1Path, "0.1.6")
	if err != nil || !bad {
		t.Fatalf("IsBadVersion(0.1.6) = (%v, %v), want (true, nil)", bad, err)
	}
}

func TestRollbackTamperedPrevRefusedBeforeAnyRename(t *testing.T) {
	fx := newFourBinFixture(t)
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)

	// Tamper with the 3rd backup file.
	tamperedPrev := filepath.Join(fx.installDir, fx.prevNames[2])
	if err := os.WriteFile(tamperedPrev, []byte("tampered-binary-bytes"), 0o600); err != nil {
		t.Fatalf("tamper prev: %v", err)
	}

	_, err := ExecuteRollback(fx.v1Path, "verify_timeout")
	if !errors.Is(err, ErrPrevHashMismatch) {
		t.Fatalf("ExecuteRollback err = %v, want ErrPrevHashMismatch", err)
	}

	// ALL 4 live files MUST remain completely untouched (still at TargetSHA256).
	for _, entry := range fx.entries {
		got, herr := HashFileNoFollow(filepath.Join(fx.installDir, entry.RelPath))
		if herr != nil {
			t.Fatalf("hash live %s: %v", entry.RelPath, herr)
		}
		if got != entry.TargetSHA256 {
			t.Fatalf("%s was mutated despite tampered prev! got %s, want TargetSHA256 %s", entry.RelPath, got, entry.TargetSHA256)
		}
	}
	j, err := Load(fx.v1Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if j.State != StatePendingVerify {
		t.Fatalf("state = %q, want pending_verify", j.State)
	}
}

func TestRollbackPostRenameReverify(t *testing.T) {
	fx := newFourBinFixture(t)
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)

	origHook := afterRenameHook
	t.Cleanup(func() { afterRenameHook = origHook })
	afterRenameHook = func(installDir string, j *JournalV2) {
		// Corrupt restored file #1 right after rename and before post-rename check.
		_ = os.WriteFile(filepath.Join(installDir, j.Files[1].RelPath), []byte("post-rename-corrupt"), 0o600)
	}

	_, err := ExecuteRollback(fx.v1Path, "crash_loop")
	if !errors.Is(err, ErrPrevHashMismatch) {
		t.Fatalf("ExecuteRollback err = %v, want ErrPrevHashMismatch", err)
	}

	// Must NOT be marked rolled_back; Phase 1 persisted rolling_back.
	j, err := Load(fx.v1Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if j.State != StateRollingBack {
		t.Fatalf("state = %q, want rolling_back", j.State)
	}
	// Lockstep v1 remains valid for legacy watchdog ("pending_verify") while rolling_back!
	v1 := decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "pending_verify" {
		t.Fatalf("v1 state during rolling_back = %q, want pending_verify", v1.State)
	}
	ok, err := CanCleanupPrev(fx.v1Path)
	if err != nil || ok {
		t.Fatalf("CanCleanupPrev during rolling_back = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestRollbackTwoPhaseCrashResume(t *testing.T) {
	t.Run("interrupted_after_2_of_4_renames", func(t *testing.T) {
		fx := newFourBinFixture(t)
		if _, err := BeginPendingSet(fx.spec()); err != nil {
			t.Fatalf("BeginPendingSet: %v", err)
		}
		fx.performSwap(t)

		// Persist Phase 1 rolling_back and simulate crash after renaming first 2 of 4 files.
		j, err := Load(fx.v1Path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		j.State = StateRollingBack
		j.LastReason = "power_cut_mid_rollback"
		if err := withJournalLock(fx.v1Path, func() error { return saveUnlocked(fx.v1Path, j) }); err != nil {
			t.Fatalf("save rolling_back: %v", err)
		}
		for i := 0; i < 2; i++ {
			live := filepath.Join(fx.installDir, fx.names[i])
			prev := filepath.Join(fx.installDir, fx.prevNames[i])
			failed := live + ".failed.deadbeef"
			if err := os.Rename(live, failed); err != nil {
				t.Fatalf("simulate rename aside #%d: %v", i, err)
			}
			if err := os.Rename(prev, live); err != nil {
				t.Fatalf("simulate restore #%d: %v", i, err)
			}
		}

		// Legacy v1 remains strictly decodable as pending_verify while rolling_back.
		v1 := decodeLegacyV1Strict(t, fx.v1Path)
		if v1.State != "pending_verify" {
			t.Fatalf("v1 state = %q, want pending_verify", v1.State)
		}

		// Next boot: RecordBootAttempt signals immediate rollback resume even with exitError=false.
		_, shouldRollback, err := RecordBootAttempt(fx.v1Path, false)
		if err != nil || !shouldRollback {
			t.Fatalf("RecordBootAttempt during rolling_back = (%v, %v), want (true, nil)", shouldRollback, err)
		}

		// Resume rollback -> finishes remaining 2 files, verifies all 4, cleans stale .failed.*!
		resumed, err := ExecuteRollback(fx.v1Path, "resume")
		if err != nil {
			t.Fatalf("resumed ExecuteRollback: %v", err)
		}
		if resumed.State != StateRolledBack {
			t.Fatalf("resumed state = %q, want rolled_back", resumed.State)
		}
		for _, entry := range fx.entries {
			got, err := HashFileNoFollow(filepath.Join(fx.installDir, entry.RelPath))
			if err != nil {
				t.Fatalf("hash %s: %v", entry.RelPath, err)
			}
			if got != entry.PrevSHA256 {
				t.Fatalf("%s hash = %s, want %s", entry.RelPath, got, entry.PrevSHA256)
			}
		}
		// Start again after completion: no second rollback triggered.
		_, shouldRollback, err = RecordBootAttempt(fx.v1Path, true)
		if err != nil || shouldRollback {
			t.Fatalf("post-rollback RecordBootAttempt = (%v, %v), want (false, nil)", shouldRollback, err)
		}
		// Calling ExecuteRollback once more returns ErrInvalidState (already finalized).
		if _, err := ExecuteRollback(fx.v1Path, "second"); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("second ExecuteRollback err = %v, want ErrInvalidState", err)
		}
		// All stale .failed.* files (including from crashed run) cleaned up.
		ents, _ := os.ReadDir(fx.installDir)
		for _, ent := range ents {
			if strings.Contains(ent.Name(), ".failed.") {
				t.Fatalf("stale failed file left behind: %s", ent.Name())
			}
		}
	})

	t.Run("interrupted_between_move_aside_and_restore", func(t *testing.T) {
		fx := newFourBinFixture(t)
		if _, err := BeginPendingSet(fx.spec()); err != nil {
			t.Fatalf("BeginPendingSet: %v", err)
		}
		fx.performSwap(t)

		j, _ := Load(fx.v1Path)
		j.State = StateRollingBack
		j.LastReason = "mid_file_cut"
		_ = withJournalLock(fx.v1Path, func() error { return saveUnlocked(fx.v1Path, j) })

		// File 0 restored, File 1 moved aside to .failed.* (live missing!), Files 2-3 untouched.
		_ = os.Rename(filepath.Join(fx.installDir, fx.names[0]), filepath.Join(fx.installDir, fx.names[0]+".failed.11111111"))
		_ = os.Rename(filepath.Join(fx.installDir, fx.prevNames[0]), filepath.Join(fx.installDir, fx.names[0]))
		_ = os.Rename(filepath.Join(fx.installDir, fx.names[1]), filepath.Join(fx.installDir, fx.names[1]+".failed.22222222"))

		resumed, err := ExecuteRollback(fx.v1Path, "")
		if err != nil {
			t.Fatalf("mid-file resume ExecuteRollback: %v", err)
		}
		if resumed.State != StateRolledBack {
			t.Fatalf("state = %q, want rolled_back", resumed.State)
		}
		for _, entry := range fx.entries {
			got, err := HashFileNoFollow(filepath.Join(fx.installDir, entry.RelPath))
			if err != nil || got != entry.PrevSHA256 {
				t.Fatalf("%s not restored properly: got=%s err=%v", entry.RelPath, got, err)
			}
		}
	})
}

func TestRollbackPrevBelowFloorRefused(t *testing.T) {
	fx := newFourBinFixture(t)
	spec := fx.spec()
	spec.PrevVersion = "0.1.4"
	spec.TargetVersion = "0.1.5"
	spec.TargetReleaseFloor = "0.1.5"

	if _, err := BeginPendingSet(spec); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)

	_, err := ExecuteRollback(fx.v1Path, "crash_loop")
	if !errors.Is(err, ErrPrevBelowFloor) {
		t.Fatalf("ExecuteRollback err = %v, want ErrPrevBelowFloor", err)
	}
	// Live binaries MUST remain untouched.
	for _, entry := range fx.entries {
		got, herr := HashFileNoFollow(filepath.Join(fx.installDir, entry.RelPath))
		if herr != nil || got != entry.TargetSHA256 {
			t.Fatalf("%s modified despite ErrPrevBelowFloor", entry.RelPath)
		}
	}

	// Equal to floor (0.1.5 >= 0.1.5) IS allowed!
	fx2 := newFourBinFixture(t)
	spec2 := fx2.spec()
	spec2.PrevVersion = "0.1.5"
	spec2.TargetVersion = "0.1.6"
	spec2.TargetReleaseFloor = "0.1.5"
	if _, err := BeginPendingSet(spec2); err != nil {
		t.Fatalf("BeginPendingSet fx2: %v", err)
	}
	fx2.performSwap(t)
	j2, err := ExecuteRollback(fx2.v1Path, "crash_loop")
	if err != nil {
		t.Fatalf("ExecuteRollback at floor: %v", err)
	}
	if j2.State != StateRolledBack {
		t.Fatalf("state = %q, want rolled_back", j2.State)
	}
}

func TestAccumulateActiveVerifySleepSafe(t *testing.T) {
	fx := newFourBinFixture(t)
	spec := fx.spec()
	spec.VerifyWindow = 90 * time.Second
	if _, err := BeginPendingSet(spec); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	// Simulate a 10-minute laptop sleep wall-clock jump: MUST be clamped to 15s and NOT time out!
	j, timedOut, err := AccumulateActiveVerify(fx.v1Path, 10*time.Minute)
	if err != nil {
		t.Fatalf("AccumulateActiveVerify sleep jump: %v", err)
	}
	if timedOut {
		t.Fatalf("single 10-minute sleep jump falsely expired 90s VerifyWindow (active=%.1fs)", j.ActiveVerifySec)
	}
	if j.ActiveVerifySec != 15 {
		t.Fatalf("ActiveVerifySec = %.3f, want 15", j.ActiveVerifySec)
	}

	// Negative or zero deltas do not advance active runtime.
	j, timedOut, err = AccumulateActiveVerify(fx.v1Path, -5*time.Second)
	if err != nil || timedOut || j.ActiveVerifySec != 15 {
		t.Fatalf("negative delta: active=%.3f timedOut=%v err=%v", j.ActiveVerifySec, timedOut, err)
	}

	// 4 more 15s ticks -> 75s (still not timed out).
	for i := 0; i < 4; i++ {
		j, timedOut, err = AccumulateActiveVerify(fx.v1Path, 15*time.Second)
		if err != nil {
			t.Fatalf("tick %d: %v", i, err)
		}
		if timedOut {
			t.Fatalf("premature timeout at active=%.1fs", j.ActiveVerifySec)
		}
	}
	if j.ActiveVerifySec != 75 {
		t.Fatalf("ActiveVerifySec = %.3f, want 75", j.ActiveVerifySec)
	}

	// 1 more 15s tick -> 90s -> timedOut == true!
	j, timedOut, err = AccumulateActiveVerify(fx.v1Path, 15*time.Second)
	if err != nil {
		t.Fatalf("final tick: %v", err)
	}
	if !timedOut || j.ActiveVerifySec != 90 {
		t.Fatalf("expected timeout at 90s: active=%.3f timedOut=%v", j.ActiveVerifySec, timedOut)
	}
}

func TestBadVersionBlocksAutoButAllowsManualRetry(t *testing.T) {
	fx := newFourBinFixture(t)
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)
	if _, err := ExecuteRollback(fx.v1Path, "crash_loop"); err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}

	// Automatic update (AllowBadVersion=false) MUST be refused with ErrBadVersion.
	autoSpec := fx.spec()
	autoSpec.AllowBadVersion = false
	if _, err := BeginPendingSet(autoSpec); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("auto retry err = %v, want ErrBadVersion", err)
	}

	// Manual update (AllowBadVersion=true) MUST be allowed to retry.
	manualSpec := fx.spec()
	manualSpec.AllowBadVersion = true
	j, err := BeginPendingSet(manualSpec)
	if err != nil {
		t.Fatalf("manual retry BeginPendingSet: %v", err)
	}
	if j.State != StatePendingVerify {
		t.Fatalf("manual retry state = %q, want pending_verify", j.State)
	}
}

func TestAbortPendingDoesNotDenylist(t *testing.T) {
	fx := newFourBinFixture(t)
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	if err := AbortPending(fx.v1Path, "0.1.6"); err != nil {
		t.Fatalf("AbortPending: %v", err)
	}
	j, err := Load(fx.v1Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if j.State != StateIdle {
		t.Fatalf("state = %q, want idle", j.State)
	}
	if j.HasBadVersion("0.1.6") {
		t.Fatalf("AbortPending must NOT denylist target version")
	}
	v1 := decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "idle" || len(v1.BadVersions) != 0 {
		t.Fatalf("unexpected v1 after AbortPending: %+v", v1)
	}
}

func TestCrashBeforeSwapRecovery(t *testing.T) {
	fx := newFourBinFixture(t)
	// Arm BeginPendingSet, but do NOT swap (live files still have PrevSHA256, no .prev.* backups).
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	j, shouldRollback, err := RecordBootAttempt(fx.v1Path, true)
	if err != nil {
		t.Fatalf("RecordBootAttempt: %v", err)
	}
	if shouldRollback {
		t.Fatalf("crash-before-swap must NOT trigger rollback")
	}
	if j.State != StateIdle {
		t.Fatalf("state = %q, want idle", j.State)
	}
	if j.HasBadVersion("0.1.6") {
		t.Fatalf("crash-before-swap must NOT denylist target version")
	}
	v1 := decodeLegacyV1Strict(t, fx.v1Path)
	if v1.State != "idle" {
		t.Fatalf("v1 state = %q, want idle", v1.State)
	}
}

func TestNormalExitDoesNotIncrementAttempts(t *testing.T) {
	fx := newFourBinFixture(t)
	if _, err := BeginPendingSet(fx.spec()); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	fx.performSwap(t)

	for i := 0; i < 10; i++ {
		j, shouldRollback, err := RecordBootAttempt(fx.v1Path, false)
		if err != nil {
			t.Fatalf("RecordBootAttempt(false) #%d: %v", i, err)
		}
		if shouldRollback || j.Attempts != 0 || j.State != StatePendingVerify {
			t.Fatalf("normal exit mutated attempts: attempts=%d rollback=%v state=%q", j.Attempts, shouldRollback, j.State)
		}
	}
}

func TestPathSymlinkContainmentUnsafeDirAndCorruptJournal(t *testing.T) {
	t.Run("path_escapes_and_bad_sha", func(t *testing.T) {
		fx := newFourBinFixture(t)
		badSpecs := []struct {
			name string
			mod  func(*PendingSpec)
			want error
		}{
			{
				name: "dotdot_relpath",
				mod:  func(s *PendingSpec) { s.Files[0].RelPath = "../escape" },
				want: ErrPathEscape,
			},
			{
				name: "nul_in_prev",
				mod:  func(s *PendingSpec) { s.Files[0].PrevRelPath = "a\x00b" },
				want: ErrPathEscape,
			},
			{
				name: "abs_relpath",
				mod:  func(s *PendingSpec) { s.Files[0].RelPath = "/etc/passwd" },
				want: ErrPathEscape,
			},
			{
				name: "backslash_relpath",
				mod:  func(s *PendingSpec) { s.Files[0].RelPath = `sub\bin` },
				want: ErrPathEscape,
			},
			{
				name: "uppercase_sha256",
				mod:  func(s *PendingSpec) { s.Files[0].PrevSHA256 = strings.ToUpper(s.Files[0].PrevSHA256) },
				want: ErrInvalidJournal,
			},
			{
				name: "short_sha256",
				mod:  func(s *PendingSpec) { s.Files[0].TargetSHA256 = "abcd" },
				want: ErrInvalidJournal,
			},
		}
		for _, tc := range badSpecs {
			s := fx.spec()
			s.Files = cloneFiles(s.Files)
			tc.mod(&s)
			if _, err := BeginPendingSet(s); !errors.Is(err, tc.want) {
				t.Errorf("%s: got err=%v, want %v", tc.name, err, tc.want)
			}
		}
	})

	t.Run("symlink_prev_refused", func(t *testing.T) {
		fx := newFourBinFixture(t)
		outside := filepath.Join(t.TempDir(), "outside-bin")
		writeFileChecked(t, outside, []byte("outside"))
		prevLink := filepath.Join(fx.installDir, fx.prevNames[0])
		if err := os.Symlink(outside, prevLink); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		if _, err := BeginPendingSet(fx.spec()); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("symlink prev err = %v, want ErrSymlinkRefused", err)
		}
	})

	t.Run("symlink_install_dir_refused", func(t *testing.T) {
		fx := newFourBinFixture(t)
		linkDir := filepath.Join(t.TempDir(), "install-link")
		if err := os.Symlink(fx.installDir, linkDir); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		s := fx.spec()
		s.InstallDir = linkDir
		if _, err := BeginPendingSet(s); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("symlink installDir err = %v, want ErrSymlinkRefused", err)
		}
	})

	t.Run("world_writable_install_dir_refused_unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX mode bits test")
		}
		fx := newFourBinFixture(t)
		if err := os.Chmod(fx.installDir, 0o777); err != nil {
			t.Fatalf("chmod 0777: %v", err)
		}
		if _, err := BeginPendingSet(fx.spec()); !errors.Is(err, ErrUnsafeDir) {
			t.Fatalf("world-writable installDir err = %v, want ErrUnsafeDir", err)
		}
	})

	t.Run("corrupt_and_oversized_journal_fail_closed", func(t *testing.T) {
		dir := t.TempDir()
		v1Path := filepath.Join(dir, "update-state.json")
		v2Path := V2Path(v1Path)

		// Unknown field refused by DisallowUnknownFields().
		if err := os.WriteFile(v2Path, []byte(`{"v":2,"state":"idle","bogus":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, err := CanCleanupPrev(v1Path); ok || !errors.Is(err, ErrInvalidJournal) {
			t.Fatalf("unknown field CanCleanupPrev = (%v, %v), want (false, ErrInvalidJournal)", ok, err)
		}

		// Oversized (>64 KiB) refused.
		big := `{"v":2,"state":"idle","last_reason":"` + strings.Repeat("a", MaxJournalBytes) + `"}`
		if err := os.WriteFile(v2Path, []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, err := CanCleanupPrev(v1Path); ok || !errors.Is(err, ErrInvalidJournal) {
			t.Fatalf("oversized CanCleanupPrev = (%v, %v), want (false, ErrInvalidJournal)", ok, err)
		}
	})
}

func TestV1ToV2MigrationPreservesBadVersions(t *testing.T) {
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "update-state.json")
	v1Doc := `{
  "v": 1,
  "state": "rolled_back",
  "target_version": "0.1.4",
  "prev_version": "0.1.3",
  "attempts": 4,
  "max_attempts": 3,
  "bad_versions": [
    {"version": "0.1.4", "reason": "max_attempts_exceeded", "marked_at": "2026-12-20T00:00:00Z"}
  ]
}
`
	if err := os.WriteFile(v1Path, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, err := IsBadVersion(v1Path, "0.1.4")
	if err != nil || !bad {
		t.Fatalf("migrated IsBadVersion(0.1.4) = (%v, %v), want (true, nil)", bad, err)
	}
}

func TestDesktopBundleRollback(t *testing.T) {
	root := t.TempDir()
	appsDir := filepath.Join(root, "Applications")
	if err := os.MkdirAll(appsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v1Path := filepath.Join(root, "state", "update-state.json")

	targetBundle := "a4sx Mesh.app"
	prevBundle := "a4sx Mesh.app.prev.abcdef0123456789"
	plistRel := "Contents/Info.plist"
	binRel := "Contents/MacOS/a4sx-mesh"

	vNBundle := filepath.Join(appsDir, targetBundle)
	plistPrevHash := writeFileChecked(t, filepath.Join(vNBundle, plistRel), []byte("<plist>0.1.5</plist>"))
	binPrevHash := writeFileChecked(t, filepath.Join(vNBundle, binRel), []byte("macho-0.1.5"))

	plistNewBytes := []byte("<plist>0.1.6</plist>")
	binNewBytes := []byte("macho-0.1.6-crash")

	spec := PendingSpec{
		JournalPath:   v1Path,
		Kind:          KindDesktopBundle,
		InstallDir:    appsDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		TargetBundle:  targetBundle,
		PrevBundle:    prevBundle,
		Files: []FileEntry{
			{RelPath: plistRel, PrevSHA256: plistPrevHash, TargetSHA256: sha256Bytes(plistNewBytes)},
			{RelPath: binRel, PrevSHA256: binPrevHash, TargetSHA256: sha256Bytes(binNewBytes)},
		},
	}
	if _, err := BeginPendingSet(spec); err != nil {
		t.Fatalf("BeginPendingSet bundle: %v", err)
	}

	// Simulate bundle swap.
	if err := os.Rename(vNBundle, filepath.Join(appsDir, prevBundle)); err != nil {
		t.Fatal(err)
	}
	writeFileChecked(t, filepath.Join(vNBundle, plistRel), plistNewBytes)
	writeFileChecked(t, filepath.Join(vNBundle, binRel), binNewBytes)

	j, err := ExecuteRollback(v1Path, "bundle_crash")
	if err != nil {
		t.Fatalf("ExecuteRollback bundle: %v", err)
	}
	if j.State != StateRolledBack || !j.HasBadVersion("0.1.6") {
		t.Fatalf("unexpected bundle rollback journal: %+v", j)
	}
	gotPlist, err := HashFileNoFollow(filepath.Join(vNBundle, plistRel))
	if err != nil || gotPlist != plistPrevHash {
		t.Fatalf("plist not restored: got=%s err=%v", gotPlist, err)
	}
	gotBin, err := HashFileNoFollow(filepath.Join(vNBundle, binRel))
	if err != nil || gotBin != binPrevHash {
		t.Fatalf("bin not restored: got=%s err=%v", gotBin, err)
	}
	v1 := decodeLegacyV1Strict(t, v1Path)
	if v1.State != "rolled_back" {
		t.Fatalf("v1 state = %q, want rolled_back", v1.State)
	}
}

func TestConcurrentLockSafety(t *testing.T) {
	fx := newFourBinFixture(t)
	spec := fx.spec()
	spec.VerifyWindow = 1000 * time.Second
	if _, err := BeginPendingSet(spec); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	const workers = 6
	const ticksPerWorker = 5
	var wg sync.WaitGroup
	errCh := make(chan error, workers*ticksPerWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < ticksPerWorker; i++ {
				if _, _, err := AccumulateActiveVerify(fx.v1Path, 1*time.Second); err != nil {
					errCh <- err
					return
				}
				if ok, err := CanCleanupPrev(fx.v1Path); err != nil || ok {
					errCh <- errors.New("unexpected CanCleanupPrev true during pending_verify")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}

	j, err := Load(fx.v1Path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := float64(workers * ticksPerWorker)
	if j.ActiveVerifySec != want {
		t.Fatalf("ActiveVerifySec = %.1f, want %.1f", j.ActiveVerifySec, want)
	}
}

func TestT4Boundary2RollbackEnabledPrefMatrix(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	if err := os.MkdirAll(orchDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(orchDir, "update-state.json")
	prefsPath := filepath.Join(a4sxDir, "ui-prefs.json")

	// 1. Env unset: ALWAYS inert regardless of ui-prefs.json.
	t.Setenv(RollbackJournalEnv, "")
	if RollbackEnabledForJournal(journalPath) {
		t.Fatal("must be false when A4SX_ROLLBACK_JOURNAL is unset and ui-prefs.json absent")
	}
	if err := os.WriteFile(prefsPath, []byte(`{"back_to_last_good":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if RollbackEnabledForJournal(journalPath) {
		t.Fatal("must stay inert when A4SX_ROLLBACK_JOURNAL is unset even if ui-prefs.json has back_to_last_good=true")
	}

	// 2. Env=1 + ui-prefs.json absent -> default enabled.
	_ = os.Remove(prefsPath)
	t.Setenv(RollbackJournalEnv, "1")
	if !RollbackEnabledForJournal(journalPath) {
		t.Fatal("must default to true when A4SX_ROLLBACK_JOURNAL=1 and ui-prefs.json is absent")
	}

	// 3. Env=1 + ui-prefs.json omits back_to_last_good -> default enabled.
	if err := os.WriteFile(prefsPath, []byte(`{"start_hidden":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !RollbackEnabledForJournal(journalPath) {
		t.Fatal("must default to true when back_to_last_good key is omitted")
	}

	// 4. Env=1 + explicit back_to_last_good=false -> disabled.
	if err := os.WriteFile(prefsPath, []byte(`{"start_hidden":true,"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if RollbackEnabledForJournal(journalPath) {
		t.Fatal("must respect explicit back_to_last_good=false")
	}
	if enabled, explicit := BackToLastGoodPref(a4sxDir); enabled || !explicit {
		t.Fatalf("BackToLastGoodPref = (%v, %v), want (false, true)", enabled, explicit)
	}

	// 5. Env=1 + explicit back_to_last_good=true -> enabled.
	if err := os.WriteFile(prefsPath, []byte(`{"start_hidden":false,"back_to_last_good":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !RollbackEnabledForJournal(journalPath) {
		t.Fatal("must be enabled when back_to_last_good=true")
	}
	if enabled, explicit := BackToLastGoodPref(a4sxDir); !enabled || !explicit {
		t.Fatalf("BackToLastGoodPref = (%v, %v), want (true, true)", enabled, explicit)
	}

	// 6. Symlinked ui-prefs.json is ignored (treated as non-explicit).
	if runtime.GOOS != "windows" {
		victim := filepath.Join(tmp, "outside-prefs.json")
		if err := os.WriteFile(victim, []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(prefsPath)
		if err := os.Symlink(victim, prefsPath); err != nil {
			t.Fatal(err)
		}
		if enabled, explicit := BackToLastGoodPref(a4sxDir); enabled || explicit {
			t.Fatalf("symlinked ui-prefs.json must be refused: got (%v, %v)", enabled, explicit)
		}
	}
}

func TestClearPendingIfExists(t *testing.T) {
	t.Run("missing_dir_and_missing_files_create_nothing", func(t *testing.T) {
		tmp := t.TempDir()
		missingDir := filepath.Join(tmp, "does-not-exist")
		v1Path := filepath.Join(missingDir, "update-state.json")
		if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: tmp, AllFilesCovered: true}); err != nil {
			t.Fatalf("ClearPendingIfExists missing dir: %v", err)
		}
		if _, err := os.Lstat(missingDir); !os.IsNotExist(err) {
			t.Fatalf("expected missing dir not to be created (err=%v)", err)
		}

		// Existing dir with no journal files must also create zero files/locks.
		emptyDir := filepath.Join(tmp, "empty-orch")
		if err := os.MkdirAll(emptyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v1Empty := filepath.Join(emptyDir, "update-state.json")
		if err := ClearPendingIfExists(v1Empty, ClearScope{InstallDir: tmp, AllFilesCovered: true}); err != nil {
			t.Fatalf("ClearPendingIfExists empty dir: %v", err)
		}
		ents, err := os.ReadDir(emptyDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) != 0 {
			t.Fatalf("expected zero files created in empty dir, got %d", len(ents))
		}
	})

	t.Run("clears_pending_verify_and_rolling_back_preserving_bad_versions", func(t *testing.T) {
		for _, initialState := range []State{StatePendingVerify, StateRollingBack} {
			t.Run(string(initialState), func(t *testing.T) {
				tmp := t.TempDir()
				installDir := filepath.Join(tmp, "install")
				stateDir := filepath.Join(tmp, "orch")
				if err := os.MkdirAll(installDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(stateDir, 0o700); err != nil {
					t.Fatal(err)
				}
				v1Path := filepath.Join(stateDir, "update-state.json")
				v2Path := V2Path(v1Path)

				now := time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC)
				seed := &JournalV2{
					V:                  JournalV2Version,
					State:              initialState,
					Kind:               KindDesktopFiles,
					InstallDir:         installDir,
					TargetVersion:      "0.2.0",
					PrevVersion:        "0.1.9",
					TargetReleaseFloor: "0.1.0",
					Files: []FileEntry{{
						RelPath:      "a4sx-mesh.exe",
						PrevRelPath:  "a4sx-mesh.exe.prev.0123456789abcdef",
						PrevSHA256:   strings.Repeat("a", 64),
						TargetSHA256: strings.Repeat("b", 64),
					}},
					Attempts:        2,
					MaxAttempts:     DefaultMaxAttempts,
					VerifyWindowSec: 90,
					ActiveVerifySec: 12.5,
					StartedAt:       now,
					UpdatedAt:       now,
					BadVersions: []BadVersionEntry{{
						Version:  "0.1.8",
						Reason:   "crash_loop",
						MarkedAt: now,
					}},
				}
				if err := saveUnlocked(v1Path, seed); err != nil {
					t.Fatalf("seed saveUnlocked: %v", err)
				}

				if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: installDir, CoveredFiles: []string{"a4sx-mesh.exe"}}); err != nil {
					t.Fatalf("ClearPendingIfExists(%s): %v", initialState, err)
				}

				got, err := Load(v1Path)
				if err != nil {
					t.Fatalf("Load after clear: %v", err)
				}
				if got.State != StateIdle {
					t.Fatalf("State = %q, want %q", got.State, StateIdle)
				}
				if got.Kind != "" || got.InstallDir != "" || got.TargetVersion != "" || got.PrevVersion != "" || len(got.Files) != 0 || got.Attempts != 0 || got.ActiveVerifySec != 0 || !got.StartedAt.IsZero() {
					t.Fatalf("pending fields not cleared: %+v", got)
				}
				if !got.HasBadVersion("0.1.8") {
					t.Fatalf("expected BadVersions preserved, got %+v", got.BadVersions)
				}

				// Verify lockstep v1 is also idle with no TargetExe/PrevExe.
				v1Raw, err := os.ReadFile(v1Path)
				if err != nil {
					t.Fatal(err)
				}
				var v1 JournalV1
				if err := decodeStrictSingleJSON(string(v1Raw), &v1); err != nil {
					t.Fatalf("decode v1: %v", err)
				}
				if v1.State != string(StateIdle) || v1.TargetExe != "" || v1.PrevExe != "" || len(v1.BadVersions) != 1 {
					t.Fatalf("unexpected v1 after clear: %+v", v1)
				}
				if _, err := os.Lstat(v2Path); err != nil {
					t.Fatalf("expected v2 file intact: %v", err)
				}
			})
		}
	})

	t.Run("leaves_committed_and_rolled_back_untouched", func(t *testing.T) {
		for _, state := range []State{StateCommitted, StateRolledBack} {
			tmp := t.TempDir()
			stateDir := filepath.Join(tmp, "orch")
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			v1Path := filepath.Join(stateDir, "update-state.json")
			now := time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC)
			seed := &JournalV2{
				V:             JournalV2Version,
				State:         state,
				TargetVersion: "0.2.0",
				PrevVersion:   "0.1.9",
				UpdatedAt:     now,
			}
			if err := saveUnlocked(v1Path, seed); err != nil {
				t.Fatal(err)
			}
			if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: tmp, AllFilesCovered: true}); err != nil {
				t.Fatalf("ClearPendingIfExists(%s): %v", state, err)
			}
			got, err := Load(v1Path)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != state || got.TargetVersion != "0.2.0" {
				t.Fatalf("state %s should be untouched, got %+v", state, got)
			}
		}
	})

	t.Run("refuses_symlinked_journal", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "orch")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(tmp, "victim.json")
		if err := os.WriteFile(target, []byte(`{"v":2,"state":"pending_verify"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		v1Path := filepath.Join(stateDir, "update-state.json")
		if err := os.Symlink(target, V2Path(v1Path)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on Windows without privilege: %v", err)
			}
			t.Fatal(err)
		}
		if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: tmp, AllFilesCovered: true}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused, got %v", err)
		}
	})

	t.Run("leaves_other_install_dir_and_partial_file_coverage_untouched", func(t *testing.T) {
		tmp := t.TempDir()
		dir1 := filepath.Join(tmp, "install-1")
		dir2 := filepath.Join(tmp, "install-2")
		stateDir := filepath.Join(tmp, "orch")
		for _, d := range []string{dir1, dir2, stateDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		v1Path := filepath.Join(stateDir, "update-state.json")
		now := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)
		seed := &JournalV2{
			V:             JournalV2Version,
			State:         StateRollingBack,
			Kind:          KindDesktopFiles,
			InstallDir:    dir1,
			TargetVersion: "0.2.0",
			PrevVersion:   "0.1.9",
			Files: []FileEntry{
				{RelPath: "a4sx.exe", PrevRelPath: "a4sx.exe.prev.0123456789abcdef", PrevSHA256: strings.Repeat("a", 64), TargetSHA256: strings.Repeat("b", 64)},
				{RelPath: "a4sx-mesh.exe", PrevRelPath: "a4sx-mesh.exe.prev.0123456789abcdef", PrevSHA256: strings.Repeat("c", 64), TargetSHA256: strings.Repeat("d", 64)},
			},
			UpdatedAt: now,
		}
		if err := saveUnlocked(v1Path, seed); err != nil {
			t.Fatal(err)
		}

		// Different InstallDir must leave dir1's journal intact.
		if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: dir2, AllFilesCovered: true}); err != nil {
			t.Fatalf("other dir clear returned err: %v", err)
		}
		got, err := Load(v1Path)
		if err != nil || got.State != StateRollingBack || got.InstallDir != dir1 {
			t.Fatalf("other dir must not clear journal: state=%q dir=%q err=%v", got.State, got.InstallDir, err)
		}

		// Same InstallDir but only CLI file replaced (missing a4sx-mesh.exe) must leave journal intact.
		if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: dir1, CoveredFiles: []string{"a4sx.exe"}}); err != nil {
			t.Fatalf("partial files clear returned err: %v", err)
		}
		got, err = Load(v1Path)
		if err != nil || got.State != StateRollingBack {
			t.Fatalf("partial file coverage must not clear journal: state=%q err=%v", got.State, err)
		}

		// Same InstallDir covering all tracked files clears cleanly.
		if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: dir1, CoveredFiles: []string{"a4sx.exe", "a4sx-mesh.exe"}}); err != nil {
			t.Fatalf("full file coverage clear failed: %v", err)
		}
		got, err = Load(v1Path)
		if err != nil || got.State != StateIdle {
			t.Fatalf("full file coverage should clear journal: state=%q err=%v", got.State, err)
		}
	})

	t.Run("unreadable_corrupt_journal_is_preserved_and_returns_error", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "orch")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v1Path := filepath.Join(stateDir, "update-state.json")
		v2Path := V2Path(v1Path)
		corrupt := []byte("{not-json")
		if err := os.WriteFile(v2Path, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: tmp, AllFilesCovered: true})
		if err == nil {
			t.Fatalf("expected error on corrupt journal, got nil")
		}
		after, rerr := os.ReadFile(v2Path)
		if rerr != nil || string(after) != string(corrupt) {
			t.Fatalf("corrupt journal must stay untouched: after=%q err=%v", string(after), rerr)
		}
	})
}
