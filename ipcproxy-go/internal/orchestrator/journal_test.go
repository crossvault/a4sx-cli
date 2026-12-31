package orchestrator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func setupFakeInstall(t *testing.T) (installDir, targetExe, prevExe, journalPath string, prevBytes, newBytes []byte) {
	t.Helper()
	root := t.TempDir()
	installDir = filepath.Join(root, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetExe = filepath.Join(installDir, "a4sx.exe")
	prevExe = filepath.Join(installDir, "a4sx.exe.prev")
	journalPath = filepath.Join(root, "orchestrator", "update-state.json")

	prevBytes = []byte("MZ-FAKE-PREV-BINARY-0.60.11-\x00\x01\x02\xff")
	newBytes = []byte("MZ-FAKE-BROKEN-BINARY-0.60.12-\xde\xad\xbe\xef")

	if err := os.WriteFile(prevExe, prevBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetExe, newBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	return installDir, targetExe, prevExe, journalPath, prevBytes, newBytes
}

func TestJournalCrashLoopRollbackAndBadVersionDenylist(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, prevBytes, newBytes := setupFakeInstall(t)
	clk := newFakeClock()
	store := &JournalStore{
		Now:        clk.Now,
		InstallDir: installDir,
	}

	j, err := store.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe)
	if err != nil {
		t.Fatalf("BeginPending: %v", err)
	}
	if j.State != StatePendingVerify || j.Attempts != 0 || j.MaxAttempts != DefaultMaxAttempts {
		t.Fatalf("unexpected initial journal: %+v", j)
	}
	if canClean, err := CanCleanupPrev(journalPath); err != nil || canClean {
		t.Fatalf("CanCleanupPrev must be false while pending_verify: can=%v err=%v", canClean, err)
	}

	// Attempts 1..3: crash before healthy soak, must NOT roll back yet.
	for want := 1; want <= 3; want++ {
		clk.Advance(5 * time.Second)
		res, err := store.RecordBootAttempt(journalPath)
		if err != nil {
			t.Fatalf("attempt %d: %v", want, err)
		}
		if res.RolledBack {
			t.Fatalf("attempt %d rolled back prematurely", want)
		}
		if res.Journal.Attempts != want || res.Journal.State != StatePendingVerify {
			t.Fatalf("attempt %d journal=%+v", want, res.Journal)
		}
		got, err := os.ReadFile(targetExe)
		if err != nil || !bytes.Equal(got, newBytes) {
			t.Fatalf("attempt %d target_exe unexpectedly changed: err=%v", want, err)
		}
	}

	// Attempt 4 exceeds max_attempts (3) -> automatic verified rollback.
	clk.Advance(5 * time.Second)
	res, err := store.RecordBootAttempt(journalPath)
	if err != nil {
		t.Fatalf("attempt 4 rollback: %v", err)
	}
	if !res.RolledBack {
		t.Fatal("attempt 4 did not trigger rollback")
	}
	if res.Journal.State != StateRolledBack {
		t.Fatalf("expected rolled_back, got %q", res.Journal.State)
	}
	if res.Journal.Attempts != 4 {
		t.Fatalf("expected attempts=4, got %d", res.Journal.Attempts)
	}

	// target_exe must match original prev_exe byte-for-byte.
	restored, err := os.ReadFile(targetExe)
	if err != nil {
		t.Fatalf("read restored target_exe: %v", err)
	}
	if !bytes.Equal(restored, prevBytes) {
		t.Fatalf("restored target_exe mismatch: got %x want %x", restored, prevBytes)
	}

	// Broken target_exe must be preserved at .failed.
	failedBytes, err := os.ReadFile(res.FailedPath)
	if err != nil {
		t.Fatalf("read failed exe: %v", err)
	}
	if !bytes.Equal(failedBytes, newBytes) {
		t.Fatalf("failed exe mismatch: got %x want %x", failedBytes, newBytes)
	}

	// Version 0.60.12 must be in bad_versions and refused for re-update.
	if !IsBadVersion(journalPath, "0.60.12") {
		t.Fatal("expected 0.60.12 to be marked bad")
	}
	if IsBadVersion(journalPath, "0.60.11") {
		t.Fatal("0.60.11 must not be marked bad")
	}
	if canClean, err := CanCleanupPrev(journalPath); err != nil || !canClean {
		t.Fatalf("CanCleanupPrev after rollback: can=%v err=%v", canClean, err)
	}

	// Re-create a prev file and try updating to known-bad 0.60.12 -> must refuse!
	if err := os.WriteFile(prevExe, prevBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion for 0.60.12, got %v", err)
	}

	// Updating to a brand new version 0.60.13 must succeed and retain 0.60.12 in bad_versions.
	j2, err := store.BeginPending(journalPath, "0.60.13", "0.60.11", targetExe, prevExe)
	if err != nil {
		t.Fatalf("BeginPending 0.60.13: %v", err)
	}
	if j2.State != StatePendingVerify || !j2.HasBadVersion("0.60.12") {
		t.Fatalf("expected pending_verify retaining bad_versions: %+v", j2)
	}
}

func TestJournalHealthySoakCommitsAndUnlocksCleanup(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
	clk := newFakeClock()
	store := &JournalStore{
		Now:        clk.Now,
		InstallDir: installDir,
	}

	if _, err := store.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe); err != nil {
		t.Fatalf("BeginPending: %v", err)
	}
	if _, err := store.RecordBootAttempt(journalPath); err != nil {
		t.Fatalf("RecordBootAttempt: %v", err)
	}

	// Partial soak (< requiredSoak) must NOT commit and must NOT unlock cleanup.
	clk.Advance(5 * time.Second)
	committed, err := store.ConfirmHealthy(journalPath, 5*time.Second, 10*time.Second)
	if err != nil || committed {
		t.Fatalf("partial soak committed=%v err=%v", committed, err)
	}
	if canClean, err := CanCleanupPrev(journalPath); err != nil || canClean {
		t.Fatalf("CanCleanupPrev must stay false during partial soak: can=%v err=%v", canClean, err)
	}

	// Full soak (>= requiredSoak) commits and unlocks .prev* cleanup.
	clk.Advance(5 * time.Second)
	committed, err = store.ConfirmHealthy(journalPath, 10*time.Second, 10*time.Second)
	if err != nil || !committed {
		t.Fatalf("full soak committed=%v err=%v", committed, err)
	}
	j, err := LoadJournal(journalPath)
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}
	if j.State != StateCommitted || j.CommittedAt.IsZero() || j.PrevExe != "" {
		t.Fatalf("unexpected committed journal: %+v", j)
	}
	if !j.CanCleanupPrev() {
		t.Fatal("committed journal must allow .prev cleanup")
	}
	if canClean, err := CanCleanupPrev(journalPath); err != nil || !canClean {
		t.Fatalf("CanCleanupPrev after commit: can=%v err=%v", canClean, err)
	}

	// Subsequent RecordBootAttempt after commit is a safe no-op.
	res, err := store.RecordBootAttempt(journalPath)
	if err != nil || res.RolledBack || res.Journal.State != StateCommitted {
		t.Fatalf("post-commit RecordBootAttempt: res=%+v err=%v", res, err)
	}
}

func TestJournalPathEscapeAndSymlinkRefusalFailClosed(t *testing.T) {
	t.Run("prev_outside_install_dir", func(t *testing.T) {
		installDir, targetExe, _, journalPath, _, newBytes := setupFakeInstall(t)
		outsideDir := t.TempDir()
		outsidePrev := filepath.Join(outsideDir, "evil.exe.prev")
		if err := os.WriteFile(outsidePrev, []byte("EVIL"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Direct BeginPending must refuse.
		if _, err := BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, outsidePrev); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("BeginPending outside prev: got %v, want ErrPathEscape", err)
		}

		// Tampered journal on disk pointing prev_exe outside installDir must refuse rollback fail-closed.
		tampered := &Journal{
			V:             JournalVersion,
			State:         StatePendingVerify,
			TargetVersion: "0.60.12",
			PrevVersion:   "0.60.11",
			TargetExe:     targetExe,
			PrevExe:       outsidePrev,
			Attempts:      3,
			MaxAttempts:   3,
		}
		if err := SaveJournal(journalPath, tampered); err != nil {
			t.Fatal(err)
		}
		store := &JournalStore{InstallDir: installDir}
		res, err := store.RecordBootAttempt(journalPath)
		if !errors.Is(err, ErrPathEscape) {
			t.Fatalf("tampered rollback outside prev: got %v, want ErrPathEscape", err)
		}
		if res.RolledBack {
			t.Fatal("must not report RolledBack on path escape")
		}
		// target_exe must remain untouched.
		got, err := os.ReadFile(targetExe)
		if err != nil || !bytes.Equal(got, newBytes) {
			t.Fatalf("target_exe modified after refused rollback: err=%v", err)
		}
	})

	t.Run("prev_dotdot_traversal", func(t *testing.T) {
		installDir, targetExe, _, journalPath, _, _ := setupFakeInstall(t)
		sibling := filepath.Join(filepath.Dir(installDir), "escape.prev")
		if err := os.WriteFile(sibling, []byte("EVIL"), 0o700); err != nil {
			t.Fatal(err)
		}
		traversed := filepath.Join(installDir, "..", "escape.prev")
		if err := RestorePrevExe(installDir, targetExe, traversed); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("dotdot traversal: got %v, want ErrPathEscape", err)
		}
		if _, err := BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, traversed); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("BeginPending traversal: got %v, want ErrPathEscape", err)
		}
	})

	t.Run("prev_in_subdir", func(t *testing.T) {
		installDir, targetExe, _, _, _, _ := setupFakeInstall(t)
		sub := filepath.Join(installDir, "sub")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		subPrev := filepath.Join(sub, "a4sx.exe.prev")
		if err := os.WriteFile(subPrev, []byte("SUB"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := RestorePrevExe(installDir, targetExe, subPrev); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("subdir prev: got %v, want ErrPathEscape", err)
		}
	})

	t.Run("prev_is_directory", func(t *testing.T) {
		installDir, targetExe, _, _, _, _ := setupFakeInstall(t)
		dirPrev := filepath.Join(installDir, "dir.prev")
		if err := os.MkdirAll(dirPrev, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := RestorePrevExe(installDir, targetExe, dirPrev); !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("dir prev: got %v, want ErrNotRegularFile", err)
		}
	})

	t.Run("prev_is_symlink", func(t *testing.T) {
		installDir, targetExe, _, journalPath, _, newBytes := setupFakeInstall(t)
		outside := filepath.Join(t.TempDir(), "real.bin")
		if err := os.WriteFile(outside, []byte("SYMLINK-TARGET"), 0o700); err != nil {
			t.Fatal(err)
		}
		linkPrev := filepath.Join(installDir, "link.prev")
		if err := os.Symlink(outside, linkPrev); err != nil {
			t.Skipf("symlink creation unavailable on this host: %v", err)
		}

		if err := RestorePrevExe(installDir, targetExe, linkPrev); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("symlink prev RestorePrevExe: got %v, want ErrSymlinkRefused", err)
		}
		tampered := &Journal{
			V:             JournalVersion,
			State:         StatePendingVerify,
			TargetVersion: "0.60.12",
			PrevVersion:   "0.60.11",
			TargetExe:     targetExe,
			PrevExe:       linkPrev,
			Attempts:      3,
			MaxAttempts:   3,
		}
		if err := SaveJournal(journalPath, tampered); err != nil {
			t.Fatal(err)
		}
		res, err := (&JournalStore{InstallDir: installDir}).RecordBootAttempt(journalPath)
		if !errors.Is(err, ErrSymlinkRefused) || res.RolledBack {
			t.Fatalf("symlink prev rollback: res=%+v err=%v", res, err)
		}
		got, err := os.ReadFile(targetExe)
		if err != nil || !bytes.Equal(got, newBytes) {
			t.Fatalf("target_exe changed on symlink refusal: err=%v", err)
		}
	})

	t.Run("journal_is_symlink_or_oversized", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.json")
		if err := os.WriteFile(realFile, []byte(`{"v":1,"state":"idle"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		linkJournal := filepath.Join(dir, "link.json")
		if err := os.Symlink(realFile, linkJournal); err == nil {
			if _, err := LoadJournal(linkJournal); !errors.Is(err, ErrSymlinkRefused) {
				t.Fatalf("LoadJournal symlink: got %v, want ErrSymlinkRefused", err)
			}
			if can, err := CanCleanupPrev(linkJournal); err == nil || can {
				t.Fatalf("CanCleanupPrev symlink must fail closed: can=%v err=%v", can, err)
			}
		}

		bigPath := filepath.Join(dir, "big.json")
		bigData := []byte(`{"v":1,"state":"idle","last_reason":"` + strings.Repeat("a", MaxJournalBytes+128) + `"}`)
		if err := os.WriteFile(bigPath, bigData, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadJournal(bigPath); !errors.Is(err, ErrInvalidJournal) {
			t.Fatalf("LoadJournal oversized: got %v, want ErrInvalidJournal", err)
		}
		if can, err := CanCleanupPrev(bigPath); err == nil || can {
			t.Fatalf("CanCleanupPrev oversized must fail closed: can=%v err=%v", can, err)
		}
	})
}

func TestJournalBadVersionsBoundedAndCallbacks(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
	clk := newFakeClock()

	rollbackCalls := 0
	store := &JournalStore{
		Now:         clk.Now,
		InstallDir:  installDir,
		MaxAttempts: 1,
		OnRollback: func(j *Journal) error {
			rollbackCalls++
			return nil
		},
	}

	// Roll back MaxBadVersions + 4 distinct versions -> denylist stays bounded to MaxBadVersions.
	total := MaxBadVersions + 4
	for i := 1; i <= total; i++ {
		ver := fmt.Sprintf("0.60.%d", i)
		clk.Advance(time.Minute)
		if _, err := store.BeginPending(journalPath, ver, "0.60.0", targetExe, prevExe); err != nil {
			t.Fatalf("BeginPending %s: %v", ver, err)
		}
		if _, err := store.RecordBootAttempt(journalPath); err != nil {
			t.Fatalf("attempt 1 %s: %v", ver, err)
		}
		res, err := store.RecordBootAttempt(journalPath)
		if err != nil || !res.RolledBack {
			t.Fatalf("attempt 2 %s: res=%+v err=%v", ver, res, err)
		}
	}

	if rollbackCalls != total {
		t.Fatalf("OnRollback calls=%d want %d", rollbackCalls, total)
	}
	j, err := LoadJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(j.BadVersions) != MaxBadVersions {
		t.Fatalf("BadVersions len=%d want %d", len(j.BadVersions), MaxBadVersions)
	}
	// Oldest 4 evicted, newest retained.
	if j.HasBadVersion("0.60.1") || j.HasBadVersion("0.60.4") {
		t.Fatalf("oldest versions should have been evicted: %+v", j.BadVersions)
	}
	if !j.HasBadVersion(fmt.Sprintf("0.60.%d", total)) || !j.HasBadVersion("0.60.5") {
		t.Fatalf("newest versions missing: %+v", j.BadVersions)
	}
}

func TestJournalVerifyPrevFailureAbortsRollback(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, _, newBytes := setupFakeInstall(t)
	clk := newFakeClock()
	verifyErr := errors.New("bad_sig")
	store := &JournalStore{
		Now:         clk.Now,
		InstallDir:  installDir,
		MaxAttempts: 1,
		VerifyPrev: func(_, _ string) error {
			return verifyErr
		},
	}

	if _, err := store.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordBootAttempt(journalPath); err != nil {
		t.Fatal(err)
	}
	res, err := store.RecordBootAttempt(journalPath)
	if !errors.Is(err, ErrRollbackFailed) || !errors.Is(err, verifyErr) {
		t.Fatalf("expected ErrRollbackFailed wrapping verifyErr, got %v", err)
	}
	if res.RolledBack {
		t.Fatal("must not mark RolledBack when VerifyPrev fails")
	}
	got, _ := os.ReadFile(targetExe)
	if !bytes.Equal(got, newBytes) {
		t.Fatal("target_exe should remain untouched when VerifyPrev fails")
	}
}

func TestJournalTriggerRollbackTimeout(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, prevBytes, _ := setupFakeInstall(t)
	clk := newFakeClock()
	store := &JournalStore{
		Now:        clk.Now,
		InstallDir: installDir,
	}

	if _, err := store.BeginPending(journalPath, "0.60.15", "0.60.14", targetExe, prevExe); err != nil {
		t.Fatal(err)
	}
	clk.Advance(DefaultVerifyWindow + time.Second)
	res, err := store.TriggerRollback(journalPath, "health_window_timeout")
	if err != nil || !res.RolledBack {
		t.Fatalf("TriggerRollback: res=%+v err=%v", res, err)
	}
	if res.Journal.State != StateRolledBack || res.Journal.LastReason != "health_window_timeout" {
		t.Fatalf("unexpected journal: %+v", res.Journal)
	}
	if !IsBadVersion(journalPath, "0.60.15") {
		t.Fatal("expected 0.60.15 in bad_versions")
	}
	got, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(got, prevBytes) {
		t.Fatalf("restored bytes mismatch: err=%v", err)
	}

	// TriggerRollback when not pending_verify returns ErrInvalidState.
	if _, err := store.TriggerRollback(journalPath, "again"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}
}

func TestBeginPendingRejectsEmptyPrevVersion(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
	store := &JournalStore{
		Now:        newFakeClock().Now,
		InstallDir: installDir,
	}
	for _, badPrev := range []string{"", "   "} {
		if _, err := store.BeginPending(journalPath, "0.60.16", badPrev, targetExe, prevExe); !errors.Is(err, ErrInvalidJournal) {
			t.Fatalf("BeginPending(prevVer=%q): got err=%v, want ErrInvalidJournal", badPrev, err)
		}
	}
}
