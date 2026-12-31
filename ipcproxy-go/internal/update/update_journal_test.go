package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func makeCLIWithWatchdogArchive(t *testing.T, ver string, exeBytes, wdBytes []byte) []byte {
	t.Helper()
	return buildTarGz(t, []tarEntry{
		{name: "a4sx", mode: 0o755, body: exeBytes},
		{name: "a4sx-watchdog", mode: 0o755, body: wdBytes},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: "_a4sx-" + ver + "-a1b2c3d4", typeflag: 0x35, mode: 0o755},
		{name: "_a4sx-" + ver + "-a1b2c3d4/lib.dat", mode: 0o644, body: []byte("ok")},
	})
}

func TestCLIUpdateJournalSwitchOffUnchanged(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
	newExeBytes := []byte("new-a4sx-switch-off-v0.59.161")
	archive := buildValidReleaseTarGz(t, "0.59.161", newExeBytes)
	srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)

	res, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		JournalPath:    journalPath,
		SelfCheck:      func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.PrevPath != f.exePath+prevSuffix {
		t.Fatalf("PrevPath = %q, want %q", res.PrevPath, f.exePath+prevSuffix)
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("expected no v1 journal when switch OFF, stat err=%v", err)
	}
	if _, err := os.Stat(updatejournal.V2Path(journalPath)); !os.IsNotExist(err) {
		t.Fatalf("expected no v2 journal when switch OFF, stat err=%v", err)
	}
}

func TestCLIUpdateJournalSwitchOnArmsRetainsPrevAndGatesCleanup(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	liveWD := filepath.Join(f.installDir, watchdogNameForExe(filepath.Base(f.exePath)))
	origWD := []byte("orig-watchdog-v0.59.160")
	if err := os.WriteFile(liveWD, origWD, 0o700); err != nil {
		t.Fatal(err)
	}

	const targetVer = "0.59.161"
	newExe := []byte("new-a4sx-v" + targetVer)
	newWD := []byte("new-watchdog-v" + targetVer)
	archive := makeCLIWithWatchdogArchive(t, targetVer, newExe, newWD)
	srv, _ := f.makeReleaseServer(t, targetVer, archive, archive)

	journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
	res, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		TargetVersion:  targetVer,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		JournalPath:    journalPath,
		SelfCheck:      func(context.Context, string) error { return nil },
		QueryWatchdogSHA256: func(context.Context, string) (string, error) {
			return sha256HexForTest(newWD), nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Verify both v2 and lockstep v1 journal files exist and carry KindCLI pending_verify.
	j2, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("updatejournal.Load: %v", err)
	}
	if j2.State != updatejournal.StatePendingVerify {
		t.Fatalf("State = %q, want %q", j2.State, updatejournal.StatePendingVerify)
	}
	if j2.Kind != updatejournal.KindCLI {
		t.Fatalf("Kind = %q, want %q", j2.Kind, updatejournal.KindCLI)
	}
	if j2.PrevVersion != "0.59.160" || j2.TargetVersion != targetVer {
		t.Fatalf("versions = %s -> %s, want 0.59.160 -> %s", j2.PrevVersion, j2.TargetVersion, targetVer)
	}
	if j2.TargetReleaseFloor != release.ReleaseFloor {
		t.Fatalf("TargetReleaseFloor = %q, want %q", j2.TargetReleaseFloor, release.ReleaseFloor)
	}
	if len(j2.Files) != 2 {
		t.Fatalf("len(Files) = %d, want 2", len(j2.Files))
	}
	if j2.Files[0].RelPath != "a4sx" || j2.Files[1].RelPath != "a4sx-watchdog" {
		t.Fatalf("Files rel paths = [%q, %q], want [a4sx, a4sx-watchdog]", j2.Files[0].RelPath, j2.Files[1].RelPath)
	}
	if !cliPrevHexSuffixRE.MatchString(j2.Files[0].PrevRelPath) || !cliPrevHexSuffixRE.MatchString(j2.Files[1].PrevRelPath) {
		t.Fatalf("expected .prev.<16-hex> backups, got %q and %q", j2.Files[0].PrevRelPath, j2.Files[1].PrevRelPath)
	}

	v1Raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("read lockstep v1 journal: %v", err)
	}
	var j1 updatejournal.JournalV1
	if err := json.Unmarshal(v1Raw, &j1); err != nil {
		t.Fatalf("unmarshal v1 journal: %v", err)
	}
	if j1.State != string(updatejournal.StatePendingVerify) || j1.TargetVersion != targetVer {
		t.Fatalf("v1 journal mismatch: %+v", j1)
	}

	exePrev := filepath.Join(f.installDir, j2.Files[0].PrevRelPath)
	wdPrev := filepath.Join(f.installDir, j2.Files[1].PrevRelPath)
	if res.PrevPath != exePrev {
		t.Fatalf("res.PrevPath = %q, want %q", res.PrevPath, exePrev)
	}
	if got, err := os.ReadFile(exePrev); err != nil || !bytes.Equal(got, f.origBytes) {
		t.Fatalf("retained a4sx prev mismatch: err=%v", err)
	}
	if got, err := os.ReadFile(wdPrev); err != nil || !bytes.Equal(got, origWD) {
		t.Fatalf("retained watchdog prev mismatch: err=%v", err)
	}

	// CleanupPrevExe MUST be blocked while pending_verify.
	if err := CleanupPrevExeWithJournal(f.exePath, journalPath); err != nil {
		t.Fatalf("CleanupPrevExeWithJournal(exe) while pending: %v", err)
	}
	if err := CleanupPrevExeWithJournal(liveWD, journalPath); err != nil {
		t.Fatalf("CleanupPrevExeWithJournal(wd) while pending: %v", err)
	}
	if _, err := os.Stat(exePrev); err != nil {
		t.Fatalf("expected a4sx .prev.<hex> retained while pending_verify: %v", err)
	}
	if _, err := os.Stat(wdPrev); err != nil {
		t.Fatalf("expected watchdog .prev.<hex> retained while pending_verify: %v", err)
	}

	// ConfirmHealthy unlocks cleanup; both .prev.<16-hex> files are then removed.
	committed, _, err := updatejournal.ConfirmHealthy(journalPath, updatejournal.DefaultSoakWindow, updatejournal.DefaultSoakWindow)
	if err != nil || !committed {
		t.Fatalf("ConfirmHealthy: committed=%v err=%v", committed, err)
	}
	if err := CleanupPrevExeWithJournal(f.exePath, journalPath); err != nil {
		t.Fatalf("CleanupPrevExeWithJournal(exe) after commit: %v", err)
	}
	if err := CleanupPrevExeWithJournal(liveWD, journalPath); err != nil {
		t.Fatalf("CleanupPrevExeWithJournal(wd) after commit: %v", err)
	}
	if _, err := os.Stat(exePrev); !os.IsNotExist(err) {
		t.Fatalf("expected a4sx .prev.<hex> cleaned after ConfirmHealthy, stat err=%v", err)
	}
	if _, err := os.Stat(wdPrev); !os.IsNotExist(err) {
		t.Fatalf("expected watchdog .prev.<hex> cleaned after ConfirmHealthy, stat err=%v", err)
	}
}

func TestCLIUpdateJournalExecuteRollbackAndManualBadVersionRetry(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	liveWD := filepath.Join(f.installDir, watchdogNameForExe(filepath.Base(f.exePath)))
	origWD := []byte("orig-watchdog-bytes-v0.59.160")
	if err := os.WriteFile(liveWD, origWD, 0o700); err != nil {
		t.Fatal(err)
	}

	const targetVer = "0.59.162"
	newExe := []byte("bad-new-a4sx-v" + targetVer)
	newWD := []byte("bad-new-watchdog-v" + targetVer)
	archive := makeCLIWithWatchdogArchive(t, targetVer, newExe, newWD)
	srv, _ := f.makeReleaseServer(t, targetVer, archive, archive)

	journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
	runOnce := func(automatic bool) error {
		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			TargetVersion:  targetVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    journalPath,
			Automatic:      automatic,
			SelfCheck:      func(context.Context, string) error { return nil },
			QueryWatchdogSHA256: func(context.Context, string) (string, error) {
				return sha256HexForTest(newWD), nil
			},
		})
		return err
	}

	// 1. Initial update arms journal and installs target binaries.
	if err := runOnce(false); err != nil {
		t.Fatalf("initial Run failed: %v", err)
	}
	if got, _ := os.ReadFile(f.exePath); !bytes.Equal(got, newExe) {
		t.Fatalf("live a4sx not updated before rollback")
	}
	if got, _ := os.ReadFile(liveWD); !bytes.Equal(got, newWD) {
		t.Fatalf("live watchdog not updated before rollback")
	}

	// 2. ExecuteRollback restores BOTH a4sx and a4sx-watchdog byte-for-byte and denylists targetVer.
	rb, err := updatejournal.ExecuteRollback(journalPath, "local_startup_crash")
	if err != nil {
		t.Fatalf("ExecuteRollback failed: %v", err)
	}
	if rb.State != updatejournal.StateRolledBack || !rb.HasBadVersion(targetVer) {
		t.Fatalf("unexpected post-rollback journal: state=%q bad=%v", rb.State, rb.HasBadVersion(targetVer))
	}
	if got, err := os.ReadFile(f.exePath); err != nil || !bytes.Equal(got, f.origBytes) {
		t.Fatalf("restored a4sx mismatch: err=%v got=%q want=%q", err, got, f.origBytes)
	}
	if got, err := os.ReadFile(liveWD); err != nil || !bytes.Equal(got, origWD) {
		t.Fatalf("restored watchdog mismatch: err=%v got=%q want=%q", err, got, origWD)
	}

	// 3. Automatic update refuses targetVer in bad_versions fail-closed (AllowBadVersion=false).
	if err := runOnce(true); !errors.Is(err, updatejournal.ErrBadVersion) {
		t.Fatalf("automatic update expected ErrBadVersion, got %v", err)
	}
	if got, _ := os.ReadFile(f.exePath); !bytes.Equal(got, f.origBytes) {
		t.Fatalf("automatic refusal must leave live a4sx untouched")
	}

	// 4. Manual `a4sx update` (Automatic=false -> AllowBadVersion=true) SUCCEEDS on retry!
	if err := runOnce(false); err != nil {
		t.Fatalf("manual retry of bad_versions target must succeed, got %v", err)
	}
	j2, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("Load after manual retry: %v", err)
	}
	if j2.State != updatejournal.StatePendingVerify || j2.TargetVersion != targetVer {
		t.Fatalf("journal after manual retry: state=%q target=%q", j2.State, j2.TargetVersion)
	}
}

func TestCLIUpdateJournalAbortsOnPostSwapSelfCheckFailure(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	liveWD := filepath.Join(f.installDir, watchdogNameForExe(filepath.Base(f.exePath)))
	origWD := []byte("orig-watchdog-v0.59.160")
	if err := os.WriteFile(liveWD, origWD, 0o700); err != nil {
		t.Fatal(err)
	}

	const targetVer = "0.59.163"
	newExe := []byte("flaky-a4sx-v" + targetVer)
	newWD := []byte("flaky-watchdog-v" + targetVer)
	archive := makeCLIWithWatchdogArchive(t, targetVer, newExe, newWD)
	srv, _ := f.makeReleaseServer(t, targetVer, archive, archive)

	journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
	checks := 0
	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		TargetVersion:  targetVer,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		JournalPath:    journalPath,
		SelfCheck: func(context.Context, string) error {
			checks++
			if checks == 1 {
				return nil
			}
			return errors.New("boom")
		},
		QueryWatchdogSHA256: func(context.Context, string) (string, error) {
			return sha256HexForTest(newWD), nil
		},
	})
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed, got %v", err)
	}
	if got, _ := os.ReadFile(f.exePath); !bytes.Equal(got, f.origBytes) {
		t.Fatalf("expected live a4sx restored after post-swap self-check failure")
	}
	if got, _ := os.ReadFile(liveWD); !bytes.Equal(got, origWD) {
		t.Fatalf("expected live watchdog restored after post-swap self-check failure")
	}
	j2, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("Load after abort: %v", err)
	}
	if j2.State != updatejournal.StateIdle || j2.HasBadVersion(targetVer) {
		t.Fatalf("expected idle journal without denylisting on swap abort; state=%q bad=%v", j2.State, j2.HasBadVersion(targetVer))
	}
}

func TestCleanupPrevExeFailClosedOnCorruptJournal(t *testing.T) {
	f := newTestFixture(t)
	prevHex := f.exePath + ".prev.0123456789abcdef"
	if err := os.WriteFile(prevHex, []byte("backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalDir := filepath.Join(t.TempDir(), "orchestrator")
	if err := os.MkdirAll(journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(journalDir, "update-state.json")
	if err := os.WriteFile(updatejournal.V2Path(journalPath), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := CleanupPrevExeWithJournal(f.exePath, journalPath); err == nil {
		t.Fatal("expected error on corrupt journal")
	}
	if _, err := os.Stat(prevHex); err != nil {
		t.Fatalf("expected backup retained fail-closed on corrupt journal: %v", err)
	}
}

func TestCLIUpdateAutomaticRefusesBadVersionBeforeDownloadAndDowngradeVerifiesSHA(t *testing.T) {
	t.Run("automatic_bad_version_refused_zero_archive_download", func(t *testing.T) {
		t.Setenv(RollbackJournalEnv, "1")
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)

		const targetVer = "0.59.164"
		archive := buildValidReleaseTarGz(t, targetVer, []byte("bad-v"+targetVer))
		srv, downloads := f.makeReleaseServer(t, targetVer, archive, archive)

		// Pre-seed rolled-back journal with targetVer in bad_versions.
		journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
		prevPath := f.exePath + ".prev.0123456789abcdef"
		if err := os.WriteFile(prevPath, f.origBytes, 0o700); err != nil {
			t.Fatal(err)
		}
		origSHA, err := updatejournal.HashFileNoFollow(f.exePath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindCLI,
			InstallDir:    f.installDir,
			TargetVersion: targetVer,
			PrevVersion:   "0.59.160",
			Files: []updatejournal.FileEntry{{
				RelPath:      filepath.Base(f.exePath),
				PrevRelPath:  filepath.Base(prevPath),
				PrevSHA256:   origSHA,
				TargetSHA256: origSHA,
			}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := updatejournal.ExecuteRollback(journalPath, "crash_loop"); err != nil {
			t.Fatal(err)
		}

		_, err = Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    journalPath,
			Automatic:      true,
			SelfCheck:      func(context.Context, string) error { return nil },
		})
		if !errors.Is(err, updatejournal.ErrBadVersion) {
			t.Fatalf("expected ErrBadVersion, got %v", err)
		}
		if downloads.Load() != 0 {
			t.Fatalf("automatic bad_version must refuse BEFORE downloading archive, got %d downloads", downloads.Load())
		}
	})

	t.Run("allow_downgrade_still_enforces_sha256_verification", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)

		signedArchive := buildValidReleaseTarGz(t, "0.59.159", []byte("signed-older-exe"))
		tamperedArchive := append([]byte(nil), signedArchive...)
		tamperedArchive[len(tamperedArchive)-1] ^= 0xff // exact same byte length, mismatched SHA-256
		srv, _ := f.makeReleaseServer(t, "0.59.159", signedArchive, tamperedArchive)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			TargetVersion:  "0.59.159",
			AllowDowngrade: true,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      func(context.Context, string) error { return nil },
		})
		if !errors.Is(err, release.ErrArtifactMismatch) {
			t.Fatalf("downgrade with tampered archive must fail with ErrArtifactMismatch, got %v", err)
		}
		if got, _ := os.ReadFile(f.exePath); !bytes.Equal(got, f.origBytes) {
			t.Fatalf("tampered downgrade must leave live binary unchanged")
		}
	})
}

func TestUpdateRunOffModeClearsStalePendingJournalAndNoOpWhenAbsent(t *testing.T) {
	t.Run("clears_stale_pending_verify_when_rollback_disabled", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)

		journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
		prevPath := f.exePath + ".prev.0123456789abcdef"
		if err := os.WriteFile(prevPath, f.origBytes, 0o700); err != nil {
			t.Fatal(err)
		}
		origSHA, err := updatejournal.HashFileNoFollow(f.exePath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindCLI,
			InstallDir:    f.installDir,
			TargetVersion: "0.59.161",
			PrevVersion:   "0.59.160",
			Files: []updatejournal.FileEntry{{
				RelPath:      filepath.Base(f.exePath),
				PrevRelPath:  filepath.Base(prevPath),
				PrevSHA256:   origSHA,
				TargetSHA256: origSHA,
			}},
		}); err != nil {
			t.Fatal(err)
		}

		// Rollback journal is OFF; updating to 0.59.162 must clear stale pending_verify back to idle.
		t.Setenv(RollbackJournalEnv, "")
		v3Bytes := []byte("cli-v3-good-bytes")
		archive := buildValidReleaseTarGz(t, "0.59.162", v3Bytes)
		srv, _ := f.makeReleaseServer(t, "0.59.162", archive, archive)

		if _, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.161",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    journalPath,
			SelfCheck:      func(context.Context, string) error { return nil },
		}); err != nil {
			t.Fatalf("off-mode update.Run: %v", err)
		}

		jAfter, shouldRollback, err := updatejournal.RecordBootAttempt(journalPath, true)
		if err != nil {
			t.Fatalf("RecordBootAttempt: %v", err)
		}
		if shouldRollback || jAfter.State != updatejournal.StateIdle {
			t.Fatalf("expected StateIdle after off-mode update.Run, got state=%q shouldRollback=%v", jAfter.State, shouldRollback)
		}
		if got, _ := os.ReadFile(f.exePath); !bytes.Equal(got, v3Bytes) {
			t.Fatalf("updated CLI binary mismatch")
		}
	})

	t.Run("creates_no_journal_or_lock_when_absent", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		t.Setenv(RollbackJournalEnv, "")

		journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
		v3Bytes := []byte("cli-v3-no-journal")
		archive := buildValidReleaseTarGz(t, "0.59.162", v3Bytes)
		srv, _ := f.makeReleaseServer(t, "0.59.162", archive, archive)

		if _, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    journalPath,
			SelfCheck:      func(context.Context, string) error { return nil },
		}); err != nil {
			t.Fatalf("off-mode update.Run: %v", err)
		}
		for _, p := range []string{journalPath, updatejournal.V2Path(journalPath), updatejournal.LockPath(journalPath)} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("off-mode update.Run must not create %s (err=%v)", p, err)
			}
		}
	})

	t.Run("does_not_clear_desktop_rolling_back_journal_with_unreplaced_mesh_binary", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		t.Setenv(RollbackJournalEnv, "")

		journalPath := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
		installDir := filepath.Dir(f.exePath)
		if err := os.MkdirAll(filepath.Dir(journalPath), 0o700); err != nil {
			t.Fatal(err)
		}
		// Seed a desktop rolling_back journal naming both CLI exe and a4sx-mesh.exe.
		jSeed, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindDesktopFiles,
			InstallDir:    installDir,
			TargetVersion: "0.2.0",
			PrevVersion:   "0.1.9",
			Files: []updatejournal.FileEntry{
				{RelPath: filepath.Base(f.exePath), PrevRelPath: filepath.Base(f.exePath) + ".prev.0123456789abcdef", PrevSHA256: strings.Repeat("a", 64), TargetSHA256: strings.Repeat("b", 64)},
				{RelPath: "a4sx-mesh.exe", PrevRelPath: "a4sx-mesh.exe.prev.0123456789abcdef", PrevSHA256: strings.Repeat("c", 64), TargetSHA256: strings.Repeat("d", 64)},
			},
			MaxAttempts:  3,
			VerifyWindow: 90 * time.Second,
		})
		if err != nil {
			t.Fatalf("BeginPendingSet: %v", err)
		}
		jSeed.State = updatejournal.StateRollingBack
		raw, err := json.MarshalIndent(jSeed, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(updatejournal.V2Path(journalPath), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		v3Bytes := []byte("cli-v3-binary-payload")
		archive := buildValidReleaseTarGz(t, "0.59.162", v3Bytes)
		srv, _ := f.makeReleaseServer(t, "0.59.162", archive, archive)
		if _, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    journalPath,
			SelfCheck:      func(context.Context, string) error { return nil },
		}); err != nil {
			t.Fatalf("off-mode update.Run: %v", err)
		}

		got, err := updatejournal.Load(journalPath)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if got.State != updatejournal.StateRollingBack {
			t.Fatalf("CLI-only off-mode update must not clear desktop rolling_back journal; got state=%q", got.State)
		}
	})
}
