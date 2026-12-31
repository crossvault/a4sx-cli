package update

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func writeRunnableFakeA4sx(t *testing.T, path, version string) []byte {
	t.Helper()
	script := []byte("#!/bin/sh\necho \"" + version + " " + GoImplMarker + "\"\n")
	if err := os.WriteFile(path, script, 0o755); err != nil {
		t.Fatalf("write runnable fake a4sx: %v", err)
	}
	return script
}

func assertExecutableIntactAndRunnable(t *testing.T, exePath string, wantBytes []byte, wantVersion string) {
	t.Helper()
	gotBytes, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("existing a4sx binary missing or unreadable after failed update: %v", err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("existing a4sx binary was corrupted/modified after failed update: got %q, want %q", gotBytes, wantBytes)
	}
	fi, err := os.Stat(exePath)
	if err != nil {
		t.Fatalf("stat %s: %v", exePath, err)
	}
	if fi.Mode()&0o111 == 0 {
		t.Fatalf("existing a4sx binary lost executable mode: %v", fi.Mode())
	}
	cmd := exec.Command(exePath, SelfCheckArg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("existing a4sx binary no longer runnable after failed update: %v (out=%q)", err, string(out))
	}
	wantLine := wantVersion + " " + GoImplMarker
	if strings.TrimSpace(string(out)) != wantLine {
		t.Fatalf("existing a4sx binary output = %q, want %q", strings.TrimSpace(string(out)), wantLine)
	}
}

// TestUpdateAtomicFaultInjection verifies Goal 1 install/update atomicity:
// simulated mid-update failures (corrupt/failing new binary, truncated download / network cut,
// read-only target directory / full-disk staging refusal, and bad-version rollback) NEVER leave
// a half-written or deleted a4sx binary behind — the existing installed binary remains intact
// and runnable in every failure mode.
func TestUpdateAtomicFaultInjection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable script & chmod fault-injection test runs on Unix")
	}

	const origVer = "0.59.160"
	const nextVer = "0.59.161"

	t.Run("mid_update_selfcheck_failure_rolls_back_to_runnable_original", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		origBytes := writeRunnableFakeA4sx(t, f.exePath, origVer)

		// New binary exits non-zero during self-check (simulates corrupt/broken new release).
		brokenNew := []byte("#!/bin/sh\nexit 42\n")
		archive := buildValidReleaseTarGz(t, nextVer, brokenNew)
		srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: origVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      DefaultSelfCheck,
		})
		if err == nil || !errors.Is(err, ErrSelfCheckFailed) {
			t.Fatalf("expected ErrSelfCheckFailed rollback error, got %v", err)
		}
		assertExecutableIntactAndRunnable(t, f.exePath, origBytes, origVer)
	})

	t.Run("truncated_archive_mid_download_leaves_original_intact_and_runnable", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		origBytes := writeRunnableFakeA4sx(t, f.exePath, origVer)

		goodNew := []byte("#!/bin/sh\necho \"" + nextVer + " " + GoImplMarker + "\"\n")
		signedArchive := buildValidReleaseTarGz(t, nextVer, goodNew)
		// Truncate the served archive mid-stream to simulate a network cut / partial download.
		truncated := signedArchive[:len(signedArchive)/2]
		srv, _ := f.makeReleaseServer(t, nextVer, signedArchive, truncated)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: origVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      DefaultSelfCheck,
		})
		if err == nil {
			t.Fatal("expected error for truncated archive mid-download, got nil")
		}
		assertExecutableIntactAndRunnable(t, f.exePath, origBytes, origVer)
	})

	t.Run("readonly_target_dir_or_full_disk_leaves_original_intact_and_runnable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root bypasses read-only directory permissions")
		}
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		origBytes := writeRunnableFakeA4sx(t, f.exePath, origVer)

		goodNew := []byte("#!/bin/sh\necho \"" + nextVer + " " + GoImplMarker + "\"\n")
		archive := buildValidReleaseTarGz(t, nextVer, goodNew)
		srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

		// Stage a separate candidate binary outside the read-only dir to also test ReplaceAndVerify directly.
		staged := filepath.Join(t.TempDir(), "a4sx.staged")
		if err := os.WriteFile(staged, goodNew, 0o755); err != nil {
			t.Fatal(err)
		}

		// Lock down the install directory as read-only (simulating full-disk / EROFS / EACCES during update).
		if err := os.Chmod(f.installDir, 0o500); err != nil {
			t.Fatalf("chmod installDir read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(f.installDir, 0o700) })

		// 1) Direct ReplaceAndVerify fails cleanly on read-only installDir without deleting or half-writing f.exePath.
		if _, err := ReplaceAndVerify(f.exePath, staged, DefaultSelfCheck, 5*time.Second); err == nil {
			t.Fatal("expected ReplaceAndVerify to fail on read-only target dir, got nil")
		}
		assertExecutableIntactAndRunnable(t, f.exePath, origBytes, origVer)

		// 2) Restore dir perms and simulate a mid-swap failure during full update.Run by placing a
		//    non-empty directory at f.exePath.prev so backup/swap cannot complete.
		if err := os.Chmod(f.installDir, 0o700); err != nil {
			t.Fatalf("restore installDir: %v", err)
		}
		prevObstacle := f.exePath + prevSuffix
		if err := os.MkdirAll(filepath.Join(prevObstacle, "nested"), 0o700); err != nil {
			t.Fatalf("mkdir prev obstacle: %v", err)
		}
		if _, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: origVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      DefaultSelfCheck,
		}); err == nil {
			t.Fatal("expected update.Run to fail when swap backup cannot be created, got nil")
		}
		assertExecutableIntactAndRunnable(t, f.exePath, origBytes, origVer)
	})

	t.Run("mid_update_wrong_version_binary_rolls_back_atomically", func(t *testing.T) {
		t.Setenv(RollbackJournalEnv, "1")
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		origBytes := writeRunnableFakeA4sx(t, f.exePath, origVer)

		// New binary reports a mismatched version (or lacks GoImplMarker) -> DefaultSelfCheckVersion fails.
		badVerNew := []byte("#!/bin/sh\necho \"0.0.1-broken\"\n")
		archive := buildValidReleaseTarGz(t, nextVer, badVerNew)
		srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)
		jp := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: origVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			JournalPath:    jp,
			SelfCheck:      DefaultSelfCheck,
		})
		if err == nil || !errors.Is(err, ErrSelfCheckFailed) {
			t.Fatalf("expected ErrSelfCheckFailed rollback error, got %v", err)
		}
		assertExecutableIntactAndRunnable(t, f.exePath, origBytes, origVer)
	})
}
