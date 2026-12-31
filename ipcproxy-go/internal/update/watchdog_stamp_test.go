package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func sha256HexForTest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestVerifyFileSHA256(t *testing.T) {
	tmp := t.TempDir()
	good := filepath.Join(tmp, "a4sx-watchdog.exe")
	payload := make([]byte, 64*1024-5)
	payload = append(payload, []byte("a4sx-watchdog-payload")...)
	if err := os.WriteFile(good, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256HexForTest(payload)

	if err := verifyFileSHA256(good, wantSHA); err != nil {
		t.Fatalf("expected valid SHA-256, got %v", err)
	}
	if err := verifyFileSHA256(good, strings.ToUpper(wantSHA)); err != nil {
		t.Fatalf("expected uppercase hex SHA-256 to verify, got %v", err)
	}
	if err := verifyFileSHA256(good, strings.Repeat("a", 64)); err == nil {
		t.Fatal("expected error for mismatched SHA-256")
	}
	if err := verifyFileSHA256(good, ""); err == nil {
		t.Fatal("expected fail-closed error for empty expectedSHA256")
	}
	if err := verifyFileSHA256(good, "not-hex"); err == nil {
		t.Fatal("expected fail-closed error for malformed expectedSHA256")
	}

	if got := watchdogNameForExe("a4sx.exe"); got != "a4sx-watchdog.exe" {
		t.Fatalf("watchdogNameForExe(a4sx.exe) = %q, want a4sx-watchdog.exe", got)
	}
	if got := watchdogNameForExe("a4sx"); got != "a4sx-watchdog" {
		t.Fatalf("watchdogNameForExe(a4sx) = %q, want a4sx-watchdog", got)
	}
}

func TestStagedWatchdogSwapAndRollbackRenamesAsideFailed(t *testing.T) {
	// Direct helper test: swapExecutables + restoreSwappedWatchdog renames
	// liveWatchdog aside to liveWatchdog+".failed" before restoring prevWatchdog.
	tmp := t.TempDir()
	liveWD := filepath.Join(tmp, "a4sx-watchdog")
	stagedWD := filepath.Join(tmp, "a4sx-watchdog.staged")
	oldBytes := []byte("old-watchdog-binary-v1")
	newBytes := []byte("new-watchdog-binary-v2")
	if err := os.WriteFile(liveWD, oldBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedWD, newBytes, 0o700); err != nil {
		t.Fatal(err)
	}
	prevWD, err := swapExecutables(liveWD, stagedWD)
	if err != nil {
		t.Fatalf("swapExecutables: %v", err)
	}
	gotSwapped, err := os.ReadFile(liveWD)
	if err != nil || !bytes.Equal(gotSwapped, newBytes) {
		t.Fatalf("after swap liveWD=%q err=%v, want %q", gotSwapped, err, newBytes)
	}

	restoreSwappedWatchdog(liveWD, prevWD)

	gotRestored, err := os.ReadFile(liveWD)
	if err != nil || !bytes.Equal(gotRestored, oldBytes) {
		t.Fatalf("after rollback liveWD=%q err=%v, want %q", gotRestored, err, oldBytes)
	}
	gotFailed, err := os.ReadFile(liveWD + failedSuffix)
	if err != nil || !bytes.Equal(gotFailed, newBytes) {
		t.Fatalf("expected failed watchdog renamed aside to %s with %q; got %q err=%v",
			liveWD+failedSuffix, newBytes, gotFailed, err)
	}

	// End-to-end Run() tests with standard binaries.json (no watchdog_sha256 field):
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	liveWatchdogPath := filepath.Join(f.installDir, watchdogNameForExe(filepath.Base(f.exePath)))
	if err := os.WriteFile(liveWatchdogPath, oldBytes, 0o700); err != nil {
		t.Fatal(err)
	}

	const newVer = "0.59.200"
	newExeBytes := []byte("new-a4sx-binary-" + newVer)
	archiveWithWD := buildTarGz(t, []tarEntry{
		{name: "a4sx", mode: 0o755, body: newExeBytes},
		{name: "a4sx-watchdog", mode: 0o755, body: newBytes},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: "_a4sx-" + newVer + "-deadbeef", typeflag: 0x35, mode: 0o755},
		{name: "_a4sx-" + newVer + "-deadbeef/data.txt", mode: 0o644, body: []byte("ok")},
	})
	goodWDSHA := sha256HexForTest(newBytes)
	srvWithWD, _ := f.makeReleaseServer(t, newVer, archiveWithWD, archiveWithWD)

	// 1. Tampered watchdog in a correctly signed archive (SHA mismatches verified
	//    new a4sx binary's embedded SHA) -> fails, installs nothing, keeps old pair intact.
	_, err = Run(context.Background(), Options{
		BaseURL:        srvWithWD.URL,
		CurrentVersion: "0.59.160",
		TargetVersion:  newVer,
		ExePath:        f.exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srvWithWD.Client(),
		SelfCheck:      func(context.Context, string) error { return nil },
		QueryWatchdogSHA256: func(context.Context, string) (string, error) {
			return strings.Repeat("f", 64), nil
		},
	})
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed on tampered watchdog SHA mismatch, got %v", err)
	}
	if curExe, rerr := os.ReadFile(f.exePath); rerr != nil || !bytes.Equal(curExe, f.origBytes) {
		t.Fatalf("a4sx binary modified on watchdog SHA mismatch: got %q err=%v", curExe, rerr)
	}
	if curWD, rerr := os.ReadFile(liveWatchdogPath); rerr != nil || !bytes.Equal(curWD, oldBytes) {
		t.Fatalf("liveWatchdog modified on watchdog SHA mismatch: got %q err=%v", curWD, rerr)
	}

	// 2. Matching embedded SHA, staged selfCheck passes, live selfCheck fails ->
	//    rolls back BOTH a4sx and a4sx-watchdog, renaming failed watchdog aside to .failed.
	checks := 0
	_, err = Run(context.Background(), Options{
		BaseURL:        srvWithWD.URL,
		CurrentVersion: "0.59.160",
		TargetVersion:  newVer,
		ExePath:        f.exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srvWithWD.Client(),
		SelfCheck: func(_ context.Context, _ string) error {
			checks++
			if checks == 1 {
				return nil // staged pre-swap check passes
			}
			return errors.New("simulated live self-check failure")
		},
		QueryWatchdogSHA256: func(context.Context, string) (string, error) {
			return goodWDSHA, nil
		},
	})
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed on live selfCheck rollback, got %v", err)
	}
	if curExe, rerr := os.ReadFile(f.exePath); rerr != nil || !bytes.Equal(curExe, f.origBytes) {
		t.Fatalf("a4sx binary not restored after rollback: got %q err=%v", curExe, rerr)
	}
	if curWD, rerr := os.ReadFile(liveWatchdogPath); rerr != nil || !bytes.Equal(curWD, oldBytes) {
		t.Fatalf("liveWatchdog not restored after rollback: got %q err=%v", curWD, rerr)
	}
	if failed, rerr := os.ReadFile(liveWatchdogPath + failedSuffix); rerr != nil || !bytes.Equal(failed, newBytes) {
		t.Fatalf("failed watchdog not renamed aside to .failed: got %q err=%v", failed, rerr)
	}

	// 3. Archive WITH a4sx-watchdog and NO watchdog_sha256 field in binaries.json,
	//    matching new a4sx binary's embedded SHA -> succeeds & swaps cleanly.
	_, err = Run(context.Background(), Options{
		BaseURL:        srvWithWD.URL,
		CurrentVersion: "0.59.160",
		TargetVersion:  newVer,
		ExePath:        f.exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srvWithWD.Client(),
		SelfCheck:      func(context.Context, string) error { return nil },
		QueryWatchdogSHA256: func(context.Context, string) (string, error) {
			return goodWDSHA, nil
		},
	})
	if err != nil {
		t.Fatalf("expected successful Run with matching embedded watchdog SHA, got %v", err)
	}
	if curExe, rerr := os.ReadFile(f.exePath); rerr != nil || !bytes.Equal(curExe, newExeBytes) {
		t.Fatalf("a4sx binary not updated after successful Run: got %q err=%v", curExe, rerr)
	}
	if curWD, rerr := os.ReadFile(liveWatchdogPath); rerr != nil || !bytes.Equal(curWD, newBytes) {
		t.Fatalf("liveWatchdog not updated after successful Run: got %q err=%v", curWD, rerr)
	}
}

func TestUpdateSucceedsWhenInstalledWatchdogExistsAndArchiveOmitsWatchdog(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	liveWatchdogPath := filepath.Join(f.installDir, watchdogNameForExe(filepath.Base(f.exePath)))
	existingWD := []byte("already-installed-watchdog")
	if err := os.WriteFile(liveWatchdogPath, existingWD, 0o700); err != nil {
		t.Fatal(err)
	}

	const newVer = "0.59.201"
	newExeBytes := []byte("new-a4sx-without-watchdog-" + newVer)
	archiveWithoutWD := buildTarGz(t, []tarEntry{
		{name: "a4sx", mode: 0o755, body: newExeBytes},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: "_a4sx-" + newVer + "-cafebabe", typeflag: 0x35, mode: 0o755},
		{name: "_a4sx-" + newVer + "-cafebabe/data.txt", mode: 0o644, body: []byte("ok")},
	})
	srv, _ := f.makeReleaseServer(t, newVer, archiveWithoutWD, archiveWithoutWD)

	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		CurrentVersion: "0.59.160",
		TargetVersion:  newVer,
		ExePath:        f.exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck:      func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("expected update to succeed cleanly when archive omits watchdog, got %v", err)
	}
	if curExe, rerr := os.ReadFile(f.exePath); rerr != nil || !bytes.Equal(curExe, newExeBytes) {
		t.Fatalf("a4sx binary not updated: got %q err=%v", curExe, rerr)
	}
}
