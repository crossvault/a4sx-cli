package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// WatchdogSHA256Arg is the hidden side-effect-free subcommand run on the
// verified staged a4sx executable to read its build-time pinned watchdog SHA-256.
const WatchdogSHA256Arg = "__watchdog-sha256"

// WatchdogSHA256QueryFunc queries a verified staged a4sx executable for its
// build-time embedded watchdog SHA-256 hex digest.
type WatchdogSHA256QueryFunc func(ctx context.Context, exePath string) (string, error)

// DefaultQueryWatchdogSHA256 runs `<exePath> __watchdog-sha256` in a stripped
// environment with a bounded timeout and returns the 64-char hex SHA-256 digest.
func DefaultQueryWatchdogSHA256(ctx context.Context, exePath string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSelfCheckTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, exePath, WatchdogSHA256Arg)
	hideConsoleWindow(cmd)
	cmd.Env = cleanEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("watchdog_sha256_query: %w", err)
	}
	got := strings.ToLower(strings.TrimSpace(stdout.String()))
	if len(got) != sha256.Size*2 {
		return "", fmt.Errorf("watchdog_sha256_unset")
	}
	if _, err := hex.DecodeString(got); err != nil {
		return "", fmt.Errorf("watchdog_sha256_unset")
	}
	return got, nil
}

func watchdogNameForExe(exeName string) string {
	if strings.HasSuffix(strings.ToLower(exeName), ".exe") {
		return "a4sx-watchdog.exe"
	}
	return "a4sx-watchdog"
}

// verifyFileSHA256 cryptographically verifies that path is a regular non-reparse
// file within size bounds whose SHA-256 digest matches expectedSHA256 in constant
// time over a single pf.OpenNoFollow handle. Fails closed when expectedSHA256 is
// unset, malformed, or mismatched.
func verifyFileSHA256(path, expectedSHA256 string) error {
	wantHex := strings.TrimSpace(expectedSHA256)
	if len(wantHex) != sha256.Size*2 {
		return fmt.Errorf("watchdog_sha256_unset")
	}
	wantSum, err := hex.DecodeString(strings.ToLower(wantHex))
	if err != nil || len(wantSum) != sha256.Size {
		return fmt.Errorf("watchdog_sha256_unset")
	}

	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("watchdog_open: %w", err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("watchdog_stat: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("watchdog_not_regular")
	}
	if fi.Size() <= 0 || fi.Size() > release.MaxArtifactBytes {
		return fmt.Errorf("watchdog_size")
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, release.MaxArtifactBytes+1))
	if err != nil {
		return fmt.Errorf("watchdog_read: %w", err)
	}
	if n <= 0 || n > release.MaxArtifactBytes {
		return fmt.Errorf("watchdog_size")
	}

	gotSum := h.Sum(nil)
	if subtle.ConstantTimeCompare(gotSum, wantSum) != 1 {
		return fmt.Errorf("watchdog_sha256_mismatch")
	}
	return nil
}

// restoreSwappedWatchdog rolls back a swapped liveWatchdog after a failed main
// executable swap/self-check. When prevWatchdog exists, liveWatchdog is renamed
// aside to liveWatchdog+".failed" first (since os.Remove fails on mapped Windows
// executables) before restoring prevWatchdog into liveWatchdog.
func restoreSwappedWatchdog(liveWatchdog, prevWatchdog string) {
	if prevWatchdog != "" {
		if _, err := moveFailedAside(liveWatchdog); err != nil {
			_ = os.Remove(liveWatchdog)
		}
		_ = os.Rename(prevWatchdog, liveWatchdog)
		return
	}
	if err := os.Remove(liveWatchdog); err != nil {
		_, _ = moveFailedAside(liveWatchdog)
	}
}
