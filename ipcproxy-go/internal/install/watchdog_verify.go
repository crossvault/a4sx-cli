package install

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// expectedWatchdogSHA256 is embedded at build time via
// -ldflags "-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install.expectedWatchdogSHA256=<64-hex>"
// after building a4sx-watchdog.exe first. Never exported in production builds;
// when unset or invalid, VerifyWatchdogStamp fails closed.
var expectedWatchdogSHA256 string

// ExpectedWatchdogSHA256 returns the read-only build-time embedded watchdog
// SHA-256 hex digest (empty when unset).
func ExpectedWatchdogSHA256() string {
	return strings.TrimSpace(expectedWatchdogSHA256)
}

// VerifyWatchdogStamp cryptographically verifies that the binary at path is a
// regular non-reparse file within size bounds whose SHA-256 digest matches the
// build-time embedded expectedWatchdogSHA256 in constant time over a single
// pf.OpenNoFollow handle. Fails closed when expectedWatchdogSHA256 is unset,
// malformed, or mismatched.
func VerifyWatchdogStamp(path string) error {
	return verifyWatchdogDigest(path, expectedWatchdogSHA256)
}

// verifyWatchdogTaskBinary verifies the watchdog at path against pinnedSHA256 when the caller already holds a
// verified digest (an install from the desktop app, whose own build carries no expectedWatchdogSHA256), otherwise
// against the build-time stamp. A pinned value that isn't a valid digest is refused, never ignored.
func verifyWatchdogTaskBinary(path, pinnedSHA256 string) error {
	if strings.TrimSpace(pinnedSHA256) != "" {
		return verifyWatchdogDigest(path, pinnedSHA256)
	}
	return VerifyWatchdogStamp(path)
}

func verifyWatchdogDigest(path, expectedHex string) error {
	wantHex := strings.TrimSpace(expectedHex)
	if len(wantHex) != sha256.Size*2 {
		return fmt.Errorf("%w: watchdog_sha256_unset", ErrUnsafeTask)
	}
	wantSum, err := hex.DecodeString(strings.ToLower(wantHex))
	if err != nil || len(wantSum) != sha256.Size {
		return fmt.Errorf("%w: watchdog_sha256_unset", ErrUnsafeTask)
	}

	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("%w: watchdog_open", ErrUnsafeTask)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: watchdog_stat", ErrUnsafeTask)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: watchdog_not_regular", ErrUnsafeTask)
	}
	if fi.Size() <= 0 || fi.Size() > release.MaxArtifactBytes {
		return fmt.Errorf("%w: watchdog_size", ErrUnsafeTask)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, release.MaxArtifactBytes+1))
	if err != nil {
		return fmt.Errorf("%w: watchdog_read", ErrUnsafeTask)
	}
	if n <= 0 || n > release.MaxArtifactBytes {
		return fmt.Errorf("%w: watchdog_size", ErrUnsafeTask)
	}

	gotSum := h.Sum(nil)
	if subtle.ConstantTimeCompare(gotSum, wantSum) != 1 {
		return fmt.Errorf("%w: watchdog_sha256_mismatch", ErrUnsafeTask)
	}
	return nil
}
