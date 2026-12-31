package update

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// DefaultSelfCheckTimeout bounds the post-replace __version-plain self-check.
	DefaultSelfCheckTimeout = 15 * time.Second

	// SelfCheckArg is the hidden side-effect-free subcommand run to verify a replaced binary.
	SelfCheckArg = "__version-plain"

	// GoImplMarker must appear in the self-check output so a Go build never silently
	// updates into a PyInstaller-frozen Python CLI.
	GoImplMarker = "impl:go"

	prevSuffix   = ".prev"
	failedSuffix = ".failed"
)

// SelfCheckFunc verifies a newly replaced executable before finalizing the update.
type SelfCheckFunc func(ctx context.Context, exePath string) error

// RollbackError reports a failed self-check after restoring the previous executable.
type RollbackError struct {
	Cause      error
	PrevPath   string
	FailedPath string
	RestoreErr error
}

func (e *RollbackError) Error() string {
	if e.RestoreErr != nil {
		return fmt.Sprintf("%s: %v (prev=%s failed=%s restore_err=%v)",
			ErrSelfCheckFailed, e.Cause, e.PrevPath, e.FailedPath, e.RestoreErr)
	}
	return fmt.Sprintf("%s: %v (restored=%s failed=%s)",
		ErrSelfCheckFailed, e.Cause, e.PrevPath, e.FailedPath)
}

func (e *RollbackError) Unwrap() error {
	return e.Cause
}

func (e *RollbackError) Is(target error) bool {
	return target == ErrSelfCheckFailed
}

// DefaultSelfCheck runs `<exePath> __version-plain` in a stripped environment with a bounded timeout.
func DefaultSelfCheck(ctx context.Context, exePath string) error {
	return DefaultSelfCheckVersion(ctx, exePath, "")
}

// DefaultSelfCheckVersion runs `<exePath> __version-plain` in a stripped environment with a
// bounded timeout. It ALWAYS requires the Go implementation marker ("impl:go") so a Go build
// never silently swaps into a PyInstaller-frozen Python CLI; when expectedVersion is non-empty,
// the version token must also match expectedVersion.
func DefaultSelfCheckVersion(ctx context.Context, exePath, expectedVersion string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSelfCheckTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, exePath, SelfCheckArg)
	hideConsoleWindow(cmd)
	cmd.Env = cleanEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %v", ErrSelfCheckFailed, err)
	}
	fields := strings.Fields(stdout.String())
	if len(fields) < 2 {
		return fmt.Errorf("%w: missing %s marker in %q", ErrSelfCheckFailed, GoImplMarker, strings.TrimSpace(stdout.String()))
	}
	gotVer := fields[0]
	hasGoMarker := false
	for _, f := range fields[1:] {
		if f == GoImplMarker {
			hasGoMarker = true
			break
		}
	}
	if !hasGoMarker {
		return fmt.Errorf("%w: missing %s marker in %q", ErrSelfCheckFailed, GoImplMarker, strings.TrimSpace(stdout.String()))
	}
	if expectedVersion != "" && gotVer != expectedVersion {
		return fmt.Errorf("%w: version output %q != %q", ErrSelfCheckFailed, gotVer, expectedVersion)
	}
	return nil
}

// CleanupPrevExe removes stale <exePath>.prev, <exePath>.prev-*, and <exePath>.prev.<16-hex>
// files left by previous updates. Deletion is gated fail-closed on updatejournal.CanCleanupPrev:
// while a rollback journal is pending_verify, rolling_back, or unreadable, backups stay untouched.
func CleanupPrevExe(exePath string) error {
	return CleanupPrevExeWithJournal(exePath, ResolveCLIJournalPath())
}

// CleanupPrevExeWithJournal removes stale backup files for exePath using journalPath
// for the fail-closed updatejournal.CanCleanupPrev gate.
func CleanupPrevExeWithJournal(exePath, journalPath string) error {
	if exePath == "" {
		return nil
	}
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	prefix := base + prevSuffix
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	candidates := make([]string, 0)
	for _, ent := range entries {
		name := ent.Name()
		isHexPrev := strings.HasPrefix(name, prefix+".") && cliPrevHexSuffixRE.MatchString(name)
		if name != prefix && !strings.HasPrefix(name, prefix+"-") && !isHexPrev {
			continue
		}
		candidates = append(candidates, filepath.Join(dir, name))
	}
	if len(candidates) == 0 {
		return nil
	}
	canClean, jErr := updatejournal.CanCleanupPrev(resolveEffectiveCLIJournalPath(journalPath))
	if jErr != nil {
		return jErr
	}
	if !canClean {
		return nil
	}
	var firstErr error
	for _, full := range candidates {
		fi, statErr := os.Lstat(full)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			if firstErr == nil {
				firstErr = statErr
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(full) {
			continue
		}
		err := os.Remove(full)
		if err != nil && !os.IsNotExist(err) && !isInUseErr(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// moveFailedAside moves a failed live executable aside to <exe>.failed (or a unique
// <exe>.failed-<8-hex> when an older .failed is still mapped/locked on Windows).
func moveFailedAside(exePath string) (string, error) {
	base := exePath + failedSuffix
	candidates := make([]string, 0, 17)
	candidates = append(candidates, base)
	var buf [4]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err == nil {
			candidates = append(candidates, base+"-"+hex.EncodeToString(buf[:]))
		}
	}
	var lastErr error
	for _, cand := range candidates {
		if remErr := os.Remove(cand); remErr != nil && !os.IsNotExist(remErr) {
			lastErr = remErr
			if isInUseErr(remErr) {
				continue
			}
		}
		if err := os.Rename(exePath, cand); err == nil {
			return cand, nil
		} else {
			lastErr = err
			if !isInUseErr(err) {
				return base, err
			}
		}
	}
	return base, lastErr
}

// ReplaceAndVerify swaps stagedPath into exePath (single atomic rename on Unix;
// rename-aside plus rename-in on Windows), runs selfCheck with a clean environment
// and timeout, and rolls back on failure. Returns the backup path used (.prev or .prev-<n>).
func ReplaceAndVerify(exePath, stagedPath string, selfCheck SelfCheckFunc, timeout time.Duration) (string, error) {
	return replaceAndVerifyWithPrev(exePath, stagedPath, "", "", selfCheck, timeout)
}

func replaceAndVerifyWithPrev(
	exePath, stagedPath, fixedPrevPath, journalPath string,
	selfCheck SelfCheckFunc,
	timeout time.Duration,
) (string, error) {
	if exePath == "" || stagedPath == "" {
		return "", ErrUnsafePath
	}
	if selfCheck == nil {
		selfCheck = DefaultSelfCheck
	}
	if timeout <= 0 {
		timeout = DefaultSelfCheckTimeout
	}

	if fixedPrevPath == "" {
		// Best-effort cleanup of stale .prev / .prev-* files; gated fail-closed on journal state.
		_ = CleanupPrevExeWithJournal(exePath, journalPath)
	}

	if err := prepareExecutable(stagedPath); err != nil {
		return "", err
	}

	var prevPath string
	var err error
	if fixedPrevPath != "" {
		if err = swapExecutableToPrev(exePath, stagedPath, fixedPrevPath); err != nil {
			return "", err
		}
		prevPath = fixedPrevPath
	} else {
		// Platform-specific swap: Unix does hardlink backup + single atomic rename;
		// Windows does rename-aside (to .prev or unique .prev-<n> if locked) plus rename-in.
		prevPath, err = swapExecutables(exePath, stagedPath)
		if err != nil {
			return "", err
		}
	}

	// Run bounded clean-env self-check on the new exe.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if checkErr := selfCheck(ctx, exePath); checkErr != nil {
		failedPath, _ := moveFailedAside(exePath)
		restoreErr := os.Rename(prevPath, exePath)
		return "", &RollbackError{
			Cause:      checkErr,
			PrevPath:   prevPath,
			FailedPath: failedPath,
			RestoreErr: restoreErr,
		}
	}

	return prevPath, nil
}

// IsRollbackError reports whether err is a *RollbackError.
func IsRollbackError(err error) (*RollbackError, bool) {
	var re *RollbackError
	if errors.As(err, &re) {
		return re, true
	}
	return nil, false
}
