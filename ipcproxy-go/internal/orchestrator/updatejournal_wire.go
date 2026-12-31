package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// RollbackJournalEnv enables v2 post-update rollback journal integration
	// in the orchestrator and supervisor when set to "1". Off by default.
	RollbackJournalEnv = "A4SX_ROLLBACK_JOURNAL"

	// DefaultDesktopHealthyMarkerName is an optional local heartbeat file
	// written alongside update-state.json by a healthy desktop app boot.
	DefaultDesktopHealthyMarkerName = "desktop-healthy.json"

	localHealthProbeTimeout = 10 * time.Second
)

// RollbackJournalEnabled reports whether v2 rollback journal handling is enabled
// via A4SX_ROLLBACK_JOURNAL=1 and not opted out by ui-prefs.json back_to_last_good=false
// (read dynamically on every call; off by default).
func RollbackJournalEnabled() bool {
	return updatejournal.RollbackEnabledForJournal("")
}

// RollbackJournalEnabledForPath checks RollbackJournalEnabled using the state dir
// associated with journalPath when resolving ui-prefs.json.
func RollbackJournalEnabledForPath(journalPath string) bool {
	return updatejournal.RollbackEnabledForJournal(journalPath)
}

// LocalHealthStatus classifies a single 100%-local startup verification check
// for a pending update. Never depends on network or registry reachability.
type LocalHealthStatus int

const (
	// LocalHealthPending means verification is still in progress or the parent
	// context was canceled (clean close, sign-out, reboot). Never counts as a
	// failed boot attempt.
	LocalHealthPending LocalHealthStatus = iota

	// LocalHealthOK means the updated binary set passed local startup health.
	LocalHealthOK

	// LocalHealthFailed means the updated binary set failed local startup with
	// an error (non-zero crash exit, timeout, exec error, or mismatched files).
	LocalHealthFailed
)

// LocalHealthCheckFunc runs a 100%-local startup health check for a pending v2
// journal entry. Nil defaults to defaultLocalHealthCheck.
type LocalHealthCheckFunc func(ctx context.Context, j *updatejournal.JournalV2) LocalHealthStatus

type desktopHealthyMarker struct {
	V       int       `json:"v"`
	Version string    `json:"version"`
	SHA256  string    `json:"sha256"`
	At      time.Time `json:"at"`
}

func isActiveV2State(st updatejournal.State) bool {
	return st == updatejournal.StatePendingVerify || st == updatejournal.StateRollingBack
}

// loadExistingV2Journal loads update-state-v2.json if present alongside journalPath.
// Returns (nil, false, nil) when no v2 journal file exists on disk so legacy v1
// journals continue using the v1 path undisturbed.
func loadExistingV2Journal(store *updatejournal.Store, journalPath string) (*updatejournal.JournalV2, bool, error) {
	if journalPath == "" {
		return nil, false, nil
	}
	v2Path := updatejournal.V2Path(journalPath)
	if v2Path == "" || v2Path == journalPath {
		return nil, false, nil
	}
	if _, err := os.Lstat(v2Path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, err
	}
	if store == nil {
		store = &updatejournal.Store{}
	}
	j, err := store.Load(journalPath)
	if err != nil {
		return nil, true, err
	}
	return j, true, nil
}

// beforeRollbackHook lets a test close the journal between looking at it and going back.
var beforeRollbackHook func()

// tryExecuteV2Rollback acquires the non-blocking <installDir>/update.lock BEFORE
// invoking updatejournal.ExecuteRollback (preserving lock order: update.lock ->
// update-state.lock). If another updater holds update.lock, returns deferred=true
// with nil error so rollback retries on the next tick/run.
func tryExecuteV2Rollback(
	store *updatejournal.Store,
	journalPath, fallbackInstallDir, reason string,
) (j *updatejournal.JournalV2, rolledBack bool, deferred bool, err error) {
	if store == nil {
		store = &updatejournal.Store{}
	}
	cur, err := store.Load(journalPath)
	if err != nil {
		return nil, false, false, err
	}
	if !isActiveV2State(cur.State) {
		return cur, false, false, nil
	}
	lockDir := cur.InstallDir
	if lockDir == "" {
		lockDir = fallbackInstallDir
	}
	if lockDir == "" {
		return cur, false, false, updatejournal.ErrUnsafeDir
	}
	// Without the old copies there is no way back, now or later: the journal is closed, and the watchdog goes on.
	closed := func() bool {
		ok, _ := store.CloseIfNoWayBack(journalPath)
		if ok {
			cur, err = store.Load(journalPath)
		}
		return ok
	}
	if updatejournal.FolderGone(lockDir) && closed() {
		return cur, false, false, err
	}
	lk, lockErr := update.AcquireLock(lockDir)
	if lockErr != nil {
		if errors.Is(lockErr, update.ErrUpdateLocked) {
			return cur, false, true, nil
		}
		return cur, false, false, lockErr
	}
	defer func() { _ = lk.Release() }()

	if closed() {
		return cur, false, false, err
	}
	if beforeRollbackHook != nil {
		beforeRollbackHook()
	}
	rb, err := store.ExecuteRollback(journalPath, reason)
	if errors.Is(err, updatejournal.ErrInvalidState) {
		// An install or an uninstall closed the journal in between.
		if now, lerr := store.Load(journalPath); lerr == nil && !isActiveV2State(now.State) {
			return now, false, false, nil
		}
	}
	if err != nil {
		return cur, false, false, err
	}
	return rb, true, false, nil
}

// cleanupV2Backups safely removes retained .prev.<16-hex> files or PrevBundle
// directories returned by updatejournal.ConfirmHealthy AFTER state="committed"
// has been durably persisted to both v2 and lockstep v1 journals.
func cleanupV2Backups(installDir string, kind updatejournal.Kind, paths []string) {
	if installDir == "" || len(paths) == 0 {
		return
	}
	canonDir, err := canonicalPrivateDir(installDir)
	if err != nil {
		return
	}
	canonDirFI, err := os.Stat(canonDir)
	if err != nil {
		return
	}
	for _, raw := range paths {
		if raw == "" || strings.ContainsRune(raw, 0) {
			continue
		}
		absP, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		parent := filepath.Dir(absP)
		canonParent, err := filepath.EvalSymlinks(parent)
		if err != nil {
			continue
		}
		canonParentFI, err := os.Stat(canonParent)
		if err != nil || !os.SameFile(canonDirFI, canonParentFI) {
			continue
		}
		base := filepath.Base(absP)
		if base == "" || base == "." || base == ".." {
			continue
		}
		target := filepath.Join(canonDir, base)
		fi, err := os.Lstat(target)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(target) {
			continue
		}
		if kind == updatejournal.KindDesktopBundle && fi.IsDir() {
			_ = os.RemoveAll(target)
		} else if fi.Mode().IsRegular() {
			_ = os.Remove(target)
		}
	}
}

func canonicalPrivateDir(dir string) (string, error) {
	if dir == "" || strings.ContainsRune(dir, 0) || !filepath.IsAbs(dir) {
		return "", ErrPathEscape
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", ErrPathEscape
	}
	fi, err := os.Lstat(absDir)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(absDir) {
		return "", ErrSymlinkRefused
	}
	if !fi.IsDir() {
		return "", ErrPathEscape
	}
	return filepath.EvalSymlinks(absDir)
}

func safeChildPath(baseDir, rel string, allowNested bool) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", ErrPathEscape
	}
	if strings.ContainsRune(rel, '\\') || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return "", ErrPathEscape
	}
	if len(rel) >= 2 && rel[1] == ':' {
		return "", ErrPathEscape
	}
	parts := strings.Split(rel, "/")
	if !allowNested && len(parts) != 1 {
		return "", ErrPathEscape
	}
	cur := baseDir
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrPathEscape
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) {
			return "", ErrSymlinkRefused
		}
		if i == len(parts)-1 {
			if !fi.Mode().IsRegular() {
				return "", ErrNotRegularFile
			}
		} else if !fi.IsDir() {
			return "", ErrPathEscape
		}
	}
	relCheck, err := filepath.Rel(baseDir, cur)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	return cur, nil
}

// resolveAndVerifyPendingFiles validates containment, non-symlink status, and
// TargetSHA256 for every file in the pending update set, returning the path to
// the primary executable (Files[0]).
func resolveAndVerifyPendingFiles(j *updatejournal.JournalV2) (string, error) {
	if j == nil || j.InstallDir == "" || len(j.Files) == 0 {
		return "", ErrInvalidJournal
	}
	canonDir, err := canonicalPrivateDir(j.InstallDir)
	if err != nil {
		return "", err
	}

	switch j.Kind {
	case updatejournal.KindCLI, updatejournal.KindDesktopFiles:
		var primary string
		for i, f := range j.Files {
			p, err := safeChildPath(canonDir, f.RelPath, false)
			if err != nil {
				return "", err
			}
			got, err := updatejournal.HashFileNoFollow(p)
			if err != nil {
				return "", err
			}
			if updatejournal.IsValidSHA256(f.TargetSHA256) && got != f.TargetSHA256 {
				return "", fmt.Errorf("target_sha256_mismatch: %s", f.RelPath)
			}
			if i == 0 {
				primary = p
			}
		}
		return primary, nil

	case updatejournal.KindDesktopBundle:
		if j.TargetBundle == "" || strings.ContainsAny(j.TargetBundle, "/\\") ||
			j.TargetBundle == "." || j.TargetBundle == ".." || strings.ContainsRune(j.TargetBundle, 0) {
			return "", ErrPathEscape
		}
		bundleDir := filepath.Join(canonDir, j.TargetBundle)
		bfi, err := os.Lstat(bundleDir)
		if err != nil {
			return "", err
		}
		if bfi.Mode()&os.ModeSymlink != 0 || isReparsePath(bundleDir) {
			return "", ErrSymlinkRefused
		}
		if !bfi.IsDir() {
			return "", ErrPathEscape
		}
		var primary string
		for i, f := range j.Files {
			p, err := safeChildPath(bundleDir, f.RelPath, true)
			if err != nil {
				return "", err
			}
			got, err := updatejournal.HashFileNoFollow(p)
			if err != nil {
				return "", err
			}
			if updatejournal.IsValidSHA256(f.TargetSHA256) && got != f.TargetSHA256 {
				return "", fmt.Errorf("target_sha256_mismatch: %s", f.RelPath)
			}
			if i == 0 {
				primary = p
			}
		}
		return primary, nil

	default:
		return "", ErrInvalidJournal
	}
}

func normalizeMarkerVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return strings.TrimSpace(v)
}

func checkDesktopHealthyMarker(journalPath string, j *updatejournal.JournalV2) bool {
	if journalPath == "" || j == nil || len(j.Files) == 0 {
		return false
	}
	markerPath := filepath.Join(filepath.Dir(journalPath), DefaultDesktopHealthyMarkerName)
	if fi, err := os.Lstat(markerPath); err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(markerPath) || !fi.Mode().IsRegular() {
		return false
	}
	raw, err := cli.ReadRegularNoFollow(markerPath, 4096)
	if err != nil {
		return false
	}
	var m desktopHealthyMarker
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return false
	}
	gotVer := normalizeMarkerVersion(m.Version)
	wantVer := normalizeMarkerVersion(j.TargetVersion)
	if m.V != 1 || gotVer == "" || wantVer == "" || gotVer != wantVer {
		return false
	}
	gotSHA := strings.ToLower(strings.TrimSpace(m.SHA256))
	if !updatejournal.IsValidSHA256(gotSHA) {
		return false
	}
	if wantSHA := strings.ToLower(strings.TrimSpace(j.Files[0].TargetSHA256)); wantSHA != "" && gotSHA != wantSHA {
		return false
	}
	if m.At.IsZero() {
		return false
	}
	if !j.StartedAt.IsZero() && m.At.Before(j.StartedAt) {
		return false
	}
	return true
}

// defaultLocalHealthCheck performs a 100%-local, offline startup check on the
// pending binary set. It NEVER contacts the registry or network.
//   - KindCLI: runs `<a4sx> __version-plain` with bounded timeout.
//   - KindDesktopFiles / KindDesktopBundle: honors a fresh verified local
//     desktop-healthy.json marker if present, otherwise runs the primary desktop
//     executable headlessly (`--icon <tempFile>`) with bounded timeout so both
//     production `a4sx-mesh` (no GUI window, zero network) and test/trial
//     fixtures verify sibling SHA-256 pins and local user state cleanly.
//   - Parent context cancellation (user sign-out, shutdown, reboot) returns
//     LocalHealthPending so it is never counted as a bad version.
func defaultLocalHealthCheck(ctx context.Context, journalPath string, j *updatejournal.JournalV2) LocalHealthStatus {
	if ctx != nil && ctx.Err() != nil {
		return LocalHealthPending
	}
	if j == nil || j.Kind == "" || j.InstallDir == "" || len(j.Files) == 0 {
		return LocalHealthPending
	}

	primaryExe, err := resolveAndVerifyPendingFiles(j)
	if err != nil {
		return LocalHealthFailed
	}

	if (j.Kind == updatejournal.KindDesktopFiles || j.Kind == updatejournal.KindDesktopBundle) &&
		checkDesktopHealthyMarker(journalPath, j) {
		return LocalHealthOK
	}

	parentCtx := ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(parentCtx, localHealthProbeTimeout)
	defer cancel()

	var args []string
	if j.Kind == updatejournal.KindCLI {
		args = []string{update.SelfCheckArg}
	} else {
		tmpDir, err := os.MkdirTemp("", "a4sx-local-health-*")
		if err != nil {
			// Local temp-dir failure (e.g. full disk) is NOT a bad binary version.
			return LocalHealthPending
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		args = []string{"--icon", filepath.Join(tmpDir, "ok.png")}
	}

	cmd := exec.CommandContext(probeCtx, primaryExe, args...)
	hideConsoleWindow(cmd)
	cmd.Dir = filepath.Dir(primaryExe)
	cmd.Env = os.Environ()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if parentCtx.Err() != nil {
			// Parent canceled (clean shutdown / sign-out / reboot): never mark bad.
			return LocalHealthPending
		}
		return LocalHealthFailed
	}
	return LocalHealthOK
}

func clampPositiveDuration(d, max time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	if max > 0 && d > max {
		return max
	}
	return d
}
