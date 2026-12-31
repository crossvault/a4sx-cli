package status

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// DesktopHealthyMarkerName matches orchestrator.DefaultDesktopHealthyMarkerName
	// so the watchdog recognizes a healthy desktop app boot under <state>/a4sx/orchestrator/.
	DesktopHealthyMarkerName = "desktop-healthy.json"

	rollbackNoticeDismissedFile = "rollback-notice-dismissed.json"
	updatedNoticeDismissedFile  = "updated-notice-dismissed.json"
	rollbackMarkerMaxBytes      = 4096
)

// DesktopHealthyMarker is the local startup heartbeat JSON schema read by
// internal/orchestrator/updatejournal_wire.go's checkDesktopHealthyMarker.
type DesktopHealthyMarker struct {
	V       int       `json:"v"`
	Version string    `json:"version"`
	SHA256  string    `json:"sha256"`
	At      time.Time `json:"at"`
}

// RollbackNotice reports that a newer version failed to start and a4sx automatically
// went back to the previous version. Shown only when back_to_last_good is enabled
// and not yet dismissed for this (TargetVersion, RolledBackAt) event.
type RollbackNotice struct {
	TargetVersion string `json:"target_version"`
	PrevVersion   string `json:"prev_version"`
	RolledBackAt  string `json:"rolled_back_at,omitempty"`
	Message       string `json:"message"`
}

type rollbackNoticeDismissal struct {
	V             int    `json:"v"`
	TargetVersion string `json:"target_version"`
	RolledBackAt  string `json:"rolled_back_at"`
}

// UpdatedNotice confirms that the app updated to a newer version and, when the
// rollback journal still holds verified pre-swap backups (pending_verify), offers
// a safe "Back to previous version" rollback action.
type UpdatedNotice struct {
	Version     string `json:"version"`
	PrevVersion string `json:"prev_version,omitempty"`
	Message     string `json:"message"`
	CanRollback bool   `json:"can_rollback,omitempty"`
}

type updatedNoticeDismissal struct {
	V           int    `json:"v"`
	Version     string `json:"version"`
	PrevVersion string `json:"prev_version"`
}

// DesktopHealthyMarkerPath returns <a4sxDir>/orchestrator/desktop-healthy.json.
func DesktopHealthyMarkerPath(a4sxDir string) string {
	if strings.TrimSpace(a4sxDir) == "" {
		return ""
	}
	return filepath.Join(a4sxDir, "orchestrator", DesktopHealthyMarkerName)
}

// DesktopJournalPath returns <a4sxDir>/orchestrator/update-state.json.
func DesktopJournalPath(a4sxDir string) string {
	if strings.TrimSpace(a4sxDir) == "" {
		return ""
	}
	return filepath.Join(a4sxDir, "orchestrator", "update-state.json")
}

// BackToLastGoodEnabled dynamically evaluates back_to_last_good from <a4sxDir>/ui-prefs.json:
//   - If ui-prefs.json explicitly sets back_to_last_good (true or false), that value wins.
//   - Otherwise (missing, non-regular, symlinked, oversized, malformed, or key omitted),
//     defaults to enabled when A4SX_ROLLBACK_JOURNAL=1 and disabled when unset.
func BackToLastGoodEnabled(a4sxDir string) bool {
	if strings.TrimSpace(a4sxDir) == "" {
		return false
	}
	enabled, explicit := updatejournal.BackToLastGoodPref(a4sxDir)
	if explicit {
		return enabled
	}
	return os.Getenv(updatejournal.RollbackJournalEnv) == "1"
}

// WriteDesktopHealthyHeartbeat writes the private <a4sxDir>/orchestrator/desktop-healthy.json
// marker matching internal/orchestrator/updatejournal_wire.go's exact path & JSON schema.
func WriteDesktopHealthyHeartbeat(a4sxDir, appVersion, exePath string, now time.Time) (string, error) {
	a4sxDir = strings.TrimSpace(a4sxDir)
	if a4sxDir == "" {
		return "", errors.New("empty_state_dir")
	}
	ver := strings.TrimSpace(appVersion)
	ver = strings.TrimPrefix(ver, "v")
	ver = strings.TrimPrefix(ver, "V")
	ver = strings.TrimSpace(ver)
	if ver == "" || strings.ContainsAny(ver, " \t\r\n") || hasControlRune(ver) {
		return "", errors.New("invalid_app_version")
	}
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return "", errors.New("empty_exe_path")
	}
	sha, err := updatejournal.HashFileNoFollow(exePath)
	if err != nil {
		return "", err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	if err := cli.EnsurePrivateDir(orchDir, a4sxDir); err != nil {
		return "", err
	}
	marker := DesktopHealthyMarker{
		V:       1,
		Version: ver,
		SHA256:  sha,
		At:      now,
	}
	b, err := json.Marshal(marker)
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	markerPath := DesktopHealthyMarkerPath(a4sxDir)
	if fi, lerr := os.Lstat(markerPath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(markerPath) {
			return "", updatejournal.ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return "", updatejournal.ErrNotRegularFile
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", lerr
	}
	if err := cli.WritePrivate(markerPath, b); err != nil {
		return "", err
	}
	return markerPath, nil
}

// FormatRollbackNoticeMessage substitutes {target} and {prev} into the approved verbatim notice.
func FormatRollbackNoticeMessage(targetVersion, prevVersion string) string {
	return strings.NewReplacer(
		"{target}", targetVersion,
		"{prev}", prevVersion,
	).Replace(TextDesktopRolledBackNotice)
}

func rollbackDismissPath(a4sxDir string) string {
	return filepath.Join(a4sxDir, "orchestrator", rollbackNoticeDismissedFile)
}

func isRollbackNoticeDismissed(a4sxDir, targetVersion, rolledBackAt string) bool {
	raw, err := cli.ReadRegularNoFollow(rollbackDismissPath(a4sxDir), rollbackMarkerMaxBytes)
	if err != nil {
		return false
	}
	var d rollbackNoticeDismissal
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return false
	}
	return d.V == 1 && d.TargetVersion == targetVersion && d.RolledBackAt == rolledBackAt
}

// DismissRollbackNotice records that the user dismissed the rolled-back notice for
// (targetVersion, rolledBackAt) in a private file under <a4sxDir>/orchestrator/.
func DismissRollbackNotice(a4sxDir, targetVersion, rolledBackAt string) error {
	a4sxDir = strings.TrimSpace(a4sxDir)
	targetVersion = strings.TrimSpace(targetVersion)
	rolledBackAt = strings.TrimSpace(rolledBackAt)
	if a4sxDir == "" {
		return errors.New("empty_state_dir")
	}
	if targetVersion == "" || hasControlRune(targetVersion) || hasControlRune(rolledBackAt) {
		return errors.New("invalid_notice_id")
	}
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	if err := cli.EnsurePrivateDir(orchDir, a4sxDir); err != nil {
		return err
	}
	d := rollbackNoticeDismissal{
		V:             1,
		TargetVersion: targetVersion,
		RolledBackAt:  rolledBackAt,
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return cli.WritePrivate(rollbackDismissPath(a4sxDir), b)
}

// ReadRollbackNotice returns the approved rolled-back notice when backToLastGood is true,
// the journal under <a4sxDir>/orchestrator/ is in state "rolled_back", and the notice for
// that (TargetVersion, RolledBackAt) has not yet been dismissed.
func ReadRollbackNotice(a4sxDir string, backToLastGood bool) *RollbackNotice {
	if !backToLastGood || strings.TrimSpace(a4sxDir) == "" {
		return nil
	}
	v1Path := DesktopJournalPath(a4sxDir)
	v2Path := updatejournal.V2Path(v1Path)
	_, err2 := os.Lstat(v2Path)
	_, err1 := os.Lstat(v1Path)
	if errors.Is(err2, os.ErrNotExist) && errors.Is(err1, os.ErrNotExist) {
		return nil
	}
	j, err := (&updatejournal.Store{}).Load(v1Path)
	if err != nil || j == nil || j.State != updatejournal.StateRolledBack {
		return nil
	}
	target := strings.TrimSpace(j.TargetVersion)
	prev := strings.TrimSpace(j.PrevVersion)
	if target == "" || prev == "" || hasControlRune(target) || hasControlRune(prev) {
		return nil
	}
	rolledBackAt := ""
	if !j.RolledBackAt.IsZero() {
		rolledBackAt = j.RolledBackAt.UTC().Format(time.RFC3339Nano)
	}
	if isRollbackNoticeDismissed(a4sxDir, target, rolledBackAt) {
		return nil
	}
	return &RollbackNotice{
		TargetVersion: target,
		PrevVersion:   prev,
		RolledBackAt:  rolledBackAt,
		Message:       FormatRollbackNoticeMessage(target, prev),
	}
}

func updatedDismissPath(a4sxDir string) string {
	return filepath.Join(a4sxDir, "orchestrator", updatedNoticeDismissedFile)
}

func isUpdatedNoticeDismissed(a4sxDir, version, prevVersion string) bool {
	raw, err := cli.ReadRegularNoFollow(updatedDismissPath(a4sxDir), rollbackMarkerMaxBytes)
	if err != nil {
		return false
	}
	var d updatedNoticeDismissal
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return false
	}
	return d.V == 1 && d.Version == version && d.PrevVersion == prevVersion
}

// DismissUpdatedNotice records that the user dismissed the "Updated to X" notice
// for (version, prevVersion) in a private file under <a4sxDir>/orchestrator/.
func DismissUpdatedNotice(a4sxDir, version, prevVersion string) error {
	a4sxDir = strings.TrimSpace(a4sxDir)
	version = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	prevVersion = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(prevVersion), "v"), "V")
	if a4sxDir == "" {
		return errors.New("empty_state_dir")
	}
	if version == "" || hasControlRune(version) || hasControlRune(prevVersion) {
		return errors.New("invalid_notice_id")
	}
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	if err := cli.EnsurePrivateDir(orchDir, a4sxDir); err != nil {
		return err
	}
	d := updatedNoticeDismissal{
		V:           1,
		Version:     version,
		PrevVersion: prevVersion,
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return cli.WritePrivate(updatedDismissPath(a4sxDir), b)
}

func normVerToken(v string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V"))
}

// ReadUpdatedNotice returns a post-update confirmation notice when the rollback journal
// reports that appVersion is the newly applied target version (pending_verify or committed)
// and the user has not yet dismissed it. CanRollback is true ONLY while the journal is
// pending_verify and PrevVersion satisfies TargetReleaseFloor.
func ReadUpdatedNotice(a4sxDir, appVersion string) *UpdatedNotice {
	a4sxDir = strings.TrimSpace(a4sxDir)
	curVer := normVerToken(appVersion)
	if a4sxDir == "" || curVer == "" || isDevAppVersion(curVer) {
		return nil
	}
	v1Path := DesktopJournalPath(a4sxDir)
	v2Path := updatejournal.V2Path(v1Path)
	_, err2 := os.Lstat(v2Path)
	_, err1 := os.Lstat(v1Path)
	if errors.Is(err2, os.ErrNotExist) && errors.Is(err1, os.ErrNotExist) {
		return nil
	}
	j, err := (&updatejournal.Store{}).Load(v1Path)
	if err != nil || j == nil {
		return nil
	}
	if j.State != updatejournal.StatePendingVerify && j.State != updatejournal.StateCommitted {
		return nil
	}
	target := normVerToken(j.TargetVersion)
	prev := normVerToken(j.PrevVersion)
	if target == "" || prev == "" || target == prev || target != curVer {
		return nil
	}
	if hasControlRune(target) || hasControlRune(prev) {
		return nil
	}
	if isUpdatedNoticeDismissed(a4sxDir, target, prev) {
		return nil
	}
	canRollback := false
	if j.State == updatejournal.StatePendingVerify {
		canRollback = true
		if j.TargetReleaseFloor != "" {
			cmp, cerr := release.CompareSemver(prev, j.TargetReleaseFloor)
			if cerr != nil || cmp < 0 {
				canRollback = false
			}
		}
	}
	return &UpdatedNotice{
		Version:     target,
		PrevVersion: prev,
		Message:     fmt.Sprintf("Updated to %s.", target),
		CanRollback: canRollback,
	}
}
