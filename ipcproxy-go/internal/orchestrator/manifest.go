package orchestrator

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	// HostManifestVersion is the schema version of host-manifest.json.
	HostManifestVersion = 1

	// HostManifestDirName is the subdirectory under cli.StateA4sx() holding host-manifest.json.
	HostManifestDirName = "orchestrator"

	// HostManifestFileName is the filename of the orchestrator host manifest.
	HostManifestFileName = "host-manifest.json"

	// HostManifestLockName is the lock file serializing read-modify-write updates to host-manifest.json.
	// Separate from orchestrator.lock (which is held continuously by a running `a4sx orchestrate` process).
	HostManifestLockName = "host-manifest.lock"

	// MaxHostManifestBytes bounds host-manifest.json size (64 KiB).
	MaxHostManifestBytes = MaxJournalBytes
)

// ErrInvalidManifest indicates host-manifest.json or a target update failed schema validation.
var ErrInvalidManifest = errors.New("orchestrator: invalid_manifest")

// HostManifest is the durable on-disk representation of host-manifest.json.
// It stores only non-secret supervision metadata (never keys, tokens, or credentials).
type HostManifest struct {
	V                int                  `json:"v"`
	JournalPath      string               `json:"journal_path,omitempty"`
	LockPath         string               `json:"lock_path,omitempty"`
	InstallDir       string               `json:"install_dir,omitempty"`
	ProbeIntervalSec int                  `json:"probe_interval_sec,omitempty"`
	DrainTimeoutSec  int                  `json:"drain_timeout_sec,omitempty"`
	RequiredSoakSec  int                  `json:"required_soak_sec,omitempty"`
	Targets          []HostManifestTarget `json:"targets,omitempty"`
}

// HostManifestTarget describes one managed cell/harness target in host-manifest.json.
// Autostart / comes_back_after_restart preference is owned exclusively by bindings.json.
type HostManifestTarget struct {
	InstanceID          string `json:"instance_id"`
	CellName            string `json:"cell_name,omitempty"`
	Harness             string `json:"harness,omitempty"`
	AttachDir           string `json:"attach_dir,omitempty"`
	MaxRestartsInWindow int    `json:"max_restarts_in_window,omitempty"`
	WindowSec           int    `json:"window_sec,omitempty"`
	CooldownSec         int    `json:"cooldown_sec,omitempty"`
	BackoffInitialSec   int    `json:"backoff_initial_sec,omitempty"`
	BackoffMaxSec       int    `json:"backoff_max_sec,omitempty"`
	HealthyResetSec     int    `json:"healthy_reset_sec,omitempty"`
	ProbeTimeoutSec     int    `json:"probe_timeout_sec,omitempty"`
}

// DefaultHostManifestPath returns the default host-manifest.json path under cli.StateA4sx().
func DefaultHostManifestPath() string {
	return filepath.Join(cli.StateA4sx(), HostManifestDirName, HostManifestFileName)
}

func resolveManifestPath(path string) (string, error) {
	if path == "" {
		path = DefaultHostManifestPath()
	}
	if strings.ContainsRune(path, 0) {
		return "", ErrInvalidManifest
	}
	return path, nil
}

func manifestLockPath(manifestPath string) string {
	return filepath.Join(filepath.Dir(manifestPath), HostManifestLockName)
}

func checkRegularOrMissingNoFollow(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
		return ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return ErrNotRegularFile
	}
	return nil
}

func checkParentChainNoFollow(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for cur := abs; ; {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) {
				return ErrSymlinkRefused
			}
			if !fi.IsDir() {
				return ErrNotRegularFile
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

// CheckHostManifestPathSafe verifies that the host-manifest parent directory, lock file,
// and manifest file itself (if present) are not symlinks/reparse points or non-regular files.
// It never creates or modifies files on disk.
func CheckHostManifestPathSafe(path string) error {
	p, err := resolveManifestPath(path)
	if err != nil {
		return err
	}
	if err := checkParentChainNoFollow(filepath.Dir(p)); err != nil {
		return err
	}
	if err := checkRegularOrMissingNoFollow(manifestLockPath(p)); err != nil {
		return err
	}
	return checkRegularOrMissingNoFollow(p)
}

// LoadHostManifest reads host-manifest.json without following symlinks and enforces MaxHostManifestBytes.
// When the file does not exist, an empty v=1 HostManifest is returned with nil error.
func LoadHostManifest(path string) (*HostManifest, error) {
	p, err := resolveManifestPath(path)
	if err != nil {
		return nil, err
	}
	if err := checkParentChainNoFollow(filepath.Dir(p)); err != nil {
		return nil, err
	}
	return loadHostManifestLocked(p)
}

func loadHostManifestLocked(path string) (*HostManifest, error) {
	if err := checkRegularOrMissingNoFollow(path); err != nil {
		return nil, err
	}
	raw, err := cli.ReadRegularNoFollow(path, MaxHostManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &HostManifest{V: HostManifestVersion}, nil
		}
		if errors.Is(err, cli.ErrNotRegular) {
			return nil, ErrSymlinkRefused
		}
		if errors.Is(err, cli.ErrTooLong) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
		}
		return nil, err
	}
	var m HostManifest
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidManifest
	}
	if err := validateHostManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func validateHostManifest(m *HostManifest) error {
	if m == nil || m.V != HostManifestVersion {
		return ErrInvalidManifest
	}
	for _, t := range m.Targets {
		if !ccattach.IIDRE.MatchString(t.InstanceID) {
			return ErrInvalidManifest
		}
	}
	return nil
}

func saveHostManifestLocked(path string, m *HostManifest) error {
	if err := validateHostManifest(m); err != nil {
		return err
	}
	if err := checkRegularOrMissingNoFollow(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxHostManifestBytes {
		return ErrInvalidManifest
	}
	return cli.WritePrivate(path, data)
}

// UpsertHostManifestTarget atomically inserts or updates target in host-manifest.json
// under an exclusive lock with 0600 / private-DACL permissions and symlink refusal.
// It never writes or overwrites autostart / comes_back_after_restart state (owned by bindings.json).
func UpsertHostManifestTarget(path string, target HostManifestTarget) error {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return ErrInvalidManifest
	}
	p, err := resolveManifestPath(path)
	if err != nil {
		return err
	}
	if err := ensurePrivateParent(filepath.Dir(p)); err != nil {
		return err
	}
	lp := manifestLockPath(p)
	if err := checkRegularOrMissingNoFollow(lp); err != nil {
		return err
	}
	lock, err := cli.Lock(lp)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	m, err := loadHostManifestLocked(p)
	if err != nil {
		return err
	}

	idx := -1
	for i := range m.Targets {
		if m.Targets[i].InstanceID == target.InstanceID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		cur := &m.Targets[idx]
		if target.CellName != "" {
			cur.CellName = target.CellName
		}
		if target.Harness != "" {
			cur.Harness = target.Harness
		}
		if target.AttachDir != "" {
			cur.AttachDir = target.AttachDir
		}
		if target.MaxRestartsInWindow > 0 {
			cur.MaxRestartsInWindow = target.MaxRestartsInWindow
		}
		if target.WindowSec > 0 {
			cur.WindowSec = target.WindowSec
		}
		if target.CooldownSec > 0 {
			cur.CooldownSec = target.CooldownSec
		}
		if target.BackoffInitialSec > 0 {
			cur.BackoffInitialSec = target.BackoffInitialSec
		}
		if target.BackoffMaxSec > 0 {
			cur.BackoffMaxSec = target.BackoffMaxSec
		}
		if target.HealthyResetSec > 0 {
			cur.HealthyResetSec = target.HealthyResetSec
		}
		if target.ProbeTimeoutSec > 0 {
			cur.ProbeTimeoutSec = target.ProbeTimeoutSec
		}
	} else {
		m.Targets = append(m.Targets, target)
	}

	return saveHostManifestLocked(p, m)
}

// RemoveHostManifestTargetByInstanceID atomically removes any target matching instanceID from
// host-manifest.json under an exclusive lock, refusing symlinks and non-regular files.
// Returns (true, nil) when at least one entry was removed, (false, nil) when the file
// did not exist or did not contain instanceID.
func RemoveHostManifestTargetByInstanceID(path, instanceID string) (bool, error) {
	if !ccattach.IIDRE.MatchString(instanceID) {
		return false, ErrInvalidManifest
	}
	p, err := resolveManifestPath(path)
	if err != nil {
		return false, err
	}
	if err := CheckHostManifestPathSafe(p); err != nil {
		return false, err
	}
	if _, err := os.Lstat(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	lp := manifestLockPath(p)
	if err := checkRegularOrMissingNoFollow(lp); err != nil {
		return false, err
	}
	lock, err := cli.Lock(lp)
	if err != nil {
		return false, err
	}
	defer lock.Unlock()

	if _, err := os.Lstat(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	m, err := loadHostManifestLocked(p)
	if err != nil {
		return false, err
	}
	kept := make([]HostManifestTarget, 0, len(m.Targets))
	removed := false
	for _, t := range m.Targets {
		if t.InstanceID == instanceID {
			removed = true
			continue
		}
		kept = append(kept, t)
	}
	if !removed {
		return false, nil
	}
	m.Targets = kept
	if err := saveHostManifestLocked(p, m); err != nil {
		return false, err
	}
	return true, nil
}
