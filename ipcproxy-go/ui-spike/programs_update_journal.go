package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const programsUpdateJournalFilename = "programs-update-journal.json"

// ProgramUpdateCellRecord stores the verified identity needed to bring one
// a4sx-owned cell back via Open again after an update or crash.
type ProgramUpdateCellRecord struct {
	CellName          string `json:"cell_name"`
	InstanceID        string `json:"instance_id,omitempty"`
	MeshID            string `json:"mesh_id,omitempty"`
	ChatID            string `json:"chat_id,omitempty"`
	Harness           string `json:"harness"`
	SessionID         string `json:"session_id,omitempty"`
	Cwd               string `json:"cwd,omitempty"`
	BinaryPath        string `json:"binary_path,omitempty"`
	PID               int    `json:"pid,omitempty"`
	StartTimeUnixNano int64  `json:"start_time_unix_nano,omitempty"`
	AskedToStop       bool   `json:"asked_to_stop,omitempty"`
	Recovered         bool   `json:"recovered"`
}

// ProgramUpdateJournalEntry is persisted atomically BEFORE stopping any cell so
// an abrupt app close, crash, or power loss mid-update never loses the list of
// cells that must be brought back via Open again.
type ProgramUpdateJournalEntry struct {
	Version        int                       `json:"version"`
	UpdateID       string                    `json:"update_id"`
	ProgramID      string                    `json:"program_id"`
	ProgramName    string                    `json:"program_name"`
	OldVersion     string                    `json:"old_version"`
	TargetVersion  string                    `json:"target_version"`
	Stage          string                    `json:"stage"`
	CreatedAt      string                    `json:"created_at"`
	UpdatedAt      string                    `json:"updated_at"`
	CellsToRecover []ProgramUpdateCellRecord `json:"cells_to_recover"`
}

func isRegularOrMissingPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("unsafe_journal_path")
	}
	return nil
}

// writeProgramUpdateJournal writes entry atomically via temp file + chmod 0600 +
// fsync + rename in the journal's own directory.
func writeProgramUpdateJournal(path string, entry ProgramUpdateJournalEntry) error {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, 0) {
		return errors.New("invalid_journal_path")
	}
	if err := isRegularOrMissingPath(p); err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if entry.Version == 0 {
		entry.Version = 1
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".programs-update-journal-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// readProgramUpdateJournal loads a pending crash-recovery journal if present.
// Returns (nil, nil) when no journal exists.
func readProgramUpdateJournal(path string) (*ProgramUpdateJournalEntry, error) {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, 0) {
		return nil, errors.New("invalid_journal_path")
	}
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("unsafe_journal_path")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var entry ProgramUpdateJournalEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, err
	}
	return &entry, nil
}

// removeProgramUpdateJournal deletes the journal once all recorded cells have
// been recovered.
func removeProgramUpdateJournal(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil
	}
	if err := isRegularOrMissingPath(p); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
