package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const programsRestartJournalFilename = "programs-restart-journal.json"

// ProgramRestartJournalEntry is a small secret-free crash-recovery note persisted
// BEFORE signaling Antigravity to close, so if a4sx or the computer stops in the
// middle, the next startup notices Antigravity stayed closed and offers to open it.
type ProgramRestartJournalEntry struct {
	Version     int    `json:"version"`
	ProgramID   string `json:"program_id"`
	ProgramName string `json:"program_name"`
	GOOS        string `json:"goos,omitempty"`
	ExePath     string `json:"exe_path,omitempty"`
	BundlePath  string `json:"bundle_path,omitempty"`
	Stage       string `json:"stage"` // "closing" | "closed" | "relaunching" | "closed_after_cancel"
	StartedAt   string `json:"started_at"`
	UpdatedAt   string `json:"updated_at"`
}

func isRestartJournalPathSafe(path string) error {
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

// writeProgramRestartJournal writes entry atomically via temp file + chmod 0600 +
// fsync + rename in the journal's own directory. Never follows symlinks.
func writeProgramRestartJournal(path string, entry ProgramRestartJournalEntry) error {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, 0) {
		return errors.New("invalid_journal_path")
	}
	if err := isRestartJournalPathSafe(p); err != nil {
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

	tmp, err := os.CreateTemp(dir, ".programs-restart-journal-*.tmp")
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

// readProgramRestartJournal loads a pending restart journal if present.
// Returns (nil, nil) when no journal exists.
func readProgramRestartJournal(path string) (*ProgramRestartJournalEntry, error) {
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
	var entry ProgramRestartJournalEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, err
	}
	return &entry, nil
}

// removeProgramRestartJournal deletes the restart journal once the program is
// back or the user dismissed the note.
func removeProgramRestartJournal(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil
	}
	if err := isRestartJournalPathSafe(p); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
