package sessionbackup

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	cliBackupsDirName    = "backups"
	savedSessionsDirName = "saved-sessions"
	maxCLIBackupReadSize = backup.MaxFileBytes + (2 * 1024 * 1024)
)

// defaultCLIBackupsDir returns the sibling "<state>/a4sx/backups" directory when
// catalogDir is "<state>/a4sx/saved-sessions". For arbitrary custom directories
// (such as isolated test temp dirs), it returns "" unless explicitly configured.
func defaultCLIBackupsDir(catalogDir string) string {
	clean := filepath.Clean(catalogDir)
	if !strings.EqualFold(filepath.Base(clean), savedSessionsDirName) {
		return ""
	}
	parent := filepath.Dir(clean)
	if parent == "" || parent == clean {
		return ""
	}
	return filepath.Join(parent, cliBackupsDirName)
}

// CLIBackupsDir returns the sibling CLI backups directory bridged with this catalog, if any.
func (c *Catalog) CLIBackupsDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cliBackupsDir
}

// SetCLIBackupsDir overrides the CLI backups directory bridged with this catalog.
// Passing an empty string disables CLI backup bridging for this catalog instance.
func (c *Catalog) SetCLIBackupsDir(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	dir = strings.TrimSpace(dir)
	if dir == "" {
		c.cliBackupsDir = ""
		return
	}
	c.cliBackupsDir = filepath.Clean(dir)
}

// scanCLIBackupsLocked discovers any a4sx.backup/1 files in c.cliBackupsDir whose IDs
// are not already in seen, converting them into SavedItem entries without duplicating.
func (c *Catalog) scanCLIBackupsLocked(seen map[string]bool) []SavedItem {
	if c.cliBackupsDir == "" || checkNoSymlinkPath(c.cliBackupsDir) != nil {
		return nil
	}
	ents, err := os.ReadDir(c.cliBackupsDir)
	if err != nil {
		return nil
	}
	var discovered []SavedItem
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.HasSuffix(e.Name(), backup.FileSuffix) {
			continue
		}
		fullPath := filepath.Join(c.cliBackupsDir, e.Name())
		snap, rawSize, ok := readCLIBackupFile(fullPath)
		if !ok {
			continue
		}
		id := strings.TrimSpace(snap.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		discovered = append(discovered, cliBackupToSavedItem(snap, fullPath, rawSize))
	}
	return discovered
}

func readCLIBackupFile(path string) (backup.Snapshot, int64, bool) {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return backup.Snapshot{}, 0, false
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxCLIBackupReadSize+1))
	if err != nil || int64(len(raw)) > maxCLIBackupReadSize {
		return backup.Snapshot{}, 0, false
	}
	var snap backup.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return backup.Snapshot{}, 0, false
	}
	if snap.Schema != backup.SchemaVersion || strings.TrimSpace(snap.ID) == "" {
		return backup.Snapshot{}, 0, false
	}
	return snap, int64(len(raw)), true
}

func cliBackupToSavedItem(snap backup.Snapshot, path string, rawSize int64) SavedItem {
	kind := KindSession
	if strings.EqualFold(strings.TrimSpace(snap.Kind), KindCell) {
		kind = KindCell
	}
	prog := ProgramClaudeCode
	if p, err := NormalizeProgram(snap.ProgramLabel); err == nil {
		prog = p
	} else if p, err := NormalizeProgram(snap.Program); err == nil {
		prog = p
	}
	name := strings.TrimSpace(snap.Name)
	if name == "" {
		name = strings.TrimSpace(snap.ID)
	}
	var savedAt time.Time
	if parsed, ok := parseRFC3339Safe(snap.CreatedAt); ok {
		savedAt = parsed
	}
	if savedAt.IsZero() {
		if fi, err := os.Lstat(path); err == nil {
			if mt := fi.ModTime().UTC(); IsValidTimestamp(mt) {
				savedAt = mt
			}
		}
	}
	size := snap.SizeBytes
	if size <= 0 {
		size = rawSize
	}
	computer := strings.TrimSpace(snap.Computer)
	if computer == "" {
		computer = "This computer"
	}
	return SavedItem{
		ID:           strings.TrimSpace(snap.ID),
		Name:         name,
		Kind:         kind,
		Program:      prog,
		SavedAt:      savedAt,
		SizeBytes:    size,
		ComputerName: computer,
		SnapshotPath: path,
		Encrypted:    false,
	}
}

func (c *Catalog) findCLIBackupByIDLocked(id string) (string, backup.Snapshot, int64, bool) {
	if c.cliBackupsDir == "" || strings.TrimSpace(id) == "" {
		return "", backup.Snapshot{}, 0, false
	}
	// Fast path: standard filename "<SafeFileStem(id)>.a4sx-backup.json".
	cand := filepath.Join(c.cliBackupsDir, backup.SafeFileStem(id)+backup.FileSuffix)
	if isPathInsideDir(c.cliBackupsDir, cand) {
		if snap, rawSize, ok := readCLIBackupFile(cand); ok && strings.TrimSpace(snap.ID) == id {
			return cand, snap, rawSize, true
		}
	}
	// Fallback scan in case filename differs from ID.
	ents, err := os.ReadDir(c.cliBackupsDir)
	if err != nil {
		return "", backup.Snapshot{}, 0, false
	}
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), backup.FileSuffix) {
			continue
		}
		p := filepath.Join(c.cliBackupsDir, e.Name())
		if !isPathInsideDir(c.cliBackupsDir, p) {
			continue
		}
		if snap, rawSize, ok := readCLIBackupFile(p); ok && strings.TrimSpace(snap.ID) == id {
			return p, snap, rawSize, true
		}
	}
	return "", backup.Snapshot{}, 0, false
}

func writeCLIBackupAtomic(path string, snap backup.Snapshot) error {
	if err := checkNoSymlinkPath(path); err != nil {
		return err
	}
	if err := pf.MakedirsPrivate(filepath.Dir(path)); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return err
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	suffix, err := newRandomID()
	if err != nil {
		suffix = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	tmp := path + "." + strconv.Itoa(os.Getpid()) + "." + suffix + ".tmp"
	if err := writePrivateReplaceFn(tmp, path, string(raw)); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return err
	}
	_ = syncDir(filepath.Dir(path))
	return nil
}

func (c *Catalog) renameCLIBackupLocked(id, newName string) (SavedItem, bool, error) {
	path, snap, rawSize, ok := c.findCLIBackupByIDLocked(id)
	if !ok {
		return SavedItem{}, false, nil
	}
	snap.Name = StripSecrets(newName)
	if err := writeCLIBackupAtomic(path, snap); err != nil {
		return SavedItem{}, true, err
	}
	return cliBackupToSavedItem(snap, path, rawSize), true, nil
}

func isPathInsideDir(baseDir, candidate string) bool {
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(candidate) == "" {
		return false
	}
	absCand, err1 := filepath.Abs(candidate)
	absBase, err2 := filepath.Abs(baseDir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absCand)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

// extractCLIBackupContent unwraps an a4sx.backup/1 JSON document into its scrubbed
// conversation file content so Inspect/Open and Restore/BringBack work natively on CLI backups.
func extractCLIBackupContent(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "{") {
		return "", false
	}
	var snap backup.Snapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil || snap.Schema != backup.SchemaVersion {
		return "", false
	}
	var parts []string
	for _, f := range snap.Files {
		if _, err := backup.ValidateRelPath(f.RelPath); err != nil {
			continue
		}
		if IsSecretFileName(f.RelPath) || backup.IsSecretFilename(f.RelPath) {
			continue
		}
		clean := strings.TrimSpace(StripSecrets(f.Content))
		if clean != "" {
			parts = append(parts, clean)
		}
	}
	return strings.Join(parts, "\n"), true
}

// buildCLIBackupSnapshot constructs a compatible, secret-free a4sx.backup/1 snapshot
// in memory so callers can perform file reads and secret scrubbing before acquiring
// the catalog lock.
func buildCLIBackupSnapshot(res SnapshotResult, meta Metadata) (backup.Snapshot, bool) {
	if strings.TrimSpace(res.ID) == "" {
		return backup.Snapshot{}, false
	}

	kind := "chat"
	if res.Manifest.Kind == KindCell {
		kind = "cell"
	}
	progID, progLabel := backup.NormalizeProgram(res.Manifest.Program)

	var files []backup.SnapshotFile
	totalStripped := 0
	var fileBytes int64
	for _, sf := range res.Manifest.Files {
		if IsSecretFileName(sf.RelPath) || backup.IsSecretFilename(sf.RelPath) {
			continue
		}
		cleanRel, err := backup.ValidateRelPath(sf.RelPath)
		if err != nil {
			continue
		}
		srcPath := filepath.Join(res.Dir, filepath.FromSlash(cleanRel))
		if !isPathInsideDir(res.Dir, srcPath) || checkNoSymlinkUnder(res.Dir, srcPath) != nil {
			continue
		}
		f, err := openSafeRegularRead(srcPath)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, backup.MaxFileBytes+1))
		_ = f.Close()
		if readErr != nil || int64(len(raw)) > backup.MaxFileBytes {
			continue
		}
		clean, n := backup.ScrubText(StripSecrets(string(raw)))
		totalStripped += n
		sz := int64(len(clean))
		fileBytes += sz
		files = append(files, backup.SnapshotFile{
			RelPath: cleanRel,
			Content: clean,
			Size:    sz,
		})
	}

	var cellMeta *backup.CellMeta
	if kind == "cell" {
		rulesJSON := ""
		if len(res.Manifest.Rules) > 0 {
			if rb, err := json.Marshal(res.Manifest.Rules); err == nil {
				scrubbed, n := backup.ScrubText(StripSecrets(string(rb)))
				totalStripped += n
				rulesJSON = scrubbed
			}
		}
		cellName := strings.TrimSpace(res.Manifest.CellName)
		if cellName == "" {
			cellName = res.Manifest.Name
		}
		cellMeta = &backup.CellMeta{
			Name:      StripSecrets(cellName),
			MeshName:  StripSecrets(strings.TrimSpace(res.Manifest.Mesh)),
			Wake:      StripSecrets(strings.TrimSpace(res.Manifest.WakeMode)),
			Autostart: res.Manifest.Autostart || meta.Autostart,
			RulesJSON: rulesJSON,
		}
	}

	sizeBytes := res.Manifest.SizeBytes
	if sizeBytes <= 0 {
		sizeBytes = fileBytes
	}

	return backup.Snapshot{
		Schema:          backup.SchemaVersion,
		ID:              res.ID,
		Name:            StripSecrets(res.Manifest.Name),
		Kind:            kind,
		Program:         progID,
		ProgramLabel:    progLabel,
		CreatedAt:       res.Manifest.SavedAt,
		Computer:        StripSecrets(res.Manifest.Computer),
		OS:              runtime.GOOS,
		PrivateOnly:     true,
		KeysCopied:      false,
		SecretsStripped: totalStripped,
		Cell:            cellMeta,
		Files:           files,
		SizeBytes:       sizeBytes,
	}, true
}

func writeCLIBackupSnapshotToDir(cliBackupsDir string, snap backup.Snapshot) error {
	cliBackupsDir = strings.TrimSpace(cliBackupsDir)
	if cliBackupsDir == "" || strings.TrimSpace(snap.ID) == "" {
		return nil
	}
	if err := checkNoSymlinkPath(cliBackupsDir); err != nil {
		return err
	}
	destPath := filepath.Join(cliBackupsDir, backup.SafeFileStem(snap.ID)+backup.FileSuffix)
	if !isPathInsideDir(cliBackupsDir, destPath) {
		return errors.New("unsafe CLI backup destination path")
	}
	return writeCLIBackupAtomic(destPath, snap)
}

// syncSnapshotToCLIBackup writes a compatible, secret-free a4sx.backup/1 snapshot file
// into cliBackupsDir so saves from the Desktop App immediately appear in `a4sx backups`
// and can be restored via `a4sx restore`.
func syncSnapshotToCLIBackup(cliBackupsDir string, res SnapshotResult, meta Metadata) error {
	cliBackupsDir = strings.TrimSpace(cliBackupsDir)
	if cliBackupsDir == "" || strings.TrimSpace(res.ID) == "" {
		return nil
	}
	snap, ok := buildCLIBackupSnapshot(res, meta)
	if !ok {
		return nil
	}
	return writeCLIBackupSnapshotToDir(cliBackupsDir, snap)
}
