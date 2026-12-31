package sessionbackup

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	catalogSchemaVersion = 1
	catalogFileName      = "catalog.json"
	catalogBackupName    = "catalog.json.bak"
	catalogLockName      = "catalog.lock"
	snapshotsDirName     = "snapshots"
	maxNameLen           = 120
	maxPreviewTurns      = 20
	maxPreviewReadBytes  = 64 * 1024
	maxPreviewTurnChars  = 400
	lockTimeout          = 15 * time.Second
	lockRetryMin         = 2 * time.Millisecond
	lockRetryMax         = 12 * time.Millisecond
)

// writePrivateReplaceFn is the atomic replace primitive used by catalog and
// bridge writes; tests may override it to inject ENOSPC or mid-write crashes.
var writePrivateReplaceFn = fsx.WritePrivateReplace

var lockJitterSeq atomic.Uint64

type catalogDoc struct {
	Version int         `json:"version"`
	Items   []SavedItem `json:"items"`
}

// Catalog stores and indexes locally saved sessions and cells in a private directory.
type Catalog struct {
	mu            sync.Mutex
	dir           string
	catalogPath   string
	backupPath    string
	lockPath      string
	snapshotsDir  string
	cliBackupsDir string
	nowFn         func() time.Time
}

// NewCatalog creates a Catalog rooted at dir (typically "<appDataDir>/saved-sessions").
func NewCatalog(dir string) *Catalog {
	clean := filepath.Clean(dir)
	return &Catalog{
		dir:           clean,
		catalogPath:   filepath.Join(clean, catalogFileName),
		backupPath:    filepath.Join(clean, catalogBackupName),
		lockPath:      filepath.Join(clean, catalogLockName),
		snapshotsDir:  filepath.Join(clean, snapshotsDirName),
		cliBackupsDir: defaultCLIBackupsDir(clean),
		nowFn:         func() time.Time { return time.Now().UTC() },
	}
}

// Dir returns the root directory of the catalog.
func (c *Catalog) Dir() string { return c.dir }

// IndexPath returns the absolute/clean path to catalog.json.
func (c *Catalog) IndexPath() string { return c.catalogPath }

// SnapshotsDir returns the directory for catalog-managed snapshot files.
func (c *Catalog) SnapshotsDir() string { return c.snapshotsDir }

// List returns all saved items sorted newest-first, including any a4sx.backup/1
// backups written by `a4sx backup` (deduplicated cleanly by ID).
func (c *Catalog) List() ([]SavedItem, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var items []SavedItem
	err := c.withFileLock(false, func() error {
		doc, err := c.readDocLocked()
		if err != nil {
			return err
		}
		seen := make(map[string]bool, len(doc.Items))
		merged := make([]SavedItem, 0, len(doc.Items))
		for _, it := range doc.Items {
			if it.ID != "" {
				if seen[it.ID] {
					continue
				}
				seen[it.ID] = true
			}
			merged = append(merged, it)
		}
		if cliItems := c.scanCLIBackupsLocked(seen); len(cliItems) > 0 {
			merged = append(merged, cliItems...)
		}
		items = sortItemsNewestFirst(merged)
		return nil
	})
	return items, err
}

// Search returns saved items matching every whitespace-separated term in query
// against Name, Program, ComputerName, and Kind (case-insensitive).
func (c *Catalog) Search(query string) ([]SavedItem, error) {
	items, err := c.List()
	if err != nil {
		return nil, err
	}
	return FilterItems(items, query), nil
}

// FilterItems filters an in-memory slice of SavedItems by query.
func FilterItems(items []SavedItem, query string) []SavedItem {
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(terms) == 0 {
		out := make([]SavedItem, len(items))
		copy(out, items)
		return out
	}
	out := make([]SavedItem, 0, len(items))
	for _, it := range items {
		sk := EffectiveStorageKind(it)
		hay := strings.ToLower(it.Name + " " + it.Program + " " + it.ComputerName + " " + it.Kind + " " + sk + " " + StorageDisplayLabel(sk))
		matched := true
		for _, term := range terms {
			if !strings.Contains(hay, term) {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, it)
		}
	}
	return out
}

// Get returns a single saved item by ID.
func (c *Catalog) Get(id string) (SavedItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return SavedItem{}, ErrNotFound
	}
	items, err := c.List()
	if err != nil {
		return SavedItem{}, err
	}
	for _, it := range items {
		if it.ID == id {
			return it, nil
		}
	}
	return SavedItem{}, ErrNotFound
}

// Upsert validates and adds or replaces a saved item in the catalog atomically.
func (c *Catalog) Upsert(item SavedItem) (SavedItem, error) {
	return c.upsertWithHook(item, nil)
}

// upsertWithHook performs Upsert and, if postWriteLocked is non-nil, invokes it
// while still holding both the in-process mutex and the cross-process catalog.lock.
// This ensures CLI backup sync cannot race with concurrent Rename or Delete calls.
func (c *Catalog) upsertWithHook(item SavedItem, postWriteLocked func(cliDir string)) (SavedItem, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	normalized, err := c.normalizeForSave(item)
	if err != nil {
		return SavedItem{}, err
	}

	err = c.withFileLock(true, func() error {
		doc, err := c.readDocLocked()
		if err != nil {
			return err
		}
		replaced := false
		for i := range doc.Items {
			if doc.Items[i].ID == normalized.ID {
				doc.Items[i] = normalized
				replaced = true
				break
			}
		}
		if !replaced {
			doc.Items = append(doc.Items, normalized)
		}
		doc.Items = sortItemsNewestFirst(doc.Items)
		if err := c.writeDocLocked(doc); err != nil {
			return err
		}
		if postWriteLocked != nil && c.cliBackupsDir != "" {
			postWriteLocked(c.cliBackupsDir)
		}
		return nil
	})
	if err != nil {
		return SavedItem{}, err
	}
	return normalized, nil
}

// Rename changes the display name of an existing saved item atomically.
func (c *Catalog) Rename(id, newName string) (SavedItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return SavedItem{}, ErrNotFound
	}
	trimmed := strings.TrimSpace(newName)
	if trimmed == "" {
		return SavedItem{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidItem)
	}
	if len([]rune(trimmed)) > maxNameLen {
		return SavedItem{}, fmt.Errorf("%w: name is too long (maximum %d characters)", ErrInvalidItem, maxNameLen)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var updated SavedItem
	err := c.withFileLock(true, func() error {
		doc, err := c.readDocLocked()
		if err != nil {
			return err
		}
		idx := -1
		for i := range doc.Items {
			if doc.Items[i].ID == id {
				idx = i
				break
			}
		}
		if idx >= 0 {
			doc.Items[idx].Name = trimmed
			updated = doc.Items[idx]
			if err := c.writeDocLocked(doc); err != nil {
				return err
			}
			// Keep synced CLI backup file in sync if present.
			_, _, _ = c.renameCLIBackupLocked(id, trimmed)
			return nil
		}
		cliUpdated, found, cliErr := c.renameCLIBackupLocked(id, trimmed)
		if cliErr != nil {
			return cliErr
		}
		if !found {
			return ErrNotFound
		}
		updated = cliUpdated
		return nil
	})
	if err != nil {
		return SavedItem{}, err
	}
	return updated, nil
}

// Delete removes a saved item from the catalog.
// confirmed MUST be true; otherwise ErrConfirmationRequired is returned and nothing is modified.
// If the item's SnapshotPath is inside this catalog's snapshots/ folder, that snapshot file is removed too.
func (c *Catalog) Delete(id string, confirmed bool) error {
	if !confirmed {
		return ErrConfirmationRequired
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.withFileLock(true, func() error {
		doc, err := c.readDocLocked()
		if err != nil {
			return err
		}
		idx := -1
		for i := range doc.Items {
			if doc.Items[i].ID == id {
				idx = i
				break
			}
		}
		cliPath, _, _, cliFound := c.findCLIBackupByIDLocked(id)
		var cliBackupToRemove string
		if cliFound && isPathInsideDir(c.cliBackupsDir, cliPath) && checkNoSymlinkUnder(c.cliBackupsDir, cliPath) == nil {
			cliBackupToRemove = cliPath
		}
		if idx < 0 {
			if !cliFound {
				return ErrNotFound
			}
			if cliBackupToRemove != "" {
				_ = os.Remove(cliBackupToRemove)
			}
			return nil
		}
		var managedSnapshotToRemove string
		snapPath := strings.TrimSpace(doc.Items[idx].SnapshotPath)
		if snapPath != "" && c.isManagedSnapshotPath(snapPath) {
			managedSnapshotToRemove = snapPath
		}
		doc.Items = append(doc.Items[:idx], doc.Items[idx+1:]...)
		if err := c.writeDocLocked(doc); err != nil {
			return err
		}
		// Remove managed snapshot and synced CLI backup while still holding catalog.lock
		// so concurrent List/Rename/Upsert callers never observe a deleted item resurrecting
		// from backups/ or lose a newly-created file with the same path.
		if managedSnapshotToRemove != "" {
			_ = os.Remove(managedSnapshotToRemove)
		}
		if cliBackupToRemove != "" {
			_ = os.Remove(cliBackupToRemove)
		}
		return nil
	})
}

// Inspect returns metadata plus a safe preview of turns (when an unencrypted local snapshot is readable).
func (c *Catalog) Inspect(id string) (SavedItemDetail, error) {
	item, err := c.Get(id)
	if err != nil {
		return SavedItemDetail{}, err
	}
	detail := SavedItemDetail{Item: item}
	if item.Encrypted {
		detail.PreviewNote = "This saved copy is encrypted with your password. Its contents cannot be previewed until you unlock it."
		if item.SnapshotPath != "" {
			if checkNoSymlinkPath(item.SnapshotPath) == nil {
				if fi, statErr := os.Lstat(item.SnapshotPath); statErr == nil && fi.Mode().IsRegular() && fileInfoHardlinkCount(fi) <= 1 {
					detail.SnapshotAvailable = true
				}
			}
		}
		return detail, nil
	}
	snapPath := strings.TrimSpace(item.SnapshotPath)
	if snapPath == "" {
		detail.PreviewNote = "No local preview file is attached to this saved entry yet."
		return detail, nil
	}
	if checkNoSymlinkPath(snapPath) != nil {
		detail.PreviewNote = "The saved snapshot file was not found at its recorded location on this computer."
		return detail, nil
	}
	fi, err := os.Lstat(snapPath)
	if err != nil || !fi.Mode().IsRegular() || fileInfoHardlinkCount(fi) > 1 {
		detail.PreviewNote = "The saved snapshot file was not found at its recorded location on this computer."
		return detail, nil
	}
	detail.SnapshotAvailable = true
	turns, note := readPreviewTurns(snapPath)
	detail.PreviewTurns = turns
	detail.PreviewNote = note
	return detail, nil
}

func (c *Catalog) normalizeForSave(item SavedItem) (SavedItem, error) {
	item.Name = strings.TrimSpace(item.Name)
	if item.Name == "" {
		return SavedItem{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidItem)
	}
	if len([]rune(item.Name)) > maxNameLen {
		return SavedItem{}, fmt.Errorf("%w: name is too long (maximum %d characters)", ErrInvalidItem, maxNameLen)
	}
	kind, err := NormalizeKind(item.Kind)
	if err != nil {
		return SavedItem{}, err
	}
	item.Kind = kind

	prog, err := NormalizeProgram(item.Program)
	if err != nil {
		return SavedItem{}, err
	}
	item.Program = prog

	if strings.TrimSpace(item.StorageKind) != "" {
		sk, err := NormalizeStorageKind(item.StorageKind)
		if err != nil {
			return SavedItem{}, err
		}
		item.StorageKind = sk
	}
	if item.VersionCount < 0 {
		item.VersionCount = 0
	}
	if item.MaxVersions < 0 {
		item.MaxVersions = 0
	}
	if IsValidTimestamp(item.OldestVersionAt) {
		item.OldestVersionAt = item.OldestVersionAt.UTC()
	} else {
		item.OldestVersionAt = time.Time{}
	}
	if IsValidTimestamp(item.DeletesOn) {
		item.DeletesOn = item.DeletesOn.UTC()
	} else {
		item.DeletesOn = time.Time{}
	}
	if IsValidTimestamp(item.LastCheckedAt) {
		item.LastCheckedAt = item.LastCheckedAt.UTC()
	} else {
		item.LastCheckedAt = time.Time{}
	}
	if len(item.Versions) > 0 {
		vers := make([]SavedVersion, len(item.Versions))
		copy(vers, item.Versions)
		for i := range vers {
			if IsValidTimestamp(vers[i].SavedAt) {
				vers[i].SavedAt = vers[i].SavedAt.UTC()
			} else {
				vers[i].SavedAt = time.Time{}
			}
			if IsValidTimestamp(vers[i].DeletesOn) {
				vers[i].DeletesOn = vers[i].DeletesOn.UTC()
			} else {
				vers[i].DeletesOn = time.Time{}
			}
		}
		item.Versions = vers
	}

	if item.ID == "" {
		id, err := newRandomID()
		if err != nil {
			return SavedItem{}, err
		}
		item.ID = id
	}
	if !IsValidTimestamp(item.SavedAt) {
		now := c.nowFn().UTC()
		if !IsValidTimestamp(now) {
			now = time.Now().UTC()
		}
		item.SavedAt = now
	} else {
		item.SavedAt = item.SavedAt.UTC()
	}
	if item.SizeBytes < 0 {
		item.SizeBytes = 0
	}
	item.ComputerName = strings.TrimSpace(item.ComputerName)
	if item.ComputerName == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			item.ComputerName = strings.TrimSpace(h)
		} else {
			item.ComputerName = "This computer"
		}
	}
	return item, nil
}

func (c *Catalog) isManagedSnapshotPath(p string) bool {
	if strings.ContainsRune(p, 0) {
		return false
	}
	absSnap, err1 := filepath.Abs(p)
	absDir, err2 := filepath.Abs(c.snapshotsDir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absSnap)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	if err := checkNoSymlinkUnder(absDir, absSnap); err != nil {
		return false
	}
	return true
}

func (c *Catalog) withFileLock(createDir bool, fn func() error) error {
	if err := checkNoSymlinkPath(c.dir); err != nil {
		return fmt.Errorf("unsafe saved catalog directory: %w", err)
	}
	if createDir {
		if err := pf.MakedirsPrivate(c.dir); err != nil {
			return fmt.Errorf("create saved catalog directory: %w", err)
		}
	} else {
		if _, err := os.Lstat(c.dir); errors.Is(err, os.ErrNotExist) {
			return fn()
		}
	}
	f, err := pf.OpenNoFollow(c.lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open saved catalog lock: %w", err)
	}
	defer f.Close()

	deadline := time.Now().Add(lockTimeout)
	for {
		err = pf.LockNB(f.Fd())
		if err == nil {
			break
		}
		if !errors.Is(err, pf.ErrLocked) {
			return fmt.Errorf("lock saved catalog: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for saved catalog lock: %w", pf.ErrLocked)
		}
		span := uint64(lockRetryMax - lockRetryMin)
		seq := lockJitterSeq.Add(1)
		jitter := time.Duration((uint64(time.Now().UnixNano()) ^ uint64(os.Getpid()) ^ (seq * 2654435761)) % (span + 1))
		time.Sleep(lockRetryMin + jitter)
	}
	return fn()
}

func (c *Catalog) readBackupDocLocked() (catalogDoc, bool) {
	if c.backupPath == "" {
		return catalogDoc{}, false
	}
	raw, err := os.ReadFile(c.backupPath)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return catalogDoc{}, false
	}
	var doc catalogDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return catalogDoc{}, false
	}
	if doc.Version == 0 {
		doc.Version = catalogSchemaVersion
	}
	if doc.Items == nil {
		doc.Items = []SavedItem{}
	}
	return doc, true
}

func (c *Catalog) readDocLocked() (catalogDoc, error) {
	f, err := openSafeRegularRead(c.catalogPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if bak, ok := c.readBackupDocLocked(); ok {
				return bak, nil
			}
			return catalogDoc{Version: catalogSchemaVersion, Items: []SavedItem{}}, nil
		}
		return catalogDoc{}, fmt.Errorf("read saved catalog: %w", err)
	}
	defer f.Close()
	limit := maxInMemoryReadBytes
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return catalogDoc{}, fmt.Errorf("read saved catalog: %w", err)
	}
	if int64(len(raw)) > limit {
		return catalogDoc{}, fmt.Errorf("read saved catalog: file exceeds %s limit", FormatHumanSize(limit))
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		if bak, ok := c.readBackupDocLocked(); ok {
			return bak, nil
		}
		return catalogDoc{}, fmt.Errorf("%w: empty", ErrCorruptCatalog)
	}
	var doc catalogDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		if bak, ok := c.readBackupDocLocked(); ok {
			return bak, nil
		}
		return catalogDoc{}, fmt.Errorf("%w: %v", ErrCorruptCatalog, err)
	}
	if doc.Version == 0 {
		doc.Version = catalogSchemaVersion
	}
	if doc.Items == nil {
		doc.Items = []SavedItem{}
	}
	return doc, nil
}

func (c *Catalog) writeDocLocked(doc catalogDoc) error {
	doc.Version = catalogSchemaVersion
	if doc.Items == nil {
		doc.Items = []SavedItem{}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode saved catalog: %w", err)
	}
	raw = append(raw, '\n')
	suffix, err := newRandomID()
	if err != nil {
		suffix = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	tmp := c.catalogPath + "." + strconv.Itoa(os.Getpid()) + "." + suffix + ".tmp"
	if err := writePrivateReplaceFn(tmp, c.catalogPath, string(raw)); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return fmt.Errorf("write saved catalog: %w", err)
	}
	_ = syncDir(c.dir)
	// Best-effort separate-inode shadow backup so a later crash/truncation of
	// catalog.json can recover the last-known-good catalog automatically.
	if c.backupPath != "" {
		bakTmp := c.backupPath + "." + strconv.Itoa(os.Getpid()) + "." + suffix + ".tmp"
		if err := writePrivateReplaceFn(bakTmp, c.backupPath, string(raw)); err == nil {
			_ = syncDir(c.dir)
		}
	}
	return nil
}

func sortItemsNewestFirst(in []SavedItem) []SavedItem {
	out := make([]SavedItem, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		if !out[i].SavedAt.Equal(out[j].SavedAt) {
			return out[i].SavedAt.After(out[j].SavedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func newRandomID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func readPreviewTurns(path string) ([]PreviewTurn, string) {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return nil, "Could not open the local preview file."
	}
	defer f.Close()

	limited := io.LimitReader(f, maxPreviewReadBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, "Could not read the local preview file."
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, "This saved copy has no previewable messages."
	}

	// 0. Unwrap a4sx.backup/1 JSON snapshots created by `a4sx backup`.
	if unwrapped, ok := extractCLIBackupContent(trimmed); ok {
		trimmed = strings.TrimSpace(unwrapped)
		if trimmed == "" {
			return nil, "This saved copy has no previewable messages."
		}
	}

	// 1. Try structured JSON: {"turns":[...]} or {"messages":[...]} or [...]
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if turns := parseStructuredTurns(trimmed); len(turns) > 0 {
			return turns, ""
		}
	}

	// 2. Try JSONL (one JSON object per line, as used by Claude Code / Codex transcripts)
	var turns []PreviewTurn
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	for sc.Scan() && len(turns) < maxPreviewTurns {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if t, ok := parseTurnLine(line); ok {
			turns = append(turns, t)
		}
	}
	if len(turns) > 0 {
		return turns, ""
	}

	// 3. Fallback: plain text preview snippet
	snippet := truncateRunes(trimmed, maxPreviewTurnChars)
	return []PreviewTurn{{Role: "preview", Text: snippet}}, ""
}

func parseStructuredTurns(raw string) []PreviewTurn {
	var wrapper struct {
		Turns    []PreviewTurn `json:"turns"`
		Messages []struct {
			Role      string `json:"role"`
			Content   any    `json:"content"`
			Text      string `json:"text"`
			Timestamp string `json:"timestamp"`
			Info      *struct {
				Role string `json:"role"`
			} `json:"info"`
			Parts []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err == nil {
		if len(wrapper.Turns) > 0 {
			return capAndCleanTurns(wrapper.Turns)
		}
		if len(wrapper.Messages) > 0 {
			out := make([]PreviewTurn, 0, len(wrapper.Messages))
			for _, m := range wrapper.Messages {
				role := m.Role
				if role == "" && m.Info != nil {
					role = m.Info.Role
				}
				txt := strings.TrimSpace(m.Text)
				if txt == "" {
					txt = extractContentText(m.Content)
				}
				if txt == "" && len(m.Parts) > 0 {
					var parts []string
					for _, p := range m.Parts {
						if s := strings.TrimSpace(p.Text); s != "" {
							parts = append(parts, s)
						}
					}
					txt = strings.Join(parts, "\n")
				}
				if txt == "" {
					continue
				}
				out = append(out, PreviewTurn{
					Role:      cleanRole(role),
					Text:      truncateRunes(txt, maxPreviewTurnChars),
					Timestamp: strings.TrimSpace(m.Timestamp),
				})
				if len(out) >= maxPreviewTurns {
					break
				}
			}
			return out
		}
	}
	var arr []PreviewTurn
	if err := json.Unmarshal([]byte(raw), &arr); err == nil && len(arr) > 0 {
		return capAndCleanTurns(arr)
	}
	return nil
}

func parseTurnLine(line string) (PreviewTurn, bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return PreviewTurn{}, false
	}
	typ, _ := obj["type"].(string)
	src, _ := obj["source"].(string)
	if typ == "session_meta" || typ == "session_header" || (typ == "SYSTEM_MESSAGE" && src == "SYSTEM") {
		return PreviewTurn{}, false
	}
	role, _ := obj["role"].(string)
	ts, _ := obj["timestamp"].(string)
	if ts == "" {
		ts, _ = obj["created_at"].(string)
	}
	txt := ""
	// Native Grok updates.jsonl JSON-RPC envelope
	if params, ok := obj["params"].(map[string]any); ok {
		if upd, ok := params["update"].(map[string]any); ok {
			su, _ := upd["sessionUpdate"].(string)
			switch strings.ToLower(strings.TrimSpace(su)) {
			case "user_message_chunk", "user_message":
				role = "user"
			case "agent_message_chunk", "assistant_message_chunk", "agent_message":
				role = "assistant"
			}
			txt = extractContentText(upd["content"])
		}
	}
	if txt == "" {
		if msg, ok := obj["message"].(map[string]any); ok {
			if r, ok := msg["role"].(string); ok && r != "" {
				role = r
			}
			txt = extractContentText(msg["content"])
		}
	}
	if txt == "" {
		if payload, ok := obj["payload"].(map[string]any); ok {
			if r, ok := payload["role"].(string); ok && r != "" {
				role = r
			}
			if txt = extractContentText(payload["content"]); txt == "" {
				if m, ok := payload["message"].(string); ok {
					txt = strings.TrimSpace(m)
					if role == "" {
						if pt, _ := payload["type"].(string); strings.Contains(strings.ToLower(pt), "user") {
							role = "user"
						} else {
							role = "assistant"
						}
					}
				}
			}
		}
	}
	if txt == "" {
		if s, ok := obj["text"].(string); ok {
			txt = strings.TrimSpace(s)
		}
		if txt == "" {
			txt = extractContentText(obj["content"])
		}
	}
	if txt == "" {
		return PreviewTurn{}, false
	}
	txt = stripSystemReminders(txt)
	if txt == "" {
		return PreviewTurn{}, false
	}
	if role == "" {
		if src != "" {
			role = src
		} else {
			role = typ
		}
	}
	return PreviewTurn{
		Role:      cleanRole(role),
		Text:      truncateRunes(txt, maxPreviewTurnChars),
		Timestamp: strings.TrimSpace(ts),
	}, true
}

func extractContentText(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if s, ok := x["text"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		if s, ok := x["content"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		return ""
	case []any:
		var parts []string
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func capAndCleanTurns(in []PreviewTurn) []PreviewTurn {
	out := make([]PreviewTurn, 0, min(len(in), maxPreviewTurns))
	for _, t := range in {
		txt := strings.TrimSpace(stripSystemReminders(t.Text))
		if txt == "" {
			continue
		}
		out = append(out, PreviewTurn{
			Role:      cleanRole(t.Role),
			Text:      truncateRunes(txt, maxPreviewTurnChars),
			Timestamp: strings.TrimSpace(t.Timestamp),
		})
		if len(out) >= maxPreviewTurns {
			break
		}
	}
	return out
}

func cleanRole(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "user", "you", "human", "user_input", "user_explicit", "user_message_chunk":
		return "You"
	case "assistant", "ai", "model", "planner_response", "agent_message_chunk":
		return "Assistant"
	case "system", "system_message":
		return "System"
	default:
		if strings.TrimSpace(r) == "" {
			return "Message"
		}
		return strings.TrimSpace(r)
	}
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
