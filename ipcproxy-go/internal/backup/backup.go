// Package backup implements private, cross-OS session and cell snapshots for
// `a4sx backup`, `a4sx backups`, and `a4sx restore`.
//
// Fixed safety rules:
//   - Private only (0700 dirs, 0600 files on POSIX; per-user state dir on Windows).
//   - Never copies keys, tokens, sign-ins, or invite codes (enforced on save and restore).
//   - Never overwrites or deletes without asking, and never touches a running chat.
package backup

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

const (
	// SchemaVersion identifies the on-disk backup snapshot format shared across Go and Python CLIs.
	SchemaVersion = "a4sx.backup/1"
	// FileSuffix is the filename suffix used for stored backups in the private local library.
	FileSuffix = ".a4sx-backup.json"
	// MaxFileBytes caps individual captured conversation files to avoid runaway copies.
	MaxFileBytes = 64 * 1024 * 1024
)

// Exact plain-English user-facing strings (shared with the app).
const (
	TextPrivacySaved      = "Saved on this computer only. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too. We remove keys and tokens we recognise from this copy. Check it before you rely on that."
	TextPrivacyToFile     = "Saved to this file on this computer. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too."
	TextOverwritePrompt   = "Already exists: %s. Overwrite it? [y/N]: "
	TextOverwriteRefused  = "Nothing was overwritten. Pass --yes to replace %s, or pick a different folder with --dest."
	TextRunningRefused    = "That cell is running right now. Bringing back never touches a running chat. Stop or detach it first, or bring it back with a new name or folder."
	TextRestoredAsCell    = "Restored as a cell with a fresh identity. Your a4sx keys and program sign-ins are never included; sign in or attach to reconnect."
	TextRestoredPlain     = "Restored as plain chat files. Nothing running was touched."
	TextProgramLimitation = "Saved the conversation files so you can open them in %s. Continuing directly inside %s is not automatic yet."
	TextSafetyRule        = "Nothing is overwritten or deleted without asking. Bringing back never touches a running chat."
	TextEmptyList         = "No saved chats or cells yet. Run 'a4sx backup <name-or-file>' to save one."
	TextEmptySearch       = "No saved chats or cells match %q."
)

// CellMeta stores only non-secret cell settings (never keys, tokens, or sign-ins).
type CellMeta struct {
	Name            string `json:"name"`
	MeshID          string `json:"mesh_id,omitempty"`
	MeshName        string `json:"mesh_name,omitempty"`
	Wake            string `json:"wake,omitempty"`
	SlowDownReplies bool   `json:"slow_down_replies"`
	Autostart       bool   `json:"autostart,omitempty"`
	Follow          bool   `json:"follow,omitempty"`
	RulesJSON       string `json:"rules_json,omitempty"`
}

// SnapshotFile is one conversation or settings file inside a snapshot.
type SnapshotFile struct {
	RelPath string `json:"rel_path"`
	Content string `json:"content"`
	Size    int64  `json:"size"`
}

// Snapshot is the on-disk representation of a saved chat or cell.
type Snapshot struct {
	Schema          string         `json:"schema"`
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Kind            string         `json:"kind"` // "cell" or "chat"
	Program         string         `json:"program"`
	ProgramLabel    string         `json:"program_label"`
	CreatedAt       string         `json:"created_at"`
	Computer        string         `json:"computer"`
	OS              string         `json:"os"`
	PrivateOnly     bool           `json:"private_only"`
	KeysCopied      bool           `json:"keys_copied"`
	SecretsStripped int            `json:"secrets_stripped"`
	Cell            *CellMeta      `json:"cell,omitempty"`
	Files           []SnapshotFile `json:"files"`
	SizeBytes       int64          `json:"size_bytes"`
}

// Summary is a lightweight listing row returned by `a4sx backups`.
type Summary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Program      string `json:"program"`
	ProgramLabel string `json:"program_label"`
	CreatedAt    string `json:"created_at"`
	SizeBytes    int64  `json:"size_bytes"`
	Computer     string `json:"computer"`
	Path         string `json:"path"`
}

// CellInput carries non-secret metadata for a cell being backed up.
type CellInput struct {
	Name            string
	MeshID          string
	MeshName        string
	Program         string
	Wake            string
	SlowDownReplies bool
	Autostart       bool
	Follow          bool
	RulesJSON       string
	TranscriptPath  string
}

// CreateOptions configures Create.
type CreateOptions struct {
	StoreDir    string
	ToFile      string
	Name        string
	Kind        string // "cell" or "chat"
	Program     string
	SourceFile  string
	Cell        *CellInput
	Computer    string
	Now         time.Time
	OverwriteOK bool
	Confirm     func(path string) (bool, error)
}

// CreateResult describes a saved snapshot.
type CreateResult struct {
	Snapshot    *Snapshot `json:"snapshot"`
	Path        string    `json:"path"`
	PrivacyLine string    `json:"privacy"`
}

// NativeRestoreInput carries a validated snapshot to a native harness restore adapter
// (for example, sessionbackup.RestoreSession) when DestDir is not explicitly overridden.
type NativeRestoreInput struct {
	Snapshot     *Snapshot
	SnapshotPath string
	Mode         string // "cell" or "plain"
	Program      string
	ProgramLabel string
	StateRoot    string
	WorkDir      string
	Yes          bool
}

// NativeRestoreOutput describes the native harness session written by NativeRestore.
type NativeRestoreOutput struct {
	SessionID         string
	RestoredPath      string
	CellSlotDir       string
	TurnsRestored     int
	LaunchCommand     []string
	LimitationNote    string
	FreshKeysRequired bool
	Files             []string
}

// RestoreOptions configures Restore.
type RestoreOptions struct {
	StoreDir      string
	IDOrFile      string
	Mode          string // "", "cell", or "plain"
	Program       string
	DestDir       string
	StateRoot     string
	Yes           bool
	Confirm       func(path string) (bool, error)
	RunningNames  map[string]bool
	NativeRestore func(NativeRestoreInput) (*NativeRestoreOutput, error)
}

// RestoreResult describes what Restore wrote.
type RestoreResult struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Mode            string   `json:"mode"`
	Program         string   `json:"program"`
	ProgramLabel    string   `json:"program_label"`
	DestDir         string   `json:"dest_dir"`
	Files           []string `json:"files"`
	NewKeysRequired bool     `json:"new_keys_required"`
	KeysCopied      bool     `json:"keys_copied"`
	Notice          string   `json:"notice"`
	Limitation      string   `json:"limitation,omitempty"`
	HarnessRestored bool     `json:"harness_restored,omitempty"`
	SessionID       string   `json:"session_id,omitempty"`
	RestoredPath    string   `json:"restored_path,omitempty"`
	CellSlotDir     string   `json:"cell_slot_dir,omitempty"`
	LaunchCommand   []string `json:"launch_command,omitempty"`
}

// ErrOverwriteRefused is returned when a target exists and the user did not approve replacing it.
var ErrOverwriteRefused = errors.New("overwrite refused")

// ErrRunningCell is returned when restoring as a cell while that cell is currently running.
var ErrRunningCell = errors.New("cell is running")

var extraSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{12,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{12,}\b`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
	regexp.MustCompile(`\bxai-[A-Za-z0-9_-]{16,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	regexp.MustCompile(`(?i)\ba4sx_(?:inv|invite|pair|pairing|tok|token|key|sec|secret)_[A-Za-z0-9_-]+\b`),
	regexp.MustCompile(`(?i)\bmesh-join-[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`(?i)\b(invite[_-]?code|pairing[_-]?code|setup[-_]?token|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|auth[_-]?token|client[_-]?secret|password)\s*([:=])\s*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)`),
}

// ScrubText removes keys, tokens, sign-ins, and invite codes from s and returns
// the scrubbed text plus the number of replacements made.
func ScrubText(s string) (string, int) {
	if s == "" {
		return "", 0
	}
	count := 0
	out := redact.Text(s)
	if out != s {
		count++
	}
	for _, re := range extraSecretPatterns {
		if re.NumSubexp() >= 2 {
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				count++
				sub := re.FindStringSubmatch(m)
				if len(sub) >= 3 {
					return sub[1] + sub[2] + "[removed]"
				}
				return "[removed]"
			})
		} else {
			out = re.ReplaceAllStringFunc(out, func(string) string {
				count++
				return "[removed]"
			})
		}
	}
	return out, count
}

var secretBasenames = map[string]bool{
	"keys":             true,
	"session":          true,
	"mesh-join.key":    true,
	"credentials.json": true,
	"auth.json":        true,
	"token":            true,
	"tokens.json":      true,
	".env":             true,
	"id_rsa":           true,
	"id_ed25519":       true,
}

// IsSecretFilename reports whether a filename looks like a key, token, sign-in, or invite file.
func IsSecretFilename(name string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(name, "\\", "/")))
	if secretBasenames[base] {
		return true
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, kw := range []string{"invite-code", "invite_code", "setup-token", "setup_token", "secret", "credential"} {
		if strings.Contains(base, kw) {
			return true
		}
	}
	return false
}

// StoreDir returns the private local backup directory under stateRoot.
func StoreDir(stateRoot string) string {
	return filepath.Join(stateRoot, "backups")
}

// DefaultRestoreDir returns a safe default destination directory under stateRoot.
func DefaultRestoreDir(stateRoot, name, id string) string {
	stem := SafeFileStem(name)
	shortID := SafeFileStem(id)
	if len(shortID) > 16 {
		shortID = shortID[len(shortID)-16:]
	}
	if stem == "" {
		stem = "restored"
	}
	if shortID != "" {
		return filepath.Join(stateRoot, "restored", stem+"-"+shortID)
	}
	return filepath.Join(stateRoot, "restored", stem)
}

var winReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// SafeFileStem produces a single path component safe on Linux, macOS, and Windows.
func SafeFileStem(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 32 || r == 127:
			continue
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('-')
		case unicode.IsSpace(r):
			b.WriteByte('-')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ". -")
	if out == "" {
		return "backup"
	}
	upper := strings.ToUpper(out)
	if dot := strings.IndexByte(upper, '.'); dot >= 0 {
		upper = upper[:dot]
	}
	if winReservedNames[upper] {
		out = "_" + out
	}
	if len(out) > 64 {
		out = strings.TrimRight(out[:64], ". -")
	}
	if out == "" {
		return "backup"
	}
	return out
}

// ValidateRelPath verifies rel is a safe relative slash-separated path with no traversal,
// no drive letters, no UNC prefix, and no secret filenames.
func ValidateRelPath(rel string) (string, error) {
	if rel == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(rel, 0) {
		return "", errors.New("invalid NUL byte in path")
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("absolute path not allowed: %q", rel)
	}
	if len(rel) >= 2 && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z')) && rel[1] == ':' {
		return "", fmt.Errorf("drive path not allowed: %q", rel)
	}
	norm := strings.ReplaceAll(rel, `\`, "/")
	parts := strings.Split(norm, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("parent directory traversal not allowed: %q", rel)
		}
		if strings.ContainsAny(p, `<>:"|?*`) {
			return "", fmt.Errorf("invalid filename character in %q", rel)
		}
		upper := strings.ToUpper(p)
		if dot := strings.IndexByte(upper, '.'); dot >= 0 {
			upper = upper[:dot]
		}
		if winReservedNames[upper] {
			return "", fmt.Errorf("reserved Windows filename not allowed: %q", rel)
		}
		if IsSecretFilename(p) {
			return "", fmt.Errorf("secret file not allowed in backup: %q", rel)
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", errors.New("empty relative path")
	}
	joined := strings.Join(cleanParts, "/")
	if IsSecretFilename(joined) {
		return "", fmt.Errorf("secret file not allowed in backup: %q", rel)
	}
	return joined, nil
}

// NormalizeProgram maps user input or path hints to a canonical program ID and plain label.
func NormalizeProgram(raw string) (string, string) {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case "claude", "claude-code", "claude_code", "claude code", "claudecode", "cc":
		return "claude-code", "Claude Code"
	case "codex", "codex-cli", "codex_cli", "codex-desktop", "openai-codex", "openai codex":
		return "codex", "Codex"
	case "opencode", "open-code", "open_code", "open code":
		return "opencode", "OpenCode"
	case "grok", "grok-build", "grok_build", "grok-cli", "grok-desktop":
		return "grok", "Grok"
	case "antigravity", "antigravity-desktop", "agy":
		return "antigravity", "Antigravity"
	case "", "unknown":
		return "unknown", "Chat"
	default:
		return k, raw
	}
}

// DetectProgramFromPath infers a program ID from a transcript file path.
func DetectProgramFromPath(path string) (string, string) {
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	switch {
	case strings.Contains(low, "/.claude/") || strings.Contains(low, "claude-code"):
		return NormalizeProgram("claude-code")
	case strings.Contains(low, "/.codex/") || strings.Contains(low, "/codex/"):
		return NormalizeProgram("codex")
	case strings.Contains(low, "/opencode/") || strings.Contains(low, "/.opencode/"):
		return NormalizeProgram("opencode")
	case strings.Contains(low, "/.grok/") || strings.Contains(low, "/grok/"):
		return NormalizeProgram("grok")
	case strings.Contains(low, "/antigravity/") || strings.Contains(low, "/.gemini/"):
		return NormalizeProgram("antigravity")
	default:
		return NormalizeProgram("")
	}
}

func newID(now time.Time) string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(buf[:])
}

func writePrivateAtomic(path string, data []byte) error {
	if err := checkNoSymlinkPath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".a4sx-backup-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := pf.Replace(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Create saves a private snapshot of a chat or cell, stripping all secrets.
func Create(opts CreateOptions) (*CreateResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	host := opts.Computer
	if host == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			host = h
		} else {
			host = "this-computer"
		}
	}
	kind := opts.Kind
	if kind == "" {
		if opts.Cell != nil {
			kind = "cell"
		} else {
			kind = "chat"
		}
	}
	progID, progLabel := NormalizeProgram(opts.Program)
	if progID == "unknown" && opts.Cell != nil && opts.Cell.Program != "" {
		progID, progLabel = NormalizeProgram(opts.Cell.Program)
	}
	if progID == "unknown" && opts.SourceFile != "" {
		progID, progLabel = DetectProgramFromPath(opts.SourceFile)
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" && opts.Cell != nil {
		name = opts.Cell.Name
	}
	if name == "" && opts.SourceFile != "" {
		base := filepath.Base(opts.SourceFile)
		name = strings.TrimSuffix(base, filepath.Ext(base))
	}
	if name == "" {
		name = "saved-chat"
	}

	totalStripped := 0
	var files []SnapshotFile
	addSourceFile := func(src string) error {
		if src == "" {
			return nil
		}
		if IsSecretFilename(src) {
			return fmt.Errorf("cannot back up %q: your a4sx keys and program sign-ins are never included", filepath.Base(src))
		}
		if err := checkNoSymlinkPath(src); err != nil {
			return err
		}
		info, err := os.Lstat(src)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return fmt.Errorf("%q is a folder; pass a chat file or cell name", src)
		}
		raw, err := readSafeRegularFile(src, MaxFileBytes)
		if err != nil {
			return err
		}
		clean, n := ScrubText(string(raw))
		totalStripped += n
		rel := SafeFileStem(strings.TrimSuffix(filepath.Base(src), filepath.Ext(src))) + filepath.Ext(src)
		rel, err = ValidateRelPath(rel)
		if err != nil {
			rel = "chat.jsonl"
		}
		files = append(files, SnapshotFile{
			RelPath: rel,
			Content: clean,
			Size:    int64(len(clean)),
		})
		return nil
	}

	if opts.SourceFile != "" {
		if err := addSourceFile(opts.SourceFile); err != nil {
			return nil, err
		}
	}

	var cellMeta *CellMeta
	if opts.Cell != nil {
		rulesClean, n := ScrubText(opts.Cell.RulesJSON)
		totalStripped += n
		cellMeta = &CellMeta{
			Name:            opts.Cell.Name,
			MeshID:          opts.Cell.MeshID,
			MeshName:        opts.Cell.MeshName,
			Wake:            opts.Cell.Wake,
			SlowDownReplies: opts.Cell.SlowDownReplies,
			Autostart:       opts.Cell.Autostart,
			Follow:          opts.Cell.Follow,
			RulesJSON:       rulesClean,
		}
		if opts.Cell.TranscriptPath != "" && opts.SourceFile == "" {
			if err := addSourceFile(opts.Cell.TranscriptPath); err != nil {
				return nil, err
			}
		}
	}

	var sizeBytes int64
	for _, f := range files {
		sizeBytes += f.Size
	}
	if cellMeta != nil {
		sizeBytes += int64(len(cellMeta.RulesJSON))
	}

	snap := &Snapshot{
		Schema:          SchemaVersion,
		ID:              newID(now),
		Name:            name,
		Kind:            kind,
		Program:         progID,
		ProgramLabel:    progLabel,
		CreatedAt:       now.UTC().Format(time.RFC3339),
		Computer:        host,
		OS:              runtime.GOOS,
		PrivateOnly:     true,
		KeysCopied:      false,
		SecretsStripped: totalStripped,
		Cell:            cellMeta,
		Files:           files,
		SizeBytes:       sizeBytes,
	}

	payload, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	if snap.SizeBytes == 0 {
		snap.SizeBytes = int64(len(payload))
		payload, _ = json.MarshalIndent(snap, "", "  ")
		payload = append(payload, '\n')
	}

	destPath := opts.ToFile
	privacy := TextPrivacySaved
	if destPath != "" {
		privacy = TextPrivacyToFile
		if pathExists(destPath) && !opts.OverwriteOK {
			if opts.Confirm == nil {
				return nil, fmt.Errorf("%w: %s", ErrOverwriteRefused, destPath)
			}
			ok, err := opts.Confirm(destPath)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w: %s", ErrOverwriteRefused, destPath)
			}
		}
	} else {
		if opts.StoreDir == "" {
			return nil, errors.New("backup store directory is empty")
		}
		destPath = filepath.Join(opts.StoreDir, snap.ID+FileSuffix)
	}

	if err := writePrivateAtomic(destPath, payload); err != nil {
		return nil, err
	}
	return &CreateResult{
		Snapshot:    snap,
		Path:        destPath,
		PrivacyLine: privacy,
	}, nil
}

// List returns all saved snapshots in storeDir (plus any non-duplicate entries in the
// sibling Desktop App saved-sessions/catalog.json), newest first, optionally filtered by search.
func List(storeDir, search string) ([]Summary, error) {
	q := strings.ToLower(strings.TrimSpace(search))
	var out []Summary
	seen := make(map[string]bool)

	if err := checkNoSymlinkPath(storeDir); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(storeDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), FileSuffix) {
			continue
		}
		p := filepath.Join(storeDir, e.Name())
		raw, err := readSafeRegularFile(p, MaxFileBytes+(2*1024*1024))
		if err != nil {
			continue
		}
		var snap Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil || snap.Schema != SchemaVersion {
			continue
		}
		if snap.ID != "" {
			if seen[snap.ID] {
				continue
			}
			seen[snap.ID] = true
		}
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{
				snap.ID, snap.Name, snap.Kind, snap.Program, snap.ProgramLabel, snap.Computer,
			}, " "))
			if snap.Cell != nil {
				hay += " " + strings.ToLower(snap.Cell.MeshName+" "+snap.Cell.MeshID)
			}
			if !strings.Contains(hay, q) {
				continue
			}
		}
		size := snap.SizeBytes
		if size == 0 {
			size = int64(len(raw))
		}
		out = append(out, Summary{
			ID:           snap.ID,
			Name:         snap.Name,
			Kind:         snap.Kind,
			Program:      snap.Program,
			ProgramLabel: snap.ProgramLabel,
			CreatedAt:    snap.CreatedAt,
			SizeBytes:    size,
			Computer:     snap.Computer,
			Path:         p,
		})
	}

	if catItems := readSiblingCatalogSummaries(storeDir, seen, q); len(catItems) > 0 {
		out = append(out, catItems...)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

type appCatalogDoc struct {
	Version int              `json:"version"`
	Items   []appCatalogItem `json:"items"`
}

type appCatalogItem struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Program      string `json:"program"`
	SavedAt      string `json:"saved_at"`
	SizeBytes    int64  `json:"size_bytes"`
	ComputerName string `json:"computer_name"`
	SnapshotPath string `json:"snapshot_path"`
	Encrypted    bool   `json:"encrypted"`
}

func siblingCatalogPath(storeDir string) string {
	clean := filepath.Clean(storeDir)
	if !strings.EqualFold(filepath.Base(clean), "backups") {
		return ""
	}
	parent := filepath.Dir(clean)
	if parent == "" || parent == clean {
		return ""
	}
	return filepath.Join(parent, "saved-sessions", "catalog.json")
}

func readSiblingCatalogDoc(storeDir string) (appCatalogDoc, string, bool) {
	catPath := siblingCatalogPath(storeDir)
	if catPath == "" {
		return appCatalogDoc{}, "", false
	}
	raw, err := readSafeRegularFile(catPath, MaxFileBytes)
	if err != nil {
		return appCatalogDoc{}, "", false
	}
	var doc appCatalogDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return appCatalogDoc{}, "", false
	}
	return doc, catPath, true
}

func readSiblingCatalogSummaries(storeDir string, seen map[string]bool, q string) []Summary {
	doc, catPath, ok := readSiblingCatalogDoc(storeDir)
	if !ok {
		return nil
	}
	var out []Summary
	for _, it := range doc.Items {
		id := strings.TrimSpace(it.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		kind := "chat"
		if strings.EqualFold(strings.TrimSpace(it.Kind), "cell") {
			kind = "cell"
		}
		progID, progLabel := NormalizeProgram(it.Program)
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{
				id, it.Name, kind, progID, progLabel, it.ComputerName,
			}, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		p := strings.TrimSpace(it.SnapshotPath)
		if p == "" {
			p = catPath
		}
		out = append(out, Summary{
			ID:           id,
			Name:         it.Name,
			Kind:         kind,
			Program:      progID,
			ProgramLabel: progLabel,
			CreatedAt:    it.SavedAt,
			SizeBytes:    it.SizeBytes,
			Computer:     it.ComputerName,
			Path:         p,
		})
	}
	return out
}

func loadSummary(storeDir string, it Summary) (*Snapshot, string, error) {
	if strings.HasSuffix(it.Path, FileSuffix) {
		return loadFile(it.Path)
	}
	return loadFromSiblingCatalog(storeDir, it.ID)
}

func loadFromSiblingCatalog(storeDir, id string) (*Snapshot, string, error) {
	doc, catPath, ok := readSiblingCatalogDoc(storeDir)
	if !ok {
		return nil, "", fmt.Errorf("no saved backup found for %q; run 'a4sx backups' to see what is saved", id)
	}
	for _, it := range doc.Items {
		if strings.TrimSpace(it.ID) != id {
			continue
		}
		if it.Encrypted {
			return nil, "", fmt.Errorf("saved backup %q is encrypted; unlock it in the app first", id)
		}
		kind := "chat"
		if strings.EqualFold(strings.TrimSpace(it.Kind), "cell") {
			kind = "cell"
		}
		progID, progLabel := NormalizeProgram(it.Program)
		var files []SnapshotFile
		totalStripped := 0
		snapPath := strings.TrimSpace(it.SnapshotPath)
		if snapPath != "" && !IsSecretFilename(snapPath) {
			if raw, err := readSafeRegularFile(snapPath, MaxFileBytes); err == nil {
				clean, n := ScrubText(string(raw))
				totalStripped += n
				rel := SafeFileStem(strings.TrimSuffix(filepath.Base(snapPath), filepath.Ext(snapPath))) + filepath.Ext(snapPath)
				if validRel, err := ValidateRelPath(rel); err == nil {
					rel = validRel
				} else {
					rel = "chat.jsonl"
				}
				files = append(files, SnapshotFile{
					RelPath: rel,
					Content: clean,
					Size:    int64(len(clean)),
				})
			}
		}
		var cellMeta *CellMeta
		if kind == "cell" {
			cellMeta = &CellMeta{Name: it.Name}
		}
		snap := &Snapshot{
			Schema:          SchemaVersion,
			ID:              id,
			Name:            it.Name,
			Kind:            kind,
			Program:         progID,
			ProgramLabel:    progLabel,
			CreatedAt:       it.SavedAt,
			Computer:        it.ComputerName,
			OS:              runtime.GOOS,
			PrivateOnly:     true,
			KeysCopied:      false,
			SecretsStripped: totalStripped,
			Cell:            cellMeta,
			Files:           files,
			SizeBytes:       it.SizeBytes,
		}
		outPath := snapPath
		if outPath == "" {
			outPath = catPath
		}
		return snap, outPath, nil
	}
	return nil, "", fmt.Errorf("no saved backup found for %q; run 'a4sx backups' to see what is saved", id)
}

// Load resolves idOrFile as a file path, exact backup ID, unique ID prefix, or exact name (latest version).
func Load(storeDir, idOrFile string) (*Snapshot, string, error) {
	idOrFile = strings.TrimSpace(idOrFile)
	if idOrFile == "" {
		return nil, "", errors.New("give a saved backup ID, name, or file path")
	}
	if info, err := os.Lstat(idOrFile); err == nil && !info.IsDir() {
		raw, err := readSafeRegularFile(idOrFile, MaxFileBytes+(2*1024*1024))
		if err != nil {
			return nil, "", err
		}
		var snap Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil || snap.Schema != SchemaVersion {
			return nil, "", fmt.Errorf("%q is not a valid a4sx backup file", idOrFile)
		}
		return &snap, idOrFile, nil
	}
	items, err := List(storeDir, "")
	if err != nil {
		return nil, "", err
	}
	var prefixMatches []Summary
	var nameMatches []Summary
	for _, it := range items {
		if it.ID == idOrFile {
			return loadSummary(storeDir, it)
		}
		if strings.HasPrefix(it.ID, idOrFile) {
			prefixMatches = append(prefixMatches, it)
		}
		if strings.EqualFold(it.Name, idOrFile) {
			nameMatches = append(nameMatches, it)
		}
	}
	if len(prefixMatches) == 1 {
		return loadSummary(storeDir, prefixMatches[0])
	}
	if len(prefixMatches) > 1 {
		return nil, "", fmt.Errorf("more than one saved backup starts with %q; pass the full ID from 'a4sx backups'", idOrFile)
	}
	if len(nameMatches) >= 1 {
		return loadSummary(storeDir, nameMatches[0])
	}
	return nil, "", fmt.Errorf("no saved backup found for %q; run 'a4sx backups' to see what is saved", idOrFile)
}

func loadFile(path string) (*Snapshot, string, error) {
	raw, err := readSafeRegularFile(path, MaxFileBytes+(2*1024*1024))
	if err != nil {
		return nil, "", err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil || snap.Schema != SchemaVersion {
		return nil, "", fmt.Errorf("%q is not a valid a4sx backup file", path)
	}
	return &snap, path, nil
}

// Restore safely restores a snapshot to DestDir (or native harness session dirs
// via opts.NativeRestore when DestDir is empty) without touching running chats
// or overwriting without asking.
func Restore(opts RestoreOptions) (*RestoreResult, error) {
	snap, snapPath, err := Load(opts.StoreDir, opts.IDOrFile)
	if err != nil {
		return nil, err
	}
	mode := opts.Mode
	if mode == "" {
		if snap.Kind == "cell" {
			mode = "cell"
		} else {
			mode = "plain"
		}
	}
	if mode != "cell" && mode != "plain" {
		return nil, fmt.Errorf("unknown restore mode %q (use --as-cell or --plain)", mode)
	}

	if mode == "cell" {
		cellName := snap.Name
		if snap.Cell != nil && snap.Cell.Name != "" {
			cellName = snap.Cell.Name
		}
		if opts.RunningNames[strings.ToLower(cellName)] {
			return nil, ErrRunningCell
		}
	}

	progID, progLabel := snap.Program, snap.ProgramLabel
	if opts.Program != "" {
		progID, progLabel = NormalizeProgram(opts.Program)
	}
	if progID == "" {
		progID, progLabel = NormalizeProgram("")
	}

	// Validate all relative paths before any native or fallback restore writes.
	for _, f := range snap.Files {
		if _, err := ValidateRelPath(f.RelPath); err != nil {
			return nil, fmt.Errorf("unsafe path in backup: %w", err)
		}
	}

	if strings.TrimSpace(opts.DestDir) == "" && opts.NativeRestore != nil {
		nativeOut, nativeErr := opts.NativeRestore(NativeRestoreInput{
			Snapshot:     snap,
			SnapshotPath: snapPath,
			Mode:         mode,
			Program:      progID,
			ProgramLabel: progLabel,
			StateRoot:    opts.StateRoot,
			Yes:          opts.Yes,
		})
		if nativeErr != nil {
			return nil, nativeErr
		}
		if nativeOut != nil && strings.TrimSpace(nativeOut.RestoredPath) != "" {
			written := nativeOut.Files
			if len(written) == 0 {
				written = []string{nativeOut.RestoredPath}
			}
			notice := TextRestoredPlain
			if mode == "cell" {
				notice = TextRestoredAsCell
			}
			return &RestoreResult{
				ID:              snap.ID,
				Name:            snap.Name,
				Mode:            mode,
				Program:         progID,
				ProgramLabel:    progLabel,
				DestDir:         filepath.Dir(nativeOut.RestoredPath),
				Files:           written,
				NewKeysRequired: mode == "cell",
				KeysCopied:      false,
				Notice:          notice,
				Limitation:      nativeOut.LimitationNote,
				HarnessRestored: true,
				SessionID:       nativeOut.SessionID,
				RestoredPath:    nativeOut.RestoredPath,
				CellSlotDir:     nativeOut.CellSlotDir,
				LaunchCommand:   nativeOut.LaunchCommand,
			}, nil
		}
	}

	destDir := opts.DestDir
	if destDir == "" {
		destDir = DefaultRestoreDir(opts.StateRoot, snap.Name, snap.ID)
	}
	if err := checkNoSymlinkPath(destDir); err != nil {
		return nil, fmt.Errorf("unsafe restore destination: %w", err)
	}

	type pendingFile struct {
		rel  string
		full string
		data []byte
	}
	var plan []pendingFile
	for i, f := range snap.Files {
		rel, err := ValidateRelPath(f.RelPath)
		if err != nil {
			return nil, fmt.Errorf("unsafe path in backup: %w", err)
		}
		cleanContent, _ := ScrubText(f.Content)
		// a name of a4sx's own, in no folder: no program takes the file for its settings. The number keeps two names apart
		name := filepath.Base(rel)
		name = strings.ToValidUTF8(name[max(0, len(name)-200):], "")
		full := filepath.Join(destDir, fmt.Sprintf("restored-%d-%s", i+1, name))
		if err := checkNoSymlinkUnder(destDir, full); err != nil {
			return nil, fmt.Errorf("unsafe restore target path: %w", err)
		}
		plan = append(plan, pendingFile{rel: rel, full: full, data: []byte(cleanContent)})
	}

	if mode == "cell" {
		manifest := map[string]any{
			"schema":            SchemaVersion,
			"restored_from_id":  snap.ID,
			"name":              snap.Name,
			"program":           progID,
			"new_keys_required": true,
			"keys_copied":       false,
		}
		if snap.Cell != nil {
			rulesClean, _ := ScrubText(snap.Cell.RulesJSON)
			manifest["cell"] = map[string]any{
				"name":              snap.Cell.Name,
				"mesh_id":           snap.Cell.MeshID,
				"mesh_name":         snap.Cell.MeshName,
				"wake":              snap.Cell.Wake,
				"slow_down_replies": snap.Cell.SlowDownReplies,
				"autostart":         snap.Cell.Autostart,
				"follow":            snap.Cell.Follow,
				"rules_json":        rulesClean,
			}
		}
		raw, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		plan = append(plan, pendingFile{
			rel:  "cell-restore.json",
			full: filepath.Join(destDir, "cell-restore.json"),
			data: raw,
		})
	}

	// Check for any existing files BEFORE writing anything (no half state).
	var collisions []string
	for _, pf := range plan {
		if pathExists(pf.full) {
			collisions = append(collisions, pf.full)
		}
	}
	if len(collisions) > 0 && !opts.Yes {
		if opts.Confirm == nil {
			return nil, fmt.Errorf("%w: %s", ErrOverwriteRefused, collisions[0])
		}
		ok, err := opts.Confirm(collisions[0])
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrOverwriteRefused, collisions[0])
		}
	}

	written := make([]string, 0, len(plan))
	for _, pf := range plan {
		if err := writePrivateAtomic(pf.full, pf.data); err != nil {
			return nil, err
		}
		written = append(written, pf.full)
	}

	notice := TextRestoredPlain
	if mode == "cell" {
		notice = TextRestoredAsCell
	}
	limitation := ""
	switch progID {
	case "claude-code":
		limitation = ""
	case "codex":
		limitation = "Your conversation comes back. Permissions you had given start fresh."
	case "opencode":
		limitation = "Opens as a new OpenCode chat with your earlier messages."
	case "grok":
		limitation = "Opens as a new Grok chat with your earlier messages."
	case "antigravity":
		limitation = "Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read."
	default:
		limitation = fmt.Sprintf(TextProgramLimitation, progLabel, progLabel)
	}
	return &RestoreResult{
		ID:              snap.ID,
		Name:            snap.Name,
		Mode:            mode,
		Program:         progID,
		ProgramLabel:    progLabel,
		DestDir:         destDir,
		Files:           written,
		NewKeysRequired: mode == "cell",
		KeysCopied:      false,
		Notice:          notice,
		Limitation:      limitation,
	}, nil
}

// HumanSize formats byte sizes concisely (e.g. "420 B", "12.4 KB", "3.1 MB").
func HumanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024.0)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024.0*1024.0))
	}
}

// PromptYesNo asks the user a yes/no confirmation question on out and reads one line from in.
func PromptYesNo(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if in == nil {
		return false, nil
	}
	if out != nil {
		_, _ = io.WriteString(out, prompt)
	}
	var line strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			if buf[0] != '\r' {
				line.WriteByte(buf[0])
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return false, err
		}
	}
	ans := strings.ToLower(strings.TrimSpace(line.String()))
	return ans == "y" || ans == "yes", nil
}
