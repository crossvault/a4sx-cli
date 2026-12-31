// Package sessionbackup saves private, secret-free snapshots of a person's own cells
// and open chats without disturbing running sessions, and provides an opt-in daily
// auto-save scheduler (off by default).
package sessionbackup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

const (
	// PrivacyNotice is the honest, single-line disclosure shown next to every Save action.
	PrivacyNotice = "Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too."

	// AutoSaveLabel is the plain-language label for the opt-in daily auto-save toggle.
	AutoSaveLabel = "Save automatically once a day"

	// AutoSaveHint explains the daily auto-save behavior in one plain sentence.
	AutoSaveHint = "Off by default. Saves your own cells privately on this computer once a day without disturbing running chats."

	// ManifestVersion is the current snapshot manifest schema version.
	ManifestVersion = 1

	// MaxLocalSavedCopyBytes caps any single local saved copy (2 GiB).
	// Local copies stream in bounded chunks and are never silently truncated.
	MaxLocalSavedCopyBytes = 2 << 30 // 2 GiB

	// MaxServerSnapshotBytes is the server-side copy size limit (100 MB).
	MaxServerSnapshotBytes = 100 * 1000 * 1000 // 100 MB

	// MaxSnapshotFileBytes caps any single copied local file to guard against runaway files (2 GiB).
	// Only server copies have the 100 MB cap (MaxServerSnapshotBytes).
	MaxSnapshotFileBytes = MaxLocalSavedCopyBytes

	// MaxInMemoryReadBytes caps whole-file in-memory readers (readSnapshotFile, Catalog.readDocLocked, LoadCatalog).
	// Streaming paths (SaveProtectedFile, streamCopyJSONLSnapshotFile) use MaxLocalSavedCopyBytes (2 GiB).
	MaxInMemoryReadBytes = 512 << 20 // 512 MiB
)

// maxInMemoryReadBytes is a variable alias for MaxInMemoryReadBytes so unit tests can
// verify the cap is enforced without allocating 512 MiB of disk or memory.
var maxInMemoryReadBytes int64 = MaxInMemoryReadBytes

var (
	// ErrNotOwned is returned when someone tries to save a cell or chat that does not belong to them.
	ErrNotOwned = errors.New("you can only save your own cells")

	// ErrEmptyTarget is returned when neither a cell name nor a chat/session name is provided.
	ErrEmptyTarget = errors.New("nothing to save: missing cell or chat name")

	// ErrEmptyBackupRoot is returned when no backup directory was configured.
	ErrEmptyBackupRoot = errors.New("backup directory is not configured")
)

// FormatHumanSize formats byte counts cleanly for user-facing sentences (e.g. "437 MB", "2.3 GB", "2 GB").
func FormatHumanSize(n int64) string {
	if n < 0 {
		n = 0
	}
	const (
		gib = int64(1 << 30)
		mib = int64(1 << 20)
		kib = int64(1 << 10)
	)
	switch {
	case n >= gib:
		if n%gib == 0 {
			return fmt.Sprintf("%d GB", n/gib)
		}
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gib))
	case n >= mib:
		if n%mib == 0 {
			return fmt.Sprintf("%d MB", n/mib)
		}
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%d KB", n/kib)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

// FormatLocalCopyTooLargeError returns a clear human sentence stating how large the chat is
// and what the limit is for local saved copies, before anything is written.
func FormatLocalCopyTooLargeError(sizeBytes, limitBytes int64) string {
	return fmt.Sprintf("This chat is %s, which exceeds the %s limit for local saved copies.", FormatHumanSize(sizeBytes), FormatHumanSize(limitBytes))
}

// Metadata holds non-secret metadata stored alongside a saved conversation snapshot.
type Metadata struct {
	Name      string    `json:"name"`
	Program   string    `json:"program,omitempty"`
	Computer  string    `json:"computer,omitempty"`
	SavedAt   time.Time `json:"saved_at,omitempty"`
	CellName  string    `json:"cell_name,omitempty"`
	SessionID string    `json:"session_id,omitempty"`
	Mesh      string    `json:"mesh,omitempty"`
	Cwd       string    `json:"cwd,omitempty"`
	Rules     []string  `json:"rules,omitempty"`
	WakeMode  string    `json:"wake_mode,omitempty"`
	AutoWake  bool      `json:"auto_wake,omitempty"`
	Autostart bool      `json:"autostart,omitempty"`
}

// SaveProgress reports non-blocking progress during large snapshot writes/verification.
type SaveProgress struct {
	Phase      string `json:"phase"`
	BytesDone  int64  `json:"bytes_done"`
	TotalBytes int64  `json:"total_bytes"`
	Percent    int    `json:"percent"`
}

// CellSnapshotRequest describes a request to save a snapshot of one owned cell.
type CellSnapshotRequest struct {
	BackupRoot        string
	Catalog           *Catalog
	OwnedByMe         bool
	OwnerID           string
	CurrentUserID     string
	Metadata          Metadata
	ConversationFiles []string
	SourceDirs        []string
	InlineHistory     []byte
	NowFn             func() time.Time
	Logger            func(format string, args ...any)
	SpaceChecker      DiskSpaceChecker
	WrapWriter        func(io.Writer) io.Writer
	OnProgress        func(SaveProgress)
}

// ChatSnapshotRequest describes a request to save a snapshot of one open chat.
type ChatSnapshotRequest struct {
	BackupRoot        string
	Catalog           *Catalog
	OwnedByMe         bool
	OwnerID           string
	CurrentUserID     string
	Metadata          Metadata
	ConversationFiles []string
	SourceDirs        []string
	InlineHistory     []byte
	NowFn             func() time.Time
	Logger            func(format string, args ...any)
	SpaceChecker      DiskSpaceChecker
	WrapWriter        func(io.Writer) io.Writer
	OnProgress        func(SaveProgress)
}

// SavedFile records one file written into a snapshot directory.
type SavedFile struct {
	RelPath            string `json:"rel_path"`
	SizeBytes          int64  `json:"size_bytes"`
	TrimmedPartialTail bool   `json:"trimmed_partial_tail,omitempty"`
	Turns              int    `json:"turns,omitempty"` // messages found in it (JSON Lines history only)
}

// Manifest is written as manifest.json inside each timestamped snapshot directory.
type Manifest struct {
	Version         int         `json:"version"`
	ID              string      `json:"id"`
	Kind            string      `json:"kind"`
	Name            string      `json:"name"`
	Program         string      `json:"program,omitempty"`
	Computer        string      `json:"computer,omitempty"`
	SavedAt         string      `json:"saved_at"`
	SizeBytes       int64       `json:"size_bytes"`
	CellName        string      `json:"cell_name,omitempty"`
	SessionID       string      `json:"session_id,omitempty"`
	Mesh            string      `json:"mesh,omitempty"`
	Cwd             string      `json:"cwd,omitempty"`
	Rules           []string    `json:"rules,omitempty"`
	WakeMode        string      `json:"wake_mode,omitempty"`
	AutoWake        bool        `json:"auto_wake,omitempty"`
	Autostart       bool        `json:"autostart,omitempty"`
	PrivateOnly     bool        `json:"private_only"`
	SecretsStripped bool        `json:"secrets_stripped"`
	PrivacyNotice   string      `json:"privacy_notice"`
	Files           []SavedFile `json:"files"`
}

// SnapshotResult describes a completed atomic snapshot on disk.
type SnapshotResult struct {
	ID                 string     `json:"id"`
	Dir                string     `json:"dir"`
	ManifestPath       string     `json:"manifest_path"`
	PrimaryHistoryPath string     `json:"primary_history_path,omitempty"`
	Manifest           Manifest   `json:"manifest"`
	CatalogItem        *SavedItem `json:"catalog_item,omitempty"`
}

var (
	pemPrivateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----.*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`)
	jwtRE           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	apiTokenRE      = regexp.MustCompile(`\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|a4sx[-_]inv[-_][A-Za-z0-9_-]+)\b`)
	authHeaderRE    = regexp.MustCompile(`(?im)\b((?:Proxy-)?Authorization|X-API-Key|X-Auth-Token)\s*:\s*[^\r\n"']+`)
	cookieHeaderRE  = regexp.MustCompile(`(?im)\b(Set-Cookie|Cookie)\s*:\s*[^\r\n"']+`)
	namedCookieRE   = regexp.MustCompile(`(?i)\b(a4sx_session|__Secure-[A-Za-z0-9_-]+|__Host-[A-Za-z0-9_-]+|connect\.sid|session_cookie|signin_cookie|sign_in_cookie|auth_cookie|session_id_cookie)\s*=\s*[^\s;,"'}\]]+`)
	kvSecretRE      = regexp.MustCompile(`(?i)(\\*["']?(?:private_key|secret_key|signing_key|cell_key|ed25519_key|ssh_key|api_key|api_token|access_token|refresh_token|id_token|auth_token|bearer_token|session_token|sign_in_token|signin_token|sign_in_blob|signin_blob|client_secret|oauth_token|cookie|session_cookie|signin_cookie|invite_code|join_code|pairing_code|invite_token|invite_secret|password|passwd|mesh_join_key|master_key)\\*["']?\s*[:=]\s*)(?:\\+"[^"\r\n]*"|"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s,}\]'"\r\n]+)`)
)

func containsFoldASCII(s, needle string) bool {
	n := len(needle)
	if n == 0 || len(s) < n {
		return false
	}
	firstLo := needle[0] | 0x20
	for i := 0; i <= len(s)-n; i++ {
		if (s[i] | 0x20) != firstLo {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if (s[i+j] | 0x20) != (needle[j] | 0x20) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// StripSecrets removes keys, bearer/API tokens, session cookies, sign-in blobs, and
// invite codes from s, replacing them with redact.Mark ("<redacted>").
func StripSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := redact.Text(s)
	if strings.Contains(out, "-----BEGIN ") {
		out = pemPrivateKeyRE.ReplaceAllString(out, redact.Mark)
	}
	if strings.Contains(out, "eyJ") {
		out = jwtRE.ReplaceAllString(out, redact.Mark)
	}
	if strings.Contains(out, "sk-") || strings.Contains(out, "ghp_") || strings.Contains(out, "gho_") || strings.Contains(out, "ghu_") || strings.Contains(out, "ghs_") || strings.Contains(out, "ghr_") || strings.Contains(out, "xox") || strings.Contains(out, "AIza") || strings.Contains(out, "a4sx") {
		out = apiTokenRE.ReplaceAllString(out, redact.Mark)
	}
	if containsFoldASCII(out, "authorization") || containsFoldASCII(out, "x-api-key") || containsFoldASCII(out, "x-auth-token") {
		out = authHeaderRE.ReplaceAllStringFunc(out, func(m string) string {
			idx := strings.Index(m, ":")
			if idx < 0 {
				return redact.Mark
			}
			return m[:idx+1] + " " + redact.Mark
		})
	}
	if containsFoldASCII(out, "cookie") {
		out = cookieHeaderRE.ReplaceAllStringFunc(out, func(m string) string {
			idx := strings.Index(m, ":")
			if idx < 0 {
				return redact.Mark
			}
			return m[:idx+1] + " " + redact.Mark
		})
	}
	if containsFoldASCII(out, "a4sx_session") || containsFoldASCII(out, "__secure-") || containsFoldASCII(out, "__host-") || containsFoldASCII(out, "connect.sid") || containsFoldASCII(out, "cookie") {
		out = namedCookieRE.ReplaceAllStringFunc(out, func(m string) string {
			idx := strings.Index(m, "=")
			if idx < 0 {
				return redact.Mark
			}
			return m[:idx+1] + redact.Mark
		})
	}
	if containsFoldASCII(out, "_key") || containsFoldASCII(out, "_token") || containsFoldASCII(out, "_secret") || containsFoldASCII(out, "_blob") || containsFoldASCII(out, "cookie") || containsFoldASCII(out, "_code") || containsFoldASCII(out, "passw") {
		out = kvSecretRE.ReplaceAllStringFunc(out, func(m string) string {
			sub := kvSecretRE.FindStringSubmatchIndex(m)
			if len(sub) < 4 {
				return redact.Mark
			}
			prefix := m[sub[2]:sub[3]]
			val := strings.TrimSpace(m[sub[3]:])
			if strings.HasPrefix(val, `\"`) && strings.HasSuffix(val, `\"`) {
				return prefix + `\"` + redact.Mark + `\"`
			}
			if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) {
				return prefix + `"` + redact.Mark + `"`
			}
			if strings.HasPrefix(val, `'`) && strings.HasSuffix(val, `'`) {
				return prefix + `'` + redact.Mark + `'`
			}
			return prefix + redact.Mark
		})
	}
	return out
}

// IsSecretFileName reports whether a filename or directory name is known to hold keys,
// tokens, sign-in blobs, cookies, or invite codes and must never be copied into a snapshot.
func IsSecretFileName(name string) bool {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
	if base == "" {
		return true
	}
	// Exact protected filenames and directories.
	switch base {
	case "keys", "mesh-join.key", "cells.json", "binding.json", "bindings.json",
		"control.json", "config.json", "credentials", "credentials.json",
		"auth.json", "tokens.json", "cookies.json", "cookies", "signin.json",
		"sign-in.json", "session.cookie", ".env", "id_rsa", "id_ed25519",
		"id_ecdsa", "id_dsa", "known_hosts":
		return true
	}
	// Protected extensions.
	ext := filepath.Ext(base)
	switch ext {
	case ".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".cookie", ".cookies":
		return true
	}
	// Protected prefixes/substrings.
	if strings.HasPrefix(base, ".env.") ||
		strings.HasPrefix(base, "id_rsa") ||
		strings.HasPrefix(base, "id_ed25519") ||
		strings.HasPrefix(base, "id_ecdsa") ||
		strings.Contains(base, "secret") ||
		strings.Contains(base, "private_key") ||
		strings.Contains(base, "private-key") ||
		strings.Contains(base, "credential") ||
		strings.Contains(base, "invite_code") ||
		strings.Contains(base, "invite-code") ||
		strings.Contains(base, "signin") ||
		strings.Contains(base, "sign-in") ||
		strings.Contains(base, "cookie") ||
		strings.Contains(base, "token") {
		return true
	}
	return false
}

// SaveCellSnapshot saves a private, secret-free atomic snapshot of one owned cell.
// It reads source files strictly read-only without locking or truncating them, so
// running cells continue undisturbed.
func SaveCellSnapshot(req CellSnapshotRequest) (SnapshotResult, error) {
	return saveSnapshot(KindCell, snapshotRequest{
		BackupRoot:        req.BackupRoot,
		Catalog:           req.Catalog,
		OwnedByMe:         req.OwnedByMe,
		OwnerID:           req.OwnerID,
		CurrentUserID:     req.CurrentUserID,
		Metadata:          req.Metadata,
		ConversationFiles: req.ConversationFiles,
		SourceDirs:        req.SourceDirs,
		InlineHistory:     req.InlineHistory,
		NowFn:             req.NowFn,
		Logger:            req.Logger,
		SpaceChecker:      req.SpaceChecker,
		WrapWriter:        req.WrapWriter,
		OnProgress:        req.OnProgress,
	})
}

// SaveChatSnapshot saves a private, secret-free atomic snapshot of one open chat.
func SaveChatSnapshot(req ChatSnapshotRequest) (SnapshotResult, error) {
	return saveSnapshot(KindSession, snapshotRequest{
		BackupRoot:        req.BackupRoot,
		Catalog:           req.Catalog,
		OwnedByMe:         req.OwnedByMe,
		OwnerID:           req.OwnerID,
		CurrentUserID:     req.CurrentUserID,
		Metadata:          req.Metadata,
		ConversationFiles: req.ConversationFiles,
		SourceDirs:        req.SourceDirs,
		InlineHistory:     req.InlineHistory,
		NowFn:             req.NowFn,
		Logger:            req.Logger,
		SpaceChecker:      req.SpaceChecker,
		WrapWriter:        req.WrapWriter,
		OnProgress:        req.OnProgress,
	})
}

type snapshotRequest struct {
	BackupRoot        string
	Catalog           *Catalog
	OwnedByMe         bool
	OwnerID           string
	CurrentUserID     string
	Metadata          Metadata
	ConversationFiles []string
	SourceDirs        []string
	InlineHistory     []byte
	NowFn             func() time.Time
	Logger            func(format string, args ...any)
	SpaceChecker      DiskSpaceChecker
	WrapWriter        func(io.Writer) io.Writer
	OnProgress        func(SaveProgress)
}

func safeLog(logger func(format string, args ...any), format string, args ...any) {
	if logger == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	logger("%s", StripSecrets(msg))
}

func checkOwnership(ownedByMe bool, ownerID, currentUserID string) error {
	if !ownedByMe {
		return ErrNotOwned
	}
	o := strings.TrimSpace(ownerID)
	u := strings.TrimSpace(currentUserID)
	if o != "" && u != "" && !strings.EqualFold(o, u) {
		return ErrNotOwned
	}
	return nil
}

func saveSnapshot(kind string, req snapshotRequest) (SnapshotResult, error) {
	if err := checkOwnership(req.OwnedByMe, req.OwnerID, req.CurrentUserID); err != nil {
		safeLog(req.Logger, "sessionbackup: refused %s snapshot for %q: %v", kind, req.Metadata.Name, err)
		return SnapshotResult{}, err
	}
	backupRoot := strings.TrimSpace(req.BackupRoot)
	if backupRoot == "" && req.Catalog != nil {
		backupRoot = req.Catalog.SnapshotsDir()
	}
	if backupRoot == "" {
		return SnapshotResult{}, ErrEmptyBackupRoot
	}
	targetName := strings.TrimSpace(req.Metadata.Name)
	if targetName == "" {
		targetName = strings.TrimSpace(req.Metadata.CellName)
	}
	if targetName == "" {
		targetName = strings.TrimSpace(req.Metadata.SessionID)
	}
	if targetName == "" {
		return SnapshotResult{}, ErrEmptyTarget
	}

	nowFn := req.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	if !req.Metadata.SavedAt.IsZero() {
		now = req.Metadata.SavedAt.UTC()
	}

	computer := strings.TrimSpace(req.Metadata.Computer)
	if computer == "" {
		if h, err := os.Hostname(); err == nil {
			computer = strings.TrimSpace(h)
		}
	}

	if err := checkNoSymlinkPath(backupRoot); err != nil {
		safeLog(req.Logger, "sessionbackup: refused symlinked backup root: %v", err)
		return SnapshotResult{}, err
	}
	if err := os.MkdirAll(backupRoot, 0o700); err != nil {
		safeLog(req.Logger, "sessionbackup: failed to prepare backup root: %v", err)
		if IsNoSpaceError(err) {
			return SnapshotResult{}, noRoomWriteError(err)
		}
		return SnapshotResult{}, err
	}

	if req.SpaceChecker != nil {
		estBytes := EstimateSnapshotBytes(req.ConversationFiles, req.SourceDirs, req.InlineHistory)
		if err := CheckFreeSpace(backupRoot, estBytes, req.SpaceChecker); err != nil {
			return SnapshotResult{}, err
		}
	}

	shortID := snapshotRandomHex(4)
	snapID := fmt.Sprintf("%s-%s-%s", now.Format("20060102T150405Z"), slugify(targetName), shortID)
	finalDir := filepath.Join(backupRoot, snapID)

	// Stage everything inside a private temp directory in the same filesystem so the
	// final os.Rename is atomic and never leaves a half-written snapshot on failure.
	stageDir, err := os.MkdirTemp(backupRoot, ".tmp-save-*")
	if err != nil {
		safeLog(req.Logger, "sessionbackup: failed to create staging dir: %v", err)
		if IsNoSpaceError(err) {
			return SnapshotResult{}, noRoomWriteError(err)
		}
		return SnapshotResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()
	_ = os.Chmod(stageDir, 0o700)

	var savedFiles []SavedFile
	var totalBytes int64
	usedRel := make(map[string]bool)

	addFile := func(relPath string, data []byte, trimmedTail bool) error {
		cleanRel, err := validateSafeRelPath(relPath)
		if err != nil {
			return fmt.Errorf("invalid snapshot relative path %q: %w", relPath, err)
		}
		for usedRel[cleanRel] {
			ext := filepath.Ext(cleanRel)
			base := strings.TrimSuffix(cleanRel, ext)
			cleanRel = fmt.Sprintf("%s-%s%s", base, snapshotRandomHex(2), ext)
		}
		usedRel[cleanRel] = true

		dst := filepath.Join(stageDir, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			if IsNoSpaceError(err) {
				return noRoomWriteError(err)
			}
			return err
		}
		writeDst := func(path string, b []byte) error {
			if req.WrapWriter != nil {
				return writePrivateFileWrapped(path, b, req.WrapWriter)
			}
			return writePrivateFileFn(path, b)
		}
		if err := writeDst(dst, data); err != nil {
			if IsNoSpaceError(err) {
				return noRoomWriteError(err)
			}
			return err
		}
		savedFiles = append(savedFiles, SavedFile{
			RelPath:            cleanRel,
			SizeBytes:          int64(len(data)),
			TrimmedPartialTail: trimmedTail,
		})
		totalBytes += int64(len(data))
		return nil
	}

	// 1. Copy explicit conversation files (read-only, non-locking, secret-stripped, streaming for JSONL).
	var firstConvHistoryRel string
	for _, src := range req.ConversationFiles {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		if IsSecretFileName(src) {
			safeLog(req.Logger, "sessionbackup: skipped secret file %q", filepath.Base(src))
			continue
		}
		if strings.EqualFold(filepath.Ext(src), ".jsonl") {
			rel := filepath.Join("history", sanitizeFileName(filepath.Base(src)))
			cleanRel, err := validateSafeRelPath(rel)
			if err != nil {
				return SnapshotResult{}, fmt.Errorf("invalid snapshot relative path %q: %w", rel, err)
			}
			for usedRel[cleanRel] {
				ext := filepath.Ext(cleanRel)
				base := strings.TrimSuffix(cleanRel, ext)
				cleanRel = fmt.Sprintf("%s-%s%s", base, snapshotRandomHex(2), ext)
			}
			usedRel[cleanRel] = true
			dst := filepath.Join(stageDir, filepath.FromSlash(cleanRel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				if IsNoSpaceError(err) {
					return SnapshotResult{}, noRoomWriteError(err)
				}
				return SnapshotResult{}, err
			}
			sum, trimmedTail, err := streamCopyJSONLSnapshotFile(src, dst, req.WrapWriter, req.OnProgress)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					delete(usedRel, cleanRel)
					continue
				}
				if IsNoSpaceError(err) {
					return SnapshotResult{}, noRoomWriteError(err)
				}
				return SnapshotResult{}, err
			}
			savedFiles = append(savedFiles, SavedFile{
				RelPath:            cleanRel,
				SizeBytes:          sum.bytes,
				TrimmedPartialTail: trimmedTail,
				Turns:              sum.turns,
			})
			totalBytes += sum.bytes
			if firstConvHistoryRel == "" {
				firstConvHistoryRel = filepath.ToSlash(filepath.Clean(cleanRel))
			}
			continue
		}
		data, trimmedTail, err := readSnapshotFile(src)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return SnapshotResult{}, err
		}
		sanitized := StripSecretsBytes(data)
		rel := filepath.Join("history", sanitizeFileName(filepath.Base(src)))
		if err := addFile(rel, sanitized, trimmedTail); err != nil {
			return SnapshotResult{}, err
		}
		if firstConvHistoryRel == "" {
			firstConvHistoryRel = filepath.ToSlash(filepath.Clean(rel))
		}
	}

	// 2. Walk optional source directories, strictly skipping symlinks and secret files/dirs.
	for _, dir := range req.SourceDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if err := copySafeDir(dir, req.Logger, func(rel string, data []byte, trimmedTail bool) error {
			return addFile(filepath.Join("files", rel), StripSecretsBytes(data), trimmedTail)
		}); err != nil {
			return SnapshotResult{}, err
		}
	}

	// 3. Optional inline conversation history (e.g. from memory when no file exists on disk).
	if len(req.InlineHistory) > 0 {
		sanitized := StripSecretsBytes(req.InlineHistory)
		if err := addFile("history/conversation.jsonl", sanitized, false); err != nil {
			return SnapshotResult{}, err
		}
	}

	// 4. Sanitize non-secret metadata and rules.
	cleanRules := make([]string, 0, len(req.Metadata.Rules))
	for _, r := range req.Metadata.Rules {
		cr := strings.TrimSpace(StripSecrets(r))
		if cr != "" {
			cleanRules = append(cleanRules, cr)
		}
	}
	sort.Slice(savedFiles, func(i, j int) bool {
		return savedFiles[i].RelPath < savedFiles[j].RelPath
	})

	manifest := Manifest{
		Version:         ManifestVersion,
		ID:              snapID,
		Kind:            kind,
		Name:            StripSecrets(targetName),
		Program:         StripSecrets(strings.TrimSpace(req.Metadata.Program)),
		Computer:        StripSecrets(computer),
		SavedAt:         now.Format(time.RFC3339),
		SizeBytes:       totalBytes,
		CellName:        StripSecrets(strings.TrimSpace(req.Metadata.CellName)),
		SessionID:       StripSecrets(strings.TrimSpace(req.Metadata.SessionID)),
		Mesh:            StripSecrets(strings.TrimSpace(req.Metadata.Mesh)),
		Cwd:             StripSecrets(strings.TrimSpace(req.Metadata.Cwd)),
		Rules:           cleanRules,
		WakeMode:        StripSecrets(strings.TrimSpace(req.Metadata.WakeMode)),
		AutoWake:        req.Metadata.AutoWake,
		Autostart:       req.Metadata.Autostart,
		PrivateOnly:     true,
		SecretsStripped: true,
		PrivacyNotice:   PrivacyNotice,
		Files:           savedFiles,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return SnapshotResult{}, err
	}
	manifestBytes = append(manifestBytes, '\n')
	// Final belt-and-suspenders pass over the serialized manifest.
	manifestBytes = StripSecretsBytes(manifestBytes)

	manifestStagePath := filepath.Join(stageDir, "manifest.json")
	writeManifest := func(path string, b []byte) error {
		if req.WrapWriter != nil {
			return writePrivateFileWrapped(path, b, req.WrapWriter)
		}
		return writePrivateFileFn(path, b)
	}
	if err := writeManifest(manifestStagePath, manifestBytes); err != nil {
		if IsNoSpaceError(err) {
			return SnapshotResult{}, noRoomWriteError(err)
		}
		return SnapshotResult{}, err
	}
	manifest.SizeBytes = totalBytes + int64(len(manifestBytes))
	// Re-write manifest with total size including manifest itself for accurate reporting.
	manifestBytes, err = json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return SnapshotResult{}, err
	}
	manifestBytes = StripSecretsBytes(append(manifestBytes, '\n'))
	if err := writeManifest(manifestStagePath, manifestBytes); err != nil {
		if IsNoSpaceError(err) {
			return SnapshotResult{}, noRoomWriteError(err)
		}
		return SnapshotResult{}, err
	}

	syncDirTree(stageDir)
	if err := os.Rename(stageDir, finalDir); err != nil {
		safeLog(req.Logger, "sessionbackup: atomic rename failed for %q: %v", targetName, err)
		if IsNoSpaceError(err) {
			return SnapshotResult{}, noRoomWriteError(err)
		}
		return SnapshotResult{}, err
	}
	committed = true
	_ = syncDir(backupRoot)

	manifestPath := filepath.Join(finalDir, "manifest.json")
	primaryHistory := manifestPath
	if firstConvHistoryRel != "" {
		primaryHistory = filepath.Join(finalDir, filepath.FromSlash(firstConvHistoryRel))
	} else {
		for _, sf := range savedFiles {
			if strings.HasPrefix(sf.RelPath, "history/") {
				primaryHistory = filepath.Join(finalDir, filepath.FromSlash(sf.RelPath))
				break
			}
		}
	}

	res := SnapshotResult{
		ID:                 snapID,
		Dir:                finalDir,
		ManifestPath:       manifestPath,
		PrimaryHistoryPath: primaryHistory,
		Manifest:           manifest,
	}

	if req.Catalog != nil {
		prog, err := NormalizeProgram(manifest.Program)
		if err != nil {
			prog = ProgramClaudeCode
		}
		comp := strings.TrimSpace(manifest.Computer)
		if comp == "" {
			comp = "This computer"
		}
		// Prepare the scrubbed CLI backup payload BEFORE acquiring catalog.lock, then write
		// both catalog.json and backups/<id>.a4sx-backup.json under the same lock hold so
		// concurrent Rename/Delete cannot interleave and cause name drift or resurrection.
		var postWriteLocked func(cliDir string)
		if req.Catalog.CLIBackupsDir() != "" {
			if cliSnap, ok := buildCLIBackupSnapshot(res, req.Metadata); ok {
				postWriteLocked = func(cliDir string) {
					if err := writeCLIBackupSnapshotToDir(cliDir, cliSnap); err != nil {
						safeLog(req.Logger, "sessionbackup: cli backup sync failed for %s: %v", snapID, err)
					}
				}
			}
		}
		item, err := req.Catalog.upsertWithHook(SavedItem{
			ID:           snapID,
			Name:         manifest.Name,
			Kind:         kind,
			Program:      prog,
			SavedAt:      now,
			SizeBytes:    manifest.SizeBytes,
			ComputerName: comp,
			SessionID:    manifest.SessionID,
			CellName:     manifest.CellName,
			SourcePath:   manifest.Cwd,
			SnapshotPath: primaryHistory,
			Encrypted:    false,
		}, postWriteLocked)
		if err != nil {
			safeLog(req.Logger, "sessionbackup: catalog upsert failed for %s: %v", snapID, err)
			_ = os.RemoveAll(finalDir)
			_ = syncDir(backupRoot)
			if IsNoSpaceError(err) {
				return SnapshotResult{}, noRoomWriteError(err)
			}
			return SnapshotResult{}, err
		}
		res.CatalogItem = &item
	}

	safeLog(req.Logger, "sessionbackup: saved %s snapshot %s (%d files, %d bytes)", kind, snapID, len(savedFiles), manifest.SizeBytes)
	return res, nil
}

// streamCopyJSONLSnapshotFile streams a JSONL file line-by-line from src to dst,
// stripping secrets per line, trimming an incomplete trailing JSON line, and emitting
// progress updates every ~1 MiB with O(line size) memory.
func streamCopyJSONLSnapshotFile(src, dst string, wrap func(io.Writer) io.Writer, onProgress func(SaveProgress)) (copySummary, bool, error) {
	in, err := openSafeRegularRead(src)
	if err != nil {
		return copySummary{}, false, err
	}
	defer in.Close()

	var totalSize int64
	if fi, err := in.Stat(); err == nil {
		totalSize = fi.Size()
	}

	if err := checkNoSymlinkPath(dst); err != nil {
		return copySummary{}, false, err
	}
	outFile, err := pf.OpenNoFollow(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return copySummary{}, false, err
	}
	var baseWriter io.Writer = outFile
	if wrap != nil {
		baseWriter = wrap(outFile)
	}
	bw := bufio.NewWriterSize(baseWriter, 1<<20)
	br := bufio.NewReaderSize(in, 1<<20)

	const progressInterval = 1 << 20
	var readBytes, nextReport int64
	sum := newCopySummary()
	trimmedTail := false
	emitProgress := func(force bool) {
		if onProgress == nil || (!force && readBytes < nextReport) {
			return
		}
		pct := 0
		if totalSize > 0 {
			pct = int((readBytes * 100) / totalSize)
			if pct > 100 {
				pct = 100
			}
		}
		onProgress(SaveProgress{
			Phase:      "writing",
			BytesDone:  readBytes,
			TotalBytes: totalSize,
			Percent:    pct,
		})
		nextReport = readBytes + progressInterval
	}

	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			readBytes += int64(len(line))
			if readBytes > MaxSnapshotFileBytes {
				_ = outFile.Close()
				return copySummary{}, false, errors.New(FormatLocalCopyTooLargeError(readBytes, MaxSnapshotFileBytes))
			}
			hasNL := line[len(line)-1] == '\n'
			if !hasNL {
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 && !json.Valid(trimmed) {
					trimmedTail = true
					break
				}
			}
			sanitized := StripSecretsBytes(line)
			if err := sum.add(line, sanitized); err != nil {
				_ = outFile.Close()
				return copySummary{}, false, err
			}
			n, werr := bw.Write(sanitized)
			if werr != nil {
				_ = outFile.Close()
				return copySummary{}, false, werr
			}
			sum.bytes += int64(n)
			emitProgress(false)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = outFile.Close()
			return copySummary{}, false, readErr
		}
	}

	emitProgress(true)
	if err := bw.Flush(); err != nil {
		_ = outFile.Close()
		return copySummary{}, false, err
	}
	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		return copySummary{}, false, err
	}
	if err := outFile.Close(); err != nil {
		return copySummary{}, false, err
	}
	// Read the copy back: "Saved" is only said when every message is really in it.
	if err := sum.check(dst); err != nil {
		return copySummary{}, false, err
	}
	return sum, trimmedTail, nil
}

// readSnapshotFile opens src read-only without locking or modifying it, refusing
// symlinks, symlinked parent directories, reparse points, non-regular files, and hardlinks.
// For JSONL files actively being appended by a running cell, an incomplete trailing
// line without a valid JSON object is trimmed cleanly so the snapshot stays valid.
func readSnapshotFile(src string) ([]byte, bool, error) {
	f, err := openSafeRegularRead(src)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	limit := maxInMemoryReadBytes
	if fi, serr := f.Stat(); serr == nil && fi.Size() > limit {
		return nil, false, errors.New(FormatLocalCopyTooLargeError(fi.Size(), limit))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, errors.New(FormatLocalCopyTooLargeError(int64(len(data)), limit))
	}

	if strings.EqualFold(filepath.Ext(src), ".jsonl") {
		return trimIncompleteJSONLTail(data)
	}
	return data, false, nil
}

func trimIncompleteJSONLTail(data []byte) ([]byte, bool, error) {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return data, false, nil
	}
	lastNL := bytes.LastIndexByte(data, '\n')
	tail := bytes.TrimSpace(data[lastNL+1:])
	if len(tail) == 0 || json.Valid(tail) {
		return data, false, nil
	}
	if lastNL < 0 {
		return []byte{}, true, nil
	}
	return data[:lastNL+1], true, nil
}

func copySafeDir(root string, logger func(string, ...any), emit func(rel string, data []byte, trimmedTail bool) error) error {
	if err := checkNoSymlinkPath(root); err != nil {
		return nil
	}
	fi, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || pf.IsReparsePoint(root) {
		return nil
	}

	return filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == root {
			return nil
		}
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 || pf.IsReparsePoint(path) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if IsSecretFileName(name) {
			safeLog(logger, "sessionbackup: skipped secret path %q", name)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		data, trimmedTail, err := readSnapshotFile(path)
		if err != nil {
			return nil
		}
		return emit(filepath.ToSlash(rel), data, trimmedTail)
	})
}

// writePrivateFileFn is the file writer used when staging snapshot files;
// tests may override it to inject mid-write ENOSPC or truncation failures.
var writePrivateFileFn = writePrivateFile

func syncDirTree(root string) {
	var dirs []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, path)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = syncDir(dirs[i])
	}
}

func writePrivateFile(path string, data []byte) error {
	return writePrivateFileWrapped(path, data, nil)
}

func writePrivateFileWrapped(path string, data []byte, wrap func(io.Writer) io.Writer) error {
	if err := checkNoSymlinkPath(path); err != nil {
		return err
	}
	f, err := pf.OpenNoFollow(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	var dst io.Writer = f
	if wrap != nil {
		dst = wrap(f)
	}
	if _, err := dst.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "session"
	}
	return out
}

func sanitizeFileName(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == ".." {
		return "conversation.jsonl"
	}
	var b strings.Builder
	for _, r := range base {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "conversation.jsonl"
	}
	return out
}

func snapshotRandomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
	}
	return hex.EncodeToString(buf)
}
