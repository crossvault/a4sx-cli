package sessionbackup

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	defaultScanMaxChats            = 5000
	defaultScanMaxReadBytesPerFile = 128 * 1024
	defaultScanMaxFilesPerProgram  = 5000
	maxScanWalkFiles               = 10000
	maxJSONLLineBytes              = 1024 * 1024
	maxChatTitleRunes              = 120
)

// SidebarChat describes one locally discovered conversation from any of the
// 5 supported programs, ready to render in the unified sidebar without
// requiring the conversation to have ever touched a4sx.
type SidebarChat struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Program     string    `json:"program"`
	FolderName  string    `json:"folder_name"`
	FolderPath  string    `json:"folder_path"`
	ParentID    string    `json:"parent_id,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	HistoryPath string    `json:"history_path"`
	IsCell      bool      `json:"is_cell"`
	CellName    string    `json:"cell_name,omitempty"`
	HasUnread   bool      `json:"has_unread"`
	SizeBytes   int64     `json:"size_bytes"`
	IsAutomatic bool      `json:"is_automatic,omitempty"`
	AutoLabel   string    `json:"auto_label,omitempty"`
}

// ScanLocalChatsOptions configures read-only discovery of local chats across
// all 5 supported programs on this computer.
type ScanLocalChatsOptions struct {
	// Env overrides environment variable lookup (HOME, USERPROFILE, CLAUDE_CONFIG_DIR,
	// CODEX_HOME, GROK_HOME, XDG_DATA_HOME, XDG_STATE_HOME, LOCALAPPDATA).
	// When nil, os.Getenv is used with os.UserHomeDir fallback.
	// When non-nil, os.UserHomeDir fallback is disabled so tests remain isolated.
	Env func(string) string

	// Optional explicit root overrides (useful for tests or custom installations).
	ClaudeDir           string
	CodexHome           string
	OpenCodeDataDirs    []string
	GrokHome            string
	AntigravityBrainDir string
	AntigravityRoots    []string
	CursorDirs          []string

	// Programs optionally restricts scanning to a subset of programs.
	// When empty, all ScanSupportedPrograms are scanned.
	Programs []string

	// MaxChats caps the total number of returned chats (default 500 if <= 0).
	MaxChats int

	// MaxReadBytesPerFile caps how many bytes are read from each history file
	// when extracting title, folder path, and parent linkage (default 32 KiB if <= 0).
	MaxReadBytesPerFile int64

	// MaxFilesPerProgram caps how many candidate files are parsed per program
	// (default 500 if <= 0).
	MaxFilesPerProgram int
}

type scanCandidate struct {
	path       string
	mtime      time.Time
	size       int64
	encodedCwd string
	sessionID  string
}

// ScanLocalChats performs read-only discovery of local conversations across all
// 5 supported programs (Claude Code, Codex, OpenCode, Grok, Antigravity) on this
// computer, including conversations that have never touched a4sx.
//
// It never follows symlinks or Windows reparse points, never reads secret-named
// files or forbidden database/sidecar files (e.g. opencode.db or Grok sidecars),
// and bounds reads per file so scanning 200+ chats stays fast.
func ScanLocalChats(opts ScanLocalChatsOptions) ([]SidebarChat, error) {
	getenv := opts.Env
	allowUserHomeFallback := false
	if getenv == nil {
		getenv = os.Getenv
		allowUserHomeFallback = true
	}

	maxChats := opts.MaxChats
	if maxChats <= 0 {
		maxChats = defaultScanMaxChats
	}
	maxReadBytes := opts.MaxReadBytesPerFile
	if maxReadBytes <= 0 {
		maxReadBytes = defaultScanMaxReadBytesPerFile
	}
	maxFilesPerProg := opts.MaxFilesPerProgram
	if maxFilesPerProg <= 0 {
		maxFilesPerProg = defaultScanMaxFilesPerProgram
	}

	programs := ScanSupportedPrograms
	if len(opts.Programs) > 0 {
		seen := make(map[string]bool, len(opts.Programs))
		selected := make([]string, 0, len(opts.Programs))
		for _, raw := range opts.Programs {
			norm, err := NormalizeScanProgram(raw)
			if err != nil {
				return nil, err
			}
			if !seen[norm] {
				seen[norm] = true
				selected = append(selected, norm)
			}
		}
		programs = selected
	}

	var all []SidebarChat
	seenPath := make(map[string]bool)
	appendUnique := func(chats []SidebarChat) {
		for _, ch := range chats {
			clean := filepath.Clean(ch.HistoryPath)
			if clean == "" || seenPath[clean] {
				continue
			}
			seenPath[clean] = true
			ch.HistoryPath = clean
			if ch.FolderName == "" && ch.FolderPath != "" {
				ch.FolderName = folderNameFromPath(ch.FolderPath)
			}
			if ch.Title == "" || IsUUIDLike(ch.Title) || looksLikeRawAnnotationTitle(ch.Title) {
				ch.Title = resolveDisplayChatTitle("", "", ch.ID, ch.UpdatedAt)
			}
			all = append(all, ch)
		}
	}

	for _, prog := range programs {
		switch prog {
		case ProgramClaudeCode:
			root := strings.TrimSpace(opts.ClaudeDir)
			if root == "" {
				root = resolveClaudeDir(getenv, allowUserHomeFallback)
			}
			appendUnique(scanClaudeLocalChats(root, maxFilesPerProg, maxReadBytes))

		case ProgramCodex:
			root := strings.TrimSpace(opts.CodexHome)
			if root == "" {
				root = resolveCodexHome(getenv, allowUserHomeFallback)
			}
			appendUnique(scanCodexLocalChats(root, maxFilesPerProg, maxReadBytes))

		case ProgramOpenCode:
			dirs := opts.OpenCodeDataDirs
			if len(dirs) == 0 {
				dirs = resolveOpenCodeDataDirs(getenv, allowUserHomeFallback)
			}
			appendUnique(scanOpenCodeLocalChats(dirs, maxFilesPerProg, maxReadBytes))

		case ProgramGrok:
			root := strings.TrimSpace(opts.GrokHome)
			if root == "" {
				root = resolveGrokHome(getenv, allowUserHomeFallback)
			}
			appendUnique(scanGrokLocalChats(root, maxFilesPerProg, maxReadBytes))

		case ProgramAntigravity:
			brainDir := strings.TrimSpace(opts.AntigravityBrainDir)
			if brainDir == "" {
				if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
					brainDir = filepath.Join(home, ".gemini", "antigravity", "brain")
				}
			}
			restoreRoots := opts.AntigravityRoots
			if len(restoreRoots) == 0 {
				restoreRoots = resolveAntigravityRestoreRoots(getenv, allowUserHomeFallback)
			}
			appendUnique(scanAntigravityLocalChats(brainDir, restoreRoots, maxFilesPerProg, maxReadBytes))

		case ProgramCursor:
			dirs := opts.CursorDirs
			if len(dirs) == 0 {
				dirs = resolveCursorDataDirs(getenv, allowUserHomeFallback)
			}
			appendUnique(scanCursorLocalChats(dirs, maxFilesPerProg, maxReadBytes))
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if !all[i].UpdatedAt.Equal(all[j].UpdatedAt) {
			return all[i].UpdatedAt.After(all[j].UpdatedAt)
		}
		if all[i].Program != all[j].Program {
			return all[i].Program < all[j].Program
		}
		if all[i].ID != all[j].ID {
			return all[i].ID < all[j].ID
		}
		return all[i].HistoryPath < all[j].HistoryPath
	})

	if len(all) > maxChats {
		all = all[:maxChats]
	}
	if all == nil {
		all = []SidebarChat{}
	}
	return all, nil
}

// ---------------------------------------------------------------------------
// Safe file helpers & bounded reading
// ---------------------------------------------------------------------------

func safeStatRegularFile(path string) (os.FileInfo, bool) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, false
	}
	if IsSecretFileName(p) || isForbiddenHistoryExt(p) {
		return nil, false
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || pf.IsReparsePoint(p) {
		return nil, false
	}
	if fi.Size() > MaxSnapshotFileBytes {
		return nil, false
	}
	return fi, true
}

type scanFileCacheEntry struct {
	mtimeUnixNano int64
	size          int64
	chat          SidebarChat
}

var (
	scanFileCacheMu sync.Mutex
	scanFileCache   = make(map[string]scanFileCacheEntry)

	codexIndexCacheMu    sync.Mutex
	codexIndexCachePath  string
	codexIndexCacheMtime int64
	codexIndexCacheSize  int64
	codexIndexCacheMap   map[string]string
)

func lookupScanCache(path string, mtime time.Time, size int64) (SidebarChat, bool) {
	clean := filepath.Clean(path)
	mn := mtime.UnixNano()
	scanFileCacheMu.Lock()
	entry, ok := scanFileCache[clean]
	scanFileCacheMu.Unlock()
	if !ok || entry.mtimeUnixNano != mn || entry.size != size {
		return SidebarChat{}, false
	}
	if looksLikeRawAnnotationTitle(entry.chat.Title) {
		entry.chat.Title = resolveDisplayChatTitle("", "", entry.chat.ID, entry.chat.UpdatedAt)
	}
	return entry.chat, true
}

func storeScanCache(path string, mtime time.Time, size int64, chat SidebarChat) {
	clean := filepath.Clean(path)
	scanFileCacheMu.Lock()
	scanFileCache[clean] = scanFileCacheEntry{
		mtimeUnixNano: mtime.UnixNano(),
		size:          size,
		chat:          chat,
	}
	scanFileCacheMu.Unlock()
}

func loadCodexIndexTitlesCached(codexRoot string) map[string]string {
	idxPath := filepath.Clean(filepath.Join(codexRoot, "session_index.jsonl"))
	fi, ok := safeStatRegularFile(idxPath)
	if !ok {
		return nil
	}
	mn := fi.ModTime().UnixNano()
	sz := fi.Size()
	codexIndexCacheMu.Lock()
	if codexIndexCachePath == idxPath && codexIndexCacheMtime == mn && codexIndexCacheSize == sz && codexIndexCacheMap != nil {
		m := codexIndexCacheMap
		codexIndexCacheMu.Unlock()
		return m
	}
	codexIndexCacheMu.Unlock()

	indexTitles := make(map[string]string)
	for _, entry := range readCodexSessionIndex(codexRoot) {
		if id := strings.ToLower(entry.canonicalID()); id != "" {
			if tn := cleanChatTitle(entry.ThreadName); tn != "" {
				indexTitles[id] = tn
			}
		}
	}

	codexIndexCacheMu.Lock()
	codexIndexCachePath = idxPath
	codexIndexCacheMtime = mn
	codexIndexCacheSize = sz
	codexIndexCacheMap = indexTitles
	codexIndexCacheMu.Unlock()
	return indexTitles
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = defaultScanMaxReadBytesPerFile
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func readHeadAndTailRegularFile(path string, headBytes, tailBytes int64) (head, tail []byte, err error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if headBytes <= 0 {
		headBytes = defaultScanMaxReadBytesPerFile
	}
	if tailBytes <= 0 {
		tailBytes = defaultScanMaxReadBytesPerFile
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	size := fi.Size()
	if size <= headBytes+tailBytes {
		head, err = io.ReadAll(io.LimitReader(f, headBytes+tailBytes))
		return head, nil, err
	}
	head, err = io.ReadAll(io.LimitReader(f, headBytes))
	if err != nil {
		return nil, nil, err
	}
	if _, err := f.Seek(size-tailBytes, io.SeekStart); err != nil {
		return head, nil, nil
	}
	tail, err = io.ReadAll(io.LimitReader(f, tailBytes))
	if err != nil {
		return head, nil, nil
	}
	if nl := bytes.IndexByte(tail, '\n'); nl >= 0 {
		tail = tail[nl+1:]
	} else {
		tail = nil
	}
	return head, tail, nil
}

func sortScanCandidatesNewest(cands []scanCandidate, limit int) []scanCandidate {
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].mtime.Equal(cands[j].mtime) {
			return cands[i].mtime.After(cands[j].mtime)
		}
		return cands[i].path < cands[j].path
	})
	if limit > 0 && len(cands) > limit {
		return cands[:limit]
	}
	return cands
}

// ---------------------------------------------------------------------------
// Cross-OS path & title helpers
// ---------------------------------------------------------------------------

// folderNameFromPath extracts the final folder segment from either a POSIX path
// ("/home/alice/agent-mdx") or a Windows path ("C:\Users\alice\agent-mdx"),
// regardless of the host OS running the scanner.
func folderNameFromPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	trimmed := strings.TrimRight(s, `/\`)
	if trimmed == "" {
		return "/"
	}
	// Windows drive root like "C:" or "C:\" or "C:/".
	if len(trimmed) == 2 && trimmed[1] == ':' && isASCIIAlpha(trimmed[0]) {
		return strings.ToUpper(trimmed)
	}
	idx := strings.LastIndexAny(trimmed, `/\`)
	if idx < 0 {
		return trimmed
	}
	name := trimmed[idx+1:]
	if name == "" {
		return trimmed
	}
	return name
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, utf8BOM)
}

// forEachJSONLLine iterates over newline-delimited JSON lines using bufio.Reader.ReadBytes('\n').
// Unlike bufio.Scanner, oversized lines (tool/meta payloads larger than maxJSONLLineBytes) are
// skipped cleanly without aborting the rest of the file.
func forEachJSONLLine(raw []byte, fn func(line []byte) bool) {
	raw = stripUTF8BOM(raw)
	rd := bufio.NewReaderSize(bytes.NewReader(raw), 16*1024)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) > 0 {
			if len(line) <= maxJSONLLineBytes {
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 && trimmed[0] == '{' {
					if !fn(trimmed) {
						return
					}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// IsUUIDLike reports whether s looks like a bare UUID (8-4-4-4-12 hex) or a
// Codex rollout timestamp+UUID stem (e.g. "rollout-2026-12-24T18-12-00-<uuid>").
func IsUUIDLike(s string) bool {
	t := strings.ToLower(strings.TrimSpace(s))
	if t == "" {
		return false
	}
	if strings.HasPrefix(t, "rollout-") {
		t = t[len(t)-min(len(t), 36):]
	}
	if len(t) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := t[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

const defaultUntitledChatTitle = "Untitled chat"

// looksLikeRawAnnotationTitle detects leaked textproto annotation fragments
// (such as `title:"..." last_user_view_time:{...}`) that may have been cached
// by older versions of the scanner.
func looksLikeRawAnnotationTitle(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "last_user_view_time:") {
		return true
	}
	if strings.Contains(lower, `title:"`) || strings.Contains(lower, `title:'`) ||
		strings.Contains(lower, `title: "`) || strings.Contains(lower, `title: '`) {
		return true
	}
	if strings.Contains(lower, "{") && strings.Contains(lower, "seconds:") {
		return true
	}
	return false
}

// sanitizeDisplayChatTitle drops empty, UUID-like, and raw textproto titles.
func sanitizeDisplayChatTitle(raw string) string {
	cleaned := cleanChatTitle(raw)
	if cleaned == "" || IsUUIDLike(cleaned) || looksLikeRawAnnotationTitle(cleaned) {
		return ""
	}
	return cleaned
}

// FormatFallbackChatTitle formats a non-UUID fallback display title from a timestamp,
// e.g. "Chat of 24 Dec, 18:12". When t is zero, returns "Untitled chat".
func FormatFallbackChatTitle(t time.Time) string {
	if t.IsZero() {
		return defaultUntitledChatTitle
	}
	return "Chat of " + t.Format("2 Jan, 15:04")
}

// resolveDisplayChatTitle picks the best non-UUID display title:
// explicit title -> first user prompt -> non-UUID id -> "Chat of <D Mon, HH:MM>".
func resolveDisplayChatTitle(explicitTitle, firstUserPrompt, fallbackID string, updatedAt time.Time) string {
	for _, cand := range []string{explicitTitle, firstUserPrompt} {
		if cleaned := sanitizeDisplayChatTitle(cand); cleaned != "" {
			return cleaned
		}
	}
	if cleaned := sanitizeDisplayChatTitle(fallbackID); cleaned != "" {
		return cleaned
	}
	return FormatFallbackChatTitle(updatedAt)
}

// detectAutomaticChat identifies automatic side chats (such as Codex "Guardian review"
// or automatic subagent review sessions) from session_meta.source or title/thread_name.
func detectAutomaticChat(source any, title string) (bool, string) {
	lowerTitle := strings.ToLower(strings.TrimSpace(title))
	if strings.Contains(lowerTitle, "guardian review") || strings.Contains(lowerTitle, "guardian-review") {
		return true, "Guardian review"
	}
	if source != nil {
		if raw, err := json.Marshal(source); err == nil {
			ls := strings.ToLower(string(raw))
			if strings.Contains(ls, "guardian") {
				return true, "Guardian review"
			}
			if strings.Contains(ls, "auto_review") || strings.Contains(ls, "automatic") || strings.Contains(ls, "subagent_review") {
				return true, "automatic"
			}
		}
	}
	if strings.HasPrefix(lowerTitle, "automatic review") {
		return true, "automatic"
	}
	return false, ""
}

// decodeClaudeProjectSlug turns a Claude Code encoded project directory name
// (such as "-home-alice-repo", "C--Users-alice-repo", or lowercase single-dash
// Windows slugs like "c-users-alice-videos-recordings") back into a best-effort
// folder path when JSONL records do not contain an explicit cwd field.
func decodeClaudeProjectSlug(slug string) string {
	s := strings.TrimSpace(slug)
	if s == "" {
		return ""
	}
	// Windows drive slug with double dash: "C--Users-alice-repo" -> "C:\Users\alice\repo"
	if len(s) >= 3 && isASCIIAlpha(s[0]) && s[1] == '-' && s[2] == '-' {
		drive := strings.ToUpper(s[:1]) + `:\`
		rest := strings.TrimLeft(s[3:], "-")
		if rest == "" {
			return drive
		}
		return drive + strings.ReplaceAll(rest, "-", `\`)
	}
	// Lowercase / single-dash Windows drive slug: "c-users-alice-repo" -> "C:\users\alice\repo"
	if len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == '-' {
		drive := strings.ToUpper(s[:1]) + `:\`
		if len(s) == 2 {
			return drive
		}
		rest := strings.TrimLeft(s[2:], "-")
		if rest == "" {
			return drive
		}
		return drive + strings.ReplaceAll(rest, "-", `\`)
	}
	// POSIX slug: "-home-alice-repo" -> "/home/alice/repo"
	if strings.HasPrefix(s, "-") {
		rest := strings.TrimLeft(s, "-")
		if rest == "" {
			return "/"
		}
		return "/" + strings.ReplaceAll(rest, "-", "/")
	}
	return s
}

// CleanDisplayText takes out what can't be seen but changes how a text from a chat's file looks: control characters, and marks
// that turn the reading direction or hide in it. Line breaks and tabs stay, and so do the two joiners that emoji and some scripts need.
func CleanDisplayText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\u200c' || r == '\u200d':
			return r
		case unicode.IsSpace(r):
			return r
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

func cleanChatTitle(raw string) string {
	s := strings.TrimSpace(CleanDisplayText(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteRune(r)
		inSpace = false
	}
	collapsed := strings.TrimSpace(b.String())
	if collapsed == "" {
		return ""
	}
	return truncateRunes(collapsed, maxChatTitleRunes)
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if t := strings.TrimSpace(v); t != "" {
				return t
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// 1. Claude Code: <ClaudeDir>/projects/<encoded-cwd>/*.jsonl
// ---------------------------------------------------------------------------

func scanClaudeLocalChats(claudeRoot string, maxFiles int, maxReadBytes int64) []SidebarChat {
	if claudeRoot == "" {
		return nil
	}
	projectsDir := filepath.Join(claudeRoot, "projects")
	if !isSafeDirEntryDir(projectsDir) {
		return nil
	}
	projEnts, err := os.ReadDir(projectsDir)
	if err != nil {
		return nil
	}

	var cands []scanCandidate
	for _, pe := range projEnts {
		if pe.Type()&os.ModeSymlink != 0 || IsSecretFileName(pe.Name()) {
			continue
		}
		projDir := filepath.Join(projectsDir, pe.Name())
		if !isSafeDirEntryDir(projDir) {
			continue
		}
		ents, err := os.ReadDir(projDir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !strings.EqualFold(filepath.Ext(name), ".jsonl") || IsSecretFileName(name) {
				continue
			}
			p := filepath.Join(projDir, name)
			fi, ok := safeStatRegularFile(p)
			if !ok {
				continue
			}
			cands = append(cands, scanCandidate{
				path:       p,
				mtime:      fi.ModTime(),
				size:       fi.Size(),
				encodedCwd: pe.Name(),
				sessionID:  strings.TrimSuffix(name, filepath.Ext(name)),
			})
			if len(cands) >= maxScanWalkFiles {
				break
			}
		}
		if len(cands) >= maxScanWalkFiles {
			break
		}
	}

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		if cached, ok := lookupScanCache(c.path, c.mtime, c.size); ok {
			out = append(out, cached)
			continue
		}
		head, tail, err := readHeadAndTailRegularFile(c.path, maxReadBytes, defaultScanMaxReadBytesPerFile)
		if err != nil {
			continue
		}
		ch := parseClaudeChatHeadTail(head, tail, c)
		storeScanCache(c.path, c.mtime, c.size, ch)
		out = append(out, ch)
	}
	return out
}

func parseClaudeChatHead(raw []byte, c scanCandidate) SidebarChat {
	return parseClaudeChatHeadTail(raw, nil, c)
}

func parseClaudeChatHeadTail(head, tail []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var cwd, parentID, explicitTitle, firstUserPrompt string

	scanChunk := func(raw []byte) {
		if len(raw) == 0 {
			return
		}
		forEachJSONLLine(raw, func(line []byte) bool {
			var obj map[string]any
			if err := json.Unmarshal(line, &obj); err != nil {
				return true
			}
			if s := stringField(obj, "sessionId", "session_id"); s != "" && isSafeDiscoverySessionID(s) {
				id = s
			}
			if latestCwd := stringField(obj, "cwd"); latestCwd != "" {
				cwd = latestCwd
			}
			if parentID == "" {
				if p := stringField(obj, "parentSessionId", "parent_session_id", "parentId", "parent_id"); p != "" && p != id {
					parentID = p
				}
			}

			recType := strings.ToLower(stringField(obj, "type"))
			switch recType {
			case "custom-title", "custom_title":
				if t := cleanChatTitle(stringField(obj, "customTitle", "custom_title", "title")); t != "" {
					explicitTitle = t
				}
			case "summary":
				if explicitTitle == "" {
					if t := cleanChatTitle(stringField(obj, "summary", "title")); t != "" {
						explicitTitle = t
					}
				}
			case "user":
				if firstUserPrompt == "" {
					if isMeta, _ := obj["isMeta"].(bool); !isMeta {
						txt := ""
						if msg, ok := obj["message"].(map[string]any); ok {
							txt = extractContentText(msg["content"])
						}
						if txt == "" {
							txt = extractContentText(obj["content"])
						}
						if t := cleanChatTitle(txt); t != "" && !isCodexBoilerplateTurn(t) {
							firstUserPrompt = t
						}
					}
				}
			default:
				if firstUserPrompt == "" {
					if msg, ok := obj["message"].(map[string]any); ok {
						if strings.EqualFold(stringField(msg, "role"), "user") {
							if t := cleanChatTitle(extractContentText(msg["content"])); t != "" && !isCodexBoilerplateTurn(t) {
								firstUserPrompt = t
							}
						}
					}
				}
			}
			return true
		})
	}

	scanChunk(head)
	scanChunk(tail)

	if cwd == "" {
		cwd = decodeClaudeProjectSlug(c.encodedCwd)
	}
	title := resolveDisplayChatTitle(explicitTitle, firstUserPrompt, id, c.mtime)
	isAuto, autoLabel := detectAutomaticChat(nil, title)

	return SidebarChat{
		ID:          id,
		Title:       title,
		Program:     ProgramClaudeCode,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

// ---------------------------------------------------------------------------
// 2. Codex: <CodexHome>/sessions/**/rollout-*.jsonl
// ---------------------------------------------------------------------------

func scanCodexLocalChats(codexRoot string, maxFiles int, maxReadBytes int64) []SidebarChat {
	if codexRoot == "" {
		return nil
	}
	sessionsDir := filepath.Join(codexRoot, "sessions")
	if !isSafeDirEntryDir(sessionsDir) {
		return nil
	}

	var cands []scanCandidate
	visited := 0
	baseDepth := strings.Count(filepath.Clean(sessionsDir), string(os.PathSeparator))

	_ = filepath.WalkDir(sessionsDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == sessionsDir {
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
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			depth := strings.Count(filepath.Clean(path), string(os.PathSeparator)) - baseDepth
			if depth > maxCodexWalkDepth {
				return filepath.SkipDir
			}
			return nil
		}
		visited++
		if visited > maxScanWalkFiles {
			return fs.SkipAll
		}
		if !isCodexRolloutFileName(name) {
			return nil
		}
		fi, ok := safeStatRegularFile(path)
		if !ok {
			return nil
		}
		cands = append(cands, scanCandidate{
			path:      path,
			mtime:     fi.ModTime(),
			size:      fi.Size(),
			sessionID: strings.TrimSuffix(name, filepath.Ext(name)),
		})
		return nil
	})

	if len(cands) == 0 {
		return nil
	}

	// Read session_index.jsonl once (cached by mtime+size) for fallback thread_name lookup.
	indexTitles := loadCodexIndexTitlesCached(codexRoot)

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		if cached, ok := lookupScanCache(c.path, c.mtime, c.size); ok {
			if tn := indexTitles[strings.ToLower(cached.ID)]; tn != "" && (cached.Title == "" || strings.HasPrefix(cached.Title, "Chat of ") || cached.Title == "Chat" || IsUUIDLike(cached.Title)) {
				cached.Title = tn
			}
			out = append(out, cached)
			continue
		}
		head, tail, err := readHeadAndTailRegularFile(c.path, maxReadBytes, defaultScanMaxReadBytesPerFile)
		if err != nil {
			continue
		}
		ch := parseCodexChatHeadTail(head, tail, c, indexTitles)
		storeScanCache(c.path, c.mtime, c.size, ch)
		out = append(out, ch)
	}
	return out
}

func parseCodexChatHead(raw []byte, c scanCandidate, indexTitles map[string]string) SidebarChat {
	return parseCodexChatHeadTail(raw, nil, c, indexTitles)
}

func parseCodexChatHeadTail(head, tail []byte, c scanCandidate, indexTitles map[string]string) SidebarChat {
	id := c.sessionID
	var cwd, parentID, firstUserTurn string
	var metaSource any

	scanChunk := func(raw []byte) {
		if len(raw) == 0 {
			return
		}
		forEachJSONLLine(raw, func(line []byte) bool {
			var obj map[string]any
			if err := json.Unmarshal(line, &obj); err != nil {
				return true
			}
			recType := strings.ToLower(stringField(obj, "type"))
			payload, _ := obj["payload"].(map[string]any)

			switch recType {
			case "session_meta":
				if payload != nil {
					if pid := stringField(payload, "id", "session_id"); pid != "" {
						id = pid
					}
					if pcwd := stringField(payload, "cwd"); pcwd != "" {
						cwd = pcwd
					}
					if metaSource == nil && payload["source"] != nil {
						metaSource = payload["source"]
					}
					if pp := stringField(payload, "forked_from_id", "parent_id", "parent_session_id", "parent_thread_id"); pp != "" && pp != id {
						parentID = pp
					}
					if parentID == "" {
						if src, ok := payload["source"].(map[string]any); ok {
							if sub, ok := src["subagent"].(map[string]any); ok {
								if spawn, ok := sub["thread_spawn"].(map[string]any); ok {
									if pp := stringField(spawn, "parent_thread_id"); pp != "" && pp != id {
										parentID = pp
									}
								}
							}
						}
					}
				}

			case "response_item":
				if firstUserTurn == "" && payload != nil {
					if strings.EqualFold(stringField(payload, "role"), "user") {
						txt := extractContentText(payload["content"])
						if txt != "" && !isCodexBoilerplateTurn(txt) {
							firstUserTurn = cleanChatTitle(txt)
						}
					}
				}

			case "event_msg":
				if firstUserTurn == "" && payload != nil {
					pt := strings.ToLower(stringField(payload, "type"))
					if pt == "user_message" {
						if m := stringField(payload, "message", "text"); m != "" && !isCodexBoilerplateTurn(m) {
							firstUserTurn = cleanChatTitle(m)
						}
					}
				}
			}

			if payload != nil {
				if pcwd := stringField(payload, "cwd"); pcwd != "" {
					cwd = pcwd
				}
			} else if topCwd := stringField(obj, "cwd"); topCwd != "" {
				cwd = topCwd
			}
			return true
		})
	}

	scanChunk(head)
	scanChunk(tail)

	updatedAt := c.mtime
	if updatedAt.IsZero() && c.path != "" {
		if fi, err := os.Stat(c.path); err == nil {
			updatedAt = fi.ModTime()
		}
	}

	indexTitle := indexTitles[strings.ToLower(id)]
	title := resolveDisplayChatTitle(indexTitle, firstUserTurn, id, updatedAt)
	isAuto, autoLabel := detectAutomaticChat(metaSource, firstNonEmptyString(indexTitle, firstUserTurn, title))

	return SidebarChat{
		ID:          id,
		Title:       title,
		Program:     ProgramCodex,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   updatedAt,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

func isCodexBoilerplateTurn(txt string) bool {
	trimmed := strings.TrimSpace(txt)
	return strings.HasPrefix(trimmed, "<environment_context>") ||
		strings.HasPrefix(trimmed, "<permissions instructions>") ||
		strings.HasPrefix(trimmed, "# AGENTS.md")
}

// ---------------------------------------------------------------------------
// 3. OpenCode: <OpenCodeDataDir>/imports/*.json (STRICTLY refuses opencode.db!)
// ---------------------------------------------------------------------------

func scanOpenCodeLocalChats(dataDirs []string, maxFiles int, maxReadBytes int64) []SidebarChat {
	if len(dataDirs) == 0 {
		return nil
	}
	var cands []scanCandidate
	seenDirs := make(map[string]bool, len(dataDirs))
	for _, rawDir := range dataDirs {
		dataDir := filepath.Clean(strings.TrimSpace(rawDir))
		if dataDir == "" || seenDirs[dataDir] {
			continue
		}
		seenDirs[dataDir] = true
		importsDir := filepath.Join(dataDir, "imports")
		if !isSafeDirEntryDir(importsDir) {
			continue
		}
		ents, err := os.ReadDir(importsDir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !strings.EqualFold(filepath.Ext(name), ".json") ||
				strings.EqualFold(name, "opencode.db") ||
				IsSecretFileName(name) ||
				isForbiddenHistoryExt(name) {
				continue
			}
			p := filepath.Join(importsDir, name)
			fi, ok := safeStatRegularFile(p)
			if !ok {
				continue
			}
			cands = append(cands, scanCandidate{
				path:      p,
				mtime:     fi.ModTime(),
				size:      fi.Size(),
				sessionID: strings.TrimSuffix(name, filepath.Ext(name)),
			})
			if len(cands) >= maxScanWalkFiles {
				break
			}
		}
		if len(cands) >= maxScanWalkFiles {
			break
		}
	}

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		raw, err := readBoundedRegularFile(c.path, maxReadBytes)
		if err != nil {
			continue
		}
		out = append(out, parseOpenCodeChatHead(raw, c))
	}
	return out
}

func parseOpenCodeChatHead(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var title, cwd, parentID, firstUserTurn string

	// Use streaming json.Decoder so even multi-MB exports truncated at maxReadBytes
	// still parse their leading "info" object and initial messages cleanly.
	raw = stripUTF8BOM(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err == nil {
		if delim, ok := tok.(json.Delim); ok && delim == '{' {
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					break
				}
				key, _ := keyTok.(string)
				switch key {
				case "info":
					var info struct {
						ID        string `json:"id"`
						Title     string `json:"title"`
						Directory string `json:"directory"`
						ParentID  string `json:"parentID"`
						ParentID2 string `json:"parent_id"`
					}
					if err := dec.Decode(&info); err == nil {
						if s := strings.TrimSpace(info.ID); s != "" {
							id = s
						}
						if s := cleanChatTitle(info.Title); s != "" {
							title = s
						}
						if s := strings.TrimSpace(info.Directory); s != "" {
							cwd = s
						}
						if p := firstNonEmptyString(info.ParentID, info.ParentID2); p != "" && p != id {
							parentID = p
						}
					}
				case "messages":
					if title != "" && !IsUUIDLike(title) {
						// Explicit non-UUID title already found in info; no need to scan messages.
						goto done
					}
					arrTok, err := dec.Token()
					if err != nil {
						goto done
					}
					if d, ok := arrTok.(json.Delim); ok && d == '[' {
						for i := 0; i < 8 && dec.More(); i++ {
							var msg struct {
								Role    string `json:"role"`
								Text    string `json:"text"`
								Content any    `json:"content"`
								Info    *struct {
									Role string `json:"role"`
								} `json:"info"`
								Parts []struct {
									Type string `json:"type"`
									Text string `json:"text"`
								} `json:"parts"`
							}
							if err := dec.Decode(&msg); err != nil {
								break
							}
							role := msg.Role
							if role == "" && msg.Info != nil {
								role = msg.Info.Role
							}
							if !strings.EqualFold(strings.TrimSpace(role), "user") {
								continue
							}
							txt := strings.TrimSpace(msg.Text)
							if txt == "" {
								txt = extractContentText(msg.Content)
							}
							if txt == "" && len(msg.Parts) > 0 {
								var parts []string
								for _, p := range msg.Parts {
									if s := strings.TrimSpace(p.Text); s != "" {
										parts = append(parts, s)
									}
								}
								txt = strings.Join(parts, "\n")
							}
							if t := cleanChatTitle(txt); t != "" {
								firstUserTurn = t
								goto done
							}
						}
					}
				default:
					var skip json.RawMessage
					if err := dec.Decode(&skip); err != nil {
						goto done
					}
				}
			}
		}
	}

done:
	finalTitle := resolveDisplayChatTitle(title, firstUserTurn, id, c.mtime)
	isAuto, autoLabel := detectAutomaticChat(nil, finalTitle)
	return SidebarChat{
		ID:          id,
		Title:       finalTitle,
		Program:     ProgramOpenCode,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

// ---------------------------------------------------------------------------
// 4. Grok: <GrokHome>/sessions/<url-encoded-cwd>/*/updates.jsonl
//    STRICTLY updates.jsonl ONLY — NEVER raw sidecars!
// ---------------------------------------------------------------------------

func scanGrokLocalChats(grokRoot string, maxFiles int, maxReadBytes int64) []SidebarChat {
	if grokRoot == "" {
		return nil
	}
	sessionsDir := filepath.Join(grokRoot, "sessions")
	if !isSafeDirEntryDir(sessionsDir) {
		return nil
	}
	cwdEnts, err := os.ReadDir(sessionsDir)
	if err != nil {
		return nil
	}

	var cands []scanCandidate
	for _, ce := range cwdEnts {
		if ce.Type()&os.ModeSymlink != 0 || IsSecretFileName(ce.Name()) {
			continue
		}
		cwdDir := filepath.Join(sessionsDir, ce.Name())
		if !isSafeDirEntryDir(cwdDir) {
			continue
		}
		sessEnts, err := os.ReadDir(cwdDir)
		if err != nil {
			continue
		}
		for _, se := range sessEnts {
			if se.Type()&os.ModeSymlink != 0 || IsSecretFileName(se.Name()) {
				continue
			}
			sessDir := filepath.Join(cwdDir, se.Name())
			if !isSafeDirEntryDir(sessDir) {
				continue
			}
			// STRICTLY updates.jsonl only — never chat_history.jsonl, system_prompt.txt, etc.
			p := filepath.Join(sessDir, "updates.jsonl")
			if filepath.Base(p) != "updates.jsonl" {
				continue
			}
			fi, ok := safeStatRegularFile(p)
			if !ok {
				continue
			}
			cands = append(cands, scanCandidate{
				path:       p,
				mtime:      fi.ModTime(),
				size:       fi.Size(),
				encodedCwd: ce.Name(),
				sessionID:  se.Name(),
			})
			if len(cands) >= maxScanWalkFiles {
				break
			}
		}
		if len(cands) >= maxScanWalkFiles {
			break
		}
	}

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		raw, err := readBoundedRegularFile(c.path, maxReadBytes)
		if err != nil {
			continue
		}
		out = append(out, parseGrokChatHead(raw, c))
	}
	return out
}

func parseGrokChatHead(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var cwd, parentID, explicitTitle, firstUserTurn string

	forEachJSONLLine(raw, func(line []byte) bool {
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			return true
		}
		if s := stringField(obj, "session_id", "sessionId"); s != "" {
			id = s
		}
		if cwd == "" {
			cwd = stringField(obj, "cwd", "work_dir", "directory")
		}
		if parentID == "" {
			if p := stringField(obj, "parent_id", "parent_session_id", "parentId"); p != "" && p != id {
				parentID = p
			}
		}

		recType := strings.ToLower(stringField(obj, "type"))
		if recType == "session_header" || recType == "session_meta" {
			if t := cleanChatTitle(stringField(obj, "title", "summary")); t != "" && explicitTitle == "" {
				explicitTitle = t
			}
			return true
		}

		if firstUserTurn == "" {
			role := strings.ToLower(stringField(obj, "role"))
			if role == "" {
				role = recType
			}
			if role == "user" || role == "human" {
				txt := extractContentText(obj["content"])
				if txt == "" {
					txt = stringField(obj, "text", "message")
				}
				if t := cleanChatTitle(txt); t != "" {
					firstUserTurn = t
				}
			}
		}

		if cwd != "" && (explicitTitle != "" || firstUserTurn != "") {
			return false
		}
		return true
	})

	if cwd == "" && c.encodedCwd != "" {
		if decoded, err := url.PathUnescape(c.encodedCwd); err == nil && strings.TrimSpace(decoded) != "" {
			cwd = strings.TrimSpace(decoded)
		}
	}

	title := resolveDisplayChatTitle(explicitTitle, firstUserTurn, id, c.mtime)
	isAuto, autoLabel := detectAutomaticChat(nil, title)
	return SidebarChat{
		ID:          id,
		Title:       title,
		Program:     ProgramGrok,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

// ---------------------------------------------------------------------------
// 5. Antigravity: STRICTLY safe non-secret transcripts / restored handoffs
//    NEVER reads protected keys, config, credentials, or auth state!
// ---------------------------------------------------------------------------

func listAntigravityTopLevelIDs(brainDir string) map[string]bool {
	if brainDir == "" {
		return nil
	}
	annDir := filepath.Join(filepath.Dir(filepath.Clean(brainDir)), "annotations")
	if !isSafeDirEntryDir(annDir) {
		return nil
	}
	ents, err := os.ReadDir(annDir)
	if err != nil {
		return nil
	}
	ids := make(map[string]bool)
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".pbtxt") {
			continue
		}
		id := strings.TrimSpace(name[:len(name)-len(".pbtxt")])
		if id != "" && isSafeDiscoverySessionID(id) {
			ids[strings.ToLower(id)] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return ids
}

func scanAntigravityLocalChats(brainDir string, restoreRoots []string, maxFiles int, maxReadBytes int64) []SidebarChat {
	var cands []scanCandidate
	seenSession := make(map[string]bool)
	topLevelIDs := listAntigravityTopLevelIDs(brainDir)

	// 1. Safe non-secret transcripts under <brainDir>/<sessionID>/.system_generated/logs/{transcript.jsonl,transcript_full.jsonl}
	if brainDir != "" && isSafeDirEntryDir(brainDir) {
		if ents, err := os.ReadDir(brainDir); err == nil {
			for _, e := range ents {
				if e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) || !isSafeDiscoverySessionID(e.Name()) {
					continue
				}
				if topLevelIDs != nil && !topLevelIDs[strings.ToLower(e.Name())] {
					continue
				}
				sessDir := filepath.Join(brainDir, e.Name())
				if !isSafeDirEntryDir(sessDir) {
					continue
				}
				logsDir := filepath.Join(sessDir, ".system_generated", "logs")
				if !isSafeDirEntryDir(logsDir) {
					continue
				}
				for _, fname := range []string{"transcript.jsonl", "transcript_full.jsonl"} {
					p := filepath.Join(logsDir, fname)
					fi, ok := safeStatRegularFile(p)
					if !ok {
						continue
					}
					cands = append(cands, scanCandidate{
						path:      p,
						mtime:     fi.ModTime(),
						size:      fi.Size(),
						sessionID: e.Name(),
					})
					seenSession[strings.ToLower(e.Name())] = true
					break
				}
				if len(cands) >= maxScanWalkFiles {
					break
				}
			}
		}
	}

	// 2. Safe non-secret restored handoffs under <restoreRoot>/<sessionID>/{session.json,handoff.md}
	seenRoots := make(map[string]bool, len(restoreRoots))
	for _, rawRoot := range restoreRoots {
		root := filepath.Clean(strings.TrimSpace(rawRoot))
		if root == "" || seenRoots[root] || !isSafeDirEntryDir(root) {
			continue
		}
		seenRoots[root] = true
		ents, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) || !isSafeDiscoverySessionID(e.Name()) {
				continue
			}
			if seenSession[strings.ToLower(e.Name())] {
				continue
			}
			sessDir := filepath.Join(root, e.Name())
			if !isSafeDirEntryDir(sessDir) {
				continue
			}
			for _, fname := range []string{"session.json", "handoff.md"} {
				p := filepath.Join(sessDir, fname)
				fi, ok := safeStatRegularFile(p)
				if !ok {
					continue
				}
				cands = append(cands, scanCandidate{
					path:      p,
					mtime:     fi.ModTime(),
					size:      fi.Size(),
					sessionID: e.Name(),
				})
				seenSession[strings.ToLower(e.Name())] = true
				break
			}
			if len(cands) >= maxScanWalkFiles {
				break
			}
		}
		if len(cands) >= maxScanWalkFiles {
			break
		}
	}

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		raw, err := readBoundedRegularFile(c.path, maxReadBytes)
		if err != nil {
			continue
		}
		ch := parseAntigravityChatHead(raw, c)
		if annTitle := readAntigravityAnnotationTitle(brainDir, ch.ID); annTitle != "" {
			ch.Title = annTitle
		}
		out = append(out, ch)
	}
	return out
}

func readAntigravityAnnotationTitle(brainDir, sessionID string) string {
	if brainDir == "" || !isSafeDiscoverySessionID(sessionID) {
		return ""
	}
	p := filepath.Join(filepath.Dir(filepath.Clean(brainDir)), "annotations", sessionID+".pbtxt")
	if IsSecretFileName(filepath.Base(p)) {
		return ""
	}
	raw, err := readBoundedRegularFile(p, 16<<10)
	if err != nil {
		return ""
	}
	return parseAntigravityAnnotationTitle(raw)
}

func isTextprotoWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// parseAntigravityAnnotationTitle extracts the first clean quoted `title:`
// field from a textproto annotation file. It handles single-line multi-field
// textproto (e.g. `title:"..." last_user_view_time:{...}`), `title:` appearing
// after other fields (respecting word boundaries), double or single quotes,
// standard escapes (`\"`, `\'`, `\\`, `\n`, `\t`, `\r`), and octal byte
// escapes (e.g. `\303\274` -> `ü`). Any malformed/unclosed/unquoted value
// returns "" and never leaks raw textproto metadata.
func parseAntigravityAnnotationTitle(raw []byte) string {
	for _, line := range strings.Split(string(raw), "\n") {
		if title := parseAnnotationTitleLine(line); title != "" {
			return title
		}
	}
	return ""
}

func parseAnnotationTitleLine(line string) string {
	const key = "title:"
	for i := 0; i < len(line); i++ {
		c := line[i]
		// Skip quoted strings belonging to other fields so we don't match "title:" inside values.
		if c == '"' || c == '\'' {
			end, ok := skipTextprotoQuoted(line, i)
			if !ok {
				return ""
			}
			i = end
			continue
		}
		if strings.HasPrefix(line[i:], key) && (i == 0 || !isTextprotoWordChar(line[i-1])) {
			val, ok := parseTextprotoQuotedString(line[i+len(key):])
			if !ok {
				return ""
			}
			return sanitizeDisplayChatTitle(val)
		}
	}
	return ""
}

func skipTextprotoQuoted(s string, start int) (int, bool) {
	quote := s[start]
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return 0, false
			}
			i++
			continue
		}
		if s[i] == quote {
			return i, true
		}
	}
	return 0, false
}

func parseTextprotoQuotedString(rest string) (string, bool) {
	i := 0
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\r') {
		i++
	}
	if i >= len(rest) || (rest[i] != '"' && rest[i] != '\'') {
		return "", false
	}
	quote := rest[i]
	i++
	out := make([]byte, 0, len(rest)-i)
	for i < len(rest) {
		b := rest[i]
		if b == quote {
			if !utf8.Valid(out) {
				return "", false
			}
			return string(out), true
		}
		if b == '\n' || b == '\r' {
			return "", false
		}
		if b == '\\' {
			if i+1 >= len(rest) {
				return "", false
			}
			esc := rest[i+1]
			switch esc {
			case '\\':
				out = append(out, '\\')
				i += 2
			case '"':
				out = append(out, '"')
				i += 2
			case '\'':
				out = append(out, '\'')
				i += 2
			case 'n':
				out = append(out, '\n')
				i += 2
			case 't':
				out = append(out, '\t')
				i += 2
			case 'r':
				out = append(out, '\r')
				i += 2
			default:
				if esc >= '0' && esc <= '7' {
					val := 0
					digits := 0
					j := i + 1
					for digits < 3 && j < len(rest) && rest[j] >= '0' && rest[j] <= '7' {
						val = val*8 + int(rest[j]-'0')
						j++
						digits++
					}
					if val > 0xFF {
						return "", false
					}
					out = append(out, byte(val))
					i = j
				} else {
					return "", false
				}
			}
			continue
		}
		out = append(out, b)
		i++
	}
	return "", false
}

// stripSystemReminders removes Claude Code's injected <system-reminder>...</system-reminder>
// blocks (case-insensitive, multiline, including a trailing unclosed block) so chat previews
// and titles never present internal harness reminders as if the user had written them.
func stripSystemReminders(s string) string {
	const openPrefix = "<system-reminder"
	const closeTag = "</system-reminder>"
	low := lowerASCII(s) // same length as s: strings.ToLower makes some letters longer, and the places no longer fit
	var out strings.Builder
	at := 0
	for {
		i := strings.Index(low[at:], openPrefix)
		if i < 0 {
			break
		}
		i += at
		after := i + len(openPrefix)
		if after < len(low) && !strings.ContainsRune("> \t\r\n", rune(low[after])) { // a longer word, not this tag
			out.WriteString(s[at:after])
			at = after
			continue
		}
		openEnd := strings.IndexByte(low[after:], '>')
		if openEnd < 0 {
			break
		}
		body := after + openEnd + 1
		end := strings.Index(low[body:], closeTag)
		if end < 0 { // never closed: only the tag goes, or one tag in a message would hide everything after it
			out.WriteString(s[at:i])
			at = body
			continue
		}
		out.WriteString(s[at:i])
		at = body + end + len(closeTag)
	}
	out.WriteString(s[at:])
	return strings.TrimSpace(out.String())
}

// lowerASCII turns A-Z into a-z and changes no other byte.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func stripAntigravityWrapperTags(s string) string {
	// Strip wrapper tags like <USER_REQUEST>...</USER_REQUEST>, <SYSTEM_MESSAGE>...</SYSTEM_MESSAGE>.
	out := s
	for _, tag := range []string{"USER_REQUEST", "user_request", "SYSTEM_MESSAGE", "system_message"} {
		openTag := "<" + tag + ">"
		closeTag := "</" + tag + ">"
		for {
			i := strings.Index(out, openTag)
			if i < 0 {
				break
			}
			j := strings.Index(out[i+len(openTag):], closeTag)
			if j < 0 {
				out = out[:i] + out[i+len(openTag):]
				break
			}
			inner := out[i+len(openTag) : i+len(openTag)+j]
			if strings.EqualFold(tag, "USER_REQUEST") {
				out = out[:i] + inner + out[i+len(openTag)+j+len(closeTag):]
			} else {
				out = out[:i] + out[i+len(openTag)+j+len(closeTag):]
			}
		}
	}
	return strings.TrimSpace(out)
}

func parseAntigravityChatHead(raw []byte, c scanCandidate) SidebarChat {
	ext := strings.ToLower(filepath.Ext(c.path))
	switch ext {
	case ".json":
		return parseAntigravitySessionJSON(raw, c)
	case ".md":
		return parseAntigravityHandoffMD(raw, c)
	default:
		return parseAntigravityTranscriptJSONL(raw, c)
	}
}

func parseAntigravitySessionJSON(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var title, cwd, parentID, firstUserTurn string

	var doc struct {
		SessionID string `json:"session_id"`
		Title     string `json:"title"`
		WorkDir   string `json:"work_dir"`
		Cwd       string `json:"cwd"`
		ParentID  string `json:"parent_id"`
		Turns     []struct {
			Role string `json:"role"`
			Text string `json:"text"`
		} `json:"turns"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		if s := strings.TrimSpace(doc.SessionID); s != "" {
			id = s
		}
		title = cleanChatTitle(doc.Title)
		cwd = firstNonEmptyString(doc.WorkDir, doc.Cwd)
		if p := strings.TrimSpace(doc.ParentID); p != "" && p != id {
			parentID = p
		}
		for _, t := range doc.Turns {
			if strings.EqualFold(strings.TrimSpace(t.Role), "user") {
				if ct := cleanChatTitle(t.Text); ct != "" {
					firstUserTurn = ct
					break
				}
			}
		}
	}

	return SidebarChat{
		ID:          id,
		Title:       resolveDisplayChatTitle(title, firstUserTurn, id, c.mtime),
		Program:     ProgramAntigravity,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
	}
}

func parseAntigravityHandoffMD(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var title, cwd string

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if title == "" && strings.HasPrefix(line, "# ") {
			t := strings.TrimPrefix(line, "# ")
			t = strings.TrimPrefix(t, "Restored conversation:")
			title = cleanChatTitle(t)
		} else if strings.HasPrefix(line, "- Session ID:") {
			s := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- Session ID:")), "`")
			if s != "" {
				id = s
			}
		} else if cwd == "" && strings.HasPrefix(line, "- Working folder:") {
			cwd = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- Working folder:")), "`")
		}
		if title != "" && cwd != "" {
			break
		}
	}

	return SidebarChat{
		ID:          id,
		Title:       resolveDisplayChatTitle(title, "", id, c.mtime),
		Program:     ProgramAntigravity,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
	}
}

func parseAntigravityTranscriptJSONL(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var cwd, parentID, explicitTitle, firstUserTurn string

	forEachJSONLLine(raw, func(line []byte) bool {
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			return true
		}
		if cwd == "" {
			cwd = stringField(obj, "cwd", "work_dir", "workspace")
		}
		if parentID == "" {
			if p := stringField(obj, "parent_id", "parent_session_id", "parentId"); p != "" && p != id {
				parentID = p
			}
		}
		if explicitTitle == "" {
			if t := cleanChatTitle(stringField(obj, "title", "summary")); t != "" {
				explicitTitle = t
			}
		}
		if firstUserTurn == "" {
			role := strings.ToLower(stringField(obj, "role"))
			recType := strings.ToLower(stringField(obj, "type"))
			if role == "user" || role == "human" || recType == "user" || recType == "user_request" || recType == "user_input" {
				txt := extractContentText(obj["content"])
				if txt == "" {
					txt = stringField(obj, "text", "message", "prompt")
				}
				txt = stripAntigravityWrapperTags(txt)
				if t := cleanChatTitle(txt); t != "" {
					firstUserTurn = t
				}
			}
		}
		if cwd != "" && (explicitTitle != "" || firstUserTurn != "") {
			return false
		}
		return true
	})

	title := resolveDisplayChatTitle(explicitTitle, firstUserTurn, id, c.mtime)
	isAuto, autoLabel := detectAutomaticChat(nil, title)
	return SidebarChat{
		ID:          id,
		Title:       title,
		Program:     ProgramAntigravity,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

// ---------------------------------------------------------------------------
// 6. Cursor: <HOME>/.cursor/{projects/<slug>/agent-transcripts,chats,agent-transcripts}
//    and <APPDATA|Application Support|XDG_CONFIG_HOME>/Cursor/User/workspaceStorage/*/workspace.json
// ---------------------------------------------------------------------------

func resolveCursorDataDirs(getenv func(string) string, allowUserHomeFallback bool) []string {
	seen := make(map[string]bool)
	var dirs []string
	add := func(p string) {
		c := strings.TrimSpace(p)
		if c == "" {
			return
		}
		clean := filepath.Clean(c)
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		seen[key] = true
		dirs = append(dirs, clean)
	}

	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		add(filepath.Join(home, ".cursor"))
		add(filepath.Join(home, "Library", "Application Support", "Cursor", "User", "workspaceStorage"))
		add(filepath.Join(home, ".config", "Cursor", "User", "workspaceStorage"))
	}
	if appData := strings.TrimSpace(getenv("APPDATA")); appData != "" {
		add(filepath.Join(appData, "Cursor", "User", "workspaceStorage"))
	}
	if xdgCfg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdgCfg != "" {
		add(filepath.Join(xdgCfg, "Cursor", "User", "workspaceStorage"))
	}
	return dirs
}

const maxCursorSkipBytes int64 = 16 * 1024 * 1024

// readCursorJSONLHead reads up to maxReadBytes of normal-length JSONL lines while
// streaming past oversized lines (including a first line > 128 KB) up to a safe
// skip bound so subsequent metadata lines remain readable without unbounded memory.
func readCursorJSONLHead(path string, maxReadBytes int64) ([]byte, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxReadBytes <= 0 {
		maxReadBytes = defaultScanMaxReadBytesPerFile
	}

	const bufSize = 16 * 1024
	rd := bufio.NewReaderSize(f, bufSize)
	var out bytes.Buffer
	var skipped int64
	firstLine := true

	for int64(out.Len()) < maxReadBytes {
		frag, readErr := rd.ReadSlice('\n')
		if firstLine {
			frag = stripUTF8BOM(frag)
			firstLine = false
		}
		if readErr == bufio.ErrBufferFull {
			// Oversized line chunk: accumulate into a bounded buffer only if it can still fit in maxReadBytes.
			var lineBuf bytes.Buffer
			if int64(len(frag)) <= maxReadBytes-int64(out.Len()) {
				lineBuf.Write(frag)
			} else {
				skipped += int64(len(frag))
				lineBuf.Reset()
			}
			discarding := lineBuf.Len() == 0
			for readErr == bufio.ErrBufferFull {
				if skipped >= maxCursorSkipBytes {
					return out.Bytes(), nil
				}
				frag, readErr = rd.ReadSlice('\n')
				if discarding {
					skipped += int64(len(frag))
					continue
				}
				if int64(lineBuf.Len()+len(frag)) <= maxReadBytes-int64(out.Len()) {
					lineBuf.Write(frag)
				} else {
					skipped += int64(lineBuf.Len() + len(frag))
					lineBuf.Reset()
					discarding = true
				}
			}
			if !discarding && len(frag) > 0 && int64(lineBuf.Len()+len(frag)) <= maxReadBytes-int64(out.Len()) {
				lineBuf.Write(frag)
				out.Write(lineBuf.Bytes())
			} else if discarding {
				skipped += int64(len(frag))
			}
			if readErr != nil && readErr != bufio.ErrBufferFull {
				break
			}
			continue
		}
		if len(frag) > 0 {
			rem := maxReadBytes - int64(out.Len())
			if int64(len(frag)) <= rem {
				out.Write(frag)
			} else {
				out.Write(frag[:rem])
				break
			}
		}
		if readErr != nil {
			break
		}
	}
	return out.Bytes(), nil
}

func scanCursorLocalChats(dirs []string, maxFiles int, maxReadBytes int64) []SidebarChat {
	if len(dirs) == 0 {
		return nil
	}
	var cands []scanCandidate
	seenDir := make(map[string]bool)
	seenPath := make(map[string]bool)
	visited := 0

	addCandidate := func(p string, encodedCwd string, sessionID string) {
		clean := filepath.Clean(p)
		if seenPath[clean] {
			return
		}
		fi, ok := safeStatRegularFile(clean)
		if !ok {
			return
		}
		seenPath[clean] = true
		cands = append(cands, scanCandidate{
			path:       clean,
			mtime:      fi.ModTime(),
			size:       fi.Size(),
			encodedCwd: encodedCwd,
			sessionID:  sessionID,
		})
	}

	walkTranscriptDir := func(root, encodedCwd string) {
		if !isSafeDirEntryDir(root) || visited >= maxScanWalkFiles || len(cands) >= maxScanWalkFiles {
			return
		}
		cleanRoot := filepath.Clean(root)
		baseDepth := strings.Count(cleanRoot, string(os.PathSeparator))
		_ = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if visited >= maxScanWalkFiles || len(cands) >= maxScanWalkFiles {
				return filepath.SkipAll
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - baseDepth
				if depth > maxCodexWalkDepth {
					return filepath.SkipDir
				}
				if pf.IsReparsePoint(p) || IsSecretFileName(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			visited++
			if visited > maxScanWalkFiles {
				return filepath.SkipAll
			}
			name := d.Name()
			if IsSecretFileName(name) || isForbiddenHistoryExt(name) {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(name))
			if ext != ".jsonl" && ext != ".json" && ext != ".md" {
				return nil
			}
			// Skip config/descriptor JSON files (including workspace.json, which is a folder descriptor, not a chat).
			if strings.EqualFold(name, "mcp.json") || strings.EqualFold(name, "hooks.json") ||
				strings.EqualFold(name, "argv.json") || strings.EqualFold(name, "workspace.json") {
				return nil
			}
			sid := strings.TrimSuffix(name, filepath.Ext(name))
			if sid == "" {
				return nil
			}
			addCandidate(p, encodedCwd, sid)
			return nil
		})
	}

	for _, rawRoot := range dirs {
		root := filepath.Clean(strings.TrimSpace(rawRoot))
		if root == "" || seenDir[strings.ToLower(root)] || !isSafeDirEntryDir(root) {
			continue
		}
		seenDir[strings.ToLower(root)] = true
		if visited >= maxScanWalkFiles || len(cands) >= maxScanWalkFiles {
			break
		}

		// 1. <HOME>/.cursor/projects/<slug>/agent-transcripts/**/*
		projectsDir := filepath.Join(root, "projects")
		if isSafeDirEntryDir(projectsDir) {
			if projEnts, err := os.ReadDir(projectsDir); err == nil {
				for _, pe := range projEnts {
					if visited >= maxScanWalkFiles || len(cands) >= maxScanWalkFiles {
						break
					}
					if !pe.IsDir() || pe.Type()&os.ModeSymlink != 0 || IsSecretFileName(pe.Name()) {
						continue
					}
					projDir := filepath.Join(projectsDir, pe.Name())
					if !isSafeDirEntryDir(projDir) {
						continue
					}
					walkTranscriptDir(filepath.Join(projDir, "agent-transcripts"), pe.Name())
					walkTranscriptDir(filepath.Join(projDir, "chats"), pe.Name())
				}
			}
		}

		// 2. <HOME>/.cursor/{agent-transcripts,chats}/**/*
		walkTranscriptDir(filepath.Join(root, "agent-transcripts"), "")
		walkTranscriptDir(filepath.Join(root, "chats"), "")

		// Note: workspaceStorage/*/workspace.json is intentionally skipped because it is a
		// folder descriptor rather than a chat, and state.vscdb is never read.
	}

	cands = sortScanCandidatesNewest(cands, maxFiles)
	out := make([]SidebarChat, 0, len(cands))
	for _, c := range cands {
		var (
			raw []byte
			err error
		)
		if strings.EqualFold(filepath.Ext(c.path), ".jsonl") {
			raw, err = readCursorJSONLHead(c.path, maxReadBytes)
		} else {
			raw, err = readBoundedRegularFile(c.path, maxReadBytes)
		}
		if err != nil {
			continue
		}
		out = append(out, parseCursorChatHead(raw, c))
	}
	return out
}

func parseCursorChatHead(raw []byte, c scanCandidate) SidebarChat {
	raw = stripUTF8BOM(raw)
	base := strings.ToLower(filepath.Base(c.path))
	if base == "workspace.json" {
		return parseCursorWorkspaceJSON(raw, c)
	}
	switch strings.ToLower(filepath.Ext(c.path)) {
	case ".json":
		return parseCursorChatJSON(raw, c)
	case ".md":
		ch := parseAntigravityHandoffMD(raw, c)
		ch.Program = ProgramCursor
		if ch.FolderPath == "" && c.encodedCwd != "" {
			ch.FolderPath = decodeClaudeProjectSlug(c.encodedCwd)
			ch.FolderName = folderNameFromPath(ch.FolderPath)
		}
		return ch
	default:
		return parseCursorTranscriptJSONL(raw, c)
	}
}

func parseCursorTranscriptJSONL(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var cwd, parentID, explicitTitle, firstUserTurn string

	forEachJSONLLine(raw, func(line []byte) bool {
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			return true
		}
		if id == c.sessionID {
			if s := stringField(obj, "session_id", "sessionId", "chat_id", "chatId", "id"); s != "" && isSafeDiscoverySessionID(s) {
				id = s
			}
		}
		if cwd == "" {
			cwd = stringField(obj, "cwd", "work_dir", "workspace", "folder", "folder_path", "directory")
		}
		if parentID == "" {
			if p := stringField(obj, "parent_id", "parent_session_id", "parentId"); p != "" && p != id {
				parentID = p
			}
		}
		if explicitTitle == "" {
			if t := cleanChatTitle(stringField(obj, "title", "name", "summary")); t != "" {
				explicitTitle = t
			}
		}
		if firstUserTurn == "" {
			role := strings.ToLower(stringField(obj, "role"))
			recType := strings.ToLower(stringField(obj, "type"))
			if role == "user" || role == "human" || recType == "user" || recType == "user_request" {
				txt := extractContentText(obj["content"])
				if txt == "" {
					if msg, ok := obj["message"].(map[string]any); ok {
						txt = extractContentText(msg["content"])
					}
				}
				if txt == "" {
					txt = stringField(obj, "text", "message", "prompt")
				}
				if t := cleanChatTitle(txt); t != "" {
					firstUserTurn = t
				}
			}
		}
		if cwd != "" && (explicitTitle != "" || firstUserTurn != "") {
			return false
		}
		return true
	})

	if cwd == "" && c.encodedCwd != "" {
		cwd = decodeClaudeProjectSlug(c.encodedCwd)
	}
	title := resolveDisplayChatTitle(explicitTitle, firstUserTurn, id, c.mtime)
	isAuto, autoLabel := detectAutomaticChat(nil, title)
	return SidebarChat{
		ID:          id,
		Title:       title,
		Program:     ProgramCursor,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
		IsAutomatic: isAuto,
		AutoLabel:   autoLabel,
	}
}

func parseCursorChatJSON(raw []byte, c scanCandidate) SidebarChat {
	id := c.sessionID
	var explicitTitle, firstUserTurn, cwd, parentID string

	var doc struct {
		ID        string `json:"id"`
		SessionID string `json:"session_id"`
		Title     string `json:"title"`
		Name      string `json:"name"`
		Folder    string `json:"folder"`
		Workspace string `json:"workspace"`
		Cwd       string `json:"cwd"`
		ParentID  string `json:"parent_id"`
		Messages  []struct {
			Role    string `json:"role"`
			Text    string `json:"text"`
			Content any    `json:"content"`
		} `json:"messages"`
		Turns []struct {
			Role string `json:"role"`
			Text string `json:"text"`
		} `json:"turns"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		if s := firstNonEmptyString(doc.SessionID, doc.ID); s != "" && isSafeDiscoverySessionID(s) {
			id = s
		}
		explicitTitle = cleanChatTitle(firstNonEmptyString(doc.Title, doc.Name))
		cwd = firstNonEmptyString(doc.Cwd, doc.Workspace, doc.Folder)
		if p := strings.TrimSpace(doc.ParentID); p != "" && p != id {
			parentID = p
		}
		for _, m := range doc.Messages {
			if strings.EqualFold(strings.TrimSpace(m.Role), "user") {
				txt := m.Text
				if txt == "" {
					txt = extractContentText(m.Content)
				}
				if ct := cleanChatTitle(txt); ct != "" {
					firstUserTurn = ct
					break
				}
			}
		}
		if firstUserTurn == "" {
			for _, t := range doc.Turns {
				if strings.EqualFold(strings.TrimSpace(t.Role), "user") {
					if ct := cleanChatTitle(t.Text); ct != "" {
						firstUserTurn = ct
						break
					}
				}
			}
		}
	}

	if strings.HasPrefix(strings.ToLower(cwd), "file://") {
		if decoded := decodeCursorFileURI(cwd); decoded != "" {
			cwd = decoded
		}
	}
	if cwd == "" && c.encodedCwd != "" {
		cwd = decodeClaudeProjectSlug(c.encodedCwd)
	}
	return SidebarChat{
		ID:          id,
		Title:       resolveDisplayChatTitle(explicitTitle, firstUserTurn, id, c.mtime),
		Program:     ProgramCursor,
		FolderName:  folderNameFromPath(cwd),
		FolderPath:  cwd,
		ParentID:    parentID,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
	}
}

func parseCursorWorkspaceJSON(raw []byte, c scanCandidate) SidebarChat {
	var doc struct {
		Folder    string `json:"folder"`
		Workspace string `json:"workspace"`
		Title     string `json:"title"`
	}
	var cwd, title string
	if err := json.Unmarshal(raw, &doc); err == nil {
		title = cleanChatTitle(doc.Title)
		rawURI := firstNonEmptyString(doc.Folder, doc.Workspace)
		if strings.HasPrefix(strings.ToLower(rawURI), "file://") {
			cwd = decodeCursorFileURI(rawURI)
		} else {
			cwd = rawURI
		}
	}
	folderName := folderNameFromPath(cwd)
	if title == "" && folderName != "" {
		title = folderName
	}
	return SidebarChat{
		ID:          c.sessionID,
		Title:       resolveDisplayChatTitle(title, "", c.sessionID, c.mtime),
		Program:     ProgramCursor,
		FolderName:  folderName,
		FolderPath:  cwd,
		UpdatedAt:   c.mtime,
		HistoryPath: c.path,
		SizeBytes:   c.size,
	}
}

func decodeCursorFileURI(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return ""
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return ""
	}
	p, err := url.PathUnescape(u.Path)
	if err != nil {
		return ""
	}
	// On Windows file:///C:/Users/... has a leading slash before drive letter.
	if len(p) >= 3 && p[0] == '/' && isASCIIAlpha(p[1]) && p[2] == ':' {
		p = p[1:]
		p = strings.ReplaceAll(p, "/", `\`)
	}
	return p
}
