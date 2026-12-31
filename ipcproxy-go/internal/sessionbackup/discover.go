package sessionbackup

import (
	"bufio"
	"encoding/json"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	maxCodexWalkFiles      = 2000
	maxCodexWalkDepth      = 8
	maxCodexMetaInspect    = 200
	maxCodexIndexReadBytes = 8 << 20
	maxMetaHeaderBytes     = 16 * 1024
)

var discoverSessionIDRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

// DiscoverConversationFiles locates safe, non-secret local conversation history files
// for the given program, sessionID, and working directory without modifying or locking
// any running session.
//
// If env is nil, os.Getenv is used. All returned paths are regular non-symlink files
// verified against IsSecretFileName and per-harness allowlists.
func DiscoverConversationFiles(program, sessionID, workDir string, env func(string) string) []string {
	sid := strings.TrimSpace(sessionID)
	if sid != "" && !isSafeDiscoverySessionID(sid) {
		return nil
	}
	cwd := strings.TrimSpace(workDir)

	getenv := env
	allowUserHomeFallback := false
	if getenv == nil {
		getenv = os.Getenv
		allowUserHomeFallback = true
	}

	rawProg := strings.TrimSpace(program)
	if rawProg == "" {
		if sid == "" {
			return nil
		}
		for _, p := range SupportedPrograms {
			if found := discoverForProgram(p, sid, cwd, getenv, allowUserHomeFallback); len(found) > 0 {
				return found
			}
		}
		return nil
	}

	normProg, err := NormalizeProgram(rawProg)
	if err != nil {
		return nil
	}
	return discoverForProgram(normProg, sid, cwd, getenv, allowUserHomeFallback)
}

func discoverForProgram(program, sessionID, workDir string, getenv func(string) string, allowUserHomeFallback bool) []string {
	var raw []string
	switch program {
	case ProgramClaudeCode:
		raw = discoverClaudeFiles(sessionID, workDir, getenv, allowUserHomeFallback)
	case ProgramCodex:
		raw = discoverCodexFiles(sessionID, workDir, getenv, allowUserHomeFallback)
	case ProgramGrok:
		raw = discoverGrokFiles(sessionID, workDir, getenv, allowUserHomeFallback)
	case ProgramOpenCode:
		raw = discoverOpenCodeFiles(sessionID, workDir, getenv, allowUserHomeFallback)
	case ProgramAntigravity:
		raw = discoverAntigravityFiles(sessionID, getenv, allowUserHomeFallback)
	default:
		return nil
	}
	return filterSafeDiscoveredFiles(raw)
}

func isSafeDiscoverySessionID(sid string) bool {
	if sid == "" || sid == "." || sid == ".." {
		return false
	}
	if strings.Contains(sid, "..") || strings.ContainsAny(sid, `/\`+"\x00") {
		return false
	}
	return discoverSessionIDRe.MatchString(sid)
}

func discoverHomeDir(getenv func(string) string, allowUserHomeFallback bool) string {
	if h := strings.TrimSpace(getenv("HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(getenv("USERPROFILE")); h != "" {
		return h
	}
	if drv, hp := strings.TrimSpace(getenv("HOMEDRIVE")), strings.TrimSpace(getenv("HOMEPATH")); drv != "" && hp != "" {
		return drv + hp
	}
	if allowUserHomeFallback {
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			return strings.TrimSpace(h)
		}
	}
	return ""
}

func isForbiddenHistoryExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".lock", ".lck",
		".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".cookie", ".cookies":
		return true
	}
	return false
}

func isSafeDiscoveredFile(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	if IsSecretFileName(p) || isForbiddenHistoryExt(p) {
		return false
	}
	if err := checkNoSymlinkPath(p); err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || pf.IsReparsePoint(p) {
		return false
	}
	if fileInfoHardlinkCount(fi) > 1 {
		return false
	}
	if fi.Size() > MaxSnapshotFileBytes {
		return false
	}
	return true
}

func isSafeDirEntryDir(path string) bool {
	if err := checkNoSymlinkPath(path); err != nil {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 && !pf.IsReparsePoint(path)
}

func filterSafeDiscoveredFiles(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || seen[clean] {
			continue
		}
		if !isSafeDiscoveredFile(clean) {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type discoveredCandidate struct {
	path  string
	mtime time.Time
}

func pickNewestCandidate(cands []discoveredCandidate) string {
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].mtime.Equal(cands[j].mtime) {
			return cands[i].mtime.After(cands[j].mtime)
		}
		return cands[i].path < cands[j].path
	})
	return cands[0].path
}

// ---------------------------------------------------------------------------
// 1. Claude Code
// ---------------------------------------------------------------------------

func resolveClaudeDir(getenv func(string) string, allowUserHomeFallback bool) string {
	if d := strings.TrimSpace(getenv("CLAUDE_CONFIG_DIR")); d != "" {
		return d
	}
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		return filepath.Join(home, ".claude")
	}
	return ""
}

func claudeProjectKeyCandidates(workDir string) []string {
	w := strings.TrimSpace(workDir)
	if w == "" {
		return nil
	}
	variants := []string{w}
	if trimmed := trimTrailingPathSeps(w); trimmed != "" && trimmed != w {
		variants = append(variants, trimmed)
	}
	if cleaned := filepath.Clean(w); cleaned != "" && cleaned != "." {
		variants = append(variants, cleaned)
	}
	seen := make(map[string]bool, len(variants))
	out := make([]string, 0, len(variants))
	for _, v := range variants {
		key := claudeProjectNonAlnumRe.ReplaceAllString(v, "-")
		if key == "" {
			key = "-"
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func trimTrailingPathSeps(p string) string {
	trimmed := strings.TrimRight(p, `/\`)
	if trimmed == "" {
		return p
	}
	// Preserve Windows drive root like "C:\".
	if len(trimmed) == 2 && trimmed[1] == ':' {
		return p
	}
	return trimmed
}

func discoverClaudeFiles(sessionID, workDir string, getenv func(string) string, allowUserHomeFallback bool) []string {
	root := resolveClaudeDir(getenv, allowUserHomeFallback)
	if root == "" {
		return nil
	}
	projectsDir := filepath.Join(root, "projects")
	if !isSafeDirEntryDir(projectsDir) {
		return nil
	}

	keys := claudeProjectKeyCandidates(workDir)

	if sessionID != "" {
		targetName := sessionID + ".jsonl"
		if IsSecretFileName(targetName) {
			return nil
		}
		// 1. Direct lookup in <ClaudeDir>/projects/<encoded-cwd>/<sessionID>.jsonl
		for _, key := range keys {
			p := filepath.Join(projectsDir, key, targetName)
			if isSafeDiscoveredFile(p) {
				return []string{p}
			}
		}
		// 2. Fallback scan across <ClaudeDir>/projects/*/<sessionID>.jsonl
		ents, err := os.ReadDir(projectsDir)
		if err != nil {
			return nil
		}
		var cands []discoveredCandidate
		for _, e := range ents {
			if e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) {
				continue
			}
			subDir := filepath.Join(projectsDir, e.Name())
			if !isSafeDirEntryDir(subDir) {
				continue
			}
			p := filepath.Join(subDir, targetName)
			if !isSafeDiscoveredFile(p) {
				continue
			}
			if fi, err := os.Lstat(p); err == nil {
				cands = append(cands, discoveredCandidate{path: p, mtime: fi.ModTime()})
			}
		}
		if best := pickNewestCandidate(cands); best != "" {
			return []string{best}
		}
		return nil
	}

	// Blank sessionID: newest .jsonl in <encoded-cwd>
	for _, key := range keys {
		projDir := filepath.Join(projectsDir, key)
		if !isSafeDirEntryDir(projDir) {
			continue
		}
		ents, err := os.ReadDir(projDir)
		if err != nil {
			continue
		}
		var cands []discoveredCandidate
		for _, e := range ents {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !strings.EqualFold(filepath.Ext(name), ".jsonl") || IsSecretFileName(name) {
				continue
			}
			p := filepath.Join(projDir, name)
			if !isSafeDiscoveredFile(p) {
				continue
			}
			if fi, err := os.Lstat(p); err == nil {
				cands = append(cands, discoveredCandidate{path: p, mtime: fi.ModTime()})
			}
		}
		if best := pickNewestCandidate(cands); best != "" {
			return []string{best}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 2. Codex
// ---------------------------------------------------------------------------

func resolveCodexHome(getenv func(string) string, allowUserHomeFallback bool) string {
	if d := strings.TrimSpace(getenv("CODEX_HOME")); d != "" {
		return d
	}
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		return filepath.Join(home, ".codex")
	}
	return ""
}

func isCodexRolloutFileName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(low, "rollout-") && strings.HasSuffix(low, ".jsonl")
}

func walkCodexRollouts(sessionsDir string) []discoveredCandidate {
	if !isSafeDirEntryDir(sessionsDir) {
		return nil
	}
	var cands []discoveredCandidate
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
		if visited > maxCodexWalkFiles {
			return fs.SkipAll
		}
		if !isCodexRolloutFileName(name) || !isSafeDiscoveredFile(path) {
			return nil
		}
		if fi, err := os.Lstat(path); err == nil {
			cands = append(cands, discoveredCandidate{path: path, mtime: fi.ModTime()})
		}
		return nil
	})
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].mtime.Equal(cands[j].mtime) {
			return cands[i].mtime.After(cands[j].mtime)
		}
		return cands[i].path < cands[j].path
	})
	return cands
}

type codexIndexEntry struct {
	ID          string `json:"id"`
	SessionID   string `json:"session_id"`
	ThreadID    string `json:"thread_id"`
	ThreadName  string `json:"thread_name"`
	UpdatedAt   string `json:"updated_at"`
	Path        string `json:"path"`
	RolloutPath string `json:"rollout_path"`
	SessionPath string `json:"session_path"`
	File        string `json:"file"`
}

func (e codexIndexEntry) canonicalID() string {
	for _, s := range []string{e.ID, e.SessionID, e.ThreadID} {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func (e codexIndexEntry) explicitPath() string {
	for _, s := range []string{e.Path, e.RolloutPath, e.SessionPath, e.File} {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func readCodexSessionIndex(codexRoot string) []codexIndexEntry {
	idxPath := filepath.Join(codexRoot, "session_index.jsonl")
	if !isSafeDiscoveredFile(idxPath) {
		return nil
	}
	f, err := openSafeRegularRead(idxPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxCodexIndexReadBytes))
	if err != nil {
		return nil
	}
	var out []codexIndexEntry
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry codexIndexEntry
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			out = append(out, entry)
		}
	}
	return out
}

func readCodexRolloutMeta(path string) (id, cwd string) {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()

	sc := bufio.NewScanner(io.LimitReader(f, maxMetaHeaderBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var doc struct {
			Type    string `json:"type"`
			Payload struct {
				ID  string `json:"id"`
				Cwd string `json:"cwd"`
			} `json:"payload"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err == nil && doc.Type == "session_meta" {
			return strings.TrimSpace(doc.Payload.ID), strings.TrimSpace(doc.Payload.Cwd)
		}
		break
	}
	return "", ""
}

func isPathWithinDir(root, candidate string) bool {
	absRoot, err1 := filepath.Abs(root)
	absCand, err2 := filepath.Abs(candidate)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func sameNormalizedPath(a, b string) bool {
	na := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(a), `\`, "/"), "/")
	nb := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(b), `\`, "/"), "/")
	if na == "" || nb == "" {
		return false
	}
	return strings.EqualFold(na, nb)
}

func discoverCodexFiles(sessionID, workDir string, getenv func(string) string, allowUserHomeFallback bool) []string {
	root := resolveCodexHome(getenv, allowUserHomeFallback)
	if root == "" {
		return nil
	}
	sessionsDir := filepath.Join(root, "sessions")
	rollouts := walkCodexRollouts(sessionsDir)

	matchRolloutByID := func(id string) string {
		lowID := strings.ToLower(strings.TrimSpace(id))
		if lowID == "" {
			return ""
		}
		for _, c := range rollouts {
			if strings.Contains(strings.ToLower(filepath.Base(c.path)), lowID) {
				return c.path
			}
		}
		return ""
	}

	resolveIndexEntryPath := func(entry codexIndexEntry) string {
		if raw := entry.explicitPath(); raw != "" {
			if strings.ContainsRune(raw, 0) {
				return ""
			}
			// Reject Windows backslash traversal on POSIX as well.
			normRaw := strings.ReplaceAll(raw, `\`, "/")
			for _, seg := range strings.Split(normRaw, "/") {
				if seg == ".." {
					return ""
				}
			}
			cand := filepath.FromSlash(normRaw)
			if !filepath.IsAbs(cand) {
				cand = filepath.Join(root, cand)
			}
			if isPathWithinDir(sessionsDir, cand) &&
				checkNoSymlinkUnder(sessionsDir, cand) == nil &&
				isCodexRolloutFileName(filepath.Base(cand)) &&
				isSafeDiscoveredFile(cand) {
				return cand
			}
		}
		if id := entry.canonicalID(); id != "" && isSafeDiscoverySessionID(id) {
			if p := matchRolloutByID(id); p != "" {
				return p
			}
		}
		return ""
	}

	if sessionID != "" {
		// 1. Direct filename match: <CodexHome>/sessions/**/rollout-*<sessionID>*.jsonl
		if p := matchRolloutByID(sessionID); p != "" {
			return []string{p}
		}
		// 2. Match via session_index.jsonl (strictly by ID, never thread_name)
		entries := readCodexSessionIndex(root)
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			if strings.EqualFold(e.canonicalID(), sessionID) {
				if p := resolveIndexEntryPath(e); p != "" {
					return []string{p}
				}
			}
		}
		// 3. Fallback: inspect session_meta header of recent rollout files for matching payload.id
		limit := len(rollouts)
		if limit > maxCodexMetaInspect {
			limit = maxCodexMetaInspect
		}
		for _, c := range rollouts[:limit] {
			metaID, _ := readCodexRolloutMeta(c.path)
			if metaID != "" && strings.EqualFold(metaID, sessionID) {
				return []string{c.path}
			}
		}
		return nil
	}

	// Blank sessionID: match newest rollout whose session_meta cwd matches workDir.
	if workDir != "" {
		limit := len(rollouts)
		if limit > maxCodexMetaInspect {
			limit = maxCodexMetaInspect
		}
		for _, c := range rollouts[:limit] {
			_, metaCwd := readCodexRolloutMeta(c.path)
			if sameNormalizedPath(metaCwd, workDir) {
				return []string{c.path}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 3. Grok Build (STRICTLY updates.jsonl only — NEVER sidecars!)
// ---------------------------------------------------------------------------

func resolveGrokHome(getenv func(string) string, allowUserHomeFallback bool) string {
	if d := strings.TrimSpace(getenv("GROK_HOME")); d != "" {
		return d
	}
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		return filepath.Join(home, ".grok")
	}
	return ""
}

func grokEncodedCwdCandidates(workDir string) []string {
	w := strings.TrimSpace(workDir)
	if w == "" {
		return nil
	}
	rawVariants := []string{w}
	if trimmed := trimTrailingPathSeps(w); trimmed != "" && trimmed != w {
		rawVariants = append(rawVariants, trimmed)
	}
	if cleaned := filepath.Clean(w); cleaned != "" && cleaned != "." {
		rawVariants = append(rawVariants, cleaned)
	}
	// Support cross-separator Windows/POSIX paths (e.g. C:/proj vs C:\proj).
	if strings.Contains(w, `\`) {
		slash := strings.ReplaceAll(w, `\`, "/")
		rawVariants = append(rawVariants, slash, trimTrailingPathSeps(slash))
	} else if len(w) >= 3 && w[1] == ':' && w[2] == '/' {
		back := strings.ReplaceAll(w, "/", `\`)
		rawVariants = append(rawVariants, back, trimTrailingPathSeps(back))
	}

	seen := make(map[string]bool, len(rawVariants)*2)
	out := make([]string, 0, len(rawVariants)*2)
	add := func(enc string) {
		if enc == "" || enc == "." || enc == ".." || strings.ContainsAny(enc, `/\`) {
			return
		}
		if !seen[enc] {
			seen[enc] = true
			out = append(out, enc)
		}
	}
	for _, v := range rawVariants {
		if v == "" {
			continue
		}
		esc := url.PathEscape(v)
		// Grok encodes ':' as %3A so Windows drive paths are valid folder names.
		add(strings.ReplaceAll(esc, ":", "%3A"))
		add(esc)
	}
	return out
}

func discoverGrokFiles(sessionID, workDir string, getenv func(string) string, allowUserHomeFallback bool) []string {
	root := resolveGrokHome(getenv, allowUserHomeFallback)
	if root == "" {
		return nil
	}
	sessionsDir := filepath.Join(root, "sessions")
	if !isSafeDirEntryDir(sessionsDir) {
		return nil
	}

	encodedCwds := grokEncodedCwdCandidates(workDir)

	if sessionID != "" {
		// 1. Direct lookup: <GrokHome>/sessions/<url-escaped-cwd-with-%3A>/<sessionID>/updates.jsonl
		for _, enc := range encodedCwds {
			p := filepath.Join(sessionsDir, enc, sessionID, "updates.jsonl")
			if filepath.Base(p) == "updates.jsonl" && isSafeDiscoveredFile(p) {
				return []string{p}
			}
		}
		// 2. Fallback scan: <GrokHome>/sessions/*/<sessionID>/updates.jsonl
		ents, err := os.ReadDir(sessionsDir)
		if err != nil {
			return nil
		}
		var cands []discoveredCandidate
		for _, e := range ents {
			if e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) {
				continue
			}
			cwdDir := filepath.Join(sessionsDir, e.Name())
			if !isSafeDirEntryDir(cwdDir) {
				continue
			}
			p := filepath.Join(cwdDir, sessionID, "updates.jsonl")
			if filepath.Base(p) != "updates.jsonl" || !isSafeDiscoveredFile(p) {
				continue
			}
			if fi, err := os.Lstat(p); err == nil {
				cands = append(cands, discoveredCandidate{path: p, mtime: fi.ModTime()})
			}
		}
		if best := pickNewestCandidate(cands); best != "" {
			return []string{best}
		}
		return nil
	}

	// Blank sessionID: newest updates.jsonl under <GrokHome>/sessions/<encoded-cwd>/*
	for _, enc := range encodedCwds {
		cwdDir := filepath.Join(sessionsDir, enc)
		if !isSafeDirEntryDir(cwdDir) {
			continue
		}
		ents, err := os.ReadDir(cwdDir)
		if err != nil {
			continue
		}
		var cands []discoveredCandidate
		for _, e := range ents {
			if e.Type()&os.ModeSymlink != 0 || IsSecretFileName(e.Name()) {
				continue
			}
			sessDir := filepath.Join(cwdDir, e.Name())
			if !isSafeDirEntryDir(sessDir) {
				continue
			}
			p := filepath.Join(sessDir, "updates.jsonl")
			if filepath.Base(p) != "updates.jsonl" || !isSafeDiscoveredFile(p) {
				continue
			}
			if fi, err := os.Lstat(p); err == nil {
				cands = append(cands, discoveredCandidate{path: p, mtime: fi.ModTime()})
			}
		}
		if best := pickNewestCandidate(cands); best != "" {
			return []string{best}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 4. OpenCode (STRICTLY exported JSON in <OpenCodeDataDir>/imports/ — NEVER opencode.db!)
// ---------------------------------------------------------------------------

func resolveOpenCodeDataDirs(getenv func(string) string, allowUserHomeFallback bool) []string {
	var raw []string
	if xdg := strings.TrimSpace(getenv("XDG_DATA_HOME")); xdg != "" {
		raw = append(raw, filepath.Join(xdg, "opencode"))
	}
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		raw = append(raw, filepath.Join(home, ".local", "share", "opencode"))
	}
	if local := strings.TrimSpace(getenv("LOCALAPPDATA")); local != "" {
		raw = append(raw, filepath.Join(local, "opencode"))
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		clean := filepath.Clean(d)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func discoverOpenCodeFiles(sessionID, workDir string, getenv func(string) string, allowUserHomeFallback bool) []string {
	dirs := resolveOpenCodeDataDirs(getenv, allowUserHomeFallback)
	if len(dirs) == 0 {
		return nil
	}

	openCodeSubdirs := []string{"imports", "exports", "restored"}

	if sessionID != "" {
		targetName := sessionID + ".json"
		if IsSecretFileName(targetName) || strings.EqualFold(sessionID, "opencode.db") {
			return nil
		}
		for _, dataDir := range dirs {
			for _, sub := range openCodeSubdirs {
				subDir := filepath.Join(dataDir, sub)
				if !isSafeDirEntryDir(subDir) {
					continue
				}
				p := filepath.Join(subDir, targetName)
				if strings.EqualFold(filepath.Ext(p), ".json") && isSafeDiscoveredFile(p) {
					return []string{p}
				}
			}
		}
		return nil
	}

	if workDir == "" {
		return nil
	}

	var cands []discoveredCandidate
	for _, dataDir := range dirs {
		for _, sub := range openCodeSubdirs {
			subDir := filepath.Join(dataDir, sub)
			if !isSafeDirEntryDir(subDir) {
				continue
			}
			ents, err := os.ReadDir(subDir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				name := e.Name()
				if !strings.EqualFold(filepath.Ext(name), ".json") || IsSecretFileName(name) {
					continue
				}
				p := filepath.Join(subDir, name)
				if !isSafeDiscoveredFile(p) {
					continue
				}
				if openCodeExportMatchesWorkDir(p, workDir) {
					if fi, err := os.Lstat(p); err == nil {
						cands = append(cands, discoveredCandidate{path: p, mtime: fi.ModTime()})
					}
				}
			}
		}
	}
	if best := pickNewestCandidate(cands); best != "" {
		return []string{best}
	}
	return nil
}

func openCodeExportMatchesWorkDir(path, workDir string) bool {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCodexIndexReadBytes))
	if err != nil {
		return false
	}
	var doc struct {
		Info struct {
			Directory string `json:"directory"`
		} `json:"info"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	return sameNormalizedPath(doc.Info.Directory, workDir)
}

// ---------------------------------------------------------------------------
// 5. Antigravity (STRICTLY safe non-secret transcript/handoff files only)
// ---------------------------------------------------------------------------

func resolveAntigravityRestoreRoots(getenv func(string) string, allowUserHomeFallback bool) []string {
	var raw []string
	if xdg := strings.TrimSpace(getenv("XDG_STATE_HOME")); xdg != "" {
		raw = append(raw, filepath.Join(xdg, "a4sx", "restored-antigravity"))
	}
	if local := strings.TrimSpace(getenv("LOCALAPPDATA")); local != "" {
		raw = append(raw, filepath.Join(local, "a4sx", "restored-antigravity"))
	}
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		raw = append(raw,
			filepath.Join(home, ".local", "state", "a4sx", "restored-antigravity"),
			filepath.Join(home, ".agent-mdx", "restored-antigravity"),
		)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		clean := filepath.Clean(d)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func discoverAntigravityFiles(sessionID string, getenv func(string) string, allowUserHomeFallback bool) []string {
	// Antigravity lookup always requires an explicit bound sessionID so we never scan
	// unrelated conversations or protected agent state.
	if sessionID == "" {
		return nil
	}

	// 1. Safe non-secret transcript files under ~/.gemini/antigravity/brain/<sessionID>/.system_generated/logs/
	if home := discoverHomeDir(getenv, allowUserHomeFallback); home != "" {
		logsDir := filepath.Join(home, ".gemini", "antigravity", "brain", sessionID, ".system_generated", "logs")
		if isSafeDirEntryDir(logsDir) {
			for _, name := range []string{"transcript.jsonl", "transcript_full.jsonl"} {
				p := filepath.Join(logsDir, name)
				if isSafeDiscoveredFile(p) {
					return []string{p}
				}
			}
		}
	}

	// 2. Safe non-secret restored handoff files (prefer structured session.json over handoff.md).
	for _, root := range resolveAntigravityRestoreRoots(getenv, allowUserHomeFallback) {
		sessDir := filepath.Join(root, sessionID)
		if !isSafeDirEntryDir(sessDir) {
			continue
		}
		for _, name := range []string{"session.json", "handoff.md"} {
			p := filepath.Join(sessDir, name)
			if isSafeDiscoveredFile(p) {
				return []string{p}
			}
		}
	}
	return nil
}
