package sessionbackup

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// MatchKindMetadata indicates the query matched the saved item's metadata
	// (name, program, computer name, kind, or storage label).
	MatchKindMetadata = "metadata"
	// MatchKindContent indicates the query matched inside the locally saved
	// conversation file on this computer.
	MatchKindContent = "content"
	// MatchKindBoth indicates the query matched both metadata and local chat content.
	MatchKindBoth = "both"

	maxSearchFileBytes    = 8 * 1024 * 1024 // 8 MiB safety cap per local file
	maxSearchDirFiles     = 64              // cap files scanned inside a snapshot dir
	maxSearchLineBytes    = 2 * 1024 * 1024 // 2 MiB max JSONL line
	maxSearchSnippetRunes = 180
	searchParallelMin     = 8
)

// SearchResult is a single match from a 100% local full-text search across
// saved item metadata and locally stored conversation files.
type SearchResult struct {
	Item         SavedItem `json:"item"`
	MatchKind    string    `json:"match_kind,omitempty"`
	MatchSnippet string    `json:"match_snippet,omitempty"`
	MatchRole    string    `json:"match_role,omitempty"`
}

// SearchFullText searches every saved item in the catalog by both metadata and
// locally stored conversation content on this computer only (100% local, zero
// network calls). Locked encrypted files are skipped gracefully without error.
func (c *Catalog) SearchFullText(query string) ([]SearchResult, error) {
	items, err := c.List()
	if err != nil {
		return nil, err
	}
	return SearchItemsFullText(items, query), nil
}

// SearchItemsFullText performs a 100% local case-insensitive substring/phrase
// search over items and their unencrypted local snapshot files on disk.
// Results preserve the input ordering (typically newest-first).
func SearchItemsFullText(items []SavedItem, query string) []SearchResult {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		out := make([]SearchResult, len(items))
		for i, it := range items {
			out[i] = SearchResult{Item: it}
		}
		return out
	}

	pq := prepareSearchQuery(trimmed)
	n := len(items)
	if n == 0 {
		return []SearchResult{}
	}

	type slot struct {
		matched bool
		res     SearchResult
	}
	slots := make([]slot, n)

	evalOne := func(i int) {
		it := items[i]
		metaMatch := matchesMetadata(it, pq)
		snippet, role, contentMatch := searchLocalItemContent(it, pq)
		if !metaMatch && !contentMatch {
			return
		}
		kind := MatchKindMetadata
		if metaMatch && contentMatch {
			kind = MatchKindBoth
		} else if contentMatch {
			kind = MatchKindContent
		}
		slots[i] = slot{
			matched: true,
			res: SearchResult{
				Item:         it,
				MatchKind:    kind,
				MatchSnippet: snippet,
				MatchRole:    role,
			},
		}
	}

	if n < searchParallelMin {
		for i := 0; i < n; i++ {
			evalOne(i)
		}
	} else {
		workers := runtime.GOMAXPROCS(0)
		if workers < 2 {
			workers = 2
		}
		if workers > 4 {
			workers = 4
		}
		if workers > n {
			workers = n
		}
		jobs := make(chan int, n)
		for i := 0; i < n; i++ {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					evalOne(idx)
				}
			}()
		}
		wg.Wait()
	}

	out := make([]SearchResult, 0, 16)
	for i := range slots {
		if slots[i].matched {
			out = append(out, slots[i].res)
		}
	}
	return out
}

type preparedSearchQuery struct {
	rawLower     string
	normLower    string
	terms        []string
	asciiNeedles [][]byte
}

func prepareSearchQuery(trimmed string) preparedSearchQuery {
	norm := collapseWhitespace(trimmed)
	normLower := strings.ToLower(norm)
	rawLower := strings.ToLower(trimmed)
	terms := strings.Fields(normLower)
	return preparedSearchQuery{
		rawLower:     rawLower,
		normLower:    normLower,
		terms:        terms,
		asciiNeedles: extractASCIITokens(normLower),
	}
}

// extractASCIITokens splits s into contiguous ASCII alphanumeric tokens for fast,
// allocation-free raw-byte pre-filtering prior to JSON parsing.
func extractASCIITokens(s string) [][]byte {
	var tokens [][]byte
	start := -1
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if isAlnum {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tokens = append(tokens, []byte(s[start:i]))
			start = -1
		}
	}
	if start >= 0 {
		tokens = append(tokens, []byte(s[start:]))
	}
	return tokens
}

func matchesMetadata(it SavedItem, pq preparedSearchQuery) bool {
	sk := EffectiveStorageKind(it)
	hay := strings.ToLower(it.Name + " " + it.Program + " " + it.ComputerName + " " + it.Kind + " " + sk + " " + StorageDisplayLabel(sk))
	if strings.Contains(hay, pq.normLower) || strings.Contains(hay, pq.rawLower) {
		return true
	}
	if len(pq.terms) == 0 {
		return false
	}
	for _, term := range pq.terms {
		if !strings.Contains(hay, term) {
			return false
		}
	}
	return true
}

func searchLocalItemContent(it SavedItem, pq preparedSearchQuery) (snippet, role string, ok bool) {
	// Never attempt to read or decrypt locked encrypted files.
	if it.Encrypted || EffectiveStorageKind(it) == StorageEncryptedFile {
		return "", "", false
	}
	snapPath := strings.TrimSpace(it.SnapshotPath)
	if snapPath == "" {
		return "", "", false
	}
	if isLockedOrSecretPath(snapPath) {
		return "", "", false
	}

	fi, err := os.Lstat(snapPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return "", "", false
	}
	if fi.IsDir() {
		return searchSnapshotDir(snapPath, pq)
	}
	if !fi.Mode().IsRegular() {
		return "", "", false
	}
	return searchLocalFile(snapPath, pq)
}

func searchSnapshotDir(dir string, pq preparedSearchQuery) (string, string, bool) {
	var candidates []string
	// Prioritize history/ files first, then other non-secret regular files.
	historyDir := filepath.Join(dir, "history")
	if ents, err := os.ReadDir(historyDir); err == nil {
		for _, e := range ents {
			if len(candidates) >= maxSearchDirFiles {
				break
			}
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			p := filepath.Join(historyDir, e.Name())
			if !isLockedOrSecretPath(p) {
				candidates = append(candidates, p)
			}
		}
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if len(candidates) >= maxSearchDirFiles {
				break
			}
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.EqualFold(e.Name(), "manifest.json") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if !isLockedOrSecretPath(p) {
				candidates = append(candidates, p)
			}
		}
	}
	for _, p := range candidates {
		if snippet, role, ok := searchLocalFile(p, pq); ok {
			return snippet, role, true
		}
	}
	return "", "", false
}

func searchLocalFile(path string, pq preparedSearchQuery) (string, string, bool) {
	if isLockedOrSecretPath(path) {
		return "", "", false
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSearchFileBytes))
	if err != nil || len(raw) == 0 {
		return "", "", false
	}
	if looksEncryptedOrBinary(raw) {
		return "", "", false
	}

	// Fast zero-allocation pre-filter on raw bytes before any JSON parsing.
	// Skipped only if the file uses \uXXXX JSON unicode escapes or the query has no ASCII tokens.
	if len(pq.asciiNeedles) > 0 && !bytes.Contains(raw, []byte(`\u`)) {
		for _, tok := range pq.asciiNeedles {
			if indexFoldASCII(raw, tok) < 0 {
				return "", "", false
			}
		}
	}

	return searchConversationText(string(raw), pq)
}

func isLockedOrSecretPath(path string) bool {
	if IsSecretFileName(path) {
		return true
	}
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".enc", ".a4sx-enc", ".age", ".gpg", ".pgp", ".kdbx", ".p12", ".pfx":
		return true
	}
	return false
}

func looksEncryptedOrBinary(raw []byte) bool {
	sample := raw
	if len(sample) > 512 {
		sample = sample[:512]
	}
	// Binary data (e.g. raw ciphertext, compressed archives, SQLite) contains NUL bytes.
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	trimmed := bytes.TrimSpace(sample)
	if len(trimmed) == 0 {
		return true
	}
	// Armored encrypted formats (PGP / age).
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP MESSAGE-----")) ||
		bytes.HasPrefix(trimmed, []byte("age-encryption.org/")) {
		return true
	}
	// JSON encrypted backup envelope detection (never try to decrypt or leak).
	if trimmed[0] == '{' {
		low := bytes.ToLower(trimmed)
		if bytes.Contains(low, []byte(`"a4sx.encrypted"`)) ||
			bytes.Contains(low, []byte(`"encrypted":true`)) ||
			bytes.Contains(low, []byte(`"encrypted": true`)) {
			return true
		}
		if bytes.Contains(low, []byte(`"ciphertext"`)) &&
			(bytes.Contains(low, []byte(`"nonce"`)) || bytes.Contains(low, []byte(`"salt"`)) || bytes.Contains(low, []byte(`"kdf"`))) {
			return true
		}
	}
	// Reject invalid UTF-8 binary blobs.
	if !utf8.Valid(sample) {
		// Allow a partial multi-byte UTF-8 rune only at the very end of the 512-byte slice.
		if len(sample) < 4 || !utf8.Valid(sample[:len(sample)-3]) {
			return true
		}
	}
	return false
}

// indexFoldASCII finds needle (already lowercase ASCII) inside haystack
// case-insensitively without allocating.
func indexFoldASCII(haystack, needle []byte) int {
	nLen := len(needle)
	if nLen == 0 {
		return 0
	}
	hLen := len(haystack)
	if nLen > hLen {
		return -1
	}
	first := needle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	limit := hLen - nLen
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c != first && c != firstUpper {
			continue
		}
		match := true
		for j := 1; j < nLen; j++ {
			hc := haystack[i+j]
			if hc >= 'A' && hc <= 'Z' {
				hc += 'a' - 'A'
			}
			if hc != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

type searchTurn struct {
	role string
	text string
}

func searchConversationText(raw string, pq preparedSearchQuery) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}

	// 0. Unwrap a4sx.backup/1 CLI backup envelopes.
	if unwrapped, ok := extractCLIBackupContent(trimmed); ok {
		trimmed = strings.TrimSpace(unwrapped)
		if trimmed == "" {
			return "", "", false
		}
	}

	// 1. Structured JSON ({"turns":[...]}, {"messages":[...]}, or [...]).
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if turns := parseAllStructuredTurns(trimmed); len(turns) > 0 {
			return matchInTurns(turns, pq)
		}
	}

	// 2. JSONL transcripts (one JSON object per line).
	if turns, sawJSONLines := parseAllJSONLTurns(trimmed); len(turns) > 0 {
		return matchInTurns(turns, pq)
	} else if sawJSONLines {
		// File was JSONL metadata/events with no human-readable turns; never expose raw JSON.
		return "", "", false
	}

	// If the entire file is a JSON object/array with no extractable turns (e.g. manifest
	// or encrypted envelope), never fall back to matching raw JSON syntax.
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		return "", "", false
	}

	// 3. Plain text / Markdown fallback.
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 64*1024), maxSearchLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if snippet, ok := matchTurnText(line, pq); ok {
			return snippet, "", true
		}
	}
	return "", "", false
}

func matchInTurns(turns []searchTurn, pq preparedSearchQuery) (string, string, bool) {
	for _, t := range turns {
		if snippet, ok := matchTurnText(t.text, pq); ok {
			return snippet, t.role, true
		}
	}
	return "", "", false
}

func matchTurnText(rawText string, pq preparedSearchQuery) (string, bool) {
	// Scrub any recognized secrets BEFORE matching or generating snippets.
	scrubbed := StripSecrets(rawText)
	clean := collapseWhitespace(scrubbed)
	if clean == "" {
		return "", false
	}
	lowerClean := strings.ToLower(clean)
	idx := strings.Index(lowerClean, pq.normLower)
	needleLen := len(pq.normLower)
	if idx < 0 && pq.rawLower != pq.normLower {
		idx = strings.Index(lowerClean, pq.rawLower)
		needleLen = len(pq.rawLower)
	}
	if idx < 0 {
		return "", false
	}

	// Map byte offset in lowerClean to rune index in clean (safe for Unicode).
	matchRuneStart := utf8.RuneCountInString(lowerClean[:idx])
	matchRuneLen := utf8.RuneCountInString(lowerClean[idx : idx+needleLen])
	snippet := buildCleanSnippet(clean, matchRuneStart, matchRuneLen, maxSearchSnippetRunes)
	snippet = StripSecrets(snippet)
	return snippet, true
}

func parseAllStructuredTurns(raw string) []searchTurn {
	var wrapper struct {
		Turns    []PreviewTurn `json:"turns"`
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
			Text    string `json:"text"`
			Info    *struct {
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
			out := make([]searchTurn, 0, len(wrapper.Turns))
			for _, t := range wrapper.Turns {
				if txt := strings.TrimSpace(t.Text); txt != "" {
					out = append(out, searchTurn{role: cleanRole(t.Role), text: txt})
				}
			}
			return out
		}
		if len(wrapper.Messages) > 0 {
			out := make([]searchTurn, 0, len(wrapper.Messages))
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
				out = append(out, searchTurn{role: cleanRole(role), text: txt})
			}
			return out
		}
	}
	var arr []PreviewTurn
	if err := json.Unmarshal([]byte(raw), &arr); err == nil && len(arr) > 0 {
		out := make([]searchTurn, 0, len(arr))
		for _, t := range arr {
			if txt := strings.TrimSpace(t.Text); txt != "" {
				out = append(out, searchTurn{role: cleanRole(t.Role), text: txt})
			}
		}
		return out
	}
	return nil
}

func parseAllJSONLTurns(raw string) ([]searchTurn, bool) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), maxSearchLineBytes)
	var turns []searchTurn
	sawJSON := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			continue
		}
		turn, isJSON, ok := parseSearchTurnLine(line)
		if isJSON {
			sawJSON = true
		}
		if ok {
			turns = append(turns, turn)
		}
	}
	return turns, sawJSON
}

func parseSearchTurnLine(line string) (searchTurn, bool, bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return searchTurn{}, false, false
	}
	if typ, _ := obj["type"].(string); typ == "session_meta" || typ == "session_header" {
		return searchTurn{}, true, false
	}
	role, _ := obj["role"].(string)
	txt := ""
	if msg, ok := obj["message"].(map[string]any); ok {
		if r, ok := msg["role"].(string); ok && r != "" {
			role = r
		}
		txt = extractContentText(msg["content"])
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
		return searchTurn{}, true, false
	}
	if role == "" {
		role, _ = obj["type"].(string)
	}
	return searchTurn{
		role: cleanRole(role),
		text: txt,
	}, true, true
}

// buildCleanSnippet extracts a clean, human-readable snippet around the matched
// sentence, snapping to sentence boundaries when short enough or word boundaries
// with ellipsis when long.
func buildCleanSnippet(clean string, matchStart, matchLen, maxRunes int) string {
	runes := []rune(clean)
	total := len(runes)
	if total == 0 {
		return ""
	}
	if matchStart < 0 {
		matchStart = 0
	}
	if matchStart > total {
		matchStart = total
	}
	matchEnd := matchStart + matchLen
	if matchEnd > total {
		matchEnd = total
	}

	// 1. Find enclosing sentence bounds.
	sentStart := 0
	for i := matchStart - 1; i >= 0; i-- {
		if isSentenceBoundary(runes, i) {
			sentStart = i + 1
			for sentStart < matchStart && unicode.IsSpace(runes[sentStart]) {
				sentStart++
			}
			break
		}
	}
	sentEnd := total
	for i := matchEnd; i < total; i++ {
		if isSentenceBoundary(runes, i) {
			sentEnd = i + 1
			break
		}
	}

	if sentEnd-sentStart <= maxRunes {
		return strings.TrimSpace(string(runes[sentStart:sentEnd]))
	}

	// 2. Sentence is longer than maxRunes: center window around the match on word boundaries.
	half := (maxRunes - matchLen) / 2
	if half < 16 {
		half = 16
	}
	winStart := matchStart - half
	if winStart < sentStart {
		winStart = sentStart
	}
	winEnd := winStart + maxRunes
	if winEnd > sentEnd {
		winEnd = sentEnd
		winStart = winEnd - maxRunes
		if winStart < sentStart {
			winStart = sentStart
		}
	}

	// Snap winStart forward to the next word boundary if we cut mid-word.
	if winStart > sentStart && !unicode.IsSpace(runes[winStart-1]) {
		for k := winStart; k < matchStart; k++ {
			if unicode.IsSpace(runes[k]) {
				winStart = k + 1
				break
			}
		}
	}
	// Snap winEnd backward to the previous word boundary if we cut mid-word.
	if winEnd < sentEnd && !unicode.IsSpace(runes[winEnd]) {
		for k := winEnd - 1; k > matchEnd; k-- {
			if unicode.IsSpace(runes[k]) {
				winEnd = k
				break
			}
		}
	}

	body := strings.TrimSpace(string(runes[winStart:winEnd]))
	var sb strings.Builder
	if winStart > sentStart {
		sb.WriteString("…")
	}
	sb.WriteString(body)
	if winEnd < sentEnd {
		sb.WriteString("…")
	}
	return sb.String()
}

func isSentenceBoundary(runes []rune, i int) bool {
	r := runes[i]
	if r != '.' && r != '!' && r != '?' {
		return false
	}
	if i+1 >= len(runes) {
		return true
	}
	next := runes[i+1]
	return unicode.IsSpace(next) || next == '"' || next == '\'' || next == ')' || next == ']'
}

func collapseWhitespace(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	inSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if !inSpace {
				sb.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		sb.WriteRune(r)
		inSpace = false
	}
	return strings.TrimSpace(sb.String())
}
