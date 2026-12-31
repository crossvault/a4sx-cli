package main

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

const (
	maxLocalSearchReadBytes = 2 * 1024 * 1024 // 2 MiB safety cap per local snapshot
	maxMatchSnippetRunes    = 110
)

// savedItemMatchesMetadata mirrors sessionbackup.FilterItems for a single item.
func savedItemMatchesMetadata(it sessionbackup.SavedItem, terms []string) bool {
	if len(terms) == 0 {
		return true
	}
	sk := sessionbackup.EffectiveStorageKind(it)
	hay := strings.ToLower(
		it.Name + " " + it.Program + " " + it.ComputerName + " " + it.Kind + " " + sk + " " + sessionbackup.StorageDisplayLabel(sk),
	)
	for _, term := range terms {
		if !strings.Contains(hay, term) {
			return false
		}
	}
	return true
}

// searchLocalSavedSnapshot searches an unencrypted local snapshot file on this computer
// for trimmedQuery / terms and returns a short single-line match snippet if found.
// It never reads encrypted files and never touches the network.
func searchLocalSavedSnapshot(it sessionbackup.SavedItem, trimmedQuery string, terms []string) (string, bool) {
	if it.Encrypted || len(terms) == 0 {
		return "", false
	}
	snapPath := strings.TrimSpace(it.SnapshotPath)
	if snapPath == "" {
		return "", false
	}
	f, err := pf.OpenRegularRead(snapPath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxLocalSearchReadBytes))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	segments := extractSearchSegments(string(raw))
	if len(segments) == 0 {
		return "", false
	}

	lowerQuery := strings.ToLower(collapseSnippetSpaces(trimmedQuery))
	if lowerQuery != "" {
		for _, seg := range segments {
			collapsed := collapseSnippetSpaces(seg)
			if collapsed == "" {
				continue
			}
			if strings.Contains(strings.ToLower(collapsed), lowerQuery) {
				return formatMatchSnippet(collapsed, lowerQuery, maxMatchSnippetRunes), true
			}
		}
	}

	if len(terms) == 1 {
		return "", false
	}

	// Multi-word fallback: all terms must appear somewhere across the saved chat.
	seenTerms := make(map[string]bool, len(terms))
	bestSeg := ""
	bestHits := 0
	bestNeedle := terms[0]
	for _, seg := range segments {
		collapsed := collapseSnippetSpaces(seg)
		if collapsed == "" {
			continue
		}
		lowerSeg := strings.ToLower(collapsed)
		hits := 0
		firstHit := ""
		for _, term := range terms {
			if strings.Contains(lowerSeg, term) {
				seenTerms[term] = true
				hits++
				if firstHit == "" {
					firstHit = term
				}
			}
		}
		if hits > bestHits {
			bestHits = hits
			bestSeg = collapsed
			bestNeedle = firstHit
		}
	}
	if len(seenTerms) < len(terms) || bestSeg == "" {
		return "", false
	}
	return formatMatchSnippet(bestSeg, bestNeedle, maxMatchSnippetRunes), true
}

func extractSearchSegments(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	// 0. Unwrap a4sx.backup/1 CLI snapshots if present.
	if strings.HasPrefix(trimmed, "{") {
		var cliSnap struct {
			Schema string `json:"schema"`
			Files  []struct {
				Content string `json:"content"`
			} `json:"files"`
		}
		if err := json.Unmarshal([]byte(trimmed), &cliSnap); err == nil && cliSnap.Schema == "a4sx.backup/1" && len(cliSnap.Files) > 0 {
			var out []string
			for _, file := range cliSnap.Files {
				if strings.TrimSpace(file.Content) != "" {
					out = append(out, extractSearchSegments(file.Content)...)
				}
			}
			return out
		}
	}

	// 1. Structured JSON: {"turns":[...]} or {"messages":[...]} or [...]
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if segs := parseStructuredSearchSegments(trimmed); len(segs) > 0 {
			return segs
		}
	}

	// 2. JSONL transcript lines (Claude Code / Codex / OpenCode / etc.)
	var jsonlSegs []string
	var plainSegs []string
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if seg, ok := parseJSONLSearchLine(line); ok {
			jsonlSegs = append(jsonlSegs, seg)
			continue
		}
		plainSegs = append(plainSegs, line)
	}
	if len(jsonlSegs) > 0 {
		return jsonlSegs
	}
	return plainSegs
}

func parseStructuredSearchSegments(raw string) []string {
	var wrapper struct {
		Turns []struct {
			Text string `json:"text"`
		} `json:"turns"`
		Messages []struct {
			Content any    `json:"content"`
			Text    string `json:"text"`
			Parts   []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err == nil {
		if len(wrapper.Turns) > 0 {
			out := make([]string, 0, len(wrapper.Turns))
			for _, t := range wrapper.Turns {
				if s := strings.TrimSpace(t.Text); s != "" {
					out = append(out, s)
				}
			}
			return out
		}
		if len(wrapper.Messages) > 0 {
			out := make([]string, 0, len(wrapper.Messages))
			for _, m := range wrapper.Messages {
				txt := strings.TrimSpace(m.Text)
				if txt == "" {
					txt = extractSearchContentText(m.Content)
				}
				if txt == "" && len(m.Parts) > 0 {
					var parts []string
					for _, p := range m.Parts {
						if s := strings.TrimSpace(p.Text); s != "" {
							parts = append(parts, s)
						}
					}
					txt = strings.Join(parts, " ")
				}
				if txt != "" {
					out = append(out, txt)
				}
			}
			return out
		}
	}
	var arr []struct {
		Text    string `json:"text"`
		Content any    `json:"content"`
	}
	if err := json.Unmarshal([]byte(raw), &arr); err == nil && len(arr) > 0 {
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			txt := strings.TrimSpace(item.Text)
			if txt == "" {
				txt = extractSearchContentText(item.Content)
			}
			if txt != "" {
				out = append(out, txt)
			}
		}
		return out
	}
	return nil
}

func parseJSONLSearchLine(line string) (string, bool) {
	if !strings.HasPrefix(line, "{") {
		return "", false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return "", false
	}
	if typ, _ := obj["type"].(string); typ == "session_meta" || typ == "session_header" {
		return "", false
	}
	if msg, ok := obj["message"].(map[string]any); ok {
		if txt := extractSearchContentText(msg["content"]); txt != "" {
			return txt, true
		}
	}
	if payload, ok := obj["payload"].(map[string]any); ok {
		if txt := extractSearchContentText(payload["content"]); txt != "" {
			return txt, true
		}
		if m, ok := payload["message"].(string); ok && strings.TrimSpace(m) != "" {
			return strings.TrimSpace(m), true
		}
	}
	if s, ok := obj["text"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s), true
	}
	if txt := extractSearchContentText(obj["content"]); txt != "" {
		return txt, true
	}
	return "", false
}

func extractSearchContentText(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		var parts []string
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func collapseSnippetSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteRune(r)
		inSpace = false
	}
	return strings.TrimSpace(b.String())
}

func formatMatchSnippet(collapsed string, lowerNeedle string, maxRunes int) string {
	if maxRunes < 16 {
		maxRunes = 16
	}
	runes := []rune(collapsed)
	if len(runes) <= maxRunes {
		return collapsed
	}
	lowerText := strings.ToLower(collapsed)
	byteIdx := strings.Index(lowerText, lowerNeedle)
	if byteIdx < 0 {
		return string(runes[:maxRunes-1]) + "…"
	}
	matchStart := utf8.RuneCountInString(lowerText[:byteIdx])
	matchLen := utf8.RuneCountInString(lowerNeedle)
	if matchStart > len(runes) {
		matchStart = 0
	}

	// Keep ~30 runes of leading context around the match.
	lead := 30
	if matchLen >= maxRunes-20 {
		lead = 10
	}
	start := matchStart - lead
	if start < 0 {
		start = 0
	}
	end := start + maxRunes
	if end > len(runes) {
		end = len(runes)
		start = end - maxRunes
		if start < 0 {
			start = 0
		}
	}

	prefix := ""
	suffix := ""
	if start > 0 {
		prefix = "…"
		start++
	}
	if end < len(runes) {
		suffix = "…"
		end--
	}
	if start >= end {
		return string(runes[:maxRunes-1]) + "…"
	}
	return prefix + strings.TrimSpace(string(runes[start:end])) + suffix
}
