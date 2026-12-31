package mcpplugin

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupportedTOML indicates a TOML config uses inline tables, dotted keys, or
// duplicate/array table forms for mcp_servers that cannot be edited safely.
var ErrUnsupportedTOML = errors.New("unsupported_toml_syntax")

type tomlSectionSpan struct {
	found        bool
	start        int
	end          int // exclusive index of next table header (or len(lines))
	contentEnd   int // exclusive index of last non-blank, non-trailing-comment line
	header       []string
	isArray      bool
	command      string
	hasCmd       bool
	args         []string
	hasArgs      bool
	hasURL       bool
	hasEnv       bool
	hasExtraKeys bool
	rawBlock     string
}

type codexTOMLDoc struct {
	main              tomlSectionSpan
	subTables         []tomlSectionSpan
	unsupported       bool
	hasSecretSubTable bool
	hasURLSubTable    bool
	secretFields      []string
}

type tomlStatement struct {
	startLine int
	endLine   int
	keyPath   []string
	rawVal    string
}

func splitLinesPreserve(raw []byte) ([]string, string) {
	text := string(bytes.TrimPrefix(raw, utf8BOM))
	eol := "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	if norm == "" {
		return nil, eol
	}
	if strings.HasSuffix(norm, "\n") {
		norm = strings.TrimSuffix(norm, "\n")
	}
	if norm == "" {
		return nil, eol
	}
	return strings.Split(norm, "\n"), eol
}

func stripTOMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func advanceTOMLLineState(line string, inTripleDouble, inTripleSingle bool, bracketDepth, braceDepth int) (bool, bool, int, int) {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		if inTripleDouble {
			if escaped {
				escaped = false
				continue
			}
			if line[i] == '\\' {
				escaped = true
				continue
			}
			if i+2 < len(line) && line[i:i+3] == `"""` {
				inTripleDouble = false
				i += 2
			}
			continue
		}
		if inTripleSingle {
			if i+2 < len(line) && line[i:i+3] == `'''` {
				inTripleSingle = false
				i += 2
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if line[i] == '\\' {
				escaped = true
				continue
			}
			if line[i] == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if line[i] == '\'' {
				inSingle = false
			}
			continue
		}
		ch := line[i]
		if ch == '#' {
			break
		}
		if i+2 < len(line) && line[i:i+3] == `"""` {
			inTripleDouble = true
			i += 2
			continue
		}
		if i+2 < len(line) && line[i:i+3] == `'''` {
			inTripleSingle = true
			i += 2
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		}
	}
	return inTripleDouble, inTripleSingle, bracketDepth, braceDepth
}

func isTOMLBareKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func parseTOMLKeyPath(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	var segs []string
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return nil, false
		}
		switch s[i] {
		case '"':
			start := i
			i++
			escaped := false
			closed := false
			for i < len(s) {
				ch := s[i]
				if escaped {
					escaped = false
					i++
					continue
				}
				if ch == '\\' {
					escaped = true
					i++
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			u, err := strconv.Unquote(s[start:i])
			if err != nil {
				return nil, false
			}
			segs = append(segs, u)
		case '\'':
			i++
			start := i
			closed := false
			for i < len(s) {
				if s[i] == '\'' {
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			segs = append(segs, s[start:i])
			i++
		default:
			start := i
			for i < len(s) && isTOMLBareKeyChar(s[i]) {
				i++
			}
			if i == start {
				return nil, false
			}
			segs = append(segs, s[start:i])
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] != '.' {
			return nil, false
		}
		i++
	}
	return segs, len(segs) > 0
}

func cutTOMLKeyValue(s string) (lhs, rhs string, ok bool) {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '=':
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

func parseTOMLTableHeader(line string) ([]string, bool, bool) {
	s := strings.TrimSpace(stripTOMLComment(line))
	if len(s) < 3 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, false, false
	}
	isArray := false
	inner := s[1 : len(s)-1]
	if strings.HasPrefix(s, "[[") && strings.HasSuffix(s, "]]") && len(s) >= 5 {
		isArray = true
		inner = s[2 : len(s)-2]
	}
	segs, ok := parseTOMLKeyPath(inner)
	if !ok {
		return nil, false, false
	}
	return segs, isArray, true
}

func isCodexA4SXMainTable(segs []string, isArray bool, serverName string) bool {
	return !isArray && len(segs) == 2 && segs[0] == "mcp_servers" && segs[1] == serverName
}

func isCodexA4SXSubTable(segs []string, serverName string) bool {
	return len(segs) > 2 && segs[0] == "mcp_servers" && segs[1] == serverName
}

func isCodexSecretRootKey(k string) bool {
	switch strings.ToLower(k) {
	case "env", "http_headers", "env_http_headers", "bearer_token_env_var", "token", "secret", "api_key":
		return true
	default:
		return false
	}
}

func isCodexURLRootKey(k string) bool {
	switch strings.ToLower(k) {
	case "url", "serverurl", "server_url":
		return true
	default:
		return false
	}
}

func sanitizeTOMLFieldName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x20 || ch == 0x7f {
			b.WriteByte('?')
		} else {
			b.WriteByte(ch)
		}
	}
	out := b.String()
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

func splitTOMLInlineTableEntries(inner string) []string {
	var entries []string
	inDouble := false
	inSingle := false
	inTD := false
	inTS := false
	escaped := false
	brack := 0
	brace := 0
	start := 0
	for i := 0; i < len(inner); i++ {
		if inTD {
			if escaped {
				escaped = false
				continue
			}
			if inner[i] == '\\' {
				escaped = true
				continue
			}
			if i+2 < len(inner) && inner[i:i+3] == `"""` {
				inTD = false
				i += 2
			}
			continue
		}
		if inTS {
			if i+2 < len(inner) && inner[i:i+3] == `'''` {
				inTS = false
				i += 2
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if inner[i] == '\\' {
				escaped = true
				continue
			}
			if inner[i] == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if inner[i] == '\'' {
				inSingle = false
			}
			continue
		}
		if i+2 < len(inner) && inner[i:i+3] == `"""` {
			inTD = true
			i += 2
			continue
		}
		if i+2 < len(inner) && inner[i:i+3] == `'''` {
			inTS = true
			i += 2
			continue
		}
		switch inner[i] {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[':
			brack++
		case ']':
			if brack > 0 {
				brack--
			}
		case '{':
			brace++
		case '}':
			if brace > 0 {
				brace--
			}
		case ',':
			if brack == 0 && brace == 0 {
				entries = append(entries, strings.TrimSpace(inner[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(inner[start:]); tail != "" {
		entries = append(entries, tail)
	}
	return entries
}

// parseTOMLInlineTableKeys extracts only the key paths from a TOML inline table
// (e.g. `{ API_KEY = "secret", "X-Token" = "val" }` -> `["API_KEY", "X-Token"]`),
// never returning any values.
func parseTOMLInlineTableKeys(rawVal string) ([]string, bool) {
	v := strings.TrimSpace(rawVal)
	if len(v) < 2 || v[0] != '{' || v[len(v)-1] != '}' {
		return nil, false
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil, true
	}
	var keys []string
	for _, entry := range splitTOMLInlineTableEntries(inner) {
		if entry == "" {
			continue
		}
		lhs, rhs, ok := cutTOMLKeyValue(entry)
		if !ok {
			return nil, false
		}
		keySegs, ok := parseTOMLKeyPath(lhs)
		if !ok {
			return nil, false
		}
		prefix := strings.Join(keySegs, ".")
		if nested, nestedOK := parseTOMLInlineTableKeys(rhs); nestedOK && len(nested) > 0 {
			for _, nk := range nested {
				keys = append(keys, prefix+"."+nk)
			}
		} else {
			keys = append(keys, prefix)
		}
	}
	return keys, true
}

func extractTOMLStatementKeyNames(keyPath []string, rawVal string) []string {
	base := strings.Join(keyPath, ".")
	if nested, ok := parseTOMLInlineTableKeys(rawVal); ok && len(nested) > 0 {
		out := make([]string, 0, len(nested))
		for _, nk := range nested {
			out = append(out, base+"."+nk)
		}
		return out
	}
	return []string{base}
}

func parseTOMLStringScalar(val string) (string, bool) {
	v := strings.TrimSpace(val)
	if len(v) < 2 {
		return "", false
	}
	if v[0] == '"' && v[len(v)-1] == '"' {
		u, err := strconv.Unquote(v)
		if err != nil {
			return "", false
		}
		return u, true
	}
	if v[0] == '\'' && v[len(v)-1] == '\'' {
		if strings.ContainsRune(v[1:len(v)-1], '\'') {
			return "", false
		}
		return v[1 : len(v)-1], true
	}
	return "", false
}

func parseTOMLStringArray(val string) ([]string, bool) {
	v := strings.TrimSpace(val)
	if len(v) < 2 || v[0] != '[' || v[len(v)-1] != ']' {
		return nil, false
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return []string{}, true
	}
	var out []string
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		if i >= len(inner) {
			break
		}
		q := inner[i]
		if q != '"' && q != '\'' {
			return nil, false
		}
		start := i
		i++
		escaped := false
		for i < len(inner) {
			ch := inner[i]
			if q == '"' && escaped {
				escaped = false
				i++
				continue
			}
			if q == '"' && ch == '\\' {
				escaped = true
				i++
				continue
			}
			if ch == q {
				i++
				break
			}
			i++
		}
		s, ok := parseTOMLStringScalar(inner[start:i])
		if !ok {
			return nil, false
		}
		out = append(out, s)
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		if i < len(inner) {
			if inner[i] != ',' {
				return nil, false
			}
			i++
		}
	}
	return out, true
}

func computeSectionContentEnd(lines []string, start, end int) int {
	ce := end
	for ce > start+1 {
		trimmed := strings.TrimSpace(lines[ce-1])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			ce--
			continue
		}
		break
	}
	return ce
}

func parseSectionStatements(lines []string, start, contentEnd int) []tomlStatement {
	var stmts []tomlStatement
	inTD, inTS := false, false
	brack, brace := 0, 0
	for i := start + 1; i < contentEnd; {
		line := lines[i]
		code := strings.TrimSpace(stripTOMLComment(line))
		if code == "" {
			i++
			continue
		}
		lhs, rhs, ok := cutTOMLKeyValue(code)
		if !ok {
			inTD, inTS, brack, brace = advanceTOMLLineState(line, inTD, inTS, brack, brace)
			i++
			continue
		}
		keySegs, keyOK := parseTOMLKeyPath(lhs)
		stmtStart := i
		valParts := []string{strings.TrimSpace(rhs)}
		inTD, inTS, brack, brace = advanceTOMLLineState(line, inTD, inTS, brack, brace)
		i++
		for i < contentEnd && (inTD || inTS || brack > 0 || brace > 0) {
			nextLine := lines[i]
			if !inTD && !inTS {
				valParts = append(valParts, strings.TrimSpace(stripTOMLComment(nextLine)))
			} else {
				valParts = append(valParts, nextLine)
			}
			inTD, inTS, brack, brace = advanceTOMLLineState(nextLine, inTD, inTS, brack, brace)
			i++
		}
		if keyOK {
			stmts = append(stmts, tomlStatement{
				startLine: stmtStart,
				endLine:   i,
				keyPath:   keySegs,
				rawVal:    strings.Join(valParts, " "),
			})
		}
	}
	return stmts
}

func scanCodexTOML(lines []string, serverName string) codexTOMLDoc {
	var doc codexTOMLDoc
	inTD, inTS := false, false
	brack, brace := 0, 0
	var currentTable []string

	// Track currently open section belonging to our server (either main or last subTable).
	activeMain := false
	activeSubIdx := -1
	closeActive := func(endIdx int) {
		if activeMain {
			doc.main.end = endIdx
			doc.main.contentEnd = computeSectionContentEnd(lines, doc.main.start, endIdx)
			activeMain = false
		}
		if activeSubIdx >= 0 {
			doc.subTables[activeSubIdx].end = endIdx
			doc.subTables[activeSubIdx].contentEnd = computeSectionContentEnd(lines, doc.subTables[activeSubIdx].start, endIdx)
			activeSubIdx = -1
		}
	}

	for i, line := range lines {
		if !inTD && !inTS && brack == 0 && brace == 0 {
			if segs, isArray, ok := parseTOMLTableHeader(line); ok {
				closeActive(i)
				currentTable = segs
				if isArray && len(segs) == 1 && segs[0] == "mcp_servers" {
					doc.unsupported = true
				} else if isArray && len(segs) == 2 && segs[0] == "mcp_servers" && segs[1] == serverName {
					doc.unsupported = true
				} else if isCodexA4SXMainTable(segs, isArray, serverName) {
					if doc.main.found {
						doc.unsupported = true
					} else {
						doc.main = tomlSectionSpan{
							found:  true,
							start:  i,
							header: segs,
						}
						activeMain = true
					}
				} else if isCodexA4SXSubTable(segs, serverName) {
					doc.subTables = append(doc.subTables, tomlSectionSpan{
						found:   true,
						start:   i,
						header:  segs,
						isArray: isArray,
					})
					activeSubIdx = len(doc.subTables) - 1
				}
			} else if code := strings.TrimSpace(stripTOMLComment(line)); code != "" {
				if lhs, _, ok := cutTOMLKeyValue(code); ok {
					if keySegs, ok := parseTOMLKeyPath(lhs); ok {
						// Top-level `mcp_servers = { ... }` (inline table or non-table value).
						if len(currentTable) == 0 && len(keySegs) == 1 && keySegs[0] == "mcp_servers" {
							doc.unsupported = true
						}
						// Top-level dotted key `mcp_servers.<serverName>... = ...`.
						if len(currentTable) == 0 && len(keySegs) >= 2 && keySegs[0] == "mcp_servers" && keySegs[1] == serverName {
							doc.unsupported = true
						}
						// Inside `[mcp_servers]`: `<serverName> = { ... }` or `<serverName>.<subkey> = ...`.
						if len(currentTable) == 1 && currentTable[0] == "mcp_servers" && len(keySegs) >= 1 && keySegs[0] == serverName {
							doc.unsupported = true
						}
					}
				}
			}
		}
		inTD, inTS, brack, brace = advanceTOMLLineState(line, inTD, inTS, brack, brace)
	}
	closeActive(len(lines))

	var secretFields []string
	mainPrefix := "mcp_servers." + serverName
	if doc.main.found {
		sp := &doc.main
		sp.rawBlock = strings.Join(lines[sp.start:sp.contentEnd], "\n")
		for _, st := range parseSectionStatements(lines, sp.start, sp.contentEnd) {
			if len(st.keyPath) == 1 {
				key := strings.ToLower(st.keyPath[0])
				switch {
				case key == "command":
					if parsed, ok := parseTOMLStringScalar(st.rawVal); ok {
						sp.command = parsed
						sp.hasCmd = true
					}
				case key == "args":
					if parsed, ok := parseTOMLStringArray(st.rawVal); ok {
						sp.args = parsed
						sp.hasArgs = true
					}
				case isCodexURLRootKey(key):
					sp.hasURL = true
					sp.hasExtraKeys = true
					for _, kn := range extractTOMLStatementKeyNames(st.keyPath, st.rawVal) {
						secretFields = append(secretFields, sanitizeTOMLFieldName(mainPrefix+"."+kn))
					}
				case isCodexSecretRootKey(key):
					sp.hasEnv = true
					sp.hasExtraKeys = true
					for _, kn := range extractTOMLStatementKeyNames(st.keyPath, st.rawVal) {
						secretFields = append(secretFields, sanitizeTOMLFieldName(mainPrefix+"."+kn))
					}
				default:
					sp.hasExtraKeys = true
				}
			} else if len(st.keyPath) > 1 {
				sp.hasExtraKeys = true
				rootKey := strings.ToLower(st.keyPath[0])
				switch {
				case isCodexURLRootKey(rootKey):
					sp.hasURL = true
					for _, kn := range extractTOMLStatementKeyNames(st.keyPath, st.rawVal) {
						secretFields = append(secretFields, sanitizeTOMLFieldName(mainPrefix+"."+kn))
					}
				case isCodexSecretRootKey(rootKey):
					sp.hasEnv = true
					for _, kn := range extractTOMLStatementKeyNames(st.keyPath, st.rawVal) {
						secretFields = append(secretFields, sanitizeTOMLFieldName(mainPrefix+"."+kn))
					}
				}
			}
		}
	}
	for _, sub := range doc.subTables {
		if len(sub.header) < 3 {
			continue
		}
		rootKey := strings.ToLower(sub.header[2])
		tableName := strings.Join(sub.header, ".")
		if isCodexSecretRootKey(rootKey) {
			doc.hasSecretSubTable = true
		} else if isCodexURLRootKey(rootKey) {
			doc.hasURLSubTable = true
		} else {
			continue
		}
		stmts := parseSectionStatements(lines, sub.start, sub.contentEnd)
		if len(stmts) == 0 {
			secretFields = append(secretFields, sanitizeTOMLFieldName(tableName))
			continue
		}
		for _, st := range stmts {
			for _, kn := range extractTOMLStatementKeyNames(st.keyPath, st.rawVal) {
				secretFields = append(secretFields, sanitizeTOMLFieldName(tableName+"."+kn))
			}
		}
	}
	if len(secretFields) > 0 {
		slices.Sort(secretFields)
		doc.secretFields = slices.Compact(secretFields)
	}
	return doc
}

func (o ownership) coversTOML(sp tomlSectionSpan) bool {
	if !sp.found {
		return true
	}
	if sp.hasURL || !sp.hasCmd {
		return false
	}
	return slices.ContainsFunc(o.programs, func(p string) bool {
		return sameExecutablePath(sp.command, p)
	})
}

func tomlEntryNeedsBackupOnUninstall(sp tomlSectionSpan, subTables []tomlSectionSpan) bool {
	return sp.hasExtraKeys || len(subTables) > 0
}

func leadingIndent(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func renderCodexSection(serverName, exe string, args []string) []string {
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = strconv.Quote(a)
	}
	return []string{
		"[mcp_servers." + serverName + "]",
		"command = " + strconv.Quote(exe),
		"args = [" + strings.Join(quotedArgs, ", ") + "]",
	}
}

func repairCodexSection(lines []string, sp tomlSectionSpan, exe string, args []string) []string {
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = strconv.Quote(a)
	}
	cmdLine := "command = " + strconv.Quote(exe)
	argsLine := "args = [" + strings.Join(quotedArgs, ", ") + "]"

	stmts := parseSectionStatements(lines, sp.start, sp.contentEnd)
	var cmdStmt, argsStmt *tomlStatement
	for idx := range stmts {
		if len(stmts[idx].keyPath) != 1 {
			continue
		}
		k := strings.ToLower(stmts[idx].keyPath[0])
		if k == "command" && cmdStmt == nil {
			cmdStmt = &stmts[idx]
		} else if k == "args" && argsStmt == nil {
			argsStmt = &stmts[idx]
		}
	}

	out := []string{lines[sp.start]}
	replacedCmd := false
	replacedArgs := false
	for i := sp.start + 1; i < sp.contentEnd; {
		if cmdStmt != nil && i == cmdStmt.startLine {
			if sp.hasCmd && sameExecutablePath(sp.command, exe) {
				out = append(out, lines[i:cmdStmt.endLine]...)
			} else {
				out = append(out, leadingIndent(lines[i])+cmdLine)
			}
			i = cmdStmt.endLine
			replacedCmd = true
			continue
		}
		if argsStmt != nil && i == argsStmt.startLine {
			if sp.hasArgs && slices.Equal(sp.args, args) {
				out = append(out, lines[i:argsStmt.endLine]...)
			} else {
				out = append(out, leadingIndent(lines[i])+argsLine)
			}
			i = argsStmt.endLine
			replacedArgs = true
			continue
		}
		out = append(out, lines[i])
		i++
	}
	if !replacedCmd {
		out = append(out, cmdLine)
	}
	if !replacedArgs {
		out = append(out, argsLine)
	}
	return out
}

func removeSectionSpans(lines []string, spans []tomlSectionSpan) []string {
	if len(spans) == 0 {
		return lines
	}
	sorted := make([]tomlSectionSpan, len(spans))
	copy(sorted, spans)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].start < sorted[j].start
	})

	next := make([]string, len(lines))
	copy(next, lines)
	for i := len(sorted) - 1; i >= 0; i-- {
		cutStart := sorted[i].start
		cutEnd := sorted[i].contentEnd
		if cutStart < 0 {
			cutStart = 0
		}
		if cutEnd > len(next) {
			cutEnd = len(next)
		}
		if cutStart > 0 && strings.TrimSpace(next[cutStart-1]) == "" {
			if cutEnd >= len(next) || strings.TrimSpace(next[cutEnd]) == "" {
				cutStart--
			}
		} else if cutStart == 0 {
			for cutEnd < len(next) && strings.TrimSpace(next[cutEnd]) == "" {
				cutEnd++
			}
		}
		next = append(next[:cutStart], next[cutEnd:]...)
	}
	return next
}

func replaceSectionAndRemoveSubTables(lines []string, main tomlSectionSpan, replacement []string, subTables []tomlSectionSpan) []string {
	type spanEdit struct {
		span        tomlSectionSpan
		replaceWith []string
		isReplace   bool
	}
	edits := make([]spanEdit, 0, len(subTables)+1)
	if main.found {
		edits = append(edits, spanEdit{span: main, replaceWith: replacement, isReplace: true})
	}
	for _, sub := range subTables {
		edits = append(edits, spanEdit{span: sub})
	}
	sort.Slice(edits, func(i, j int) bool {
		return edits[i].span.start < edits[j].span.start
	})
	next := make([]string, len(lines))
	copy(next, lines)
	for i := len(edits) - 1; i >= 0; i-- {
		ed := edits[i]
		cutStart := ed.span.start
		cutEnd := ed.span.contentEnd
		if cutStart < 0 {
			cutStart = 0
		}
		if cutEnd > len(next) {
			cutEnd = len(next)
		}
		if ed.isReplace {
			updated := make([]string, 0, len(next)-(cutEnd-cutStart)+len(ed.replaceWith))
			updated = append(updated, next[:cutStart]...)
			updated = append(updated, ed.replaceWith...)
			updated = append(updated, next[cutEnd:]...)
			next = updated
			continue
		}
		if cutStart > 0 && strings.TrimSpace(next[cutStart-1]) == "" {
			if cutEnd >= len(next) || strings.TrimSpace(next[cutEnd]) == "" {
				cutStart--
			}
		} else if cutStart == 0 {
			for cutEnd < len(next) && strings.TrimSpace(next[cutEnd]) == "" {
				cutEnd++
			}
		}
		next = append(next[:cutStart], next[cutEnd:]...)
	}
	if !main.found {
		for len(next) > 0 && strings.TrimSpace(next[len(next)-1]) == "" {
			next = next[:len(next)-1]
		}
		if len(next) > 0 {
			next = append(next, "")
		}
		next = append(next, replacement...)
	}
	return next
}

func renderTOMLLines(lines []string, eol string) []byte {
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(lines, eol) + eol)
}

func codexSectionMatches(doc codexTOMLDoc, exe string, wantArgs []string) (cmdOK, argsOK, zeroSecretsOK bool) {
	sp := doc.main
	zeroSecretsOK = !sp.hasEnv && !sp.hasURL && !doc.hasSecretSubTable && !doc.hasURLSubTable
	if !sp.found || !sp.hasCmd {
		return false, false, zeroSecretsOK
	}
	cmdOK = sameExecutablePath(sp.command, exe)
	argsOK = sp.hasArgs && slices.Equal(sp.args, wantArgs)
	return cmdOK, argsOK, zeroSecretsOK
}

func installCodexTOML(opts InstallOpts) (InstallResult, error) {
	var res InstallResult
	if err := validateHarness(opts.Harness); err != nil {
		return res, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return res, err
	}
	cfgPath, parentDir, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return res, err
	}
	exe, err := resolveExePath(opts.ExePath)
	if err != nil {
		return res, err
	}
	args, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return res, err
	}
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return res, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	cmdSHA, err := hashExecutableRegularNoFollow(exe)
	if err != nil {
		return res, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ts := now().UTC()
	tsStr := ts.Format(time.RFC3339)

	existingRaw, existed, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	prevManifest, _, hasManifest, err := ReadManifest(opts.StateDir, opts.Harness)
	if err != nil && !errors.Is(err, ErrMalformedConfig) {
		return res, err
	}
	if err != nil || !hasManifest || prevManifest == nil || !sameExecutablePath(prevManifest.ConfigPath, cfgPath) {
		prevManifest, hasManifest = nil, false
	}

	lines, eol := splitLinesPreserve(existingRaw)
	doc := scanCodexTOML(lines, serverName)
	if doc.unsupported {
		return res, wrapPathErr(fmt.Errorf("%w: %w", ErrMalformedConfig, ErrUnsupportedTOML), cfgPath)
	}
	sp := doc.main

	own := ownership{programs: []string{exe}}
	if hasManifest && prevManifest.ServerName == serverName {
		own.programs = append(own.programs, prevManifest.Command)
		own.recorded = true
	}
	isOwn := own.coversTOML(sp)

	if sp.found {
		cmdOK, argsOK, zeroOK := codexSectionMatches(doc, exe, args)
		if !isOwn && !opts.Force {
			return res, wrapPathErr(ErrForeignEntry, cfgPath)
		}
		if cmdOK && argsOK && zeroOK && !opts.Force {
			res.ConfigPath = cfgPath
			res.ExePath = exe
			res.CommandSHA256 = cmdSHA
			res.ConfigSHA256 = sha256Hex(existingRaw)
			res.EntrySHA256 = sha256Hex([]byte(sp.rawBlock))
			res.AlreadyInstalled = true
			if hasManifest {
				res.BackupPath = prevManifest.BackupPath
				res.InstalledAt = prevManifest.InstalledAt
				if prevManifest.CommandSHA256 == cmdSHA && prevManifest.ConfigSHA256 == res.ConfigSHA256 && prevManifest.EntrySHA256 == res.EntrySHA256 {
					mp, _, _ := ResolveManifestPath(opts.StateDir, opts.Harness)
					res.ManifestPath = mp
					return res, nil
				}
			}
			m := InstallManifest{
				V:             1,
				Harness:       opts.Harness,
				Version:       opts.Version,
				ServerName:    serverName,
				Command:       exe,
				CommandSHA256: cmdSHA,
				ConfigPath:    cfgPath,
				ConfigSHA256:  res.ConfigSHA256,
				EntrySHA256:   res.EntrySHA256,
				InstalledAt:   tsStr,
			}
			if hasManifest {
				m.BackupPath = prevManifest.BackupPath
				m.BackupSHA256 = prevManifest.BackupSHA256
				m.BackupCommand = prevManifest.BackupCommand
				m.InstalledAt = prevManifest.InstalledAt
			}
			mp, merr := WriteManifest(opts.StateDir, opts.Harness, m)
			if merr != nil {
				return res, merr
			}
			res.ManifestPath = mp
			res.InstalledAt = m.InstalledAt
			return res, nil
		}
	}

	var sectionLines []string
	if sp.found && isOwn && !opts.Force {
		sectionLines = repairCodexSection(lines, sp, exe, args)
	} else {
		sectionLines = renderCodexSection(serverName, exe, args)
	}

	var nextLines []string
	var removedSubTables []string
	if opts.Force && len(doc.subTables) > 0 {
		for _, sub := range doc.subTables {
			if len(sub.header) > 0 {
				removedSubTables = append(removedSubTables, sanitizeTOMLFieldName(strings.Join(sub.header, ".")))
			}
		}
		slices.Sort(removedSubTables)
		removedSubTables = slices.Compact(removedSubTables)
		nextLines = replaceSectionAndRemoveSubTables(lines, sp, sectionLines, doc.subTables)
	} else if sp.found {
		nextLines = append(nextLines, lines[:sp.start]...)
		nextLines = append(nextLines, sectionLines...)
		if sp.contentEnd < len(lines) {
			nextLines = append(nextLines, lines[sp.contentEnd:]...)
		}
	} else {
		nextLines = append(nextLines, lines...)
		for len(nextLines) > 0 && strings.TrimSpace(nextLines[len(nextLines)-1]) == "" {
			nextLines = nextLines[:len(nextLines)-1]
		}
		if len(nextLines) > 0 {
			nextLines = append(nextLines, "")
		}
		nextLines = append(nextLines, sectionLines...)
	}
	nextRaw := renderTOMLLines(nextLines, eol)

	// Repair #2: only create a backup and rewrite the file if the resulting bytes actually differ.
	if existed && bytes.Equal(nextRaw, existingRaw) {
		res.ConfigPath = cfgPath
		res.ExePath = exe
		res.CommandSHA256 = cmdSHA
		res.ConfigSHA256 = sha256Hex(existingRaw)
		res.EntrySHA256 = sha256Hex([]byte(sp.rawBlock))
		res.AlreadyInstalled = true
		if hasManifest {
			res.BackupPath = prevManifest.BackupPath
			res.InstalledAt = prevManifest.InstalledAt
			if prevManifest.CommandSHA256 == cmdSHA && prevManifest.ConfigSHA256 == res.ConfigSHA256 && prevManifest.EntrySHA256 == res.EntrySHA256 {
				mp, _, _ := ResolveManifestPath(opts.StateDir, opts.Harness)
				res.ManifestPath = mp
				return res, nil
			}
		}
		m := InstallManifest{
			V:             1,
			Harness:       opts.Harness,
			Version:       opts.Version,
			ServerName:    serverName,
			Command:       exe,
			CommandSHA256: cmdSHA,
			ConfigPath:    cfgPath,
			ConfigSHA256:  res.ConfigSHA256,
			EntrySHA256:   res.EntrySHA256,
			InstalledAt:   tsStr,
		}
		if hasManifest {
			m.BackupPath = prevManifest.BackupPath
			m.BackupSHA256 = prevManifest.BackupSHA256
			m.BackupCommand = prevManifest.BackupCommand
			m.InstalledAt = prevManifest.InstalledAt
		}
		mp, merr := WriteManifest(opts.StateDir, opts.Harness, m)
		if merr != nil {
			return res, merr
		}
		res.ManifestPath = mp
		res.InstalledAt = m.InstalledAt
		return res, nil
	}

	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}

	var backupCommand string
	if existed && sp.found && isOwn && sp.hasCmd {
		backupCommand = sp.command
	}

	var backupPath, backupSHA string
	if existed {
		backupPath, err = writeBackupExclusive(cfgPath, ts, existingRaw)
		if err != nil {
			return res, err
		}
		backupSHA = sha256Hex(existingRaw)
	}
	if err := writeConfigAtomicChecked(cfgPath, nextRaw, existed, existingRaw, opts.RootDir); err != nil {
		cleanupAbortedBackup(cfgPath, backupPath)
		return res, err
	}

	entrySHA := sha256Hex([]byte(strings.Join(sectionLines, "\n")))
	cfgSHA := sha256Hex(nextRaw)
	m := InstallManifest{
		V:             1,
		Harness:       opts.Harness,
		Version:       opts.Version,
		ServerName:    serverName,
		Command:       exe,
		CommandSHA256: cmdSHA,
		ConfigPath:    cfgPath,
		ConfigSHA256:  cfgSHA,
		EntrySHA256:   entrySHA,
		BackupPath:    backupPath,
		BackupSHA256:  backupSHA,
		BackupCommand: backupCommand,
		InstalledAt:   tsStr,
	}
	if backupPath == "" && hasManifest {
		m.BackupPath = prevManifest.BackupPath
		m.BackupSHA256 = prevManifest.BackupSHA256
		m.BackupCommand = prevManifest.BackupCommand
	}
	mp, err := WriteManifest(opts.StateDir, opts.Harness, m)
	if err != nil {
		return res, err
	}

	res.ConfigPath = cfgPath
	res.BackupPath = backupPath
	res.ManifestPath = mp
	res.ExePath = exe
	res.CommandSHA256 = cmdSHA
	res.ConfigSHA256 = cfgSHA
	res.EntrySHA256 = entrySHA
	res.InstalledAt = tsStr
	res.CreatedNew = !existed
	res.RemovedSubTables = removedSubTables
	return res, nil
}

func uninstallCodexTOML(opts UninstallOpts) (UninstallResult, error) {
	var res UninstallResult
	if err := validateHarness(opts.Harness); err != nil {
		return res, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return res, err
	}
	cfgPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return res, err
	}
	res.ConfigPath = cfgPath
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return res, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	if opts.Restore {
		return restoreTextConfigLocked(opts, cfgPath)
	}

	existingRaw, existed, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	if !existed {
		_ = RemoveManifest(opts.StateDir, opts.Harness)
		return res, nil
	}
	lines, eol := splitLinesPreserve(existingRaw)
	doc := scanCodexTOML(lines, serverName)
	if doc.unsupported {
		return res, wrapPathErr(fmt.Errorf("%w: %w", ErrMalformedConfig, ErrUnsupportedTOML), cfgPath)
	}
	sp := doc.main
	if !sp.found && len(doc.subTables) == 0 {
		_ = RemoveManifest(opts.StateDir, opts.Harness)
		return res, nil
	}

	prevManifest, _, hasManifest, merr := ReadManifest(opts.StateDir, opts.Harness)
	if merr != nil && !errors.Is(merr, ErrMalformedConfig) {
		return res, merr
	}
	recordHere := merr == nil && hasManifest && prevManifest != nil && sameExecutablePath(prevManifest.ConfigPath, cfgPath)

	var own ownership
	if exe, err := resolveExePath(opts.ExePath); err == nil {
		own.programs = append(own.programs, exe)
	}
	if recordHere && prevManifest.ServerName == serverName {
		own.programs = append(own.programs, prevManifest.Command)
		own.recorded = true
	}
	isOwn := sp.found && own.coversTOML(sp)
	if !isOwn && !opts.Force {
		return res, wrapPathErr(ErrForeignEntry, cfgPath)
	}

	var toRemove []tomlSectionSpan
	if sp.found {
		toRemove = append(toRemove, sp)
	}
	toRemove = append(toRemove, doc.subTables...)
	nextLines := removeSectionSpans(lines, toRemove)
	nextRaw := renderTOMLLines(nextLines, eol)

	var backupPath string
	if !isOwn || tomlEntryNeedsBackupOnUninstall(sp, doc.subTables) {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		backupPath, err = writeBackupExclusive(cfgPath, nowFn().UTC(), existingRaw)
		if err != nil {
			return res, err
		}
	}

	if err := writeConfigAtomicChecked(cfgPath, nextRaw, true, existingRaw, opts.RootDir); err != nil {
		cleanupAbortedBackup(cfgPath, backupPath)
		return res, err
	}
	if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	res.BackupPath = backupPath
	res.Removed = true
	return res, nil
}

func restoreTextConfigLocked(opts UninstallOpts, cfgPath string) (UninstallResult, error) {
	var res UninstallResult
	res.ConfigPath = cfgPath
	m, _, hasManifest, err := ReadManifest(opts.StateDir, opts.Harness)
	if err != nil {
		return res, err
	}
	if !hasManifest || m == nil || !sameExecutablePath(m.ConfigPath, cfgPath) || strings.TrimSpace(m.BackupPath) == "" || !IsValidSHA256Hex(m.BackupSHA256) {
		return res, wrapPathErr(ErrNoBackup, cfgPath)
	}
	backupPath := strings.TrimSpace(opts.BackupPath)
	if backupPath == "" {
		backupPath = m.BackupPath
	} else if !equalPathStrings(backupPath, m.BackupPath) {
		return res, wrapPathErr(ErrBackupIntegrity, backupPath)
	}
	if !isStrictlyInsideDir(backupPath, filepath.Dir(cfgPath)) {
		return res, wrapPathErr(ErrBackupIntegrity, backupPath)
	}
	if err := CheckParentChainNoSymlink(backupPath, opts.RootDir); err != nil {
		return res, err
	}
	backupRaw, bExists, err := ReadRegularFileNoFollow(backupPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	if !bExists {
		return res, wrapPathErr(ErrNoBackup, backupPath)
	}
	if sha256Hex(backupRaw) != m.BackupSHA256 {
		return res, wrapPathErr(ErrBackupIntegrity, backupPath)
	}
	curRaw, curExisted, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	if !opts.Force {
		if !IsValidSHA256Hex(m.ConfigSHA256) || !curExisted || sha256Hex(curRaw) != m.ConfigSHA256 {
			return res, wrapPathErr(ErrDriftDetected, cfgPath)
		}
	}
	if err := writeConfigAtomicChecked(cfgPath, backupRaw, curExisted, curRaw, opts.RootDir); err != nil {
		return res, err
	}
	if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	res.BackupPath = backupPath
	res.Restored = true
	return res, nil
}

func checkCodexTOMLStatus(opts StatusOpts) (Status, error) {
	st := Status{
		Harness:       opts.Harness,
		ConfigPath:    strings.TrimSpace(opts.ConfigPath),
		ZeroSecretsOK: true,
	}
	if err := validateHarness(opts.Harness); err != nil {
		return st, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return st, err
	}
	cfgPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return st, err
	}
	st.ConfigPath = cfgPath
	exe, _ := resolveExePath(opts.ExePath)
	wantArgs, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return st, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_detected")
			return st, nil
		}
		return st, err
	}
	raw, exists, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_detected")
			return st, nil
		}
		return st, err
	}
	st.ConfigExists = exists
	if m, _, hasM, merr := ReadManifest(opts.StateDir, opts.Harness); merr == nil && hasM && m != nil && sameExecutablePath(m.ConfigPath, cfgPath) {
		st.ManifestPresent = true
		st.RecordedExe = m.Command
		st.RecordedCommandSHA256 = m.CommandSHA256
		st.BackupPath = m.BackupPath
		st.InstalledAt = m.InstalledAt
		if exists && m.ConfigSHA256 != "" && sha256Hex(raw) == m.ConfigSHA256 {
			st.ConfigDigestMatches = true
		}
		if curSHA := FileSHA256IfRegular(m.Command); curSHA != "" && curSHA == m.CommandSHA256 {
			st.CommandSHA256Matches = true
		}
	}
	if !exists {
		st.Issues = append(st.Issues, "config_missing")
		return st, nil
	}
	lines, _ := splitLinesPreserve(raw)
	doc := scanCodexTOML(lines, serverName)
	if doc.unsupported {
		st.Issues = append(st.Issues, "unsupported_toml_syntax")
		return st, nil
	}
	sp := doc.main
	if len(doc.secretFields) > 0 {
		st.EnvNames = append([]string(nil), doc.secretFields...)
	}
	if !sp.found {
		st.Issues = append(st.Issues, "entry_missing")
		if doc.hasSecretSubTable || doc.hasURLSubTable {
			st.ZeroSecretsOK = false
			st.Issues = append(st.Issues, "unexpected_secret_fields")
		}
		return st, nil
	}
	st.EntryPresent = true
	st.CommandPath = sp.command
	cmdOK, argsOK, zeroOK := codexSectionMatches(doc, exe, wantArgs)
	st.CommandMatchesCurrentEx = cmdOK
	st.ArgsValid = argsOK
	st.ZeroSecretsOK = zeroOK
	if !cmdOK {
		st.Issues = append(st.Issues, "stale_command_path")
	}
	if !argsOK {
		st.Issues = append(st.Issues, "invalid_args")
	}
	if !zeroOK {
		st.Issues = append(st.Issues, "unexpected_secret_fields")
	}
	return st, nil
}
