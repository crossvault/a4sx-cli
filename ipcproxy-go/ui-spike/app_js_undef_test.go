package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// stripJSSource removes JS comments, string literals, and regex literals while
// descending into template literal `${...}` expressions so calls inside them
// remain visible to static checks.
func stripJSSource(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	n := len(s)
	i := 0
	var prevChar byte
	prevWord := ""

	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
	}
	isIdentPart := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	canStartRegex := func() bool {
		switch prevWord {
		case "return", "case", "throw", "typeof", "void", "delete", "new", "in", "of", "yield", "await", "else", "do":
			return true
		}
		switch prevChar {
		case 0, '(', ',', '=', '[', '!', '&', '|', '?', ':', ';', '{', '}', '+', '-', '*', '%', '<', '>', '^', '~':
			return true
		}
		return false
	}

	var scanSegment func(endOnBrace bool)
	scanSegment = func(endOnBrace bool) {
		braceDepth := 0
		for i < n {
			c := s[i]
			var nxt byte
			if i+1 < n {
				nxt = s[i+1]
			}
			if endOnBrace {
				if c == '{' {
					braceDepth++
					out.WriteByte(c)
					prevChar = c
					prevWord = ""
					i++
					continue
				}
				if c == '}' {
					if braceDepth == 0 {
						i++
						return
					}
					braceDepth--
					out.WriteByte(c)
					prevChar = c
					prevWord = ""
					i++
					continue
				}
			}
			if c == '/' && nxt == '/' {
				for i < n && s[i] != '\n' {
					i++
				}
				continue
			}
			if c == '/' && nxt == '*' {
				i += 2
				for i < n && !(s[i] == '*' && i+1 < n && s[i+1] == '/') {
					if s[i] == '\n' {
						out.WriteByte('\n')
					}
					i++
				}
				if i+1 < n {
					i += 2
				}
				continue
			}
			if c == '"' || c == '\'' {
				q := c
				i++
				for i < n {
					if s[i] == '\\' {
						i += 2
						continue
					}
					if s[i] == q {
						i++
						break
					}
					if s[i] == '\n' {
						out.WriteByte('\n')
					}
					i++
				}
				out.WriteString(`""`)
				prevChar = '"'
				prevWord = ""
				continue
			}
			if c == '`' {
				i++
				out.WriteString(`""`)
				for i < n {
					if s[i] == '\\' {
						i += 2
						continue
					}
					if s[i] == '`' {
						i++
						break
					}
					if s[i] == '$' && i+1 < n && s[i+1] == '{' {
						out.WriteString(" (")
						i += 2
						scanSegment(true)
						out.WriteString(") ")
						continue
					}
					if s[i] == '\n' {
						out.WriteByte('\n')
					}
					i++
				}
				prevChar = '"'
				prevWord = ""
				continue
			}
			if c == '/' && canStartRegex() {
				j := i + 1
				inCls := false
				ok := false
				for j < n && s[j] != '\n' {
					if s[j] == '\\' {
						j += 2
						continue
					}
					if s[j] == '[' {
						inCls = true
					} else if s[j] == ']' {
						inCls = false
					} else if s[j] == '/' && !inCls {
						ok = true
						j++
						for j < n && unicode.IsLetter(rune(s[j])) {
							j++
						}
						break
					}
					j++
				}
				if ok {
					out.WriteString(`""`)
					i = j
					prevChar = '"'
					prevWord = ""
					continue
				}
			}
			if isIdentStart(c) {
				j := i + 1
				for j < n && isIdentPart(s[j]) {
					j++
				}
				w := s[i:j]
				out.WriteString(w)
				prevWord = w
				prevChar = w[len(w)-1]
				i = j
				continue
			}
			out.WriteByte(c)
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				prevChar = c
				prevWord = ""
			}
			i++
		}
	}

	scanSegment(false)
	return out.String()
}

var (
	reJSFuncDef      = regexp.MustCompile(`\bfunction\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	reJSVarDef       = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	reJSObjDestr     = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]+)\}`)
	reJSArrDestr     = regexp.MustCompile(`\b(?:const|let|var)\s*\[([^\]]+)\]`)
	reJSClassDef     = regexp.MustCompile(`\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	reJSFuncParams   = regexp.MustCompile(`\bfunction\s*\*?\s*[A-Za-z0-9_$]*\s*\(([^)]*)\)`)
	reJSArrowParams  = regexp.MustCompile(`\(([^()]*)\)\s*=>`)
	reJSArrowSingle  = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=>`)
	reJSCatchParam   = regexp.MustCompile(`\bcatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	reJSDollarDef    = regexp.MustCompile(`\b(?:const|let|var)\s+(\$\$?)\s*=`)
	reJSIdent        = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	reJSCall         = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	reJSDeclPrefix   = regexp.MustCompile(`\b(?:function|class)\s*\*?$`)
	reJSMethodBody   = regexp.MustCompile(`^[^;]*\)\s*\{`)
	reJSRPCCall      = regexp.MustCompile(`\bcall\(\s*"([A-Za-z0-9_]+)"`)
	reGoUIMethodDecl = regexp.MustCompile(`func\s*\(\s*\w+\s+\*UI\s*\)\s*([A-Z][A-Za-z0-9_]*)\s*\(`)
)

func findUndefinedJSCalls(src string) []string {
	clean := stripJSSource(src)
	defs := map[string]bool{
		// JS keywords
		"if": true, "else": true, "for": true, "while": true, "do": true, "switch": true,
		"case": true, "return": true, "throw": true, "try": true, "catch": true, "finally": true,
		"typeof": true, "instanceof": true, "void": true, "delete": true, "new": true,
		"await": true, "async": true, "yield": true, "function": true, "class": true,
		"import": true, "export": true, "in": true, "of": true, "break": true, "continue": true,
		"with": true, "super": true, "this": true, "default": true, "var": true, "let": true, "const": true,
		// Standard JS & browser globals
		"String": true, "Number": true, "Boolean": true, "Object": true, "Array": true,
		"Map": true, "Set": true, "WeakMap": true, "WeakSet": true, "Date": true, "Math": true,
		"JSON": true, "RegExp": true, "Error": true, "TypeError": true, "RangeError": true,
		"SyntaxError": true, "Promise": true, "Symbol": true, "BigInt": true, "URL": true,
		"URLSearchParams": true, "Intl": true, "Reflect": true, "Proxy": true,
		"parseInt": true, "parseFloat": true, "isNaN": true, "isFinite": true,
		"encodeURI": true, "encodeURIComponent": true, "decodeURI": true, "decodeURIComponent": true,
		"setTimeout": true, "clearTimeout": true, "setInterval": true, "clearInterval": true,
		"requestAnimationFrame": true, "cancelAnimationFrame": true, "queueMicrotask": true,
		"fetch": true, "AbortController": true, "AbortSignal": true, "Headers": true,
		"Request": true, "Response": true, "console": true, "window": true, "document": true,
		"navigator": true, "location": true, "history": true, "screen": true, "performance": true,
		"localStorage": true, "sessionStorage": true, "alert": true, "confirm": true, "prompt": true,
		"getComputedStyle": true, "Event": true, "CustomEvent": true, "MouseEvent": true,
		"KeyboardEvent": true, "MutationObserver": true, "ResizeObserver": true,
		"IntersectionObserver": true, "HTMLElement": true, "Element": true, "Node": true,
		"Text": true, "DocumentFragment": true, "FormData": true, "Blob": true, "File": true,
		"FileReader": true, "TextEncoder": true, "TextDecoder": true, "crypto": true,
		"atob": true, "btoa": true, "structuredClone": true, "globalThis": true,
		"Uint8Array": true, "ArrayBuffer": true, "DataView": true,
	}

	for _, m := range reJSFuncDef.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}
	for _, m := range reJSVarDef.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}
	for _, m := range reJSDollarDef.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}
	for _, m := range reJSClassDef.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}
	for _, m := range reJSObjDestr.FindAllStringSubmatch(clean, -1) {
		for _, part := range strings.Split(m[1], ",") {
			part = strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
			if idx := strings.LastIndex(part, ":"); idx >= 0 {
				part = strings.TrimSpace(part[idx+1:])
			}
			if part != "" {
				defs[part] = true
			}
		}
	}
	for _, m := range reJSArrDestr.FindAllStringSubmatch(clean, -1) {
		for _, part := range strings.Split(m[1], ",") {
			part = strings.TrimLeft(strings.TrimSpace(strings.SplitN(part, "=", 2)[0]), ".")
			if part != "" {
				defs[part] = true
			}
		}
	}
	for _, re := range []*regexp.Regexp{reJSFuncParams, reJSArrowParams} {
		for _, m := range re.FindAllStringSubmatch(clean, -1) {
			for _, tok := range reJSIdent.FindAllString(m[1], -1) {
				defs[tok] = true
			}
		}
	}
	for _, m := range reJSArrowSingle.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}
	for _, m := range reJSCatchParam.FindAllStringSubmatch(clean, -1) {
		defs[m[1]] = true
	}

	isWordByte := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$' || b == '.'
	}

	seen := map[string]bool{}
	var undef []string
	for lineno, line := range strings.Split(clean, "\n") {
		for _, loc := range reJSCall.FindAllStringSubmatchIndex(line, -1) {
			start := loc[2]
			end := loc[3]
			name := line[start:end]
			if start > 0 && isWordByte(line[start-1]) {
				continue
			}
			prefix := strings.TrimSpace(line[:start])
			if strings.HasSuffix(prefix, ".") || strings.HasSuffix(prefix, "?.") {
				continue
			}
			if reJSDeclPrefix.MatchString(prefix) {
				continue
			}
			if strings.HasSuffix(prefix, "static") || strings.HasSuffix(prefix, "get") || strings.HasSuffix(prefix, "set") {
				continue
			}
			if defs[name] {
				continue
			}
			rest := line[loc[1]:]
			if reJSMethodBody.MatchString(rest) && (prefix == "" || strings.HasSuffix(prefix, "{") || strings.HasSuffix(prefix, ",") || prefix == "async") {
				continue
			}
			if !seen[name] {
				seen[name] = true
				undef = append(undef, name+" (line "+itoaSimple(lineno+1)+")")
			}
		}
	}
	slices.Sort(undef)
	return undef
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestAppJSNoUndefinedCalls checks (without needing Node.js) that every bare
// function call and every RPC call("...") in assets/app.js is defined, including
// the regression guard that pluginMutateCopy stays gone and pluginConfirmCopy exists.
func TestAppJSNoUndefinedCalls(t *testing.T) {
	// Self-check: lexer must catch undefined calls in normal code and inside template literals.
	bad := findUndefinedJSCalls("function ok() {}\nconst x = pluginMutateCopy(h, true);\nconst s = `${missingTemplateHelper()}`;\n")
	if len(bad) != 2 {
		t.Fatalf("self-check expected 2 undefined calls, got %v", bad)
	}

	src := appJS(t)

	if strings.Contains(src, "pluginMutateCopy") {
		t.Fatal("assets/app.js must not reference undefined pluginMutateCopy")
	}
	if !strings.Contains(src, "function pluginConfirmCopy(") {
		t.Fatal("assets/app.js missing definition of pluginConfirmCopy")
	}
	for _, helper := range []string{
		"pluginConfirmCopy",
		"openConfirmModal",
		"closeConfirmModal",
		"restoreModalFocus",
		"rememberModalTrigger",
		"handleSetupOpenChatProgram",
		"renderAddChatList",
		"syncRuleNoRepliesControl",
	} {
		if !strings.Contains(src, "function "+helper+"(") {
			t.Errorf("assets/app.js missing helper definition %q", helper)
		}
	}

	if undef := findUndefinedJSCalls(src); len(undef) > 0 {
		t.Fatalf("assets/app.js has undefined bare function call(s): %v", undef)
	}

	// Verify every call("MethodName", ...) matches an exported *UI method in ui-spike/*.go.
	goMethods := map[string]bool{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reGoUIMethodDecl.FindAllStringSubmatch(string(b), -1) {
			goMethods[m[1]] = true
		}
	}
	var missingRPC []string
	seenRPC := map[string]bool{}
	for _, m := range reJSRPCCall.FindAllStringSubmatch(src, -1) {
		method := m[1]
		if !goMethods[method] && !seenRPC[method] {
			seenRPC[method] = true
			missingRPC = append(missingRPC, method)
		}
	}
	slices.Sort(missingRPC)
	if len(missingRPC) > 0 {
		t.Fatalf("assets/app.js calls unknown Go *UI method(s): %v", missingRPC)
	}
}
