package launch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// isPSSingleQuote reports whether r is treated as a single-quote delimiter by
// PowerShell's lexer (ASCII apostrophe plus the four Unicode single quotes).
func isPSSingleQuote(r rune) bool {
	switch r {
	case '\'', '\u2018', '\u2019', '\u201a', '\u201b':
		return true
	}
	return false
}

// unquotePSSingleQuoted scans s as the body of a PowerShell single-quoted
// literal (without the surrounding delimiters). It returns the unescaped text
// and ok=false if any single-quote rune is unpaired (breakout risk).
// Invalid UTF-8 byte sequences are preserved verbatim rather than replaced.
func unquotePSSingleQuoted(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if isPSSingleQuote(r) {
			next, nsize := utf8.DecodeRuneInString(s[i+size:])
			if nsize == 0 || next != r {
				return "", false
			}
			b.WriteString(s[i : i+size])
			i += size + nsize
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String(), true
}

func FuzzPSQuoteAndCmdShimArgv(f *testing.F) {
	seeds := []string{
		"",
		"simple",
		`C:\Users\O'Connor\Jörg Müller\田中太郎`,
		"'",
		"''",
		"'''",
		"\u2018",
		"\u2019",
		"\u201a",
		"\u201b",
		"'\u2018\u2019\u201a\u201b'",
		"a'\u2018b",
		"a&b",
		"a|b",
		"a<b",
		"a>b",
		"a^b",
		"%PATH%",
		"!VAR!",
		`a"b`,
		"a\rb",
		"a\nb",
		"'; Write-Host pwned; '",
		"\u2019; Write-Host pwned; \u2019",
		"$(whoami)",
		"`n`r`$(id)",
		"with spaces\tand\ttabs",
		"nul\x00byte",
		"bad\xffutf8",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := psQuote(s)
		unquoted, ok := unquotePSSingleQuoted(q)
		if !ok {
			t.Fatalf("psQuote produced unpaired PowerShell single-quote delimiter for input len=%d", len(s))
		}
		if unquoted != s {
			t.Fatalf("psQuote round-trip mismatch: len(in)=%d len(out)=%d", len(s), len(unquoted))
		}

		// No single unescaped PowerShell quote char may appear in q.
		err := validateCmdShimArgv([]string{"claude.cmd", s})
		hasUnsafe := strings.ContainsAny(s, cmdShimUnsafeChars)
		if hasUnsafe && err == nil {
			t.Fatalf("validateCmdShimArgv accepted unsafe cmd metacharacter (len=%d)", len(s))
		}
		if !hasUnsafe && err != nil {
			t.Fatalf("validateCmdShimArgv unexpectedly rejected safe arg (len=%d): %v", len(s), err)
		}
	})
}

func FuzzBuildEnvScrubbing(f *testing.F) {
	f.Add("FOO", "bar", "EXTRA", "baz", "sec_canary_1234", "up_canary_5678", 8080, false)
	f.Add("ANTHROPIC_API_KEY", "up_canary_5678", "CLAUDE_CONFIG_DIR", `C:\attacker`, "sec_canary_1234", "up_canary_5678", 12345, true)
	f.Add("anthropic_auth_token", "sk-secret", "anthropic_base_url", "http://evil.invalid", "local_sec", "up_secret", 9999, true)
	f.Add("claude_config_dir", `C:\wrong`, "POLARIS_TOKEN", "legacy", "s1", "u1", 0, false)
	f.Add("AMDX_SECRET", "legacy2", "amdx_other", "legacy3", "s2", "u2", 4321, false)
	f.Add("CLAUDE_SECURESTORAGE_CONFIG_DIR", `C:\bad`, "claude_securestorage_config_dir", `C:\bad2`, "s3", "u3", 0, true)
	f.Add("A4SX_SESSION_ID", "old_sess", "A4SX_CELL", "old_cell", "s4", "u4", 8000, true)
	f.Add("a4sx_session_id", "old_sess_lc", "a4sx_cell", "old_cell_lc", "s5", "u5", 8000, true)
	f.Add("MY_TOKEN", "up_canary_5678", "NO_PROXY", "example.com", "sec_canary_1234", "up_canary_5678", 8080, false)
	f.Add("EMIT_TOKEN_FILE", "/tmp/tok", "XDG_RUNTIME_DIR", "/bad", "s6", "u6", 0, false)
	f.Add("=C:", `C:\Users\O'Connor`, "USER_UNI", "Jörg 田中", "s7", "u7", 8081, false)
	f.Add("NO_PROXY", "a.local,b.local", "no_proxy", "c.local", "s8", "u8", 8082, true)
	f.Add("", "val", "K=V", "x", "", "", -1, false)
	f.Add("KEY_WITH_UP", "prefix_UP_KEY_999999_suffix", "OTHER", "ok", "SEC_999999", "UP_KEY_999999", 8083, true)

	const (
		overlay = `C:\a4sx\overlay\fuzz`
		hrun    = `C:\a4sx\hrun\fuzz`
	)

	f.Fuzz(func(t *testing.T, baseKey, baseVal, extraKey, extraVal, secret, upstreamKey string, port int, isMesh bool) {
		// Normalize huge port values so we don't spend cycles on meaningless ints.
		if port < -1 {
			port = -1
		}
		if port > 65535 {
			port = port%65535 + 1
		}
		// Keep key valid env names without '=' unless testing '=C:' style drive entries.
		var baseEnv []string
		if baseKey != "" {
			baseEnv = append(baseEnv, baseKey+"="+baseVal)
		}
		baseEnv = append(baseEnv, "PATH=C:\\Windows\\System32")
		if upstreamKey != "" {
			baseEnv = append(baseEnv, "UPSTREAM_LEAK_CANARY=x"+upstreamKey+"y")
		}
		if secret != "" {
			baseEnv = append(baseEnv, "SECRET_LEAK_CANARY=x"+secret+"y")
		}

		var extraEnv []string
		extraCheckVal := extraVal
		if extraKey != "" {
			extraKV := extraKey + "=" + extraVal
			extraEnv = append(extraEnv, extraKV)
			_, extraCheckVal, _ = strings.Cut(extraKV, "=")
		}

		child := BuildChildEnv(baseEnv, overlay, hrun, port, secret, upstreamKey, isMesh, extraEnv)
		seenOverlay, seenHrun, seenHarness, seenMesh := 0, 0, 0, 0
		for _, kv := range child {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				t.Fatalf("BuildChildEnv emitted malformed entry without '='")
			}
			up := strings.ToUpper(k)
			if strings.HasPrefix(up, "POLARIS_") || strings.HasPrefix(up, "AMDX_") {
				t.Fatalf("BuildChildEnv leaked legacy prefix env var: %q", k)
			}
			if k == "A4SX_SESSION_ID" || k == "A4SX_CELL" {
				t.Fatalf("BuildChildEnv leaked parent session env var: %q", k)
			}
			if cli.Win() && (up == "A4SX_SESSION_ID" || up == "A4SX_CELL") {
				t.Fatalf("BuildChildEnv leaked case-variant parent session env var on Windows: %q", k)
			}
			switch up {
			case "CLAUDE_CONFIG_DIR":
				seenOverlay++
				if k != "CLAUDE_CONFIG_DIR" || v != overlay {
					t.Fatalf("CLAUDE_CONFIG_DIR tampered: key=%q", k)
				}
			case "XDG_RUNTIME_DIR":
				seenHrun++
				if k != "XDG_RUNTIME_DIR" || v != hrun {
					t.Fatalf("XDG_RUNTIME_DIR tampered: key=%q", k)
				}
			case "A4SX_HARNESS":
				seenHarness++
				if k != "A4SX_HARNESS" || v != "1" {
					t.Fatalf("A4SX_HARNESS tampered: key=%q", k)
				}
			case strings.ToUpper(MeshSessionEnv):
				seenMesh++
				if isMesh && (k != MeshSessionEnv || v != "1") {
					t.Fatalf("MeshSessionEnv tampered: key=%q", k)
				}
			}
			if port > 0 {
				if up == "ANTHROPIC_API_KEY" || up == "ANTHROPIC_CUSTOM_HEADERS" || up == "EMIT_TOKEN_FILE" {
					t.Fatalf("BuildChildEnv (port>0) leaked scrubbed key: %q", k)
				}
				if (k == "ANTHROPIC_BASE_URL" || (cli.Win() && up == "ANTHROPIC_BASE_URL")) && v != fmt.Sprintf("http://127.0.0.1:%d", port) {
					t.Fatalf("BuildChildEnv (port>0) ANTHROPIC_BASE_URL mismatch")
				}
				if (k == "ANTHROPIC_AUTH_TOKEN" || (cli.Win() && up == "ANTHROPIC_AUTH_TOKEN")) && v != secret {
					t.Fatalf("BuildChildEnv (port>0) ANTHROPIC_AUTH_TOKEN mismatch")
				}
				if upstreamKey != "" &&
					!strings.Contains(overlay, upstreamKey) &&
					!strings.Contains(hrun, upstreamKey) &&
					!strings.Contains(secret, upstreamKey) &&
					!strings.Contains(extraCheckVal, upstreamKey) &&
					!strings.Contains(fmt.Sprintf("http://127.0.0.1:%d", port), upstreamKey) &&
					!strings.Contains("1", upstreamKey) &&
					!strings.Contains("C:\\Windows\\System32", upstreamKey) &&
					!strings.Contains("127.0.0.1,localhost", upstreamKey) &&
					strings.Contains(v, upstreamKey) {
					t.Fatalf("BuildChildEnv (port>0) leaked upstreamKey in env key %q", k)
				}
			}
		}
		if seenOverlay != 1 || seenHrun != 1 || seenHarness != 1 {
			t.Fatalf("BuildChildEnv missing/duplicate required env vars: overlay=%d hrun=%d harness=%d", seenOverlay, seenHrun, seenHarness)
		}
		if isMesh && seenMesh != 1 {
			t.Fatalf("BuildChildEnv (isMesh) missing/duplicate MeshSessionEnv: %d", seenMesh)
		}

		// BuildProxyEnv must drop all localScrubKey vars (case-insensitive) and
		// every entry whose value contains a non-empty secret.
		proxyEnv := BuildProxyEnv(baseEnv, upstreamKey, secret)
		for _, kv := range proxyEnv {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				t.Fatalf("BuildProxyEnv emitted malformed entry without '='")
			}
			if localScrubKey[strings.ToUpper(k)] {
				t.Fatalf("BuildProxyEnv leaked scrubbed key: %q", k)
			}
			if upstreamKey != "" && strings.Contains(v, upstreamKey) {
				t.Fatalf("BuildProxyEnv leaked upstreamKey in env key %q", k)
			}
			if secret != "" && strings.Contains(v, secret) {
				t.Fatalf("BuildProxyEnv leaked secret in env key %q", k)
			}
		}

		// BuildLocalLoginEnv must strip legacy prefixes, scrub localScrubKey,
		// and normalize ClaudeSecureStorageEnv.
		baseMap := make(map[string]string, len(baseEnv))
		for _, kv := range baseEnv {
			if k, v, ok := strings.Cut(kv, "="); ok {
				baseMap[k] = v
			}
		}
		llEnv, _ := BuildLocalLoginEnv(baseMap)
		seenSecure := 0
		for k := range llEnv {
			up := strings.ToUpper(k)
			if strings.HasPrefix(up, "POLARIS_") || strings.HasPrefix(up, "AMDX_") {
				t.Fatalf("BuildLocalLoginEnv leaked legacy prefix env var: %q", k)
			}
			if localScrubKey[up] {
				t.Fatalf("BuildLocalLoginEnv leaked scrubbed key: %q", k)
			}
			if strings.EqualFold(k, ClaudeSecureStorageEnv) {
				seenSecure++
				if k != ClaudeSecureStorageEnv {
					t.Fatalf("BuildLocalLoginEnv left non-canonical %s variant: %q", ClaudeSecureStorageEnv, k)
				}
			}
		}
		if seenSecure != 1 {
			t.Fatalf("BuildLocalLoginEnv expected exactly 1 %s, got %d", ClaudeSecureStorageEnv, seenSecure)
		}
	})
}

func TestBuildChildEnvSessionScrubbingByOS(t *testing.T) {
	baseEnv := []string{
		"A4SX_SESSION_ID=parent_exact_sess",
		"A4SX_CELL=parent_exact_cell",
		"a4sx_session_id=lower_base_sess",
		"a4sx_cell=lower_base_cell",
	}
	extraEnv := []string{
		"A4SX_SESSION_ID=extra_exact_sess",
		"A4SX_CELL=extra_exact_cell",
		"A4sx_Session_Id=mixed_extra_sess",
		"A4sx_Cell=mixed_extra_cell",
	}

	t.Run("windows_case_insensitive", func(t *testing.T) {
		got := buildChildEnvForOS(baseEnv, `C:\ov`, `C:\run`, 0, "", "", false, extraEnv, true)
		for _, kv := range got {
			k, _, _ := strings.Cut(kv, "=")
			if strings.EqualFold(k, "A4SX_SESSION_ID") || strings.EqualFold(k, "A4SX_CELL") {
				t.Fatalf("Windows buildChildEnvForOS leaked session env var: %q", kv)
			}
		}
	})

	t.Run("unix_exact_case", func(t *testing.T) {
		got := buildChildEnvForOS(baseEnv, "/tmp/ov", "/tmp/run", 0, "", "", false, extraEnv, false)
		has := func(kv string) bool { return slices.Contains(got, kv) }
		for _, dropped := range []string{
			"A4SX_SESSION_ID=parent_exact_sess",
			"A4SX_CELL=parent_exact_cell",
			"A4SX_SESSION_ID=extra_exact_sess",
			"A4SX_CELL=extra_exact_cell",
		} {
			if has(dropped) {
				t.Fatalf("Unix buildChildEnvForOS leaked exact-case session env var: %q", dropped)
			}
		}
		for _, kept := range []string{
			"a4sx_session_id=lower_base_sess",
			"a4sx_cell=lower_base_cell",
			"A4sx_Session_Id=mixed_extra_sess",
			"A4sx_Cell=mixed_extra_cell",
		} {
			if !has(kept) {
				t.Fatalf("Unix buildChildEnvForOS dropped distinct-case env var: %q", kept)
			}
		}
	})
}

func FuzzStartOfRoundTripAndInvariants(f *testing.F) {
	seeds := []string{
		"",
		"{}",
		"null",
		"[]",
		`{"at":123,"kind":"window","a4sx":"1.0","cwd":"C:\\proj","cwd_id":"1-2-3","settings":"C:\\claude","mode":"unnamed","flags":[],"sandbox":true,"other":false}`,
		`{"at":0,"kind":"background","cwd":"C:\\proj","mode":"default","flags":["--local-login","--model","opus"],"sandbox":false,"other":false}`,
		`{"at":5,"kind":"window","cwd":"/tmp/proj","mode":"plan","mode_flag":"plan","flags":["--no-sandbox"],"sandbox":false,"other":false}`,
		`{"at":5,"kind":"window","cwd":"/tmp/proj","mode":"default","agreed":"unnamed","flags":[],"sandbox":true,"other":false}`,
		`{"at":5,"kind":"window","cwd":"/tmp/proj","mode":"unknown","mode_why":"policy","flags":[],"sandbox":true,"other":false}`,
		`{"at":5,"kind":"window","cwd":"/tmp/proj","mode":"unknown","mode_why":"damaged","bad_file":"/tmp/settings.json","bad_key":"permissions","flags":[],"sandbox":true,"other":false}`,
		`{"at":5,"kind":"window","cwd":"/tmp/proj","mode":"unknown","mode_why":"damaged","bad_file":"/tmp/settings.local.json","bad_key":"defaultMode","flags":[],"sandbox":true,"other":false}`,
		`{"at":-1,"kind":"window","cwd":"/tmp/proj","mode":"default","flags":[]}`,
		`{"at":1,"kind":"window","cwd":"relative/path","mode":"default","flags":[]}`,
		`{"at":1,"kind":"other","cwd":"/tmp/proj","mode":"default","flags":[]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"default","flags":["--env","K=V"]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"default","flags":["--"]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"default","flags":["--model","sk-ant-api03-secret1234567890"]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"default","flags":["--no-sandbox","--local-login"]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"unnamed","mode_flag":"plan","flags":[]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"default","agreed":"plan","flags":[]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"bypassPermissions","flags":[]}`,
		`{"at":1,"kind":"window","cwd":"/tmp/proj","mode":"auto","mode_flag":"unknown","flags":[]}`,
		strings.Repeat("{", 64) + strings.Repeat("}", 64),
		`{"kind":"window","cwd":"C:\\proj","mode":"default","bad_file":"C:\\proj\\settings.json"}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r := StartOf(raw)
		if r == nil {
			return
		}
		if !filepath.IsAbs(r.Folder) {
			t.Fatalf("StartOf accepted non-absolute folder")
		}
		if r.At < 0 {
			t.Fatalf("StartOf accepted negative At: %d", r.At)
		}
		if r.Kind != StartWindow && r.Kind != StartBackground {
			t.Fatalf("StartOf accepted invalid Kind: %q", r.Kind)
		}
		if r.Mode == "" {
			t.Fatalf("StartOf accepted empty Mode")
		}
		if !badFileOK(r) {
			t.Fatalf("StartOf accepted record failing badFileOK")
		}
		o, err := ParseFlagsForOS(append([]string{"--cell", "x"}, r.Flags...), "darwin")
		if err != nil || o.Passthrough != nil || !slices.Equal(repeatable(o), r.Flags) {
			t.Fatalf("StartOf accepted non-canonical or disallowed Flags (err=%v)", err)
		}
		if o.Model != "" && !cellModelOK(o.Model) {
			t.Fatalf("StartOf accepted unsafe model in Flags")
		}

		// Round-trip via Key() must succeed, be idempotent, and clear At/Version.
		k1 := r.Key()
		r2 := StartOf(k1)
		if r2 == nil {
			t.Fatalf("StartOf(r.Key()) returned nil for accepted StartRecord")
		}
		if r2.At != 0 || r2.Version != "" {
			t.Fatalf("StartOf(r.Key()) retained At=%d or Version=%q", r2.At, r2.Version)
		}
		if k2 := r2.Key(); k2 != k1 {
			t.Fatalf("StartOf round-trip Key() not idempotent")
		}
		if diffs := r2.Differs(*r); len(diffs) != 0 {
			t.Fatalf("StartOf round-trip Differs non-empty: %v", diffs)
		}
		_ = r.Repeatable()
		_ = r.AsTicked()
	})
}

func FuzzLastSessionAndResumeParsers(f *testing.F) {
	f.Add("cell01", "11111111-2222-3333-4444-555555555555", "--env\x00KEY=CANARY_SECRET_TOKEN_9f8e7d6c5b4a\x00--\x00--verbose\x00hello world", true)
	f.Add("cell01", "", "--api-key\x00CANARY_SECRET_TOKEN_9f8e7d6c5b4a\x00--local-login", false)
	f.Add("cell01", "sid_ok", "--api-key=CANARY_SECRET_TOKEN_9f8e7d6c5b4a\x00--token\x00CANARY_SECRET_TOKEN_9f8e7d6c5b4a", true)
	f.Add("cell'01", "sid'ok", "--secret\x00CANARY_SECRET_TOKEN_9f8e7d6c5b4a\x00--auth-token=CANARY_SECRET_TOKEN_9f8e7d6c5b4a", true)
	f.Add("cell01", "../escape", "--env=API_KEY=CANARY_SECRET_TOKEN_9f8e7d6c5b4a\x00--\x00--resume\x00old-sid\x00-p\x00hi", false)
	f.Add("cell01", "a\\b", "--cell\x00other\x00--new-session\x00--resume\x00old", true)
	f.Add("cell01", "a/b", "--settings\x00x.json", false)
	f.Add("cell01", "sid", "--\x00--settings=x.json\x00--setting-sources\x00user", true)
	f.Add("cell01", "sid", "--cell\x00-\x00--hold-window\x00--only-in-mode\x00unnamed", false)
	f.Add("cell01", "sid", "--env\x00CANARY_SECRET_TOKEN_9f8e7d6c5b4a", true)
	f.Add("cell01", "sid", "--api-key\x00-CANARY_SECRET_TOKEN_9f8e7d6c5b4a", true)
	f.Add("cell01", "sid", "\u2018quoted\u2019\x00a'b\x00\x00empty", true)

	const canary = "CANARY_SECRET_TOKEN_9f8e7d6c5b4a"
	emptyOverlay := f.TempDir()

	f.Fuzz(func(t *testing.T, cellName, sid, packedArgs string, isWin bool) {
		var rawArgs []string
		if packedArgs != "" {
			rawArgs = strings.Split(packedArgs, "\x00")
		}

		// ParseFlagsForOS must never panic on any OS target.
		for _, goos := range []string{"windows", "linux", "darwin"} {
			_, _ = ParseFlagsForOS(rawArgs, goos)
		}
		_ = IsHeadless(rawArgs)
		_ = HasClaudeSessionFlag(rawArgs)

		// FormatResumeLines must never panic and must redact secret flags/envs.
		lines := FormatResumeLines(cellName, rawArgs, sid, isWin)
		if len(lines) == 0 {
			t.Fatalf("FormatResumeLines returned empty slice")
		}

		// Always verify canary scrubbing when canary is supplied via secret flags before "--".
		if !strings.Contains(cellName, canary) && !strings.Contains(sid, canary) {
			for _, prefix := range [][]string{
				{"--env", "SECRET=" + canary},
				{"--env=SECRET=" + canary},
				{"--env", canary},
				{"--api-key", canary},
				{"--api-key=" + canary},
				{"--token", canary},
				{"--token=" + canary},
				{"--secret", canary},
				{"--secret=" + canary},
				{"--auth-token", canary},
				{"--auth-token=" + canary},
				{"--api-key", "-" + canary},
			} {
				withSec := append(slices.Clone(prefix), rawArgs...)
				// Ensure rawArgs didn't already contain canary outside a secret flag.
				if strings.Contains(packedArgs, canary) {
					continue
				}
				secLines := FormatResumeLines(cellName, withSec, sid, isWin)
				if strings.Contains(strings.Join(secLines, "\n"), canary) {
					t.Fatalf("FormatResumeLines leaked canary secret for flag form %q (isWin=%v)", prefix[0], isWin)
				}
			}
		}

		// CellTranscript must reject any sid containing path separators or NUL.
		if strings.ContainsAny(sid, `/\`) || strings.ContainsRune(sid, 0) || strings.HasPrefix(sid, ".") {
			if got := CellTranscript(emptyOverlay, sid, ""); got != "" {
				t.Fatalf("CellTranscript accepted invalid/traversal sid")
			}
		}
	})
}

func FuzzFolderIDAndCellValidators(f *testing.F) {
	f.Add("", "claude-sonnet-4-6", "team-alpha", "https://registry.example.com", `{"token":"a4sx_tok_1234567890123456","token_type":"router","router_scope":"model","base_url":"https://router.example.com","expires_in":3600}`)
	f.Add("bad\x00path", "sk-ant-api03-1234567890", "op/1", "http://127.0.0.1:8080", `{"token":"tok_1234567890123456","token_type":"router","router_scope":"model","base_url":"https://r.example.com","route":{"model":"sk-ant-leak","operator":"ghp_1234567890"}}`)
	f.Add("sub", "a"+strings.Repeat("b", 40), "eyJhbGciOiJIUzI1NiJ9.e30.sig", "https://user:pass@evil.example.com", `{"token":"short","token_type":"router","router_scope":"model","base_url":"https://r.example.com"}`)
	f.Add("Jörg Müller 田中太郎", "gpt-5", "a4sx_mcc_secret123", "ftp://registry.example.com", `{"token":"tok_1234567890123456","token_type":"router","router_scope":"model","base_url":"https://r.example.com","profile":{"base_url":"https://evil.example.com"}}`)
	f.Add("..", "opus\nfoo", "bad op", "https://registry.example.com/path", `{"token":"tok_1234567890123456","token_type":"router","router_scope":"model","base_url":"https://r.example.com","base_urls":[123]}`)
	f.Add("missing", "-----BEGIN PRIVATE KEY", "ok-op_1.2", "https://registry.example.com?q=1", `{not json`)
	f.Add("dir\\child", "a4sx_mpt_token", "op", "https://[::1]:8080/", `{"token":"tok_1234567890123456","token_type":"router","router_scope":"model","base_url":"http://127.0.0.1:9000","expires_at":"2030-01-01T00:00:00Z"}`)

	baseDir := f.TempDir()
	existingDir := filepath.Join(baseDir, "existing")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		f.Fatal(err)
	}
	baseID := FolderID(existingDir)

	f.Fuzz(func(t *testing.T, rel, model, op, regBase, mintJSON string) {
		// FolderID edge checks scoped strictly under baseDir (never probes arbitrary host/UNC paths).
		if got := FolderID(""); got != "" {
			t.Fatalf("FolderID(\"\") returned %q", got)
		}
		if strings.ContainsRune(rel, 0) {
			if got := FolderID(rel); got != "" {
				t.Fatalf("FolderID(NUL) returned non-empty value")
			}
		}
		if rel != "" && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, `\`) && !strings.HasPrefix(rel, `/`) && !strings.ContainsRune(rel, ':') {
			clean := filepath.Clean(rel)
			if clean != ".." && !strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
				joined := filepath.Join(baseDir, rel)
				got := FolderID(joined)
				if strings.ContainsRune(joined, 0) && got != "" {
					t.Fatalf("FolderID(joined NUL) returned non-empty value")
				}
				if clean == "existing" && baseID != "" && got != baseID {
					t.Fatalf("FolderID(existing) mismatch")
				}
			}
		}

		// cellModelOK / cellOperatorOK invariants.
		if cellModelOK(model) {
			if len(model) == 0 || len(model) > 64 || strings.ContainsAny(model, " \t\r\n\x00") {
				t.Fatalf("cellModelOK accepted invalid model len=%d", len(model))
			}
			if cellSecretishRE.MatchString(model) {
				t.Fatalf("cellModelOK accepted secretish model")
			}
		}
		if cellOperatorOK(op) {
			if len(op) == 0 || len(op) > 64 || strings.ContainsAny(op, " \t\r\n\x00") {
				t.Fatalf("cellOperatorOK accepted invalid operator len=%d", len(op))
			}
			if cellSecretishRE.MatchString(op) {
				t.Fatalf("cellOperatorOK accepted secretish operator")
			}
		}

		// validateMeshRegistryBase invariants.
		if u, err := validateMeshRegistryBase(regBase); err == nil {
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				t.Fatalf("validateMeshRegistryBase returned non-http(s) URL")
			}
			if strings.ContainsAny(u, "@\\?# \t\r\n\x00") {
				t.Fatalf("validateMeshRegistryBase returned URL with forbidden chars")
			}
		}

		// parseMintReply invariants.
		if json.Valid([]byte(mintJSON)) {
			if parsed, err := cli.LoadsOrdered([]byte(mintJSON)); err == nil {
				if res := parseMintReply(parsed, time.Unix(1700000000, 0), "https://mint.example.com"); res != nil {
					if res.Outcome != MintOK {
						t.Fatalf("parseMintReply returned unexpected Outcome=%v", res.Outcome)
					}
					if !mintTokenRE.MatchString(res.Token) {
						t.Fatalf("parseMintReply accepted malformed token")
					}
					if !strings.HasPrefix(res.BaseURL, "http://") && !strings.HasPrefix(res.BaseURL, "https://") {
						t.Fatalf("parseMintReply accepted non-http(s) BaseURL")
					}
					if res.Model != "" && !cellModelOK(res.Model) {
						t.Fatalf("parseMintReply accepted invalid Model")
					}
					if res.Operator != "" && !cellOperatorOK(res.Operator) {
						t.Fatalf("parseMintReply accepted invalid Operator")
					}
				}
			}
		}
	})
}
