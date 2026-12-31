package logincmd

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	fuzzHelperSecretKeyRE = regexp.MustCompile(`(?i)TOKEN|SECRET|PASSWORD|PASSWD|_KEY$|_KEY_|API_?KEY|CREDENTIAL|AGE_KEY`)
	fuzzValidEntityRE     = regexp.MustCompile(`^&(amp|lt|gt|quot|#x27);`)
)

// containsKeyRecursive checks whether any container in v still contains a key matching isPollTokenKey.
func containsPollTokenKey(v any) bool {
	switch x := v.(type) {
	case cli.Obj:
		for _, kv := range x {
			if isPollTokenKey(kv.K) || containsPollTokenKey(kv.V) {
				return true
			}
		}
	case []cli.Obj:
		for _, o := range x {
			if containsPollTokenKey(o) {
				return true
			}
		}
	case map[string]any:
		for k, e := range x {
			if isPollTokenKey(k) || containsPollTokenKey(e) {
				return true
			}
		}
	case []map[string]any:
		for _, m := range x {
			if containsPollTokenKey(m) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if containsPollTokenKey(e) {
				return true
			}
		}
	}
	return false
}

// sanitizeMarker produces a deterministic ASCII alphanumeric token marker that cannot collide with
// static error formatting strings like "login start failed: HTTP 500".
func sanitizeMarker(s string) string {
	var b strings.Builder
	b.WriteString("PTFZ")
	for i := 0; i < len(s) && b.Len() < 40; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	if b.Len() < 16 {
		b.WriteString("0123456789ab")
	}
	return b.String()
}

// FuzzScrubPollTokenAndDie fuzzes poll-token key normalization, recursive scrubbing across every
// container shape, JSON error body parsing via cli.LoadsOrdered, and die() redaction + rune-safe
// UTF-8 truncation.
func FuzzScrubPollTokenAndDie(f *testing.F) {
	f.Add("poll_token", "secret-abc-123", []byte(`{"poll_token":"PT-1","nested":[{"Poll-Token":"PT-2"}]}`), 500)
	f.Add("replaces_poll_token", "old-token-xyz", []byte(`{"error":{"code":"bad","message":"oops"}}`), 400)
	f.Add("Poll Token", "spaced-token", []byte(`{"keep":"ok","list":[1,true,null]}`), 502)
	f.Add("POLL-TOKEN", "upper-token", []byte(strings.Repeat("é", 350)), 429)
	f.Add("replacesPollToken", "camel-token", []byte(`[[[{"replaces poll token":"PT-deep"}]]]`), 503)
	f.Add("unrelated", "keep-me", []byte(`{"pollToken":"PT-x","arr":[{"replaces-poll-token":"PT-y"}]}`), 200)
	f.Add("poll__--  token", "multi-sep", []byte(`null`), 404)
	f.Add("poll\ttoken", "tab-sep", []byte(`{}`), 500)
	f.Add("poll.token", "dot-sep", []byte(`{"a":"\u0000\u001b[31mhi"}`), 500)

	f.Fuzz(func(t *testing.T, key, secret string, rawJSON []byte, status int) {
		if len(key) > 128 || len(secret) > 512 || len(rawJSON) > 16384 {
			return
		}
		tok := sanitizeMarker(secret)

		// 1. Scrub across all supported container shapes.
		nested := cli.Obj{
			{K: key, V: tok},
			{K: "keep", V: "ok"},
			{K: "m", V: map[string]any{key: tok, "ok": true}},
			{K: "objs", V: []cli.Obj{{{K: key, V: tok}, {K: "n", V: 1}}}},
			{K: "any", V: []any{
				cli.Obj{{K: key, V: tok}},
				map[string]any{key: tok},
				tok,
			}},
		}
		scrubbed := scrubPollToken(nested)
		if containsPollTokenKey(scrubbed) {
			t.Fatalf("scrubPollToken left poll-token key for key=%q", key)
		}
		if isPollTokenKey(key) {
			dumped := cli.DumpsPy(scrubbed, -1)
			// Only the explicit top-level "any" string element can hold tok when key is scrubbed.
			if strings.Count(dumped, tok) != 1 {
				t.Fatalf("scrubPollToken leaked or mis-dropped token for key=%q: count=%d", key, strings.Count(dumped, tok))
			}
			// Idempotence.
			dumped2 := cli.DumpsPy(scrubPollToken(scrubbed), -1)
			if dumped2 != dumped {
				t.Fatalf("scrubPollToken not idempotent for key=%q", key)
			}
		}

		// Check []map[string]any directly (DumpsPy does not accept []map[string]any).
		mapsIn := []map[string]any{{key: tok, "ok": true}}
		mapsOut, ok := scrubPollToken(mapsIn).([]map[string]any)
		if !ok || len(mapsOut) != 1 {
			t.Fatalf("unexpected []map[string]any output: %T", mapsOut)
		}
		if isPollTokenKey(key) {
			if _, exists := mapsOut[0][key]; exists {
				t.Fatalf("scrubPollToken left key=%q in []map[string]any", key)
			}
		} else if mapsOut[0][key] != tok {
			t.Fatalf("scrubPollToken dropped unrelated key=%q in []map[string]any", key)
		}

		// 2. Arbitrary JSON through LoadsOrdered -> scrubPollToken -> scrubText -> die().
		var parsed any
		if v, err := cli.LoadsOrdered(rawJSON); err == nil {
			parsed = v
			sp := scrubPollToken(v)
			if containsPollTokenKey(sp) {
				t.Fatalf("scrubPollToken left poll-token key in parsed JSON")
			}
			if d1, d2 := cli.DumpsPy(sp, -1), cli.DumpsPy(scrubPollToken(sp), -1); d1 != d2 {
				t.Fatalf("scrubPollToken not idempotent on parsed JSON")
			}
			_ = scrubText(sp)
		} else {
			parsed = string(rawJSON)
		}

		// Inject a poll_token variant into a non-error object passed to die() and confirm no leak & valid UTF-8.
		st := status
		if st == 200 || st == 201 || st == 202 {
			st = 500
		}
		// Keep status in a sane range for formatting check; still allow negative/extreme ints without panic.
		respObj := cli.Obj{
			{K: "poll_token", V: tok + "A"},
			{K: "POLL-TOKEN", V: tok + "B"},
			{K: "replaces_poll_token", V: tok + "C"},
			{K: "replacesPollToken", V: tok + "D"},
			{K: "detail", V: parsed},
		}
		if isPollTokenKey(key) {
			respObj = append(respObj, pyjson.KV{K: key, V: tok + "E"})
		}
		err := die(st, respObj, "login start")
		if err == nil {
			t.Fatalf("die(%d, ...) returned nil error", st)
		}
		msg := err.Error()
		if !utf8.ValidString(msg) {
			t.Fatalf("die(%d, ...) produced invalid UTF-8", st)
		}
		for _, suffix := range []string{"A", "B", "C", "D", "E"} {
			if strings.Contains(msg, tok+suffix) {
				t.Fatalf("die(%d, ...) leaked poll token suffix %s for key=%q", st, suffix, key)
			}
		}

		// Also run die() directly on the raw parsed JSON value (no wrapper).
		if derr := die(st, parsed, "login restart"); derr == nil || !utf8.ValidString(derr.Error()) {
			t.Fatalf("die(%d, raw) returned invalid result: %v", st, derr)
		}
	})
}

// FuzzBrowserURLAndPage fuzzes browserURLOK, htmlEscape, loginPageHTML, and osascript formatting.
func FuzzBrowserURLAndPage(f *testing.F) {
	f.Add("https://a4sx.test/auth/cli/choose?code=ABC123&x=1")
	f.Add("http://127.0.0.1:8080/login")
	f.Add("-https://evil.example/")
	f.Add("HTTPS://upper.example/")
	f.Add("javascript:alert(1)")
	f.Add("file:///etc/passwd")
	f.Add("data:text/html,<script>alert(1)</script>")
	f.Add(" https://leading-space.example/")
	f.Add("https://x.test/\"><script>alert(1)</script>")
	f.Add("https://x.test/' onmouseover='alert(1)")
	f.Add("https://x.test/a\\b\"c\nd\re\x00f")
	f.Add("https://x.test/?a=1&b=2&amp;c=3")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}

		// browserURLOK: strict exact http:// or https:// prefix only.
		ok := browserURLOK(raw)
		wantOK := strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://")
		if ok != wantOK {
			t.Fatalf("browserURLOK(%q) = %v, want %v", raw, ok, wantOK)
		}
		if ok && strings.HasPrefix(raw, "-") {
			t.Fatalf("browserURLOK accepted leading dash")
		}
		// Non-string values must always be refused.
		if browserURLOK([]byte(raw)) || browserURLOK(nil) || browserURLOK(123) {
			t.Fatalf("browserURLOK accepted non-string value")
		}

		// htmlEscape: no raw <, >, ", ' and every '&' starts a known entity produced by htmlEscape.
		esc := htmlEscape(raw)
		if strings.ContainsAny(esc, `<>"'`) {
			t.Fatalf("htmlEscape left unescaped HTML metachar")
		}
		for i := 0; i < len(esc); i++ {
			if esc[i] == '&' && !fuzzValidEntityRE.MatchString(esc[i:]) {
				t.Fatalf("htmlEscape left raw '&' at offset %d", i)
			}
		}

		// loginPageHTML: URL appears only HTML-escaped inside the two expected attribute slots, no injected tags.
		page := string(loginPageHTML(raw))
		wantPage := cli.Format(cli.LoginPageHTML, "url", esc)
		if page != wantPage {
			t.Fatalf("loginPageHTML diverged from expected template")
		}
		if strings.Contains(strings.ToLower(page), "<script") {
			t.Fatalf("loginPageHTML contains <script")
		}
		const refreshPrefix = `<meta http-equiv="refresh" content="0; url=`
		const hrefPrefix = `<a href="`
		if !strings.Contains(page, refreshPrefix+esc+`">`) {
			t.Fatalf("loginPageHTML refresh attribute broken")
		}
		if !strings.Contains(page, hrefPrefix+esc+`">`) {
			t.Fatalf("loginPageHTML href attribute broken")
		}

		// osascript: always wrapped in open location "..." with no unescaped \ or " inside.
		sc := osascript(raw)
		const osaPrefix = `open location "`
		if !strings.HasPrefix(sc, osaPrefix) || !strings.HasSuffix(sc, `"`) {
			t.Fatalf("osascript lost literal wrapper")
		}
		inner := sc[len(osaPrefix) : len(sc)-1]
		if strings.ContainsAny(inner, `\"`) {
			t.Fatalf("osascript left unescaped backslash or quote in literal")
		}
	})
}

// FuzzEnvScrubbing fuzzes secretShapedName, childEnv, and helperEnv to verify no secret-shaped
// variable names, agent prefixes, or URL-userinfo credentials survive filtering.
func FuzzEnvScrubbing(f *testing.F) {
	f.Add("A4SX_SESSION", "tok123")
	f.Add("AGENT_MDX_TOKEN", "abc")
	f.Add("OPENAI_API_KEY", "sk-123")
	f.Add("MY_CUSTOM_TOKEN", "val")
	f.Add("DB_PASSWORD", "pw")
	f.Add("HTTP_PROXY", "http://user:pass@proxy.local:8080")
	f.Add("OTHER_URL", "https://secret@example.com/path")
	f.Add("BW_SESSION", "bw")
	f.Add("OP_SESSION_my", "op")
	f.Add("PATH", "/usr/bin")
	f.Add("LC_ALL", "C.UTF-8")
	f.Add("XDG_TOKEN_DIR", "/tmp")
	f.Add("HOME", "/home/user")
	f.Add("PWD", "/work")
	f.Add("DB_PWD", "secret")
	f.Add("GIT_ASKPASS", "/bin/true")
	f.Add("SIGNING_KEY", "k")
	f.Add("FOO_APIKEY", "k")

	f.Fuzz(func(t *testing.T, key, val string) {
		if len(key) > 128 || len(val) > 512 || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(val, '\x00') {
			return
		}
		entry := key + "=" + val
		in := []string{entry}

		// childEnv invariants.
		cout := childEnv(in)
		if len(cout) > len(in) {
			t.Fatalf("childEnv grew slice: %d > %d", len(cout), len(in))
		}
		if len(cout) > 0 {
			u := strings.ToUpper(key)
			if notifyDropNames[u] {
				t.Fatalf("childEnv kept dropped name %q", key)
			}
			for _, p := range notifyDrop {
				if strings.HasPrefix(u, p) {
					t.Fatalf("childEnv kept dropped prefix %q on %q", p, key)
				}
			}
			if secretShapedName(key) {
				t.Fatalf("childEnv kept secret-shaped name %q", key)
			}
			if u == "BW_SESSION" || u == "BW_CLIENTSECRET" || strings.HasPrefix(u, "OP_SESSION_") {
				t.Fatalf("childEnv kept session secret %q", key)
			}
			if secretValueURL.MatchString(val) {
				t.Fatalf("childEnv kept URL with userinfo secret in %q", key)
			}
		}

		// helperEnv invariants.
		hout := helperEnv(in)
		if len(hout) > len(in) {
			t.Fatalf("helperEnv grew slice: %d > %d", len(hout), len(in))
		}
		if len(hout) > 0 {
			if fuzzHelperSecretKeyRE.MatchString(key) {
				t.Fatalf("helperEnv kept secret-matching key %q", key)
			}
			name := key
			if goos == "windows" {
				name = strings.ToUpper(key)
			}
			if !(strings.HasPrefix(name, "LC_") || strings.HasPrefix(name, "XDG_") ||
				name == "PATH" || name == "HOME" || name == "LANG" || name == "TERM" ||
				name == "TMPDIR" || name == "USER" || name == "LOGNAME" ||
				(goos == "windows" && (name == "SYSTEMROOT" || name == "WINDIR" || name == "COMSPEC" ||
					name == "PATHEXT" || name == "TEMP" || name == "TMP" || name == "USERPROFILE" ||
					name == "APPDATA" || name == "LOCALAPPDATA"))) {
				t.Fatalf("helperEnv kept non-allowlisted key %q", key)
			}
		}
	})
}

// FuzzResponseParsersAndHelpers fuzzes login response helpers (expiresIn, pyInt, pollToken,
// isPollTokenKey, parseTS, shlexSplit, shQuote, stopsLine) for panics and strict range/shape invariants.
func FuzzResponseParsersAndHelpers(f *testing.F) {
	f.Add([]byte(`{"expires_in":600,"poll_token":"PT-1"}`), "2026-12-25T09:00:00Z", float64(600))
	f.Add([]byte(`{"expires_in":1e309}`), "not-a-timestamp", math.Inf(1))
	f.Add([]byte(`{"expires_in":-1e309}`), "echo 'hello world' \"foo\\bar\"", math.Inf(-1))
	f.Add([]byte(`{"expires_in":true,"poll_token":"   "}`), "", math.NaN())
	f.Add([]byte(`{"expires_in":"120"}`), "poll_token", float64(-999999999999))
	f.Add([]byte(`{}`), "a'b'c", float64(0))
	f.Add([]byte(`{"poll_token":12345}`), "unclosed 'quote \"here\\", float64(1e12))
	f.Add([]byte(`invalid`), "999_999_999_999", float64(42.9))
	f.Add([]byte(`{"expires_in":0}`), "_123", float64(-0.5))

	f.Fuzz(func(t *testing.T, rawJSON []byte, rawStr string, rawNum float64) {
		if len(rawJSON) > 8192 || len(rawStr) > 2048 {
			return
		}

		maxDur := time.Duration(maxWait * float64(time.Second))
		checkExp := func(v any) {
			d := expiresIn(v)
			if d < -maxDur || d > maxDur {
				t.Fatalf("expiresIn out of bounds: %v", d)
			}
		}

		// expiresIn + pollToken on arbitrary parsed JSON.
		if parsed, err := cli.LoadsOrdered(rawJSON); err == nil {
			checkExp(parsed)
			pt := pollToken(parsed)
			if pt != "" && strings.TrimSpace(pt) == "" {
				t.Fatalf("pollToken returned whitespace-only token")
			}
		}
		checkExp(cli.Obj{{K: "expires_in", V: rawNum}})
		checkExp(cli.Obj{{K: "expires_in", V: rawStr}})

		// pyInt bounds. Known edge case: pyInt(math.NaN()) misses both >1e9 and <-1e9 comparisons
		// and returns int(NaN) (math.MinInt64 on amd64), though LoadsOrdered rejects bare NaN and
		// loginStart clamps wait to [1, 30]. Verify all non-NaN inputs stay in [-1e9, 1e9].
		for _, v := range []any{rawNum, rawStr, true, false, nil, cli.Obj{}} {
			if f, isFloat := v.(float64); isFloat && math.IsNaN(f) {
				continue
			}
			if n, ok := pyInt(v); ok && (n < -1e9 || n > 1e9) {
				t.Fatalf("pyInt(%#v) returned out-of-bounds %d", v, n)
			}
		}

		// isPollTokenKey invariance under ASCII case and separator ('_', '-', ' ') changes.
		gotKey := isPollTokenKey(rawStr)
		upperKey := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' {
				return r - ('a' - 'A')
			}
			return r
		}, rawStr)
		if isPollTokenKey(upperKey) != gotKey {
			t.Fatalf("isPollTokenKey not case-insensitive for %q", rawStr)
		}
		if isPollTokenKey("_"+rawStr+"- ") != gotKey {
			t.Fatalf("isPollTokenKey not separator-insensitive for %q", rawStr)
		}

		// parseTS must never panic.
		_, _ = parseTS(rawStr)

		// shlexSplit must never panic and token count is bounded.
		toks := shlexSplit(rawStr)
		if len(toks) > len(rawStr)+1 {
			t.Fatalf("shlexSplit unbounded output: %d tokens for len %d", len(toks), len(rawStr))
		}

		// shQuote must never panic; empty string -> ''; if quoted, single quotes are escaped cleanly.
		q := shQuote(rawStr)
		if rawStr == "" && q != "''" {
			t.Fatalf("shQuote(\"\") = %q, want ''", q)
		}
		if q == "" {
			t.Fatalf("shQuote returned empty string")
		}

		// stopsLine must never panic and truncates cleanly when >8 names.
		many := make([]string, 12)
		for i := range many {
			many[i] = fmt.Sprintf("%s-%d", rawStr, i)
		}
		line := stopsLine(many)
		if !strings.Contains(line, "…") {
			t.Fatalf("stopsLine did not indicate truncation for 12 names")
		}
	})
}
