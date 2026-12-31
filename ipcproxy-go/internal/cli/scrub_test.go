package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestScrubSecretsPlainAndPercentEncoded(t *testing.T) {
	const rawInv = "a4sx_minv_0123456789abcdef012345"
	const rawRT = "a4sx_rt_routersecret9876543210"
	const rawSess = "ge_sess_secret9876543210"
	badInviteLine := fmt.Sprintf(MeshJoinBadInviteText, Prog)
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"no secrets with percent", "progress 100% done %ZZ literal", "progress 100% done %ZZ literal"},
		{"bare placeholder preserved", badInviteLine, badInviteLine},
		{"bare prefix with ellipsis preserved", "a link ending in #a4sx_minv_…, or the a4sx_minv_… secret itself", "a link ending in #a4sx_minv_…, or the a4sx_minv_… secret itself"},
		// Ordinary words containing ge_read_ / ge_admin_ must NOT be corrupted (min 16 chars after ge_*_).
		{"ordinary word merge_read_ok", "status merge_read_ok done", "status merge_read_ok done"},
		{"ordinary word storage_read_only", "mode storage_read_only set", "mode storage_read_only set"},
		{"ordinary word large_admin_group", "team large_admin_group active", "team large_admin_group active"},
		{"ordinary word my_ge_read_ok", "flag my_ge_read_ok set", "flag my_ge_read_ok set"},
		{"ordinary word percent letter", "foo%72ge_read_ok", "foo%72ge_read_ok"},
		// The 6 exact forms (no left boundary for a4sx_* prefixes).
		{"wsl-demo invite_a4sx_minv", "invite_" + rawInv, "invite_<redacted>"},
		{"wsl-demo _a4sx_minv", "_" + rawInv, "_<redacted>"},
		{"wsl-demo codea4sx_minv", "code" + rawInv, "code<redacted>"},
		{"wsl-demo 1a4sx_minv", "1" + rawInv, "1<redacted>"},
		{"wsl-demo %5Fa4sx_minv", "%5F" + rawInv, "%5F<redacted>"},
		{"wsl-demo invite%5Fa4sx_minv", "invite%5F" + rawInv, "invite%5F<redacted>"},
		// Control-adjacent tokens: ANSI ESC[31m and literal \n / \t (remove pass runs first per the review).
		{"after ANSI ESC[31m", "\x1b[31ma4sx_minv_x", "\x1b[31m<redacted>"},
		{"after literal newline", "err\na4sx_minv_x\nnext", "err\n<redacted>"},
		{"after literal tab", "err\ta4sx_minv_x\tnext", "err\t<redacted>"},
		{"bare placeholder before newline preserved", "a4sx_minv_…\nnext", "a4sx_minv_…\nnext"},
		{"newline split after prefix", "a4sx_minv_\n0123456789abcdef", "<redacted>"},
		// %-pass with spaces (%20 stops token cleanly without eating adjacent words).
		{"percent-pass with space before", "err%20" + rawInv, "err%20<redacted>"},
		{"percent-pass with space after", "a4sx_minv_abc%20rest", "<redacted>%20rest"},
		{"percent-pass encoded prefix and space after", "a4sx%5Fminv%5Fabc%20next", "<redacted>%20next"},
		{"percent-pass ge_sess surrounded by %20", "foo%20" + rawSess + "%20bar", "foo%20<redacted>%20bar"},
		// Real 16+-char ge_* tokens caught after ANY char (including m, \n, \t, _, %3D).
		{"ge_sess after m", "m" + rawSess, "m<redacted>"},
		{"ge_sess after newline", "\n" + rawSess, "\n<redacted>"},
		{"ge_sess after tab", "\t" + rawSess, "\t<redacted>"},
		{"ge_sess after underscore", "_" + rawSess, "_<redacted>"},
		{"ge_read 16-char after letter", "merge_read_0123456789abcdef", "mer<redacted>"},
		{"hyphen before invite redacted", "mesh-" + rawInv, "mesh-<redacted>"},
		// Structured secret fields (Bearer, Basic, Digest, JSON, key=val, key: val).
		{"Bearer token", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", "Authorization: Bearer <redacted>"},
		{"Bearer no-break space", "Bearer\u00a0abc123\u00a0def x", "Bearer\u00a0<redacted> x"},
		{"Bearer wide space", "Bearer\u2003abc123", "Bearer\u2003<redacted>"},
		{"Bearer single-quoted", "Bearer 'supersecret123'", "Bearer '<redacted>'"},
		{"Authorization Basic", "Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic <redacted>"},
		{"Bare Basic", "Basic dXNlcjpwYXNz", "Basic <redacted>"},
		{"Bare Basic single-quoted", "Basic 'rawpass123'", "Basic '<redacted>'"},
		{"Authorization Digest bare", "Authorization: Digest opaque123456", "Authorization: Digest <redacted>"},
		{"Authorization Digest params", `Authorization: Digest username="Mufasa", nonce="dcd98b71", response="6629fae4"`, "Authorization: Digest <redacted>"},
		{"Bare Digest params", `Digest username="alice", response="deadbeef1234"`, "Digest <redacted>"},
		{"Bare Digest token", "Digest dG9rZW49MQ==", "Digest <redacted>"},
		{"JSON token double-quoted", `{"token":"mysecret123","ok":true}`, `{"token":"<redacted>","ok":true}`},
		{"JSON token escaped", `{\"token\":\"mysecret123\"}`, `{\"token\":\"<redacted>\"}`},
		{"JSON token single-quoted", `{'token':'mysecret123'}`, `{'token':'<redacted>'}`},
		{"assign token = X", "token = mysecret123 done", "token = <redacted> done"},
		{"assign session_id=X", "session_id=sess_abc123456&x=1", "session_id=<redacted>&x=1"},
		{"assign percent %3D", "session_id%3Dsess_abc123456", "session_id%3D<redacted>"},
		{"colon token: X", "token: X", "token: <redacted>"},
		{"colon token: single-quoted", "token: 'mysecret123'", "token: '<redacted>'"},
		// Prose <= 16 chars stays intact & readable.
		{"prose invalid token readable", "invalid token: it has expired", "invalid token: it has expired"},
		{"prose token expired readable", "token: expired", "token: expired"},
		{"prose token not found readable", "token: not found", "token: not found"},
		{"prose manifest digest mismatch", "manifest digest mismatch", "manifest digest mismatch"},
		{"prose basic check failed", "basic check failed", "basic check failed"},
		// Percent-encoded non-ident left separators MUST trigger redaction.
		{"percent sep %20", "err%20a4sx_minv_0123456789abcdef012345", "err%20<redacted>"},
		{"percent sep %2F", "path%2Fa4sx_minv_0123456789abcdef012345", "path%2F<redacted>"},
		{"percent sep %3D", "q%3Dge_sess_secret9876543210", "q%3D<redacted>"},
		{"percent sep %26", "x%26a4sx_rt_routersecret9876543210", "x%26<redacted>"},
		{"percent sep %3A", "k%3Aa4sx_minv_x", "k%3A<redacted>"},
		// 1-char secrets raw & percent-encoded.
		{"1-char secret raw redacted", "bad a4sx_minv_x here", "bad <redacted> here"},
		{"1-char secret percent underscore redacted", "bad a4sx%5Fminv%5Fx here", "bad <redacted> here"},
		{"1-char secret percent char redacted", "bad a4sx_minv_%78 here", "bad <redacted> here"},
		// a4sx_rt_ router token codes.
		{"a4sx_rt_ raw redacted", "tok " + rawRT + " end", "tok <redacted> end"},
		{"a4sx_rt_ percent redacted", "tok a4sx%5Frt%5Froutersecret9876543210 end", "tok <redacted> end"},
		// Invisible-char split bypass (e.g. U+200B, U+202E, BEL, percent-encoded U+200B).
		{"invisible U+200B after prefix", "err a4sx_minv_\u200B0123456789abcdef012345!", "err <redacted>!"},
		{"invisible U+202E inside prefix", "err a4sx\u202E_minv_\u200B0123456789abcdef012345!", "err <redacted>!"},
		{"invisible BEL after prefix", "err a4sx_minv_\x070123456789abcdef012345!", "err <redacted>!"},
		{"percent-encoded U+200B after prefix", "err a4sx_minv_%E2%80%8B0123456789abcdef012345!", "err <redacted>!"},
		// Standard raw & percent-encoded forms.
		{"plain invite", "bad " + rawInv + " here", "bad <redacted> here"},
		{"plain session", "tok=" + rawSess, "tok=<redacted>"},
		{"percent underscores %5F", "bad a4sx%5Fminv%5F0123456789abcdef012345 here", "bad <redacted> here"},
		{"percent underscores %5f", "bad a4sx%5fminv%5f0123456789abcdef012345 here", "bad <redacted> here"},
		{"percent inside body", "bad a4sx_minv_0123%34%356789abcdef012345 here", "bad <redacted> here"},
		{"full prefix encoded", "bad %61%34%73%78%5f%6d%69%6e%76%5f0123456789abcdef012345 here", "bad <redacted> here"},
		{"double percent encoded", "bad a4sx%255Fminv%255F0123456789abcdef012345 here", "bad <redacted> here"},
		{"URL fragment encoded", "https://h/meshes/invite%23a4sx%5Fminv%5F0123456789abcdef012345", "https://h/meshes/invite%23<redacted>"},
		{"percent encoded session", "auth ge%5Fsess%5Fsecret9876543210!", "auth <redacted>!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubSecrets(tc.in)
			if got != tc.want {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.Contains(got, "0123456789abcdef") || strings.Contains(got, "secret9876543210") ||
				strings.Contains(got, "routersecret9876543210") {
				t.Fatalf("secret fragment remained in %q", got)
			}
		})
	}

	// Invisible-char split through ScrubSecrets and Clean in EITHER order must ALWAYS redact!
	splitSecret := "Invite a4sx_minv_\u200B0123456789abcdef012345 rejected"
	for _, order := range []struct {
		name string
		got  string
	}{
		{"Clean(ScrubSecrets)", Clean(ScrubSecrets(splitSecret), 300)},
		{"ScrubSecrets(Clean)", ScrubSecrets(Clean(splitSecret, 300))},
	} {
		if order.got != "Invite <redacted> rejected" {
			t.Fatalf("%s = %q, want %q", order.name, order.got, "Invite <redacted> rejected")
		}
	}

	// SecretRE itself must remain untouched (matches zero-char suffix like amdx's _MESH_ERR_SECRET_RE).
	if !SecretRE.MatchString("a4sx_minv_") || !SecretRE.MatchString("a4sx_rt_") {
		t.Fatalf("SecretRE unexpectedly changed: %q", SecretRE.String())
	}
}

func TestFinishRunJSONAndScrubJSONRedactSecrets(t *testing.T) {
	const inv = "a4sx_minv_0123456789abcdef012345"
	const rtTok = "a4sx_rt_routersecret9876543210"

	// 1. cli.Finish redacts ExitError, Refusal, and generic error.
	for _, err := range []error{
		Exit("a4sx: bad " + inv + " and " + rtTok),
		&Refusal{Code: "bad", Message: "refused " + inv + " / " + rtTok},
		errors.New("boom " + inv + " / " + rtTok),
	} {
		var out, errb strings.Builder
		if rc := Finish(Streams{Out: &out, Err: &errb}, 0, err); rc != 1 {
			t.Fatalf("Finish rc=%d, want 1", rc)
		}
		if strings.Contains(errb.String(), inv) || strings.Contains(errb.String(), rtTok) {
			t.Fatalf("Finish leaked secret in stderr: %q", errb.String())
		}
		if !strings.Contains(errb.String(), "<redacted>") {
			t.Fatalf("Finish expected <redacted>: %q", errb.String())
		}
	}

	// 2. cli.RunJSON redacts secrets in both stderr and JSON stdout envelope.
	for _, err := range []error{
		Exit("a4sx: failed " + inv + " and " + rtTok),
		&Refusal{Code: "bad_invite", Message: "rejected " + inv + " and " + rtTok},
	} {
		var out, errb strings.Builder
		if rc := RunJSON(Streams{Out: &out, Err: &errb}, func(_ Streams) (int, error) {
			return 0, err
		}); rc != 1 {
			t.Fatalf("RunJSON rc=%d, want 1", rc)
		}
		if strings.Contains(errb.String(), inv) || strings.Contains(errb.String(), rtTok) ||
			strings.Contains(out.String(), inv) || strings.Contains(out.String(), rtTok) {
			t.Fatalf("RunJSON leaked secret: out=%q err=%q", out.String(), errb.String())
		}
		var doc map[string]any
		if uerr := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &doc); uerr != nil {
			t.Fatalf("RunJSON invalid JSON %q: %v", out.String(), uerr)
		}
		if !strings.Contains(out.String(), "<redacted>") {
			t.Fatalf("RunJSON expected <redacted> in JSON: %q", out.String())
		}
	}

	// 3. ScrubJSON scrubs nested Obj/slice/map keys AND string values without mutating unrelated fields.
	in := Obj{
		{K: "note", V: "secret " + inv},
		{K: "safe", V: "merge_read_ok"},
		{K: "key_" + inv, V: "val"},
		{K: "nested", V: []any{Obj{{K: "rt", V: rtTok}}, map[string]any{"map_" + rtTok: "ok"}}},
	}
	got := DumpsPy(ScrubJSON(in), -1)
	if strings.Contains(got, inv) || strings.Contains(got, rtTok) {
		t.Fatalf("ScrubJSON leaked secret in keys or values: %q", got)
	}
	if !strings.Contains(got, "merge_read_ok") || !strings.Contains(got, `"key_<redacted>"`) ||
		!strings.Contains(got, `"map_<redacted>"`) {
		t.Fatalf("ScrubJSON unexpected output: %q", got)
	}

	// 4. Both cleanings in error texts (Finish + JSONError with invisible-split + Basic/Digest).
	for _, msg := range []string{
		"a4sx: bad a4sx_minv_S\u200B0123456789abcdef0123456789abcde",
		"a4sx: Authorization: Basic dXNlcjpwYXNz and Digest username=\"u\", response=\"deadbeef\"",
	} {
		var out, errb strings.Builder
		Finish(Streams{Out: &out, Err: &errb}, 0, Exit(msg))
		if strings.Contains(errb.String(), "0123456789abcdef") || strings.Contains(errb.String(), "dXNlcjpwYXNz") ||
			strings.Contains(errb.String(), "deadbeef") {
			t.Fatalf("Finish leaked secret: %q", errb.String())
		}
		out.Reset()
		errb.Reset()
		Streams{Out: &out, Err: &errb}.JSONError("err", msg)
		if strings.Contains(out.String(), "0123456789abcdef") || strings.Contains(out.String(), "dXNlcjpwYXNz") ||
			strings.Contains(out.String(), "deadbeef") {
			t.Fatalf("JSONError leaked secret: %q", out.String())
		}
	}
	_ = pyjson.KV{}
}

func TestScrubSecretsCutInTheMiddleAllSeparators(t *testing.T) {
	seps := []struct {
		name string
		sep  string
	}{
		{"ZWSP U+200B", "\u200B"},
		{"soft hyphen U+00AD", "\u00AD"},
		{"NUL", "\x00"},
		{"LF", "\n"},
		{"CR", "\r"},
		{"CRLF", "\r\n"},
		{"TAB", "\t"},
		{"BiDi RLO U+202E", "\u202E"},
		{"percent NUL %00", "%00"},
		{"percent ZWSP %E2%80%8B", "%E2%80%8B"},
		{"ANSI CSI red", "\x1b[31m"},
		{"ANSI CSI multi-param", "\x1b[1;31;40m"},
		{"ANSI CSI private >", "\x1b[>4;2m"},
		{"ANSI CSI colon subparam", "\x1b[38:5:1m"},
		{"ANSI CSI DEC private ?", "\x1b[?25l"},
		{"ANSI OSC BEL", "\x1b]0;title\x07"},
		{"ANSI OSC ST", "\x1b]0;title\x1b\\"},
		{"percent ANSI CSI", "%1B%5B31m"},
		{"percent ANSI CSI >", "%1B%5B>4;2m"},
		{"percent ANSI OSC BEL", "%1B%5D0;title%07"},
		// Extra invisible chars
		{"CGJ U+034F", "\u034F"},
		{"Hangul filler U+115F", "\u115F"},
		{"Hangul filler U+1160", "\u1160"},
		{"Mongolian MVS U+180E", "\u180E"},
		{"ZWNJ U+200C", "\u200C"},
		{"ZWJ U+200D", "\u200D"},
		{"Word Joiner U+2060", "\u2060"},
		{"Hangul filler U+3164", "\u3164"},
		{"Variation Selector U+FE0F", "\uFE0F"},
		{"Variation Selector Supp U+E0100", "\U000E0100"},
		{"Variation Selector Supp U+E01EF", "\U000E01EF"},
		{"BOM U+FEFF", "\uFEFF"},
		{"Halfwidth filler U+FFA0", "\uFFA0"},
	}

	const tail31 = "0123456789abcdef0123456789abcde"
	const tail16 = "9988776655443322"

	for _, tc := range seps {
		t.Run("a4sx_minv_cut/"+tc.name, func(t *testing.T) {
			in := "err a4sx_minv_S" + tc.sep + tail31 + " end"
			got := ScrubSecrets(in)
			if got != "err <redacted> end" {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", in, got, "err <redacted> end")
			}
		})
		t.Run("ge_sess_cut_after_16/"+tc.name, func(t *testing.T) {
			in := "err ge_sess_0123456789abcdef" + tc.sep + tail16 + " end"
			got := ScrubSecrets(in)
			if got != "err <redacted> end" {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", in, got, "err <redacted> end")
			}
		})
	}
}

func TestScrubJSONSecretFieldNamesAndCollidingKeys(t *testing.T) {
	// 1. map[string]any with unprefixed secret field values (case-insensitive / normalized).
	secretMap := map[string]any{
		"token":         "unprefixed-tok-1",
		"SECRET":        "unprefixed-sec-2",
		"password":      "hunter2",
		"code":          "987654",
		"poll_token":    "poll-raw-1",
		"polltoken":     "poll-raw-2",
		"access_token":  "acc-raw-3",
		"refresh_token": "ref-raw-4",
		"api_key":       "ak-raw-5",
		"apikey":        "ak-raw-6",
		"cell_key":      "ck-raw-7",
		"session":       "sess-raw-8",
		"session_id":    "sid-raw-9",
		"empty_token":   "",
		"name":          "public-mesh-name",
	}
	gotMap, ok := ScrubJSON(secretMap).(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any")
	}
	for _, k := range []string{
		"token", "SECRET", "password", "code", "poll_token", "polltoken",
		"access_token", "refresh_token", "api_key", "apikey", "cell_key", "session", "session_id",
	} {
		if gotMap[k] != "<redacted>" {
			t.Errorf("secret field %q = %v, want <redacted>", k, gotMap[k])
		}
	}
	if gotMap["name"] != "public-mesh-name" {
		t.Errorf("non-secret field name = %v, want public-mesh-name", gotMap["name"])
	}

	// 2. Colliding secret keys in map[string]any -> numbered "<redacted>", "<redacted:2>", "<redacted:3>".
	collidingMap := map[string]any{
		"a4sx_minv_1111111111111111": "v1",
		"a4sx_minv_2222222222222222": "v2",
		"a4sx_minv_3333333333333333": "v3",
	}
	gotCollMap := ScrubJSON(collidingMap).(map[string]any)
	if len(gotCollMap) != 3 {
		t.Fatalf("colliding map lost entries: got %d (%+v), want 3", len(gotCollMap), gotCollMap)
	}
	if gotCollMap["<redacted>"] != "v1" || gotCollMap["<redacted:2>"] != "v2" || gotCollMap["<redacted:3>"] != "v3" {
		t.Fatalf("unexpected numbered map keys: %+v", gotCollMap)
	}

	// 3. Colliding secret keys AND secret field names in cli.Obj preserve all entries in order.
	collidingObj := Obj{
		{K: "a4sx_minv_1111111111111111", V: "v1"},
		{K: "a4sx_minv_2222222222222222", V: "v2"},
		{K: "a4sx_minv_3333333333333333", V: "v3"},
		{K: "access_token", V: "raw-unprefixed-access"},
		{K: "mesh_name", V: "team-mesh"},
	}
	gotObj := ScrubJSON(collidingObj).(Obj)
	if len(gotObj) != 5 {
		t.Fatalf("Obj len=%d, want 5", len(gotObj))
	}
	if gotObj[0].K != "<redacted>" || gotObj[1].K != "<redacted:2>" || gotObj[2].K != "<redacted:3>" {
		t.Fatalf("unexpected Obj collision keys: %+v", gotObj)
	}
	if gotObj[3].V != "<redacted>" || gotObj[4].V != "team-mesh" {
		t.Fatalf("unexpected Obj values: %+v", gotObj)
	}
}

func TestScrubSecretsSafeguards(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		// Prose length limit (< 16 chars kept, >= 16 chars redacted).
		{"prose 15-char lowercase kept", "token: abcdefghijklmno is fine", "token: abcdefghijklmno is fine"},
		{"prose 16-char lowercase redacted", "token: abcdefghijklmnop is fine", "token: <redacted> is fine"},
		{"prose 17-char lowercase redacted", "token: abcdefghijklmnopq is fine", "token: <redacted> is fine"},
		// Bare Basic / Digest: keep short plain lowercase words, redact >=16 or digits/uppercase/'='.
		{"bare Basic plan intact", "Basic plan", "Basic plan"},
		{"bare Basic 15-char lowercase intact", "Basic abcdefghijklmno", "Basic abcdefghijklmno"},
		{"bare Basic 16-char lowercase redacted", "Basic abcdefghijklmnop", "Basic <redacted>"},
		{"bare Basic uppercase redacted", "Basic Plan", "Basic <redacted>"},
		{"bare Basic digit redacted", "Basic plan1", "Basic <redacted>"},
		{"bare Basic equals redacted", "Basic plan=", "Basic <redacted>"},
		{"bare Digest mismatch intact", "Digest mismatch", "Digest mismatch"},
		{"bare Digest 15-char lowercase intact", "Digest abcdefghijklmno", "Digest abcdefghijklmno"},
		{"bare Digest 16-char lowercase redacted", "Digest abcdefghijklmnop", "Digest <redacted>"},
		{"bare Digest token with equals redacted", "Digest ABC12345=", "Digest <redacted>"},
		{"bare Digest params redacted", `Digest realm="a", response="abc123"`, "Digest <redacted>"},
		// With Authorization: prefix, ALWAYS redact even short lowercase words (kills removing BasicAuthRE / DigestAuthRE).
		{"Authorization Basic short lowercase redacted", "Authorization: Basic plan", "Authorization: Basic <redacted>"},
		{"Authorization Basic quoted short lowercase redacted", "Authorization: Basic 'abc'", "Authorization: Basic '<redacted>'"},
		{"Authorization Digest short lowercase redacted", "Authorization: Digest abc", "Authorization: Digest <redacted>"},
		// Variation selectors supplement U+E0100..U+E01EF splitting a secret.
		{"VS supplement U+E0100 a4sx_minv", "err a4sx_minv_S\U000E01000123456789abcdef end", "err <redacted> end"},
		{"VS supplement U+E01EF ge_sess", "err ge_sess_0123456789abcdef\U000E01EF9988776655443322 end", "err <redacted> end"},
		// Raw pass vs percent pass independently (100% has '%' with no valid %XX -> only raw pass catches it).
		{"percent literal with raw secret", "100% a4sx_minv_0123456789abcdef", "100% <redacted>"},
		{"percent encoded secret only caught by percent pass", "err a4sx%5Fminv%5F0123456789abcdef", "err <redacted>"},
		{"newline before Bearer redacted", "foo\nBearer mysecret123", "foo\nBearer <redacted>"},
		{"tab before a4sx secret redacted", "word\ta4sx_minv_0123456789abcdef", "word\t<redacted>"},
		// Rarer CSI (0x30..0x3F params) and OSC (BEL and ST) cutting a secret.
		{"CSI > param cut", "a4sx_minv_S\x1b[>4;2m0123456789abcdef", "<redacted>"},
		{"CSI colon subparam cut", "a4sx_minv_S\x1b[38:5:1m0123456789abcdef", "<redacted>"},
		{"CSI ? private cut", "a4sx_minv_S\x1b[?25l0123456789abcdef", "<redacted>"},
		{"OSC BEL cut", "a4sx_minv_S\x1b]0;title\x070123456789abcdef", "<redacted>"},
		{"OSC ST cut", "a4sx_minv_S\x1b]0;title\x1b\\0123456789abcdef", "<redacted>"},
		// Secrets INSIDE escape sequences (OSC 0/8, CSI </:/=/>/plain, truncated, percent-encoded).
		{"secret inside OSC 0 BEL", "\x1b]0;a4sx_minv_0123456789abcdef\x07", "\x1b]0;<redacted>\x07"},
		{"secret inside OSC 0 ST", "\x1b]0;a4sx_minv_0123456789abcdef\x1b\\", "\x1b]0;<redacted>\x1b\\"},
		{"secret inside OSC 8 link", "\x1b]8;;https://x/#a4sx_minv_0123456789abcdef\x07", "\x1b]8;;https://x/#<redacted>\x07"},
		{"secret after CSI <", "\x1b[<a4sx_minv_0123456789abcdef", "\x1b[<<redacted>"},
		{"secret after CSI :", "\x1b[:a4sx_minv_0123456789abcdef", "\x1b[:<redacted>"},
		{"secret after CSI =", "\x1b[=a4sx_minv_0123456789abcdef", "\x1b[=<redacted>"},
		{"secret after CSI >", "\x1b[>a4sx_minv_0123456789abcdef", "\x1b[><redacted>"},
		{"secret after plain ESC[", "\x1b[a4sx_minv_0123456789abcdef", "\x1b[<redacted>"},
		{"secret in truncated OSC at end", "\x1b]0;a4sx_minv_0123456789abcdef", "\x1b]0;<redacted>"},
		{"percent-encoded secret inside OSC 0", "%1B%5D0;a4sx%5Fminv%5F0123456789abcdef%07", "%1B%5D0;<redacted>%07"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScrubSecrets(tc.in); got != tc.want {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// All 12 a4sx_* / ge_* prefixes placed INSIDE escape sequences must be redacted.
	allPrefixes := []string{
		"a4sx_mpc_0123456789abcdef",
		"a4sx_mcc_0123456789abcdef",
		"a4sx_mcl_0123456789abcdef",
		"a4sx_minv_0123456789abcdef",
		"a4sx_mpt_0123456789abcdef",
		"a4sx_rt_0123456789abcdef",
		"ge_read_0123456789abcdef",
		"ge_emit_0123456789abcdef",
		"ge_admin_0123456789abcdef",
		"ge_tok_0123456789abcdef",
		"ge_reg_0123456789abcdef",
		"ge_sess_0123456789abcdef",
	}
	for _, tok := range allPrefixes {
		for _, wrap := range []struct {
			name, pre, suf string
		}{
			{"OSC0_BEL", "\x1b]0;", "\x07"},
			{"CSI_gt", "\x1b[>", ""},
		} {
			t.Run("inside_escape/"+wrap.name+"/"+tok[:8], func(t *testing.T) {
				in := wrap.pre + tok + wrap.suf
				want := wrap.pre + "<redacted>" + wrap.suf
				if got := ScrubSecrets(in); got != want {
					t.Fatalf("ScrubSecrets(%q) = %q, want %q", in, got, want)
				}
			})
		}
	}
}

func TestErrorTextCleaningsIndependent(t *testing.T) {
	const inv = "a4sx_minv_0123456789abcdef012345"

	// 1. RunJSON stderr cleaning tested on its own (JSONError only writes stdout, so removing RunJSON's ScrubSecrets leaks stderr).
	t.Run("RunJSON stderr scrubbed independently", func(t *testing.T) {
		var out, errb strings.Builder
		rc := RunJSON(Streams{Out: &out, Err: &errb}, func(_ Streams) (int, error) {
			return 0, &Refusal{Code: "bad", Message: "leaked " + inv}
		})
		if rc != 1 {
			t.Fatalf("rc=%d, want 1", rc)
		}
		if strings.Contains(errb.String(), inv) || !strings.Contains(errb.String(), "<redacted>") {
			t.Fatalf("RunJSON stderr not scrubbed: %q", errb.String())
		}
	})

	// 2. Direct JSONError stdout cleaning tested on its own (bypasses RunJSON completely).
	t.Run("JSONError stdout scrubbed independently", func(t *testing.T) {
		var out, errb strings.Builder
		rc := Streams{Out: &out, Err: &errb}.JSONError("bad", "leaked "+inv)
		if rc != 1 {
			t.Fatalf("rc=%d, want 1", rc)
		}
		if strings.Contains(out.String(), inv) || !strings.Contains(out.String(), "<redacted>") {
			t.Fatalf("JSONError stdout not scrubbed: %q", out.String())
		}
	})

	// 3. Finish (ExitError, Refusal, generic error) and NotInBuild each tested independently.
	t.Run("Finish and NotInBuild scrubbed independently", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"ExitError", Exit("a4sx: bad " + inv)},
			{"Refusal", &Refusal{Code: "bad", Message: "bad " + inv}},
			{"generic error", errors.New("bad " + inv)},
		} {
			var out, errb strings.Builder
			if rc := Finish(Streams{Out: &out, Err: &errb}, 0, tc.err); rc != 1 {
				t.Fatalf("%s rc=%d, want 1", tc.name, rc)
			}
			if strings.Contains(errb.String(), inv) || !strings.Contains(errb.String(), "<redacted>") {
				t.Fatalf("%s stderr not scrubbed: %q", tc.name, errb.String())
			}
		}
		var out, errb strings.Builder
		if rc := NotInBuild(Streams{Out: &out, Err: &errb}, inv); rc != 2 {
			t.Fatalf("NotInBuild rc=%d, want 2", rc)
		}
		if strings.Contains(errb.String(), inv) || !strings.Contains(errb.String(), "<redacted>") {
			t.Fatalf("NotInBuild stderr not scrubbed: %q", errb.String())
		}
	})

	// 4. Pre-Clean vs post-Clean double-scrubbing invariants tested independently:
	//    - ANSI CSI cut: Clean strips ESC leaving "[31m", so ONLY pre-Clean ScrubSecrets catches the tail.
	//    - NBSP (U+00A0, unicode.Zs): the same result with one pass and with two.
	t.Run("pre-Clean and post-Clean each catch unique inputs", func(t *testing.T) {
		ansiCut := "err a4sx_minv_S\x1b[31m0123456789abcdef end"
		onlyPostClean := ScrubSecrets(Clean(ansiCut, 300))
		if !strings.Contains(onlyPostClean, "0123456789abcdef") {
			t.Fatalf("expected post-Clean alone to miss ANSI-cut tail (test precondition): %q", onlyPostClean)
		}
		if got := ScrubSecrets(Clean(ScrubSecrets(ansiCut), 300)); got != "err <redacted> end" {
			t.Fatalf("double-scrub(ansiCut) = %q, want %q", got, "err <redacted> end")
		}

		nbspCut := "err a4sx_minv_\u00A00123456789abcdef end"
		onlyPreClean := Clean(ScrubSecrets(nbspCut), 300)
		if onlyPreClean != "err <redacted> end" {
			t.Fatalf("Clean(ScrubSecrets(nbspCut)) = %q", onlyPreClean)
		}
		if got := ScrubSecrets(Clean(ScrubSecrets(nbspCut), 300)); got != "err <redacted> end" {
			t.Fatalf("double-scrub(nbspCut) = %q, want %q", got, "err <redacted> end")
		}
	})
}

func TestScrubJSONFollowupSafeguards(t *testing.T) {
	// 1. "code" field: keep plain ^[a-z_]{1,64}$ identifiers, hide >64 chars, digits/uppercase/hyphens/numbers/ge tokens,
	//    and ensure plain lowercase values under "password" / "token" stay hidden.
	t.Run("code field rule", func(t *testing.T) {
		exact64 := strings.Repeat("a", 64)
		over64 := strings.Repeat("a", 65)
		kept := []string{"default_switched_own", "invite_not_found", "ok", exact64}
		for _, v := range kept {
			gotObj := ScrubJSON(Obj{{K: "code", V: v}}).(Obj)
			if gotObj[0].V != v {
				t.Fatalf("Obj code=%q was redacted to %v", v, gotObj[0].V)
			}
			gotMap := ScrubJSON(map[string]any{"code": v}).(map[string]any)
			if gotMap["code"] != v {
				t.Fatalf("map code=%q was redacted to %v", v, gotMap["code"])
			}
		}
		hidden := []any{"Abc123", "abc-def", "code1", "ABC", "987654", over64, "ge_sess_abcdefghijklmnop", 123456, json.Number("42")}
		for _, v := range hidden {
			gotObj := ScrubJSON(Obj{{K: "code", V: v}}).(Obj)
			if gotObj[0].V != "<redacted>" {
				t.Fatalf("Obj code=%#v = %#v, want <redacted>", v, gotObj[0].V)
			}
			gotMap := ScrubJSON(map[string]any{"code": v}).(map[string]any)
			if gotMap["code"] != "<redacted>" {
				t.Fatalf("map code=%#v = %#v, want <redacted>", v, gotMap["code"])
			}
		}
		// Plain lowercase values under "password" and "token" MUST stay hidden.
		for _, field := range []string{"password", "token"} {
			for _, v := range []string{"default_switched_own", "plainword"} {
				gotObj := ScrubJSON(Obj{{K: field, V: v}}).(Obj)
				if gotObj[0].V != "<redacted>" {
					t.Fatalf("Obj %s=%q = %#v, want <redacted>", field, v, gotObj[0].V)
				}
				gotMap := ScrubJSON(map[string]any{field: v}).(map[string]any)
				if gotMap[field] != "<redacted>" {
					t.Fatalf("map %s=%q = %#v, want <redacted>", field, v, gotMap[field])
				}
			}
		}
	})

	// 2. Dedicated Go map[string]any test (top-level AND nested under secret field name).
	t.Run("map[string]any top-level and nested under secret key", func(t *testing.T) {
		in := map[string]any{
			"%614sx_minv_1111111111111111": "v1",
			"<redacted>":                   "literal",
			"session": map[string]any{
				"a4sx_minv_2222222222222222": "s1",
				"a4sx_minv_3333333333333333": "s2",
				"plain":                      "secret-nested-val",
			},
		}
		got := ScrubJSON(in).(map[string]any)
		if got["<redacted>"] != "literal" || got["<redacted:2>"] != "v1" {
			t.Fatalf("literal <redacted> collision failed: %+v", got)
		}
		sess, ok := got["session"].(map[string]any)
		if !ok {
			t.Fatalf("expected nested map[string]any under session, got %T (%#v)", got["session"], got["session"])
		}
		if len(sess) != 3 || sess["<redacted>"] != "<redacted>" || sess["<redacted:2>"] != "<redacted>" || sess["plain"] != "<redacted>" {
			t.Fatalf("unexpected nested secret map: %+v", sess)
		}
	})

	// 3. Lists/slices ([]any and []string) under a secret field name hide every element.
	t.Run("slices under secret field name", func(t *testing.T) {
		in := Obj{
			{K: "token", V: []any{"sec1", 42, "", true, nil}},
			{K: "api_key", V: []string{"key1", "key2", ""}},
			{K: "notes", V: []string{"a4sx_minv_0123456789abcdef", "safe"}},
		}
		got := ScrubJSON(in).(Obj)
		tokSlice, ok := got[0].V.([]any)
		if !ok || len(tokSlice) != 5 || tokSlice[0] != "<redacted>" || tokSlice[1] != "<redacted>" ||
			tokSlice[2] != "" || tokSlice[3] != true || tokSlice[4] != nil {
			t.Fatalf("unexpected []any under secret key: %#v", got[0].V)
		}
		keySlice, ok := got[1].V.([]string)
		if !ok || len(keySlice) != 3 || keySlice[0] != "<redacted>" || keySlice[1] != "<redacted>" || keySlice[2] != "" {
			t.Fatalf("unexpected []string under secret key: %#v", got[1].V)
		}
		noteSlice, ok := got[2].V.([]string)
		if !ok || len(noteSlice) != 2 || noteSlice[0] != "<redacted>" || noteSlice[1] != "safe" {
			t.Fatalf("unexpected []string under non-secret key: %#v", got[2].V)
		}
	})

	// 4. Numbers (int, float64, json.Number) under a secret field name are hidden.
	t.Run("numbers under secret field name", func(t *testing.T) {
		in := map[string]any{
			"token":    123456,
			"secret":   3.14159,
			"password": json.Number("987654321"),
			"count":    42,
			"ratio":    1.5,
			"id":       json.Number("7"),
		}
		got := ScrubJSON(in).(map[string]any)
		for _, k := range []string{"token", "secret", "password"} {
			if got[k] != "<redacted>" {
				t.Fatalf("numeric secret field %q = %#v, want <redacted>", k, got[k])
			}
		}
		if got["count"] != 42 || got["ratio"] != 1.5 || got["id"] != json.Number("7") {
			t.Fatalf("non-secret numeric fields altered: %+v", got)
		}
	})

	// 5. Ordinary (non-redacted) duplicate keys in cli.Obj are NOT renamed to "a:2".
	t.Run("non-redacted duplicate Obj keys preserved", func(t *testing.T) {
		in := Obj{
			{K: "a", V: 1},
			{K: "a", V: 2},
			{K: "a4sx_minv_1111111111111111", V: "s1"},
			{K: "a4sx_minv_2222222222222222", V: "s2"},
		}
		got := ScrubJSON(in).(Obj)
		if len(got) != 4 {
			t.Fatalf("len=%d, want 4", len(got))
		}
		if got[0].K != "a" || got[1].K != "a" || got[0].V != 1 || got[1].V != 2 {
			t.Fatalf("non-redacted duplicate keys were renamed: %+v", got[:2])
		}
		if got[2].K != "<redacted>" || got[3].K != "<redacted:2>" {
			t.Fatalf("redacted duplicate keys not disambiguated: %+v", got[2:])
		}
	})

	// 6. O(1) collision counter: 16,000 colliding secret fields finish well under 1s.
	t.Run("16000 colliding secret fields under 1s", func(t *testing.T) {
		const n = 16000
		obj := make(Obj, n)
		m := make(map[string]any, n)
		for i := 0; i < n; i++ {
			k := fmt.Sprintf("a4sx_minv_%016d", i)
			obj[i] = pyjson.KV{K: k, V: "v"}
			m[k] = "v"
		}

		start := time.Now()
		gotObj := ScrubJSON(obj).(Obj)
		elapsedObj := time.Since(start)
		if len(gotObj) != n || gotObj[0].K != "<redacted>" || gotObj[n-1].K != fmt.Sprintf("<redacted:%d>", n) {
			t.Fatalf("unexpected Obj collision result: len=%d first=%q last=%q", len(gotObj), gotObj[0].K, gotObj[n-1].K)
		}
		if elapsedObj >= time.Second {
			t.Fatalf("ScrubJSON(Obj[%d]) took %v, want < 1s", n, elapsedObj)
		}

		start = time.Now()
		gotMap := ScrubJSON(m).(map[string]any)
		elapsedMap := time.Since(start)
		if len(gotMap) != n || gotMap["<redacted>"] != "v" || gotMap[fmt.Sprintf("<redacted:%d>", n)] != "v" {
			t.Fatalf("unexpected map collision result: len=%d", len(gotMap))
		}
		if elapsedMap >= time.Second {
			t.Fatalf("ScrubJSON(map[%d]) took %v, want < 1s", n, elapsedMap)
		}
	})
}

// Verify all 7 free-text secret patterns in ScrubSecrets while preserving
// ordinary identifiers, prose, and non-credential URLs.
func TestScrubSecretsFreeTextPatterns(t *testing.T) {
	pemFull := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAn1234567890abcdef\n-----END RSA PRIVATE KEY-----"
	pemOpenSSH := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"
	pemSingleLine := "key=-----BEGIN PRIVATE KEY----- MIIEvgIBADANBgkqhkig9w0B -----END PRIVATE KEY----- done"
	pemTruncated := "err -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPartialBody1234567890"
	pemHeaderOnly := "bad -----BEGIN PRIVATE KEY----- here"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

	cases := []struct {
		name string
		in   string
		want string
	}{
		// 1. GitHub tokens
		{"github ghp", "ghp_0123456789abcdefABCDEF0123456789", "<redacted>"},
		{"github gho", "tok gho_0123456789abcdef0123456789 end", "tok <redacted> end"},
		{"github ghu", "ghu_0123456789abcdef0123456789", "<redacted>"},
		{"github ghs", "ghs_0123456789abcdef0123456789", "<redacted>"},
		{"github ghr", "ghr_0123456789abcdef0123456789", "<redacted>"},
		{"github fine-grained pat", "pat github_pat_11ABCDEF0123456789_secretValue9876543210!", "pat <redacted>!"},
		// 2. AWS access key IDs
		{"aws AKIA", "key AKIAIOSFODNN7EXAMPLE failed", "key <redacted> failed"},
		{"aws ASIA", "temp ASIA1234567890ABCDEF!", "temp <redacted>!"},
		// 3. Stripe keys
		{"stripe sk_live", "sk_" + "live_0123456789abcdef01234567", "<redacted>"},
		{"stripe sk_test", "err sk_" + "test_0123456789abcdef01234567 ok", "err <redacted> ok"},
		{"stripe rk_live", "rk_" + "live_0123456789abcdef01234567", "<redacted>"},
		{"stripe rk_test", "rk_" + "test_0123456789abcdef01234567", "<redacted>"},
		// 4. Standalone JWTs (and Bearer JWT preserved)
		{"standalone jwt", "rejected " + jwt + " now", "rejected <redacted> now"},
		{"bearer jwt", "Authorization: Bearer " + jwt, "Authorization: Bearer <redacted>"},
		// 5. PEM private key blocks & fragments
		{"pem full rsa", "leak:\n" + pemFull + "\nafter", "leak:\n<redacted>\nafter"},
		{"pem full openssh", pemOpenSSH, "<redacted>"},
		{"pem single line", pemSingleLine, "key=<redacted> done"},
		{"pem truncated", pemTruncated, "err <redacted>"},
		{"pem header only", pemHeaderOnly, "bad <redacted> here"},
		// 6. Cookies (Cookie: / Set-Cookie:)
		{"cookie header", "Cookie: session=abc123; theme=dark", "Cookie: <redacted>"},
		{"set-cookie header", "Set-Cookie: sid=xyz987; HttpOnly; Path=/\nnext line", "Set-Cookie: <redacted>\nnext line"},
		// 7. user:password@host URLs (scheme & host stay readable)
		{"https user:pass@host", "fetch https://alice:s3cr3t@api.example.com/v1?x=1 failed", "fetch https://<redacted>@api.example.com/v1?x=1 failed"},
		{"postgres user:pass@host", "dsn postgres://admin:pass123@db.internal:5432/app", "dsn postgres://<redacted>@db.internal:5432/app"},
		{"plain url without creds untouched", "fetch https://api.example.com:8443/v1?x=1 failed", "fetch https://api.example.com:8443/v1?x=1 failed"},
		// Single-quoted secrets & poll_token / a4sx_sk_
		{"single-quoted token assign", "token='mysecret123' done", "token='<redacted>' done"},
		{"poll_token assign", "poll_token=PT-secret-123 failed", "poll_token=<redacted> failed"},
		{"a4sx_sk token", "bad a4sx_sk_secretkey777 here", "bad <redacted> here"},
		// Non-corruption preserved
		{"storage_read_only", "storage_read_only", "storage_read_only"},
		{"invalid token prose", "invalid token: it has expired", "invalid token: it has expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScrubSecrets(tc.in); got != tc.want {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Verify free-text provider tokens abutting letters, ANSI color codes,
// invisible characters, or percent-encoding are caught, while bare "session:" prose stays intact.
func TestScrubSecretsFreeTextNormalizedAndSessionProse(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	cases := []struct {
		name string
		in   string
		want string
	}{
		// Left-boundary-free GitHub & Stripe tokens abutting letters or cleaned ANSI escapes
		{"ghp after letter", "xghp_0123456789abcdefABCDEF0123456789", "x<redacted>"},
		{"github_pat after letter", "patgithub_pat_11ABCDEF0123456789_secretValue", "pat<redacted>"},
		{"sk_live after letter", "keysk_" + "live_0123456789abcdef01234567", "key<redacted>"},
		{"sk_test after cleaned ansi", "[31msk_" + "test_0123456789abcdef01234567", "[31m<redacted>"},
		{"rk_live after cleaned ansi", "[31mrk_" + "live_0123456789abcdef01234567", "[31m<redacted>"},
		{"rk_test after letter", "xrk_" + "test_0123456789abcdef01234567", "x<redacted>"},
		{"gho after letter", "xgho_0123456789abcdef0123456789", "x<redacted>"},
		{"ghu after letter", "xghu_0123456789abcdef0123456789", "x<redacted>"},
		{"ghs after letter", "xghs_0123456789abcdef0123456789", "x<redacted>"},
		{"ghr after letter", "xghr_0123456789abcdef0123456789", "x<redacted>"},
		// ANSI-colored, ANSI-split, invisible-char-split, and percent-encoded free-text tokens
		{"ghp after ansi color", "\x1b[31mghp_0123456789abcdefABCDEF0123456789\x1b[0m", "\x1b[31m<redacted>\x1b[0m"},
		{"ghp split by ansi", "ghp_\x1b[31m0123456789abcdefABCDEF0123456789", "<redacted>"},
		{"github_pat split by zwsp", "github_pat_\u200b11ABCDEF0123456789_secret", "<redacted>"},
		{"sk_live split by ansi", "sk_live_\x1b[31m0123456789abcdef01234567", "<redacted>"},
		{"ghp percent encoded", "ghp%5F0123456789abcdefABCDEF0123456789", "<redacted>"},
		{"aws after ansi color", "\x1b[31mAKIAIOSFODNN7EXAMPLE\x1b[0m", "\x1b[31m<redacted>\x1b[0m"},
		{"aws split by ansi", "AKIA\x1b[31mIOSFODNN7EXAMPLE", "<redacted>"},
		{"jwt after ansi color", "\x1b[31m" + jwt + "\x1b[0m", "\x1b[31m<redacted>\x1b[0m"},
		{"jwt split by zwsp", jwt[:10] + "\u200b" + jwt[10:], "<redacted>"},
		{"pem block split by ansi", "-----BEGIN\x1b[31m PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END PRIVATE KEY-----", "<redacted>"},
		// Bare "session:" prose preserved; credential-shaped session values redacted
		{"bare session cell name", "session: my-cell", "session: my-cell"},
		{"bare no session run login", "no session: run a4sx login", "no session: run a4sx login"},
		{"bare no session a4sx login", "no session: a4sx login", "no session: a4sx login"},
		{"bare session laptop name", "session: laptop-2", "session: laptop-2"},
		{"bare session long token", "session: 0123456789abcdef", "session: <redacted>"},
		{"bare session hex token", "session: deadbeef0123", "session: <redacted>"},
		{"bare session base64 token", "session: c2VjcmV0==", "session: <redacted>"},
		{"bare session mixed token", "session: Abc123Def456", "session: <redacted>"},
		{"bare session prefixed token", "session: sess_abc123", "session: <redacted>"},
		{"structured session json still redacted", `{"session": "my-secret"}`, `{"session": "<redacted>"}`},
		{"structured session assign still redacted", "session=my-secret done", "session=<redacted> done"},
		{"quoted session colon still redacted", "session: 'my-secret'", "session: '<redacted>'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScrubSecrets(tc.in); got != tc.want {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	// Verify ServerText (ScrubSecrets + Clean) catches ANSI-prefixed & ANSI-split tokens end-to-end.
	for _, tok := range []string{
		"ghp_0123456789abcdefABCDEF0123456789",
		"github_pat_11ABCDEF0123456789_secret",
		"sk_" + "live_0123456789abcdef01234567",
		"AKIAIOSFODNN7EXAMPLE",
		jwt,
	} {
		for _, in := range []string{
			"err \x1b[31m" + tok + "\x1b[0m",
			"err " + tok[:4] + "\x1b[31m" + tok[4:],
		} {
			got := ServerText(in, 300)
			if strings.Contains(got, tok[5:12]) {
				t.Fatalf("ServerText(%q) leaked secret: %q", in, got)
			}
		}
	}
}
