package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

// Version is the a4sx version this binary reports in its User-Agent (a4sx/<version>), set at release with
// -ldflags "-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli.Version=…".
var Version = "0.0.0-go"

// Resp is one HTTP answer: the status (0: no answer) and the JSON body read keeping its order (an Obj, or nil when
// the body is empty or not JSON).
type Resp struct {
	Status  int
	Body    any
	Headers http.Header
}

// Request is one call of amdx's _http.
type Request struct {
	Method, Base, Path, Token string
	Body                      any               // JSON-encoded when not nil
	Headers                   map[string]string // extra headers
	Timeout                   time.Duration
}

// Transport is what Call sends through (tests replace it).
var Transport http.RoundTripper = &http.Transport{
	Proxy:                 ProxyFromEnvironmentOrSystem,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout:   30 * time.Second,
	ResponseHeaderTimeout: 0,
	ForceAttemptHTTP2:     true,
}

// HTTPMaxBodyBytes is the maximum response body size Call reads before failing with response_too_large.
var HTTPMaxBodyBytes int64 = 64 << 20

// HTTPResponseTooLargeText is returned when a server response exceeds HTTPMaxBodyBytes.
const HTTPResponseTooLargeText = "the server's answer was too large to read (over 64 MB)"

// HTTPNotServerText is returned when a 2xx response (other than 204/205) is empty or not valid JSON.
const HTTPNotServerText = "The answer didn't come from the a4sx server. If you're on a hotel or guest network, sign in to it in your browser first, then try again."

// HTTPDroppedMutatingText is appended when a mutating HTTP request loses its connection after connect/send.
const HTTPDroppedMutatingText = "The connection broke off. It may have worked: check before you try again."

func isMutatingMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// isPostConnectDrop reports whether err indicates a transport failure after the connection may have been sent
// (EOF, reset, read/response timeout) rather than a pre-connect error (DNS lookup, dial refused, dial timeout).
func isPostConnectDrop(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return true
	}
	var en syscall.Errno
	return errors.As(err, &en)
}

// Call is amdx's _http: one request to https://<base><path> (http for a loopback base), with "a4sx/<version>" as
// the User-Agent and the sign-in as a bearer token. A 3xx is never followed (#1781): it comes back as
// {"error": {"code": "redirect_refused", …}}. No answer at all is status 0 with {"error": {"code":
// "network_error", "message": "could not reach <base>: …"}}; an empty or non-JSON 2xx body (other than 204/205)
// returns status 0 with {"error": {"code": "server_error", "message": HTTPNotServerText}}.
func Call(r Request) Resp {
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader([]byte(pyjsonDumps(r.Body)))
	}
	u := SchemeFor(r.Base) + "://" + r.Base + r.Path
	req, err := http.NewRequest(r.Method, u, body)
	if err != nil {
		return Resp{Body: errBody("network_error", fmt.Sprintf(HTTPCouldNotReachText, r.Base, err))}
	}
	req.Host = r.Base
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", Prog+"/"+Version)
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	c := &http.Client{Transport: Transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		msg := fmt.Sprintf(HTTPCouldNotReachText, r.Base, netReason(err))
		if isMutatingMethod(r.Method) && isPostConnectDrop(err) {
			msg += " " + HTTPDroppedMutatingText
		}
		return Resp{Body: errBody("network_error", msg)}
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, HTTPMaxBodyBytes+1))
	if err != nil { // a reset or timeout mid-body: _http's network_error, never a 200 with no body
		msg := fmt.Sprintf(HTTPCouldNotReachText, r.Base, netReason(err))
		if isMutatingMethod(r.Method) {
			msg += " " + HTTPDroppedMutatingText
		}
		return Resp{Body: errBody("network_error", msg)}
	}
	if int64(len(payload)) > HTTPMaxBodyBytes {
		return Resp{Status: 0, Headers: res.Header, Body: errBody("response_too_large", HTTPResponseTooLargeText)}
	}
	out := Resp{Status: res.StatusCode, Headers: res.Header}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		out.Body = errBody("redirect_refused", Format(HTTPTextRedirect, "host", r.Base,
			"st", fmt.Sprint(res.StatusCode), "where", redirectWhere(res.Header.Get("Location")), "prog", Prog))
		return out
	}
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusResetContent {
		out.Body = Obj{}
		return out
	}
	is2xx := res.StatusCode >= 200 && res.StatusCode < 300
	if len(bytes.TrimSpace(payload)) == 0 {
		if is2xx {
			return Resp{Status: 0, Headers: res.Header, Body: errBody("server_error", HTTPNotServerText)}
		}
		out.Body = Obj{}
		return out
	}
	v, err := LoadsOrdered(payload)
	if err != nil {
		if is2xx {
			return Resp{Status: 0, Headers: res.Header, Body: errBody("server_error", HTTPNotServerText)}
		}
		out.Body = Obj{}
		return out
	}
	if is2xx {
		if _, ok := v.(Obj); !ok {
			return Resp{Status: 0, Headers: res.Header, Body: errBody("server_error", HTTPNotServerText)}
		}
	}
	out.Body = v
	return out
}

func pyjsonDumps(v any) string { return DumpsPy(v, -1) }

func errBody(code, msg string) Obj {
	return Obj{{K: "error", V: Obj{{K: "code", V: code}, {K: "message", V: msg}}}}
}

// netReason is the text Python's urllib puts after "could not reach <host>: " (an URLError's
// "<urlopen error [Errno 111] Connection refused>", "[WinError 10061] …" on Windows, "timed out").
// urlopenErr is how urllib's URLError prints its reason.
func urlopenErr(reason string) string { return "<urlopen error " + reason + ">" }

func netReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return urlopenErr("timed out")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return urlopenErr("timed out")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return urlopenErr("timed out")
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "<urlopen error " + dnsReason(dnsErr) + ">"
	}
	// urllib wraps only what fails while the request is sent (the connect) in URLError; a failure reading the answer
	// (http.client's RemoteDisconnected, a reset) comes through as it is
	var oe *net.OpError
	dial := errors.As(err, &oe) && oe.Op == "dial"
	var en syscall.Errno
	if errors.As(err, &en) {
		if dial {
			return "<urlopen error " + errnoReason(en) + ">"
		}
		return errnoReason(en)
	}
	if !dial && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return HTTPRemoteClosedText
	}
	if ue != nil {
		err = ue.Err
	}
	return "<urlopen error " + err.Error() + ">"
}

var redirectSafeRE = regexp.MustCompile(`[^A-Za-z0-9.:/\[\]_ -]`)

func redirectWhere(loc string) string {
	u, err := url.Parse(loc)
	if err != nil {
		return RedirectAnotherText
	}
	where := RedirectSameServerText
	if u.Scheme != "" && u.Host != "" {
		where = u.Scheme + "://" + u.Host
	}
	where = redirectSafeRE.ReplaceAllString(where, "?")
	if len(where) > 120 {
		where = where[:120]
	}
	return where
}

// ServerError is amdx's _server_error: (code, message) from an error body (the §5.7 envelope, or a legacy flat
// {"error": "<code>", "reason": …}).
func ServerError(resp any) (string, string) {
	e, ok := Get(resp, "error")
	if !ok {
		return "", ""
	}
	if o, ok := e.(Obj); ok {
		c, _ := o.Get("code")
		m, _ := o.Get("message")
		return pyStr(c), pyStr(m)
	}
	if s, ok := e.(string); ok {
		r, _ := Get(resp, "reason")
		return s, pyStr(r)
	}
	return "", ""
}

// pyStr is str(x or ""): "" for nil, false, 0 and "", else the value as Python prints it.
func pyStr(x any) string {
	switch v := x.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "True"
		}
		return ""
	default:
		s := DumpsPy(v, -1)
		if s == "0" || s == "0.0" || s == "[]" || s == "{}" {
			return ""
		}
		return s
	}
}

// SessionEndedCodes is amdx's _SESSION_ENDED_CODES.
var SessionEndedCodes = map[string]bool{"auth_invalid": true, "auth_missing": true, "not_logged_in": true}

// SessionHint is amdx's _session_hint: the re-login hint for a 401, else "".
func SessionHint(st int, code string) string {
	if st == 401 && (SessionEndedCodes[code] || code == "") {
		return fmt.Sprintf(SessionHintText, Prog, Prog, EnvPrefix)
	}
	return ""
}

// SecretRE is amdx's _MESH_ERR_SECRET_RE: a4sx's one-time codes and claim secrets, and library, emit or session
// tokens, in a server's error text.
var SecretRE = redact.RE

// scrubSecretRE matches a4sx_* prefixes with at least 1 token character (preserving bare
// documentation placeholders like "a4sx_minv_…") and ge_* prefixes with at least 16 token
// characters (preserving ordinary words like "merge_read_ok", "storage_read_only", and
// "large_admin_group") with NO left boundary so prefixes after any character (including _,
// digits, letters, ANSI ESC[31m, \n, \t, %5F, %3D) are always caught.
var scrubSecretRE = regexp.MustCompile(`a4sx_m(?:pc|cc|cl|inv|pt)_[A-Za-z0-9_-]+|a4sx_(?:rt|sk)_[A-Za-z0-9_-]+` +
	`|ge_(?:read|emit|admin|tok|reg|sess)_[A-Za-z0-9_-]{16,}`)

// scrubEndRE is the same for the end of a text; "merge_read_ok" stays as it is.
var scrubEndRE = regexp.MustCompile(`(^|[^A-Za-z0-9_])ge_(?:read|emit|admin|tok|reg|sess)_[A-Za-z0-9_-]+([\s"'.…)\]}]*)$`)

const secretFieldNames = `(?:access_token|refresh_token|id_token|session_token|auth_token|poll_token|replaces_poll_token|api_key|apikey|cell_key|client_secret|session_id|session|password|passwd|authorization|secret|token)`

var (
	// Free-text secret patterns: GitHub, AWS, Stripe, JWT, PEM, Cookie, user:pass@host.
	// GitHub and Stripe prefixes omit a left word boundary so tokens abutting letters or ANSI escape text are still caught.
	scrubGitHubRE    = regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})`)
	scrubAWSKeyRE    = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	scrubStripeKeyRE = regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`)
	scrubJWTRE       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`)
	scrubPEMBlockRE  = regexp.MustCompile(`-----BEGIN[\x20\t]+(?:[A-Z0-9]+[\x20\t]+)*PRIVATE[\x20\t]+KEY-----[\s\S]*?-----END[\x20\t]+(?:[A-Z0-9]+[\x20\t]+)*PRIVATE[\x20\t]+KEY-----`)
	scrubPEMHeaderRE = regexp.MustCompile(`-----BEGIN[\x20\t]+(?:[A-Z0-9]+[\x20\t]+)*PRIVATE[\x20\t]+KEY-----(?:[\r\n\x20\t]+[A-Za-z0-9+/=]{16,})*`)
	scrubCookieHdrRE = regexp.MustCompile(`(?im)\b((?:Set-)?Cookie[\x20\t]*:[\x20\t]*)([^\r\n]+)`)
	scrubURLCredsRE  = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@?#]+):([^/\s@?#]+)(@[^\s'"<>]+)`)
)

var (
	scrubBearerRE       = regexp.MustCompile(`(?i)\b(Bearer[\t\p{Zs}]+)(['"]?)([^\s'",;}\]\\]+)(['"]?)`)
	scrubBasicAuthRE    = regexp.MustCompile(`(?i)\b(Authorization[\x20\t]*:[\x20\t]*Basic[\x20\t]+)(['"]?)([^\s'",;}\]\\]+)(['"]?)`)
	scrubBasicBareRE    = regexp.MustCompile(`\b(Basic[\x20\t]+)(['"]?)([^\s'",;}\]\\]+)(['"]?)`)
	scrubDigestParamsRE = regexp.MustCompile(`(?i)\b((?:Authorization[\x20\t]*:[\x20\t]*)?Digest[\x20\t]+)((?:[A-Za-z0-9_-]+[\x20\t]*=[\x20\t]*(?:"[^"\\]*"|'[^'\\]*'|[^\s,;}\]\\]+)(?:[\x20\t]*,[\x20\t]*|$))+)`)
	scrubDigestAuthRE   = regexp.MustCompile(`(?i)\b(Authorization[\x20\t]*:[\x20\t]*Digest[\x20\t]+)(['"]?)([^\s'",;}\]\\]+)(['"]?)`)
	scrubDigestBareRE   = regexp.MustCompile(`\b(Digest[\x20\t]+)(['"]?)([^\s'",;}\]\\]+)(['"]?)`)
	scrubEscapedJSONRE  = regexp.MustCompile(`(?i)(\\"` + secretFieldNames + `\\"[\x20\t]*:[\x20\t]*\\")([^"\\]+)(\\")`)
	scrubDoubleJSONRE   = regexp.MustCompile(`(?i)("` + secretFieldNames + `"[\x20\t]*:[\x20\t]*")([^"\\]+)(")`)
	scrubSingleJSONRE   = regexp.MustCompile(`(?i)('` + secretFieldNames + `'[\x20\t]*:[\x20\t]*')([^'\\]+)(')`)
	scrubAssignRE       = regexp.MustCompile(`(?i)\b(` + secretFieldNames + `[\x20\t]*(?:=|%3[dD])[\x20\t]*)(['"]?)([^\s'",;&}\]\\]+)(['"]?)`)
	scrubColonQuotedRE  = regexp.MustCompile(`(?i)\b(` + secretFieldNames + `[\x20\t]*:[\x20\t]*)(['"])([^'"\\\r\n]+)(['"])`)
	scrubColonBareRE    = regexp.MustCompile(`(?i)\b(` + secretFieldNames + `[\x20\t]*:[\x20\t]*)([^\s'",;}\]\\]+)`)
	plainWordPrefixRE   = regexp.MustCompile(`^[\x20\t]+[a-z]{2,}\b`)
	proseStatusWords    = map[string]bool{
		"expired": true, "invalid": true, "missing": true, "revoked": true, "required": true,
		"empty": true, "denied": true, "rejected": true, "failed": true, "unknown": true,
		"none": true, "null": true, "true": true, "false": true, "ok": true,
	}
)

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}

// decodePercentWithSpans decodes valid %XX sequences in src while mapping each decoded byte
// back to its [start, end) byte span in the original input (through prevSpans when chaining passes).
func decodePercentWithSpans(src []byte, prevSpans [][2]int) ([]byte, [][2]int, bool) {
	out := make([]byte, 0, len(src))
	spans := make([][2]int, 0, len(src))
	changed := false
	for i := 0; i < len(src); {
		if src[i] == '%' && i+2 < len(src) {
			hi, ok1 := hexVal(src[i+1])
			lo, ok2 := hexVal(src[i+2])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				if prevSpans != nil {
					spans = append(spans, [2]int{prevSpans[i][0], prevSpans[i+2][1]})
				} else {
					spans = append(spans, [2]int{i, i + 3})
				}
				i += 3
				changed = true
				continue
			}
		}
		out = append(out, src[i])
		if prevSpans != nil {
			spans = append(spans, prevSpans[i])
		} else {
			spans = append(spans, [2]int{i, i + 1})
		}
		i++
	}
	return out, spans, changed
}

// ansiCSILen returns the byte length of an ANSI CSI sequence (\x1b\[[0-9:;<=>?]*[ -/]*[@-~])
// starting at src[i], or 0 if none starts there.
func ansiCSILen(src []byte, i int) int {
	if i+2 >= len(src) || src[i] != 0x1b || src[i+1] != '[' {
		return 0
	}
	j := i + 2
	for j < len(src) && src[j] >= 0x30 && src[j] <= 0x3f {
		j++
	}
	for j < len(src) && src[j] >= 0x20 && src[j] <= 0x2f {
		j++
	}
	if j < len(src) && src[j] >= '@' && src[j] <= '~' {
		return j - i + 1
	}
	return 0
}

// ansiOSCLen returns the byte length of an ANSI OSC sequence (\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))
// starting at src[i], or 0 if none starts there.
func ansiOSCLen(src []byte, i int) int {
	if i+2 >= len(src) || src[i] != 0x1b || src[i+1] != ']' {
		return 0
	}
	j := i + 2
	for j < len(src) && src[j] != 0x07 && src[j] != 0x1b {
		j++
	}
	if j < len(src) && src[j] == 0x07 {
		return j - i + 1
	}
	if j+1 < len(src) && src[j] == 0x1b && src[j+1] == '\\' {
		return j - i + 2
	}
	return 0
}

func ansiEscapeLen(src []byte, i int) int {
	if n := ansiCSILen(src, i); n > 0 {
		return n
	}
	return ansiOSCLen(src, i)
}

// isControlOrInvisibleRune reports whether r is a control or invisible format character
// that could split or abut a token (Cc, Cf, hiddenExtra, CGJ, or variation selectors).
func isControlOrInvisibleRune(r rune) bool {
	if r == ' ' {
		return false
	}
	if hiddenExtra[r] || r == 0x034f || (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) {
		return true
	}
	return unicode.In(r, unicode.Cf, unicode.Cc) || !pyPrintable(r) // the same characters as Clean
}

// normalizeInvisibleWithSpans removes control/invisible runes (and, when stripANSI is true,
// strips whole ANSI CSI/OSC sequences as single units) while mapping every emitted byte back
// to its original [start, end) span.
func normalizeInvisibleWithSpans(src []byte, prevSpans [][2]int, stripANSI bool) ([]byte, [][2]int) {
	out := make([]byte, 0, len(src))
	spans := make([][2]int, 0, len(src))
	for i := 0; i < len(src); {
		if stripANSI {
			if n := ansiEscapeLen(src, i); n > 0 {
				i += n
				continue
			}
		}
		r, sz := utf8.DecodeRune(src[i:])
		if sz == 1 && r == utf8.RuneError {
			out = append(out, src[i])
			if prevSpans != nil {
				spans = append(spans, prevSpans[i])
			} else {
				spans = append(spans, [2]int{i, i + 1})
			}
			i++
			continue
		}
		if isControlOrInvisibleRune(r) {
			i += sz
			continue
		}
		for k := 0; k < sz; k++ {
			out = append(out, src[i+k])
			if prevSpans != nil {
				spans = append(spans, prevSpans[i+k])
			} else {
				spans = append(spans, [2]int{i + k, i + k + 1})
			}
		}
		i += sz
	}
	return out, spans
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func findTokenMatches(work []byte) [][]int {
	var matches [][]int
	if bytes.IndexByte(work, '_') >= 0 {
		matches = append(matches, scrubSecretRE.FindAllIndex(work, -1)...)
		matches = append(matches, scrubGitHubRE.FindAllIndex(work, -1)...)
		matches = append(matches, scrubStripeKeyRE.FindAllIndex(work, -1)...)
	}
	if bytes.Contains(work, []byte("AKIA")) || bytes.Contains(work, []byte("ASIA")) {
		matches = append(matches, scrubAWSKeyRE.FindAllIndex(work, -1)...)
	}
	if bytes.Contains(work, []byte("eyJ")) {
		matches = append(matches, scrubJWTRE.FindAllIndex(work, -1)...)
	}
	if bytes.Contains(work, []byte("PRIVATE")) {
		matches = append(matches, scrubPEMBlockRE.FindAllIndex(work, -1)...)
	}
	if len(matches) <= 1 {
		return matches
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i][0] != matches[j][0] {
			return matches[i][0] < matches[j][0]
		}
		return matches[i][1] > matches[j][1]
	})
	merged := matches[:0]
	for _, m := range matches {
		if len(merged) == 0 || m[0] > merged[len(merged)-1][1] {
			merged = append(merged, []int{m[0], m[1]})
		} else if m[1] > merged[len(merged)-1][1] {
			merged[len(merged)-1][1] = m[1]
		}
	}
	return merged
}

func scrubTokenPass(s string, decodePercent, stripANSI bool) string {
	if !decodePercent && isPrintableASCII(s) {
		if strings.IndexByte(s, '_') >= 0 {
			s = scrubSecretRE.ReplaceAllString(s, "<redacted>")
			s = scrubGitHubRE.ReplaceAllString(s, "<redacted>")
			s = scrubStripeKeyRE.ReplaceAllString(s, "<redacted>")
		}
		if strings.Contains(s, "AKIA") || strings.Contains(s, "ASIA") {
			s = scrubAWSKeyRE.ReplaceAllString(s, "<redacted>")
		}
		if strings.Contains(s, "eyJ") {
			s = scrubJWTRE.ReplaceAllString(s, "<redacted>")
		}
		return s
	}
	raw := []byte(s)
	var work []byte
	var spans [][2]int
	if decodePercent {
		dec, sp, changed := decodePercentWithSpans(raw, nil)
		if !changed {
			return s
		}
		if bytes.IndexByte(dec, '%') >= 0 {
			if dec2, sp2, changed2 := decodePercentWithSpans(dec, sp); changed2 {
				dec, sp = dec2, sp2
			}
		}
		work, spans = normalizeInvisibleWithSpans(dec, sp, stripANSI)
	} else {
		work, spans = normalizeInvisibleWithSpans(raw, nil, stripANSI)
	}
	matches := findTokenMatches(work)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	pos := 0
	replaced := false
	for _, m := range matches {
		lo, hi := m[0], m[1]
		origStart := spans[lo][0]
		origEnd := spans[hi-1][1]
		if origStart < pos {
			continue
		}
		b.WriteString(s[pos:origStart])
		b.WriteString("<redacted>")
		pos = origEnd
		replaced = true
	}
	if !replaced {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

func isLowerASCIIWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// looksLikeBareAuthToken gates bare Basic/Digest (without Authorization:); very short
// all-lowercase credentials (e.g. "v:p" -> "djpw") are an accepted trade-off to avoid redacting prose.
func looksLikeBareAuthToken(val string) bool {
	if len(val) >= 16 {
		return true
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '=' {
			return true
		}
	}
	return false
}

// looksLikeSessionSecret gates bare "session: <val>" redaction so ordinary words and cell names
// (e.g. "session: my-cell", "no session: run a4sx login", "session: laptop-2") stay readable,
// while credential-shaped values (>= 16 chars, token prefixes, base64 with padding, >= 12-char hex,
// or >= 12-char mixed-case+digit tokens) are redacted.
func looksLikeSessionSecret(val string) bool {
	if len(val) >= 16 {
		return true
	}
	lower := strings.ToLower(val)
	for _, pfx := range []string{"a4sx_", "ge_", "sess_", "tok_", "sid_", "sk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "eyj"} {
		if strings.HasPrefix(lower, pfx) && len(val) > len(pfx) {
			return true
		}
	}
	if len(val) >= 8 && strings.HasSuffix(val, "=") {
		isB64 := true
		for i := 0; i < len(val); i++ {
			c := val[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
				isB64 = false
				break
			}
		}
		if isB64 {
			return true
		}
	}
	if len(val) >= 12 {
		allHex := true
		hasDigit, hasUpper, hasLower, hasHexAlpha := false, false, false, false
		for i := 0; i < len(val); i++ {
			c := val[i]
			switch {
			case c >= '0' && c <= '9':
				hasDigit = true
			case c >= 'a' && c <= 'f':
				hasLower = true
				hasHexAlpha = true
			case c >= 'A' && c <= 'F':
				hasUpper = true
				hasHexAlpha = true
			case c >= 'a' && c <= 'z':
				hasLower = true
				allHex = false
			case c >= 'A' && c <= 'Z':
				hasUpper = true
				allHex = false
			default:
				allHex = false
			}
		}
		if allHex && hasDigit && hasHexAlpha {
			return true
		}
		if hasDigit && hasUpper && hasLower {
			return true
		}
	}
	return false
}

func scrubStructuredFields(s string) string {
	if !strings.ContainsAny(s, " \t:=%") && !strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Zs, r) }) {
		return s
	}
	redactAuth3 := func(re *regexp.Regexp, filter func(string) bool) {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			sub := re.FindStringSubmatch(m)
			if len(sub) != 5 || sub[3] == "<redacted>" {
				return m
			}
			if filter != nil && !filter(sub[3]) {
				return m
			}
			return sub[1] + sub[2] + "<redacted>" + sub[4]
		})
	}
	redactAuth3(scrubBearerRE, nil)
	redactAuth3(scrubBasicAuthRE, nil)
	redactAuth3(scrubBasicBareRE, looksLikeBareAuthToken)
	s = scrubDigestParamsRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubDigestParamsRE.FindStringSubmatch(m)
		if len(sub) != 3 || sub[2] == "<redacted>" {
			return m
		}
		return sub[1] + "<redacted>"
	})
	redactAuth3(scrubDigestAuthRE, nil)
	redactAuth3(scrubDigestBareRE, looksLikeBareAuthToken)
	s = scrubEscapedJSONRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubEscapedJSONRE.FindStringSubmatch(m)
		if len(sub) != 4 || sub[2] == "<redacted>" {
			return m
		}
		return sub[1] + "<redacted>" + sub[3]
	})
	s = scrubDoubleJSONRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubDoubleJSONRE.FindStringSubmatch(m)
		if len(sub) != 4 || sub[2] == "<redacted>" {
			return m
		}
		return sub[1] + "<redacted>" + sub[3]
	})
	s = scrubSingleJSONRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubSingleJSONRE.FindStringSubmatch(m)
		if len(sub) != 4 || sub[2] == "<redacted>" {
			return m
		}
		return sub[1] + "<redacted>" + sub[3]
	})
	s = scrubAssignRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubAssignRE.FindStringSubmatch(m)
		if len(sub) != 5 || sub[3] == "<redacted>" {
			return m
		}
		return sub[1] + sub[2] + "<redacted>" + sub[4]
	})
	s = scrubColonQuotedRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := scrubColonQuotedRE.FindStringSubmatch(m)
		if len(sub) != 5 || sub[3] == "<redacted>" {
			return m
		}
		return sub[1] + sub[2] + "<redacted>" + sub[4]
	})
	idxs := scrubColonBareRE.FindAllStringSubmatchIndex(s, -1)
	if len(idxs) > 0 {
		var b strings.Builder
		pos := 0
		changed := false
		for _, m := range idxs {
			key := strings.TrimRight(s[m[2]:m[3]], " \t:")
			valStart, valEnd := m[4], m[5]
			val := s[valStart:valEnd]
			if val == "<redacted>" || strings.EqualFold(val, "Bearer") ||
				strings.EqualFold(val, "Basic") || strings.EqualFold(val, "Digest") {
				continue
			}
			// Bare "session: <val>" appears in normal CLI/status prose (e.g. "session: my-cell",
			// "no session: run a4sx login"); require a credential-shaped value before redacting.
			if strings.EqualFold(key, "session") && !looksLikeSessionSecret(val) {
				continue
			}
			// Keep readable English prose like "invalid token: it has expired" or "token: expired".
			if isLowerASCIIWord(val) && len(val) < 16 {
				if proseStatusWords[val] || plainWordPrefixRE.MatchString(s[valEnd:]) {
					continue
				}
			}
			b.WriteString(s[pos:valStart])
			b.WriteString("<redacted>")
			pos = valEnd
			changed = true
		}
		if changed {
			b.WriteString(s[pos:])
			s = b.String()
		}
	}
	return s
}

// ScrubServerText is a server's text, prepared for display: ScrubSecrets, then redact.Text. An ordinary word such as
// "merge_read_ok" may be shown as <redacted> too.
func ScrubServerText(s string) string {
	return redact.Text(ScrubSecrets(s))
}

// ServerText is a server's text for a person, at most n characters of it.
func ServerText(s string, n int) string { return redact.Text(Clean(ScrubServerText(s), n)) }

// scrubFreeTextPre redacts multi-line PEM blocks/headers, HTTP Cookie/Set-Cookie values, and
// user:password@host URLs before structured field redaction, using cheap substring guards to
// preserve fast-path performance on bulk JSON scrubbing.
func scrubFreeTextPre(s string) string {
	if strings.Contains(s, "PRIVATE") {
		s = scrubPEMBlockRE.ReplaceAllString(s, "<redacted>")
		s = scrubPEMHeaderRE.ReplaceAllString(s, "<redacted>")
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		s = scrubURLCredsRE.ReplaceAllString(s, "${1}<redacted>${4}")
	}
	if strings.Contains(s, ":") && (strings.Contains(s, "ookie") || strings.Contains(s, "OOKIE")) {
		s = scrubCookieHdrRE.ReplaceAllStringFunc(s, func(m string) string {
			sub := scrubCookieHdrRE.FindStringSubmatch(m)
			if len(sub) != 3 || strings.TrimSpace(sub[2]) == "<redacted>" {
				return m
			}
			return sub[1] + "<redacted>"
		})
	}
	return s
}

// ScrubSecrets is the shared redactor for a4sx/ge tokens (raw, single/double percent-encoded,
// and ANSI CSI/OSC or control/invisible-char-split/adjacent), free-text credentials (GitHub,
// AWS, Stripe, JWT, PEM private key blocks/fragments, Cookie/Set-Cookie headers, user:pass@host
// URLs), and structured secret fields (Bearer, Basic, Digest, JSON/escaped-JSON, key=value/%3D,
// key: value, single-quoted secrets), while preserving bare placeholders like "a4sx_minv_…",
// ordinary words like "merge_read_ok"/"storage_read_only", ordinary phrases like "Basic plan",
// and readable error prose like "invalid token: it has expired" or "session: my-cell".
func ScrubSecrets(s string) string {
	// Pass 1 (stripANSI=true) strips whole CSI/OSC sequences so tokens split by escapes are caught;
	// pass 2 (stripANSI=false) drops only control/invisible runes so tokens inside escape sequences are caught.
	if strings.ContainsRune(s, '%') {
		s = scrubTokenPass(s, true, true)
		s = scrubTokenPass(s, true, false)
	}
	s = scrubTokenPass(s, false, true)
	if strings.IndexByte(s, 0x1b) >= 0 {
		s = scrubTokenPass(s, false, false)
	}
	s = scrubFreeTextPre(s)
	s = scrubStructuredFields(s)
	return scrubEndRE.ReplaceAllString(s, "${1}<redacted>${2}")
}

// Q is amdx's _mesh_q: urllib.parse.quote(s, safe="").
func Q(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("_.-~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
