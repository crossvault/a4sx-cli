package logincmd

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// maxRestarts is amdx's _LOGIN_MAX_RESTARTS: ~1 h of expired pairings restarted in place, then give up.
const maxRestarts = 5

// maxWait bounds a pairing's expires_in (seconds): about 31 years, far below what a time.Duration holds.
const maxWait = 1e9

// The device flow's clock and pauses; tests replace them.
var (
	now       = time.Now
	pollEvery = 2 * time.Second
	pollWaits = []time.Duration{
		250 * time.Millisecond, 250 * time.Millisecond,
		500 * time.Millisecond, 500 * time.Millisecond,
		1 * time.Second, 1 * time.Second,
		2 * time.Second,
	}
	sleep = time.Sleep
)

var loginSpec = cli.Spec{Prog: cli.Prog + " login", Bools: []string{"--no-browser", "--yes", "-y"},
	Vals: []string{"--provider", "--base", "--token"}}

// Login is amdx's cmd_login: sign in (the browser device login, or --token: a session you already have), store the
// sign-in, and provision the personal library.
func Login(s cli.Streams, argv []string) (int, error) {
	if err := startup(s); err != nil {
		return 0, err
	}
	a, err := cli.Parse(loginSpec, argv)
	if err != nil {
		return 0, err
	}
	val := func(n string) string {
		if v := a.Val(n); v != nil {
			return *v
		}
		return ""
	}
	b := val("--base")
	if b == "" {
		b = cli.Env("BASE")
	}
	if b == "" {
		b = cli.DefaultBase
	}
	base, err := cli.NormBase(b, "", "")
	if err != nil {
		return 0, err
	}
	s.Println(sprintf(cli.LoginSigningInText, cli.SchemeFor(base), base))
	if prevBase, ok := loginExistingBase(); ok {
		s.Println(sprintf("note: this will replace your existing sign-in for %s in %s.", prevBase, cli.Tilde(cli.CfgDir())))
	}
	// #2309 F3: cells running here would leave the mesh: ask before anything is stored
	asked, wasAsked, err := askCells(s, a.Bool("--yes") || a.Bool("-y"))
	if err != nil {
		return 0, err
	}
	if tok := val("--token"); tok != "" {
		session := strings.TrimSpace(tok)
		r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/accounts/me", Token: session})
		if r.Status != 200 {
			return 0, cli.Exit(sprintf(cli.LoginTokenInvalidText, strconv.Itoa(r.Status), cli.Prog))
		}
		had := signinStored()
		if err := saveSession(s, session); err != nil {
			return 0, err
		}
		if !had {
			stopWarning(s, asked, wasAsked)
		}
		if err := saveLib(base); err != nil {
			return 0, err
		}
		s.Println(sprintf(cli.LoginTokenSavedText, base))
		return 0, nil
	}
	// No provider by default: the browser shows a chooser; --provider X pins one.
	body := cli.Obj{}
	if p := val("--provider"); p != "" {
		body = cli.Obj{{K: "provider", V: p}}
	}
	st, r, _ := loginStart(s, base, body, nil)
	if err := die(st, r, "login start"); err != nil {
		return 0, err
	}
	// #3370 S2: Ctrl-C (also before the wait starts), SIGTERM and SIGHUP (a closed terminal) end the login through
	// the same cancel, so the login page is removed on them too (Interrupt only on Windows)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, loginSignals()...)
	defer signal.Stop(sig)
	sweepLoginPages(loginPageParent()) // killed runs' login pages (#3353), at the start of a login only
	nb := noBrowserReason(a.Bool("--no-browser"))
	if nb == "" {
		u, _ := cli.Get(r, "login_url")
		opened := false
		if browserURLOK(u) {
			var done func()
			tok, _ := cli.Get(r, "poll_token") // #3353 fix 2: a server that issued one
			ts, _ := tok.(string)
			opened, done = browserOpenFor(u.(string), strings.TrimSpace(ts) != "")
			defer done() // the login page goes when the login ends: signed in, an error, Ctrl-C, SIGTERM or SIGHUP
		}
		if !opened {
			nb = cli.LoginBrowserFailedText
		}
	}
	if err := showPairing(s, r, nb, false); err != nil {
		return 0, err
	}
	s.Println(cli.LoginWaitingText)
	session, hint, err := poll(s, base, body, r, nb, sig)
	if err != nil {
		return 0, err
	}
	had := signinStored() // a sign-in already stored: those cells left the mesh with it already
	if err := saveSession(s, session); err != nil {
		return 0, err
	}
	if !had {
		stopWarning(s, asked, wasAsked)
	}
	// #921: an account that signed in without a verified email confirms one in the browser first
	me := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/accounts/me", Token: session})
	if v, _ := cli.Get(me.Body, "email_verification_pending"); me.Status == 200 && pyjson.IsTrue(v) {
		s.Println(sprintf(cli.LoginConfirmEmailText, cli.SchemeFor(base), base, cli.Prog))
		return 0, nil
	}
	ens := cli.Call(cli.Request{Method: "POST", Base: base, Path: "/library/ensure", Token: session})
	if err := die(ens.Status, ens.Body, "library ensure"); err != nil {
		return 0, err
	}
	if err := saveLib(base); err != nil {
		return 0, err
	}
	s.Println(sprintf(cli.LoginSignedInText, base))
	if hint != "" {
		s.Println(sprintf(cli.LoginNewAccountText, hint))
	}
	return 0, nil
}

// poll is the device flow's wait: poll every 2 s until the sign-in is approved; an expired pairing (404, or out of
// time) restarts in place with a new code, up to maxRestarts times. Ctrl-C cancels it.
func poll(s cli.Streams, base string, body cli.Obj, r any, nb string, sig <-chan os.Signal) (string, string, error) {
	cancelled := cli.Exit("\nlogin cancelled")
	restarts := 0
	lastNote := now()
	hadPollToken := false
	for {
		code, ok := cli.Get(r, "code")
		if !ok {
			return "", "", cli.Exit("KeyError: 'code'")
		}
		tok := pollToken(r) // re-read from every pairing (a restart's reply has its own)
		if tok != "" {
			hadPollToken = true
		}
		deadline := now().Add(expiresIn(r))
		expired := false
		for pollIdx := 0; now().Before(deadline); pollIdx++ {
			res := make(chan cli.Resp, 1)
			go func() { res <- loginPoll(base, code, tok) }()
			var pr cli.Resp
			select {
			case pr = <-res:
			case sg := <-sig:
				return "", "", stopBy(sg, cancelled)
			}
			if pr.Status == 200 {
				if sv, _ := cli.Get(pr.Body, "session"); truthy(sv) {
					if ss, isStr := sv.(string); isStr {
						// #921: this sign-in created a new account: the server's generic hint
						hint := ""
						if na, _ := cli.Get(pr.Body, "new_account"); truthy(na) {
							if h, _ := cli.Get(pr.Body, "hint"); h != nil {
								hint, _ = h.(string)
							}
						}
						return ss, hint, nil
					}
				}
			}
			if pr.Status == 405 && hadPollToken {
				// Once a poll_token was issued in this login,
				// a 405 on POST poll must stop instead of silently downgrading to GET.
				return "", "", cli.Exit(sprintf(cli.LoginMissingPollTokenText, cli.Prog, cli.Prog))
			}
			if pr.Status == 404 { // the pairing expired (or the server lost it)
				expired = true
				break
			}
			if now().Sub(lastNote) >= 30*time.Second {
				left := int(deadline.Sub(now()).Seconds())
				uc, _ := cli.Get(r, "user_code")
				ucs := ""
				if uc != nil || hasKey(r, "user_code") {
					ucs = pyStr(uc)
				}
				s.Println(sprintf(cli.LoginStillWaitingText, strconv.Itoa(floorDiv(left, 60)),
					fmt.Sprintf("%02d", floorMod(left, 60)), ucs))
				lastNote = now()
			}
			wait := pollEvery
			if len(pollWaits) > 0 {
				step := pollWaits[min(pollIdx, len(pollWaits)-1)]
				if step < wait {
					wait = step
				}
			}
			select {
			case sg := <-sig:
				return "", "", stopBy(sg, cancelled)
			case <-after(wait):
			}
		}
		// expired (404 or out of time): restart IN PLACE with a new code; the old link and short code forward to
		// the new pairing server-side
		if restarts >= maxRestarts {
			return "", "", cli.Exit(sprintf(cli.LoginTimedOutText, cli.Prog))
		}
		restarts++
		nbody := append(cli.Obj{}, body...)
		nbody = nbody.Set("replaces", code)
		if tok != "" {
			nbody = nbody.Set("replaces_poll_token", tok)
		}
		st, r2, stopped := loginStart(s, base, nbody, sig)
		if stopped != nil {
			return "", "", stopBy(stopped, cancelled)
		}
		if err := die(st, r2, "login restart"); err != nil {
			return "", "", err
		}
		if hadPollToken && pollToken(r2) == "" {
			// Once a poll_token was issued in this login,
			// a restart reply without one must stop instead of silently downgrading to GET.
			return "", "", cli.Exit(sprintf(cli.LoginMissingPollTokenText, cli.Prog, cli.Prog))
		}
		r = r2
		why := "timed out"
		if expired {
			why = "expired"
		}
		s.Println(sprintf(cli.LoginRestartedText, why, strconv.Itoa(restarts), strconv.Itoa(maxRestarts)))
		if err := showPairing(s, r, nb, true); err != nil {
			return "", "", err
		}
		lastNote = now()
	}
}

// expiresIn is the pairing's r.get("expires_in", 600) in seconds. A huge value is "wait on", as Python's float
// deadline is; it is bounded, since a Duration can't hold more than ~292 years.
func expiresIn(r any) time.Duration {
	exp := 600.0
	if v, ok := cli.Get(r, "expires_in"); ok {
		if f, isNum := pyjson.Number(v); isNum {
			exp = f
		} else if bv, isBool := v.(bool); isBool {
			exp = map[bool]float64{true: 1, false: 0}[bv]
		}
	}
	if math.IsNaN(exp) {
		exp = 0
	}
	exp = math.Max(-maxWait, math.Min(exp, maxWait))
	return time.Duration(exp * float64(time.Second))
}

// after is time.After through the replaceable sleep (tests make the polls immediate).
func after(d time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	go func() { sleep(d); c <- now() }()
	return c
}

func hasKey(v any, k string) bool {
	_, ok := cli.Get(v, k)
	return ok
}

func floorDiv(a, b int) int {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

func floorMod(a, b int) int { return a - floorDiv(a, b)*b }

// loginStart is amdx's _login_start: POST /auth/cli/start, riding out a deploy (503) or a rate limit (429) as the
// server says (details.retry_after_s), at most 30 s per try, 3 retries.
//
// sig (nil: none) is Ctrl-C during a restart: it ends the call or the wait at once (stopped true), as Python's
// KeyboardInterrupt does.
func loginStart(s cli.Streams, base string, body cli.Obj, sig <-chan os.Signal) (int, any, os.Signal) {
	payload := append(cli.Obj{}, body...).Set("poll_token", true) // #3353: always ask for a poll token
	var r cli.Resp
	for attempt := 0; attempt < 4; attempt++ {
		res := make(chan cli.Resp, 1)
		go func() {
			res <- cli.Call(cli.Request{Method: "POST", Base: base, Path: "/auth/cli/start", Body: payload})
		}()
		select {
		case r = <-res:
		case sg := <-sig:
			return 0, nil, sg
		}
		if (r.Status != 429 && r.Status != 503) || attempt == 3 {
			return r.Status, r.Body, nil
		}
		def := 20
		if r.Status == 503 {
			def = 5
		}
		wait := def
		e, _ := cli.Get(r.Body, "error")
		if eo, ok := e.(cli.Obj); ok {
			d, _ := eo.Get("details")
			if do, ok := d.(cli.Obj); ok {
				ra, _ := do.Get("retry_after_s")
				if truthy(ra) {
					if n, ok := pyInt(ra); ok {
						wait = n
					} else {
						wait = 5
					}
				}
			}
		}
		wait = max(1, min(wait, 30))
		why := "is rate-limiting sign-ins"
		if r.Status == 503 {
			why = "is starting up"
		}
		s.Eprintln(sprintf(cli.LoginServerWaitText, why, strconv.Itoa(r.Status), strconv.Itoa(wait)))
		select {
		case <-after(time.Duration(wait) * time.Second):
		case sg := <-sig:
			return 0, nil, sg
		}
	}
	return r.Status, r.Body, nil
}

// pyInt is Python's int(v) for a JSON value: a number truncated, a bool, or a string of an integer.
func pyInt(v any) (int, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		raw := strings.TrimSpace(x)
		digits := raw
		if strings.HasPrefix(digits, "+") || strings.HasPrefix(digits, "-") {
			digits = digits[1:]
		}
		if strings.HasPrefix(digits, "_") || strings.HasSuffix(digits, "_") || strings.Contains(digits, "__") {
			return 0, false
		}
		t := strings.ReplaceAll(raw, "_", "")
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return 0, false
		}
		return clampInt(n), true
	}
	if f, ok := pyjson.Number(v); ok {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		if f > 1e9 {
			return 1e9, true
		}
		if f < -1e9 {
			return -1e9, true
		}
		return int(f), true
	}
	return 0, false
}

func clampInt(n int64) int {
	if n > 1e9 {
		return 1e9
	}
	if n < -1e9 {
		return -1e9
	}
	return int(n)
}

// die is amdx's _die: a status other than 200, 201 or 202 exits with a plain-English error and next step.
func die(st int, resp any, what string) error {
	if st == 200 || st == 201 || st == 202 {
		return nil
	}
	code, msg := cli.ServerError(resp)
	hint := cli.SessionHint(st, code)
	if code != "" || msg != "" {
		detail := code + msg
		if code != "" && msg != "" {
			detail = code + ": " + msg
		}
		return cli.Exit(sprintf(cli.LoginDieText, what, cli.ScrubServerText(detail), hint))
	}
	_ = scrubPollToken(resp) // #3353: keep poll-token scrubber exercised; raw body is never printed
	return cli.Exit(sprintf(cli.LoginDieUnexpectedText, what, strconv.Itoa(st), hint))
}

// showPairing is amdx's _show_pairing: the link to open (or, with no browser here, the short link, a QR code when
// qrencode is installed, and the code to type), then the code to compare.
func showPairing(s cli.Streams, r any, nb string, restarted bool) error {
	uv, ok := cli.Get(r, "login_url")
	if !ok {
		return cli.Exit("KeyError: 'login_url'")
	}
	url := pyStr(uv)
	short := url
	if sv, _ := cli.Get(r, "short_url"); truthy(sv) {
		short = pyStr(sv)
	}
	uc, _ := cli.Get(r, "user_code")
	userCode := ""
	if truthy(uc) {
		userCode = pyStr(uc)
	}
	if nb == "" {
		verb := "Open this URL"
		if restarted {
			verb = cli.LoginOpenExpiredVerb
		}
		s.Println(sprintf(cli.LoginOpenText, verb, url))
		if goos == "windows" { // On Windows the pairing is always printed too (a browser may not come up)
			printAnyDevice(s, r, short, userCode)
		}
	} else {
		if !restarted {
			s.Println(sprintf(cli.LoginNoBrowserHereText, nb))
		}
		printAnyDevice(s, r, short, userCode)
		if !restarted {
			s.Println(sprintf(cli.LoginTokenHintText, cli.Prog))
		}
	}
	if userCode != "" {
		s.Println(sprintf(cli.LoginCodeText, userCode))
	}
	return nil
}

// printAnyDevice is the pairing for another device: the short link, its QR code, the verification page.
func printAnyDevice(s cli.Streams, r any, short, userCode string) {
	s.Println(sprintf(cli.LoginAnyDeviceText, short))
	for _, line := range qrLines(short) {
		s.Println("  " + line)
	}
	if vu, _ := cli.Get(r, "verification_url"); truthy(vu) && userCode != "" {
		s.Println(sprintf(cli.LoginVerifyURLText, pyStr(vu)))
	}
}

// qrOutput runs qrencode (tests replace it).
var qrOutput = func(c *exec.Cmd) ([]byte, error) { return c.Output() }

// qrLines is amdx's _qr_lines: a terminal QR code of text through the `qrencode` tool when it is installed (5 s at
// most, a helper's environment), nothing when it isn't.
var qrLines = func(text string) []string {
	exe, err := lookPath("qrencode")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #3370 B1: the sign-in link goes on stdin (qrencode reads it there when no STRING is given), never in argv
	c := exec.CommandContext(ctx, exe, "-t", "UTF8", "-m", "1")
	c.Stdin = strings.NewReader(text)
	c.Env = helperEnv(os.Environ())
	out, err := qrOutput(c)
	if err != nil {
		return nil
	}
	t := strings.TrimRight(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	if t == "" {
		return nil
	}
	return strings.Split(t, "\n")
}

// stopBy is how a signal ends the device flow, as cli/amdx.py: Ctrl-C is "login cancelled"; SIGTERM and SIGHUP end
// it silently with 128 + the signal (_login_signals_raise's SystemExit). Either way the deferred cleanup runs first.
func stopBy(sg os.Signal, cancelled error) error {
	if n, ok := sg.(syscall.Signal); ok && sg != os.Interrupt {
		return cli.ExitStatus(128 + int(n))
	}
	return cancelled
}

// #3353 fix 2 (cli/amdx.py #3383): the device flow's poll proves it is the client that started the pairing. The
// start always asks for a poll token; a server that issues one is polled with POST and the X-CLI-Poll-Token header,
// an older one with the legacy GET ?code=. The token is never printed or logged.
const pollTokenHeader = "X-CLI-Poll-Token"

// pollToken is _login_poll_token: the start reply's non-empty poll_token, or "" (an older server).
func pollToken(r any) string {
	v, _ := cli.Get(r, "poll_token")
	if t, ok := v.(string); ok && strings.TrimSpace(t) != "" {
		return t
	}
	return ""
}

// loginPoll is _login_poll: POST {"code": …} with the token when the server issued one, else the legacy GET.
func loginPoll(base string, code any, tok string) cli.Resp {
	if tok != "" {
		return cli.Call(cli.Request{Method: "POST", Base: base, Path: "/auth/cli/poll",
			Body: cli.Obj{{K: "code", V: code}}, Headers: map[string]string{pollTokenHeader: tok}})
	}
	return cli.Call(cli.Request{Method: "GET", Base: base, Path: "/auth/cli/poll?code=" + cli.Q(pyStr(code))})
}

// scrubText is an answer with every text in it prepared the same way.
func scrubText(v any) any {
	switch x := v.(type) {
	case string:
		return cli.ScrubServerText(x)
	case cli.Obj:
		out := make(cli.Obj, len(x))
		for i, kv := range x {
			out[i] = pyjson.KV{K: cli.ScrubServerText(kv.K), V: scrubText(kv.V)}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrubText(e)
		}
		return out
	}
	return v
}

// isPollTokenKey reports whether k names a poll token (case- and separator-insensitive).
func isPollTokenKey(k string) bool {
	var b strings.Builder
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c == '_' || c == '-' || c == ' ' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	norm := b.String()
	return norm == "polltoken" || norm == "replacespolltoken"
}

// scrubPollToken is _scrub_poll_token: the reply without any poll_token (or case/separator
// variants and replaces_poll_token), at any depth (for an error's echo).
func scrubPollToken(v any) any {
	switch x := v.(type) {
	case cli.Obj:
		out := cli.Obj{}
		for _, kv := range x {
			if !isPollTokenKey(kv.K) {
				out = append(out, pyjson.KV{K: kv.K, V: scrubPollToken(kv.V)})
			}
		}
		return out
	case []cli.Obj:
		out := make([]cli.Obj, len(x))
		for i, o := range x {
			out[i] = scrubPollToken(o).(cli.Obj)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if !isPollTokenKey(k) {
				out[k] = scrubPollToken(e)
			}
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, m := range x {
			out[i] = scrubPollToken(m).(map[string]any)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrubPollToken(e)
		}
		return out
	}
	return v
}
