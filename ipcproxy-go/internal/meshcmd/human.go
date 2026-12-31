package meshcmd

import (
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/logincmd"
)

// meshExitNeedsBrowser is amdx's MESH_EXIT_NEEDS_BROWSER: the action waits for the person in the browser;
// nothing has changed yet.
const meshExitNeedsBrowser = 3

// meshConfirmPathRE is amdx's MESH_CONFIRM_PATH_RE (fullmatch): only /meshes/confirm/cfi_<token>.
var meshConfirmPathRE = regexp.MustCompile(`^/meshes/confirm/(cfi_[A-Za-z0-9]{1,64})$`)

// Polling knobs for waitIntent; tests override them.
var (
	waitPollInterval = 3 * time.Second
	waitPollWaits    = []time.Duration{250 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, 500 * time.Millisecond, 1 * time.Second, 2 * time.Second, 3 * time.Second}
	waitTimeout      = 15 * time.Minute
	openURL          = defaultOpenURL
)

func defaultOpenURL(u string, noBrowser bool) (bool, string, func()) {
	if why := logincmd.NoBrowserReason(noBrowser); why != "" {
		return false, why, func() {}
	}
	if ok, done := logincmd.BrowserOpen(u); ok {
		return true, "", done
	}
	return false, cli.MeshTextBrowserDidntStart, func() {}
}

// confirmURLOK is amdx's _mesh_confirm_url_ok: returns the confirm intent id if raw is strictly
// <scheme>://<base>/meshes/confirm/<cfi_...> with no userinfo, query, fragment, or path tricks, else "".
// The CLI never opens any other link a server answer carries.
func confirmURLOK(raw any, base string) string {
	s, ok := raw.(string)
	if !ok || s == "" || len(s) > 512 {
		return ""
	}
	// Reject whitespace, control characters, backslashes, userinfo '@', query '?', fragment '#' up front.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == '\\' || c == '@' || c == '?' || c == '#' {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	wantScheme := cli.SchemeFor(base)
	if u.Scheme != wantScheme || !strings.HasPrefix(strings.ToLower(s), wantScheme+"://") {
		return ""
	}
	if u.Opaque != "" || u.User != nil || !strings.EqualFold(u.Host, base) {
		return ""
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	m := meshConfirmPathRE.FindStringSubmatch(u.Path)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

// humanStep is amdx's _mesh_human_step: 409 needs_signin -> open or print the rebuilt confirm link
// (and with wait, poll its status; out then gets the intent's result_ref or terminal status).
// Returns (rc, true) when r was a 409 needs_signin response, else (0, false).
func humanStep(s cli.Streams, st int, r any, what, base string, noBrowser, wait bool, out map[string]string, closing string) (int, bool) {
	return humanStepReason(s, st, r, what, base, noBrowser, "", wait, out, closing)
}

// humanStepReason is humanStep with an optional explicit noBrowserReason (e.g. inside an agent harness,
// where the link is printed and never opened in a browser).
func humanStepReason(s cli.Streams, st int, r any, what, base string, noBrowser bool, noBrowserReason string, wait bool, out map[string]string, closing string) (int, bool) {
	code, _ := cli.ServerError(r)
	if st != 409 || code != "needs_signin" {
		return 0, false
	}
	var rawURL any
	if e, ok := cli.Get(r, "error"); ok {
		if d, ok := cli.Get(e, "details"); ok {
			rawURL, _ = cli.Get(d, "confirm_url")
		}
	}
	intent := confirmURLOK(rawURL, base)
	if intent == "" {
		site := cli.SchemeFor(base) + "://" + base
		fmt.Fprintln(s.Out, what+": "+cli.Format(cli.MeshTextNoConfirmURL, "site", site))
		return meshExitNeedsBrowser, true
	}
	fmt.Fprintln(s.Out, what+": "+cli.MeshTextNeedsBrowser)
	rebuilt := cli.SchemeFor(base) + "://" + base + "/meshes/confirm/" + intent // rebuilt: nothing else of the answer is shown
	opened := false
	why := noBrowserReason
	done := func() {}
	if why == "" {
		opened, why, done = openURL(rebuilt, noBrowser)
	}
	defer done()
	if opened {
		fmt.Fprintf(s.Out, "\n  %s\n\n%s\n", rebuilt, cli.MeshHumanOpenedText)
	} else {
		if why == "" {
			why = cli.MeshTextBrowserDidntStart
		}
		fmt.Fprintf(s.Out, "\n  %s\n\n%s\n", rebuilt, cli.Format(cli.MeshTextNotOpenedConfirm, "why", why))
	}
	if !wait {
		if closing != "" {
			fmt.Fprintln(s.Out, closing)
		} else {
			fmt.Fprintf(s.Out, cli.MeshHumanClosingText+"\n", cli.Prog)
		}
		return meshExitNeedsBrowser, true
	}
	rc, err := waitIntent(s, base, intent, out)
	if err != nil {
		return cli.Finish(s, 1, err), true
	}
	return rc, true
}

// waitIntent is amdx's _mesh_wait_intent: poll GET /meshes/confirm/<intent>/status every 3s up to 15m
// until the person confirms or declines (or the intent expires / disappears).
func waitIntent(s cli.Streams, base, intent string, out map[string]string) (int, error) {
	return waitIntentTimeout(s, base, intent, waitTimeout, out)
}

func waitIntentTimeout(s cli.Streams, base, intent string, timeout time.Duration, out map[string]string) (int, error) {
	if waitTimeout > 0 && waitTimeout < timeout {
		timeout = waitTimeout
	}
	token, err := cli.MeshSession(s)
	if err != nil {
		return 0, err
	}
	fmt.Fprintln(s.Out, cli.MeshWaitWaitingText)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)

	deadline := time.Now().Add(timeout)
	path := "/meshes/confirm/" + cli.Q(intent) + "/status"
	for pollIdx := 0; time.Now().Before(deadline); pollIdx++ {
		res := cli.Call(cli.Request{Method: "GET", Base: base, Path: path, Token: token, Timeout: 30 * time.Second})
		if res.Status == 200 && isObj(res.Body) {
			status := cli.GetStr(res.Body, "status")
			switch status {
			case "confirmed":
				refV, _ := cli.Get(res.Body, "result_ref")
				refStr, isStr := refV.(string)
				if isStr && refStr != "" {
					fmt.Fprintf(s.Out, "%s (%s)\n", cli.MeshWaitConfirmedText, cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(refStr), 80)))
				} else {
					fmt.Fprintln(s.Out, cli.MeshWaitConfirmedText)
				}
				if out != nil && isStr {
					out["result_ref"] = refStr
				}
				return 0, nil
			case "declined", "expired", "failed":
				fmt.Fprintf(s.Err, cli.MeshWaitTerminalText+"\n", cli.Prog, status)
				if out != nil {
					out["status"] = status
				}
				return 1, nil
			}
		}
		if res.Status == 404 || res.Status == 410 {
			fmt.Fprintf(s.Err, cli.MeshWaitGoneText+"\n", cli.Prog)
			return 1, nil
		}
		if res.Status == 401 {
			code, msg := cli.ServerError(res.Body)
			detail := cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(msg), 200))
			if detail == "" {
				detail = "HTTP 401"
			}
			hint := cli.SessionHint(res.Status, code)
			if hint == "" {
				hint = cli.SessionHint(401, "")
			}
			fmt.Fprintf(s.Err, cli.MeshWaitSessionExpiredText+"\n", cli.Prog, detail, hint)
			return 1, nil
		}
		wait := waitPollInterval
		if len(waitPollWaits) > 0 {
			step := waitPollWaits[min(pollIdx, len(waitPollWaits)-1)]
			if step < wait {
				wait = step
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-sig:
			timer.Stop()
			fmt.Fprintln(s.Err, cli.MeshWaitInterruptedText)
			return meshExitNeedsBrowser, nil
		case <-timer.C:
		}
	}
	fmt.Fprintf(s.Err, cli.MeshWaitTimedOutText+"\n", cli.Prog)
	return meshExitNeedsBrowser, nil
}
