// Package meshcmd is the Go a4sx CLI's `mesh` read commands (M2b): `mesh list`, `show`, `me`, `usage` and `cells`,
// with cli/amdx.py's --json documents, exit codes and error lines.
package meshcmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// genericMissing is amdx's _MESH_GENERIC_MISSING: the codes an unknown path or method answers with.
var genericMissing = map[string]bool{"": true, "not_found": true, "method_not_allowed": true}

// routeMissing is amdx's _mesh_route_missing.
func routeMissing(st int, r any) bool {
	c, _ := cli.ServerError(r)
	return (st == 404 || st == 405) && genericMissing[c]
}

// signinEnded is amdx's _mesh_signin_ended: GET /accounts/me answers 401 for that sign-in.
func signinEnded(base, session string) bool {
	return cli.Call(cli.Request{Method: "GET", Base: base, Path: "/accounts/me", Token: session,
		Timeout: 10 * time.Second}).Status == 401
}

// offAt is amdx's _mesh_off_at: GET /meshes with no credential answers the unknown-route 404 or a 405.
func offAt(base string) bool {
	st := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes", Timeout: 10 * time.Second,
		Headers: map[string]string{"Accept": "application/json"}}).Status
	return st == 404 || st == 405
}

// cellFirst is amdx's _mesh_cell_first: 403 key_not_instance_capable with details.reason "cell_first".
func cellFirst(st int, r any) bool {
	if c, _ := cli.ServerError(r); st != 403 || c != "key_not_instance_capable" {
		return false
	}
	e, _ := cli.Get(r, "error")
	d, _ := cli.Get(e, "details")
	return cli.GetStr(d, "reason") == "cell_first"
}

// meshErr is amdx's _mesh_err: one line for a failed registry call (the stable code and the server's message,
// secrets redacted), 1.
func meshErr(s cli.Streams, st int, r any, what, session string) int {
	if st == 0 {
		code, smsg := cli.ServerError(r)
		if (code == "server_error" && smsg == cli.HTTPNotServerText) || (code == "response_too_large" && smsg != "") || (smsg != "" && strings.Contains(smsg, cli.HTTPDroppedMutatingText)) {
			shown := cli.ScrubServerText(cli.Show(cli.ServerText(smsg, 300), 300))
			if code == "response_too_large" {
				shown = code + ": " + shown
			}
			fmt.Fprintln(s.Err, cli.Prog+": "+fmt.Sprintf("couldn't %s: %s", what, shown))
			return 1
		}
		base, err := cli.RegBase()
		if err != nil {
			return cli.Finish(s, 1, err)
		}
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.MeshTextACLOffline, "what", what, "server", cli.Clean(base, 120)))
		return 1
	}
	code, msg := cli.ServerError(r)
	if routeMissing(st, r) {
		base, err := cli.RegBase()
		if err != nil {
			return cli.Finish(s, 1, err)
		}
		if session != "" && signinEnded(base, session) {
			v, envTok := cli.EnvSrc("SESSION")
			fix := "`" + cli.Prog + " login`"
			if envTok != "" {
				fix += fmt.Sprintf(cli.MeshErrFreshEnvText, v)
			}
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.MeshErrFailedLeadText, cli.Prog, what)+cli.Format(cli.MeshTextSigninEnded,
				"prog", cli.Prog, "server", cli.Clean(base, 120), "fix", fix))
			return 1
		}
		if offAt(base) {
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.MeshErrFailedOffText, cli.Prog, what)+cli.Format(cli.MeshTextOff,
				"server", cli.Clean(base, 120)))
		} else {
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.MeshErrFailedLeadText, cli.Prog, what)+cli.Format(cli.MeshTextRouteMissing,
				"server", cli.Clean(base, 120), "st", fmt.Sprint(st)))
		}
		return 1
	}
	detail := msg
	switch {
	case code != "" && msg != "":
		detail = code + ": " + msg
	case code != "":
		detail = code
	case msg == "":
		detail = fmt.Sprintf("HTTP %d", st)
	}
	detail = cli.ScrubServerText(cli.Show(cli.ServerText(detail, 300), 300))
	fmt.Fprintf(s.Err, cli.MeshErrFailedText+"\n", cli.Prog, what, detail,
		cli.SessionHint(st, code))
	if cellFirst(st, r) {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.MeshTextCellFirst, "prog", cli.Prog))
	}
	return 1
}

// callOpts configures callWithHuman (amdx's _mesh_call with custom ok codes and human-step behavior).
type callOpts struct {
	okCodes         map[int]bool
	noBrowser       bool
	noBrowserReason string
	wait            bool
	timeout         time.Duration
	out             map[string]string
	closing         string
	humanToErr      bool // when --json is set, route confirm-link prompts to s.Err so stdout stays valid JSON
}

// callWithHuman is amdx's _mesh_call: (status, reply, exit code, ok, err).
// Handles 409 needs_signin via humanStepReason, and other failures via meshErr.
func callWithHuman(s cli.Streams, method, path, what string, body any, opts callOpts) (int, any, int, bool, error) {
	base, err := cli.RegBase()
	if err != nil {
		return 0, nil, 0, false, err
	}
	session, err := cli.MeshSession(s)
	if err != nil {
		return 0, nil, 0, false, err
	}
	timeout := opts.timeout
	if timeout == 0 {
		if opts.wait {
			timeout = 60 * time.Second
		} else {
			timeout = 20 * time.Second
		}
	}
	r := cli.Call(cli.Request{Method: method, Base: base, Path: path, Token: session, Body: body, Timeout: timeout})
	if opts.okCodes != nil {
		if opts.okCodes[r.Status] {
			return r.Status, r.Body, 0, true, nil
		}
	} else {
		switch r.Status {
		case 200, 201, 202, 204:
			return r.Status, r.Body, 0, true, nil
		}
	}
	hs := s
	if opts.humanToErr {
		hs = cli.Streams{Out: s.Err, Err: s.Err}
	}
	if rc, handled := humanStepReason(hs, r.Status, r.Body, what, base, opts.noBrowser, opts.noBrowserReason, opts.wait, opts.out, opts.closing); handled {
		return r.Status, r.Body, rc, false, nil
	}
	return r.Status, r.Body, meshErr(s, r.Status, r.Body, what, session), false, nil
}

// syntheticNeedsSignin wraps a 202 {confirm_url} answer into the 409 needs_signin shape humanStep expects.
func syntheticNeedsSignin(confirmURL string) cli.Obj {
	return cli.Obj{
		{K: "error", V: cli.Obj{
			{K: "code", V: "needs_signin"},
			{K: "details", V: cli.Obj{{K: "confirm_url", V: confirmURL}}},
		}},
	}
}

// call is amdx's _mesh_call for read-only calls (status, reply, exit code; ok false when failed).
func call(s cli.Streams, method, path, what string, body any) (int, any, int, bool, error) {
	base, err := cli.RegBase()
	if err != nil {
		return 0, nil, 0, false, err
	}
	session, err := cli.MeshSession(s)
	if err != nil {
		return 0, nil, 0, false, err
	}
	r := cli.Call(cli.Request{Method: method, Base: base, Path: path, Token: session, Body: body,
		Timeout: 20 * time.Second})
	switch r.Status {
	case 200, 201, 202, 204:
		return r.Status, r.Body, 0, true, nil
	}
	return r.Status, r.Body, meshErr(s, r.Status, r.Body, what, session), false, nil
}

// jsonSignin is amdx's _json_signin: (base, sign-in) for a --json read, or the signin_required refusal.
func jsonSignin(s cli.Streams, what string) (string, string, error) {
	if !cli.HaveToken() {
		return "", "", &cli.Refusal{Code: "signin_required",
			Message: cli.Format(cli.MeshTextJSONSignin, "prog", cli.Prog, "what", what)}
	}
	base, err := cli.RegBase()
	if err != nil {
		return "", "", err
	}
	tok, err := cli.MeshSession(s)
	return base, tok, err
}

// jsonServerRefusal is amdx's _json_server_refusal.
func jsonServerRefusal(what, base string, st int, r any) *cli.Refusal {
	code, smsg := cli.ServerError(r)
	if st == 0 {
		if (code == "server_error" && smsg == cli.HTTPNotServerText) || (code == "response_too_large" && smsg != "") {
			return &cli.Refusal{Code: code, Message: smsg}
		}
		return &cli.Refusal{Code: "offline", Message: cli.Format(cli.MeshTextJSONServer, "what", what,
			"server", cli.Clean(base, 120), "detail", cli.JSONOfflineDetailText,
			"fix", fmt.Sprintf(cli.JSONFixOfflineText, cli.EnvPrefix))}
	}
	detail := fmt.Sprintf("HTTP %d", st)
	if code != "" {
		detail += " " + code
	}
	if smsg != "" {
		detail += ": " + cli.ServerText(smsg, 200)
	}
	detail = cli.ScrubServerText(detail)
	fix := cli.JSONFixLaterText
	if st == 401 {
		fix = fmt.Sprintf(cli.JSONFixLoginText, cli.Prog)
	} else if routeMissing(st, r) {
		fix = fmt.Sprintf(cli.JSONFixUpdateText, cli.Prog)
	}
	if code == "" {
		code = "server_error"
	}
	return &cli.Refusal{Code: code, Message: cli.Format(cli.MeshTextJSONServer, "what", what,
		"server", cli.Clean(base, 120), "detail", detail, "fix", fix)}
}

// jsonOnly says that the human form of a read isn't in this build.
func jsonOnly(s cli.Streams, cmd string) int {
	fmt.Fprintln(s.Err, cli.Prog+": "+fmt.Sprintf(cli.GoJSONOnlyText, cli.Prog, cmd))
	return 2
}

func isObj(v any) bool {
	_, ok := v.(cli.Obj)
	return ok
}

func quoteRepr(s string) string {
	// Python's repr() of a short printable str: single quotes unless it holds one and no double quote
	s = strings.ReplaceAll(s, `\`, `\\`) // repr doubles a backslash (_mesh_clean already dropped the non-printables)
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}
