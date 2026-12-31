// Package attachcmd is the Go a4sx CLI's `cell attach` (§41.I, M2b-1b): make the Claude Code session it runs in a
// mesh cell, with cli/amdx.py's answers, files, exit codes and its detached claim poller.
package attachcmd

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	claimStart      = "/meshes/cells/claim"
	claimHeader     = "X-A4sx-Claim-Secret"
	claimTTLDefault = 600
	claimTTLMax     = 3600
	claimWaitLimit  = 15 * time.Second
	labelMax        = 80
	inviteReadMax   = 4096 // the `--join -` invite line read from stdin, at most (Python's readline() has no bound)
	cellSelfRevoke  = "/meshes/cells/self/revoke"
)

var (
	claimIDRE       = regexp.MustCompile(`^clm_[0-9a-f]{32}$`)
	claimSecretRE   = regexp.MustCompile(`^a4sx_mcl_[A-Za-z0-9_-]{22}$`)
	userCodeRE      = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
	inviteSecretRE  = regexp.MustCompile(`a4sx_minv_[A-Za-z0-9_-]{16,128}`)
	inviteServerRE  = regexp.MustCompile(`^a4sx_minv_[A-Za-z0-9_-]{22}$`)
	cellCodeArgvRE  = regexp.MustCompile(`a4sx_mcc_[A-Za-z0-9_-]*`)
	labelStripRE    = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	hostStripRE     = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	platStripRE     = regexp.MustCompile(`[^A-Za-z0-9._+ -]+`)
	spacesRE        = regexp.MustCompile(` {2,}`)
	semverRE        = regexp.MustCompile(`^\s*v?([0-9]+(?:\.[0-9]+){1,3})(?:[-+].*)?\s*$`)
	claimWaits      = []time.Duration{250 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, 500 * time.Millisecond, 1 * time.Second, 1 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}
	joinOursCodes   = map[string]bool{"mesh_archived": true}
	joinErrorStatus = map[int]bool{400: true, 403: true, 404: true, 409: true, 410: true, 429: true}
)

// joinTextErrors is amdx's JOIN_TEXT_ERRORS (generated texts).
var joinTextErrors = map[string]string{
	"invite_not_found": cli.JoinErrInviteNotFound, "invite_expired": cli.JoinErrInviteExpired,
	"invite_used_up": cli.JoinErrInviteUsedUp, "member_removed": cli.JoinErrMemberRemoved,
	"member_limit_reached": cli.JoinErrMemberLimit, "cell_limit_reached": cli.JoinErrCellLimit,
	"join_link_paused": cli.JoinErrLinkPaused, "mesh_archived": cli.JoinErrMeshArchived,
	"rate_limited": cli.JoinErrRateLimited,
}

// claim is a started claim (amdx's _mesh_claim_start result).
type claim struct {
	ID, UserCode           string
	Secret                 []byte // the poll secret: bytes, zeroed once the wait is over
	TTL                    int
	Machine                bool
	Host                   string // "": None
	JoinUnsupported        bool
	TargetUnsupported      bool
	TargetVersionUnchecked bool
}

// codeLabel is amdx's _mesh_code_label(host, "cell key").
func codeLabel(host string) string {
	h := labelStripRE.ReplaceAllString(host, "")
	if len(h) > 24 {
		h = h[:24]
	}
	what := "cell key"
	label := cli.Prog + " " + what
	if h != "" {
		label += " (" + h + ")"
	}
	if len(label) > labelMax || secretish(label) {
		label = cli.Prog + " " + what
	}
	return label
}

// claimMachine is amdx's _mesh_claim_machine (§20.15): the host name and system for the claim page.
func claimMachine() cli.Obj {
	node, system, release := machineFacts()
	out := cli.Obj{}
	host := hostStripRE.ReplaceAllString(node, "")
	if len(host) > 64 {
		host = host[:64]
	}
	plat := spacesRE.ReplaceAllString(platStripRE.ReplaceAllString(system+" "+release, ""), " ")
	plat = strings.TrimSpace(plat)
	if len(plat) > 64 {
		plat = plat[:64]
	}
	plat = strings.TrimSpace(plat)
	if host != "" {
		out = append(out, pyjson.KV{K: "host", V: host})
	}
	if plat != "" {
		out = append(out, pyjson.KV{K: "platform", V: plat})
	}
	return out
}

func badField(st int, r any) string {
	if st != 400 {
		return ""
	}
	if c, _ := cli.ServerError(r); c != "bad_field" {
		return ""
	}
	e, _ := cli.Get(r, "error")
	if _, ok := e.(cli.Obj); !ok {
		return ""
	}
	d, _ := cli.Get(e, "details")
	return cli.GetStr(d, "field")
}

func merge(parts ...cli.Obj) cli.Obj {
	out := cli.Obj{}
	for _, p := range parts {
		for _, kv := range p {
			out = out.Set(kv.K, kv.V)
		}
	}
	return out
}

// parseSemver is amdx's _mesh_parse_semver: parse a dotted version prefix like "0.12.28" or "0.12.28-rc1".
func parseSemver(ver string) ([]int, bool) {
	m := semverRE.FindStringSubmatch(ver)
	if len(m) != 2 {
		return nil, false
	}
	parts := strings.Split(m[1], ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func semverAtLeast(a, b []int) bool {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return av > bv
		}
	}
	return true
}

type serverSpecStatus int

const (
	serverSpecUnreadable serverSpecStatus = iota
	serverSpecTooOld
	serverSpecOK
)

// serverSpecCheck checks whether base advertises protocol.version >= minimum via /.well-known/a4sx.json (§20.17, §39).
// Returns serverSpecUnreadable on any error, non-200 status, invalid/non-object JSON, missing protocol/version field,
// or unparseable version; serverSpecTooOld only when a valid version was read and is lower than minimum; serverSpecOK
// when the read version is >= minimum.
func serverSpecCheck(base string, minimum []int) serverSpecStatus {
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/.well-known/a4sx.json", Timeout: 10 * time.Second})
	if r.Status != 200 || !isObj(r.Body) {
		return serverSpecUnreadable
	}
	proto, _ := cli.Get(r.Body, "protocol")
	if !isObj(proto) {
		return serverSpecUnreadable
	}
	ver := cli.GetStr(proto, "version")
	parsed, ok := parseSemver(ver)
	if !ok {
		return serverSpecUnreadable
	}
	if !semverAtLeast(parsed, minimum) {
		return serverSpecTooOld
	}
	return serverSpecOK
}

// serverSpecAtLeast is amdx's _mesh_server_spec_at_least: whether base advertises protocol.version >= minimum
// via /.well-known/a4sx.json (§20.17, §39). Fails closed (false) on any error, missing field, or unparseable version.
func serverSpecAtLeast(base string, minimum []int) bool {
	return serverSpecCheck(base, minimum) == serverSpecOK
}

// claimStartCall is amdx's _mesh_claim_start: POST the claim (no credential).
func claimStartCall(s cli.Streams, base, name, join, mesh string, target cli.Obj, requireTarget bool) (*claim, error) {
	hostname, _ := os.Hostname()
	body := cli.Obj{{K: "client_version", V: clientVersion()}, {K: "label", V: codeLabel(hostname)}}
	if name != "" {
		body = append(body, pyjson.KV{K: "name", V: name})
	}
	if join != "" {
		body = append(body, pyjson.KV{K: "join", V: join})
	}
	if o := claimOS(); o != "" {
		body = append(body, pyjson.KV{K: "os", V: o})
	}
	machine := claimMachine()
	shows := true
	hint := cli.Obj{}
	if cli.MeshIDRE.MatchString(mesh) {
		hint = cli.Obj{{K: "mesh_id", V: mesh}}
	}
	targetPart := cli.Obj{}
	if len(target) > 0 {
		switch serverSpecCheck(base, targetSpecMin) {
		case serverSpecOK:
			targetPart = cli.Obj{{K: "target", V: target}}
		case serverSpecUnreadable:
			if requireTarget {
				return &claim{TargetVersionUnchecked: true}, nil
			}
		case serverSpecTooOld:
			if requireTarget {
				return &claim{TargetUnsupported: true}, nil
			}
		}
	}
	post := func() cli.Resp {
		return cli.Call(cli.Request{Method: "POST", Base: base, Path: claimStart, Body: merge(body, machine, hint, targetPart),
			Timeout: 30 * time.Second})
	}
	r := post()
	for i := 0; i < 3; i++ {
		f := badField(r.Status, r.Body)
		_, inMachine := machine.Get(f)
		if len(machine) > 0 && f != "" && inMachine {
			machine, shows = cli.Obj{}, false
		} else if len(hint) > 0 && f == "mesh_id" {
			hint = cli.Obj{}
		} else if len(targetPart) > 0 && (f == "target" || strings.HasPrefix(f, "target.")) {
			if requireTarget {
				return &claim{TargetUnsupported: true}, nil
			}
			targetPart = cli.Obj{}
		} else {
			break
		}
		r = post()
	}
	code, msg := cli.ServerError(r.Body)
	if join != "" && badField(r.Status, r.Body) == "join" {
		return &claim{JoinUnsupported: true}, nil
	}
	if t, known := joinTextErrors[code]; join != "" && joinErrorStatus[r.Status] && known {
		text := cli.Format(t, "prog", cli.Prog)
		if msg != "" && !joinOursCodes[code] {
			text = strings.TrimSpace(cli.ServerText(msg, 400))
		}
		if !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "!") && !strings.HasSuffix(text, "?") {
			text += "."
		}
		return nil, cli.Exit(cli.Prog + ": " + text + cli.ClaimNothingStoredSuffix)
	}
	if r.Status == 201 && isObj(r.Body) {
		cid, uc, sec := cli.GetStr(r.Body, "claim_id"), cli.GetStr(r.Body, "user_code"), cli.GetStr(r.Body, "poll_secret")
		if claimIDRE.MatchString(cid) && userCodeRE.MatchString(uc) && claimSecretRE.MatchString(sec) {
			ttl := claimTTLDefault
			if v, _ := cli.Get(r.Body, "expires_in"); v != nil {
				if n, ok := intOf(v); ok && n > 0 && n <= claimTTLMax {
					ttl = n
				}
			}
			return &claim{ID: cid, UserCode: uc, Secret: []byte(sec), TTL: ttl, Machine: shows, Host: cli.GetStr(machine, "host")}, nil
		}
		return nil, cli.Exit(fmt.Sprintf(cli.ClaimBadAnswerText, cli.Prog, cli.Prog))
	}
	if err := exitIfOff(base, r.Status, r.Body, strings.TrimSpace(cli.ClaimNothingStoredSuffix)); err != nil {
		return nil, err
	}
	switch {
	case r.Status == 404:
		return nil, cli.Exit(fmt.Sprintf(cli.ClaimNoServerText, cli.Prog, cli.Prog))
	case r.Status == 429 && code == "claim_ip_limit":
		m := msg
		if m == "" {
			m = cli.MeshTextClaimIPLimit
		}
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.ServerText(m, 400))
		e, _ := cli.Get(r.Body, "error")
		d, _ := cli.Get(e, "details")
		wv, _ := cli.Get(d, "retry_after_s")
		if wait, ok := intOf(wv); ok && wait > 0 && wait <= claimTTLMax {
			mins := (wait + 59) / 60
			if mins < 1 {
				mins = 1
			}
			plural := "s"
			if wait <= 60 {
				plural = ""
			}
			return nil, cli.Exit(fmt.Sprintf(cli.ClaimOldestExpiresText, cli.Prog, strconv.Itoa(mins), plural))
		}
		return nil, cli.Exit(fmt.Sprintf(cli.ClaimNothingStoredText, cli.Prog))
	case r.Status == 429:
		return nil, cli.Exit(fmt.Sprintf(cli.ClaimTooManyText, cli.Prog))
	case r.Status == 0:
		return nil, cli.Exit(fmt.Sprintf(cli.ClaimNoAnswerText, cli.Prog))
	}
	meshErr(s, r.Status, r.Body, cli.ClaimStartingWhat)
	if code == "bad_mesh_name" {
		fmt.Fprintln(s.Err, fmt.Sprintf(cli.ClaimBadNameText, cli.Prog))
	}
	return nil, cli.Exit(fmt.Sprintf(cli.ClaimNothingStoredText, cli.Prog))
}

// claimWait is amdx's _mesh_claim_wait: poll the claim with its secret (a header, never the query) until it is
// answered; the approved answer, or the refusal (denied, expired, an unknown claim, the local deadline).
func claimWait(s cli.Streams, base string, c *claim, flag string) (any, error) {
	path := claimStart + "/" + cli.Q(c.ID)
	deadline := time.Now().Add(time.Duration(c.TTL+60) * time.Second)
	said := map[string]bool{}
	for n := 0; time.Now().Before(deadline); n++ {
		// the header is the only place the secret goes (never the query, a log or a status file). The header map
		// holds it as a Go string for this request, which can't be zeroed: zeroing c.Secret afterwards is best
		// effort, as clearing the dict is in Python
		r := cli.Call(cli.Request{Method: "GET", Base: base, Path: path,
			Headers: map[string]string{claimHeader: string(c.Secret)}, Timeout: 30 * time.Second})
		status := ""
		if isObj(r.Body) {
			status = cli.GetStr(r.Body, "status")
		}
		code, _ := cli.ServerError(r.Body)
		wait := claimWaits[min(n, len(claimWaits)-1)]
		switch {
		case r.Status == 200 && status == "approved":
			return r.Body, nil
		case r.Status == 200 && status == "denied":
			return nil, cli.Exit(cli.Prog + ": " + cli.MeshTextClaimDenied)
		case r.Status == 200 && status == "expired":
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextClaimExpired, "prog", cli.Prog, "flag", flag))
		case r.Status == 200 && status == "collected":
			return nil, cli.Exit(fmt.Sprintf(cli.ClaimCollectedText, cli.Prog))
		case r.Status == 404:
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextClaim404, "prog", cli.Prog, "flag", flag))
		case r.Status == 409 && code == "merge_pending" && !said["merge"]:
			said["merge"] = true
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.ClaimMergeText, cli.Prog))
		case r.Status == 429 && code == "too_many_tokens" && !said["cap"]:
			said["cap"] = true
			fmt.Fprintln(s.Err, fmt.Sprintf(cli.ClaimCapText, cli.Prog))
		case r.Status == 429:
			wait = claimWaitLimit
		case r.Status == 400:
			meshErr(s, r.Status, r.Body, cli.ClaimCheckingWhat)
			return nil, cli.Exit(fmt.Sprintf(cli.ClaimNothingStoredText, cli.Prog))
		}
		time.Sleep(wait)
	}
	return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextClaimExpired, "prog", cli.Prog, "flag", flag))
}

// approved is amdx's _mesh_claim_reply result: exactly a key for one cell (§20.5).
type approved struct {
	MeshID, InstanceID, Name, MeshName, TokenID, ApprovedBy string // MeshID/MeshName/ApprovedBy "": None
	HasMeshName, NeedsApproval                              bool
}

func listOf(v any) []any {
	a, _ := v.([]any)
	return a
}

func listIs(v any, want ...string) bool {
	a, ok := v.([]any)
	if !ok || len(a) != len(want) {
		return false
	}
	for i := range a {
		if s, ok := a[i].(string); !ok || s != want[i] {
			return false
		}
	}
	return true
}

// claimReply is amdx's _mesh_claim_reply: the approved poll answer when it is exactly a key for one cell, else nil.
func claimReply(r any) *approved {
	o, ok := r.(cli.Obj)
	if !ok {
		return nil
	}
	if _, isStr := mustGet(o, "token").(string); !isStr || cli.GetStr(o, "token_type") != "library" {
		return nil
	}
	if sc, _ := o.Get("scopes"); !listIs(nilList(sc), "mesh:join") {
		return nil
	}
	if _, has := o.Get("binding"); has {
		return nil
	}
	midV, _ := o.Get("mesh_id")
	iid, name := cli.GetStr(o, "instance_id"), cli.GetStr(o, "cell_name")
	cells, _ := o.Get("cells")
	if !cli.MeshInsIDRE.MatchString(iid) || !cli.MeshRegNameRE.MatchString(name) || !listIs(cells, iid) {
		return nil
	}
	meshes, _ := o.Get("meshes")
	mid := ""
	if midV == nil {
		if !listIs(meshes) {
			return nil
		}
	} else {
		ms, isStr := midV.(string)
		if !isStr || !cli.MeshIDRE.MatchString(ms) || !listIs(meshes, ms) {
			return nil
		}
		mid = ms
	}
	if scope, has := o.Get("scope"); has && scope != nil {
		so, isObj := scope.(cli.Obj)
		if !isObj {
			return nil
		}
		if _, hb := so.Get("binding"); hb {
			return nil
		}
		if sm, hm := so.Get("meshes"); hm && pyjson.Canonical(sm) != pyjson.Canonical(meshes) {
			return nil
		}
		if sc, hc := so.Get("cells"); hc && !listIs(sc, iid) {
			return nil
		}
	}
	land, isObj := mustGet(o, "landing").(cli.Obj)
	if !isObj {
		return nil
	}
	if st, _ := land.Get("standalone"); (mid == "" && !pyjson.IsTrue(st)) || (mid != "" && !isBoolFalse(st)) {
		return nil
	}
	if lm, _ := land.Get("mesh_id"); (mid == "" && lm != nil) || (mid != "" && cli.GetStr(land, "mesh_id") != mid) {
		return nil
	}
	mnV, _ := land.Get("mesh_name")
	lbV, _ := land.Get("approved_by_label")
	if _, s := mnV.(string); mnV != nil && !s {
		return nil
	}
	if _, s := lbV.(string); lbV != nil && !s {
		return nil
	}
	if mid == "" && mnV != nil {
		return nil
	}
	a := &approved{MeshID: mid, InstanceID: iid, Name: name}
	if mn, ok := mnV.(string); ok {
		a.MeshName, a.HasMeshName = mn, true
	}
	a.ApprovedBy, _ = lbV.(string)
	na, _ := o.Get("needs_approval")
	a.NeedsApproval = pyjson.IsTrue(na)
	a.TokenID = cli.Clean(cli.GetStr(o, "token_id"), 80)
	return a
}

// nilList is list(x or []) for the scopes check.
func nilList(v any) any {
	if v == nil {
		return []any{}
	}
	return v
}

func isBoolFalse(v any) bool {
	b, ok := v.(bool)
	return ok && !b
}

func mustGet(o cli.Obj, k string) any {
	v, _ := o.Get(k)
	return v
}

// joinSecretNow is amdx's _launch_join_secret_now for `--join -`: the invite read from stdin (hidden at a terminal).
func joinSecretNow(s cli.Streams, base string) (string, error) {
	var raw string
	if isTerminal(os.Stdin) {
		v, err := readHidden(s.Err, cli.JoinTextRead)
		if err != nil {
			return "", cli.Exit(fmt.Sprintf(cli.JoinNothingSentText, cli.Prog))
		}
		raw = v
	} else {
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, inviteReadMax)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", cli.Exit(fmt.Sprintf(cli.JoinNothingSentText, cli.Prog))
		}
		raw = line
	}
	return joinSecretOf(raw, base)
}

// joinSecretOf is amdx's _launch_join_secret_of: the invite secret of what was given, or a refusal naming the fix.
func joinSecretOf(raw, base string) (string, error) {
	raw = strings.TrimSpace(raw)
	notInvite := cli.Exit(fmt.Sprintf(cli.JoinNotInviteText, cli.Prog))
	if cellCodeArgvRE.MatchString(raw) {
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.JoinTextCellCode, "prog", cli.Prog))
	}
	if raw == "-" || raw == "" {
		return "", notInvite
	}
	head := strings.SplitN(raw, "#", 2)[0]
	if strings.Contains(raw, "#") && head != "" && inviteSecretRE.MatchString(raw) {
		h := head
		if !strings.Contains(h, "://") {
			h = "https://" + h
		}
		u, err := url.Parse(h)
		if err != nil || u.User != nil {
			return "", notInvite
		}
		portS := u.Port()
		port := 0
		if portS != "" {
			p, err := strconv.Atoi(portS)
			if err != nil || p < 0 || p > 65535 {
				return "", notInvite
			}
			port = p
		}
		host := strings.ToLower(u.Hostname())
		host = strings.TrimPrefix(host, "www.")
		def := 80
		if u.Scheme == "https" {
			def = 443
		}
		here := host
		if port != 0 && port != def {
			here += ":" + strconv.Itoa(port)
		}
		b := strings.ToLower(base)
		if host != "" && here != b {
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.JoinTextOtherServer, "host", cli.Clean(here, 80), "base", b,
				"prog", cli.Prog))
		}
	}
	secret := raw
	if strings.Contains(raw, "#") {
		secret = strings.SplitN(raw, "#", 2)[1]
	}
	if inviteSecretRE.FindString(secret) != secret || !inviteServerRE.MatchString(secret) {
		return "", notInvite
	}
	return secret, nil
}

func isObj(v any) bool {
	_, ok := v.(cli.Obj)
	return ok
}

func intOf(v any) (int, bool) {
	if _, isBool := v.(bool); isBool || v == nil {
		return 0, false
	}
	if n, ok := v.(interface{ Int64() (int64, error) }); ok {
		if s := v.(interface{ String() string }).String(); strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		i, err := n.Int64()
		return int(i), err == nil
	}
	if i, ok := v.(int); ok {
		return i, true
	}
	return 0, false
}
