package meshcmd

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cellcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	meshIDStrictRE      = regexp.MustCompile(`^msh_[0-9a-f]{32}$`)
	meshTagRE           = regexp.MustCompile(`^tag:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)
	headerValueRE       = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	cellIDRE            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,63}$`)
	keyIDRE             = regexp.MustCompile(`^mky_[0-9a-f]{32}$`)
	stoppedCodeRE       = regexp.MustCompile(`^[a-z_]{1,40}$`)
	meshNameRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	cellSIDRE           = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	cellLastSessionFile = "cell-last-session.json"
	regStates           = map[string]string{"active": "active", "reserved": "reserved", "pending": "reserved", "revoked": "revoked"}
	meshPolicies        = map[string]bool{"open": true, "own": true, "closed": true}
	profileSources      = map[string]bool{"assigned": true, "default": true, "fallback": true}
	cellEfforts         = map[string]bool{"low": true, "medium": true, "high": true, "xhigh": true, "max": true}
	maxMeshesInJSON     = 32
)

// secretishRE is amdx's _MESH_LABEL_SECRETISH (the registry's free-text credential check), without the lookbehind
// Go's regexp lacks: secretish() checks the character before a prefix match itself.
var (
	secretishPrefixRE = regexp.MustCompile(`(?i)(?:sk-|sk_|gh[pousr]_|github_pat_|glpat-|xai-|pplx-|xox[a-z]-|ya29\.|aiza|gsk_|hf_)`)
	secretishRestRE   = regexp.MustCompile(`(?i)eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.|[A-Za-z0-9+/=_-]{32,}` +
		`|ge_emit_|ge_admin_|ge_read_|ge_tok_|ge_reg_|ghs_|ghp_|github_pat_|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY` +
		`|a4sx_m(?:pc|cc|cl|inv|pt)_`)
)

func secretish(s string) bool {
	if secretishRestRE.MatchString(s) {
		return true
	}
	for _, m := range secretishPrefixRE.FindAllStringIndex(s, -1) {
		if m[0] == 0 {
			return true
		}
		c := s[m[0]-1]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return true
		}
	}
	return false
}

// cellAttachedText is amdx's CELL_ATTACH_TEXT_CELLS_ATTACHED.
const cellAttachedText = cli.CellAttachTextCellsAttached

func isPullMCPAttachRow(r cli.RunningCell) bool {
	switch strings.TrimSpace(r.HarnessKind) {
	case cli.MCPAttachHarness, "mcp_attach",
		cli.ClaudeDesktopHarness,
		cli.ChatGPTHarness,
		cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness,
		cli.OpenCodeHarness,
		cli.GrokHarness, cli.GrokBuildHarness,
		cli.CursorHarness:
		return true
	default:
		return false
	}
}

type aclInfo struct {
	rev    any
	counts map[string][2]any
}

type server struct {
	base     string
	rows     map[string]cli.Obj
	complete bool
	policies map[string]any
	acl      map[string]aclInfo
	cards    map[string]cli.Obj
}

func asList(v any) []any {
	a, _ := v.([]any)
	return a
}

// intOrNone is amdx's _int_or_none.
func intOrNone(v any) any {
	if n, ok := v.(interface{ Int64() (int64, error) }); ok {
		if s := v.(interface{ String() string }).String(); strings.ContainsAny(s, ".eE") {
			return nil
		}
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i
		}
	}
	return nil
}

// aclPaged is amdx's _acl_paged: every page of a cursor-paged read; ok false when its first page isn't served.
func aclPaged(base, token, path, key string, limit int) ([]cli.Obj, bool) {
	var rows []cli.Obj
	cursor := ""
	for page := 0; page < 50; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		q := [][2]string{{"limit", itoa(limit)}}
		if cursor != "" {
			q = append(q, [2]string{"cursor", cursor})
		}
		r := cli.Call(cli.Request{Method: "GET", Base: base, Path: path + sep + urlencode(q), Token: token,
			Timeout: 20 * time.Second})
		if r.Status != 200 || !isObj(r.Body) {
			return rows, page > 0
		}
		v, _ := cli.Get(r.Body, key)
		for _, x := range asList(v) {
			if o, ok := x.(cli.Obj); ok {
				rows = append(rows, o)
			}
		}
		cursor = cli.GetStr(r.Body, "next_cursor")
		if cursor == "" {
			return rows, true
		}
	}
	return rows, true
}

func itoa(n int) string { return strings.TrimSpace(pyjson.Dumps(n)) }

// cellsServer is amdx's _mesh_cells_server: what the server says about the person's cells, or nil. Every refusal of
// the base or the sign-in (including a broken amdx.json since #3357, where _load_lib raises SystemExit) is "no answer"
// and nothing is sent.
func cellsServer(s cli.Streams, cells []cli.Cell) (*server, error) {
	if !cli.HaveToken() {
		return nil, nil
	}
	base, err := cli.RegBase()
	if err != nil {
		return nil, nil
	}
	token, err := cli.MeshSession(cli.Streams{Out: s.Out, Err: s.Err})
	if err != nil {
		return nil, nil
	}
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/me/mesh/cells", Token: token, Timeout: 20 * time.Second})
	if r.Status != 200 || !isObj(r.Body) {
		return nil, nil
	}
	rowsV, _ := cli.Get(r.Body, "cells")
	rows, complete := rowsV.([]any)
	if !complete {
		rows = nil
		ms, _ := cli.Get(r.Body, "machines")
		for _, m := range asList(ms) {
			if mo, ok := m.(cli.Obj); ok {
				cs, _ := mo.Get("cells")
				rows = append(rows, asList(cs)...)
			}
		}
	}
	srv := &server{base: base, rows: map[string]cli.Obj{}, complete: complete, policies: map[string]any{},
		acl: map[string]aclInfo{}, cards: map[string]cli.Obj{}}
	for _, x := range rows {
		if o, ok := x.(cli.Obj); ok {
			if iid, ok := o.Get("instance_id"); ok {
				if s, ok := iid.(string); ok {
					srv.rows[s] = o
				}
			}
		}
	}
	midSet := map[string]bool{}
	for _, c := range cells {
		if c.MeshID != "" && (!c.HasBase || c.Base == "" || cli.SameBase(c.Base, base)) {
			midSet[c.MeshID] = true
		}
	}
	var mids []string
	for m := range midSet {
		mids = append(mids, m)
	}
	sort.Strings(mids)
	if len(mids) > maxMeshesInJSON {
		mids = mids[:maxMeshesInJSON]
	}
	for _, mid := range mids {
		cr := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid), Token: token,
			Timeout: 20 * time.Second})
		card, isCard := cr.Body.(cli.Obj)
		ok := cr.Status == 200 && isCard
		var pol any
		if ok {
			if p := cli.GetStr(card, "traffic_policy"); meshPolicies[p] {
				pol = p
			}
			srv.cards[mid] = card
		}
		srv.policies[mid] = pol
		if _, has := card.Get("policy_rev"); ok && has && meshIDStrictRE.MatchString(mid) {
			rv, _ := card.Get("policy_rev")
			info := aclInfo{counts: map[string][2]any{}}
			if n, isInt := rv.(interface{ Int64() (int64, error) }); isInt && !strings.ContainsAny(rv.(interface{ String() string }).String(), ".eE") {
				info.rev, _ = n.Int64()
			}
			got, _ := aclPaged(base, token, "/meshes/"+cli.Q(mid)+"/policy/effective", "cells", 1000)
			for _, c := range got {
				if iid, ok := c.Get("instance_id"); ok {
					if s, ok := iid.(string); ok {
						a, _ := c.Get("can_talk_to")
						b, _ := c.Get("reachable_from")
						info.counts[s] = [2]any{intOrNone(a), intOrNone(b)}
					}
				}
			}
			srv.acl[mid] = info
		}
	}
	return srv, nil
}

// unlistedIsRemoved is amdx's _cell_unlisted_is_removed, over srv["rows"].values(): only the rows with a text
// instance_id (a row without one is no verdict: `unknown`, never `revoked`).
func unlistedIsRemoved(mid string, rows map[string]cli.Obj, card cli.Obj) bool {
	for _, r := range rows {
		if cli.GetStr(r, "mesh_id") == mid {
			if v, _ := r.Get("mesh_id"); v != nil {
				return true
			}
		}
	}
	return cli.GetStr(card, "my_member_id") != ""
}

// localKeyID is amdx's _mesh_local_key_id.
func localKeyID(meta cli.Obj) string {
	tid := cli.GetStr(meta, "token_id")
	if tid == "" {
		return ""
	}
	h := sha256.Sum256([]byte("a4sx-mesh-key/1\n" + tid))
	return "mky_" + hex.EncodeToString(h[:])[:32]
}

// movedFromRow is amdx's _cell_moved_from_row, without its write: the note is computed from the row and shown, but
// this build doesn't write it into the cell's sidecar (the Python CLI's next listing does).
func movedFromRow(c cli.Cell, row cli.Obj) cli.Obj {
	kid := cli.GetStr(row, "key_id")
	mine := localKeyID(cli.KeyMeta(c.Key))
	if !keyIDRE.MatchString(kid) || mine == "" || kid == mine {
		return nil
	}
	osv := cli.GetStr(row, "moved_to_os")
	if osv == "" {
		osv = cli.GetStr(row, "os")
	}
	at := cli.GetStr(row, "moved_at")
	return movedOK(at, osv)
}

var movedAtRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T[0-9:]{8}(\.\d{1,6})?Z$`)

func movedOK(at, osv string) cli.Obj {
	if !movedAtRE.MatchString(at) {
		return nil
	}
	var o any
	// Match amdx's MESH_CELL_OS_SHOWN and internal/launch/cell.go ("macos"), keeping legacy "darwin".
	if osv == "linux" || osv == "wsl" || osv == "macos" || osv == "darwin" || osv == "windows" {
		o = osv
	}
	return cli.Obj{{K: "at", V: at}, {K: "os", V: o}}
}

// meshStopped is amdx's _cell_mesh_stopped: the code a running cell's proxy wrote when its mesh mode stopped.
func meshStopped(c cli.Cell) string {
	if !cli.MeshIDRE.MatchString(c.MeshID) {
		return ""
	}
	root := filepath.Join(cli.StateA4sx(), "keys")
	ents, _ := os.ReadDir(root) // no key folder: its mesh never started, only the log says why
	var ags []string
	for _, e := range ents {
		ags = append(ags, e.Name())
	}
	sort.Strings(ags)
	for _, ag := range ags {
		if !meshNameRE.MatchString(ag) || ag != c.Name {
			continue
		}
		d := filepath.Join(root, ag, "mesh", c.MeshID)
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || !cli.PrivateDirOK(d) {
			continue
		}
		raw, err := cli.ReadSmall(filepath.Join(d, "peers.json"))
		if err != nil {
			continue
		}
		doc, err := cli.LoadsOrdered([]byte(raw))
		if err != nil {
			continue
		}
		if v, _ := cli.Get(doc, "v"); !eqOne(v) || cli.GetStr(doc, "mesh_id") != c.MeshID {
			continue
		}
		at, ok := parseTS(cli.GetStr(doc, "at"))
		if !ok || time.Since(at) < -300*time.Second {
			continue
		}
		if p, _ := cli.Get(doc, "peers"); p == nil {
			continue
		} else if _, isList := p.([]any); !isList {
			continue
		}
		pub, _ := cli.Get(doc, "publish")
		if code := cli.GetStr(pub, "mesh_stopped"); stoppedCodeRE.MatchString(code) {
			return code
		}
	}
	return cellcmd.MeshOffCode(c.Name)
}

// deployHeldText is amdx's _cell_deploy_held_text: a cell set up with `cell deploy` that waits for a Claude sign-in or
// whose Claude plan is used up, else "". here: the cell's running proxies; one of a window or an attached chat works
// with that program's own sign-in.
func deployHeldText(c cli.Cell, here []cli.RunningCell) string {
	for _, r := range here {
		if r.Attached || r.LauncherPid > 0 || r.HarnessKind == cli.AgyAttachHarness {
			return ""
		}
	}
	switch state, _ := cli.DeployHeld(c.Name, c.InstanceID); state {
	case "needs_signin":
		return cli.DeployStatusNeedsSigninText
	case "signin_expired":
		return cli.DeployStatusSigninExpiredText
	case "limited":
		if len(here) > 0 {
			return cli.DeployStatusLimitedText
		}
	}
	return ""
}

// waitingText is amdx's _cell_waiting_text: a cell in a window whose Claude Code waits for its person, else "".
func waitingText(c cli.Cell, here []cli.RunningCell) string {
	if len(here) == 1 && ccattach.WindowWaits(c.Name, here[0]) {
		return cli.CellTextWaits
	}
	return ""
}

// meshTSRE is amdx's MESH_TS_RE (fullmatch): whole seconds, UTC, no fraction or offset.
var meshTSRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// parseTS is amdx's _mesh_parse_ts.
func parseTS(s string) (time.Time, bool) {
	if !meshTSRE.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	return t, err == nil
}

// eqOne is Python's `v == 1`: also true for 1.0 and True.
func eqOne(v any) bool {
	switch pyjson.Dumps(v) {
	case "1", "1.0", "true":
		return true
	}
	return false
}

// cellRoute is amdx's _cell_route: the row's route {operator, model, effort} when well-formed, else nil.
func cellRoute(v any) cli.Obj {
	o, ok := v.(cli.Obj)
	if !ok {
		return nil
	}
	op, _ := o.Get("operator")
	model, _ := o.Get("model")
	effort, _ := o.Get("effort")
	if op != nil {
		s, isStr := op.(string)
		if !isStr || !headerValueRE.MatchString(s) || secretish(s) {
			return nil
		}
	}
	if model != nil {
		s, isStr := model.(string)
		if !isStr || secretish(s) || !cellIDRE.MatchString(s) {
			return nil
		}
	}
	if effort != nil {
		s, isStr := effort.(string)
		if !isStr || !cellEfforts[s] {
			return nil
		}
	}
	return cli.Obj{{K: "operator", V: op}, {K: "model", V: model}, {K: "effort", V: effort}}
}

// origin is amdx's _origin: scheme://host:port of a URL, or "".
func origin(raw string) string {
	u := raw
	if !strings.Contains(raw, "://") {
		u = "http://" + raw
	}
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	host := strings.ToLower(p.Hostname())
	scheme := strings.ToLower(p.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := p.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[scheme]
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// shownURL is amdx's _shown_url.
func shownURL(u string) string {
	o := origin(u)
	for _, sp := range [][2]string{{"https://", ":443"}, {"http://", ":80"}} {
		if strings.HasPrefix(o, sp[0]) && strings.HasSuffix(o, sp[1]) {
			o = o[:len(o)-len(sp[1])]
		}
	}
	if o == "" {
		return cli.UnparseableURLText
	}
	return o
}

func strOrNil(s string, has bool) any {
	if !has {
		return nil
	}
	return s
}

// cellsDoc is amdx's _mesh_cells_doc: the `mesh cells --json` document (additive fields keep v 1).
func cellsDoc(lst cli.CellList, srv *server, running []cli.RunningCell) cli.Obj {
	var out []any
	var def any
	for _, c := range lst.Cells {
		if c.InstanceID == lst.Default && !c.Duplicate {
			def = c.Name
		}
		// whether this computer still needs the reduced-isolation yes for it: this build can't tell yet (the
		// Python CLI's _cell_consent_state), and never says "accepted" when it can't
		consent := "needed"
		var row cli.Obj
		regState := "unknown"
		sameBase := srv != nil && (!c.HasBase || c.Base == "" || cli.SameBase(c.Base, srv.base))
		if sameBase {
			if r, ok := srv.rows[c.InstanceID]; ok {
				row = r
				if st, ok := regStates[cli.GetStr(r, "status")]; ok {
					regState = st
				}
			} else if srv.complete && c.MeshID != "" {
				if unlistedIsRemoved(c.MeshID, srv.rows, srv.cards[c.MeshID]) {
					regState = "revoked"
				}
			}
		}
		moved := c.MovedAway
		if row != nil && moved == nil {
			moved = movedFromRow(c, row)
		}
		prof, _ := row.Get("launch_profile")
		profO, _ := prof.(cli.Obj)
		meshName := strOrNil(c.MeshName, c.HasMeshName)
		if mn := cli.GetStr(row, "mesh_name"); cli.MeshRegNameRE.MatchString(mn) {
			meshName = mn
		}
		var here []cli.RunningCell
		for _, r := range running {
			if r.InstanceID == c.InstanceID {
				here = append(here, r)
			}
		}
		var pid any
		if len(here) == 1 && here[0].LauncherPid != 0 {
			pid = here[0].LauncherPid
		}
		var pol any
		if c.MeshID != "" && srv != nil {
			if p, ok := srv.policies[c.MeshID]; ok && p != nil && meshPolicies[p.(string)] {
				pol = p
			}
		}
		var policy any
		if sameBase && c.MeshID != "" {
			if info, ok := srv.acl[c.MeshID]; ok {
				n, has := info.counts[c.InstanceID]
				if !has {
					n = [2]any{nil, nil}
				}
				policy = cli.Obj{{K: "basis", V: "preset"}, {K: "policy_rev", V: info.rev}, {K: "can_talk_to", V: n[0]},
					{K: "reachable_from", V: n[1]}, {K: "url", V: cli.SchemeFor(srv.base) + "://" + srv.base +
						"/meshes/m/" + c.MeshID + "?tab=policy"}}
			}
		}
		tags := []any{}
		tv, _ := row.Get("tags")
		for _, t := range asList(tv) {
			if s, ok := t.(string); ok && meshTagRE.MatchString(s) {
				tags = append(tags, s)
			}
		}
		rv, _ := row.Get("route")
		route := cellRoute(rv)
		opV, _ := row.Get("operator")
		routerV, _ := row.Get("router")
		src := cli.GetStr(row, "profile_source")
		local := cli.Obj{{K: "state", V: "stored"}, {K: "pid", V: pid}, {K: "consent", V: consent}}
		stopped := ""
		if len(here) > 0 {
			local[0].V = "running"
			stopped = meshStopped(c)
		}
		if stopped != "" {
			local = append(local, pyjson.KV{K: "mesh_stopped", V: stopped},
				pyjson.KV{K: "state_text", V: cellcmd.OffMeshText(stopped)})
		} else if t := cmp.Or(deployHeldText(c, here), waitingText(c, here)); t != "" {
			local = append(local, pyjson.KV{K: "state_text", V: t})
		}
		if len(here) > 0 {
			if len(here) == 1 && here[0].Attached {
				local = append(local, pyjson.KV{K: "attached", V: true})
				if isPullMCPAttachRow(here[0]) {
					h := strings.TrimSpace(here[0].HarnessDisplay)
					if h == "" {
						h = strings.TrimSpace(here[0].HarnessKind)
					}
					if h != "" {
						local = append(local, pyjson.KV{K: "harness", V: h})
					}
					local = append(local, pyjson.KV{K: "wake_mode", V: "pull_only"})
				} else {
					local = append(local, pyjson.KV{K: "attached_text", V: cellAttachedText})
				}
			}
		}
		var profile, launchProfile any
		if id := cli.GetStr(profO, "id"); profO != nil {
			if v, _ := profO.Get("id"); v != nil {
				if _, isStr := v.(string); isStr {
					profile = id
				}
			}
			if v, _ := profO.Get("name"); v != nil {
				if n, isStr := v.(string); isStr {
					launchProfile = cli.Clean(n, 64)
				}
			}
		}
		var profileSource, operator, router any
		if profileSources[src] {
			profileSource = src
		}
		if op, ok := opV.(string); ok && headerValueRE.MatchString(op) && !secretish(op) {
			operator = op
		}
		if rt, ok := routerV.(string); ok && origin(rt) != "" && (strings.HasPrefix(rt, "https://") || strings.HasPrefix(rt, "http://")) {
			router = shownURL(rt)
		}
		var routeModel, routeEffort any
		if route != nil {
			routeModel, _ = route.Get("model")
			routeEffort, _ = route.Get("effort")
		}
		var movedAway any
		if moved != nil {
			o, _ := moved.Get("os")
			a, _ := moved.Get("at")
			movedAway = cli.Obj{{K: "os", V: o}, {K: "since", V: a}}
		}
		out = append(out, cli.Obj{
			{K: "name", V: c.Name}, {K: "mesh_id", V: strOrNil(c.MeshID, c.MeshID != "")}, {K: "mesh_name", V: meshName},
			{K: "instance_id", V: c.InstanceID}, {K: "profile", V: profile}, {K: "local", V: local},
			{K: "registry", V: cli.Obj{{K: "state", V: regState}}}, {K: "path", V: nil},
			{K: "mesh_policy", V: pol}, {K: "tags", V: tags}, {K: "policy", V: policy},
			{K: "default", V: c.InstanceID == lst.Default && !c.Duplicate},
			{K: "standalone", V: c.MeshID == ""}, {K: "needs_approval", V: c.NeedsApproval},
			{K: "duplicate", V: c.Duplicate}, {K: "created", V: strOrNil(c.Created, c.HasCreated)},
			{K: "base", V: strOrNil(c.Base, c.HasBase)},
			{K: "launch_profile", V: launchProfile}, {K: "profile_source", V: profileSource},
			{K: "operator", V: operator}, {K: "router", V: router},
			{K: "route_model", V: routeModel}, {K: "route_effort", V: routeEffort},
			{K: "moved_away", V: movedAway},
			{K: "last_session", V: cellLastSession(c.Name, c.InstanceID)},
		})
	}
	if out == nil {
		out = []any{}
	}
	localIIDs := make(map[string]bool, len(lst.Cells))
	for _, c := range lst.Cells {
		localIIDs[c.InstanceID] = true
	}
	elsewhere := []any{}
	if srv != nil {
		iids := make([]string, 0, len(srv.rows))
		for iid := range srv.rows {
			iids = append(iids, iid)
		}
		sort.Strings(iids)
		for _, iid := range iids {
			if localIIDs[iid] {
				continue
			}
			r := srv.rows[iid]
			rawStatus := cli.GetStr(r, "status")
			if rawStatus == "revoked" {
				continue
			}
			status := "unknown"
			if st, ok := regStates[rawStatus]; ok {
				status = st
			}
			name, _ := r.Get("name")
			meshID, _ := r.Get("mesh_id")
			meshName, _ := r.Get("mesh_name")
			onlineV, _ := r.Get("online")
			runningV, _ := r.Get("running")
			isRunning := pyTruthy(onlineV) || pyTruthy(runningV)
			lastSeen, _ := r.Get("last_seen")
			if !pyTruthy(lastSeen) {
				lastSeen, _ = r.Get("last_seen_at")
			}
			osV, _ := r.Get("os")
			if !pyTruthy(osV) {
				osV, _ = r.Get("moved_to_os")
			}
			elsewhere = append(elsewhere, cli.Obj{
				{K: "name", V: name},
				{K: "instance_id", V: iid},
				{K: "mesh_id", V: meshID},
				{K: "mesh_name", V: meshName},
				{K: "status", V: status},
				{K: "running", V: isRunning},
				{K: "last_seen", V: lastSeen},
				{K: "os", V: osV},
			})
		}
	}
	return cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "default", V: def}, {K: "cells", V: out}, {K: "elsewhere", V: elsewhere}}
}

func pyTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case cli.Obj:
		return len(x) > 0
	default:
		return true
	}
}

// usageFetch is amdx's _mesh_usage_fetch: GET /me/mesh/usage with the sign-in; nil when not signed in, offline or
// not served.
func usageFetch(s cli.Streams) any {
	if !cli.HaveToken() {
		return nil
	}
	base, err := cli.RegBase()
	if err != nil {
		return nil
	}
	tok, err := cli.MeshSession(s)
	if err != nil {
		return nil
	}
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/me/mesh/usage", Token: tok, Timeout: 5 * time.Second})
	if r.Status == 200 && isObj(r.Body) {
		if v, _ := cli.Get(r.Body, "v"); eqOne(v) {
			return r.Body
		}
	}
	return nil
}

// printMineElsewhere prints the signed-in account's cells on other computers
// (matching cli/amdx.py cmd_mesh_cells `--mine`).
func printMineElsewhere(s cli.Streams, localCells []cli.Cell, srv *server) {
	if srv == nil {
		return
	}
	localIIDs := map[string]bool{}
	for _, c := range localCells {
		localIIDs[c.InstanceID] = true
	}
	var iids []string
	for iid, r := range srv.rows {
		if localIIDs[iid] || cli.GetStr(r, "status") == "revoked" {
			continue
		}
		iids = append(iids, iid)
	}
	sort.Strings(iids)
	if len(iids) == 0 {
		fmt.Fprintln(s.Out, cli.MeshCellsMineEmptyText)
		return
	}
	fmt.Fprintln(s.Out, cli.MeshCellsMineHeaderText)
	for _, iid := range iids {
		r := srv.rows[iid]
		onlineV, _ := r.Get("online")
		runningV, _ := r.Get("running")
		state := cli.GetStr(r, "status")
		if pyTruthy(onlineV) || pyTruthy(runningV) {
			state = "running"
		} else if state == "" {
			state = "offline"
		}
		osVal := cli.GetStr(r, "os")
		if osVal == "" {
			osVal = cli.GetStr(r, "moved_to_os")
		}
		osPart := ""
		if osVal != "" {
			osPart = "  " + cli.Clean(osVal, 32)
		}
		seenVal := cli.GetStr(r, "last_seen")
		if seenVal == "" {
			seenVal = cli.GetStr(r, "last_seen_at")
		}
		seenPart := ""
		if seenVal != "" {
			seenPart = "  last seen " + cli.Clean(seenVal, 40)
		}
		mid := cli.GetStr(r, "mesh_id")
		if mid == "" {
			mid = "standalone"
		}
		mname := cli.GetStr(r, "mesh_name")
		if mname == "" {
			mname = "-"
		}
		fmt.Fprintf(s.Out, "  %s  %s  %s  %s  %s%s%s\n",
			cli.Clean(cli.GetStr(r, "name"), 64),
			cli.Clean(mid, 40),
			cli.Clean(mname, 64),
			cli.Clean(iid, 40),
			cli.Clean(state, 32),
			osPart,
			seenPart,
		)
	}
}

// Cells is `mesh cells [--json] [--refresh] [--mine]` (amdx's cmd_mesh_cells / _mesh_cells_json): this host's cells,
// what runs here, and what the server says with your sign-in; with --refresh also the relay usage; with --mine also
// the signed-in account's cells on other computers. The per-cell refresh of --refresh (asking the server about each
// cell with its own key, which may move a standalone cell) is not in this build: --refresh adds the usage only.
func Cells(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh cells", Bools: []string{"--json", "--refresh", "--mine"}}, argv)
	if err != nil {
		return 0, err
	}
	if !a.Bool("--json") {
		lst, err := cli.CellsList(s)
		if err != nil {
			return 0, err
		}
		if len(lst.Cells) == 0 {
			fmt.Fprintf(s.Out, cli.MeshCellsEmptyText+"\n", cli.Prog, cli.Prog)
			if a.Bool("--mine") {
				if srv, _ := cellsServer(s, lst.Cells); srv != nil {
					printMineElsewhere(s, lst.Cells, srv)
				}
			}
			return 0, nil
		}
		nameCount := map[string]int{}
		for _, c := range lst.Cells {
			nameCount[c.Name]++
		}
		for _, c := range lst.Cells {
			mark := " "
			if c.InstanceID == lst.Default && !c.Duplicate {
				mark = "*"
			}
			st := "stored"
			switch {
			case c.Duplicate:
				st = "duplicate instance id"
			case c.MovedAway != nil:
				st = "moved away"
			case c.NeedsApproval:
				st = "needs approval"
			}
			if c.LocalLogin {
				st += ", local login"
			}
			if c.AutoAllowIPC {
				st += ", auto-allow on"
			} else if c.AutoAllowIPCOff {
				st += ", auto-allow off"
			}
			mid := c.MeshID
			if mid == "" {
				mid = "standalone"
			}
			mname := c.MeshName
			if mname == "" {
				mname = "-"
			}
			hint := cli.MeshCellsStandaloneHintText
			if c.MeshID != "" {
				hint = fmt.Sprintf("`%s launch --cell %s", cli.Prog, cli.Clean(c.Name, 64))
				if nameCount[c.Name] > 1 {
					hint += " --mesh " + cli.Clean(c.MeshID, 40)
				}
				hint += "`"
			}
			fmt.Fprintf(s.Out, "%s %s  %s  %s  %s  %s   (%s)\n",
				mark, cli.Clean(c.Name, 64), cli.Clean(mid, 40), cli.Clean(mname, 64),
				cli.Clean(c.InstanceID, 40), st, hint)
		}
		if lst.Default != "" {
			fmt.Fprintf(s.Out, cli.MeshCellsDefaultHintText+"\n", cli.Prog)
		}
		if a.Bool("--mine") {
			if srv, _ := cellsServer(s, lst.Cells); srv != nil {
				printMineElsewhere(s, lst.Cells, srv)
			}
		}
		return 0, nil
	}
	return cli.RunJSON(s, func(s cli.Streams) (int, error) {
		lst, err := cli.CellsList(s)
		if err != nil {
			return 0, err
		}
		srv, err := cellsServer(s, lst.Cells)
		if err != nil {
			return 0, err
		}
		doc := cellsDoc(lst, srv, cli.RunningCells())
		var usage any
		if a.Bool("--refresh") {
			usage = usageFetch(s)
		}
		doc = append(doc, pyjson.KV{K: "usage", V: usage})
		s.PrintJSON(doc)
		return 0, nil
	}), nil
}

// cellLastSession reads <state>/a4sx/agents/<name>/state/cell-last-session.json
// matching cli/amdx.py _cell_last_get, returning {"id": sid, "cwd": cwd} or nil.
func cellLastSession(name, iid string) any {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || iid == "" {
		return nil
	}
	path := filepath.Join(cli.StateA4sx(), "agents", name, "state", cellLastSessionFile)
	raw, err := cli.ReadRegularNoFollow(path, 1<<20)
	if err != nil || !utf8.ValidString(raw) {
		return nil
	}
	v, err := pyjson.LoadsOrdered([]byte(raw))
	if err != nil {
		return nil
	}
	doc, ok := v.(cli.Obj)
	if !ok {
		return nil
	}
	cellsV, ok := doc.Get("cells")
	if !ok {
		return nil
	}
	cells, ok := cellsV.(cli.Obj)
	if !ok {
		return nil
	}
	entryV, ok := cells.Get(iid)
	if !ok {
		return nil
	}
	entry, ok := entryV.(cli.Obj)
	if !ok {
		return nil
	}
	sidV, _ := entry.Get("sid")
	cwdV, _ := entry.Get("cwd")
	sid, okS := sidV.(string)
	cwd, okC := cwdV.(string)
	if !okS || !okC || !cellSIDRE.MatchString(sid) || !filepath.IsAbs(cwd) {
		return nil
	}
	return cli.Obj{{K: "id", V: sid}, {K: "cwd", V: cwd}}
}
