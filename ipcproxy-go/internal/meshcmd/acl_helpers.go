package meshcmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	meshHarnessEnv        = []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS"}
	meshInviteIDRE        = regexp.MustCompile(`^inv_[A-Za-z0-9]{1,64}$`)
	meshRequestIDRE       = regexp.MustCompile(`^jrq_[A-Za-z0-9]{1,64}$`)
	meshGroupNameRE       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)
	meshUserIDRE          = regexp.MustCompile(`^mbr_[0-9a-f]{32}$`)
	meshDurationRE        = regexp.MustCompile(`^(\d+)([mhd])$`)
	meshProtocolRE        = regexp.MustCompile(`^[a-z0-9.+/-]{1,48}$`)
	meshProtocolVersionRE = regexp.MustCompile(`^\d+(?:\.\d+){0,2}$`)
	meshEmailRE           = regexp.MustCompile(`^[^@\s<>]{1,64}@[^@\s<>]{1,255}$`)
	meshMarkerRE          = regexp.MustCompile(`⟦U\+[0-9A-F]{4,6}⟧`)
	meshAIDRE             = regexp.MustCompile(`^I[A-Za-z0-9_-]{8,128}$`)
	meshPoliciesList      = []string{"open", "own", "closed"}
	meshHiddenExtra       = map[rune]bool{0x115f: true, 0x1160: true, 0x3164: true, 0xffa0: true, 0x2028: true, 0x2029: true}
	meshConfusable        = map[rune]rune{
		'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
		'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b', 'г': 'r', 'ԛ': 'q',
		'ԝ': 'w', 'ɡ': 'g', 'ı': 'i', 'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ρ': 'p',
		'τ': 't', 'υ': 'u', 'χ': 'x', 'β': 'b', 'η': 'n', 'μ': 'u', 'ω': 'w', '0': 'o', '1': 'l', 'i': 'l',
		'|': 'l', '5': 's', '_': '-', '.': '-',
	}
	policyLines = map[string]string{
		"open":   cli.MeshPolicyLineOpen,
		"own":    cli.MeshPolicyLineOwn,
		"closed": cli.MeshPolicyLineClosed,
	}
	policyLabels = map[string]string{
		"open":   cli.MeshPolicyLabelOpen,
		"own":    cli.MeshPolicyLabelOwn,
		"closed": cli.MeshPolicyLabelClosed,
	}
	pairWords = map[string]string{
		"both":    cli.MeshPairWordBoth,
		"a_to_b":  cli.MeshPairWordAToB,
		"b_to_a":  cli.MeshPairWordBToA,
		"none":    cli.MeshPairWordNone,
		"default": cli.MeshPairWordDefault,
	}
)

const (
	defaultMeshProtocol        = "a4sx.cells"
	defaultMeshProtocolVersion = "0.1"
	meshRosterMaxPages         = 50
)

// Testable stdin hooks.
var (
	stdinIsTTY             = func() bool { return isTTY(os.Stdin) }
	stdinReader  io.Reader = os.Stdin
	grantsWaitTO           = 10 * time.Minute
)

func readPromptLine(s cli.Streams, prompt string) string {
	fmt.Fprint(s.Out, prompt)
	r := bufio.NewReader(stdinReader)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func inHarness() string {
	for _, k := range meshHarnessEnv {
		if os.Getenv(k) != "" {
			return k
		}
	}
	return ""
}

func adminGuard(what string) error {
	if m := inHarness(); m != "" {
		return cli.Exit(cli.Prog + ": " + cli.Format(cli.AdminTextInCell, "what", what, "marker", m))
	}
	return nil
}

func grantsGuard(meshName string) error {
	if m := inHarness(); m != "" {
		return cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsHarness, "mesh", cli.Show(meshName, 64), "marker", m))
	}
	return nil
}

func confirmPrompt(s cli.Streams, prompt string, yes bool) (bool, error) {
	if yes {
		return true, nil
	}
	if !stdinIsTTY() {
		fmt.Fprintln(s.Err, prompt)
		return false, cli.Exit(fmt.Sprintf(cli.MeshConfirmNotTTYText, cli.Prog))
	}
	ans := strings.ToLower(readPromptLine(s, prompt+" [y/N] "))
	return ans == "y" || ans == "yes", nil
}

func isHidden(r rune) bool {
	return (r != '\n' && r != '\t' && unicode.In(r, unicode.Cf, unicode.Cc)) || meshHiddenExtra[r]
}

func hasHidden(s string) bool {
	for _, r := range s {
		if isHidden(r) {
			return true
		}
	}
	return meshMarkerRE.MatchString(s)
}

func nameKey(s string) string {
	s = meshMarkerRE.ReplaceAllString(s, "")
	var b strings.Builder
	for _, r := range s {
		if isHidden(r) || unicode.Is(unicode.Mn, r) {
			continue
		}
		r = unicode.ToLower(r)
		if mapped, ok := meshConfusable[r]; ok {
			r = mapped
		}
		b.WriteRune(r)
	}
	out := strings.ReplaceAll(strings.ReplaceAll(b.String(), "rn", "m"), "vv", "w")
	return strings.Join(strings.Fields(out), " ")
}

func whoMember(m cli.Obj) string {
	name := cli.GetStr(m, "display_name")
	if name == "" {
		name = cli.GetStr(m, "uid_h")
	}
	mid := cli.GetStr(m, "member_id")
	if name == "" {
		return mid
	}
	var b strings.Builder
	for _, r := range cli.Show(name, 64) {
		switch r {
		case '\n', '\r', '\t', '\v', '\f':
			fmt.Fprintf(&b, "⟦U+%04X⟧", r)
		default:
			b.WriteRune(r)
		}
	}
	return "«" + b.String() + "» (" + mid + ")"
}

func parseIntArg(prog, flag string, raw *string) (*int, error) {
	if raw == nil {
		return nil, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(*raw))
	if err != nil {
		return nil, &cli.UsageError{
			Prog: prog,
			Msg:  fmt.Sprintf(cli.ArgPrefixText, flag, fmt.Sprintf("invalid int value: %s", quoteRepr(*raw))),
		}
	}
	return &n, nil
}

func validateChoice(prog, argName string, val *string, allowed ...string) error {
	if val == nil {
		return nil
	}
	for _, c := range allowed {
		if *val == c {
			return nil
		}
	}
	return &cli.UsageError{
		Prog: prog,
		Msg:  fmt.Sprintf(cli.ArgPrefixText, argName, fmt.Sprintf(cli.ArgInvalidChoiceText, quoteRepr(*val), choices(allowed...))),
	}
}

func checkMutex(prog string, a *cli.Args, flags ...string) error {
	first := ""
	for _, f := range flags {
		if !a.Bool(f) {
			continue
		}
		if first != "" {
			return &cli.UsageError{
				Prog: prog,
				Msg:  fmt.Sprintf(cli.ArgPrefixText, f, fmt.Sprintf(cli.ArgNotAllowedWithText, first)),
			}
		}
		first = f
	}
	return nil
}

func parseDuration(spec *string) (*int, error) {
	if spec == nil {
		return nil, nil
	}
	m := meshDurationRE.FindStringSubmatch(strings.TrimSpace(*spec))
	if len(m) != 3 {
		return nil, cli.Exit(fmt.Sprintf(cli.MeshExpiresBadText, cli.Prog))
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 {
		return nil, cli.Exit(fmt.Sprintf(cli.MeshExpiresBadText, cli.Prog))
	}
	mult := map[string]int{"m": 60, "h": 3600, "d": 86400}[m[2]]
	if n > (1<<30)/mult {
		return nil, cli.Exit(fmt.Sprintf(cli.MeshExpiresBadText, cli.Prog))
	}
	v := n * mult
	return &v, nil
}

func pyInt(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		if strings.ContainsAny(string(x), ".eE") {
			return 0, false
		}
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

func pyStrScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return string(x)
	}
	return cli.DumpsPy(v, -1)
}

func strList(v any) []string {
	var out []string
	for _, x := range asList(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validEmail(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 320 || hasControlRune(s) || !meshEmailRE.MatchString(s) {
		return false
	}
	at := strings.IndexByte(s, '@')
	return at > 0 && strings.Contains(s[at+1:], ".")
}

// --- ACL & Grants helpers ---

func aclFail(what string, st int, r any, base, unsupported string) string {
	if unsupported == "" {
		unsupported = cli.MeshTextACLUnsupported
	}
	srv := cli.Clean(base, 120)
	if st == 0 {
		return cli.Format(cli.MeshTextACLOffline, "what", what, "server", srv)
	}
	if routeMissing(st, r) {
		return cli.Format(unsupported, "server", srv)
	}
	_, msg := cli.ServerError(r)
	if st == 401 {
		return cli.Format(cli.MeshTextACLFailed, "what", what,
			"why", fmt.Sprintf(cli.MeshACLAuthExpiredText, cli.Prog, cli.Prog))
	}
	if msg != "" {
		msg = cli.ScrubServerText(cli.Show(cli.ServerText(msg, 300), 300))
	}
	why := msg
	if why == "" {
		why = cli.MeshTextACLNoReason
	}
	if !strings.HasSuffix(why, ".") {
		why += "."
	}
	return cli.Format(cli.MeshTextACLFailed, "what", what, "why", why)
}

func aclGet(base, token, path, what, unsupported string) (cli.Obj, error) {
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: path, Token: token, Timeout: 60 * time.Second})
	o, ok := r.Body.(cli.Obj)
	if r.Status != 200 || !ok {
		return nil, cli.Exit(cli.Prog + ": " + aclFail(what, r.Status, r.Body, base, unsupported))
	}
	return o, nil
}

func aclPages(base, token, path, key, what string, limit int) (cli.Obj, error) {
	var out cli.Obj
	var merged []any
	var groups []any
	cursor := ""
	for page := 0; page < 50; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		q := [][2]string{{"limit", strconv.Itoa(limit)}}
		if cursor != "" {
			q = append(q, [2]string{"cursor", cursor})
		}
		r, err := aclGet(base, token, path+sep+urlencode(q), what, "")
		if err != nil {
			return nil, err
		}
		v, _ := r.Get(key)
		if out == nil {
			out = append(cli.Obj(nil), r...)
			merged = append([]any(nil), asList(v)...)
			if key == "cells" {
				if gv, ok := r.Get("groups"); ok {
					if ga, ok := gv.([]any); ok {
						groups = append([]any(nil), ga...)
					}
				}
			}
		} else {
			merged = append(merged, asList(v)...)
			if key == "cells" {
				if gv, ok := r.Get("groups"); ok {
					if ga, ok := gv.([]any); ok {
						groups = append(groups, ga...)
					}
				}
			}
		}
		cursor = cli.GetStr(r, "next_cursor")
		if cursor == "" {
			break
		}
	}
	if out == nil {
		out = cli.Obj{{K: key, V: []any{}}}
	} else {
		if merged == nil {
			merged = []any{}
		}
		out = out.Set(key, merged)
		if key == "cells" && groups != nil {
			out = out.Set("groups", groups)
		}
	}
	out = out.Set("next_cursor", nil)
	return out, nil
}

func aclInstances(base, token, mid string) ([]cli.Obj, error) {
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid) + "/instances",
		Token: token, Timeout: 60 * time.Second})
	o, ok := r.Body.(cli.Obj)
	if r.Status != 200 || !ok {
		return nil, cli.Exit(cli.Prog + ": " + aclFail(cli.CellAdminListCellsWhat, r.Status, r.Body, base, ""))
	}
	v, _ := o.Get("instances")
	var out []cli.Obj
	for _, x := range asList(v) {
		if row, ok := x.(cli.Obj); ok && cli.GetStr(row, "instance_id") != "" {
			out = append(out, row)
		}
	}
	return out, nil
}

func aclRoster(base, token, mid string) map[string]string {
	names := map[string]string{}
	cursor := ""
	for page := 0; page < meshRosterMaxPages; page++ {
		q := [][2]string{{"limit", "100"}}
		if cursor != "" {
			q = append(q, [2]string{"cursor", cursor})
		}
		r := cli.Call(cli.Request{Method: "GET", Base: base,
			Path: "/meshes/" + cli.Q(mid) + "/members?" + urlencode(q), Token: token, Timeout: 60 * time.Second})
		o, ok := r.Body.(cli.Obj)
		if r.Status != 200 || !ok {
			break
		}
		mv, _ := o.Get("members")
		for _, x := range asList(mv) {
			if m, ok := x.(cli.Obj); ok {
				if id := cli.GetStr(m, "member_id"); id != "" {
					dn := cli.GetStr(m, "display_name")
					if dn == "" {
						dn = "Member"
					}
					names[id] = cli.Show(dn, 64)
				}
			}
		}
		cursor = cli.GetStr(o, "next_cursor")
		if cursor == "" {
			break
		}
	}
	return names
}

func memberRows(s cli.Streams, mid string, noBrowser, wait bool) ([]cli.Obj, error) {
	var rows []cli.Obj
	cursor := ""
	for page := 0; page < 200; page++ {
		q := [][2]string{{"limit", "100"}}
		if cursor != "" {
			q = append(q, [2]string{"cursor", cursor})
		}
		_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/members?"+urlencode(q),
			cli.MeshListMembersWhat, nil, callOpts{noBrowser: noBrowser, wait: wait})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, cli.ExitStatus(rc)
		}
		mv, _ := cli.Get(r, "members")
		for _, x := range asList(mv) {
			if m, ok := x.(cli.Obj); ok && cli.GetStr(m, "member_id") != "" {
				rows = append(rows, m)
			}
		}
		cursor = cli.GetStr(r, "next_cursor")
		if cursor == "" {
			break
		}
	}
	return rows, nil
}

func aclPick(ref, mid string, rows []cli.Obj, names map[string]string, cmdFn func(string) string) (cli.Obj, error) {
	ref = strings.TrimSpace(ref)
	if cli.MeshInsIDRE.MatchString(ref) {
		for _, r := range rows {
			if cli.GetStr(r, "instance_id") == ref {
				return r, nil
			}
		}
		return nil, cli.Exit(fmt.Sprintf(cli.MeshACLPickNotFoundIDText, cli.Prog, ref, cli.Prog, mid))
	}
	if hasHidden(ref) {
		return nil, cli.Exit(fmt.Sprintf(cli.MeshACLPickHiddenText, cli.Prog, quoteRepr(cli.Show(ref, 64)), cli.Prog, mid))
	}
	k := nameKey(ref)
	var hits, exact []cli.Obj
	for _, r := range rows {
		nm := cli.GetStr(r, "name")
		if nm != "" && nameKey(nm) == k {
			hits = append(hits, r)
			if nm == ref {
				exact = append(exact, r)
			}
		}
	}
	if len(hits) == 1 && len(exact) == 1 {
		return exact[0], nil
	}
	if len(hits) == 0 {
		return nil, cli.Exit(fmt.Sprintf(cli.MeshACLPickNotFoundNameText, cli.Prog, quoteRepr(cli.Show(ref, 64)), cli.Prog, mid))
	}
	limit := len(hits)
	if limit > 20 {
		limit = 20
	}
	lines := make([]string, limit)
	for i := 0; i < limit; i++ {
		r := hits[i]
		owner := names[cli.GetStr(r, "member_id")]
		if owner == "" {
			owner = cli.MeshTextSomeone
		}
		lines[i] = fmt.Sprintf("  %s\n      # «%s» of %s", cmdFn(cli.GetStr(r, "instance_id")), cli.Show(cli.GetStr(r, "name"), 64), owner)
	}
	return nil, cli.Exit(fmt.Sprintf(cli.MeshACLPickAmbiguousText, cli.Prog, quoteRepr(cli.Show(ref, 64)),
		strconv.Itoa(len(hits)), strings.Join(lines, "\n")))
}

type aidPair struct{ a, b string }
type allowEntry struct{ a, b, dir string }
type hostRulePairs struct {
	allow map[allowEntry]bool
	deny  map[aidPair]bool
}

func aclHostRules(mid string, rows []cli.Obj, me string) ([]any, hostRulePairs) {
	pairs := hostRulePairs{allow: map[allowEntry]bool{}, deny: map[aidPair]bool{}}
	byAID := map[string]cli.Obj{}
	own := map[string]cli.Obj{}
	for _, r := range rows {
		if aid := cli.GetStr(r, "aid"); aid != "" {
			byAID[aid] = r
			if me != "" && cli.GetStr(r, "member_id") == me {
				own[aid] = r
			}
		}
	}
	var doc cli.Obj
	if isl, err := cli.Island(); err == nil && isl != "" {
		fp := cli.FlowsFile(isl)
		if raw, err := cli.ReadSmall(fp); err == nil {
			if v, err := cli.LoadsOrdered([]byte(raw)); err == nil {
				if o, ok := v.(cli.Obj); ok {
					if ver, ok := pyInt(getOrNil(o, "version")); ok && ver == 1 {
						doc = o
					}
				}
			}
		}
	}
	type cellRules struct {
		cell   any
		iid    string
		allows []any
		denies []any
	}
	out := map[string]*cellRules{}
	getEntry := func(mine string) *cellRules {
		e, ok := out[mine]
		if !ok {
			nm, _ := own[mine].Get("name")
			e = &cellRules{cell: nm, iid: cli.GetStr(own[mine], "instance_id"), allows: []any{}, denies: []any{}}
			out[mine] = e
		}
		return e
	}
	now := time.Now()
	if doc != nil {
		fv, _ := doc.Get("flows")
		for _, x := range asList(fv) {
			f, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			aAID, bAID := cli.GetStr(f, "from_aid"), cli.GetStr(f, "to_aid")
			if exp := cli.GetStr(f, "expires"); exp != "" {
				if t, ok := parseTS(exp); ok && !t.After(now) {
					continue
				}
			}
			dir := cli.GetStr(f, "direction")
			if dir == "" {
				dir = "one-way"
			}
			rep := cli.GetStr(f, "replies")
			if rep == "" {
				rep = "none"
			}
			expV, _ := f.Get("expires")
			for _, pair := range [][2]string{{aAID, bAID}, {bAID, aAID}} {
				mine, other := pair[0], pair[1]
				if _, ok1 := own[mine]; ok1 {
					if _, ok2 := byAID[other]; ok2 && other != mine {
						e := getEntry(mine)
						e.allows = append(e.allows, cli.Obj{
							{K: "peer", V: cli.GetStr(byAID[other], "instance_id")},
							{K: "direction", V: dir},
							{K: "replies", V: rep},
							{K: "expires", V: expV},
						})
						pairs.allow[allowEntry{aAID, bAID, dir}] = true
						break
					}
				}
			}
		}
		dv, _ := doc.Get("denies")
		var same map[string]map[string]bool
		if len(asList(dv)) > 0 {
			same = proxy.CellAddresses(filepath.Join(cli.StateHome(), cli.BrandSlug, "agents"),
				filepath.Join(cli.StateHome(), cli.BrandSlug, "keys"))
		}
		// the addresses a deny's side has in this mesh: a cell of this computer may be named by its local one
		here := func(x string) []string {
			if x == "*" {
				return []string{x}
			}
			var out []string
			for y := range byAID {
				if y == x || same[x][y] {
					out = append(out, y)
				}
			}
			sort.Strings(out)
			return out
		}
		for _, x := range asList(dv) {
			d, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			for _, aAID := range here(cli.GetStr(d, "from_aid")) {
				for _, bAID := range here(cli.GetStr(d, "to_aid")) {
					if pairs.deny[aidPair{aAID, bAID}] {
						continue
					}
					for _, entry := range []struct{ mine, other, side string }{{aAID, bAID, "to"}, {bAID, aAID, "from"}} {
						if _, ok := own[entry.mine]; !ok {
							continue
						}
						if entry.other == "*" {
							pairs.deny[aidPair{aAID, bAID}] = true
							break
						}
						if _, ok := byAID[entry.other]; ok && entry.other != entry.mine {
							e := getEntry(entry.mine)
							e.denies = append(e.denies, cli.Obj{
								{K: "peer", V: cli.GetStr(byAID[entry.other], "instance_id")},
								{K: "direction", V: entry.side},
							})
							pairs.deny[aidPair{aAID, bAID}] = true
							break
						}
					}
				}
			}
		}
	}
	list := make([]*cellRules, 0, len(out))
	for _, e := range out {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].iid < list[j].iid })
	res := make([]any, 0, len(list))
	for _, e := range list {
		res = append(res, cli.Obj{
			{K: "cell", V: e.cell},
			{K: "instance_id", V: e.iid},
			{K: "allows", V: e.allows},
			{K: "denies", V: e.denies},
		})
	}
	return res, pairs
}

func aclLocalDenies(pairs hostRulePairs, aAID, bAID string) bool {
	return pairs.deny[aidPair{aAID, bAID}] || pairs.deny[aidPair{"*", bAID}] || pairs.deny[aidPair{aAID, "*"}]
}

func aclLocalAllows(pairs hostRulePairs, aAID, bAID string) bool {
	for e := range pairs.allow {
		if (e.a == aAID && e.b == bAID) || (e.dir == "both" && e.a == bAID && e.b == aAID) {
			return true
		}
	}
	return false
}

func meshAge(s int64) string {
	if s < 0 {
		s = 0
	}
	if s < 120 {
		return fmt.Sprintf("%ds", s)
	}
	if s < 7200 {
		return fmt.Sprintf("%d min", s/60)
	}
	return fmt.Sprintf("%d h", s/3600)
}

func aclAgo(iso string) string {
	t, ok := parseTS(iso)
	if !ok {
		return cli.MeshTextAgoUnknown
	}
	return meshAge(int64(time.Since(t).Seconds()))
}

func aclTagsText(tags []string) string {
	if len(tags) == 0 {
		return cli.MeshTextNoTags
	}
	shown := make([]string, len(tags))
	for i, t := range tags {
		shown[i] = cli.Show(t, 40)
	}
	return strings.Join(shown, " ")
}

func getOrNil(o cli.Obj, k string) any {
	v, _ := o.Get(k)
	return v
}

// --- Grants helpers ---

func presetKnown(sources ...cli.Obj) string {
	for _, src := range sources {
		if src == nil {
			continue
		}
		for _, k := range []string{"preset", "traffic_policy", "policy"} {
			if p := cli.GetStr(src, k); meshPolicies[p] {
				return p
			}
		}
	}
	return ""
}

func presetOf(sources ...cli.Obj) string {
	if p := presetKnown(sources...); p != "" {
		return p
	}
	return "closed"
}

func isDirectRule(e cli.Obj) bool {
	src, dst := cli.GetStr(e, "src"), cli.GetStr(e, "dst")
	return strings.HasPrefix(src, "cell:") && strings.HasPrefix(dst, "cell:") && src != dst
}

func overridesOf(pol, doc cli.Obj) int {
	if n, ok := pyInt(getOrNil(pol, "reset_removes")); ok {
		return int(n)
	}
	pairs := map[[2]string]bool{}
	other := 0
	gv, _ := doc.Get("grants")
	for _, x := range asList(gv) {
		g, ok := x.(cli.Obj)
		if !ok {
			continue
		}
		if isDirectRule(g) && containsStr(strList(getOrNil(g, "cap")), "message") {
			a, b := cli.GetStr(g, "src"), cli.GetStr(g, "dst")
			if a > b {
				a, b = b, a
			}
			pairs[[2]string{a, b}] = true
		} else {
			other++
		}
	}
	dv, _ := doc.Get("deny")
	for _, x := range asList(dv) {
		d, ok := x.(cli.Obj)
		if !ok {
			continue
		}
		if isDirectRule(d) {
			a, b := cli.GetStr(d, "src"), cli.GetStr(d, "dst")
			if a > b {
				a, b = b, a
			}
			pairs[[2]string{a, b}] = true
		} else {
			other++
		}
	}
	return len(pairs) + other
}

func pairState(doc cli.Obj, a, b string) string {
	one := func(x, y string) string {
		for _, e := range asList(getOrNil(doc, "deny")) {
			if o, ok := e.(cli.Obj); ok && cli.GetStr(o, "src") == x && cli.GetStr(o, "dst") == y {
				return "off"
			}
		}
		for _, e := range asList(getOrNil(doc, "grants")) {
			if o, ok := e.(cli.Obj); ok && cli.GetStr(o, "src") == x && cli.GetStr(o, "dst") == y &&
				containsStr(strList(getOrNil(o, "cap")), "message") {
				return "on"
			}
		}
		return ""
	}
	switch [2]string{one(a, b), one(b, a)} {
	case [2]string{"on", "on"}:
		return "both"
	case [2]string{"on", "off"}:
		return "a_to_b"
	case [2]string{"off", "on"}:
		return "b_to_a"
	case [2]string{"off", "off"}:
		return "none"
	case [2]string{"", ""}:
		return "default"
	default:
		return "partial"
	}
}

func pairHasReply(doc cli.Obj, a, b string) bool {
	for _, e := range asList(getOrNil(doc, "grants")) {
		if o, ok := e.(cli.Obj); ok && cli.GetStr(o, "src") == a && cli.GetStr(o, "dst") == b &&
			containsStr(strList(getOrNil(o, "cap")), "reply") {
			return true
		}
	}
	return false
}

func setPair(doc *cli.Obj, a, b, state string) {
	setPairCaps(doc, a, b, state, []any{"message", "reply"})
}

func setPairCaps(doc *cli.Obj, a, b, state string, caps []any) {
	isEnd := func(s, t string) bool {
		return (s == a && t == b) || (s == b && t == a)
	}
	var keptG []any
	for _, e := range asList(getOrNil(*doc, "grants")) {
		if o, ok := e.(cli.Obj); ok && isEnd(cli.GetStr(o, "src"), cli.GetStr(o, "dst")) {
			continue
		}
		keptG = append(keptG, e)
	}
	var keptD []any
	for _, e := range asList(getOrNil(*doc, "deny")) {
		if o, ok := e.(cli.Obj); ok && isEnd(cli.GetStr(o, "src"), cli.GetStr(o, "dst")) {
			continue
		}
		keptD = append(keptD, e)
	}
	var on, off [][2]string
	switch state {
	case "both":
		on = [][2]string{{a, b}, {b, a}}
	case "a_to_b":
		on = [][2]string{{a, b}}
		off = [][2]string{{b, a}}
	case "b_to_a":
		on = [][2]string{{b, a}}
		off = [][2]string{{a, b}}
	case "none":
		off = [][2]string{{a, b}, {b, a}}
	}
	for _, p := range on {
		keptG = append(keptG, cli.Obj{{K: "src", V: p[0]}, {K: "dst", V: p[1]}, {K: "cap", V: caps}})
	}
	for _, p := range off {
		keptD = append(keptD, cli.Obj{{K: "src", V: p[0]}, {K: "dst", V: p[1]}})
	}
	if keptG == nil {
		keptG = []any{}
	}
	if keptD == nil {
		keptD = []any{}
	}
	*doc = doc.Set("grants", keptG)
	*doc = doc.Set("deny", keptD)
}

func ensureDocDefaults(raw any) cli.Obj {
	var doc cli.Obj
	if raw != nil {
		// Deep clone via JSON round-trip so callers never mutate shared slices.
		if v, err := cli.LoadsOrdered([]byte(cli.DumpsPy(raw, -1))); err == nil {
			if o, ok := v.(cli.Obj); ok {
				doc = o
			}
		}
	}
	for _, kv := range []pyjson.KV{
		{K: "grants", V: []any{}},
		{K: "deny", V: []any{}},
		{K: "groups", V: cli.Obj{}},
		{K: "tests", V: []any{}},
	} {
		if _, ok := doc.Get(kv.K); !ok {
			doc = doc.Set(kv.K, kv.V)
		}
	}
	return doc
}

func grantsPolicy(base, token, mid string) (cli.Obj, error) {
	return aclGet(base, token, "/meshes/"+cli.Q(mid)+"/policy", cli.MeshGrantsReadRulesWhat, cli.MeshTextACLUnsupported)
}

func grantsFail(what string, st int, r any, base, meshName, mid string, version any, file string) string {
	code, _ := cli.ServerError(r)
	var det cli.Obj
	if e, ok := cli.Get(r, "error"); ok {
		if d, ok := cli.Get(e, "details"); ok {
			det, _ = d.(cli.Obj)
		}
	}
	show := cli.Show(meshName, 64)
	if code == "policy_changed" {
		n := "?"
		if version != nil {
			n = pyStrScalar(version)
		}
		m := "?"
		if mv, ok := det.Get("version"); ok && mv != nil {
			m = pyStrScalar(mv)
		}
		return cli.Format(cli.MeshTextGrantsChanged, "mesh", show, "n", n, "prog", cli.Prog, "m", m)
	}
	if code == "policy_mode_preset" {
		pr := cli.GetStr(det, "preset")
		if pr == "" {
			pr = "closed"
		}
		return cli.Format(cli.MeshTextGrantsPreset, "mesh", show, "preset", cli.Clean(pr, 12), "prog", cli.Prog)
	}
	if code == "policy_test_failed" {
		if fv, ok := det.Get("failed"); ok {
			if fl := asList(fv); len(fl) > 0 {
				f, _ := fl[0].(cli.Obj)
				rule := ""
				if rStr := cli.GetStr(f, "rule"); rStr != "" {
					rule = " (" + cli.Clean(rStr, 40) + ")"
				}
				ti := "?"
				if tv, ok := f.Get("test"); ok && tv != nil {
					ti = pyStrScalar(tv)
				}
				fn := file
				if fn == "" {
					fn = "FILE"
				}
				return cli.Format(cli.MeshTextGrantsTestFailed,
					"i", ti,
					"src", cli.Clean(cli.GetStr(f, "src"), 60),
					"dst", cli.Clean(cli.GetStr(f, "dst"), 60),
					"expected", cli.Clean(cli.GetStr(f, "expected"), 20),
					"got", cli.Clean(cli.GetStr(f, "got"), 20),
					"rule", rule, "prog", cli.Prog, "mesh", mid, "file", fn)
			}
		}
	}
	return aclFail(what, st, r, base, "")
}

type grantsChangedError struct {
	r any
}

func (e *grantsChangedError) Error() string { return "policy_changed" }

type grantsPutOpts struct {
	jsonMode  bool
	noBrowser bool
	noWait    bool
	wait      bool
	file      string
	preset    string
	done      func(cli.Obj) string
}

func grantsConfirm(s cli.Streams, base string, r cli.Obj, text, n string, noBrowser, noWait, jsonMode bool) (int, error) {
	hs := s
	if jsonMode {
		hs = cli.Streams{Out: s.Err, Err: s.Err}
	}
	rawURL, _ := r.Get("confirm_url")
	intent := confirmURLOK(rawURL, base)
	if intent == "" {
		site := cli.SchemeFor(base) + "://" + base
		fmt.Fprintln(hs.Out, cli.Format(cli.MeshTextNoConfirmURL, "site", site))
		return meshExitNeedsBrowser, nil
	}
	rebuilt := cli.SchemeFor(base) + "://" + base + "/meshes/confirm/" + intent
	nVal := n
	if nVal == "" {
		nVal = "the"
	}
	fmt.Fprintln(hs.Out, cli.Format(text, "n", nVal, "url", rebuilt, "mesh", ""))
	_, _, done := openURL(rebuilt, noBrowser)
	defer done()
	if noWait {
		return meshExitNeedsBrowser, nil
	}
	out := map[string]string{}
	rc, err := waitIntentTimeout(hs, base, intent, grantsWaitTO, out)
	if err != nil {
		return 0, err
	}
	if rc == 0 && jsonMode {
		saved := cli.Obj{{K: "confirmed", V: true}}
		if ref := out["result_ref"]; ref != "" {
			saved = append(saved, pyjson.KV{K: "result_ref", V: ref})
		}
		s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "saved", V: saved}})
	}
	return rc, nil
}

func grantsPut(s cli.Streams, base, token, mid, meshName string, doc cli.Obj, version any, opts grantsPutOpts) (int, error) {
	body := cli.Obj{{K: "if_version", V: version}, {K: "document", V: doc}}
	res := cli.Call(cli.Request{Method: "PUT", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy",
		Token: token, Body: body, Timeout: 120 * time.Second})
	st, r := res.Status, res.Body
	if st == 200 {
		ro, ok := r.(cli.Obj)
		if ok {
			if opts.jsonMode {
				s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "saved", V: ro}})
				return 0, nil
			}
			verStr := pyStrScalar(getOrNil(ro, "version"))
			if pyjson.IsTrue(getOrNil(ro, "unchanged")) {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsUnchanged, "mesh", cli.Show(meshName, 64), "n", verStr))
				return 0, nil
			}
			if opts.done != nil {
				fmt.Fprintln(s.Out, opts.done(ro))
			} else {
				lost := "0"
				if diffO, ok := getOrNil(ro, "diff").(cli.Obj); ok {
					if lv, ok := diffO.Get("lost"); ok && lv != nil {
						lost = pyStrScalar(lv)
					}
				}
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsSaved, "mesh", cli.Show(meshName, 64), "n", verStr, "lost", lost))
			}
			if cwr, ok := pyInt(getOrNil(ro, "clients_without_rules")); ok && cwr > 0 {
				tmpl := cli.MeshTextNoRulesClientsAny
				if meshPolicies[opts.preset] {
					tmpl = cli.MeshTextNoRulesClients
				}
				fmt.Fprintln(s.Out, cli.Format(tmpl, "n", strconv.FormatInt(cwr, 10),
					"mesh", cli.Show(meshName, 64), "prog", cli.Prog, "preset", opts.preset))
			}
			for _, x := range asList(getOrNil(ro, "warnings")) {
				w, ok := x.(cli.Obj)
				if !ok {
					continue
				}
				switch cli.GetStr(w, "code") {
				case "tests_not_run":
					fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsTestsNotRun, "prog", cli.Prog, "mesh", mid))
				case "test_failed":
					fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsTestLine,
						"src", cli.Clean(cli.GetStr(w, "src"), 60),
						"dst", cli.Clean(cli.GetStr(w, "dst"), 60),
						"expected", cli.Clean(cli.GetStr(w, "expected"), 20),
						"got", cli.Clean(cli.GetStr(w, "got"), 20)))
				}
			}
			return 0, nil
		}
	}
	if st == 202 {
		if ro, ok := r.(cli.Obj); ok {
			return grantsConfirm(s, base, ro, cli.MeshTextGrantsConfirm, "", opts.noBrowser, opts.noWait, opts.jsonMode)
		}
	}
	errCode, _ := cli.ServerError(r)
	if st == 409 && errCode == "needs_signin" {
		hs := s
		if opts.jsonMode {
			hs = cli.Streams{Out: s.Err, Err: s.Err}
		}
		out := map[string]string{}
		rc, handled := humanStep(hs, st, r, cli.MeshGrantsOpenUpWhat, base, opts.noBrowser, opts.wait, out, "")
		if handled {
			if rc == 0 && opts.jsonMode {
				saved := cli.Obj{{K: "confirmed", V: true}}
				if ref := out["result_ref"]; ref != "" {
					saved = append(saved, pyjson.KV{K: "result_ref", V: ref})
				}
				s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "saved", V: saved}})
			}
			return rc, nil
		}
		return 1, nil
	}
	if st == 409 && errCode == "policy_changed" {
		return 0, &grantsChangedError{r: r}
	}
	return 0, cli.Exit(cli.Prog + ": " + grantsFail(cli.MeshGrantsSaveWhat, st, r, base, meshName, mid, version, opts.file))
}

func grantsEdit(s cli.Streams, mid string, change func(doc *cli.Obj, pol cli.Obj) string, opts grantsPutOpts) (int, error) {
	return grantsEditE(s, mid, func(doc *cli.Obj, pol cli.Obj) (string, error) {
		return change(doc, pol), nil
	}, opts)
}

func grantsEditE(s cli.Streams, mid string, change func(doc *cli.Obj, pol cli.Obj) (string, error), opts grantsPutOpts) (int, error) {
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	token, err := cli.MeshSession(s)
	if err != nil {
		return 0, err
	}
	card, err := aclGet(base, token, "/meshes/"+cli.Q(mid), cli.MeshPolicyReadMeshWhat, "")
	if err != nil {
		return 0, err
	}
	name := cli.GetStr(card, "name")
	if name == "" {
		name = mid
	}
	if err := grantsGuard(name); err != nil {
		return 0, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		pol, err := grantsPolicy(base, token, mid)
		if err != nil {
			return 0, err
		}
		_, hasPresetBase := pol.Get("preset_base")
		if cli.GetStr(pol, "policy_mode") != "grants" && !hasPresetBase {
			pr := cli.GetStr(pol, "preset")
			if pr == "" {
				pr = "closed"
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsPreset,
				"mesh", cli.Show(name, 64), "prog", cli.Prog, "preset", cli.Clean(pr, 12)))
		}
		var doc cli.Obj
		if cli.GetStr(pol, "policy_mode") == "grants" {
			doc = ensureDocDefaults(getOrNil(pol, "document"))
		} else {
			doc = ensureDocDefaults(nil)
		}
		stop, cerr := change(&doc, pol)
		if cerr != nil {
			return 0, cerr
		}
		if stop != "" {
			if opts.jsonMode {
				s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "unchanged", V: true}, {K: "message", V: stop}})
			} else {
				fmt.Fprintln(s.Out, stop)
			}
			return 0, nil
		}
		opts.preset = presetKnown(pol, card)
		ver, _ := pol.Get("version")
		rc, err := grantsPut(s, base, token, mid, name, doc, ver, opts)
		var ce *grantsChangedError
		if errors.As(err, &ce) {
			if attempt > 0 {
				var det cli.Obj
				if e, ok := cli.Get(ce.r, "error"); ok {
					if d, ok := cli.Get(e, "details"); ok {
						det, _ = d.(cli.Obj)
					}
				}
				m := "?"
				if mv, ok := det.Get("version"); ok && mv != nil {
					m = pyStrScalar(mv)
				}
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsChanged,
					"mesh", cli.Show(name, 64), "n", pyStrScalar(ver), "prog", cli.Prog, "m", m))
			}
			fmt.Fprintln(s.Err, cli.Format(cli.MeshTextGrantsRetry, "mesh", cli.Show(name, 64), "n", "?"))
			continue
		}
		return rc, err
	}
	return 1, nil
}

func grantsIdent(mid, ref string, pol cli.Obj, rows []cli.Obj, names map[string]string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "*" {
		return "*", nil
	}
	if strings.HasPrefix(ref, "group:") {
		gn := ref[6:]
		if !meshGroupNameRE.MatchString(gn) {
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupBadName, "name", cli.Show(gn, 64)))
		}
		return ref, nil
	}
	if strings.HasPrefix(ref, "tag:") {
		if !meshTagRE.MatchString(ref) {
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextPermitBad, "ref", cli.Show(ref, 64), "mesh", cli.Show(cli.GetStr(pol, "mesh_id"), 64)))
		}
		return ref, nil
	}
	if strings.HasPrefix(ref, "user:") {
		who := ref[5:]
		if meshUserIDRE.MatchString(who) {
			return "user:" + who, nil
		}
		seen := map[string]bool{}
		for _, x := range asList(getOrNil(pol, "cells")) {
			c, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			memberID := cli.GetStr(c, "member_id")
			if memberID == "" {
				continue
			}
			if who == cli.GetStr(c, "handle") || who == names[memberID] {
				seen[memberID] = true
			}
		}
		hits := make([]string, 0, len(seen))
		for id := range seen {
			hits = append(hits, id)
		}
		sort.Strings(hits)
		if len(hits) == 1 {
			return "user:" + hits[0], nil
		}
		if len(hits) == 0 {
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextPermitBad, "ref", cli.Show(ref, 64), "mesh", cli.Show(mid, 64)))
		}
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextPermitUserAmbig,
			"ref", cli.Show(ref, 64), "n", strconv.Itoa(len(hits)), "mesh", cli.Show(mid, 64)))
	}
	if strings.HasPrefix(ref, "cell:") {
		ref = ref[5:]
	}
	if strings.Contains(ref, "@") && !strings.HasPrefix(ref, "ins_") {
		idx := strings.LastIndexByte(ref, '@')
		ref = ref[:idx]
	}
	cell, err := aclPick(ref, mid, rows, names, func(iid string) string {
		return fmt.Sprintf("%s mesh permit %s %s …", cli.Prog, mid, iid)
	})
	if err != nil {
		return "", err
	}
	return "cell:" + cli.GetStr(cell, "instance_id"), nil
}
