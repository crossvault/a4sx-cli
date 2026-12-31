package meshcmd

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	// meshTextGrantsImport is cli/amdx.py MESH_TEXT_GRANTS_IMPORT (verbatim).
	meshTextGrantsImport = "Wrote a draft to {file}: {n} permits and {d} blocks from this computer's allows and denies. " +
		"Nothing was sent. Review it, then save it with `{prog} mesh policy {mesh} --file {file}`."
	// meshTextImportNote is cli/amdx.py MESH_TEXT_IMPORT_NOTE (verbatim).
	meshTextImportNote = "imported from flows"
)

// meshStrictAIDRE is cli/amdx.py MESH_AID_RE (fullmatch), used when validating flows.json.
var meshStrictAIDRE = regexp.MustCompile(`^I[A-Za-z0-9_-]{43}$`)

// Policy is `mesh policy <mesh> [open|own|closed] [--preset ...] [--effective] [--show-matrix [--cell C]]
// [--explain FROM TO [--cap message|reply]] [--export [--out FILE]] [--test] [--file FILE [--if-version N] [--yes]]
// [--versions] [--rollback N] [--mode grants|preset] [--reset [--yes]] [--import-flows [--out FILE]]
// [--loosen-by owner|admins] [--no-wait] [--json] [--no-browser] [--wait]` (amdx's cmd_mesh_policy).
func Policy(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh policy"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Bools: []string{"--effective", "--show-matrix", "--export", "--test", "--yes", "--versions",
			"--reset", "--import-flows", "--no-wait", "--json", "--no-browser", "--wait"},
		Vals:  []string{"--cell", "--cap", "--out", "--file", "--if-version", "--rollback", "--mode", "--preset", "--loosen-by"},
		Pairs: []string{"--explain"},
		Pos:   []string{"mesh", "policy?"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "policy", a.P("policy"), meshPoliciesList...); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--preset", a.Val("--preset"), meshPoliciesList...); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--cap", a.Val("--cap"), "message", "reply"); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--mode", a.Val("--mode"), "grants", "preset"); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--loosen-by", a.Val("--loosen-by"), "owner", "admins"); err != nil {
		return 0, err
	}
	if fn := a.Val("--file"); fn != nil && strings.TrimSpace(*fn) == "" {
		return 0, &cli.UsageError{Prog: prog, Msg: fmt.Sprintf(cli.ArgPrefixText, "--file", cli.ArgExpectedOneText)}
	}
	ifVer, err := parseIntArg(prog, "--if-version", a.Val("--if-version"))
	if err != nil {
		return 0, err
	}
	rollback, err := parseIntArg(prog, "--rollback", a.Val("--rollback"))
	if err != nil {
		return 0, err
	}

	meshArg := *a.P("mesh")
	meshClean := cli.Clean(meshArg, 64)
	polArg := ""
	if p := a.P("policy"); p != nil {
		polArg = *p
	}
	if pr := a.Val("--preset"); pr != nil && *pr != "" && a.Val("--mode") == nil {
		if polArg != "" && polArg != *pr {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextTwoPresets,
				"a", polArg, "b", *pr, "prog", cli.Prog, "mesh", meshClean))
		}
		polArg = *pr
	}
	var views []string
	if a.Bool("--effective") {
		views = append(views, "effective")
	}
	if a.Bool("--show-matrix") {
		views = append(views, "show_matrix")
	}
	if a.Pair("--explain") != nil {
		views = append(views, "explain")
	}
	if len(views) > 1 || (len(views) > 0 && polArg != "") {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextOneView, "prog", cli.Prog, "mesh", meshClean))
	}
	if a.Val("--cell") != nil && !a.Bool("--show-matrix") {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextCellNeedsMatrix)
	}
	if a.Val("--cap") != nil && a.Pair("--explain") == nil {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextCapNeedsExplain, "prog", cli.Prog, "mesh", meshClean))
	}
	var p2 []string
	if a.Bool("--export") {
		p2 = append(p2, "export")
	}
	if a.Bool("--test") {
		p2 = append(p2, "test")
	}
	if a.Val("--file") != nil {
		p2 = append(p2, "file")
	}
	if a.Bool("--versions") {
		p2 = append(p2, "versions")
	}
	if a.Val("--mode") != nil {
		p2 = append(p2, "mode")
	}
	if a.Bool("--import-flows") {
		p2 = append(p2, "import_flows")
	}
	if a.Val("--loosen-by") != nil {
		p2 = append(p2, "loosen_by")
	}
	if a.Bool("--reset") {
		p2 = append(p2, "reset")
	}
	if rollback != nil {
		p2 = append(p2, "rollback")
	}
	hasTest := containsStr(p2, "test")
	p2NonFileTest := 0
	for _, x := range p2 {
		if x != "file" || !hasTest {
			p2NonFileTest++
		}
	}
	if len(p2) > 0 && (len(views) > 0 || polArg != "" || p2NonFileTest > 1) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextOneViewP2, "prog", cli.Prog, "mesh", meshClean))
	}
	writeReq := a.Val("--file") != nil || rollback != nil || a.Val("--mode") != nil ||
		a.Bool("--import-flows") || a.Val("--loosen-by") != nil || a.Bool("--reset")
	if len(p2) > 0 && writeReq {
		if err := grantsGuard(meshArg); err != nil {
			return 0, err
		}
	}

	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	if len(p2) > 0 {
		return policyGrants(s, a, mid, ifVer, rollback)
	}
	if polArg == "" && len(views) == 0 {
		rc, handled, err := policyGrantsShow(s, a, mid)
		if err != nil || handled {
			return rc, err
		}
	}
	if len(views) > 0 {
		runView := func(st cli.Streams) (int, error) {
			switch views[0] {
			case "effective":
				return policyEffective(st, a, mid)
			case "show_matrix":
				return policyMatrix(st, a, mid)
			case "explain":
				return policyExplain(st, a, mid)
			}
			return 1, nil
		}
		if a.Bool("--json") {
			return cli.RunJSON(s, runView), nil
		}
		return runView(s)
	}
	noBrowser, wait, jsonMode := a.Bool("--no-browser"), a.Bool("--wait"), a.Bool("--json")
	if polArg == "" {
		_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
			callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		tp, _ := cli.Get(r, "traffic_policy")
		if jsonMode {
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "traffic_policy", V: tp}})
			return 0, nil
		}
		pol := cli.GetStr(r, "traffic_policy")
		if !meshPolicies[pol] {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicyNone, "prog", cli.Prog))
			return 0, nil
		}
		mn := cli.GetStr(r, "name")
		if mn == "" {
			mn = mid
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicySet, "mesh", cli.Clean(mn, 64), "p", pol,
			"line", cli.Format(policyLines[pol], "prog", cli.Prog)))
		return 0, nil
	}

	st, r, rc, ok, err := callWithHuman(s, "PUT", "/meshes/"+cli.Q(mid)+"/traffic-policy", cli.MeshPolicyChangeWhat,
		cli.Obj{{K: "traffic_policy", V: polArg}}, callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
	if err != nil {
		return 0, err
	}
	if !ok {
		if rc == 0 && jsonMode {
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "traffic_policy", V: polArg}, {K: "confirmed", V: true}})
		}
		return rc, nil
	}
	if st == 202 && isObj(r) && cli.GetStr(r, "confirm_url") != "" {
		base, berr := cli.RegBase()
		if berr != nil {
			return 0, berr
		}
		hs := s
		if jsonMode {
			hs = cli.Streams{Out: s.Err, Err: s.Err}
		}
		hrc, _ := humanStep(hs, 409, syntheticNeedsSignin(cli.GetStr(r, "confirm_url")),
			cli.MeshPolicyChangeWhat, base, noBrowser, wait, nil, "")
		if hrc == 0 && jsonMode {
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "traffic_policy", V: polArg}, {K: "confirmed", V: true}})
		}
		return hrc, nil
	}
	if jsonMode {
		s.PrintJSONIndent1(r)
		return 0, nil
	}
	pol := cli.GetStr(r, "traffic_policy")
	if !meshPolicies[pol] {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicyNone, "prog", cli.Prog))
		return 1, nil
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicySet, "mesh", meshClean, "p", pol,
		"line", cli.Format(policyLines[pol], "prog", cli.Prog)))
	if pol != "open" {
		fmt.Fprintln(s.Out, cli.MeshTextPolicyStricter)
	}
	return 0, nil
}

func policyGrantsShow(s cli.Streams, a *cli.Args, mid string) (int, bool, error) {
	base, err := cli.RegBase()
	if err != nil {
		return 0, true, err
	}
	token, err := cli.MeshSession(s)
	if err != nil {
		return 0, true, err
	}
	card, err := aclGet(base, token, "/meshes/"+cli.Q(mid), cli.MeshPolicyReadMeshWhat, "")
	if err != nil {
		return 0, true, err
	}
	res := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy",
		Token: token, Timeout: 60 * time.Second})
	pol, ok := res.Body.(cli.Obj)
	if res.Status != 200 || !ok {
		return 0, false, nil
	}
	if a.Bool("--json") {
		doc := cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "mesh_id", V: mid}}
		for _, k := range []string{"policy_mode", "preset", "version", "loosen_by", "document", "compiled", "stale_refs"} {
			v, _ := pol.Get(k)
			doc = append(doc, pyjson.KV{K: k, V: v})
		}
		s.PrintJSON(doc)
		return 0, true, nil
	}
	name := cli.GetStr(card, "name")
	if name == "" {
		name = mid
	}
	show := cli.Show(name, 64)
	docObj, _ := getOrNil(pol, "document").(cli.Obj)
	p := presetOf(pol, card)
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicySet, "mesh", show, "p", p,
		"line", cli.Format(policyLines[p], "prog", cli.Prog)))
	if n := overridesOf(pol, docObj); n > 0 {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextOverridesLine, "n", strconv.Itoa(n), "prog", cli.Prog, "mesh", mid))
	}
	if cli.GetStr(pol, "policy_mode") == "grants" {
		if grps, ok := getOrNil(docObj, "groups").(cli.Obj); ok && len(grps) > 0 {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsShow, "mesh", show,
				"n", pyStrScalar(getOrNil(pol, "version")),
				"g", strconv.Itoa(len(asList(getOrNil(docObj, "grants")))),
				"d", strconv.Itoa(len(asList(getOrNil(docObj, "deny")))),
				"k", strconv.Itoa(len(grps))))
		}
	}
	for _, x := range asList(getOrNil(pol, "warnings")) {
		w, ok := x.(cli.Obj)
		if !ok || cli.GetStr(w, "code") != "stale_ref" {
			continue
		}
		what := fmt.Sprintf("%s (%s)", cli.Clean(cli.GetStr(w, "ref"), 60), cli.Clean(cli.GetStr(w, "reason"), 20))
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsWarn, "what", what))
	}
	return 0, true, nil
}

func policyGrants(s cli.Streams, a *cli.Args, mid string, ifVer, rollback *int) (int, error) {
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
	show := cli.Show(name, 64)
	noBrowser, noWait, wait, jsonMode := a.Bool("--no-browser"), a.Bool("--no-wait"), a.Bool("--wait"), a.Bool("--json")

	if a.Bool("--import-flows") {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		return policyImportFlows(s, a, mid, name, base, token)
	}
	if a.Bool("--reset") {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		return policyReset(s, a, mid, name, base, token)
	}
	if lb := a.Val("--loosen-by"); lb != nil {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		res := cli.Call(cli.Request{Method: "PUT", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy/loosen-by",
			Token: token, Body: cli.Obj{{K: "loosen_by", V: *lb}}, Timeout: 60 * time.Second})
		if res.Status == 200 && isObj(res.Body) {
			if cli.GetStr(res.Body, "loosen_by") == "owner" {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextLoosenByOwner, "mesh", show))
			} else {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextLoosenByAdmins, "mesh", show))
			}
			return 0, nil
		}
		if res.Status == 202 {
			if ro, ok := res.Body.(cli.Obj); ok {
				tmpl := strings.ReplaceAll(cli.MeshTextLoosenByConfirm, "«{mesh}»", "«"+show+"»")
				return grantsConfirm(s, base, ro, tmpl, "", noBrowser, noWait, jsonMode)
			}
		}
		return 0, cli.Exit(cli.Prog + ": " + grantsFail(cli.MeshWhatLoosenBy, res.Status, res.Body, base, name, mid, nil, ""))
	}
	if mode := a.Val("--mode"); mode != nil {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		pol, err := grantsPolicy(base, token, mid)
		if err != nil {
			return 0, err
		}
		body := cli.Obj{{K: "mode", V: *mode}, {K: "if_version", V: getOrNil(pol, "version")}}
		if *mode == "preset" {
			pr := a.Val("--preset")
			if pr == nil || *pr == "" {
				return 0, cli.Exit(fmt.Sprintf(cli.MeshGrantsModeNeedsPresetText, cli.Prog))
			}
			body = append(body, pyjson.KV{K: "preset", V: *pr})
		}
		res := cli.Call(cli.Request{Method: "PUT", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy/mode",
			Token: token, Body: body, Timeout: 60 * time.Second})
		if res.Status == 202 {
			if ro, ok := res.Body.(cli.Obj); ok {
				tmpl := strings.ReplaceAll(cli.MeshTextGrantsMode, "«{mesh}»", "«"+show+"»")
				return grantsConfirm(s, base, ro, tmpl, "", noBrowser, noWait, jsonMode)
			}
		}
		hs := s
		if jsonMode {
			hs = cli.Streams{Out: s.Err, Err: s.Err}
		}
		if rc, handled := humanStep(hs, res.Status, res.Body, cli.MeshGrantsSwitchModeWhat, base, noBrowser, wait, nil, ""); handled {
			return rc, nil
		}
		return 0, cli.Exit(cli.Prog + ": " + grantsFail(cli.MeshGrantsSwitchModeWhat, res.Status, res.Body, base, name, mid, getOrNil(pol, "version"), ""))
	}
	if a.Bool("--versions") {
		r, err := aclGet(base, token, "/meshes/"+cli.Q(mid)+"/policy/versions?limit=100", cli.MeshGrantsListVersionsWhat, "")
		if err != nil {
			return 0, err
		}
		vs := asList(getOrNil(r, "versions"))
		if vs == nil {
			vs = []any{}
		}
		if jsonMode {
			s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "mesh_id", V: mid}, {K: "versions", V: vs}})
			return 0, nil
		}
		for _, x := range vs {
			v, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			diffO, _ := getOrNil(v, "diff").(cli.Obj)
			actorO, _ := getOrNil(v, "actor").(cli.Obj)
			who := cli.GetStr(actorO, "member_id")
			if who == "" {
				who = cli.GetStr(actorO, "kind")
			}
			if who == "" {
				who = "?"
			}
			gained := pyStrScalar(getOrNil(diffO, "gained"))
			if gained == "" {
				gained = "0"
			}
			lost := pyStrScalar(getOrNil(diffO, "lost"))
			if lost == "" {
				lost = "0"
			}
			cur := ""
			if pyjson.IsTrue(getOrNil(v, "current")) {
				cur = cli.MeshTextGrantsVersionCur
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsVersion,
				"n", pyStrScalar(getOrNil(v, "version")),
				"at", cli.Clean(cli.GetStr(v, "at"), 24),
				"who", cli.Clean(who, 40),
				"kind", cli.Clean(cli.GetStr(v, "kind"), 12),
				"g", gained, "l", lost, "cur", cur))
		}
		return 0, nil
	}
	if rollback != nil {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		pol, err := grantsPolicy(base, token, mid)
		if err != nil {
			return 0, err
		}
		res := cli.Call(cli.Request{Method: "POST", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy/rollback",
			Token: token, Body: cli.Obj{{K: "to_version", V: *rollback}, {K: "if_version", V: getOrNil(pol, "version")}},
			Timeout: 60 * time.Second})
		if res.Status == 200 {
			if ro, ok := res.Body.(cli.Obj); ok {
				lost := "0"
				if diffO, ok := getOrNil(ro, "diff").(cli.Obj); ok {
					if lv := pyStrScalar(getOrNil(diffO, "lost")); lv != "" {
						lost = lv
					}
				}
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsSaved, "mesh", show,
					"n", pyStrScalar(getOrNil(ro, "version")), "lost", lost))
				return 0, nil
			}
		}
		if res.Status == 202 {
			if ro, ok := res.Body.(cli.Obj); ok {
				return grantsConfirm(s, base, ro, cli.MeshTextGrantsConfirm, "", noBrowser, noWait, jsonMode)
			}
		}
		hs := s
		if jsonMode {
			hs = cli.Streams{Out: s.Err, Err: s.Err}
		}
		if rc, handled := humanStep(hs, res.Status, res.Body, cli.MeshGrantsRollbackWhat, base, noBrowser, wait, nil, ""); handled {
			return rc, nil
		}
		return 0, cli.Exit(cli.Prog + ": " + grantsFail(cli.MeshGrantsRollbackWhat, res.Status, res.Body, base, name, mid, getOrNil(pol, "version"), ""))
	}
	if a.Bool("--export") {
		pol, err := grantsPolicy(base, token, mid)
		if err != nil {
			return 0, err
		}
		out := map[string]any{
			"version":     getOrNil(pol, "version"),
			"policy_mode": getOrNil(pol, "policy_mode"),
			"document":    getOrNil(pol, "document"),
		}
		text := cli.DumpsPy(out, 1)
		if outPath := a.Val("--out"); outPath != nil && *outPath != "" {
			if err := cli.WritePrivate(*outPath, []byte(text+"\n")); err != nil {
				return 0, err
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsExported, "mesh", show,
				"n", pyStrScalar(getOrNil(pol, "version")), "file", cli.Clean(*outPath, 200)))
		} else {
			fmt.Fprintln(s.Out, text)
		}
		return 0, nil
	}
	if a.Bool("--test") {
		body := cli.Obj{}
		if fn := a.Val("--file"); fn != nil {
			doc, _, err := grantsLoadFile(*fn)
			if err != nil {
				return 0, err
			}
			body = append(body, pyjson.KV{K: "document", V: doc})
		}
		res := cli.Call(cli.Request{Method: "POST", Base: base, Path: "/meshes/" + cli.Q(mid) + "/policy/test",
			Token: token, Body: body, Timeout: 120 * time.Second})
		ro, ok := res.Body.(cli.Obj)
		if res.Status != 200 || !ok {
			return 0, cli.Exit(cli.Prog + ": " + grantsFail(cli.MeshGrantsTestWhat, res.Status, res.Body, base, name, mid, nil, ""))
		}
		testsO, _ := getOrNil(ro, "tests").(cli.Obj)
		failed := asList(getOrNil(testsO, "failed"))
		valid := pyjson.IsTrue(getOrNil(ro, "valid"))
		if jsonMode {
			s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "mesh_id", V: mid}, {K: "test", V: ro}})
			if valid && len(failed) == 0 {
				return 0, nil
			}
			return 1, nil
		}
		if !valid {
			errs := asList(getOrNil(ro, "errors"))
			var e0 cli.Obj
			if len(errs) > 0 {
				e0, _ = errs[0].(cli.Obj)
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsTestInvalid,
				"reason", cli.Clean(cli.GetStr(e0, "reason"), 60),
				"path", cli.Clean(cli.GetStr(e0, "path"), 60)))
			return 1, nil
		}
		passed := pyStrScalar(getOrNil(testsO, "passed"))
		if passed == "" {
			passed = "0"
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGrantsTestOK, "passed", passed, "failed", strconv.Itoa(len(failed))))
		if len(failed) == 0 {
			return 0, nil
		}
		return 1, nil
	}
	if fn := a.Val("--file"); fn != nil {
		if err := grantsGuard(name); err != nil {
			return 0, err
		}
		doc, ver, err := grantsLoadFile(*fn)
		if err != nil {
			return 0, err
		}
		var pol cli.Obj
		if ifVer != nil {
			v := int64(*ifVer)
			ver = &v
		}
		var verAny any
		if ver == nil {
			pol, err = grantsPolicy(base, token, mid)
			if err != nil {
				return 0, err
			}
			verAny = getOrNil(pol, "version")
			if !a.Bool("--yes") {
				if !stdinIsTTY() {
					return 0, cli.Exit(fmt.Sprintf(cli.MeshGrantsFileNoTTYText, cli.Prog, *fn, cli.Prog, mid))
				}
				ans := strings.ToLower(readPromptLine(s, cli.MeshTextGrantsAsk))
				if ans != "y" && ans != "yes" {
					fmt.Fprintln(s.Out, cli.MeshTextGrantsNotSaved)
					return 1, nil
				}
			}
		} else {
			verAny = *ver
		}
		rc, err := grantsPut(s, base, token, mid, name, doc, verAny, grantsPutOpts{
			jsonMode:  jsonMode,
			noBrowser: noBrowser,
			noWait:    noWait,
			wait:      wait,
			file:      *fn,
			preset:    presetKnown(pol, card),
		})
		var ce *grantsChangedError
		if errors.As(err, &ce) {
			m := "?"
			if e, ok := cli.Get(ce.r, "error"); ok {
				if d, ok := cli.Get(e, "details"); ok {
					if det, ok := d.(cli.Obj); ok {
						if mv := pyStrScalar(getOrNil(det, "version")); mv != "" {
							m = mv
						}
					}
				}
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsChanged,
				"mesh", show, "n", pyStrScalar(verAny), "prog", cli.Prog, "m", m))
		}
		return rc, err
	}
	return cli.NotInBuild(s, "mesh policy"), nil
}

// policyImportFlows is amdx's _grants_import_flows: builds a local draft access-rules document from this
// computer's allows and denies for the mesh's cells and writes it to --out or <name>-access-draft.json.
// Nothing is uploaded; only GET /meshes/<mid>, /instances, and /policy are read.
func policyImportFlows(s cli.Streams, a *cli.Args, mid, name, base, token string) (int, error) {
	rows, err := aclInstances(base, token, mid)
	if err != nil {
		return 0, err
	}
	byAID := make(map[string]cli.Obj, len(rows))
	for _, r := range rows {
		if aid, ok := getOrNil(r, "aid").(string); ok {
			byAID[aid] = r
		}
	}
	pol, err := grantsPolicy(base, token, mid)
	if err != nil {
		return 0, err
	}
	var doc cli.Obj
	if cli.GetStr(pol, "policy_mode") == "grants" {
		doc = ensureDocDefaults(getOrNil(pol, "document"))
	} else {
		doc = ensureDocDefaults(nil)
	}
	grants := asList(getOrNil(doc, "grants"))
	if grants == nil {
		grants = []any{}
	}
	denies := asList(getOrNil(doc, "deny"))
	if denies == nil {
		denies = []any{}
	}
	haveG := make(map[[2]string]bool, len(grants))
	for _, x := range grants {
		if g, ok := x.(cli.Obj); ok {
			haveG[[2]string{cli.GetStr(g, "src"), cli.GetStr(g, "dst")}] = true
		}
	}
	haveD := make(map[[2]string]bool, len(denies))
	for _, x := range denies {
		if d, ok := x.(cli.Obj); ok {
			haveD[[2]string{cli.GetStr(d, "src"), cli.GetStr(d, "dst")}] = true
		}
	}
	n, d := 0, 0
	var fdocs []cli.Obj
	if isl, err := cli.Island(); err == nil && isl != "" {
		if fd, ok := readFlowsForImport(cli.FlowsFile(isl)); ok {
			fdocs = append(fdocs, fd)
		}
	}
	now := time.Now()
	for _, fdoc := range fdocs {
		for _, raw := range asList(getOrNil(fdoc, "flows")) {
			f, ok := raw.(cli.Obj)
			if !ok {
				continue
			}
			if exp := cli.GetStr(f, "expires"); exp != "" {
				if t, ok := parseTS(exp); ok && !t.After(now) {
					continue
				}
			}
			srcRow, okS := byAID[cli.GetStr(f, "from_aid")]
			dstRow, okT := byAID[cli.GetStr(f, "to_aid")]
			if !okS || !okT {
				continue
			}
			both := cli.GetStr(f, "direction") == "both"
			allowReply := cli.GetStr(f, "replies") == "allowed" || both
			pairs := [][2]cli.Obj{{srcRow, dstRow}}
			if both {
				pairs = append(pairs, [2]cli.Obj{dstRow, srcRow})
			}
			for _, p := range pairs {
				key := [2]string{"cell:" + cli.GetStr(p[0], "instance_id"), "cell:" + cli.GetStr(p[1], "instance_id")}
				if haveG[key] {
					continue
				}
				caps := []any{"message"}
				if allowReply {
					caps = []any{"message", "reply"}
				}
				grants = append(grants, cli.Obj{
					{K: "src", V: key[0]},
					{K: "dst", V: key[1]},
					{K: "cap", V: caps},
					{K: "note", V: meshTextImportNote},
				})
				haveG[key] = true
				n++
			}
		}
		for _, raw := range asList(getOrNil(fdoc, "denies")) {
			x, ok := raw.(cli.Obj)
			if !ok {
				continue
			}
			srcRow, okS := byAID[cli.GetStr(x, "from_aid")]
			dstRow, okT := byAID[cli.GetStr(x, "to_aid")]
			if !okS || !okT {
				continue
			}
			key := [2]string{"cell:" + cli.GetStr(srcRow, "instance_id"), "cell:" + cli.GetStr(dstRow, "instance_id")}
			if haveD[key] {
				continue
			}
			denies = append(denies, cli.Obj{
				{K: "src", V: key[0]},
				{K: "dst", V: key[1]},
			})
			haveD[key] = true
			d++
		}
	}
	doc = doc.Set("grants", grants)
	doc = doc.Set("deny", denies)
	outPath := name + "-access-draft.json"
	if op := a.Val("--out"); op != nil && *op != "" {
		outPath = *op
	}
	payload := map[string]any{
		"version":  getOrNil(pol, "version"),
		"document": sortJSONKeys(doc),
	}
	text := cli.DumpsPy(payload, 1) + "\n"
	if err := cli.WritePrivate(outPath, []byte(text)); err != nil {
		return 0, err
	}
	fmt.Fprintln(s.Out, cli.Format(meshTextGrantsImport,
		"file", cli.Clean(outPath, 200),
		"n", strconv.Itoa(n),
		"d", strconv.Itoa(d),
		"prog", cli.Prog,
		"mesh", mid,
	))
	return 0, nil
}

// readFlowsForImport mirrors amdx's _mesh_read_flows + _mesh_validate_flows; returns (nil, false) on missing,
// unreadable, corrupt, or invalid flows files so --import-flows falls back to zero local flows like Python.
func readFlowsForImport(path string) (cli.Obj, bool) {
	raw, err := cli.ReadSmall(path)
	if err != nil {
		return nil, false
	}
	raw = strings.TrimPrefix(raw, "\ufeff")
	v, err := cli.LoadsOrdered([]byte(raw))
	if err != nil {
		return nil, false
	}
	doc, ok := v.(cli.Obj)
	if !ok || !validateFlowsForImport(doc) {
		return nil, false
	}
	return doc, true
}

func validateFlowsForImport(doc cli.Obj) bool {
	ver, ok := pyInt(getOrNil(doc, "version"))
	if !ok || ver != 1 {
		return false
	}
	rev, ok := pyInt(getOrNil(doc, "rev"))
	if !ok || rev < 0 {
		return false
	}
	flows, ok := getOrNil(doc, "flows").([]any)
	if !ok {
		return false
	}
	validAIDOrStar := func(s string) bool {
		return s == "*" || meshStrictAIDRE.MatchString(s)
	}
	validOptName := func(o cli.Obj, k string) bool {
		val, has := o.Get(k)
		if !has {
			return true
		}
		s, ok := val.(string)
		return ok && (s == "*" || meshNameRE.MatchString(s))
	}
	validOptNote := func(o cli.Obj) bool {
		val, has := o.Get("note")
		if !has {
			return true
		}
		s, ok := val.(string)
		return ok && utf8.RuneCountInString(s) <= 200
	}
	for _, raw := range flows {
		f, ok := raw.(cli.Obj)
		if !ok {
			return false
		}
		for _, k := range []string{"id", "from_aid", "to_aid", "direction", "replies"} {
			s, isStr := getOrNil(f, k).(string)
			if !isStr || s == "" {
				return false
			}
		}
		fromAID, toAID := cli.GetStr(f, "from_aid"), cli.GetStr(f, "to_aid")
		if !validAIDOrStar(fromAID) || !validAIDOrStar(toAID) {
			return false
		}
		if !validOptName(f, "from_name") || !validOptName(f, "to_name") {
			return false
		}
		dir, rep := cli.GetStr(f, "direction"), cli.GetStr(f, "replies")
		if (dir != "one-way" && dir != "both") || (rep != "none" && rep != "allowed") {
			return false
		}
		if fromAID == "*" && toAID == "*" {
			return false
		}
		if fromAID == toAID {
			return false
		}
		if expV, has := f.Get("expires"); has {
			expS, isStr := expV.(string)
			if !isStr {
				return false
			}
			if _, ok := parseTS(expS); !ok {
				return false
			}
		}
		if !validOptNote(f) {
			return false
		}
	}
	if deniesV, has := doc.Get("denies"); has {
		denies, ok := deniesV.([]any)
		if !ok {
			return false
		}
		for _, raw := range denies {
			d, ok := raw.(cli.Obj)
			if !ok {
				return false
			}
			for _, k := range []string{"id", "from_aid", "to_aid"} {
				s, isStr := getOrNil(d, k).(string)
				if !isStr || s == "" {
					return false
				}
			}
			fromAID, toAID := cli.GetStr(d, "from_aid"), cli.GetStr(d, "to_aid")
			if !validAIDOrStar(fromAID) || !validAIDOrStar(toAID) {
				return false
			}
			if fromAID == "*" && toAID == "*" {
				return false
			}
			if !validOptName(d, "from_name") || !validOptName(d, "to_name") {
				return false
			}
			if !validOptNote(d) {
				return false
			}
		}
	}
	return true
}

func sortJSONKeys(v any) any {
	switch x := v.(type) {
	case cli.Obj:
		m := make(map[string]any, len(x))
		for _, kv := range x {
			m[kv.K] = sortJSONKeys(kv.V)
		}
		return m
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = sortJSONKeys(val)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = sortJSONKeys(elem)
		}
		return out
	default:
		return v
	}
}

func grantsLoadFile(path string) (cli.Obj, *int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		why := plainOSErr(err, 120)
		if errors.Is(err, os.ErrNotExist) {
			why = "no such file"
		}
		return nil, nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsBadFile,
			"file", cli.Clean(path, 200), "why", why))
	}
	v, err := cli.LoadsOrdered(raw)
	if err != nil {
		return nil, nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsBadFile,
			"file", cli.Clean(path, 200), "why", plainOSErr(err, 120)))
	}
	o, ok := v.(cli.Obj)
	if !ok {
		return nil, nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsBadFile,
			"file", cli.Clean(path, 200), "why", cli.MeshGrantsNotJSONObjText))
	}
	var ver *int64
	if vn, ok := pyInt(getOrNil(o, "version")); ok {
		ver = &vn
	}
	if d, ok := getOrNil(o, "document").(cli.Obj); ok {
		return d, ver, nil
	}
	doc := cli.Obj{}
	for _, k := range []string{"grants", "deny", "groups", "tests"} {
		if val, has := o.Get(k); has {
			doc = append(doc, pyjson.KV{K: k, V: val})
		}
	}
	return doc, ver, nil
}

func policyReset(s cli.Streams, a *cli.Args, mid, name, base, token string) (int, error) {
	show := cli.Show(name, 64)
	pol, err := grantsPolicy(base, token, mid)
	if err != nil {
		return 0, err
	}
	p := presetOf(pol)
	docObj, _ := getOrNil(pol, "document").(cli.Obj)
	n := overridesOf(pol, docObj)
	label := policyLabels[p]
	if n == 0 {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextResetNothing, "mesh", show, "label", label))
		return 0, nil
	}
	if !a.Bool("--yes") {
		if !stdinIsTTY() {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextResetTTY,
				"mesh", show, "n", strconv.Itoa(n), "prog", cli.Prog))
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextResetWhat, "mesh", show, "label", label, "n", strconv.Itoa(n)))
		ans := strings.ToLower(readPromptLine(s, cli.MeshTextResetAsk))
		if ans != "y" && ans != "yes" {
			fmt.Fprintln(s.Out, cli.MeshTextGrantsNotSaved)
			return 1, nil
		}
	}
	empty := cli.Obj{{K: "grants", V: []any{}}, {K: "deny", V: []any{}}, {K: "groups", V: cli.Obj{}}, {K: "tests", V: []any{}}}
	doneLine := cli.Format(cli.MeshTextResetDone, "mesh", show, "label", label, "n", strconv.Itoa(n))
	rc, err := grantsPut(s, base, token, mid, name, empty, getOrNil(pol, "version"), grantsPutOpts{
		jsonMode:  a.Bool("--json"),
		noBrowser: a.Bool("--no-browser"),
		noWait:    a.Bool("--no-wait"),
		wait:      a.Bool("--wait"),
		preset:    presetKnown(pol),
		done:      func(cli.Obj) string { return doneLine },
	})
	var ce *grantsChangedError
	if errors.As(err, &ce) {
		m := "?"
		if e, ok := cli.Get(ce.r, "error"); ok {
			if d, ok := cli.Get(e, "details"); ok {
				if det, ok := d.(cli.Obj); ok {
					if mv := pyStrScalar(getOrNil(det, "version")); mv != "" {
						m = mv
					}
				}
			}
		}
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGrantsChanged,
			"mesh", show, "n", pyStrScalar(getOrNil(pol, "version")), "prog", cli.Prog, "m", m))
	}
	return rc, err
}

func policyEffective(s cli.Streams, a *cli.Args, mid string) (int, error) {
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
	eff, err := aclPages(base, token, "/meshes/"+cli.Q(mid)+"/policy/effective", "cells", cli.MeshPolicyReadEffWhat, 1000)
	if err != nil {
		return 0, err
	}
	rows, err := aclInstances(base, token, mid)
	if err != nil {
		return 0, err
	}
	local, _ := aclHostRules(mid, rows, cli.GetStr(card, "my_member_id"))
	if a.Bool("--json") {
		s.PrintJSON(cli.Obj{{K: "v", V: cli.JSONVersion}, {K: "effective", V: eff}, {K: "local", V: local}})
		return 0, nil
	}
	names := aclRoster(base, token, mid)
	pol := cli.GetStr(eff, "policy")
	if !meshPolicies[pol] {
		pol = "closed"
	}
	mn := cli.GetStr(card, "name")
	if mn == "" {
		mn = mid
	}
	meshName := cli.Show(mn, 64)
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextEffHead, "mesh", meshName, "label", policyLabels[pol],
		"line", cli.Format(policyLines[pol], "prog", cli.Prog), "rev", pyStrScalar(getOrNil(eff, "policy_rev"))))
	for _, x := range asList(getOrNil(eff, "cells")) {
		c, ok := x.(cli.Obj)
		if !ok {
			continue
		}
		owner := names[cli.GetStr(c, "member_id")]
		if owner == "" {
			owner = cli.MeshTextSomeone
		}
		cn := cli.GetStr(c, "name")
		if cn == "" {
			cn = cli.GetStr(c, "instance_id")
		}
		cell := cli.Show(cn, 64)
		if cli.GetStr(c, "status") != "active" {
			fmt.Fprintln(s.Out, "  "+cli.Format(cli.MeshTextEffPending, "cell", cell, "owner", owner))
			continue
		}
		tags := strList(getOrNil(c, "tags"))
		tc, _ := pyInt(getOrNil(c, "tag_count"))
		extra := ""
		switch {
		case len(tags) > 0:
			extra = cli.Format(cli.MeshTextEffTags, "tags", aclTagsText(tags))
		case tc == 1:
			extra = cli.MeshTextEffTagOne
		case tc > 1:
			extra = cli.Format(cli.MeshTextEffTagCount, "n", strconv.FormatInt(tc, 10))
		}
		if getOrNil(c, "can_talk_to") == nil {
			fmt.Fprintln(s.Out, "  "+cli.Format(cli.MeshTextEffNoCounts, "cell", cell, "owner", owner, "tags", extra))
			continue
		}
		fmt.Fprintln(s.Out, "  "+cli.Format(cli.MeshTextEffCell, "cell", cell, "owner", owner,
			"n", pyStrScalar(getOrNil(c, "can_talk_to")), "m", pyStrScalar(getOrNil(c, "reachable_from")), "tags", extra))
	}
	na, nd := 0, 0
	for _, x := range local {
		if o, ok := x.(cli.Obj); ok {
			na += len(asList(getOrNil(o, "allows")))
			nd += len(asList(getOrNil(o, "denies")))
		}
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextEffLocal, "a", strconv.Itoa(na), "d", strconv.Itoa(nd), "mesh", meshName))
	fmt.Fprintln(s.Out, cli.MeshTextEffFederated)
	return 0, nil
}

func policyMatrix(s cli.Streams, a *cli.Args, mid string) (int, error) {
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
	eff, err := aclPages(base, token, "/meshes/"+cli.Q(mid)+"/policy/effective?view=pairs", "rows", cli.MeshPolicyReadEffWhat, 100)
	if err != nil {
		return 0, err
	}
	cellsMap := map[string]cli.Obj{}
	var cellsList []cli.Obj
	var cellsAny []any
	for _, x := range asList(getOrNil(eff, "cells")) {
		if c, ok := x.(cli.Obj); ok {
			iid := cli.GetStr(c, "instance_id")
			if iid != "" {
				cellsMap[iid] = c
			}
			cellsList = append(cellsList, c)
			cellsAny = append(cellsAny, c)
		}
	}
	if cellsAny == nil {
		cellsAny = []any{}
	}
	localRows, localOK := aclPaged(base, token, "/meshes/"+cli.Q(mid)+"/policy/local", "cells", 100)
	focus := ""
	if cellOpt := a.Val("--cell"); cellOpt != nil && *cellOpt != "" {
		cellRef, _, serr := cli.SplitCellAtMesh(*cellOpt, *a.P("mesh"))
		if serr != nil {
			return 0, serr
		}
		names0 := aclRoster(base, token, mid)
		picked, err := aclPick(cellRef, mid, cellsList, names0, func(iid string) string {
			return fmt.Sprintf(cli.MeshMatrixPickCmdText, cli.Prog, mid, iid)
		})
		if err != nil {
			return 0, err
		}
		focus = cli.GetStr(picked, "instance_id")
	}
	var rows []cli.Obj
	for _, x := range asList(getOrNil(eff, "rows")) {
		if r, ok := x.(cli.Obj); ok {
			rows = append(rows, r)
		}
	}
	if focus != "" {
		var filtered []cli.Obj
		for _, r := range rows {
			src := cli.GetStr(r, "src")
			var outs, blocked []any
			for _, x := range asList(getOrNil(r, "out")) {
				if e, ok := x.(cli.Obj); ok && (src == focus || cli.GetStr(e, "dst") == focus) {
					outs = append(outs, e)
				}
			}
			for _, x := range asList(getOrNil(r, "blocked")) {
				if e, ok := x.(cli.Obj); ok && (src == focus || cli.GetStr(e, "dst") == focus) {
					blocked = append(blocked, e)
				}
			}
			if outs == nil {
				outs = []any{}
			}
			if blocked == nil {
				blocked = []any{}
			}
			if src == focus || len(outs) > 0 {
				nr := append(cli.Obj(nil), r...)
				nr = nr.Set("out", outs)
				nr = nr.Set("blocked", blocked)
				filtered = append(filtered, nr)
			}
		}
		rows = filtered
		if localOK {
			var fl []cli.Obj
			for _, x := range localRows {
				keep := cli.GetStr(x, "instance_id") == focus
				if !keep {
					for _, ae := range asList(getOrNil(x, "allows")) {
						if o, ok := ae.(cli.Obj); ok && (cli.GetStr(o, "from") == focus || cli.GetStr(o, "to") == focus) {
							keep = true
							break
						}
					}
				}
				if keep {
					fl = append(fl, x)
				}
			}
			localRows = fl
		}
	}
	if a.Bool("--json") {
		rowsAny := make([]any, len(rows))
		for i, r := range rows {
			rowsAny[i] = r
		}
		var localAny any
		if localOK {
			la := make([]any, len(localRows))
			for i, x := range localRows {
				la[i] = x
			}
			localAny = la
		}
		s.PrintJSON(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "mesh_id", V: mid},
			{K: "policy", V: getOrNil(eff, "policy")},
			{K: "preset", V: presetOf(eff, card)},
			{K: "overrides", V: getOrNil(eff, "overrides")},
			{K: "policy_rev", V: getOrNil(eff, "policy_rev")},
			{K: "cells", V: cellsAny},
			{K: "rows", V: rowsAny},
			{K: "local", V: localAny},
		})
		return 0, nil
	}
	names := aclRoster(base, token, mid)
	pol := presetOf(eff, card)
	nSet, _ := pyInt(getOrNil(eff, "overrides"))
	if or, ok := pyInt(getOrNil(eff, "other_rules")); ok {
		nSet += or
	}
	nm := func(iid string) string {
		if c, ok := cellsMap[iid]; ok {
			if n := cli.GetStr(c, "name"); n != "" {
				return cli.Show(n, 64)
			}
		}
		return cli.Show(iid, 64)
	}
	extra := ""
	if nSet > 0 {
		extra = cli.Format(cli.MeshTextMatrixOverrides, "n", strconv.FormatInt(nSet, 10))
	}
	mn := cli.GetStr(card, "name")
	if mn == "" {
		mn = mid
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextMatrixHead, "mesh", cli.Show(mn, 64),
		"label", policyLabels[pol], "rev", pyStrScalar(getOrNil(eff, "policy_rev")), "extra", extra))
	for _, r := range rows {
		src := cli.GetStr(r, "src")
		c := cellsMap[src]
		owner := names[cli.GetStr(c, "member_id")]
		if owner == "" {
			owner = cli.MeshTextSomeone
		}
		outs := asList(getOrNil(r, "out"))
		if len(outs) == 0 {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextMatrixNobody, "cell", nm(src), "owner", owner))
		} else {
			parts := make([]string, 0, len(outs))
			for _, x := range outs {
				e, ok := x.(cli.Obj)
				if !ok {
					continue
				}
				t := "«" + nm(cli.GetStr(e, "dst")) + "»"
				if pyjson.IsTrue(getOrNil(e, "both")) {
					if containsStr(strList(getOrNil(e, "caps")), "reply") {
						t += " (both ways, replies)"
					} else {
						t += " (both ways)"
					}
				}
				sb := cli.GetStr(e, "set_by")
				if sb == "" {
					if cli.GetStr(e, "source") == "preset" {
						sb = "default"
					} else if cli.GetStr(e, "source") != "" {
						sb = "admin"
					}
				}
				if sb == "default" {
					t += " [" + cli.MeshTextMatrixDefault + "]"
				} else if sb != "" {
					t += " [" + cli.MeshTextMatrixAdmin + "]"
				}
				if pyjson.IsTrue(getOrNil(e, "same_computer")) {
					t += " [" + cli.MeshTextSameComputer + "]"
				}
				parts = append(parts, t)
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextMatrixRow, "cell", nm(src), "owner", owner, "targets", strings.Join(parts, ", ")))
		}
		var blocked []string
		for _, x := range asList(getOrNil(r, "blocked")) {
			if e, ok := x.(cli.Obj); ok && cli.GetStr(e, "set_by") == "admin" {
				blocked = append(blocked, "«"+nm(cli.GetStr(e, "dst"))+"»")
			}
		}
		if len(blocked) > 0 {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextMatrixBlocked, "cell", nm(src), "owner", owner, "targets", strings.Join(blocked, ", ")))
		}
	}
	if role := cli.GetStr(card, "role"); role != "owner" && role != "admin" {
		fmt.Fprintln(s.Out, cli.MeshTextMatrixMember)
	}
	if !localOK {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextMatrixNoLocal, "prog", cli.Prog, "mesh", mid))
	} else if len(localRows) > 0 {
		fmt.Fprintln(s.Out, cli.MeshTextMatrixLocalHead)
		for _, x := range localRows {
			iid := cli.GetStr(x, "instance_id")
			ago := aclAgo(cli.GetStr(x, "reported_at"))
			for _, ae := range asList(getOrNil(x, "allows")) {
				e, ok := ae.(cli.Obj)
				if !ok {
					continue
				}
				fromID, toID := cli.GetStr(e, "from"), cli.GetStr(e, "to")
				other := fromID
				if fromID == iid {
					other = toID
				}
				line := cli.Format(cli.MeshTextMatrixLocal, "a", nm(fromID), "b", nm(toID), "by", nm(iid), "ago", ago)
				if cli.GetStr(e, "other_side") == "one_side_only" {
					line += cli.Format(cli.MeshTextMatrixOneSide, "other", nm(other))
				}
				fmt.Fprintln(s.Out, line)
			}
		}
	}
	fmt.Fprintln(s.Out, cli.MeshTextEffFederated)
	return 0, nil
}

func policyExplain(s cli.Streams, a *cli.Args, mid string) (int, error) {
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
	rows, err := aclInstances(base, token, mid)
	if err != nil {
		return 0, err
	}
	names := aclRoster(base, token, mid)
	pair := a.Pair("--explain")
	frmRef, toRef := strings.TrimPrefix(pair[0], "cell:"), strings.TrimPrefix(pair[1], "cell:")
	capVal := "message"
	if c := a.Val("--cap"); c != nil && *c != "" {
		capVal = *c
	}
	frm, err := aclPick(frmRef, mid, rows, names, func(iid string) string {
		return fmt.Sprintf("%s mesh policy %s --explain %s %s", cli.Prog, mid, iid, toRef)
	})
	if err != nil {
		return 0, err
	}
	to, err := aclPick(toRef, mid, rows, names, func(iid string) string {
		return fmt.Sprintf("%s mesh policy %s --explain %s %s", cli.Prog, mid, frmRef, iid)
	})
	if err != nil {
		return 0, err
	}
	q := urlencode([][2]string{
		{"src", cli.GetStr(frm, "instance_id")},
		{"dst", cli.GetStr(to, "instance_id")},
		{"cap", capVal},
	})
	r, err := aclGet(base, token, "/meshes/"+cli.Q(mid)+"/policy/explain?"+q, cli.MeshPolicyExplainWhat, "")
	if err != nil {
		return 0, err
	}
	_, pairs := aclHostRules(mid, rows, cli.GetStr(card, "my_member_id"))
	deniedHere := aclLocalDenies(pairs, cli.GetStr(frm, "aid"), cli.GetStr(to, "aid"))
	if a.Bool("--json") {
		s.PrintJSON(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "mesh_id", V: mid},
			{K: "explain", V: r},
			{K: "local_deny", V: deniedHere},
		})
		return 0, nil
	}
	frmName := cli.GetStr(frm, "name")
	if frmName == "" {
		frmName = cli.GetStr(frm, "instance_id")
	}
	toName := cli.GetStr(to, "name")
	if toName == "" {
		toName = cli.GetStr(to, "instance_id")
	}
	A := "«" + cli.Show(frmName, 64) + "»"
	B := "«" + cli.Show(toName, 64) + "»"
	mn := cli.GetStr(card, "name")
	if mn == "" {
		mn = mid
	}
	meshName := cli.Show(mn, 64)
	rule := ""
	if rules := asList(getOrNil(r, "rules")); len(rules) > 0 {
		if r0, ok := rules[0].(cli.Obj); ok {
			ref := cli.GetStr(r0, "ref")
			if strings.HasPrefix(ref, "preset:") {
				rule = cli.Format(cli.MeshTextPresetRule, "preset", strings.TrimPrefix(ref, "preset:"))
			} else if cli.GetStr(r0, "src") != "" {
				rule = fmt.Sprintf("%s (%s → %s)", cli.Clean(ref, 64),
					cli.Clean(cli.GetStr(r0, "src"), 60), cli.Clean(cli.GetStr(r0, "dst"), 60))
			} else {
				rule = cli.Clean(ref, 64)
			}
		}
	}
	var inactiveName, inactiveStatus string
	if st := cli.GetStr(frm, "status"); st != "active" {
		inactiveName, inactiveStatus = A, st
	} else if st := cli.GetStr(to, "status"); st != "active" {
		inactiveName, inactiveStatus = B, st
	}
	_, hasBy := r.Get("by")
	by := cli.GetStr(r, "by")
	switch {
	case cli.GetStr(r, "decision") == "allowed":
		rf := rule
		if rf == "" {
			rf = cli.MeshTextRuleFallback
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainAllowed, "a", A, "b", B, "rule", rf))
		if presO, ok := getOrNil(r, "presence").(cli.Obj); ok && cli.GetStr(presO, "dst") == "offline" {
			if ls := cli.GetStr(to, "last_seen"); ls != "" {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainOffline, "b", B, "ago", aclAgo(ls)+" ago"))
			} else {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainOfflineNever, "b", B))
			}
		}
	case inactiveName != "" && hasBy:
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainInactive, "a", A, "b", B, "who", inactiveName, "status", cli.Clean(inactiveStatus, 64)))
	case !hasBy:
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainMember, "a", A, "b", B, "mesh", meshName))
	case by == "r1":
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainR1, "a", A, "b", B))
	case rule != "" && by == "deny":
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainBlocked, "a", A, "b", B, "rule", rule))
	case rule != "" && by == "preset" && cli.GetStr(card, "traffic_policy") != "closed":
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainBlocked, "a", A, "b", B, "rule", rule))
	default:
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainNoRule, "a", A, "b", B))
	}
	if deniedHere {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextExplainLocalDeny, "a", A, "b", B))
	}
	if cli.GetStr(r, "decision") != "allowed" && aclLocalAllows(pairs, cli.GetStr(frm, "aid"), cli.GetStr(to, "aid")) {
		fmt.Fprintln(s.Out, "  "+strings.Trim(cli.MeshTextPeersLocalAllow, " ·"))
	}
	return 0, nil
}
