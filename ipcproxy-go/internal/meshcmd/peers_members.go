package meshcmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Members is `mesh members <mesh> [--status S] [--json]` (amdx's cmd_mesh_members).
func Members(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh members"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--json", "--no-browser"},
		Vals:  []string{"--status"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--status", a.Val("--status"), "active", "suspended", "left", "removed"); err != nil {
		return 0, err
	}
	if !a.Bool("--json") {
		return jsonOnly(s, "mesh members"), nil
	}
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	var out []any
	cursor := ""
	statusVal := ""
	if v := a.Val("--status"); v != nil {
		statusVal = *v
	}
	for page := 0; page < 50; page++ {
		q := [][2]string{{"limit", "100"}}
		if statusVal != "" {
			q = append(q, [2]string{"status", statusVal})
		}
		if cursor != "" {
			q = append(q, [2]string{"cursor", cursor})
		}
		_, r, rc, ok, err := call(s, "GET", "/meshes/"+cli.Q(mid)+"/members?"+urlencode(q), cli.MeshListMembersWhat, nil)
		if err != nil || !ok {
			return rc, err
		}
		if !isObj(r) {
			return meshErr(s, 0, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "server_error"}, {K: "message", V: cli.HTTPNotServerText}}}}, cli.MeshListMembersWhat, ""), nil
		}
		if ms, _ := cli.Get(r, "members"); ms != nil {
			if arr, ok := ms.([]any); ok {
				for _, m := range arr {
					if isObj(m) {
						out = append(out, m)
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
		out = []any{}
	}
	s.PrintJSONIndent1(cli.Obj{{K: "members", V: out}})
	return 0, nil
}

// Peers is `mesh peers <mesh> [--cell C] [--json]` (amdx's cmd_mesh_peers / _mesh_peers_json).
func Peers(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " mesh peers",
		Bools: []string{"--json", "--no-browser"},
		Vals:  []string{"--cell"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if !a.Bool("--json") {
		return jsonOnly(s, "mesh peers"), nil
	}
	ref := *a.P("mesh")
	cellFlag := ""
	if v := a.Val("--cell"); v != nil {
		splitCell, _, serr := cli.SplitCellAtMesh(*v, ref)
		if serr != nil {
			return 0, serr
		}
		cellFlag = splitCell
	}
	return cli.RunJSON(s, func(js cli.Streams) (int, error) {
		if !cli.HaveToken() {
			mid := meshRefToIDLocal(js, ref)
			js.PrintJSON(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "mesh_id", V: mid},
				{K: "peers", V: []any{}},
			})
			return 0, nil
		}
		mid, err := resolveIDForJSON(js, ref)
		if err != nil {
			return 0, err
		}
		base, tok, err := jsonSignin(js, "meshes")
		if err != nil {
			return 0, err
		}
		rcard := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid), Token: tok, Timeout: 20 * time.Second})
		card, ok := rcard.Body.(cli.Obj)
		if rcard.Status != 200 || !ok {
			return 0, jsonServerRefusal(cli.MeshPolicyReadMeshWhat, base, rcard.Status, rcard.Body)
		}
		me := cli.GetStr(card, "my_member_id")
		rinst := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid) + "/instances", Token: tok, Timeout: 20 * time.Second})
		instDoc, ok := rinst.Body.(cli.Obj)
		if rinst.Status != 200 || !ok {
			return 0, jsonServerRefusal(cli.CellAdminListCellsWhat, base, rinst.Status, rinst.Body)
		}
		var instObjs []cli.Obj
		if raw, _ := cli.Get(instDoc, "instances"); raw != nil {
			if arr, ok := raw.([]any); ok {
				for _, item := range arr {
					if o, ok := item.(cli.Obj); ok {
						instObjs = append(instObjs, o)
					}
				}
			}
		}
		var states map[string]peerACLState
		if _, hasPolicyRev := cli.Get(card, "policy_rev"); hasPolicyRev {
			var withID []cli.Obj
			for _, o := range instObjs {
				if cli.GetStr(o, "instance_id") != "" {
					withID = append(withID, o)
				}
			}
			states = aclPeerStates(cellFlag, mid, base, tok, withID, card)
		}
		peers := make([]any, 0, len(instObjs))
		for _, i := range instObjs {
			iidVal, _ := cli.Get(i, "instance_id")
			nameVal, _ := cli.Get(i, "name")
			aidVal, _ := cli.Get(i, "aid")
			var tierVal any
			if t := cli.GetStr(i, "isolation"); t != "" {
				tierVal = t
			}
			stateVal := cli.GetStr(i, "status")
			if stateVal == "" {
				stateVal = "unknown"
			}
			ownVal := me != "" && cli.GetStr(i, "member_id") == me
			tags := []any{}
			rawTags, hasTags := cli.Get(i, "tags")
			if hasTags {
				if arr, ok := rawTags.([]any); ok {
					for _, tv := range arr {
						if ts, ok := tv.(string); ok && meshTagRE.MatchString(ts) {
							tags = append(tags, ts)
						}
					}
				}
			}
			row := cli.Obj{
				{K: "instance_id", V: iidVal},
				{K: "name", V: nameVal},
				{K: "aid", V: aidVal},
				{K: "tier", V: tierVal},
				{K: "state", V: stateVal},
				{K: "own", V: ownVal},
				{K: "tags", V: tags},
			}
			if !hasTags {
				if tc, hasTC := cli.Get(i, "tag_count"); hasTC {
					if n, ok := pyInt(tc); ok {
						row = row.Set("tag_count", n)
					}
				}
			}
			if pres, hasPres := cli.Get(i, "presence"); hasPres {
				if ps, ok := pres.(string); ok {
					row = row.Set("presence", ps)
				}
			}
			if iid := cli.GetStr(i, "instance_id"); iid != "" && states != nil {
				if stt, ok := states[iid]; ok {
					acc := stt.access
					if acc != "allowed" && acc != "blocked" {
						acc = "unknown"
					}
					row = row.Set("access", acc)
					if stt.blockedBy != "" {
						row = row.Set("blocked_by", stt.blockedBy)
					}
					if stt.localAllow {
						row = row.Set("local_allow", true)
					}
				}
			}
			peers = append(peers, row)
		}
		js.PrintJSON(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "mesh_id", V: mid},
			{K: "peers", V: peers},
		})
		return 0, nil
	}), nil
}

func meshRefToIDLocal(s cli.Streams, ref string) string {
	if MeshIDRE.MatchString(ref) {
		return ref
	}
	if lst, err := cli.CellsList(s); err == nil {
		for _, c := range lst.Cells {
			if c.MeshName == ref && MeshIDRE.MatchString(c.MeshID) {
				return c.MeshID
			}
		}
	}
	return ref
}

func resolveIDForJSON(s cli.Streams, ref string) (string, error) {
	if MeshIDRE.MatchString(ref) {
		return ref, nil
	}
	if !MeshRegNameRE.MatchString(ref) {
		return "", &cli.Refusal{Code: "bad_mesh",
			Message: fmt.Sprintf(cli.MeshResolveNeitherText, cli.Prog, quoteRepr(cli.ScrubSecrets(cli.Clean(ref, 64))))}
	}
	base, tok, err := jsonSignin(s, "meshes")
	if err != nil {
		return "", err
	}
	r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes?q=" + cli.Q(ref) + "&limit=100", Token: tok, Timeout: 20 * time.Second})
	if r.Status != 200 || !isObj(r.Body) {
		return "", jsonServerRefusal(cli.MeshLookupWhat, base, r.Status, r.Body)
	}
	var hits []cli.Obj
	if ms, _ := cli.Get(r.Body, "meshes"); ms != nil {
		if arr, ok := ms.([]any); ok {
			for _, m := range arr {
				if o, ok := m.(cli.Obj); ok && cli.GetStr(o, "name") == ref {
					hits = append(hits, o)
				}
			}
		}
	}
	if len(hits) == 1 && MeshIDRE.MatchString(cli.GetStr(hits[0], "mesh_id")) {
		return cli.GetStr(hits[0], "mesh_id"), nil
	}
	if len(hits) == 0 {
		return "", &cli.Refusal{Code: "not_found", Message: fmt.Sprintf(cli.MeshResolveNoneText, cli.Prog, quoteRepr(ref))}
	}
	ids := make([]string, len(hits))
	for i, h := range hits {
		ids[i] = cli.Clean(cli.GetStr(h, "mesh_id"), 40)
	}
	return "", &cli.Refusal{Code: "ambiguous", Message: fmt.Sprintf(cli.MeshResolveSeveralText, cli.Prog, quoteRepr(ref)) + strings.Join(ids, ", ")}
}

type peerACLState struct {
	access     string
	blockedBy  string
	localAllow bool
}

func aclPeerStates(cellFlag, mid, base, token string, rows []cli.Obj, card cli.Obj) map[string]peerACLState {
	if cli.GetStr(card, "policy_mode") == "grants" {
		return aclPeerStatesGrants(cellFlag, mid, base, token, rows, card)
	}
	me := cli.GetStr(card, "my_member_id")
	doc, err := aclPages(base, token, "/meshes/"+cli.Q(mid)+"/policy/effective", "cells", "policy", 1000)
	if err != nil {
		return nil
	}
	groups := map[string]string{}
	hasGroup := map[string]bool{}
	if cs, _ := cli.Get(doc, "cells"); cs != nil {
		if arr, ok := cs.([]any); ok {
			for _, item := range arr {
				if o, ok := item.(cli.Obj); ok {
					if iid := cli.GetStr(o, "instance_id"); iid != "" {
						if gv, ok := cli.Get(o, "group_id"); ok && gv != nil {
							groups[iid] = fmt.Sprint(gv)
							hasGroup[iid] = true
						}
					}
				}
			}
		}
	}
	ref := pickPeerRefCell(cellFlag, mid, rows, me)
	if ref == nil {
		return nil
	}
	refIID := cli.GetStr(ref, "instance_id")
	refAID := cli.GetStr(ref, "aid")
	_, pairs := aclHostRules(mid, rows, me)
	role := cli.GetStr(card, "role")
	admin := role == "owner" || role == "admin"
	out := map[string]peerACLState{}
	for _, r := range rows {
		iid := cli.GetStr(r, "instance_id")
		if iid == refIID {
			continue
		}
		if cli.GetStr(r, "status") != "active" {
			out[iid] = peerACLState{access: "unknown"}
			continue
		}
		if aclLocalDenies(pairs, refAID, cli.GetStr(r, "aid")) {
			out[iid] = peerACLState{access: "blocked", blockedBy: "local_deny"}
			continue
		}
		if hasGroup[refIID] && hasGroup[iid] && groups[iid] == groups[refIID] {
			out[iid] = peerACLState{access: "allowed"}
			continue
		}
		bothOwn := me != "" && cli.GetStr(r, "member_id") == me
		st := peerACLState{access: "blocked"}
		if admin || bothOwn {
			st.blockedBy = "no_rule"
		}
		if aclLocalAllows(pairs, refAID, cli.GetStr(r, "aid")) {
			st.localAllow = true
		}
		out[iid] = st
	}
	return out
}

func aclPeerStatesGrants(cellFlag, mid, base, token string, rows []cli.Obj, card cli.Obj) map[string]peerACLState {
	me := cli.GetStr(card, "my_member_id")
	ref := pickPeerRefCell(cellFlag, mid, rows, me)
	if ref == nil {
		return nil
	}
	doc, err := aclPages(base, token, "/meshes/"+cli.Q(mid)+"/policy/effective?view=pairs", "rows", "policy", 100)
	if err != nil {
		return nil
	}
	refIID := cli.GetStr(ref, "instance_id")
	refAID := cli.GetStr(ref, "aid")
	var pairRow cli.Obj
	if rs, _ := cli.Get(doc, "rows"); rs != nil {
		if arr, ok := rs.([]any); ok {
			for _, item := range arr {
				if o, ok := item.(cli.Obj); ok && cli.GetStr(o, "src") == refIID {
					pairRow = o
					break
				}
			}
		}
	}
	allowed := map[string]bool{}
	if outs, _ := cli.Get(pairRow, "out"); outs != nil {
		if arr, ok := outs.([]any); ok {
			for _, item := range arr {
				if o, ok := item.(cli.Obj); ok {
					caps, _ := cli.Get(o, "caps")
					if containsStr(strList(caps), "message") {
						allowed[cli.GetStr(o, "dst")] = true
					}
				}
			}
		}
	}
	blocked := map[string]string{}
	if bs, _ := cli.Get(pairRow, "blocked"); bs != nil {
		if arr, ok := bs.([]any); ok {
			for _, item := range arr {
				if o, ok := item.(cli.Obj); ok {
					blocked[cli.GetStr(o, "dst")] = cli.GetStr(o, "by")
				}
			}
		}
	}
	_, pairs := aclHostRules(mid, rows, me)
	role := cli.GetStr(card, "role")
	admin := role == "owner" || role == "admin"
	out := map[string]peerACLState{}
	for _, r := range rows {
		iid := cli.GetStr(r, "instance_id")
		if iid == refIID {
			continue
		}
		if cli.GetStr(r, "status") != "active" {
			out[iid] = peerACLState{access: "unknown"}
			continue
		}
		if aclLocalDenies(pairs, refAID, cli.GetStr(r, "aid")) {
			out[iid] = peerACLState{access: "blocked", blockedBy: "local_deny"}
			continue
		}
		if allowed[iid] {
			out[iid] = peerACLState{access: "allowed"}
			continue
		}
		bothOwn := me != "" && cli.GetStr(r, "member_id") == me
		if !(admin || bothOwn) {
			out[iid] = peerACLState{access: "blocked"}
			continue
		}
		by := blocked[iid]
		if by == "" {
			by = "no_rule"
		}
		out[iid] = peerACLState{access: "blocked", blockedBy: by}
	}
	return out
}

func pickPeerRefCell(cellFlag, mid string, rows []cli.Obj, me string) cli.Obj {
	var mine []cli.Obj
	for _, r := range rows {
		if me != "" && cli.GetStr(r, "member_id") == me && cli.GetStr(r, "status") == "active" {
			mine = append(mine, r)
		}
	}
	if cellFlag != "" {
		pool := mine
		if len(pool) == 0 {
			pool = rows
		}
		picked, err := aclPick(cellFlag, mid, pool, map[string]string{}, func(iid string) string {
			return cli.Prog + " mesh peers " + mid + " --cell " + iid
		})
		if err != nil {
			return nil
		}
		return picked
	}
	if len(mine) == 1 {
		return mine[0]
	}
	return nil
}
