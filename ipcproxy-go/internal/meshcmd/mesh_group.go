package meshcmd

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func grantsNames(base, token, mid string) map[string]string {
	out := map[string]string{}
	rows, err := aclInstances(base, token, mid)
	if err != nil {
		return out
	}
	for _, r := range rows {
		if iid := cli.GetStr(r, "instance_id"); iid != "" {
			out[iid] = cli.GetStr(r, "name")
		}
	}
	return out
}

func groupListStrings(v any) []string {
	arr := asList(v)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sortedUniqueAnys(ss []string) []any {
	seen := map[string]bool{}
	uniq := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			uniq = append(uniq, s)
		}
	}
	sort.Strings(uniq)
	out := make([]any, len(uniq))
	for i, s := range uniq {
		out[i] = s
	}
	return out
}

// Group is `mesh group <mesh> [list|show|create|add|remove|delete] [name] [cells...] [--no-wait] [--json] [--no-browser]`
// (amdx's cmd_mesh_group).
func Group(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh group"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--no-wait", "--json", "--no-browser"},
		Pos:   []string{"mesh", "action?", "name?", "cells*"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "action", a.P("action"), "list", "show", "create", "add", "remove", "delete"); err != nil {
		return 0, err
	}
	action := "list"
	if act := a.P("action"); act != nil && *act != "" {
		action = *act
	}
	name := ""
	if np := a.P("name"); np != nil {
		name = *np
	}
	cellArgs := a.PList("cells")

	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	token, err := cli.MeshSession(s)
	if err != nil {
		return 0, err
	}

	if action == "list" || action == "show" {
		card, err := aclGet(base, token, "/meshes/"+cli.Q(mid), cli.MeshPolicyReadMeshWhat, "")
		if err != nil {
			return 0, err
		}
		pol, err := grantsPolicy(base, token, mid)
		if err != nil {
			return 0, err
		}
		doc := ensureDocDefaults(getOrNil(pol, "document"))
		groups, _ := getOrNil(doc, "groups").(cli.Obj)
		if groups == nil {
			groups = cli.Obj{}
		}
		grants := asList(getOrNil(doc, "grants"))
		mname := cli.GetStr(card, "name")
		if mname == "" {
			mname = mid
		}
		show := cli.Show(mname, 64)

		if a.Bool("--json") {
			sel := groups
			rc := 0
			if action == "show" {
				if v, ok := groups.Get(name); ok && name != "" {
					sel = cli.Obj{{K: name, V: v}}
				} else {
					sel = cli.Obj{}
					rc = 1
				}
			}
			s.PrintJSON(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "mesh_id", V: mid},
				{K: "groups", V: sel},
			})
			return rc, nil
		}
		if action == "show" {
			v, ok := groups.Get(name)
			if name == "" || !ok {
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupMissing,
					"mesh", show, "name", cli.Show(name, 64), "prog", cli.Prog))
			}
			names := grantsNames(base, token, mid)
			mem := groupListStrings(v)
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGroupLine,
				"name", cli.Show(name, 64), "n", strconv.Itoa(len(mem)), "rules", ""))
			for _, c := range mem {
				id := c
				if len(c) > 5 && c[:5] == "cell:" {
					id = c[5:]
				}
				disp := names[id]
				if disp == "" {
					disp = id
				}
				fmt.Fprintf(s.Out, "    %s  %s\n", cli.Show(disp, 64), cli.Clean(id, 40))
			}
			return 0, nil
		}
		if len(groups) == 0 {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGroupNone, "mesh", show))
			return 0, nil
		}
		keys := make([]string, 0, len(groups))
		byKey := map[string][]string{}
		for _, kv := range groups {
			keys = append(keys, kv.K)
			byKey[kv.K] = groupListStrings(kv.V)
		}
		sort.Strings(keys)
		for _, g := range keys {
			n := 0
			gref := "group:" + g
			for _, x := range grants {
				if o, ok := x.(cli.Obj); ok {
					if cli.GetStr(o, "src") == gref || cli.GetStr(o, "dst") == gref {
						n++
					}
				}
			}
			rules := ""
			if n > 0 {
				rules = cli.Format(cli.MeshTextGroupRules, "n", strconv.Itoa(n))
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextGroupLine,
				"name", cli.Show(g, 64), "n", strconv.Itoa(len(byKey[g])), "rules", rules))
		}
		return 0, nil
	}

	if !meshGroupNameRE.MatchString(name) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupBadName, "name", cli.Show(name, 64)))
	}
	var cells []string
	if len(cellArgs) > 0 {
		rows, err := aclInstances(base, token, mid)
		if err != nil {
			return 0, err
		}
		names := aclRoster(base, token, mid)
		for _, c := range cellArgs {
			picked, err := aclPick(c, mid, rows, names, func(iid string) string {
				return fmt.Sprintf("%s mesh group %s %s %s %s", cli.Prog, mid, action, name, iid)
			})
			if err != nil {
				return 0, err
			}
			cells = append(cells, "cell:"+cli.GetStr(picked, "instance_id"))
		}
	}

	opts := grantsPutOpts{
		jsonMode:  a.Bool("--json"),
		noBrowser: a.Bool("--no-browser"),
		noWait:    a.Bool("--no-wait"),
	}
	return grantsEditE(s, mid, func(doc *cli.Obj, pol cli.Obj) (string, error) {
		pm := cli.GetStr(pol, "mesh_id")
		if pm == "" {
			pm = mid
		}
		show := cli.Show(pm, 64)
		groups, _ := getOrNil(*doc, "groups").(cli.Obj)
		if groups == nil {
			groups = cli.Obj{}
		}
		if action == "create" {
			if _, exists := groups.Get(name); exists {
				return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupExists,
					"mesh", show, "name", name, "prog", cli.Prog))
			}
			groups = groups.Set(name, sortedUniqueAnys(cells))
			*doc = doc.Set("groups", groups)
			return "", nil
		}
		curVal, exists := groups.Get(name)
		if !exists {
			return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupMissing,
				"mesh", show, "name", name, "prog", cli.Prog))
		}
		switch action {
		case "add":
			merged := append(groupListStrings(curVal), cells...)
			groups = groups.Set(name, sortedUniqueAnys(merged))
		case "remove":
			rem := map[string]bool{}
			for _, c := range cells {
				rem[c] = true
			}
			var kept []string
			for _, c := range groupListStrings(curVal) {
				if !rem[c] {
					kept = append(kept, c)
				}
			}
			groups = groups.Set(name, sortedUniqueAnys(kept))
		case "delete":
			gref := "group:" + name
			used := 0
			for _, k := range []string{"grants", "deny", "tests"} {
				for _, x := range asList(getOrNil(*doc, k)) {
					if o, ok := x.(cli.Obj); ok {
						if cli.GetStr(o, "src") == gref || cli.GetStr(o, "dst") == gref {
							used++
						}
					}
				}
			}
			if used > 0 {
				return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextGroupInUse,
					"name", name, "n", strconv.Itoa(used), "mesh", show))
			}
			next := make(cli.Obj, 0, len(groups)-1)
			for _, kv := range groups {
				if kv.K != name {
					next = append(next, pyjson.KV{K: kv.K, V: kv.V})
				}
			}
			groups = next
		}
		*doc = doc.Set("groups", groups)
		return "", nil
	}, opts)
}
