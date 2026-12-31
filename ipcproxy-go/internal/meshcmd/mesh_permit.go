package meshcmd

import (
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Permit is `mesh permit <mesh> <from> <to> [--both|--one-way|--none|--default] [--no-replies]
// [--remove|--block|--unblock] [--no-wait] [--json] [--no-browser] [--wait]` (amdx's cmd_mesh_permit).
func Permit(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh permit"
	a, err := cli.Parse(cli.Spec{
		Prog: prog,
		Bools: []string{"--both", "--one-way", "--none", "--default", "--no-replies",
			"--remove", "--block", "--unblock", "--no-wait", "--json", "--no-browser", "--wait"},
		Pos: []string{"mesh", "from", "to"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := checkMutex(prog, a, "--both", "--one-way", "--none", "--default"); err != nil {
		return 0, err
	}
	if err := checkMutex(prog, a, "--remove", "--block", "--unblock"); err != nil {
		return 0, err
	}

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
	card, err := aclGet(base, token, "/meshes/"+cli.Q(mid), cli.MeshPolicyReadMeshWhat, "")
	if err != nil {
		return 0, err
	}
	mname := cli.GetStr(card, "name")
	if mname == "" {
		mname = mid
	}
	if err := grantsGuard(mname); err != nil {
		return 0, err
	}
	rows, err := aclInstances(base, token, mid)
	if err != nil {
		return 0, err
	}
	names := aclRoster(base, token, mid)
	pol, err := grantsPolicy(base, token, mid)
	if err != nil {
		return 0, err
	}
	frmArg, toArg := *a.P("from"), *a.P("to")
	src, err := grantsIdent(mid, frmArg, pol, rows, names)
	if err != nil {
		return 0, err
	}
	dst, err := grantsIdent(mid, toArg, pol, rows, names)
	if err != nil {
		return 0, err
	}
	show := cli.Show(mname, 64)
	opts := grantsPutOpts{
		jsonMode:  a.Bool("--json"),
		noBrowser: a.Bool("--no-browser"),
		noWait:    a.Bool("--no-wait"),
		wait:      a.Bool("--wait"),
	}

	state := ""
	switch {
	case a.Bool("--one-way"):
		state = "a_to_b"
	case a.Bool("--none"):
		state = "none"
	case a.Bool("--default"):
		state = "default"
	}
	bothCells := strings.HasPrefix(src, "cell:") && strings.HasPrefix(dst, "cell:")
	if state == "" && a.Bool("--both") && bothCells && !(a.Bool("--remove") || a.Bool("--block") || a.Bool("--unblock") || a.Bool("--no-replies")) {
		state = "both"
	}
	if state != "" {
		if !bothCells || src == dst {
			bad := toArg
			if !strings.HasPrefix(src, "cell:") {
				bad = frmArg
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextPairCells, "ref", "«"+cli.Show(bad, 64)+"»"))
		}
		A, B := "«"+cli.Show(frmArg, 64)+"»", "«"+cli.Show(toArg, 64)+"»"
		words := cli.Format(pairWords[state], "b", B)
		opts.done = func(r cli.Obj) string {
			return cli.Format(cli.MeshTextPairDone, "mesh", show, "a", A, "state", words, "n", pyStrScalar(getOrNil(r, "version")))
		}
		noReplies := a.Bool("--no-replies")
		pairCaps := []any{"message", "reply"}
		if state == "a_to_b" && noReplies {
			pairCaps = []any{"message"}
		}
		return grantsEdit(s, mid, func(doc *cli.Obj, _ cli.Obj) string {
			same := pairState(*doc, src, dst) == state
			if same && state == "a_to_b" {
				same = pairHasReply(*doc, src, dst) != noReplies
			}
			if same {
				return cli.Format(cli.MeshTextPairSame, "mesh", show, "a", A, "state", words)
			}
			setPairCaps(doc, src, dst, state, pairCaps)
			return ""
		}, opts)
	}

	pairs := [][2]string{{src, dst}}
	if a.Bool("--both") {
		pairs = append(pairs, [2]string{dst, src})
	}
	inPairs := func(x, y string) bool {
		for _, p := range pairs {
			if p[0] == x && p[1] == y {
				return true
			}
		}
		return false
	}
	caps := []any{"message", "reply"}
	if a.Bool("--no-replies") {
		caps = []any{"message"}
	}

	return grantsEdit(s, mid, func(doc *cli.Obj, _ cli.Obj) string {
		if a.Bool("--block") {
			deny := asList(getOrNil(*doc, "deny"))
			have := map[[2]string]bool{}
			for _, x := range deny {
				if d, ok := x.(cli.Obj); ok {
					have[[2]string{cli.GetStr(d, "src"), cli.GetStr(d, "dst")}] = true
				}
			}
			for _, p := range pairs {
				if !have[p] {
					deny = append(deny, cli.Obj{{K: "src", V: p[0]}, {K: "dst", V: p[1]}})
					have[p] = true
				}
			}
			if deny == nil {
				deny = []any{}
			}
			*doc = doc.Set("deny", deny)
			return ""
		}
		if a.Bool("--unblock") {
			deny := asList(getOrNil(*doc, "deny"))
			kept := make([]any, 0, len(deny))
			for _, x := range deny {
				if d, ok := x.(cli.Obj); ok && inPairs(cli.GetStr(d, "src"), cli.GetStr(d, "dst")) {
					continue
				}
				kept = append(kept, x)
			}
			*doc = doc.Set("deny", kept)
			if len(kept) == len(deny) {
				return cli.Format(cli.MeshTextPermitUnblockNothing, "mesh", show, "a", frmArg, "b", toArg)
			}
			return ""
		}
		grants := asList(getOrNil(*doc, "grants"))
		kept := make([]any, 0, len(grants))
		for _, x := range grants {
			if g, ok := x.(cli.Obj); ok && inPairs(cli.GetStr(g, "src"), cli.GetStr(g, "dst")) {
				continue
			}
			kept = append(kept, x)
		}
		if a.Bool("--remove") {
			*doc = doc.Set("grants", kept)
			if len(kept) == len(grants) {
				return cli.Format(cli.MeshTextPermitNothing, "mesh", show, "a", frmArg, "b", toArg)
			}
			return ""
		}
		for _, p := range pairs {
			kept = append(kept, cli.Obj{{K: "src", V: p[0]}, {K: "dst", V: p[1]}, {K: "cap", V: caps}})
		}
		*doc = doc.Set("grants", kept)
		return ""
	}, opts)
}
