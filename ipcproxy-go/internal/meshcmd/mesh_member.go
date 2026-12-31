package meshcmd

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func memberNames(m cli.Obj) []string {
	var out []string
	if v := cli.GetStr(m, "display_name"); v != "" {
		out = append(out, v)
	}
	if v := cli.GetStr(m, "uid_h"); v != "" {
		out = append(out, v)
	}
	return out
}

func memberPick(s cli.Streams, ref, mid, meshName, action string) (cli.Obj, error) {
	rows, err := memberRows(s, mid, false, false)
	if err != nil {
		return nil, err
	}
	ref = strings.TrimSpace(ref)
	shownRef := quoteRepr(cli.Show(ref, 64))
	cleanMesh := cli.Clean(meshName, 64)
	if strings.HasPrefix(ref, "mbr_") {
		for _, m := range rows {
			if cli.GetStr(m, "member_id") == ref {
				return m, nil
			}
		}
		return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextUnknown,
			"ref!r", shownRef, "mesh", cleanMesh, "prog", cli.Prog, "mesh_id", mid))
	}
	if ref == "" {
		return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextUnknown,
			"ref!r", shownRef, "mesh", cleanMesh, "prog", cli.Prog, "mesh_id", mid))
	}
	if hasHidden(ref) {
		return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextHidden,
			"ref!r", shownRef, "mesh", cleanMesh, "prog", cli.Prog, "mesh_id", mid))
	}
	k := nameKey(ref)
	var hits, exact []cli.Obj
	for _, m := range rows {
		ns := memberNames(m)
		matchedKey := false
		matchedExact := false
		for _, n := range ns {
			if nameKey(n) == k {
				matchedKey = true
			}
			if n == ref {
				matchedExact = true
			}
		}
		if matchedKey {
			hits = append(hits, m)
			if matchedExact {
				exact = append(exact, m)
			}
		}
	}
	if len(hits) == 1 && len(exact) == 1 {
		return exact[0], nil
	}
	if len(hits) == 0 {
		return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextUnknown,
			"ref!r", shownRef, "mesh", cleanMesh, "prog", cli.Prog, "mesh_id", mid))
	}
	lim := len(hits)
	if lim > 20 {
		lim = 20
	}
	lines := make([]string, 0, lim)
	for _, m := range hits[:lim] {
		lines = append(lines, fmt.Sprintf("  %s mesh member %s %s %s\n      # %s",
			cli.Prog, mid, action, cli.GetStr(m, "member_id"), whoMember(m)))
	}
	return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextAmbiguous,
		"ref!r", shownRef, "mesh", cleanMesh, "prog", cli.Prog, "mesh_id", mid,
		"n", strconv.Itoa(len(hits)), "lines", strings.Join(lines, "\n")))
}

// Member is `mesh member <mesh> suspend|remove <member> [--yes]` (amdx's cmd_mesh_member).
func Member(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh member"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--yes"},
		Pos:   []string{"mesh", "action", "member"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "action", a.P("action"), "suspend", "remove"); err != nil {
		return 0, err
	}
	action := *a.P("action")
	if err := adminGuard(action + " a member"); err != nil {
		return 0, err
	}
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil, callOpts{})
	if err != nil || !ok {
		return rc, err
	}
	mname := cli.GetStr(card, "name")
	if mname == "" {
		mname = mid
	}
	m, err := memberPick(s, *a.P("member"), mid, mname, action)
	if err != nil {
		return 0, err
	}
	who := whoMember(m)
	cleanMesh := cli.Clean(mname, 64)
	if cli.GetStr(m, "role") == "owner" {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextOwner, "who", who, "mesh", cleanMesh))
	}
	confirmText := cli.MemberTextConfirmSuspend
	doneText := cli.MemberTextDoneSuspend
	if action == "remove" {
		confirmText = cli.MemberTextConfirmRemove
		doneText = cli.MemberTextDoneRemove
	}
	confirmed, err := confirmPrompt(s, cli.Format(confirmText, "who", who, "mesh", cleanMesh), a.Bool("--yes"))
	if err != nil {
		return 0, err
	}
	if !confirmed {
		fmt.Fprintln(s.Out, cli.AdminTextNotDone)
		return 1, nil
	}
	path := "/meshes/" + cli.Q(mid) + "/members/" + cli.Q(cli.GetStr(m, "member_id"))
	okCodes := map[int]bool{200: true, 201: true, 204: true, 403: true}
	var st int
	var r any
	var what string
	if action == "suspend" {
		what = cli.MemberSuspendWhat
		st, r, rc, ok, err = callWithHuman(s, "PATCH", path, what, cli.Obj{{K: "status", V: "suspended"}}, callOpts{okCodes: okCodes})
	} else {
		what = cli.MemberRemoveWhat
		st, r, rc, ok, err = callWithHuman(s, "DELETE", path, what, nil, callOpts{okCodes: okCodes})
	}
	if err != nil || !ok {
		return rc, err
	}
	if st == 403 {
		if code, _ := cli.ServerError(r); code == "owner_required" {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MemberTextOwnerRequired, "mesh", cleanMesh, "action", action))
		}
		session, _ := cli.MeshSession(s)
		return meshErr(s, st, r, what, session), nil
	}
	fmt.Fprintln(s.Out, cli.Format(doneText, "who", who, "mesh", cleanMesh))
	return 0, nil
}
