package meshcmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// CellDeny is `mesh cell deny <mesh> <cell> [--yes] [--no-browser] [--wait]` (amdx's cmd_mesh_cell_admin deny).
func CellDeny(s cli.Streams, argv []string) (int, error) {
	return cellAdmin(s, "deny", argv)
}

// CellRevoke is `mesh cell revoke <mesh> <cell> [--yes] [--no-browser] [--wait]` (amdx's cmd_mesh_cell_admin revoke).
func CellRevoke(s cli.Streams, argv []string) (int, error) {
	return cellAdmin(s, "revoke", argv)
}

func cellAdmin(s cli.Streams, verb string, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " mesh cell " + verb,
		Bools: []string{"--yes", "--no-browser", "--wait"},
		Pos:   []string{"mesh", "cell"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := adminGuard(verb + " a cell"); err != nil {
		return 0, err
	}
	noBrowser, wait := a.Bool("--no-browser"), a.Bool("--wait")
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
		callOpts{noBrowser: noBrowser, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	mname := cli.GetStr(card, "name")
	if mname == "" {
		mname = mid
	}
	_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/instances", cli.CellAdminListCellsWhat, nil,
		callOpts{noBrowser: noBrowser, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	var rows []cli.Obj
	if iv, ok := cli.Get(r, "instances"); ok {
		for _, x := range asList(iv) {
			if o, ok := x.(cli.Obj); ok && cli.GetStr(o, "instance_id") != "" {
				rows = append(rows, o)
			}
		}
	}
	people := map[string]string{}
	if members, merr := memberRows(cli.Streams{Out: io.Discard, Err: io.Discard}, mid, noBrowser, wait); merr == nil {
		for _, m := range members {
			people[cli.GetStr(m, "member_id")] = whoMember(m)
		}
	}
	cellArg, _, err := cli.SplitCellAtMesh(*a.P("cell"), *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	if verb == "deny" {
		ref := strings.TrimSpace(cellArg)
		var pending, other []cli.Obj
		hasPendingRef := false
		for _, row := range rows {
			iid, nm := cli.GetStr(row, "instance_id"), cli.GetStr(row, "name")
			if cli.GetStr(row, "status") == "pending" {
				pending = append(pending, row)
				if iid == ref || nm == ref {
					hasPendingRef = true
				}
			} else if iid == ref || nm == ref {
				other = append(other, row)
			}
		}
		if len(other) > 0 && !hasPendingRef {
			oName := cli.GetStr(other[0], "name")
			if oName == "" {
				oName = "?"
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAdmTextNotPending,
				"cell", cli.Show(oName, 48), "iid", cli.GetStr(other[0], "instance_id"),
				"prog", cli.Prog, "mesh_id", mid))
		}
		rows = pending
	}
	row, err := aclPick(cellArg, mid, rows, people, func(iid string) string {
		return fmt.Sprintf("%s mesh cell %s %s %s", cli.Prog, verb, mid, iid)
	})
	if err != nil {
		return 0, err
	}
	rName := cli.GetStr(row, "name")
	if rName == "" {
		rName = "?"
	}
	iid := cli.GetStr(row, "instance_id")
	cellShown := cli.Show(rName, 48)
	meshClean := cli.Clean(mname, 64)

	confirmTmpl := cli.CellAdmTextConfirmRevoke
	doneTmpl := cli.CellAdmTextDoneRevoke
	if verb == "deny" {
		confirmTmpl = cli.CellAdmTextConfirmDeny
		doneTmpl = cli.CellAdmTextDoneDeny
	}
	prompt := cli.Format(confirmTmpl, "cell", cellShown, "iid", iid, "mesh", meshClean)
	confirmed, err := confirmPrompt(s, prompt, a.Bool("--yes"))
	if err != nil {
		return 0, err
	}
	if !confirmed {
		fmt.Fprintln(s.Out, cli.AdminTextNotDone)
		return 1, nil
	}
	path := "/meshes/" + cli.Q(mid) + "/instances/" + cli.Q(iid)
	if verb == "revoke" {
		_, _, rc, ok, err = callWithHuman(s, "DELETE", path, cli.CellAdminRevokeWhat, nil,
			callOpts{noBrowser: noBrowser, wait: wait})
	} else {
		_, _, rc, ok, err = callWithHuman(s, "POST", path+"/deny", cli.CellAdminDenyWhat, nil,
			callOpts{noBrowser: noBrowser, wait: wait})
	}
	if err != nil || !ok {
		return rc, err
	}
	fmt.Fprintln(s.Out, cli.Format(doneTmpl, "cell", cellShown, "iid", iid, "mesh", meshClean))
	return 0, nil
}

// CellApprove is `mesh cell approve <mesh> <cell> [--no-browser] [--wait]` (amdx's cmd_mesh_cell_approve).
func CellApprove(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " mesh cell approve",
		Bools: []string{"--no-browser", "--wait"},
		Pos:   []string{"mesh", "cell"},
	}, argv)
	if err != nil {
		return 0, err
	}
	noBrowser, wait := a.Bool("--no-browser"), a.Bool("--wait")
	noBrowserReason := ""
	if marker := inHarness(); marker != "" {
		noBrowser = true
		noBrowserReason = cli.Format(cli.CellAdmTextHarnessNoBrowser, "marker", marker)
	}
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
		callOpts{noBrowser: noBrowser, noBrowserReason: noBrowserReason, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	mname := cli.GetStr(card, "name")
	if mname == "" {
		mname = mid
	}
	mnameClean := cli.Clean(mname, 64)
	_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/instances", cli.CellAdminListCellsWhat, nil,
		callOpts{noBrowser: noBrowser, noBrowserReason: noBrowserReason, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	var rows []cli.Obj
	if iv, ok := cli.Get(r, "instances"); ok {
		for _, x := range asList(iv) {
			if o, ok := x.(cli.Obj); ok && cli.GetStr(o, "instance_id") != "" {
				rows = append(rows, o)
			}
		}
	}
	cellArg, _, err := cli.SplitCellAtMesh(*a.P("cell"), *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	ref := strings.TrimSpace(cellArg)
	var pending []cli.Obj
	for _, row := range rows {
		if cli.GetStr(row, "status") == "pending" {
			pending = append(pending, row)
		}
	}
	named := func(row cli.Obj) bool {
		if cli.GetStr(row, "instance_id") == ref {
			return true
		}
		nm := cli.GetStr(row, "name")
		return nm != "" && !hasHidden(ref) && nameKey(nm) == nameKey(ref)
	}
	hasPendingNamed := false
	for _, row := range pending {
		if named(row) {
			hasPendingNamed = true
			break
		}
	}
	if !hasPendingNamed {
		var other []cli.Obj
		for _, row := range rows {
			if cli.GetStr(row, "status") != "pending" && named(row) {
				other = append(other, row)
			}
		}
		if len(other) > 0 {
			o := other[0]
			oName := cli.GetStr(o, "name")
			if oName == "" {
				oName = "?"
			}
			allReserved := true
			for _, x := range other {
				if cli.GetStr(x, "status") != "reserved" {
					allReserved = false
					break
				}
			}
			if allReserved {
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAdmTextApproveNotStarted,
					"cell", cli.Show(oName, 48), "iid", cli.GetStr(o, "instance_id"),
					"mesh", mnameClean, "prog", cli.Prog))
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAdmTextApproveNotPending,
				"cell", cli.Show(oName, 48), "iid", cli.GetStr(o, "instance_id"),
				"mesh", mnameClean, "prog", cli.Prog))
		}
	}
	people := map[string]string{}
	if members, merr := memberRows(cli.Streams{Out: io.Discard, Err: io.Discard}, mid, noBrowser, wait); merr == nil {
		for _, m := range members {
			people[cli.GetStr(m, "member_id")] = whoMember(m)
		}
	}
	row, err := aclPick(cellArg, mid, pending, people, func(iid string) string {
		return fmt.Sprintf("%s mesh cell approve %s %s", cli.Prog, mid, iid)
	})
	if err != nil {
		return 0, err
	}
	rName := cli.GetStr(row, "name")
	if rName == "" {
		rName = "?"
	}
	iid := cli.GetStr(row, "instance_id")
	cellShown := cli.Show(rName, 48)
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	okCodes := map[int]bool{202: true, 403: true, 404: true, 409: true}
	st, resp, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/instances/"+cli.Q(iid)+"/approve",
		cli.CellApproveWhat, nil, callOpts{okCodes: okCodes, noBrowser: noBrowser, noBrowserReason: noBrowserReason, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	errCode, _ := cli.ServerError(resp)
	if st == 202 && isObj(resp) && cli.GetStr(resp, "confirm_url") != "" {
		resp = syntheticNeedsSignin(cli.GetStr(resp, "confirm_url"))
		st = 409
		errCode = "needs_signin"
	}
	if st == 409 && errCode == "needs_signin" {
		out := map[string]string{}
		closing := cli.Format(cli.CellAdmTextApproveConfirm, "cell", cellShown, "mesh", mnameClean)
		hrc, _ := humanStepReason(s, st, resp, cli.CellApproveWhat, base, noBrowser, noBrowserReason, wait, out, closing)
		if hrc == 0 {
			fmt.Fprintln(s.Out, cli.Format(cli.CellAdmTextApproveDone, "cell", cellShown, "iid", iid, "mesh", mnameClean))
		} else if out["status"] == "failed" {
			fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.CellAdmTextApproveFailed, "cell", cellShown, "iid", iid, "mesh", mnameClean))
		}
		return hrc, nil
	}
	type scKey struct {
		st   int
		code string
	}
	special := map[scKey]string{
		{403, "mesh_role_required"}:   cli.CellAdmTextApproveNotAdmin,
		{409, "instance_not_pending"}: cli.CellAdmTextApproveGone,
		{404, "instance_not_found"}:   cli.CellAdmTextApproveGone,
		{409, "mesh_archived"}:        cli.CellAdmTextApproveArchived,
		{409, "merge_pending"}:        cli.CellAdmTextApproveFrozen,
	}
	if tmpl, found := special[scKey{st, errCode}]; found {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(tmpl, "cell", cellShown, "iid", iid, "mesh", mnameClean))
		return 1, nil
	}
	session, _ := cli.MeshSession(s)
	return meshErr(s, st, resp, cli.CellApproveWhat, session), nil
}
