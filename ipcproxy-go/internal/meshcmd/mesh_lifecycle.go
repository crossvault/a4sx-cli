package meshcmd

import (
	"fmt"
	"regexp"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var meshMemberIDRE = regexp.MustCompile(`^mbr_[A-Za-z0-9]{1,64}$`)

// Leave is `mesh leave <mesh> [--yes] [--no-browser]` (amdx's cmd_mesh_leave).
func Leave(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh leave"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--yes", "--no-browser"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	noBrowser := a.Bool("--no-browser")
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
		callOpts{noBrowser: noBrowser})
	if err != nil || !ok {
		return rc, err
	}
	rawName := cli.GetStr(card, "name")
	if rawName == "" {
		rawName = mid
	}
	name := cli.Clean(rawName, 64)
	confirmed, err := confirmPrompt(s, cli.Format(cli.MeshTextLeave, "a", name), a.Bool("--yes"))
	if err != nil {
		return 0, err
	}
	if !confirmed {
		fmt.Fprintln(s.Out, cli.MeshLeaveStillMemberText)
		return 1, nil
	}
	_, _, rc, ok, err = callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/leave", cli.MeshLeaveWhat, nil,
		callOpts{noBrowser: noBrowser})
	if err != nil || !ok {
		return rc, err
	}
	fmt.Fprintf(s.Out, cli.MeshLeftText+"\n", name)
	return 0, nil
}

// Archive is `mesh archive <mesh> [--yes] [--no-browser]` (amdx's cmd_mesh_archive).
func Archive(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh archive"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--yes", "--no-browser"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	noBrowser := a.Bool("--no-browser")
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
		callOpts{noBrowser: noBrowser})
	if err != nil || !ok {
		return rc, err
	}
	rawName := cli.GetStr(card, "name")
	if rawName == "" {
		rawName = mid
	}
	name := cli.Clean(rawName, 64)
	confirmed, err := confirmPrompt(s, cli.Format(cli.MeshTextArchive, "a", name), a.Bool("--yes"))
	if err != nil {
		return 0, err
	}
	if !confirmed {
		fmt.Fprintln(s.Out, cli.AdminTextNotDone)
		return 1, nil
	}
	_, _, rc, ok, err = callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/archive", cli.MeshArchiveWhat, cli.Obj{},
		callOpts{noBrowser: noBrowser})
	if err != nil || !ok {
		return rc, err
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextArchived, "a", name, "prog", cli.Prog))
	return 0, nil
}

// Restore is `mesh restore <mesh> [--no-browser] [--wait]` (amdx's cmd_mesh_restore).
func Restore(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh restore"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--no-browser", "--wait"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	noBrowser, wait := a.Bool("--no-browser"), a.Bool("--wait")
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/restore", cli.MeshRestoreWhat, nil,
		callOpts{noBrowser: noBrowser, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	rawName := cli.GetStr(r, "name")
	if rawName == "" {
		rawName = mid
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextRestored, "a", cli.Clean(rawName, 64)))
	return 0, nil
}

// Transfer is `mesh transfer <mesh> --to <user> [--no-browser] [--wait]` (amdx's cmd_mesh_transfer).
func Transfer(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh transfer"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--no-browser", "--wait"},
		Vals:  []string{"--to"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	toPtr := a.Val("--to")
	if toPtr == nil {
		return 0, &cli.UsageError{Prog: prog, Msg: fmt.Sprintf(cli.ArgRequiredText, "--to")}
	}
	meshArg := *a.P("mesh")
	noBrowser, wait := a.Bool("--no-browser"), a.Bool("--wait")
	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	to := *toPtr
	if !meshMemberIDRE.MatchString(to) {
		_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/members?limit=100",
			cli.MeshListMembersWhat, nil, callOpts{noBrowser: noBrowser, wait: wait})
		if err != nil || !ok {
			return rc, err
		}
		var hits []cli.Obj
		if ms, ok := cli.Get(r, "members"); ok {
			for _, x := range asList(ms) {
				if m, ok := x.(cli.Obj); ok &&
					cli.GetStr(m, "status") == "active" &&
					cli.GetStr(m, "display_name") == to &&
					cli.GetStr(m, "role") != "owner" {
					hits = append(hits, m)
				}
			}
		}
		if len(hits) > 1 {
			return 0, cli.Exit(cli.Format(cli.MeshTextTransferSame,
				"prog", cli.Prog, "a", cli.Clean(meshArg, 64), "who!r", quoteRepr(to)))
		}
		if len(hits) == 0 {
			return 0, cli.Exit(cli.Format(cli.MeshTextTransferWho,
				"prog", cli.Prog, "a", cli.Clean(meshArg, 64), "who!r", quoteRepr(to)))
		}
		to = cli.GetStr(hits[0], "member_id")
	}
	_, _, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/transfer", cli.MeshTransferWhat,
		cli.Obj{{K: "to_member_id", V: to}}, callOpts{noBrowser: noBrowser, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	return 0, nil
}
