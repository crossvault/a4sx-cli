package meshcmd

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Approve is `mesh approve <mesh> <request_id> [--deny [--reason R]] [--no-browser] [--wait]` (amdx's cmd_mesh_approve).
func Approve(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh approve"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--deny", "--no-browser", "--wait"},
		Vals:  []string{"--reason"},
		Pos:   []string{"mesh", "request"},
	}, argv)
	if err != nil {
		return 0, err
	}
	meshArg := *a.P("mesh")
	reqID := *a.P("request")
	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	if !meshRequestIDRE.MatchString(reqID) {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshApproveBadIDText, cli.Prog, cli.Prog, meshArg))
	}
	verb := "approve"
	past := "approved"
	body := cli.Obj{{K: "role", V: "member"}}
	if a.Bool("--deny") {
		verb = "deny"
		past = "denied"
		body = cli.Obj{}
		if rsn := a.Val("--reason"); rsn != nil && *rsn != "" {
			body = cli.Obj{{K: "reason", V: *rsn}}
		}
	}
	what := fmt.Sprintf(cli.MeshApproveActionWhat, verb)
	noBrowser, wait := a.Bool("--no-browser"), a.Bool("--wait")
	st, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/requests/"+cli.Q(reqID)+"/"+verb,
		what, body, callOpts{noBrowser: noBrowser, wait: wait})
	if err != nil || !ok {
		return rc, err
	}
	if st == 202 && isObj(r) && cli.GetStr(r, "confirm_url") != "" {
		base, berr := cli.RegBase()
		if berr != nil {
			return 0, berr
		}
		hrc, _ := humanStep(s, 409, syntheticNeedsSignin(cli.GetStr(r, "confirm_url")), what, base, noBrowser, wait, nil, "")
		return hrc, nil
	}
	fmt.Fprintf(s.Out, "%s %s\n", past, reqID)
	return 0, nil
}
