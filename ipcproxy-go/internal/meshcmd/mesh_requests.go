package meshcmd

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Requests is `mesh requests <mesh> [--status pending|approved|denied|withdrawn|expired] [--withdraw REQUEST_ID]
// [--json] [--no-browser]` (amdx's cmd_mesh_requests).
func Requests(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh requests"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--json", "--no-browser"},
		Vals:  []string{"--status", "--withdraw"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--status", a.Val("--status"), "pending", "approved", "denied", "withdrawn", "expired"); err != nil {
		return 0, err
	}
	status := "pending"
	if st := a.Val("--status"); st != nil {
		status = *st
	}
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	noBrowser, jsonMode := a.Bool("--no-browser"), a.Bool("--json")
	if w := a.Val("--withdraw"); w != nil {
		if !meshRequestIDRE.MatchString(*w) {
			return 0, cli.Exit(fmt.Sprintf(cli.MeshRequestBadWithdrawText, cli.Prog))
		}
		_, _, rc, ok, err := callWithHuman(s, "DELETE", "/meshes/"+cli.Q(mid)+"/requests/"+cli.Q(*w),
			cli.MeshRequestWithdrawWhat, nil, callOpts{noBrowser: noBrowser, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		fmt.Fprintf(s.Out, "withdrew %s\n", *w)
		return 0, nil
	}
	_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/requests?status="+cli.Q(status),
		cli.MeshRequestsListWhat, nil, callOpts{noBrowser: noBrowser, humanToErr: jsonMode})
	if err != nil || !ok {
		return rc, err
	}
	if jsonMode {
		s.PrintJSONIndent1(r)
		return 0, nil
	}
	var rows []cli.Obj
	if rv, ok := cli.Get(r, "requests"); ok {
		for _, x := range asList(rv) {
			if o, ok := x.(cli.Obj); ok {
				rows = append(rows, o)
			}
		}
	}
	for _, x := range rows {
		msg := ""
		if m := cli.GetStr(x, "message"); m != "" {
			msg = "  “" + cli.Clean(m, 280) + "”"
		}
		fmt.Fprintf(s.Out, "  %s  %s  %s  %s%s\n",
			cli.Clean(pyStrScalar(getOrNil(x, "request_id")), 40),
			cli.Clean(pyStrScalar(getOrNil(x, "display_name")), 64),
			cli.Clean(pyStrScalar(getOrNil(x, "status")), 12),
			cli.Clean(pyStrScalar(getOrNil(x, "created_at")), 32),
			msg)
	}
	if len(rows) == 0 {
		fmt.Fprintf(s.Out, "  (no %s requests)\n", status)
	} else {
		fmt.Fprintf(s.Out, cli.MeshRequestsApproveHintText+"\n", cli.Prog, mid)
	}
	return 0, nil
}
