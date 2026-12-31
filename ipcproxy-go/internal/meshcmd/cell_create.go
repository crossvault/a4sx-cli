package meshcmd

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	meshCellTTLMin     = 5
	meshCellTTLMax     = 60
	meshCellTTLDefault = 15
)

// meshCellCodeRE is amdx's MESH_CELL_CODE_RE (fullmatch).
var meshCellCodeRE = regexp.MustCompile(`^a4sx_mcc_[A-Za-z0-9_-]{22}$`)

// CellCreate is `mesh cell create <mesh> <name> [--ttl MIN] [--no-browser]` (amdx's cmd_mesh_cell_create):
// reserve a cell and get its single-use code (either directly on 201, or via browser confirmation on 409 needs_signin).
func CellCreate(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " mesh cell create",
		Bools: []string{"--no-browser"},
		Vals:  []string{"--ttl"},
		Pos:   []string{"mesh", "name"},
	}, argv)
	if err != nil {
		return 0, err
	}
	var ttl *int
	if raw := a.Val("--ttl"); raw != nil {
		n, perr := strconv.Atoi(strings.TrimSpace(*raw))
		if perr != nil {
			return 0, &cli.UsageError{
				Prog: cli.Prog + " mesh cell create",
				Msg:  fmt.Sprintf(cli.ArgPrefixText, "--ttl", fmt.Sprintf("invalid int value: %s", quoteRepr(*raw))),
			}
		}
		ttl = &n
	}
	name := *a.P("name")
	if !cli.MeshCellNameRE.MatchString(name) {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshCellCreateBadNameText, cli.Prog, quoteRepr(cli.Clean(name, 64))))
	}
	if ttl != nil && (*ttl < meshCellTTLMin || *ttl > meshCellTTLMax) {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshCellCreateBadTTLText, cli.Prog, fmt.Sprint(meshCellTTLMin), fmt.Sprint(meshCellTTLMax)))
	}
	meshArg := *a.P("mesh")
	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	shown := mid
	if MeshRegNameRE.MatchString(meshArg) {
		shown = meshArg
	}
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	session, err := cli.MeshSession(s)
	if err != nil {
		return 0, err
	}
	body := cli.Obj{{K: "name", V: name}}
	if ttl != nil {
		body = append(body, pyjson.KV{K: "ttl_s", V: *ttl * 60})
	}
	res := cli.Call(cli.Request{
		Method:  "POST",
		Base:    base,
		Path:    "/meshes/" + cli.Q(mid) + "/cells",
		Token:   session,
		Body:    body,
		Timeout: 60 * time.Second,
	})
	st, r := res.Status, res.Body
	nxt := cli.Format(cli.MeshTextCellNext, "prog", cli.Prog, "name", name)
	if st == 201 {
		code := cli.GetStr(r, "code")
		iid := cli.GetStr(r, "instance_id")
		if !meshCellCodeRE.MatchString(code) {
			fmt.Fprintf(s.Err, cli.MeshCellCreateNoCodeText+"\n", cli.Prog)
			return 1, nil
		}
		iidShown := "?"
		if iid != "" {
			iidShown = cli.Clean(iid, 80)
		}
		expShown := "it expires"
		if exp := cli.GetStr(r, "expires_at"); exp != "" {
			expShown = cli.Clean(exp, 40)
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextCellCreated,
			"name", name, "mesh", cli.Clean(shown, 64), "iid", iidShown, "exp", expShown))
		fmt.Fprintf(s.Out, "\n  %s\n\n", code) // the one place this CLI ever shows a cell code
		fmt.Fprintln(s.Out, nxt)
		return 0, nil
	}
	errCode, _ := cli.ServerError(r)
	if st == 409 && errCode == "cell_name_taken" {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshCellCreateTakenText,
			cli.Prog, name, cli.Clean(shown, 64), cli.Prog, name))
	}
	if routeMissing(st, r) && offAt(base) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextOff, "server", cli.Clean(base, 120)) + " " + cli.MeshCellCreateNothingText)
	}
	if st == 404 && errCode != "mesh_not_found" {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshCellCreateUnsupportedText, cli.Prog, cli.Prog))
	}
	got := map[string]string{}
	rc, handled := humanStep(s, st, r, cli.MeshCellCreateWhat, base, a.Bool("--no-browser"), true, got, "")
	if !handled {
		return meshErr(s, st, r, cli.MeshCellCreateWhat, session), nil
	}
	if rc == 0 {
		ttlShown := meshCellTTLDefault
		if ttl != nil {
			ttlShown = *ttl
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextCellCodeInBrowser,
			"name", name, "mesh", cli.Clean(shown, 64), "ttl", fmt.Sprint(ttlShown)))
		fmt.Fprintln(s.Out, nxt)
	}
	return rc, nil
}
