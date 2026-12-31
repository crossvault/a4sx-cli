package meshcmd

import (
	"fmt"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Invite is `mesh invite <mesh> [--list [--json] | --revoke INVITE_ID | [--role member|admin] [--email E]
// [--max-uses N] [--expires DUR] [--note N] [--public]] [--no-browser] [--wait]` (amdx's cmd_mesh_invite).
func Invite(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh invite"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--public", "--list", "--json", "--no-browser", "--wait"},
		Vals:  []string{"--max-uses", "--expires", "--email", "--role", "--note", "--revoke"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--role", a.Val("--role"), "member", "admin"); err != nil {
		return 0, err
	}
	maxUses, err := parseIntArg(prog, "--max-uses", a.Val("--max-uses"))
	if err != nil {
		return 0, err
	}

	meshArg := *a.P("mesh")
	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	noBrowser, wait, jsonMode := a.Bool("--no-browser"), a.Bool("--wait"), a.Bool("--json")

	if a.Bool("--list") {
		_, r, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid)+"/invites", cli.MeshInviteListWhat, nil,
			callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		if jsonMode {
			s.PrintJSONIndent1(r)
			return 0, nil
		}
		var rows []cli.Obj
		if iv, ok := cli.Get(r, "invites"); ok {
			for _, x := range asList(iv) {
				if o, ok := x.(cli.Obj); ok {
					rows = append(rows, o)
				}
			}
		}
		for _, i := range rows {
			bound := ""
			if pyjson.IsTrue(getOrNil(i, "bound")) {
				bound = "  bound"
			}
			joinLink := ""
			if pyjson.IsTrue(getOrNil(i, "public")) {
				joinLink = "  join link"
			}
			fmt.Fprintf(s.Out, "  %s  %s  %s  uses %s/%s  until %s%s%s\n",
				cli.Clean(pyStrScalar(getOrNil(i, "invite_id")), 40),
				cli.Clean(pyStrScalar(getOrNil(i, "status")), 12),
				cli.Clean(pyStrScalar(getOrNil(i, "role")), 8),
				cli.Clean(pyStrScalar(getOrNil(i, "uses")), 4),
				cli.Clean(pyStrScalar(getOrNil(i, "max_uses")), 4),
				cli.Clean(pyStrScalar(getOrNil(i, "expires_at")), 32),
				bound, joinLink)
		}
		if len(rows) == 0 {
			fmt.Fprintln(s.Out, "  (no invites)")
		}
		return 0, nil
	}

	if rev := a.Val("--revoke"); rev != nil {
		if !meshInviteIDRE.MatchString(*rev) {
			return 0, cli.Exit(fmt.Sprintf(cli.MeshInviteBadRevokeText, cli.Prog))
		}
		_, _, rc, ok, err := callWithHuman(s, "DELETE", "/meshes/"+cli.Q(mid)+"/invites/"+cli.Q(*rev),
			cli.MeshInviteRevokeWhat, nil, callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		fmt.Fprintf(s.Out, "revoked %s\n", *rev)
		return 0, nil
	}

	isPublic := a.Bool("--public")
	email := ""
	if e := a.Val("--email"); e != nil {
		email = strings.TrimSpace(*e)
	}
	role := ""
	if rl := a.Val("--role"); rl != nil {
		role = *rl
	}
	body := cli.Obj{}
	if isPublic {
		if email != "" || role == "admin" {
			return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextInvitePublicBound)
		}
		body = append(body, pyjson.KV{K: "public", V: true})
	}
	if maxUses != nil {
		maxAllowed := 50
		if isPublic {
			maxAllowed = 5000
		}
		if *maxUses < 1 || *maxUses > maxAllowed {
			return 0, &cli.UsageError{
				Prog: prog,
				Msg:  fmt.Sprintf(cli.ArgPrefixText, "--max-uses", fmt.Sprintf("1-%d", maxAllowed)),
			}
		}
		body = append(body, pyjson.KV{K: "max_uses", V: *maxUses})
	}
	if exp := a.Val("--expires"); exp != nil {
		secs, err := parseDuration(exp)
		if err != nil {
			return 0, err
		}
		if secs != nil {
			body = append(body, pyjson.KV{K: "expires_in_s", V: *secs})
		}
	}
	if email != "" {
		if !validEmail(email) {
			return 0, &cli.UsageError{Prog: prog, Msg: fmt.Sprintf(cli.ArgPrefixText, "--email", quoteRepr(cli.Clean(email, 64)))}
		}
		body = append(body, pyjson.KV{K: "bound_email", V: email})
	}
	if role != "" {
		body = append(body, pyjson.KV{K: "role", V: role})
	}
	if note := a.Val("--note"); note != nil && *note != "" {
		body = append(body, pyjson.KV{K: "note", V: *note})
	}

	okCodes := map[int]bool{200: true, 201: true, 202: true, 204: true}
	if isPublic {
		okCodes[400] = true
	}
	st, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/invites",
		cli.MeshInviteCreateWhat, body, callOpts{okCodes: okCodes, noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
	if err != nil || !ok {
		return rc, err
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
			cli.MeshInviteCreateWhat, base, noBrowser, wait, nil, "")
		return hrc, nil
	}
	if st == 400 {
		code, _ := cli.ServerError(r)
		var reason string
		if e, ok := cli.Get(r, "error"); ok {
			if d, ok := cli.Get(e, "details"); ok {
				reason = cli.GetStr(d, "reason")
			}
		}
		if code == "bad_field" && reason == "no_hub" {
			fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.MeshTextInvitePublicNoHub, "mesh", cli.Clean(meshArg, 64)))
			return 1, nil
		}
		session, _ := cli.MeshSession(s)
		return meshErr(s, st, r, cli.MeshInviteCreateWhat, session), nil
	}
	invID := ""
	if inv, ok := cli.Get(r, "invite"); ok {
		invID = cli.GetStr(inv, "invite_id")
	}
	fmt.Fprintf(s.Out, cli.MeshInviteCreatedText+"\n", cli.Clean(invID, 40))
	return 0, nil
}
