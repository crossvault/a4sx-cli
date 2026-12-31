package meshcmd

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Create is `mesh create <name> [--protocol P] [--protocol-version V] [--description D] [--visibility V]
// [--join-policy P] [--manifest-digest D] [--manifest-ref R] [--policy open|own|closed] [--json] [--no-browser] [--wait]`
// (amdx's cmd_mesh_create). When --protocol / --protocol-version are omitted (as in the desktop app),
// they default to the spec default ("a4sx.cells" / "0.1").
func Create(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh create"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--json", "--no-browser", "--wait"},
		Vals: []string{"--protocol", "--protocol-version", "--description", "--visibility",
			"--join-policy", "--manifest-digest", "--manifest-ref", "--policy"},
		Pos: []string{"name"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--visibility", a.Val("--visibility"), "private", "unlisted"); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--join-policy", a.Val("--join-policy"), "invite", "request"); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--policy", a.Val("--policy"), meshPoliciesList...); err != nil {
		return 0, err
	}
	name := *a.P("name")
	if !MeshRegNameRE.MatchString(name) {
		return 0, cli.Exit(fmt.Sprintf(cli.MeshCreateBadNameText, cli.Prog))
	}
	if vis := a.Val("--visibility"); vis != nil && *vis == "unlisted" {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextUnlistedUnavailable)
	}
	proto := defaultMeshProtocol
	if p := a.Val("--protocol"); p != nil {
		if !meshProtocolRE.MatchString(*p) {
			return 0, &cli.UsageError{Prog: prog, Msg: fmt.Sprintf(cli.ArgPrefixText, "--protocol", "invalid value: "+quoteRepr(cli.Clean(*p, 64)))}
		}
		proto = *p
	}
	protoVer := defaultMeshProtocolVersion
	if pv := a.Val("--protocol-version"); pv != nil {
		if len(*pv) > 16 || !meshProtocolVersionRE.MatchString(*pv) {
			return 0, &cli.UsageError{Prog: prog, Msg: fmt.Sprintf(cli.ArgPrefixText, "--protocol-version", "invalid value: "+quoteRepr(cli.Clean(*pv, 32)))}
		}
		protoVer = *pv
	}

	body := cli.Obj{
		{K: "name", V: name},
		{K: "protocol", V: proto},
		{K: "protocol_version", V: protoVer},
	}
	for _, kv := range [][2]string{
		{"description", "--description"},
		{"visibility", "--visibility"},
		{"join_policy", "--join-policy"},
		{"manifest_digest", "--manifest-digest"},
		{"manifest_ref", "--manifest-ref"},
	} {
		if v := a.Val(kv[1]); v != nil {
			body = append(body, pyjson.KV{K: kv[0], V: *v})
		}
	}
	pol, chosen, err := choosePolicy(s, a)
	if err != nil {
		return 0, err
	}
	if pol != "" {
		body = append(body, pyjson.KV{K: "traffic_policy", V: pol})
	}

	jsonMode := a.Bool("--json")
	out := map[string]string{}
	_, r, rc, ok, err := callWithHuman(s, "POST", "/meshes", cli.MeshCreateWhat, body, callOpts{
		noBrowser:  a.Bool("--no-browser"),
		wait:       a.Bool("--wait"),
		out:        out,
		humanToErr: jsonMode,
	})
	if err != nil {
		return 0, err
	}
	if !ok {
		if rc == 0 && jsonMode {
			doc := cli.Obj{{K: "name", V: name}, {K: "confirmed", V: true}}
			if ref := out["result_ref"]; ref != "" {
				doc = append(doc, pyjson.KV{K: "mesh_id", V: ref})
			}
			s.PrintJSONIndent1(doc)
		}
		return rc, nil
	}
	if jsonMode {
		s.PrintJSONIndent1(r)
		return 0, nil
	}
	gotName := cli.GetStr(r, "name")
	if gotName == "" {
		gotName = name
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextCreated, "a", cli.Clean(gotName, 64), "id", cli.Clean(cli.GetStr(r, "mesh_id"), 40)))
	gotPol := cli.GetStr(r, "traffic_policy")
	if !meshPolicies[gotPol] {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicyNone, "prog", cli.Prog))
	} else if chosen {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicyIs, "p", gotPol, "line", cli.Format(policyLines[gotPol], "prog", cli.Prog)))
	} else {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextPolicyDefaulted, "prog", cli.Prog, "mesh", cli.Clean(gotName, 64)))
	}
	return 0, nil
}

func choosePolicy(_ cli.Streams, a *cli.Args) (string, bool, error) {
	if p := a.Val("--policy"); p != nil && *p != "" {
		return *p, true, nil
	}
	return "", false, nil
}

// CreateMeshID creates a mesh with default protocol/policy and returns its mesh_id.
func CreateMeshID(s cli.Streams, name string) (string, error) {
	if !MeshRegNameRE.MatchString(name) {
		return "", cli.Exit(fmt.Sprintf(cli.MeshCreateBadNameText, cli.Prog))
	}
	body := cli.Obj{
		{K: "name", V: name},
		{K: "protocol", V: defaultMeshProtocol},
		{K: "protocol_version", V: defaultMeshProtocolVersion},
	}
	out := map[string]string{}
	_, r, rc, ok, err := callWithHuman(s, "POST", "/meshes", cli.MeshCreateWhat, body, callOpts{
		noBrowser:  true,
		wait:       false,
		out:        out,
		humanToErr: true,
	})
	if err != nil {
		return "", err
	}
	if !ok {
		if rc == 0 && out["result_ref"] != "" {
			return out["result_ref"], nil
		}
		return "", cli.ExitStatus(rc)
	}
	mid := cli.GetStr(r, "mesh_id")
	if !cli.MeshIDRE.MatchString(mid) {
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextACLFailed, "what", cli.MeshCreateWhat, "why", cli.HTTPNotServerText))
	}
	return mid, nil
}
