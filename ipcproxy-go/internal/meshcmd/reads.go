package meshcmd

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// MeshIDRE is amdx's MESH_ID_RE; MeshRegNameRE its MESH_REG_NAME_RE.
var (
	MeshIDRE      = regexp.MustCompile(`^msh_[A-Za-z0-9]{1,64}$`)
	MeshRegNameRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
)

// urlencode is urllib.parse.urlencode over ordered pairs (quote_plus: a space is "+").
func urlencode(kv [][2]string) string {
	parts := make([]string, 0, len(kv))
	for _, p := range kv {
		parts = append(parts, url.QueryEscape(p[0])+"="+url.QueryEscape(p[1]))
	}
	return strings.Join(parts, "&")
}

// List is `mesh list [query] [--protocol P] [--protocol-version V] [--mine] [--joinable] [--workspace W] [--json]`
// (amdx's cmd_mesh_list_registry): the meshes you can see, every page of the opaque cursor (at most 50).
func List(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh list", Bools: []string{"--mine", "--joinable", "--json",
		"--no-browser"}, Vals: []string{"--protocol", "--protocol-version", "--workspace"},
		Pos: []string{"query?"}}, argv)
	if err != nil {
		return 0, err
	}
	jsonMode := a.Bool("--json")
	q := [][2]string{{"limit", "100"}}
	for _, kv := range [][2]any{{"q", a.P("query")}, {"protocol", a.Val("--protocol")},
		{"protocol_version", a.Val("--protocol-version")}, {"workspace", a.Val("--workspace")}} {
		if v := kv[1].(*string); v != nil && *v != "" {
			q = append(q, [2]string{kv[0].(string), *v})
		}
	}
	if a.Bool("--mine") {
		q = append(q, [2]string{"owner", "me"})
	}
	if a.Bool("--joinable") {
		q = append(q, [2]string{"joinable", "1"})
	}
	var out []any
	cursor := ""
	for page := 0; page < 50; page++ {
		qq := q
		if cursor != "" {
			qq = append(append([][2]string{}, q...), [2]string{"cursor", cursor})
		}
		_, r, rc, ok, err := call(s, "GET", "/meshes?"+urlencode(qq), cli.MeshListWhat, nil)
		if err != nil || !ok {
			return rc, err
		}
		if !isObj(r) {
			return meshErr(s, 0, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "server_error"}, {K: "message", V: cli.HTTPNotServerText}}}}, cli.MeshListWhat, ""), nil
		}
		if ms, _ := cli.Get(r, "meshes"); ms != nil {
			if arr, ok := ms.([]any); ok {
				for _, m := range arr {
					if isObj(m) {
						out = append(out, m)
					}
				}
			}
		}
		cursor = cli.GetStr(r, "next_cursor")
		if cursor == "" {
			break
		}
	}
	if out == nil {
		out = []any{}
	}
	if jsonMode {
		s.PrintJSONIndent1(cli.Obj{{K: "meshes", V: out}})
		return 0, nil
	}
	if len(out) == 0 {
		fmt.Fprintf(s.Out, cli.MeshListEmptyText+"\n", cli.Prog)
		return 0, nil
	}
	for _, item := range out {
		if m, ok := item.(cli.Obj); ok {
			fmt.Fprintln(s.Out, meshCardLine(m))
		}
	}
	return 0, nil
}

func meshCardLine(m cli.Obj) string {
	var bits []string
	add := func(v string) {
		if v != "" {
			bits = append(bits, v)
		}
	}
	add(cli.Clean(cli.GetStr(m, "mesh_id"), 40))
	add(cli.Clean(cli.GetStr(m, "name"), 64))
	if role := cli.GetStr(m, "role"); role != "" {
		add(cli.Clean(role, 12))
	}
	if st := cli.GetStr(m, "status"); st != "" && st != "active" {
		add(cli.Clean(st, 12))
	}
	proto := cli.Clean(cli.GetStr(m, "protocol"), 48)
	pver := cli.Clean(cli.GetStr(m, "protocol_version"), 16)
	if proto != "" || pver != "" {
		add(proto + "/" + pver)
	}
	if vis := cli.GetStr(m, "visibility"); vis != "" {
		add(cli.Clean(vis, 12))
	}
	if mc, ok := cli.Get(m, "member_count"); ok && mc != nil {
		add(cli.Clean(pyStrScalar(mc), 8) + " members")
	} else if mb := cli.GetStr(m, "member_count_bucket"); mb != "" {
		add(cli.Clean(mb, 8) + " members")
	}
	if fed := cli.GetStr(m, "federated_via"); fed != "" {
		add("via " + cli.Clean(fed, 40))
	}
	if pc, ok := cli.Get(m, "pending_cell_count"); ok {
		if n, ok := pyInt(pc); ok && n > 0 {
			if n == 1 {
				add(cli.MeshListWaitingOneText)
			} else {
				add(fmt.Sprintf(cli.MeshListWaitingManyText, n))
			}
		}
	}
	return strings.Join(bits, "  ")
}

// resolveID is amdx's _mesh_resolve_id: a mesh id as given, or the id of the one mesh you can see named exactly ref.
func resolveID(s cli.Streams, ref string) (string, error) {
	if MeshIDRE.MatchString(ref) {
		return ref, nil
	}
	if !MeshRegNameRE.MatchString(ref) {
		return "", cli.Exit(fmt.Sprintf(cli.MeshResolveNeitherText, cli.Prog, quoteRepr(cli.ScrubSecrets(cli.Clean(ref, 64)))))
	}
	_, r, rc, ok, err := call(s, "GET", "/meshes?q="+cli.Q(ref)+"&limit=100", cli.MeshLookupWhat, nil)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", cli.ExitStatus(rc)
	}
	if !isObj(r) {
		rc := meshErr(s, 0, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "server_error"}, {K: "message", V: cli.HTTPNotServerText}}}}, cli.MeshLookupWhat, "")
		return "", cli.ExitStatus(rc)
	}
	var hits []cli.Obj
	if ms, _ := cli.Get(r, "meshes"); ms != nil {
		if arr, ok := ms.([]any); ok {
			for _, m := range arr {
				if o, ok := m.(cli.Obj); ok && cli.GetStr(o, "name") == ref {
					hits = append(hits, o)
				}
			}
		}
	}
	if len(hits) == 1 && MeshIDRE.MatchString(cli.GetStr(hits[0], "mesh_id")) {
		return cli.GetStr(hits[0], "mesh_id"), nil
	}
	if len(hits) == 0 {
		return "", cli.Exit(fmt.Sprintf(cli.MeshResolveNoneText, cli.Prog, quoteRepr(ref)))
	}
	ids := make([]string, len(hits))
	for i, h := range hits {
		ids[i] = cli.Clean(cli.GetStr(h, "mesh_id"), 40)
	}
	return "", cli.Exit(fmt.Sprintf(cli.MeshResolveSeveralText, cli.Prog, quoteRepr(ref)) + strings.Join(ids, ", "))
}

// Show is `mesh show <mesh> [--json]` (amdx's cmd_mesh_show): one mesh's card.
func Show(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh show", Bools: []string{"--json", "--no-browser"},
		Pos: []string{"mesh"}}, argv)
	if err != nil {
		return 0, err
	}
	if !a.Bool("--json") {
		return jsonOnly(s, "mesh show"), nil
	}
	mid, err := resolveID(s, *a.P("mesh"))
	if err != nil {
		return 0, err
	}
	_, r, rc, ok, err := call(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil)
	if err != nil || !ok {
		return rc, err
	}
	s.PrintJSONIndent1(r)
	return 0, nil
}

// jsonRead is the --json form of `mesh me` and `mesh usage`: one signed-in GET, the server's document as it came.
func jsonRead(s cli.Streams, what, reading, path string) int {
	return cli.RunJSON(s, func(s cli.Streams) (int, error) {
		base, tok, err := jsonSignin(s, what)
		if err != nil {
			return 0, err
		}
		r := cli.Call(cli.Request{Method: "GET", Base: base, Path: path, Token: tok, Timeout: 20 * time.Second})
		if r.Status == 200 && !isObj(r.Body) {
			return 0, jsonServerRefusal(reading, base, 0, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "server_error"}, {K: "message", V: cli.HTTPNotServerText}}}})
		}
		if r.Status != 200 || !isObj(r.Body) {
			return 0, jsonServerRefusal(reading, base, r.Status, r.Body)
		}
		s.PrintJSON(r.Body)
		return 0, nil
	})
}

// Me is `mesh me --json` (amdx's cmd_mesh_me): GET /me/mesh/overview with the sign-in.
func Me(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh me", Bools: []string{"--json", "--allow-legacy-suite", "--full", "--clear"},
		Vals: []string{"--cell", "--check"}, Pos: []string{"action?", "mesh?"}}, argv)
	if err != nil {
		return 0, err
	}
	if act := a.P("action"); act != nil {
		switch *act {
		case "pin", "forget-pin", "fingerprint", "cells", "connect", "key-origin":
			return cli.NotInBuild(s, "mesh me "+*act), nil // --json doesn't help: no form of them is here
		}
		return 0, &cli.UsageError{Prog: cli.Prog + " mesh me", Msg: "argument action: " + fmt.Sprintf(
			cli.ArgInvalidChoiceText, quoteRepr(*act), choices("pin", "forget-pin", "fingerprint", "cells",
				"connect", "key-origin"))}
	}
	if !a.Bool("--json") {
		return jsonOnly(s, "mesh me"), nil
	}
	return jsonRead(s, cli.MeshMeWhat, cli.MeshMeReadingWhat, "/me/mesh/overview"), nil
}

// Usage is `mesh usage --json` (amdx's cmd_mesh_usage): GET /me/mesh/usage with the sign-in.
func Usage(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh usage", Bools: []string{"--json"}}, argv)
	if err != nil {
		return 0, err
	}
	if !a.Bool("--json") {
		return jsonOnly(s, "mesh usage"), nil
	}
	return jsonRead(s, cli.MeshUsageWhat, cli.MeshUsageReadingWhat, "/me/mesh/usage"), nil
}

// choices is argparse's "(choose from ...)" list: each choice's repr, joined by ", ".
func choices(cs ...string) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = quoteRepr(c)
	}
	return strings.Join(out, ", ")
}
