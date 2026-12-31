package cellcmd

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var whoShortRE = regexp.MustCompile(`^[0-9A-Za-z]{8}$`)

type whoHit struct {
	mesh cli.Obj
	peer cli.Obj
}

func whoMatch(doc cli.Obj, ident string) []whoHit {
	var hits []whoHit
	meshes, _ := get(doc, "meshes").([]any)
	for _, mv := range meshes {
		m, ok := mv.(cli.Obj)
		if !ok {
			continue
		}
		peers, _ := get(m, "peers").([]any)
		for _, pv := range peers {
			p, ok := pv.(cli.Obj)
			if !ok {
				continue
			}
			iid := cli.GetStr(p, "instance_id")
			aid := cli.GetStr(p, "aid")
			shortMatch := len(ident) == 8 && strings.HasPrefix(iid, "ins_") && len(iid) >= 12 && iid[4:12] == ident
			if (iid != "" && (iid == ident || shortMatch)) || (aid != "" && aid == ident) {
				hits = append(hits, whoHit{mesh: m, peer: p})
			}
		}
	}
	return hits
}

func whoReachText(mayIn, mayOut any) string {
	inB, inOK := mayIn.(bool)
	outB, outOK := mayOut.(bool)
	if !inOK || !outOK {
		return cli.CellTextWhoReachUnknown
	}
	switch {
	case inB && outB:
		return cli.CellWhoReachBothText
	case inB && !outB:
		return cli.CellWhoReachInText
	case !inB && outB:
		return cli.CellWhoReachOutText
	default:
		return cli.CellWhoReachNeitherText
	}
}

func whoPathText(link string) string {
	switch link {
	case "island":
		return cli.CellWhoPathIslandText
	case "lan":
		return cli.CellWhoPathLANText
	case "direct":
		return cli.CellWhoPathDirectText
	case "punch":
		return cli.CellWhoPathPunchText
	case "via":
		return cli.CellWhoPathViaText
	case "relay":
		return cli.CellWhoPathRelayText
	default:
		return cli.CellWhoPathNoneText
	}
}

// Who is `cell who <id> [--cell NAME] [--json]` (amdx's cmd_cell_who):
// the cell a notice's id names, from what this cell's proxy knows (snapshot inside a cell, else live).
func Who(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " cell who",
		Bools: []string{"--json"},
		Vals:  []string{"--cell"},
		Pos:   []string{"id"},
	}, argv)
	if err != nil {
		return 0, err
	}
	ident := strings.TrimSpace(*a.P("id"))
	if (strings.HasPrefix(ident, "«") && strings.HasSuffix(ident, "»")) ||
		(strings.HasPrefix(ident, "(") && strings.HasSuffix(ident, ")")) {
		ident = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(ident, "«"), "("), "»"))
		ident = strings.TrimSpace(strings.TrimSuffix(ident, ")"))
	}
	if !cli.MeshInsIDRE.MatchString(ident) && !whoShortRE.MatchString(ident) && !aidRE.MatchString(ident) {
		if a.Bool("--json") {
			s.Println(cli.DumpsPy(cli.Obj{
				{K: "v", V: 1},
				{K: "found", V: false},
				{K: "error", V: "bad_id"},
			}, 2))
		}
		badMsg := strings.ReplaceAll(cli.CellTextWhoBadID, "{id!r}", cli.PyRepr(cli.Clean(ident, 80)))
		fmt.Fprintln(s.Err, cli.Prog+": "+badMsg)
		return 2, nil
	}
	diagErr = s
	inCell := os.Getenv(sessionEnv) == "1"
	var doc cli.Obj
	if inCell {
		var name string
		doc, name = snapshot()
		if name == "" {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellTextDiagNotInCell, "prog", cli.Prog))
		}
		if doc == nil {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellTextDiagNoSnapshot, "prog", cli.Prog, "s", fmt.Sprint(diagEveryS), "cell", name))
		}
	} else {
		var name string
		if c := a.Val("--cell"); c != nil {
			splitCell, _, serr := cli.SplitCellAtMesh(*c, "")
			if serr != nil {
				return 0, serr
			}
			name = splitCell
		} else {
			names := hostAgents()
			if len(names) != 1 {
				list := cli.DiagNoKeyCellsText
				if len(names) > 0 {
					list = strings.Join(names, ", ")
				}
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellTextDiagNoCell, "prog", cli.Prog, "names", list))
			}
			name = names[0]
		}
		if !meshNameRE.MatchString(name) {
			return 0, cli.Exit(fmt.Sprintf(cli.CheckNameText, cli.Prog, cli.DiagCellNameWhat, cli.PyRepr(cli.Clean(name, 64))))
		}
		var launch cli.Obj
		snap := readNonblocking(filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", name, "claude", diagFile))
		if sat, ok := parseTS(get(snap, "at")); ok && sat != 0 && math.Abs(now()-sat) <= diagStaleS {
			launch, _ = get(snap, "launch").(cli.Obj)
		}
		doc = collect(name, launch)
		v, _ := loadsPy([]byte(cli.DumpsPy(doc, -1)))
		doc = v.(cli.Obj)
	}
	hits := whoMatch(doc, ident)
	if len(hits) > 1 {
		kind := "id"
		if len(ident) == 8 {
			kind = "short id"
		} else if strings.HasPrefix(ident, "I") {
			kind = "mesh aid"
		}
		limit := len(hits)
		if limit > 5 {
			limit = 5
		}
		ids := make([]string, limit)
		for i := 0; i < limit; i++ {
			ids[i] = cli.Show(cli.GetStr(hits[i].peer, "instance_id"), 40)
		}
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellTextWhoAmbiguous, "kind", kind, "id", ident, "ids", strings.Join(ids, ", ")))
	}
	if len(hits) == 0 {
		if a.Bool("--json") {
			s.Println(cli.DumpsPy(cli.Obj{
				{K: "v", V: 1},
				{K: "id", V: ident},
				{K: "found", V: false},
			}, 2))
			return 1, nil
		}
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.CellTextWhoUnknown, "id", cli.Show(ident, 80), "prog", cli.Prog))
		return 1, nil
	}
	m, p := hits[0].mesh, hits[0].peer
	mid := get(m, "mesh_id")
	var meshName any
	if launch, ok := get(doc, "launch").(cli.Obj); ok && eq(get(launch, "mesh_id"), mid) {
		meshName = get(launch, "mesh_name")
	}
	if a.Bool("--json") {
		lanBool, _ := get(p, "lan").(bool)
		s.Println(cli.DumpsPy(cli.Obj{
			{K: "v", V: 1},
			{K: "id", V: ident},
			{K: "found", V: true},
			{K: "instance_id", V: get(p, "instance_id")},
			{K: "name", V: get(p, "name")},
			{K: "mesh_id", V: mid},
			{K: "mesh_name", V: meshName},
			{K: "may_in", V: get(p, "may_in")},
			{K: "may_out", V: get(p, "may_out")},
			{K: "link", V: get(p, "link")},
			{K: "lan", V: lanBool},
		}, 2))
		return 0, nil
	}
	midShown := cli.Show(cli.GetStr(m, "mesh_id"), 40)
	meshShown := midShown
	if mn, ok := meshName.(string); ok && mn != "" {
		meshShown = "«" + cli.Show(mn, 64) + "» (" + midShown + ")"
	}
	s.Println(cli.Format(
		cli.CellTextWho,
		"who", peerLabel(p),
		"mesh", meshShown,
		"reach", whoReachText(get(p, "may_in"), get(p, "may_out")),
		"path", whoPathText(cli.GetStr(p, "link")),
	))
	return 0, nil
}
