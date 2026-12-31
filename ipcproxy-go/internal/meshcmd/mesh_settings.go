package meshcmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	meshDeliveryTTLDefaultS = 900
	meshDeliveryTTLMinS     = 30
	meshDeliveryTTLMaxS     = 86400
	meshDeliveryLocalFile   = "delivery-local.json"
)

var (
	deliveryTTLRE        = regexp.MustCompile(`^(?:(\d{1,5})h)?(?:(\d{1,5})m)?(?:(\d{1,6})s?)?$`)
	deliveryOverflowText = map[string]string{
		"drop_newest": cli.MeshDeliveryOverflowNewest,
		"drop_oldest": cli.MeshDeliveryOverflowOldest,
	}
)

type deliverySetting struct {
	ttlS     int
	offline  string
	queueMax int
	overflow string
}

func (d *deliverySetting) toObj() cli.Obj {
	if d == nil {
		return nil
	}
	if d.offline == "queue" {
		return cli.Obj{
			{K: "ttl_s", V: d.ttlS},
			{K: "offline", V: "queue"},
			{K: "queue_max", V: d.queueMax},
			{K: "overflow", V: d.overflow},
		}
	}
	return cli.Obj{{K: "ttl_s", V: d.ttlS}, {K: "offline", V: "drop"}}
}

func durText(s int) string {
	if s < 0 {
		return "—"
	}
	h := s / 3600
	rest := s % 3600
	m := rest / 60
	sec := rest % 60
	var parts []string
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%d h", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d min", m))
	}
	if sec > 0 {
		parts = append(parts, fmt.Sprintf("%d s", sec))
	}
	if len(parts) == 0 {
		return "0 s"
	}
	return strings.Join(parts, " ")
}

func parseDeliveryTTL(spec string) (int, error) {
	m := deliveryTTLRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(spec)))
	if len(m) != 4 || (m[1] == "" && m[2] == "" && m[3] == "") {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryBadDur)
	}
	var h, mins, sec int
	var err error
	if m[1] != "" {
		if h, err = strconv.Atoi(m[1]); err != nil {
			return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryBadDur)
		}
	}
	if m[2] != "" {
		if mins, err = strconv.Atoi(m[2]); err != nil {
			return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryBadDur)
		}
	}
	if m[3] != "" {
		if sec, err = strconv.Atoi(m[3]); err != nil {
			return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryBadDur)
		}
	}
	total := h*3600 + mins*60 + sec
	if total < meshDeliveryTTLMinS || total > meshDeliveryTTLMaxS {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryBadDur)
	}
	return total, nil
}

func deliveryOf(card any) *deliverySetting {
	dv, ok := cli.Get(card, "delivery")
	if !ok {
		return nil
	}
	d, ok := dv.(cli.Obj)
	if !ok {
		return nil
	}
	tv, ok := pyInt(getOrNil(d, "ttl_s"))
	if !ok || tv < meshDeliveryTTLMinS || tv > meshDeliveryTTLMaxS {
		return nil
	}
	if cli.GetStr(d, "offline") == "queue" {
		qm := 20
		if qv, ok := pyInt(getOrNil(d, "queue_max")); ok && qv >= 20 && qv <= 200 {
			qm = int(qv)
		}
		over := cli.GetStr(d, "overflow")
		if _, ok := deliveryOverflowText[over]; !ok {
			over = "drop_newest"
		}
		return &deliverySetting{ttlS: int(tv), offline: "queue", queueMax: qm, overflow: over}
	}
	return &deliverySetting{ttlS: int(tv), offline: "drop", queueMax: 20}
}

func cellKeyDir(cell, mid string) string {
	if !meshNameRE.MatchString(cell) || !MeshIDRE.MatchString(mid) {
		return ""
	}
	d := filepath.Join(cli.StateA4sx(), "keys", cell, "mesh", mid)
	if !cli.PrivateDirOK(d) {
		return ""
	}
	return d
}

func deliveryLocal(d string) (int, bool) {
	raw, err := cli.ReadSmall(filepath.Join(d, meshDeliveryLocalFile))
	if err != nil {
		return 0, false
	}
	v, err := cli.LoadsOrdered([]byte(raw))
	if err != nil {
		return 0, false
	}
	o, ok := v.(cli.Obj)
	if !ok {
		return 0, false
	}
	if ver, ok := pyInt(getOrNil(o, "v")); !ok || ver != 1 {
		return 0, false
	}
	t, ok := pyInt(getOrNil(o, "ttl_s"))
	if !ok || t < meshDeliveryTTLMinS || t > meshDeliveryTTLMaxS {
		return 0, false
	}
	return int(t), true
}

func deliveryLocals(mid string) cli.Obj {
	out := cli.Obj{}
	root := filepath.Join(cli.StateA4sx(), "keys")
	ents, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, c := range names {
		d := cellKeyDir(c, mid)
		if d == "" {
			continue
		}
		if t, ok := deliveryLocal(d); ok {
			out = append(out, pyjson.KV{K: c, V: t})
		}
	}
	return out
}

// Settings is `mesh settings <mesh> [--delivery-ttl DUR] [--offline drop|queue] [--queue-max N]
// [--overflow drop_newest|drop_oldest] [--cell NAME] [--json] [--no-browser] [--wait]` (amdx's cmd_mesh_settings).
func Settings(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh settings"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--json", "--no-browser", "--wait"},
		Vals:  []string{"--delivery-ttl", "--offline", "--queue-max", "--overflow", "--cell"},
		Pos:   []string{"mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--offline", a.Val("--offline"), "drop", "queue"); err != nil {
		return 0, err
	}
	if err := validateChoice(prog, "--overflow", a.Val("--overflow"), "drop_newest", "drop_oldest"); err != nil {
		return 0, err
	}
	qmax, err := parseIntArg(prog, "--queue-max", a.Val("--queue-max"))
	if err != nil {
		return 0, err
	}
	off := a.Val("--offline")
	over := a.Val("--overflow")
	if (qmax != nil || over != nil) && (off == nil || *off != "queue") {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryQueueFlags)
	}
	if qmax != nil && (*qmax < 20 || *qmax > 200) {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryQueueMax)
	}
	ttlSpec := a.Val("--delivery-ttl")
	cell := a.Val("--cell")
	if cell != nil && ttlSpec == nil {
		return 0, cli.Exit(cli.Prog + ": " + cli.MeshTextDeliveryNothing)
	}
	var ttl *int
	if ttlSpec != nil && !(cell != nil && strings.ToLower(strings.TrimSpace(*ttlSpec)) == "mesh") {
		t, err := parseDeliveryTTL(*ttlSpec)
		if err != nil {
			return 0, err
		}
		ttl = &t
	}

	meshArg := *a.P("mesh")
	if cell != nil {
		splitCell, _, serr := cli.SplitCellAtMesh(*cell, meshArg)
		if serr != nil {
			return 0, serr
		}
		cell = &splitCell
	}
	noBrowser, wait, jsonMode := a.Bool("--no-browser"), a.Bool("--wait"), a.Bool("--json")
	mid, err := resolveID(s, meshArg)
	if err != nil {
		return 0, err
	}
	_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
		callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
	if err != nil || !ok {
		return rc, err
	}
	mname := cli.GetStr(card, "name")
	if mname == "" {
		mname = meshArg
	}
	mnameClean := cli.Clean(mname, 64)
	cur := deliveryOf(card)
	meshTTL := meshDeliveryTTLDefaultS
	if cur != nil {
		meshTTL = cur.ttlS
	}

	if cell != nil {
		d := cellKeyDir(*cell, mid)
		if d == "" {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextDeliveryNoCell,
				"cell", cli.Clean(*cell, 64), "mesh", mnameClean, "prog", cli.Prog))
		}
		path := filepath.Join(d, meshDeliveryLocalFile)
		cellClean := cli.Clean(*cell, 64)
		if ttl == nil {
			_, hasLocal := deliveryLocal(d)
			_, lerr := os.Lstat(path)
			if !hasLocal && errors.Is(lerr, os.ErrNotExist) {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryLocalNone,
					"cell", cellClean, "mesh", mnameClean, "prog", cli.Prog, "mesh_ttl", durText(meshTTL)))
				return 0, nil
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return 0, err
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryLocalCleared,
				"cell", cellClean, "mesh", mnameClean, "prog", cli.Prog, "mesh_ttl", durText(meshTTL)))
			return 0, nil
		}
		if *ttl > meshTTL {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextDeliveryLocalLonger,
				"cell", cellClean, "mesh", mnameClean, "prog", cli.Prog, "mesh_ttl", durText(meshTTL)))
		}
		doc := cli.Obj{{K: "v", V: 1}, {K: "ttl_s", V: *ttl}}
		if err := cli.WritePrivate(path, []byte(cli.DumpsPy(doc, -1)+"\n")); err != nil {
			return 0, err
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryLocalSet,
			"ttl", durText(*ttl), "cell", cellClean, "mesh", mnameClean, "prog", cli.Prog, "mesh_ttl", durText(meshTTL)))
		return 0, nil
	}

	curOffline := "drop"
	if cur != nil {
		curOffline = cur.offline
	}
	if ttl == nil && off != nil && *off == "drop" && curOffline == "drop" {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryDropAlready, "mesh", mnameClean))
		return 0, nil
	}

	if ttl == nil && off == nil {
		locals := deliveryLocals(mid)
		if jsonMode {
			var curVal any
			if cur != nil {
				curVal = cur.toObj()
			}
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "delivery", V: curVal}, {K: "local", V: locals}})
			return 0, nil
		}
		if cur == nil {
			base, _ := cli.RegBase()
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryNone, "server", cli.Clean(base, 120), "mesh", mnameClean))
		} else {
			n := cur.queueMax
			if n == 0 {
				n = 20
			}
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryShow, "mesh", mnameClean, "ttl", durText(cur.ttlS), "n", strconv.Itoa(n)))
			if cur.offline == "queue" {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryQueueShow, "n", strconv.Itoa(cur.queueMax),
					"over", deliveryOverflowText[cur.overflow]))
			}
			role := cli.GetStr(card, "role")
			if role == "owner" || role == "admin" {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryWhoAdmin, "prog", cli.Prog, "mesh", mnameClean))
			} else {
				fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryWhoMember, "prog", cli.Prog, "mesh", mnameClean))
			}
		}
		for _, kv := range locals {
			t, _ := kv.V.(int)
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryLocal,
				"cell", cli.Clean(kv.K, 64), "ttl", durText(t), "prog", cli.Prog, "mesh", mnameClean))
		}
		return 0, nil
	}

	body := cli.Obj{}
	if ttl != nil {
		body = append(body, pyjson.KV{K: "ttl_s", V: *ttl})
	}
	if off != nil {
		body = append(body, pyjson.KV{K: "offline", V: *off})
		if *off == "queue" {
			if qmax != nil {
				body = append(body, pyjson.KV{K: "queue_max", V: *qmax})
			}
			if over != nil {
				body = append(body, pyjson.KV{K: "overflow", V: *over})
			}
		}
	}
	st, r, rc, ok, err := callWithHuman(s, "PUT", "/meshes/"+cli.Q(mid)+"/delivery", cli.MeshSettingsChangeWhat, body,
		callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
	if err != nil {
		return 0, err
	}
	if !ok {
		if rc == 0 && jsonMode {
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "confirmed", V: true}})
		}
		return rc, nil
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
			cli.MeshSettingsChangeWhat, base, noBrowser, wait, nil, "")
		if hrc == 0 && jsonMode {
			s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "confirmed", V: true}})
		}
		return hrc, nil
	}
	if jsonMode {
		s.PrintJSONIndent1(r)
		return 0, nil
	}
	got := deliveryOf(r)
	if ttl != nil {
		gotTTL := *ttl
		if got != nil {
			gotTTL = got.ttlS
		}
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliverySet, "mesh", mnameClean, "ttl", durText(gotTTL)))
	}
	if got != nil && got.offline == "queue" && off != nil && *off == "queue" {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryQueueSet, "mesh", mnameClean,
			"n", strconv.Itoa(got.queueMax), "over", deliveryOverflowText[got.overflow]))
	} else if off != nil && *off == "drop" {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextDeliveryDropSet, "mesh", mnameClean))
	}
	return 0, nil
}
