package meshcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A cell set up with `cell deploy` whose Claude sign-in ran out says so, running or not; one of another mesh with the
// same name, or one that works, doesn't.
func TestDeployedCellNeedsASignIn(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	d := filepath.Join(home, cli.BrandSlug, "deploy", "erin")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct{ state, iid, access, want string }{
		{"signin_expired", "ins_1", "host-signin", cli.DeployStatusSigninExpiredText},
		{"needs_signin", "ins_1", "", cli.DeployStatusNeedsSigninText},
		{"signin_expired", "ins_1", "profile", ""}, // nothing to sign in
		{"running", "ins_1", "", ""}, {"signin_expired", "ins_2", "", ""}} {
		put("cell.json", `{"v": 1, "name": "erin", "instance_id": "ins_1", "model_access": "`+x.access+`"}`)
		put("status.json", `{"v": 1, "state": "`+x.state+`", "text": "a private path"}`)
		c := cli.Cell{StoredCell: cli.StoredCell{Name: "erin", InstanceID: x.iid}}
		for _, run := range [][]cli.RunningCell{nil, {{InstanceID: x.iid, Name: "erin"}}} {
			cells, _ := cellsDoc(cli.CellList{Cells: []cli.Cell{c}}, nil, run).Get("cells")
			local, _ := asList(cells)[0].(cli.Obj).Get("local")
			if got := cli.GetStr(local, "state_text"); got != x.want {
				t.Errorf("%v, %d running: %q", x, len(run), got)
			}
		}
		for _, r := range []cli.RunningCell{{LauncherPid: 7}, {Attached: true}, {HarnessKind: cli.AgyAttachHarness}} {
			if got := deployHeldText(c, []cli.RunningCell{r}); got != "" {
				t.Errorf("%v, runs in a window or chat: %q", x, got)
			}
		}
	}
}

// A deployed cell whose Claude plan is used up says so while its proxy runs. Without one its record can be older than the
// reset, and on a launch profile the limit can be the router's.
func TestDeployedCellAtItsPlansLimit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	d := filepath.Join(home, cli.BrandSlug, "deploy", "erin")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	c := cli.Cell{StoredCell: cli.StoredCell{Name: "erin", InstanceID: "ins_1"}}
	proxy := cli.RunningCell{InstanceID: "ins_1", Name: "erin"}
	for _, x := range []struct {
		access, detail string
		here           []cli.RunningCell
		want           string
	}{
		{"host-signin", "limited", []cli.RunningCell{proxy}, cli.DeployStatusLimitedText},
		{"host-signin", "limited", nil, ""},
		{"host-signin", "model_access", []cli.RunningCell{proxy}, ""},
		{"profile", "limited", []cli.RunningCell{proxy}, ""},
		{"host-signin", "limited", []cli.RunningCell{{InstanceID: "ins_1", LauncherPid: 7}}, ""},
	} {
		for name, text := range map[string]string{
			"cell.json":   `{"instance_id": "ins_1", "model_access": "` + x.access + `"}`,
			"status.json": `{"state": "stopped", "detail": "` + x.detail + `", "text": "a private path"}`} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cells, _ := cellsDoc(cli.CellList{Cells: []cli.Cell{c}}, nil, x.here).Get("cells")
		local, _ := asList(cells)[0].(cli.Obj).Get("local")
		if got := cli.GetStr(local, "state_text"); got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
}

// A cell in a window whose Claude Code says it waits for its person says so, never what for. The record of another
// process, another word, or an attached chat: nothing.
func TestWindowCellWaitsForItsPerson(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	d := filepath.Join(home, cli.BrandSlug, "harness", "erin", "claude", "sessions")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	me := os.Getpid()
	start := cli.Proc(me).Start
	c := cli.Cell{StoredCell: cli.StoredCell{Name: "erin", InstanceID: "ins_1"}}
	win := cli.RunningCell{InstanceID: "ins_1", LauncherPid: 7, HarnessPid: me}
	chat := win
	chat.Attached = true
	for _, x := range []struct {
		status, start string
		here          []cli.RunningCell
		want          string
	}{
		{"waiting", start, []cli.RunningCell{win}, cli.CellTextWaits},
		{"busy", start, []cli.RunningCell{win}, ""},
		{"idle", start, []cli.RunningCell{win}, ""},
		{"waiting", "1", []cli.RunningCell{win}, ""}, // an earlier process with this number
		{"waiting", start, []cli.RunningCell{chat}, ""},
		{"waiting", start, []cli.RunningCell{win, win}, ""},
		{"waiting", start, nil, ""},
	} {
		b, _ := json.Marshal(map[string]any{"pid": me, "procStart": x.start, "status": x.status, "waitingFor": "SECRETTEXT"})
		if err := os.WriteFile(filepath.Join(d, strconv.Itoa(me)+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		doc, err := json.Marshal(cellsDoc(cli.CellList{Cells: []cli.Cell{c}}, nil, x.here))
		if err != nil || strings.Contains(string(doc), "SECRETTEXT") {
			t.Fatalf("%v %s", err, doc)
		}
		if got := strings.Contains(string(doc), cli.CellTextWaits); got != (x.want != "") {
			t.Errorf("%+v: %s", x, doc)
		}
	}
}

// A running cell whose mesh never started has no key folder and no peer view: the code comes from its log.
func TestCellOffMeshFromItsLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	d := filepath.Join(home, cli.BrandSlug, "agents", "erin", "state")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	line := `{"t": 5, "ev": "mesh_stopped", "code": "openssl_unusable", "source": "proxy"}` + "\n"
	if err := os.WriteFile(filepath.Join(d, "proxy.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	const mid = "msh_00000000000000000000000000000001"
	c := cli.Cell{StoredCell: cli.StoredCell{Name: "erin", MeshID: mid, InstanceID: "ins_1"}}
	doc := cellsDoc(cli.CellList{Cells: []cli.Cell{c}}, nil, []cli.RunningCell{{InstanceID: "ins_1", Name: "erin"}})
	b, err := json.Marshal(doc)
	if err != nil || !strings.Contains(string(b), "running, off the mesh: a4sx can't use this computer's OpenSSL") {
		t.Fatalf("%v %s", err, b)
	}
}
