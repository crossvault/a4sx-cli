package attachcmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type otherMeshCase struct {
	ID    string `json:"id"`
	Bound *struct {
		Cell    string `json:"cell"`
		Mesh    string `json:"mesh"`
		Via     string `json:"via"`
		KeyHere bool   `json:"key_here"`
	} `json:"bound"`
	Stored  [][2]string `json:"stored"`
	Pending *struct {
		Mesh *string `json:"mesh"`
		Live bool    `json:"live"`
	} `json:"pending"`
	Mesh    *string `json:"mesh"`
	As      *string `json:"as"`
	Offline bool    `json:"offline"`
	Want    struct {
		Result string `json:"result"`
		Cell   string `json:"cell"`
		InMesh string `json:"in_mesh"`
	} `json:"want"`
}

type otherMeshFix struct {
	Meshes    map[string]string `json:"meshes"`
	MeshNames map[string]string `json:"mesh_names"`
	Texts     map[string]string `json:"texts"`
	Cases     []otherMeshCase   `json:"cases"`
}

func readOtherMeshFix(t *testing.T) otherMeshFix {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "attach_other_mesh.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fix otherMeshFix
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatal(err)
	}
	if len(fix.Cases) == 0 {
		t.Fatal("no cases")
	}
	return fix
}

type countingPlugin struct {
	n      int
	during func()
}

func (p *countingPlugin) Status() string { return "installed" }
func (p *countingPlugin) Ensure(time.Duration) string {
	p.n++
	if p.during != nil {
		p.during()
	}
	return ""
}
func (p *countingPlugin) WatchCommand() (string, bool) { return "watch", true }

const (
	otherMeshSID  = "sess-1"
	otherMeshLink = "http://127.0.0.1/meshes/claim#clm_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

func otherMeshIID(name, mesh string) string {
	h := hex.EncodeToString([]byte(name + mesh))
	return "ins_" + h + strings.Repeat("0", 32-len(h))
}

func homeTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[p] = "folder"
			return nil
		}
		b, err := os.ReadFile(p)
		out[p] = "file " + string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// otherMeshEnv makes this test process the Claude Code session; the plugin and the Claude Code proxy start are recorded.
func otherMeshEnv(t *testing.T) (*agyClaimTestEnv, *ccattach.Host, *countingPlugin, *[]string) {
	t.Helper()
	env := newAgyClaimTestEnv(t)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(env.home, "claude-cfg"))
	h := &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
	plugin, started := &countingPlugin{}, &[]string{}
	oHost, oPlugin, oStart := findHost, ThePlugin, targetStartProxy
	t.Cleanup(func() { findHost, ThePlugin, targetStartProxy = oHost, oPlugin, oStart })
	findHost = func() *ccattach.Host { return h }
	ThePlugin = plugin
	targetStartProxy = func(_ cli.Streams, e cli.Cell) (int, bool, bool) {
		*started = append(*started, e.InstanceID)
		return 4242, true, false
	}
	return env, h, plugin, started
}

func bindOther(t *testing.T, fix otherMeshFix, sid, cell, mesh string) {
	t.Helper()
	if _, err := ccattach.Bind(sid, ccattach.Entry{Name: cell, InstanceID: otherMeshIID(cell, mesh),
		MeshID: fix.Meshes[mesh], MeshName: fix.MeshNames[mesh]}, "/", nil, &ccattach.Displaced{}); err != nil {
		t.Fatal(err)
	}
}

func registerOther(t *testing.T, h *ccattach.Host, source string) {
	t.Helper()
	if err := ccattach.Register(h, otherMeshSID, source, "/"); err != nil {
		t.Fatal(err)
	}
}

func setupOtherMesh(t *testing.T, env *agyClaimTestEnv, h *ccattach.Host, fix otherMeshFix, c otherMeshCase) {
	t.Helper()
	for _, s := range c.Stored {
		seedLocalCell(t, s[0], otherMeshIID(s[0], s[1]), fix.Meshes[s[1]], fix.MeshNames[s[1]])
	}
	via := "host"
	if c.Bound != nil {
		via = c.Bound.Via
		if c.Bound.KeyHere {
			seedLocalCell(t, c.Bound.Cell, otherMeshIID(c.Bound.Cell, c.Bound.Mesh), fix.Meshes[c.Bound.Mesh],
				fix.MeshNames[c.Bound.Mesh])
		}
	}
	switch via {
	case "session": // Claude Code's own record names the session; a4sx has no registration of this process
		d := filepath.Join(env.home, "claude-cfg", "sessions")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		rec, _ := json.Marshal(map[string]any{"sessionId": otherMeshSID, "procStart": h.Start})
		if err := os.WriteFile(filepath.Join(d, itoa(h.Pid)+".json"), rec, 0o600); err != nil {
			t.Fatal(err)
		}
	case "host":
		registerOther(t, h, "startup")
	}
	if c.Bound != nil {
		bindOther(t, fix, otherMeshSID, c.Bound.Cell, c.Bound.Mesh)
	}
	if via == "fork" {
		registerOther(t, h, "fork")
	}
	if c.Pending != nil {
		writeOtherPending(t, fix, h, c.Pending.Mesh, c.Pending.Live)
	}
	if _, err := cli.CellsList(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}); err != nil { // cells.json, as a real store has it
		t.Fatal(err)
	}
}

func writeOtherPending(t *testing.T, fix otherMeshFix, h *ccattach.Host, mesh *string, live bool) {
	t.Helper()
	var mid any
	if mesh != nil {
		mid = fix.Meshes[*mesh]
	}
	start := "1"
	if live {
		start = h.Start
	}
	if _, err := ccattach.WriteClaimStatus(otherMeshSID, cli.Obj{{K: "state", V: "approve_in_browser"},
		{K: "verification_url", V: otherMeshLink}, {K: "user_code", V: "AAAA-BBBB"},
		{K: "expires_at", V: "2099-01-01T00:00:00Z"}, {K: "mesh_id", V: mid}, {K: "poller_pid", V: h.Pid},
		{K: "poller_start", V: start}}, ""); err != nil {
		t.Fatal(err)
	}
}

// wantRefusal checks the refusal's form: --json one object on stdout, else one line on stderr; exit 1.
func wantRefusal(t *testing.T, rc int, out, errOut, text string, js bool) {
	t.Helper()
	if rc != 1 {
		t.Fatalf("rc = %d, out %s err %s", rc, out, errOut)
	}
	if !js {
		if out != "" || errOut != cli.Prog+": "+text+"\n" {
			t.Fatalf("out %q err %q", out, errOut)
		}
		return
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	if want := map[string]any{"v": 1.0, "state": "failed", "say": []any{text}}; !reflect.DeepEqual(doc, want) || errOut != "" {
		t.Fatalf("doc %v err %q", doc, errOut)
	}
}

// TestAttachWithAMesh runs the cases tests/test_cc_attach_other_mesh.py runs against cli/amdx.py.
func TestAttachWithAMesh(t *testing.T) {
	fix := readOtherMeshFix(t)
	for _, c := range fix.Cases {
		for _, js := range []bool{true, false} {
			form := "text"
			if js {
				form = "json"
			}
			t.Run(c.ID+"/"+form, func(t *testing.T) {
				env, h, plugin, started := otherMeshEnv(t)
				setupOtherMesh(t, env, h, fix, c)
				if c.Offline {
					t.Setenv("A4SX_BASE", "127.0.0.1:9")
				}
				var argv []string
				if c.Mesh != nil {
					argv = append(argv, "--mesh", fix.Meshes[*c.Mesh])
				}
				if c.As != nil {
					argv = append(argv, "--as", *c.As)
				}
				if js {
					argv = append(argv, "--json")
				}
				before := homeTree(t, env.home)
				var out, errOut bytes.Buffer
				rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, argv)
				if err != nil {
					t.Fatal(err)
				}
				if text, refused := fix.Texts[c.Want.Result]; refused {
					wantRefusal(t, rc, out.String(), errOut.String(), text, js)
					if !reflect.DeepEqual(homeTree(t, env.home), before) {
						t.Error("files changed")
					}
					if len(env.posts)+len(env.spawnedJobs)+len(*started)+plugin.n != 0 {
						t.Errorf("claims %v, pollers %d, proxies %v, plugin %d", env.posts, len(env.spawnedJobs), *started, plugin.n)
					}
					return
				}
				if rc != 0 {
					t.Fatalf("rc = %d, out %s err %s", rc, out.String(), errOut.String())
				}
				mid := fix.Meshes[c.Want.InMesh]
				if c.Want.Result == "claim" {
					if len(env.posts) != 1 || env.posts[0]["mesh_id"] != mid || len(env.spawnedJobs) != 1 || len(*started) != 0 {
						t.Fatalf("claims %v, pollers %d, proxies %v", env.posts, len(env.spawnedJobs), *started)
					}
					var job map[string]any
					if err := json.Unmarshal(env.spawnedJobs[0], &job); err != nil || job["want_mesh"] != mid {
						t.Fatalf("the poller's mesh: %v %v", job["want_mesh"], err)
					}
					return
				}
				if len(env.posts)+len(env.spawnedJobs) != 0 {
					t.Fatalf("claims %v, pollers %d", env.posts, len(env.spawnedJobs))
				}
				if c.Want.Result == "pending" {
					if !strings.Contains(out.String()+errOut.String(), otherMeshLink) || len(*started) != 0 {
						t.Fatalf("out %s err %s proxies %v", out.String(), errOut.String(), *started)
					}
					return
				}
				iid := otherMeshIID(c.Want.Cell, c.Want.InMesh)
				if c.Want.Result != "attached" || !reflect.DeepEqual(*started, []string{iid}) {
					t.Fatalf("%s: proxies %v", c.Want.Result, *started)
				}
				if got := cli.GetStr(agyBindingBySID(otherMeshSID), "instance_id"); got != iid {
					t.Fatalf("bound to %s, want %s", got, iid)
				}
				if js {
					var doc map[string]any
					_ = json.Unmarshal(out.Bytes(), &doc)
					if doc["state"] != "attached" || doc["cell"] != c.Want.Cell || doc["mesh_id"] != mid {
						t.Fatalf("doc %v", doc)
					}
				}
			})
		}
	}
}

// TestACellBoundWhileThePluginIsInstalledCountsToo: a claim approved during the plugin step binds the session to X.
func TestACellBoundWhileThePluginIsInstalledCountsToo(t *testing.T) {
	fix := readOtherMeshFix(t)
	env, h, plugin, started := otherMeshEnv(t)
	registerOther(t, h, "startup")
	plugin.during = func() { bindOther(t, fix, otherMeshSID, "builder", "X") }
	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{"--mesh", fix.Meshes["Y"], "--json"})
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, rc, out.String(), errOut.String(), fix.Texts["other_mesh"], true)
	if len(env.posts)+len(env.spawnedJobs)+len(*started) != 0 {
		t.Fatalf("claims %v, pollers %d, proxies %v", env.posts, len(env.spawnedJobs), *started)
	}
}

// TestAgyConversationInAnotherMesh: the same rule for an Antigravity conversation (Go only), through `cell attach
// --harness agy-attach` and the plugin's `agy-plugin attach`.
func TestAgyConversationInAnotherMesh(t *testing.T) {
	fix := readOtherMeshFix(t)
	x := "X"
	for name, tc := range map[string]struct {
		bound, pending bool
		as             string
		want           string
	}{
		"bound":                          {bound: true, want: "other_mesh"},
		"bound, the same name":           {bound: true, as: "builder", want: "other_mesh"},
		"bound, another name":            {bound: true, as: "helper"},
		"an open claim for another mesh": {pending: true, want: "pending_other"},
	} {
		for _, viaPlugin := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				env, h, _, _ := otherMeshEnv(t)
				if tc.bound {
					bindOther(t, fix, otherMeshSID, "builder", "X")
				}
				if tc.pending {
					writeOtherPending(t, fix, h, &x, true)
				}
				// the stored cells' list is there already, as on any computer with a cell (--as looks into it)
				if _, err := cli.CellsList(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}); err != nil {
					t.Fatal(err)
				}
				before := homeTree(t, env.home)
				argv := []string{"--mesh", fix.Meshes["Y"], "--conversation", otherMeshSID, "--json"}
				if tc.as != "" {
					argv = append(argv, "--as", tc.as)
				}
				var out, errOut bytes.Buffer
				var rc int
				if viaPlugin {
					rc = RunAgyAttach(argv, &out, &errOut)
				} else {
					var err error
					if rc, err = Cmd(cli.Streams{Out: &out, Err: &errOut}, append(argv, "--harness", "agy")); err != nil {
						t.Fatal(err)
					}
				}
				if tc.want == "" {
					if rc != 0 || len(env.posts) != 1 || env.posts[0]["mesh_id"] != fix.Meshes["Y"] {
						t.Fatalf("rc %d claims %v out %s", rc, env.posts, out.String())
					}
					return
				}
				wantRefusal(t, rc, out.String(), errOut.String(), fix.Texts[tc.want], true)
				if !reflect.DeepEqual(homeTree(t, env.home), before) || len(env.posts)+len(env.spawnedJobs) != 0 {
					t.Fatalf("something changed: claims %v, pollers %d", env.posts, len(env.spawnedJobs))
				}
			})
		}
	}
}
