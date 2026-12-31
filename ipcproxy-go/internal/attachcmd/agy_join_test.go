package attachcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func pipeCodeStdin(t *testing.T, content string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if _, err := io.WriteString(w, content); err != nil {
		_ = r.Close()
		_ = w.Close()
		t.Fatalf("write pipe: %v", err)
	}
	_ = w.Close()
	old := codeStdin
	codeStdin = r
	t.Cleanup(func() {
		codeStdin = old
		_ = r.Close()
	})
}

func seedAgyHostSession(t *testing.T, host agyplugin.HostIdentity, sid string, isFork bool) {
	t.Helper()
	dir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	src := "startup"
	if isFork {
		src = "fork"
	}
	if !agyplugin.RegisterSession(dir, host, sid, t.TempDir(), src, isFork) {
		t.Fatalf("RegisterSession(%s, fork=%v) failed", sid, isFork)
	}
}

func TestAgyJoinInviteFromStdin(t *testing.T) {
	env := newAgyClaimTestEnv(t)
	env.runPollerSync = true
	host := mockVerifiedAgyHostSelf(t)
	const liveConv = "conv-agy-invite-live"
	seedAgyHostSession(t, host, liveConv, false)

	base := strings.TrimPrefix(env.srv.URL, "http://")
	inviteSec := "a4sx_minv_" + strings.Repeat("B", 22)
	pipeCodeStdin(t, "https://"+base+"/meshes/invite#"+inviteSec+"\n")

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--join", "-",
		"--as", "agy-new-cell",
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}

	if strings.Contains(out.String(), inviteSec) || strings.Contains(errOut.String(), inviteSec) {
		t.Fatalf("invite secret leaked in output: out=%s err=%s", out.String(), errOut.String())
	}
	if strings.Contains(out.String(), env.secret) || strings.Contains(errOut.String(), env.secret) {
		t.Fatalf("poll secret leaked in output: out=%s err=%s", out.String(), errOut.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if resp["state"] != "attached" || resp["harness"] != cli.AgyAttachHarness {
		t.Fatalf("unexpected response: %s", out.String())
	}
	if resp["session_id"] != liveConv {
		t.Errorf("session_id = %v, want %s (from newestHostReg)", resp["session_id"], liveConv)
	}

	env.mu.Lock()
	posts := append([]map[string]any(nil), env.posts...)
	startedCells := append([]cli.Cell(nil), env.startedCells...)
	startedHarns := append([]string(nil), env.startedHarns...)
	env.mu.Unlock()
	if len(posts) != 1 {
		t.Fatalf("expected 1 POST /meshes/cells/claim, got %d", len(posts))
	}
	if posts[0]["join"] != inviteSec {
		t.Errorf("post.join = %v, want %s", posts[0]["join"], inviteSec)
	}
	if _, hasTarget := posts[0]["target"]; hasTarget {
		t.Errorf("expected no target field on agy invite claim, got %v", posts[0]["target"])
	}
	if len(startedCells) != 1 || startedCells[0].InstanceID != "ins_agynew01" {
		t.Fatalf("startedCells = %+v, want ins_agynew01", startedCells)
	}
	if len(startedHarns) != 1 || startedHarns[0] != cli.AgyAttachHarness {
		t.Fatalf("startedHarns = %v, want [%s]", startedHarns, cli.AgyAttachHarness)
	}

	bindRaw, bindDoc := readBindingsRaw(t)
	if strings.Contains(bindRaw, inviteSec) || strings.Contains(bindRaw, env.secret) {
		t.Fatalf("secret leaked into bindings.json: %s", bindRaw)
	}
	sessions, _ := bindDoc["sessions"].(map[string]any)
	entry, ok := sessions[liveConv].(map[string]any)
	if !ok || entry["harness"] != cli.AgyAttachHarness || entry["instance_id"] != "ins_agynew01" {
		t.Fatalf("expected binding for %q with agy-attach/ins_agynew01, got %#v", liveConv, entry)
	}
}

type agyRedeemEnv struct {
	srv          *httptest.Server
	mu           sync.Mutex
	redeemCodes  []string
	claimPosts   int
	startedCells []cli.Cell
	startedHarns []string
}

func newAgyRedeemEnv(t *testing.T, cellName, iid, meshID, meshName string) *agyRedeemEnv {
	t.Helper()
	d := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, d)
	}
	t.Setenv("A4SX_CELL", "")

	env := &agyRedeemEnv{}
	env.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env.mu.Lock()
		defer env.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == cellRedeem:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if c, ok := body["code"].(string); ok {
				env.redeemCodes = append(env.redeemCodes, c)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":       "ge_read_agy_moved_cell_token_00001",
				"token_type":  "library",
				"scopes":      []string{"mesh:join"},
				"mesh_id":     meshID,
				"instance_id": iid,
				"name":        cellName,
				"meshes":      []string{meshID},
				"cells":       []string{iid},
				"token_id":    "tid_move_1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/meshes/"+meshID:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": meshName})
		case r.Method == http.MethodPost && r.URL.Path == claimStart:
			env.claimPosts++
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(env.srv.Close)
	t.Setenv("A4SX_BASE", strings.TrimPrefix(env.srv.URL, "http://"))

	oAsk := keyStoreAsk
	oStartH := targetStartProxyHarness
	oProxy := targetProxyState
	keyStoreAsk = func(cli.Streams) error { return nil }
	targetProxyState = func(string) cli.Obj { return nil }
	targetStartProxyHarness = func(s cli.Streams, e cli.Cell, harness string) (int, bool, bool) {
		env.mu.Lock()
		env.startedCells = append(env.startedCells, e)
		env.startedHarns = append(env.startedHarns, harness)
		env.mu.Unlock()
		return 8888, true, false
	}
	t.Cleanup(func() {
		keyStoreAsk = oAsk
		targetStartProxyHarness = oStartH
		targetProxyState = oProxy
	})
	return env
}

func TestAgyJoinCellMoveCodeFromStdin(t *testing.T) {
	const (
		meshID   = "msh_1234567890abcdef"
		iid      = "ins_agymove01"
		cellName = "moved-agy"
		liveConv = "conv-agy-move-live"
	)
	env := newAgyRedeemEnv(t, cellName, iid, meshID, "ring")
	host := mockVerifiedAgyHostSelf(t)
	seedAgyHostSession(t, host, liveConv, false)

	moveCode := "a4sx_mcc_" + strings.Repeat("M", 22)
	pipeCodeStdin(t, moveCode+"\n")

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--join", "-",
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), moveCode) || strings.Contains(errOut.String(), moveCode) {
		t.Fatalf("cell move code leaked in output: out=%s err=%s", out.String(), errOut.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if resp["state"] != "attached" || resp["harness"] != cli.AgyAttachHarness || resp["cell"] != cellName {
		t.Fatalf("unexpected attach response: %s", out.String())
	}
	if resp["session_id"] != liveConv {
		t.Errorf("session_id = %v, want %s", resp["session_id"], liveConv)
	}

	env.mu.Lock()
	codes := append([]string(nil), env.redeemCodes...)
	claims := env.claimPosts
	started := append([]cli.Cell(nil), env.startedCells...)
	harns := append([]string(nil), env.startedHarns...)
	env.mu.Unlock()
	if len(codes) != 1 || codes[0] != moveCode {
		t.Fatalf("redeemCodes = %v, want [%s]", codes, moveCode)
	}
	if claims != 0 {
		t.Fatalf("cell move code should not hit /meshes/cells/claim, got %d", claims)
	}
	if len(started) != 1 || started[0].InstanceID != iid || len(harns) != 1 || harns[0] != cli.AgyAttachHarness {
		t.Fatalf("started = (%+v, %v), want (%s, %s)", started, harns, iid, cli.AgyAttachHarness)
	}

	bindRaw, bindDoc := readBindingsRaw(t)
	if strings.Contains(bindRaw, moveCode) {
		t.Fatalf("cell move code leaked into bindings.json")
	}
	sessions, _ := bindDoc["sessions"].(map[string]any)
	entry, ok := sessions[liveConv].(map[string]any)
	if !ok || entry["harness"] != cli.AgyAttachHarness || entry["instance_id"] != iid {
		t.Fatalf("expected binding for %q -> %s, got %#v", liveConv, iid, entry)
	}
}

func TestAgyJoinCellMoveCodeArgv(t *testing.T) {
	const (
		meshID   = "msh_1234567890abcdef"
		iid      = "ins_agymove02"
		cellName = "moved-agy-argv"
		convID   = "conv-agy-move-argv"
	)
	env := newAgyRedeemEnv(t, cellName, iid, meshID, "ring")
	mockVerifiedAgyHostSelf(t)

	moveCode := "a4sx_mcc_" + strings.Repeat("N", 22)

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--join", moveCode,
		"--conversation", convID,
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if resp["state"] != "attached" || resp["cell"] != cellName || resp["session_id"] != convID {
		t.Fatalf("unexpected response: %s", out.String())
	}

	env.mu.Lock()
	codes := append([]string(nil), env.redeemCodes...)
	env.mu.Unlock()
	if len(codes) != 1 || codes[0] != moveCode {
		t.Fatalf("redeemCodes = %v, want [%s]", codes, moveCode)
	}
}

func TestAgyJoinRejectsInviteInArgvAndMeshCombo(t *testing.T) {
	env := newAgyClaimTestEnv(t)

	cases := []struct {
		name string
		argv []string
		want string
	}{
		{
			name: "invite_in_argv",
			argv: []string{"--harness", cli.AgyAttachHarness, "--join", "a4sx_minv_" + strings.Repeat("A", 22), "--json"},
			want: cli.CellAttachTextJoinArgv,
		},
		{
			name: "join_with_mesh",
			argv: []string{"--harness", cli.AgyAttachHarness, "--join", "-", "--mesh", "msh_1234567890abcdef", "--json"},
			want: cli.Format(cli.JoinTextWith, "flag", "--mesh"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, tc.argv)
			if err != nil {
				t.Fatalf("Cmd err: %v", err)
			}
			if rc != 1 {
				t.Fatalf("rc = %d, want 1 (out=%s)", rc, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("out = %q, want substring %q", out.String(), tc.want)
			}
		})
	}
	env.mu.Lock()
	posts := len(env.posts)
	env.mu.Unlock()
	if posts != 0 {
		t.Fatalf("rejected --join hit /meshes/cells/claim %d times, want 0", posts)
	}
}

func TestAgyAttachOmittedConversationFallbackNewestHostReg(t *testing.T) {
	t.Run("live_non_fork", func(t *testing.T) {
		env := newAgyClaimTestEnv(t)
		host := mockVerifiedAgyHostSelf(t)
		const (
			meshID   = "msh_1234567890abcdef"
			iid      = "ins_agyfall01"
			cellName = "moved-local"
			liveConv = "conv-host-newest-1"
		)
		seedLocalCell(t, cellName, iid, meshID, "ring")
		seedAgyHostSession(t, host, liveConv, false)

		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
			"--harness", cli.AgyAttachHarness,
			"--as", cellName,
			"--json",
		})
		if err != nil {
			t.Fatalf("Cmd err: %v", err)
		}
		if rc != 0 {
			t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if resp["state"] != "attached" || resp["session_id"] != liveConv || resp["cell"] != cellName {
			t.Fatalf("unexpected response: %s", out.String())
		}
		_, bindDoc := readBindingsRaw(t)
		sessions, _ := bindDoc["sessions"].(map[string]any)
		entry, ok := sessions[liveConv].(map[string]any)
		if !ok || entry["instance_id"] != iid || entry["harness"] != cli.AgyAttachHarness {
			t.Fatalf("expected binding for %q -> %s, got %#v", liveConv, iid, entry)
		}
		env.mu.Lock()
		started := len(env.startedCells)
		env.mu.Unlock()
		if started != 1 {
			t.Fatalf("expected 1 proxy start, got %d", started)
		}
	})

	t.Run("fork_session_refused", func(t *testing.T) {
		env := newAgyClaimTestEnv(t)
		host := mockVerifiedAgyHostSelf(t)
		const (
			meshID   = "msh_1234567890abcdef"
			iid      = "ins_agyfall02"
			cellName = "moved-fork"
		)
		seedLocalCell(t, cellName, iid, meshID, "ring")
		seedAgyHostSession(t, host, "conv-host-fork-1", true)

		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
			"--harness", cli.AgyAttachHarness,
			"--as", cellName,
			"--json",
		})
		if err != nil {
			t.Fatalf("Cmd err: %v", err)
		}
		if rc != 1 {
			t.Fatalf("expected rc=1 when newestHostReg is a fork, got rc=%d out=%s", rc, out.String())
		}
		if !strings.Contains(out.String(), "pass --conversation") {
			t.Fatalf("expected TextAgyAttachNoConversation, got %s", out.String())
		}
		env.mu.Lock()
		started := len(env.startedCells)
		env.mu.Unlock()
		if started != 0 {
			t.Fatalf("expected 0 proxy starts on fork refusal, got %d", started)
		}
	})
}

func TestAgyJoinCellMovePassesPreviousMeshIDToRebind(t *testing.T) {
	const (
		oldMeshID = "msh_0000000000oldmsh"
		newMeshID = "msh_1234567890newmsh"
		iid       = "ins_agymove03"
		cellName  = "moved-agy-rebind"
		convID    = "conv-agy-move-rebind"
	)
	_ = newAgyRedeemEnv(t, cellName, iid, newMeshID, "ring-new")
	mockVerifiedAgyHostSelf(t)

	// Seed the cell on disk under oldMeshID before moving it.
	seedLocalCell(t, cellName, iid, oldMeshID, "ring-old")

	var calls [][3]string
	origRebind := rebindLinuxSystemdMeshFunc
	rebindLinuxSystemdMeshFunc = func(cName, oMesh, nMesh string) {
		calls = append(calls, [3]string{cName, oMesh, nMesh})
	}
	t.Cleanup(func() { rebindLinuxSystemdMeshFunc = origRebind })

	moveCode := "a4sx_mcc_" + strings.Repeat("R", 22)
	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--join", moveCode,
		"--conversation", convID,
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}
	if len(calls) != 1 || calls[0] != [3]string{cellName, oldMeshID, newMeshID} {
		t.Fatalf("rebind calls = %v, want [%v]", calls, [3]string{cellName, oldMeshID, newMeshID})
	}
}
