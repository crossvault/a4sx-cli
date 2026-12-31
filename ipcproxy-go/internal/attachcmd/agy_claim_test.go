package attachcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type agyClaimTestEnv struct {
	t      *testing.T
	home   string
	srv    *httptest.Server
	secret string

	mu            sync.Mutex
	discVer       string
	posts         []map[string]any
	pollSecrets   []string
	claimReply    map[string]any
	spawnedJobs   [][]byte
	startedCells  []cli.Cell
	startedHarns  []string
	runPollerSync bool
}

func newAgyClaimTestEnv(t *testing.T) *agyClaimTestEnv {
	t.Helper()
	d := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, d)
	}
	t.Setenv("A4SX_CELL", "")

	env := &agyClaimTestEnv{
		t:       t,
		home:    d,
		secret:  "a4sx_mcl_" + strings.Repeat("Z", 22),
		discVer: "0.12.28",
		claimReply: map[string]any{
			"status":         "approved",
			"token":          "ge_read_agy_claim_test_token_0001",
			"token_type":     "library",
			"scopes":         []string{"mesh:join"},
			"mesh_id":        "msh_1234567890abcdef",
			"instance_id":    "ins_agynew01",
			"cell_name":      "agy-new-cell",
			"cells":          []string{"ins_agynew01"},
			"meshes":         []string{"msh_1234567890abcdef"},
			"landing":        map[string]any{"standalone": false, "mesh_id": "msh_1234567890abcdef", "mesh_name": "ring"},
			"token_id":       "tid_agy_1",
			"needs_approval": false,
		},
	}

	claimID := "clm_" + strings.Repeat("a", 32)
	userCode := "ABCD-EFGH"

	env.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env.mu.Lock()
		defer env.mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/.well-known/a4sx.json":
			if env.discVer == "" {
				w.WriteHeader(404)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"protocol": map[string]any{"version": env.discVer, "status": "draft"},
			})
		case r.Method == "POST" && r.URL.Path == "/meshes/cells/claim":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			env.posts = append(env.posts, body)
			// Mirror real collector _parse_target (§20.17): closed schema {harness, pid, started_at, cwd}.
			if rawTgt, has := body["target"]; has && rawTgt != nil {
				tgtObj, ok := rawTgt.(map[string]any)
				if !ok {
					w.WriteHeader(400)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": "bad_field", "details": map[string]any{"field": "target"}},
					})
					return
				}
				allowed := map[string]bool{"harness": true, "pid": true, "started_at": true, "cwd": true}
				for k := range tgtObj {
					if !allowed[k] {
						w.WriteHeader(400)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"error": map[string]any{"code": "bad_field", "details": map[string]any{"field": "target." + k}},
						})
						return
					}
				}
				if _, hasPid := tgtObj["pid"]; !hasPid {
					w.WriteHeader(400)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": "bad_field", "details": map[string]any{"field": "target.pid"}},
					})
					return
				}
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"claim_id":    claimID,
				"user_code":   userCode,
				"poll_secret": env.secret,
				"expires_in":  300,
			})
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/meshes/cells/claim/"):
			env.pollSecrets = append(env.pollSecrets, r.Header.Get(claimHeader))
			_ = json.NewEncoder(w).Encode(env.claimReply)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(env.srv.Close)
	t.Setenv("A4SX_BASE", strings.TrimPrefix(env.srv.URL, "http://"))

	oSpawn := targetSpawnPoller
	oStartH := targetStartProxyHarness
	oProxy := targetProxyState
	oProc := targetProcFacts
	t.Cleanup(func() {
		targetSpawnPoller = oSpawn
		targetStartProxyHarness = oStartH
		targetProxyState = oProxy
		targetProcFacts = oProc
	})

	targetProxyState = func(string) cli.Obj { return nil }
	targetProcFacts = func(pid int) *cli.ProcFacts {
		return &cli.ProcFacts{Argv: []string{"a4sx"}, PPid: 1, Start: "111", Mine: true}
	}
	targetStartProxyHarness = func(s cli.Streams, e cli.Cell, harness string) (int, bool, bool) {
		env.mu.Lock()
		env.startedCells = append(env.startedCells, e)
		env.startedHarns = append(env.startedHarns, harness)
		env.mu.Unlock()
		return 7777, true, false
	}
	targetSpawnPoller = func(argv []string, stdin []byte, logPath string, envp []string) (int, error) {
		copied := append([]byte(nil), stdin...)
		env.mu.Lock()
		env.spawnedJobs = append(env.spawnedJobs, copied)
		syncRun := env.runPollerSync
		env.mu.Unlock()
		if syncRun {
			var pOut, pErr bytes.Buffer
			pollMainFrom(cli.Streams{Out: &pOut, Err: &pErr}, bytes.NewReader(copied))
		}
		return os.Getpid(), nil
	}
	return env
}

func readBindingsRaw(t *testing.T) (string, map[string]any) {
	t.Helper()
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(d, "bindings.json"))
	if err != nil {
		t.Fatalf("read bindings.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal bindings.json: %v", err)
	}
	return string(raw), doc
}

func seedLocalCell(t *testing.T, name, iid, meshID, meshName string) {
	t.Helper()
	kd := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(kd, name+".key")
	if err := cli.WritePrivate(keyPath, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"name":        name,
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{meshID},
		"instance_id": iid,
		"cells":       []string{iid},
		"mesh_name":   meshName,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(kd, name+".json"), raw); err != nil {
		t.Fatal(err)
	}
}

func TestAgyNewCellClaimFlow(t *testing.T) {
	env := newAgyClaimTestEnv(t)
	convID := "conv-agy-claim-1"
	meshID := "msh_1234567890abcdef"

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--mesh", meshID,
		"--as", "agy-new-cell",
		"--conversation", convID,
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}

	// Verify claim secret never appears in output JSON or stderr.
	if strings.Contains(out.String(), env.secret) || strings.Contains(errOut.String(), env.secret) {
		t.Fatalf("claim secret leaked in output: out=%s err=%s", out.String(), errOut.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON output %q: %v", out.String(), err)
	}
	if resp["v"] != float64(1) {
		t.Errorf("v = %v, want 1", resp["v"])
	}
	if resp["state"] != "approve_in_browser" {
		t.Errorf("state = %v, want approve_in_browser", resp["state"])
	}
	if resp["harness"] != cli.AgyAttachHarness {
		t.Errorf("harness = %v, want %s", resp["harness"], cli.AgyAttachHarness)
	}
	if resp["session_id"] != convID {
		t.Errorf("session_id = %v, want %s", resp["session_id"], convID)
	}
	if resp["user_code"] != "ABCD-EFGH" {
		t.Errorf("user_code = %v, want ABCD-EFGH", resp["user_code"])
	}
	vURL, _ := resp["verification_url"].(string)
	if !strings.Contains(vURL, "/meshes/claim#clm_") {
		t.Errorf("verification_url = %q, want /meshes/claim#clm_...", vURL)
	}
	if _, hasCC := resp["day0_watch_command"]; hasCC {
		t.Errorf("unexpected Claude Code day0_watch_command in AGY claim response: %s", out.String())
	}

	// Verify POST /meshes/cells/claim omits target on Antigravity claims (DECISION #3491-T = A).
	env.mu.Lock()
	posts := append([]map[string]any(nil), env.posts...)
	jobs := append([][]byte(nil), env.spawnedJobs...)
	env.mu.Unlock()
	if len(posts) != 1 {
		t.Fatalf("expected 1 POST /meshes/cells/claim, got %d", len(posts))
	}
	post := posts[0]
	if post["mesh_id"] != meshID {
		t.Errorf("post.mesh_id = %v, want %s", post["mesh_id"], meshID)
	}
	if post["name"] != "agy-new-cell" {
		t.Errorf("post.name = %v, want agy-new-cell", post["name"])
	}
	if tgt, hasTarget := post["target"]; hasTarget {
		t.Errorf("expected no target field on Antigravity claim, got %#v", tgt)
	}

	// Verify claim status file does NOT contain the poll secret.
	sp, err := ccattach.ClaimStatusPath(convID)
	if err != nil {
		t.Fatalf("ClaimStatusPath: %v", err)
	}
	csRaw, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("read claim status: %v", err)
	}
	if strings.Contains(string(csRaw), env.secret) {
		t.Fatalf("claim secret leaked into claim status file: %s", string(csRaw))
	}

	// Run the poller with the captured stdin job to complete the browser-approved claim.
	if len(jobs) != 1 {
		t.Fatalf("expected 1 spawned poller job, got %d", len(jobs))
	}
	var pOut, pErr bytes.Buffer
	prc := pollMainFrom(cli.Streams{Out: &pOut, Err: &pErr}, bytes.NewReader(jobs[0]))
	if prc != 0 {
		t.Fatalf("pollMainFrom rc=%d out=%s err=%s", prc, pOut.String(), pErr.String())
	}

	// Verify poll sent X-A4sx-Claim-Secret header.
	env.mu.Lock()
	pSecs := append([]string(nil), env.pollSecrets...)
	startedCells := append([]cli.Cell(nil), env.startedCells...)
	startedHarns := append([]string(nil), env.startedHarns...)
	env.mu.Unlock()
	if len(pSecs) != 1 || pSecs[0] != env.secret {
		t.Fatalf("poll X-A4sx-Claim-Secret headers = %v, want [%s]", pSecs, env.secret)
	}

	// Verify proxy started with agy-attach harness.
	if len(startedCells) != 1 || startedCells[0].InstanceID != "ins_agynew01" {
		t.Fatalf("startedCells = %+v, want ins_agynew01", startedCells)
	}
	if len(startedHarns) != 1 || startedHarns[0] != cli.AgyAttachHarness {
		t.Fatalf("startedHarns = %v, want [%s]", startedHarns, cli.AgyAttachHarness)
	}

	// Verify bindings.json is stamped with harness: "agy-attach", cell ID, and conversation ID, and no secret.
	bindRaw, bindDoc := readBindingsRaw(t)
	if strings.Contains(bindRaw, env.secret) {
		t.Fatalf("claim secret leaked into bindings.json: %s", bindRaw)
	}
	sessions, _ := bindDoc["sessions"].(map[string]any)
	entry, ok := sessions[convID].(map[string]any)
	if !ok {
		t.Fatalf("bindings.json missing session %q: %s", convID, bindRaw)
	}
	if entry["harness"] != cli.AgyAttachHarness {
		t.Errorf("binding.harness = %v, want %s", entry["harness"], cli.AgyAttachHarness)
	}
	if entry["instance_id"] != "ins_agynew01" {
		t.Errorf("binding.instance_id = %v, want ins_agynew01", entry["instance_id"])
	}
	if entry["cell"] != "agy-new-cell" {
		t.Errorf("binding.cell = %v, want agy-new-cell", entry["cell"])
	}
	if entry["mesh_id"] != meshID {
		t.Errorf("binding.mesh_id = %v, want %s", entry["mesh_id"], meshID)
	}
}

func TestAgyNewCellClaimSyncCompletion(t *testing.T) {
	env := newAgyClaimTestEnv(t)
	env.runPollerSync = true
	convID := "conv-agy-sync-1"
	meshID := "msh_1234567890abcdef"

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--mesh", meshID,
		"--conversation", convID,
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("Cmd rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), env.secret) {
		t.Fatalf("claim secret leaked in attached output: %s", out.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp["v"] != float64(1) || resp["state"] != "attached" {
		t.Fatalf("unexpected response: %s", out.String())
	}
	if resp["harness"] != cli.AgyAttachHarness {
		t.Errorf("harness = %v, want %s", resp["harness"], cli.AgyAttachHarness)
	}
	if resp["cell"] != "agy-new-cell" || resp["session_id"] != convID {
		t.Errorf("cell=%v session_id=%v, want agy-new-cell / %s", resp["cell"], resp["session_id"], convID)
	}
	// Verify POST omitted name when --as was omitted.
	env.mu.Lock()
	posts := append([]map[string]any(nil), env.posts...)
	env.mu.Unlock()
	if len(posts) != 1 {
		t.Fatalf("expected 1 POST, got %d", len(posts))
	}
	if _, hasName := posts[0]["name"]; hasName {
		t.Errorf("expected name omitted when --as not passed, got %v", posts[0]["name"])
	}
}

func TestAgyNewCellClaimOmittedConversation(t *testing.T) {
	env := newAgyClaimTestEnv(t)
	env.runPollerSync = true
	meshID := "msh_1234567890abcdef"

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--mesh", meshID,
		"--as", "agy-new-cell",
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
		t.Fatalf("invalid JSON: %v", err)
	}
	sid, _ := resp["session_id"].(string)
	if !strings.HasPrefix(sid, "agy-") {
		t.Fatalf("expected synthetic agy- session_id, got %q", sid)
	}
	_, bindDoc := readBindingsRaw(t)
	sessions, _ := bindDoc["sessions"].(map[string]any)
	entry, ok := sessions[sid].(map[string]any)
	if !ok || entry["harness"] != cli.AgyAttachHarness {
		t.Fatalf("expected binding for %q with harness=%s, got %#v", sid, cli.AgyAttachHarness, entry)
	}
}

func TestAgyExistingCellRebindNoClaim(t *testing.T) {
	env := newAgyClaimTestEnv(t)
	mockVerifiedAgyHostSelf(t)
	meshID := "msh_1234567890abcdef"
	seedLocalCell(t, "existing-agy", "ins_exist01", meshID, "ring")

	// Existing cell rebind WITHOUT --mesh and WITH --mesh must never hit /meshes/cells/claim.
	for _, args := range [][]string{
		{"--harness", cli.AgyAttachHarness, "--as", "existing-agy", "--conversation", "conv-rebind-1", "--json"},
		{"--harness", cli.AgyAttachHarness, "--as", "existing-agy", "--mesh", meshID, "--conversation", "conv-rebind-2", "--json"},
	} {
		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, args)
		if err != nil {
			t.Fatalf("Cmd(%v) err: %v", args, err)
		}
		if rc != 0 {
			t.Fatalf("Cmd(%v) rc=%d out=%s err=%s", args, rc, out.String(), errOut.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if resp["state"] != "attached" || resp["harness"] != cli.AgyAttachHarness || resp["cell"] != "existing-agy" {
			t.Fatalf("unexpected rebind response: %s", out.String())
		}
	}

	env.mu.Lock()
	postCount := len(env.posts)
	env.mu.Unlock()
	if postCount != 0 {
		t.Fatalf("existing cell rebind hit /meshes/cells/claim %d times, want 0", postCount)
	}
}

func TestAgyMissingCellWithoutMeshFailsClosed(t *testing.T) {
	env := newAgyClaimTestEnv(t)

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.AgyAttachHarness,
		"--as", "no-such-cell",
		"--conversation", "conv-missing-1",
		"--json",
	})
	if err != nil {
		t.Fatalf("Cmd err: %v", err)
	}
	if rc != 1 {
		t.Fatalf("expected rc=1 for missing cell without --mesh, got rc=%d out=%s", rc, out.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	wantText := cli.Format(agyplugin.TextAgyCellNotFound, "name", "no-such-cell")
	say, _ := resp["say"].([]any)
	if len(say) == 0 || say[0] != wantText {
		t.Fatalf("expected say[0]=%q, got %v", wantText, resp["say"])
	}
	env.mu.Lock()
	postCount := len(env.posts)
	env.mu.Unlock()
	if postCount != 0 {
		t.Fatalf("missing cell without --mesh hit /meshes/cells/claim %d times, want 0", postCount)
	}
}

func TestParseJobHarnessStrictValidation(t *testing.T) {
	base := `{"session_id":"conv-1","claim_id":"clm_` + strings.Repeat("a", 32) +
		`","poll_secret":"a4sx_mcl_` + strings.Repeat("Z", 22) + `","base":"127.0.0.1:8080","ttl":300`

	// Absent harness and allowlisted string harnesses are accepted.
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"absent", base + `}`, ""},
		{"empty_string", base + `,"harness":""}`, ""},
		{"claude_attach", base + `,"harness":"claude-attach"}`, cli.CellAttachHarness},
		{"agy_attach", base + `,"harness":"agy-attach"}`, cli.AgyAttachHarness},
	} {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			j, ok := parseJob([]byte(tc.raw))
			if !ok {
				t.Fatalf("parseJob(%s) = false, want true", tc.raw)
			}
			if j.harness != tc.want {
				t.Errorf("j.harness = %q, want %q", j.harness, tc.want)
			}
		})
	}

	// Non-string JSON types and unknown harness strings MUST fail closed.
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"int", `123`},
		{"null", `null`},
		{"bool_true", `true`},
		{"bool_false", `false`},
		{"array", `[]`},
		{"object", `{}`},
		{"unknown_string", `"other-harness"`},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			raw := base + `,"harness":` + tc.val + `}`
			if _, ok := parseJob([]byte(raw)); ok {
				t.Fatalf("parseJob accepted invalid harness %s", tc.val)
			}
		})
	}
}
