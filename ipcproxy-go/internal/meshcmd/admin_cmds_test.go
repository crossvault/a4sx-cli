package meshcmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const testAdminMeshID = "msh_0123456789abcdef0123456789abcdef"
const testAdminBase = "session-exchange.com"

func clearHarnessEnv(t *testing.T) {
	t.Helper()
	for _, k := range meshHarnessEnv {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	oldTTY := stdinIsTTY
	oldReader := stdinReader
	stdinIsTTY = func() bool { return false }
	t.Cleanup(func() {
		stdinIsTTY = oldTTY
		stdinReader = oldReader
	})
}

func decodeJSONObj(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return m
}

func writeStoredCellFixture(t *testing.T, meshID, meshName, name, iid, base string, isDefault bool) string {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+".key")
	metaPath := filepath.Join(dir, name+".json")
	meta := map[string]any{
		"name":        name,
		"instance_id": iid,
		"meshes":      []string{meshID},
		"mesh_name":   meshName,
		"cells":       []string{iid},
		"scopes":      []string{"mesh:join"},
		"base":        base,
		"created":     "2026-12-20T10:00:00Z",
	}
	mb, _ := json.MarshalIndent(meta, "", " ")
	if err := cli.WritePrivate(metaPath, append(mb, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(keyPath, []byte("ge_tok_cellsecret1234567890\n")); err != nil {
		t.Fatal(err)
	}
	if isDefault {
		quiet := cli.Streams{Out: &strings.Builder{}, Err: &strings.Builder{}}
		if _, err := cli.CellsListSet(quiet, func(l *cli.CellList) { l.Default = iid }); err != nil {
			t.Fatal(err)
		}
	}
	return keyPath
}

// --- 1. mesh create ---

func TestMeshCreateDesktopJSONAndDefaults(t *testing.T) {
	clearHarnessEnv(t)
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes" {
			return 201, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev","traffic_policy":"own"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Create(cli.Streams{Out: &out, Err: &errb},
		[]string{"team-dev", "--description", "Dev mesh", "--policy", "own", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if len(rt.reqs) != 1 {
		t.Fatalf("expected 1 request, got %d", len(rt.reqs))
	}
	sent := decodeJSONObj(t, string(rt.bodies[0]))
	if sent["name"] != "team-dev" || sent["protocol"] != "a4sx.cells" || sent["protocol_version"] != "0.1" ||
		sent["description"] != "Dev mesh" || sent["traffic_policy"] != "own" {
		t.Fatalf("unexpected POST /meshes body: %+v", sent)
	}
	got := decodeJSONObj(t, out.String())
	if got["mesh_id"] != testAdminMeshID || got["name"] != "team-dev" {
		t.Fatalf("unexpected JSON output: %+v", got)
	}
}

func TestMeshCreateNeedsSigninAndValidation(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_create999"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes" {
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
		}
		if req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status" {
			return 200, `{"status":"confirmed","result_ref":"` + testAdminMeshID + `"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// Without --wait -> exit 3
	var out, errb strings.Builder
	rc, err := Create(cli.Streams{Out: &out, Err: &errb}, []string{"team-dev", "--join-policy", "request"})
	if err != nil || rc != meshExitNeedsBrowser {
		t.Fatalf("no-wait: rc=%d err=%v", rc, err)
	}

	// With --wait --json -> stderr gets confirm lines, stdout gets valid JSON
	out.Reset()
	errb.Reset()
	rc, err = Create(cli.Streams{Out: &out, Err: &errb}, []string{"team-dev", "--join-policy", "request", "--wait", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("wait+json: rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	got := decodeJSONObj(t, out.String())
	if got["mesh_id"] != testAdminMeshID || got["confirmed"] != true {
		t.Fatalf("unexpected confirmed json: %+v", got)
	}

	// Negative validation sends zero HTTP requests.
	prevCount := len(rt.reqs)
	for _, argv := range [][]string{
		{"UpperBad"},
		{"--", "-bad"},
		{"bad-"},
		{strings.Repeat("a", 65)},
		{"good-mesh", "--visibility", "unlisted"},
		{"good-mesh", "--policy", "invalid"},
		{"good-mesh", "--protocol", "BAD PROTO!"},
		{"good-mesh", "--protocol-version", "v1.x"},
	} {
		out.Reset()
		errb.Reset()
		if _, err := Create(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected error for argv=%v", argv)
		}
	}
	if len(rt.reqs) != prevCount {
		t.Fatalf("invalid create args must not send HTTP requests (sent %d)", len(rt.reqs)-prevCount)
	}
}

// --- 2. mesh cell rename ---

func TestMeshCellRenameHappyPathAndRollback(t *testing.T) {
	clearHarnessEnv(t)
	const iid = "ins_rename01"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "PATCH" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/"+iid {
			sent := decodeJSONObj(t, string(body))
			if sent["name"] == "taken-name" {
				return 409, `{"error":{"code":"cell_name_taken","message":"exists"}}`
			}
			return 200, `{"instance":{"instance_id":"` + iid + `","name":"` + sent["name"].(string) + `"}}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	writeStoredCellFixture(t, testAdminMeshID, "team", "alpha", iid, testAdminBase, true)

	// Create agent folder + identity.json to verify folder move & rollback.
	agentDir := filepath.Join(cli.StateA4sx(), "agents", "alpha")
	if err := cli.EnsurePrivateDir(agentDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	identPath := filepath.Join(agentDir, "identity.json")
	if err := cli.WritePrivate(identPath, []byte(`{"name":"alpha","aid":"I1234567890abcdef"}`)); err != nil {
		t.Fatal(err)
	}

	// Case 0: Same name -> no-op exit 0, zero HTTP calls
	var out, errb strings.Builder
	rc, err := CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"alpha", "alpha", "--mesh", testAdminMeshID})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "already named «alpha»") {
		t.Fatalf("same-name rc=%d err=%v out=%q", rc, err, out.String())
	}

	// Case 1: 409 cell_name_taken -> rolls back folder + identity.json!
	out.Reset()
	errb.Reset()
	_, err = CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"alpha", "taken-name", "--mesh", testAdminMeshID})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "already have a cell «taken-name»") {
		t.Fatalf("taken-name err=%v, want ExitError", err)
	}
	if b, rerr := os.ReadFile(identPath); rerr != nil || !strings.Contains(string(b), `"alpha"`) {
		t.Fatalf("rollback failed: err=%v content=%q", rerr, string(b))
	}

	// Case 2: Happy path rename alpha -> beta
	out.Reset()
	errb.Reset()
	rc, err = CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"alpha", "beta", "--mesh", testAdminMeshID})
	if err != nil || rc != 0 {
		t.Fatalf("rename rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Renamed the cell «alpha» to «beta»") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	if !lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "beta.key")) {
		t.Fatalf("expected beta.key after rename")
	}
	if lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "alpha.key")) {
		t.Fatalf("alpha.key should be removed after rename")
	}
	newIdent := filepath.Join(cli.StateA4sx(), "agents", "beta", "identity.json")
	if b, rerr := os.ReadFile(newIdent); rerr != nil || !strings.Contains(string(b), `"beta"`) {
		t.Fatalf("identity not moved/updated: err=%v content=%q", rerr, string(b))
	}
	lst, err := cli.CellsList(cli.Streams{Out: &out, Err: &errb})
	if err != nil || lst.Default != iid {
		t.Fatalf("default cell lost after rename: default=%q want %q", lst.Default, iid)
	}

	// Case 3: Negative validation (bad new name, reserved name)
	for _, bad := range []string{"BadUpper", "cells", "pinned", strings.Repeat("x", 49)} {
		if _, err := CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"beta", bad}); err == nil {
			t.Errorf("expected error for rename to %q", bad)
		}
	}
}

// --- 3, 4, 5. mesh cell approve / deny / revoke ---

func TestMeshCellApproveConfirmedAndHarnessNoBrowser(t *testing.T) {
	clearHarnessEnv(t)
	const iid = "ins_pend01"
	const intent = "cfi_appcell1"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"` + iid + `","name":"new-cell","status":"pending","member_id":"mbr_1"},{"instance_id":"ins_res01","name":"reserved-cell","status":"reserved"},{"instance_id":"ins_act01","name":"active-cell","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[{"member_id":"mbr_1","display_name":"Alice"}]}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/"+iid+"/approve":
			return 202, `{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed","result_ref":"` + iid + `"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	opened := 0
	openURL = func(u string, noBrowser bool) (bool, string, func()) {
		opened++
		return true, "", func() {}
	}

	// Happy path with --wait
	var out, errb strings.Builder
	rc, err := CellApprove(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "new-cell", "--wait"})
	if err != nil || rc != 0 {
		t.Fatalf("approve rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if opened != 1 || !strings.Contains(out.String(), "let «new-cell» ("+iid+") into «team»") {
		t.Fatalf("unexpected approve output (opened=%d): %q", opened, out.String())
	}

	// Reserved cell refuses before POST
	_, err = CellApprove(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "reserved-cell"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "hasn't started yet") {
		t.Fatalf("reserved cell err=%v", err)
	}

	// Active cell refuses before POST
	_, err = CellApprove(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "active-cell"})
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "isn't waiting for an admin") {
		t.Fatalf("active cell err=%v", err)
	}

	// Inside harness: NEVER opens browser, prints harness reason
	t.Setenv("CLAUDECODE", "1")
	opened = 0
	out.Reset()
	errb.Reset()
	rc, err = CellApprove(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, iid})
	if err != nil || rc != meshExitNeedsBrowser {
		t.Fatalf("harness approve rc=%d err=%v", rc, err)
	}
	if opened != 0 {
		t.Fatalf("browser must NEVER be opened inside harness")
	}
	if !strings.Contains(out.String(), "CLAUDECODE is set") {
		t.Fatalf("expected harness reason in output: %q", out.String())
	}
}

func TestMeshCellDenyAndRevoke(t *testing.T) {
	clearHarnessEnv(t)
	var called []string
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		called = append(called, req.Method+" "+req.URL.Path)
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_pend01","name":"pcell","status":"pending"},{"instance_id":"ins_act01","name":"acell","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[]}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/ins_pend01/deny":
			return 204, ``
		case req.Method == "DELETE" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/ins_act01":
			return 204, ``
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// Deny pending cell with --yes
	var out, errb strings.Builder
	rc, err := CellDeny(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "pcell", "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "denied the pending cell «pcell»") {
		t.Fatalf("deny rc=%d err=%v out=%q", rc, err, out.String())
	}

	// Deny active cell refused with helpful revoke message
	_, err = CellDeny(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "acell", "--yes"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "is not a pending cell") {
		t.Fatalf("deny active err=%v", err)
	}

	// Revoke active cell with --yes
	out.Reset()
	errb.Reset()
	rc, err = CellRevoke(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "ins_act01", "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "revoked the cell «acell»") {
		t.Fatalf("revoke rc=%d err=%v out=%q", rc, err, out.String())
	}

	// Non-TTY without --yes refused
	_, err = CellRevoke(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "ins_act01"})
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "not a terminal") {
		t.Fatalf("non-tty revoke err=%v", err)
	}

	// Inside harness refused before any HTTP call
	prevLen := len(called)
	t.Setenv("A4SX_HARNESS", "1")
	if _, err := CellDeny(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "pcell", "--yes"}); err == nil {
		t.Fatalf("expected harness refusal for deny")
	}
	if _, err := CellRevoke(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "ins_act01", "--yes"}); err == nil {
		t.Fatalf("expected harness refusal for revoke")
	}
	if len(called) != prevLen {
		t.Fatalf("harness refusal must not send HTTP requests")
	}
}

// --- 6. mesh settings ---

func TestMeshSettingsGetUpdateAndValidation(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_set01"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","role":"owner","delivery":{"ttl_s":900,"offline":"drop"}}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/delivery":
			sent := decodeJSONObj(t, string(body))
			if sent["ttl_s"] == float64(7200) {
				return 202, `{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}`
			}
			return 200, `{"delivery":{"ttl_s":1800,"offline":"queue","queue_max":50,"overflow":"drop_oldest"}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// Show --json
	var out, errb strings.Builder
	rc, err := Settings(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("settings show rc=%d err=%v", rc, err)
	}
	doc := decodeJSONObj(t, out.String())
	if doc["mesh_id"] != testAdminMeshID {
		t.Fatalf("unexpected settings JSON: %+v", doc)
	}
	deliv, _ := doc["delivery"].(map[string]any)
	if deliv["ttl_s"] != float64(900) || deliv["offline"] != "drop" {
		t.Fatalf("unexpected delivery object: %+v", deliv)
	}

	// Update with TTL + queue + queue-max + overflow
	out.Reset()
	errb.Reset()
	rc, err = Settings(cli.Streams{Out: &out, Err: &errb},
		[]string{testAdminMeshID, "--delivery-ttl", "30m", "--offline", "queue", "--queue-max", "50", "--overflow", "drop_oldest", "--wait"})
	if err != nil || rc != 0 {
		t.Fatalf("settings update rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	putBody := decodeJSONObj(t, string(rt.bodies[len(rt.bodies)-1]))
	if putBody["ttl_s"] != float64(1800) || putBody["offline"] != "queue" || putBody["queue_max"] != float64(50) || putBody["overflow"] != "drop_oldest" {
		t.Fatalf("unexpected PUT /delivery body: %+v", putBody)
	}

	// Lengthening TTL -> 202 confirm_url -> waits & confirms
	out.Reset()
	errb.Reset()
	rc, err = Settings(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--delivery-ttl", "2h", "--wait"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "confirmed in the browser.") {
		t.Fatalf("settings 202 confirm rc=%d err=%v out=%q", rc, err, out.String())
	}

	// Negative validation (zero HTTP calls)
	prevReqs := len(rt.reqs)
	for _, argv := range [][]string{
		{testAdminMeshID, "--delivery-ttl", "10s"},
		{testAdminMeshID, "--delivery-ttl", "25h"},
		{testAdminMeshID, "--delivery-ttl", "bad"},
		{testAdminMeshID, "--queue-max", "50"},
		{testAdminMeshID, "--offline", "queue", "--queue-max", "19"},
		{testAdminMeshID, "--offline", "queue", "--queue-max", "201"},
		{testAdminMeshID, "--offline", "bogus"},
		{testAdminMeshID, "--cell", "alpha"},
	} {
		if _, err := Settings(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected validation error for settings argv=%v", argv)
		}
	}
	if len(rt.reqs) != prevReqs {
		t.Fatalf("invalid settings args sent %d HTTP requests", len(rt.reqs)-prevReqs)
	}
}

// --- 7. mesh policy ---

func TestMeshPolicyExportShowEffectiveExplainAndPreset(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_pol01"
	policy404 := false
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own","my_member_id":"mbr_1","role":"owner"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			if policy404 {
				return 404, `{"error":{"code":"not_found"}}`
			}
			return 200, `{"policy_mode":"grants","preset":"own","version":3,"document":{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message","reply"]}],"deny":[],"groups":{},"tests":[]}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/effective":
			return 200, `{"policy":"own","policy_rev":3,"cells":[{"instance_id":"ins_a","name":"alpha","status":"active","can_talk_to":1,"reachable_from":1}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_a","name":"alpha","aid":"Iaaaaaaaaaaaaaaaa","status":"active","member_id":"mbr_1"},{"instance_id":"ins_b","name":"beta","aid":"Ibbbbbbbbbbbbbbbb","status":"active","member_id":"mbr_2"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[{"member_id":"mbr_1","display_name":"Alice"},{"member_id":"mbr_2","display_name":"Bob"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/explain":
			q := req.URL.Query()
			if q.Get("src") != "ins_a" || q.Get("dst") != "ins_b" || q.Get("cap") != "message" {
				return 400, `{"error":{"code":"bad_query"}}`
			}
			return 200, `{"decision":"allowed","by":"grant","rules":[{"ref":"grant:0","src":"cell:ins_a","dst":"cell:ins_b"}]}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/traffic-policy":
			sent := decodeJSONObj(t, string(body))
			if sent["traffic_policy"] == "open" {
				return 202, `{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}`
			}
			return 200, `{"traffic_policy":"` + sent["traffic_policy"].(string) + `"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// 1) --export --json
	var out, errb strings.Builder
	rc, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--export", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("policy export rc=%d err=%v errb=%q", rc, err, errb.String())
	}
	expDoc := decodeJSONObj(t, out.String())
	if expDoc["policy_mode"] != "grants" || expDoc["version"] != float64(3) {
		t.Fatalf("unexpected export doc: %+v", expDoc)
	}

	// 2) --json fallback on preset-only server (/policy -> 404)
	policy404 = true
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("policy fallback json rc=%d err=%v", rc, err)
	}
	fbDoc := decodeJSONObj(t, out.String())
	if fbDoc["mesh_id"] != testAdminMeshID || fbDoc["traffic_policy"] != "own" {
		t.Fatalf("unexpected fallback doc: %+v", fbDoc)
	}
	policy404 = false

	// 3) --effective --json
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--effective", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("policy effective rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	effDoc := decodeJSONObj(t, out.String())
	if effDoc["v"] != float64(1) || effDoc["effective"] == nil {
		t.Fatalf("unexpected effective doc: %+v", effDoc)
	}

	// 4) --explain cell:alpha beta --json (both cell: prefix and plain name!)
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--explain", "cell:alpha", "beta", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("policy explain rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	exDoc := decodeJSONObj(t, out.String())
	explainObj, _ := exDoc["explain"].(map[string]any)
	if explainObj["decision"] != "allowed" {
		t.Fatalf("unexpected explain doc: %+v", exDoc)
	}

	// 5) Set preset positional (stricter -> immediate 200)
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "closed", "--wait"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "traffic policy: closed") {
		t.Fatalf("policy set closed rc=%d err=%v out=%q", rc, err, out.String())
	}

	// 6) Set preset via --preset open --wait (widening -> 202 confirm_url -> confirmed)
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--preset", "open", "--wait"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "confirmed in the browser.") {
		t.Fatalf("policy set open rc=%d err=%v out=%q", rc, err, out.String())
	}

	// 7) Validation errors
	for _, argv := range [][]string{
		{testAdminMeshID, "invalid-preset"},
		{testAdminMeshID, "open", "--preset", "closed"},
		{testAdminMeshID, "--effective", "--show-matrix"},
		{testAdminMeshID, "--cell", "alpha"},
		{testAdminMeshID, "--cap", "reply"},
		{testAdminMeshID, "--explain", "only-one"},
	} {
		if _, err := Policy(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected error for policy argv=%v", argv)
		}
	}
}

// --- 8. mesh permit ---

func TestMeshPermitAllModesAndBrowserConfirmJSON(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_perm01"
	curDoc := `{"grants":[],"deny":[],"groups":{},"tests":[]}`
	curVer := 1
	return202 := false
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_a","name":"alpha","status":"active"},{"instance_id":"ins_b","name":"beta","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"mesh_id":"` + testAdminMeshID + `","policy_mode":"grants","preset":"own","version":` + itoa(curVer) + `,"document":` + curDoc + `}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			if return202 {
				return 202, `{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}`
			}
			sent := decodeJSONObj(t, string(body))
			b, _ := json.Marshal(sent["document"])
			curDoc = string(b)
			curVer++
			return 200, `{"version":` + itoa(curVer) + `,"diff":{"gained":1,"lost":0}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed","result_ref":"v9"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// Test every mode flag used by SetMeshTrafficRule in mesh_admin.go
	modes := []struct {
		from, to, flag string
	}{
		{"cell:alpha", "cell:beta", "--both"},
		{"alpha", "beta", "--one-way"},
		{"alpha", "beta", "--none"},
		{"alpha", "beta", "--default"},
		{"group:ops", "*", "--block"},
		{"group:ops", "*", "--unblock"},
		{"tag:prod", "*", "--both"},
		{"tag:prod", "*", "--remove"},
	}
	for _, tc := range modes {
		var out, errb strings.Builder
		rc, err := Permit(cli.Streams{Out: &out, Err: &errb},
			[]string{testAdminMeshID, tc.from, tc.to, tc.flag, "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("permit %s %s %s failed: rc=%d err=%v out=%q errb=%q", tc.from, tc.to, tc.flag, rc, err, out.String(), errb.String())
		}
		got := decodeJSONObj(t, out.String())
		if got["v"] != float64(1) {
			t.Fatalf("permit %s invalid json v: %+v", tc.flag, got)
		}
	}

	// Widening 202 confirm_url with --json -> confirm prompt goes to stderr, stdout is valid JSON!
	return202 = true
	var out, errb strings.Builder
	rc, err := Permit(cli.Streams{Out: &out, Err: &errb},
		[]string{testAdminMeshID, "alpha", "beta", "--both", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("permit 202+json rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	got := decodeJSONObj(t, out.String())
	saved, _ := got["saved"].(map[string]any)
	if saved["confirmed"] != true || saved["result_ref"] != "v9" {
		t.Fatalf("unexpected 202+json saved: %+v", got)
	}
	if !strings.Contains(errb.String(), "/meshes/confirm/"+intent) {
		t.Fatalf("confirm link should be on stderr under --json, got %q", errb.String())
	}
	return202 = false

	// Mutex flags refused
	for _, argv := range [][]string{
		{testAdminMeshID, "alpha", "beta", "--both", "--one-way"},
		{testAdminMeshID, "alpha", "beta", "--block", "--remove"},
		{testAdminMeshID, "group:ops", "beta", "--one-way"},
		{testAdminMeshID, "group:BAD!", "beta", "--block"},
	} {
		if _, err := Permit(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected error for permit argv=%v", argv)
		}
	}

	// Harness guard refuses permit
	t.Setenv("CLAUDECODE", "1")
	if _, err := Permit(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "alpha", "beta", "--both"}); err == nil {
		t.Fatalf("expected harness refusal for permit")
	}
}

// --- 9. mesh invite ---

func TestMeshInviteListCreateRevokeAndValidation(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_inv01"
	const secret = "a4sx_minv_NEVERPRINTTHISSECRET1234"
	var lastMethod, lastPath string
	var lastBody map[string]any
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		lastMethod, lastPath = req.Method, req.URL.Path
		if len(body) > 0 {
			lastBody = decodeJSONObj(t, string(body))
		}
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/invites":
			return 200, `{"invites":[{"invite_id":"inv_aaa111","status":"active","role":"member","uses":0,"max_uses":5,"expires_at":"2026-12-28T00:00:00Z"}]}`
		case req.Method == "DELETE" && req.URL.Path == "/meshes/"+testAdminMeshID+"/invites/inv_aaa111":
			return 204, ``
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/invites":
			if lastBody["public"] == true && lastBody["note"] == "nohub" {
				return 400, `{"error":{"code":"bad_field","details":{"field":"public","reason":"no_hub"}}}`
			}
			if lastBody["note"] == "direct201" {
				return 201, `{"invite":{"invite_id":"inv_direct1"},"secret":"` + secret + `"}`
			}
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed","result_ref":"inv_new99"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// List --json
	var out, errb strings.Builder
	rc, err := Invite(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--list", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("invite list rc=%d err=%v", rc, err)
	}
	listDoc := decodeJSONObj(t, out.String())
	if invs, _ := listDoc["invites"].([]any); len(invs) != 1 {
		t.Fatalf("unexpected invites list: %+v", listDoc)
	}

	// Revoke
	out.Reset()
	errb.Reset()
	rc, err = Invite(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--revoke", "inv_aaa111"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "revoked inv_aaa111") {
		t.Fatalf("invite revoke rc=%d err=%v out=%q", rc, err, out.String())
	}
	if lastMethod != "DELETE" || lastPath != "/meshes/"+testAdminMeshID+"/invites/inv_aaa111" {
		t.Fatalf("wrong revoke request: %s %s", lastMethod, lastPath)
	}

	// Create invite -> 409 needs_signin + --wait -> confirmed
	out.Reset()
	errb.Reset()
	rc, err = Invite(cli.Streams{Out: &out, Err: &errb},
		[]string{testAdminMeshID, "--role", "member", "--email", "alice@example.com", "--max-uses", "5", "--expires", "24h", "--note", "welcome", "--wait"})
	if err != nil || rc != 0 {
		t.Fatalf("invite create rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if lastBody["bound_email"] != "alice@example.com" || lastBody["max_uses"] != float64(5) ||
		lastBody["expires_in_s"] != float64(86400) || lastBody["role"] != "member" || lastBody["note"] != "welcome" {
		t.Fatalf("unexpected invite POST body: %+v", lastBody)
	}

	// Direct 201 must NEVER print invite secret
	out.Reset()
	errb.Reset()
	rc, err = Invite(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--note", "direct201"})
	if err != nil || rc != 0 {
		t.Fatalf("invite direct201 rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), secret) || strings.Contains(errb.String(), secret) {
		t.Fatalf("invite secret leaked to output!")
	}
	if !strings.Contains(out.String(), "invite inv_direct1 created") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// Public invite with no_hub error
	out.Reset()
	errb.Reset()
	rc, err = Invite(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--public", "--note", "nohub"})
	if err != nil || rc != 1 || !strings.Contains(errb.String(), "has no hub right now") {
		t.Fatalf("no_hub rc=%d err=%v errb=%q", rc, err, errb.String())
	}

	// Negative validation
	for _, argv := range [][]string{
		{testAdminMeshID, "--revoke", "jrq_wrong"},
		{testAdminMeshID, "--revoke", "bad"},
		{testAdminMeshID, "--public", "--email", "a@b.com"},
		{testAdminMeshID, "--public", "--role", "admin"},
		{testAdminMeshID, "--email", "not-an-email"},
		{testAdminMeshID, "--expires", "7w"},
		{testAdminMeshID, "--max-uses", "0"},
		{testAdminMeshID, "--max-uses", "51"},
		{testAdminMeshID, "--public", "--max-uses", "5001"},
		{testAdminMeshID, "--role", "owner"},
	} {
		if _, err := Invite(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected validation error for invite argv=%v", argv)
		}
	}
}

// --- 10 & 11. mesh requests & mesh approve ---

func TestMeshRequestsAndApprove(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_req01"
	var lastReqMethod, lastReqPath string
	var lastReqBody map[string]any
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		lastReqMethod, lastReqPath = req.Method, req.URL.Path
		if len(body) > 0 {
			lastReqBody = decodeJSONObj(t, string(body))
		}
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests":
			if req.URL.Query().Get("status") != "pending" {
				return 400, `{}`
			}
			return 200, `{"requests":[{"request_id":"jrq_req123","display_name":"Bob","status":"pending","created_at":"2026-12-21T10:00:00Z","message":"please let me in"}]}`
		case req.Method == "DELETE" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests/jrq_req123":
			return 204, ``
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests/jrq_req123/approve":
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests/jrq_req123/deny":
			return 200, `{"status":"denied"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

	// List requests --status pending --json
	var out, errb strings.Builder
	rc, err := Requests(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--status", "pending", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("requests list rc=%d err=%v", rc, err)
	}
	reqDoc := decodeJSONObj(t, out.String())
	if rs, _ := reqDoc["requests"].([]any); len(rs) != 1 {
		t.Fatalf("unexpected requests json: %+v", reqDoc)
	}

	// Withdraw request
	out.Reset()
	errb.Reset()
	rc, err = Requests(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--withdraw", "jrq_req123"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "withdrew jrq_req123") {
		t.Fatalf("withdraw rc=%d err=%v out=%q", rc, err, out.String())
	}

	// Approve request -> 409 needs_signin + --wait
	out.Reset()
	errb.Reset()
	rc, err = Approve(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "jrq_req123", "--wait"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "confirmed in the browser.") {
		t.Fatalf("approve rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if lastReqBody["role"] != "member" {
		t.Fatalf("expected role=member on approve, got %+v", lastReqBody)
	}

	// Deny request with --reason
	out.Reset()
	errb.Reset()
	rc, err = Approve(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "jrq_req123", "--deny", "--reason", "not on team", "--wait"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "denied jrq_req123") {
		t.Fatalf("deny rc=%d err=%v out=%q", rc, err, out.String())
	}
	if lastReqMethod != "POST" || lastReqPath != "/meshes/"+testAdminMeshID+"/requests/jrq_req123/deny" || lastReqBody["reason"] != "not on team" {
		t.Fatalf("unexpected deny call: %s %s %+v", lastReqMethod, lastReqPath, lastReqBody)
	}

	// Validation
	for _, argv := range [][]string{
		{testAdminMeshID, "--status", "bogus"},
		{testAdminMeshID, "--withdraw", "inv_wrong"},
	} {
		if _, err := Requests(cli.Streams{Out: &out, Err: &errb}, argv); err == nil {
			t.Errorf("expected error for requests argv=%v", argv)
		}
	}
	for _, badID := range []string{"inv_wrong", "bad", "../x"} {
		if _, err := Approve(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, badID}); err == nil {
			t.Errorf("expected error for approve id=%q", badID)
		}
	}
}

func TestAdminSecretRedactionOnErrors(t *testing.T) {
	clearHarnessEnv(t)
	const leak = "a4sx_minv_SECRET_TOKEN_XYZ123456"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		return 500, `{"error":{"code":"boom","message":"failed with ` + leak + `"}}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Requests(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--json"})
	if err != nil || rc != 1 {
		t.Fatalf("expected rc=1, got rc=%d err=%v", rc, err)
	}
	if strings.Contains(errb.String(), leak) || strings.Contains(out.String(), leak) {
		t.Fatalf("secret was not redacted! out=%q err=%q", out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "<redacted>") {
		t.Fatalf("expected <redacted> marker in stderr: %q", errb.String())
	}
}

func TestMeshPermitPolicyChangedRetryAndCrossOriginConfirmRejected(t *testing.T) {
	clearHarnessEnv(t)
	puts := 0
	ver := 1
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_a","name":"alpha","status":"active"},{"instance_id":"ins_b","name":"beta","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"mesh_id":"` + testAdminMeshID + `","policy_mode":"grants","preset":"own","version":` + itoa(ver) + `,"document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			puts++
			if puts == 1 {
				ver = 2
				return 409, `{"error":{"code":"policy_changed","details":{"version":2}}}`
			}
			return 200, `{"version":3,"diff":{"gained":1,"lost":0}}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/traffic-policy":
			return 202, `{"confirm_url":"https://evil.example/meshes/confirm/cfi_hijack123"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) {
		t.Errorf("openURL must never be called for cross-origin confirm_url: %q", u)
		return false, "", func() {}
	}

	// Permit retries once on policy_changed
	var out, errb strings.Builder
	rc, err := Permit(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "alpha", "beta", "--both", "--json"})
	if err != nil || rc != 0 || puts != 2 {
		t.Fatalf("policy_changed retry failed: rc=%d err=%v puts=%d errb=%q", rc, err, puts, errb.String())
	}

	// Policy preset rejects cross-origin confirm_url fail-closed (exit 3, never opens browser)
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "open", "--wait"})
	if err != nil || rc != meshExitNeedsBrowser {
		t.Fatalf("cross-origin policy confirm: rc=%d err=%v, want %d", rc, err, meshExitNeedsBrowser)
	}
	if !strings.Contains(out.String(), "gave no confirmation link") {
		t.Fatalf("expected fail-closed message, got %q", out.String())
	}
}

func TestMeshCellRenameNeedsSigninWaitConfirmed(t *testing.T) {
	clearHarnessEnv(t)
	const iid = "ins_ren409"
	const intent = "cfi_ren409"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "PATCH" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/"+iid {
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
		}
		if req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status" {
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }
	writeStoredCellFixture(t, testAdminMeshID, "team", "oldc", iid, testAdminBase, false)

	// Without --wait -> exit 3, key stays oldc
	var out, errb strings.Builder
	rc, err := CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"oldc", "newc", "--mesh", testAdminMeshID})
	if err != nil || rc != meshExitNeedsBrowser {
		t.Fatalf("rename 409 no-wait: rc=%d err=%v", rc, err)
	}
	if !lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "oldc.key")) {
		t.Fatalf("oldc.key should remain on no-wait 409")
	}

	// With --wait -> confirms & moves key to newc
	out.Reset()
	errb.Reset()
	rc, err = CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"oldc", "newc", "--mesh", testAdminMeshID, "--wait"})
	if err != nil || rc != 0 {
		t.Fatalf("rename 409 wait: rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	if !lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "newc.key")) {
		t.Fatalf("expected newc.key after confirmed rename")
	}
}

func TestMeshCellRenamePostHumanStepTOCTOUBusyDir(t *testing.T) {
	clearHarnessEnv(t)
	const iid = "ins_renrace"
	const intent = "cfi_renrace"
	var busyMarker string
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "PATCH" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances/"+iid {
			return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
		}
		if req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status" {
			// Simulate a conflicting target agent folder appearing while waiting for browser confirmation.
			busyDir := filepath.Join(cli.StateA4sx(), "agents", "newrace")
			if err := cli.EnsurePrivateDir(busyDir, cli.StateHome()); err != nil {
				t.Errorf("EnsurePrivateDir busyDir: %v", err)
			}
			busyMarker = filepath.Join(busyDir, "keep.txt")
			if err := cli.WritePrivate(busyMarker, []byte("precious")); err != nil {
				t.Errorf("WritePrivate busyMarker: %v", err)
			}
			return 200, `{"status":"confirmed"}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }
	writeStoredCellFixture(t, testAdminMeshID, "team", "oldrace", iid, testAdminBase, false)
	oldAgentDir := filepath.Join(cli.StateA4sx(), "agents", "oldrace")
	if err := cli.EnsurePrivateDir(oldAgentDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(oldAgentDir, "identity.json"), []byte(`{"name":"oldrace","aid":"I1234567890abcdef"}`)); err != nil {
		t.Fatal(err)
	}

	var out, errb strings.Builder
	_, err := CellRename(cli.Streams{Out: &out, Err: &errb}, []string{"oldrace", "newrace", "--mesh", testAdminMeshID, "--wait"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected ExitError on post-confirm TOCTOU busy dir, got %v", err)
	}
	// Must report MeshTextRenameLocalFailed (server already renamed), NOT MeshTextRenameMoveFailed.
	if !strings.Contains(ee.Text, "the cell is now «newrace» on the server") {
		t.Fatalf("expected MeshTextRenameLocalFailed wording, got %q", ee.Text)
	}
	// Conflicting folder must NOT be clobbered.
	if b, rerr := os.ReadFile(busyMarker); rerr != nil || string(b) != "precious" {
		t.Fatalf("conflicting folder clobbered: err=%v data=%q", rerr, string(b))
	}
	// Old key and agent folder must stay intact for retry.
	if !lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "oldrace.key")) {
		t.Fatalf("oldrace.key should stay intact for retry")
	}
	if !lexists(oldAgentDir) {
		t.Fatalf("oldrace agent dir should stay intact for retry")
	}
}

func TestJSONCommandsRoute409NeedsSigninToStderrNotStdout(t *testing.T) {
	clearHarnessEnv(t)
	const intent = "cfi_json409"
	needs409 := `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`

	cases := []struct {
		name string
		fn   func(cli.Streams) (int, error)
		rt   func(req *http.Request) (int, string)
	}{
		{
			name: "mesh invite --list --json",
			fn:   func(s cli.Streams) (int, error) { return Invite(s, []string{testAdminMeshID, "--list", "--json"}) },
			rt: func(req *http.Request) (int, string) {
				if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/invites" {
					return 409, needs409
				}
				return 500, `{}`
			},
		},
		{
			name: "mesh requests --json",
			fn:   func(s cli.Streams) (int, error) { return Requests(s, []string{testAdminMeshID, "--json"}) },
			rt: func(req *http.Request) (int, string) {
				if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests" {
					return 409, needs409
				}
				return 500, `{}`
			},
		},
		{
			name: "mesh settings --json",
			fn:   func(s cli.Streams) (int, error) { return Settings(s, []string{testAdminMeshID, "--json"}) },
			rt: func(req *http.Request) (int, string) {
				if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID {
					return 409, needs409
				}
				return 500, `{}`
			},
		},
		{
			name: "mesh policy --json fallback GET",
			fn:   func(s cli.Streams) (int, error) { return Policy(s, []string{testAdminMeshID, "--json"}) },
			rt: func() func(req *http.Request) (int, string) {
				meshGets := 0
				return func(req *http.Request) (int, string) {
					if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID {
						meshGets++
						if meshGets == 1 {
							return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team"}`
						}
						return 409, needs409
					}
					if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy" {
						return 404, `{"error":{"code":"not_found"}}`
					}
					return 500, `{}`
				}
			}(),
		},
		{
			name: "mesh policy --mode grants --json",
			fn: func(s cli.Streams) (int, error) {
				return Policy(s, []string{testAdminMeshID, "--mode", "grants", "--json"})
			},
			rt: func(req *http.Request) (int, string) {
				switch {
				case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
					return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team"}`
				case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
					return 200, `{"version":2,"policy_mode":"preset","preset":"own","document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`
				case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/mode":
					return 409, needs409
				}
				return 500, `{}`
			},
		},
		{
			name: "mesh policy --rollback 1 --json",
			fn: func(s cli.Streams) (int, error) {
				return Policy(s, []string{testAdminMeshID, "--rollback", "1", "--json"})
			},
			rt: func(req *http.Request) (int, string) {
				switch {
				case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
					return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team"}`
				case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
					return 200, `{"version":2,"policy_mode":"grants","preset":"own","document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`
				case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/rollback":
					return 409, needs409
				}
				return 500, `{}`
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) { return tc.rt(req) }}
			setupCellCreateEnv(t, testAdminBase, rt)
			openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }
			var out, errb strings.Builder
			rc, err := tc.fn(cli.Streams{Out: &out, Err: &errb})
			if err != nil || rc != meshExitNeedsBrowser {
				t.Fatalf("rc=%d err=%v, want rc=%d err=nil (out=%q err=%q)", rc, err, meshExitNeedsBrowser, out.String(), errb.String())
			}
			if out.Len() != 0 {
				t.Fatalf("stdout polluted under --json on 409 needs_signin: %q", out.String())
			}
			if !strings.Contains(errb.String(), "/meshes/confirm/"+intent) {
				t.Fatalf("expected confirm URL on stderr, got %q", errb.String())
			}
		})
	}
}

func TestMeshPolicyChangedWithNullDetailsDoesNotPanic(t *testing.T) {
	clearHarnessEnv(t)
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"version":2,"policy_mode":"grants","preset":"own","reset_removes":1,"document":{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]}],"deny":[],"groups":{},"tests":[]}}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 409, `{"error":{"code":"policy_changed","details":null}}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// 1) --file with --if-version
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyFile, []byte(`{"version":1,"document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb strings.Builder
	_, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--file", policyFile, "--if-version", "1"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "someone changed") || !strings.Contains(ee.Text, "version ?") {
		t.Fatalf("--file policy_changed null details: err=%v", err)
	}

	// 2) --reset --yes
	out.Reset()
	errb.Reset()
	_, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--reset", "--yes"})
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "someone changed") || !strings.Contains(ee.Text, "version ?") {
		t.Fatalf("--reset policy_changed null details: err=%v", err)
	}
}

func TestMoveCellKeyRefusesExistingTargetAndPreservesFiles(t *testing.T) {
	clearHarnessEnv(t)

	for _, existing := range []string{"key", "meta"} {
		t.Run("existing_"+existing, func(t *testing.T) {
			setupCellCreateEnv(t, testAdminBase, &stubRT{})
			oldKeyPath := writeStoredCellFixture(t, testAdminMeshID, "team", "src-cell", "ins_src01", testAdminBase, true)
			oldMetaPath := strings.TrimSuffix(oldKeyPath, ".key") + ".json"

			dir := filepath.Join(cli.CellsRoot(), testAdminMeshID)
			newKeyPath := filepath.Join(dir, "dst-cell.key")
			newMetaPath := filepath.Join(dir, "dst-cell.json")

			const sentinelKey = "ge_tok_existing_target_key_do_not_delete\n"
			const sentinelMeta = `{"name":"dst-cell","instance_id":"ins_other"}` + "\n"
			if existing == "key" {
				if err := cli.WritePrivate(newKeyPath, []byte(sentinelKey)); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := cli.WritePrivate(newMetaPath, []byte(sentinelMeta)); err != nil {
					t.Fatal(err)
				}
			}

			var out, errb strings.Builder
			var c cli.Cell
			c.Name = "src-cell"
			c.MeshID = testAdminMeshID
			c.InstanceID = "ins_src01"
			c.Key = oldKeyPath
			errStr := moveCellKey(cli.Streams{Out: &out, Err: &errb}, c, "dst-cell")
			if errStr == "" {
				t.Fatalf("expected moveCellKey to refuse when target %s already exists", existing)
			}

			// Pre-existing target file MUST stay intact (never overwritten and never deleted on rollback).
			if existing == "key" {
				got, err := os.ReadFile(newKeyPath)
				if err != nil || string(got) != sentinelKey {
					t.Fatalf("pre-existing newKeyPath was altered or removed: err=%v got=%q", err, string(got))
				}
				if lexists(newMetaPath) {
					t.Fatalf("newMetaPath should not have been created when newKeyPath already existed")
				}
			} else {
				got, err := os.ReadFile(newMetaPath)
				if err != nil || string(got) != sentinelMeta {
					t.Fatalf("pre-existing newMetaPath was altered or removed: err=%v got=%q", err, string(got))
				}
				if lexists(newKeyPath) {
					t.Fatalf("newKeyPath should not have been created when newMetaPath already existed")
				}
			}

			// Source key and metadata MUST remain intact for retry.
			if !lexists(oldKeyPath) || !lexists(oldMetaPath) {
				t.Fatalf("source key/meta should remain intact after refused moveCellKey")
			}
		})
	}

	// Verify writePrivateExclusive itself refuses an existing target with os.ErrExist and created=false.
	t.Run("writePrivateExclusive_refuses_existing", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "existing.key")
		const orig = "pre-existing-secret\n"
		if err := os.WriteFile(target, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		created, err := writePrivateExclusive(target, []byte("new-secret\n"))
		if created || !errors.Is(err, os.ErrExist) {
			t.Fatalf("writePrivateExclusive existing: created=%v err=%v, want created=false ErrExist", created, err)
		}
		got, rerr := os.ReadFile(target)
		if rerr != nil || string(got) != orig {
			t.Fatalf("existing file content changed: err=%v got=%q", rerr, string(got))
		}
	})
}
