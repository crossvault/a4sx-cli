package meshcmd

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	testImportAIDAlpha = "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // I + 43 chars
	testImportAIDBeta  = "Ibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testImportAIDGamma = "Iccccccccccccccccccccccccccccccccccccccccccc"
	testImportAIDOther = "Iddddddddddddddddddddddddddddddddddddddddddd"
)

func setupImportFlowsEnv(t *testing.T, rt *stubRT, island string, flowsRaw []byte) string {
	t.Helper()
	clearHarnessEnv(t)
	setupCellCreateEnv(t, testAdminBase, rt)
	cfgDir := cli.CfgDir()
	if err := cli.EnsurePrivateDir(cfgDir, cli.Home()); err != nil {
		t.Fatal(err)
	}
	if island != "" {
		cfg := `{"ipc": {"island": "` + island + `"}}`
		if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if flowsRaw != nil {
			fp := cli.FlowsFile(island)
			if err := os.MkdirAll(filepath.Dir(fp), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fp, flowsRaw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return t.TempDir()
}

func importFlowsStubRT(policyJSON string) *stubRT {
	return &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own","my_member_id":"mbr_1","role":"owner"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[` +
				`{"instance_id":"ins_a","name":"alpha","aid":"` + testImportAIDAlpha + `","status":"active","member_id":"mbr_1"},` +
				`{"instance_id":"ins_b","name":"beta","aid":"` + testImportAIDBeta + `","status":"active","member_id":"mbr_2"},` +
				`{"instance_id":"ins_c","name":"gamma","aid":"` + testImportAIDGamma + `","status":"active","member_id":"mbr_2"}` +
				`]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, policyJSON
		}
		return 500, `{"error":{"code":"unexpected","message":"` + req.Method + ` ` + req.URL.Path + `"}}`
	}}
}

func assertReadOnlyHTTP(t *testing.T, rt *stubRT) {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, req := range rt.reqs {
		if req.Method != "GET" {
			t.Fatalf("unexpected non-GET request: %s %s", req.Method, req.URL.Path)
		}
	}
}

func TestMeshPolicyImportFlowsTable(t *testing.T) {
	grantsPolicyJSON := `{"policy_mode":"grants","preset":"own","version":7,"document":{` +
		`"grants":[{"src":"cell:ins_a","dst":"cell:ins_c","cap":["message"],"note":"existing"}],` +
		`"deny":[{"src":"cell:ins_c","dst":"cell:ins_a"}],` +
		`"groups":{"ops":["cell:ins_a"]},` +
		`"tests":[]}}`
	presetPolicyJSON := `{"policy_mode":"preset","preset":"open","version":2,"document":{` +
		`"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]}],` +
		`"deny":[],"groups":{},"tests":[]}}`

	validFlows := `{
		"version": 1,
		"rev": 5,
		"flows": [
			{"id": "f1", "from_aid": "` + testImportAIDAlpha + `", "to_aid": "` + testImportAIDBeta + `", "direction": "one-way", "replies": "none"},
			{"id": "f2", "from_aid": "` + testImportAIDAlpha + `", "to_aid": "` + testImportAIDBeta + `", "direction": "both", "replies": "none"},
			{"id": "f3", "from_aid": "` + testImportAIDBeta + `", "to_aid": "` + testImportAIDGamma + `", "direction": "one-way", "replies": "allowed", "expires": "2099-01-01T00:00:00Z"},
			{"id": "f4", "from_aid": "` + testImportAIDGamma + `", "to_aid": "` + testImportAIDBeta + `", "direction": "one-way", "replies": "none", "expires": "2020-01-01T00:00:00Z"},
			{"id": "f5", "from_aid": "` + testImportAIDAlpha + `", "to_aid": "` + testImportAIDOther + `", "direction": "one-way", "replies": "none"},
			{"id": "f6", "from_aid": "` + testImportAIDAlpha + `", "to_aid": "*", "direction": "one-way", "replies": "none"},
			{"id": "f7", "from_aid": "` + testImportAIDAlpha + `", "to_aid": "` + testImportAIDGamma + `", "direction": "one-way", "replies": "allowed"}
		],
		"denies": [
			{"id": "d1", "from_aid": "` + testImportAIDGamma + `", "to_aid": "` + testImportAIDAlpha + `"},
			{"id": "d2", "from_aid": "` + testImportAIDBeta + `", "to_aid": "` + testImportAIDAlpha + `"},
			{"id": "d3", "from_aid": "` + testImportAIDBeta + `", "to_aid": "` + testImportAIDAlpha + `"},
			{"id": "d4", "from_aid": "` + testImportAIDBeta + `", "to_aid": "*"},
			{"id": "d5", "from_aid": "` + testImportAIDOther + `", "to_aid": "` + testImportAIDAlpha + `"}
		]
	}`

	cases := []struct {
		name        string
		island      string
		flows       []byte
		policyJSON  string
		extraArgs   []string
		wantPermits int
		wantBlocks  int
		wantVersion any
		wantGrants  int
		wantDenies  int
		checkDoc    func(t *testing.T, raw string, doc map[string]any)
	}{
		{
			name:        "valid flows dedup grants mode",
			island:      "isl1",
			flows:       []byte(validFlows),
			policyJSON:  grantsPolicyJSON,
			wantPermits: 3, // a->b (one-way, message), b->a (reverse of both, message+reply), b->c (future, message+reply); a->c already existed
			wantBlocks:  1, // b->a; c->a already existed, dup b->a deduped, wildcard/unknown skipped
			wantVersion: float64(7),
			wantGrants:  4, // 1 existing + 3 imported
			wantDenies:  2, // 1 existing + 1 imported
			checkDoc: func(t *testing.T, raw string, doc map[string]any) {
				if !strings.HasSuffix(raw, "\n") {
					t.Fatalf("draft missing trailing newline")
				}
				// Keys must be sorted like Python's json.dumps(..., indent=1, sort_keys=True)
				if !strings.HasPrefix(raw, "{\n \"document\": {\n  \"deny\": [") {
					t.Fatalf("draft not formatted with indent=1 sort_keys=True:\n%s", raw)
				}
				inner := doc["document"].(map[string]any)
				groups := inner["groups"].(map[string]any)
				if _, ok := groups["ops"]; !ok {
					t.Fatalf("expected existing group ops to be preserved: %+v", groups)
				}
				grants := inner["grants"].([]any)
				byPair := map[string]map[string]any{}
				for _, x := range grants {
					g := x.(map[string]any)
					byPair[g["src"].(string)+"->"+g["dst"].(string)] = g
				}
				if g := byPair["cell:ins_a->cell:ins_b"]; g == nil || g["note"] != "imported from flows" {
					t.Fatalf("unexpected a->b grant: %+v", g)
				} else if caps := g["cap"].([]any); len(caps) != 1 || caps[0] != "message" {
					t.Fatalf("unexpected a->b caps: %+v", caps)
				}
				if g := byPair["cell:ins_b->cell:ins_a"]; g == nil || g["note"] != "imported from flows" {
					t.Fatalf("unexpected b->a grant: %+v", g)
				} else if caps := g["cap"].([]any); len(caps) != 2 || caps[0] != "message" || caps[1] != "reply" {
					t.Fatalf("unexpected b->a caps: %+v", caps)
				}
				if g := byPair["cell:ins_b->cell:ins_c"]; g == nil || g["note"] != "imported from flows" {
					t.Fatalf("unexpected b->c grant: %+v", g)
				}
				if g := byPair["cell:ins_a->cell:ins_c"]; g == nil || g["note"] != "existing" {
					t.Fatalf("existing a->c grant should be preserved: %+v", g)
				}
				denies := inner["deny"].([]any)
				d1 := denies[1].(map[string]any)
				if d1["src"] != "cell:ins_b" || d1["dst"] != "cell:ins_a" {
					t.Fatalf("unexpected imported deny: %+v", d1)
				}
				if _, hasNote := d1["note"]; hasNote {
					t.Fatalf("deny entry must not carry note: %+v", d1)
				}
			},
		},
		{
			name:        "preset mode ignores server doc",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"both","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 2,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  2,
			wantDenies:  0,
		},
		{
			name:        "empty flows",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[]}`),
			policyJSON:  grantsPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(7),
			wantGrants:  1,
			wantDenies:  1,
		},
		{
			name:        "utf8 bom flows accepted",
			island:      "isl1",
			flows:       []byte("\ufeff" + `{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 1,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  1,
			wantDenies:  0,
		},
		{
			name:        "missing flows file",
			island:      "isl1",
			flows:       nil,
			policyJSON:  grantsPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(7),
			wantGrants:  1,
			wantDenies:  1,
		},
		{
			name:        "no island configured",
			island:      "",
			flows:       nil,
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "corrupt json falls back to zero",
			island:      "isl1",
			flows:       []byte("{not valid json\n"),
			policyJSON:  grantsPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(7),
			wantGrants:  1,
			wantDenies:  1,
		},
		{
			name:        "invalid utf8 falls back to zero",
			island:      "isl1",
			flows:       []byte{0xff, 0xfe, 0x00},
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "wrong version falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":2,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "bool version falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":true,"rev":0,"flows":[]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "missing rev falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":1,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "bad aid length falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"Ishort","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "invalid expires null falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","expires":null}]}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "denies not a list falls back to zero",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[],"denies":{}}`),
			policyJSON:  presetPolicyJSON,
			wantPermits: 0,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  0,
			wantDenies:  0,
		},
		{
			name:        "json flag matches Python plain text output",
			island:      "isl1",
			flows:       []byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
			policyJSON:  presetPolicyJSON,
			extraArgs:   []string{"--json"},
			wantPermits: 1,
			wantBlocks:  0,
			wantVersion: float64(2),
			wantGrants:  1,
			wantDenies:  0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := importFlowsStubRT(tc.policyJSON)
			outDir := setupImportFlowsEnv(t, rt, tc.island, tc.flows)
			outFile := filepath.Join(outDir, "draft.json")
			args := append([]string{testAdminMeshID, "--import-flows", "--out", outFile}, tc.extraArgs...)

			var out, errb strings.Builder
			rc, err := Policy(cli.Streams{Out: &out, Err: &errb}, args)
			if err != nil || rc != 0 {
				t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
			}
			assertReadOnlyHTTP(t, rt)
			if len(rt.reqs) != 3 {
				t.Fatalf("expected exactly 3 GET requests (mesh, instances, policy), got %d", len(rt.reqs))
			}

			wantMsg := cli.Format(meshTextGrantsImport,
				"file", cli.Clean(outFile, 200),
				"n", intStr(tc.wantPermits),
				"d", intStr(tc.wantBlocks),
				"prog", cli.Prog,
				"mesh", testAdminMeshID,
			) + "\n"
			if out.String() != wantMsg {
				t.Fatalf("stdout mismatch:\ngot:  %q\nwant: %q", out.String(), wantMsg)
			}
			if errb.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errb.String())
			}

			rawBytes, err := os.ReadFile(outFile)
			if err != nil {
				t.Fatalf("draft file missing: %v", err)
			}
			doc := decodeJSONObj(t, string(rawBytes))
			if doc["version"] != tc.wantVersion {
				t.Fatalf("version got %v want %v", doc["version"], tc.wantVersion)
			}
			inner, ok := doc["document"].(map[string]any)
			if !ok {
				t.Fatalf("missing document object: %+v", doc)
			}
			if got := len(inner["grants"].([]any)); got != tc.wantGrants {
				t.Fatalf("grants len got %d want %d: %+v", got, tc.wantGrants, inner["grants"])
			}
			if got := len(inner["deny"].([]any)); got != tc.wantDenies {
				t.Fatalf("deny len got %d want %d: %+v", got, tc.wantDenies, inner["deny"])
			}
			if tc.checkDoc != nil {
				tc.checkDoc(t, string(rawBytes), doc)
			}
		})
	}
}

func TestMeshPolicyImportFlowsDefaultOutputName(t *testing.T) {
	rt := importFlowsStubRT(`{"policy_mode":"preset","preset":"closed","version":1,"document":{}}`)
	outDir := setupImportFlowsEnv(t, rt, "isl1", []byte(`{"version":1,"rev":0,"flows":[]}`))
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(outDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var out, errb strings.Builder
	rc, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--import-flows"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
	}
	assertReadOnlyHTTP(t, rt)
	wantFile := "team-access-draft.json"
	if !strings.Contains(out.String(), "Wrote a draft to "+wantFile+": 0 permits and 0 blocks") {
		t.Fatalf("unexpected output: %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(outDir, wantFile)); err != nil {
		t.Fatalf("default draft file not created: %v", err)
	}
}

func TestMeshPolicyImportFlowsGuardsAndBadMesh(t *testing.T) {
	t.Run("refused in agent harness before HTTP", func(t *testing.T) {
		rt := importFlowsStubRT(`{"policy_mode":"grants","version":1,"document":{}}`)
		setupImportFlowsEnv(t, rt, "isl1", nil)
		t.Setenv("CLAUDECODE", "1")
		var out, errb strings.Builder
		_, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--import-flows"})
		if err == nil {
			t.Fatal("expected harness refusal")
		}
		if len(rt.reqs) != 0 {
			t.Fatalf("expected 0 HTTP requests in harness, got %d", len(rt.reqs))
		}
		if !strings.Contains(err.Error(), "CLAUDECODE") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("conflicting flag refused before HTTP", func(t *testing.T) {
		rt := importFlowsStubRT(`{"policy_mode":"grants","version":1,"document":{}}`)
		setupImportFlowsEnv(t, rt, "isl1", nil)
		var out, errb strings.Builder
		_, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--import-flows", "--export"})
		if err == nil {
			t.Fatal("expected conflict error")
		}
		if len(rt.reqs) != 0 {
			t.Fatalf("expected 0 HTTP requests on flag conflict, got %d", len(rt.reqs))
		}
	})

	t.Run("bad mesh id fails", func(t *testing.T) {
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			if req.Method == "GET" && req.URL.Path == "/meshes" {
				return 200, `{"meshes":[]}`
			}
			return 404, `{"error":{"code":"not_found","message":"no such mesh"}}`
		}}
		setupImportFlowsEnv(t, rt, "isl1", nil)
		var out, errb strings.Builder
		_, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{"msh_bad", "--import-flows"})
		if err == nil {
			t.Fatal("expected error for bad mesh id")
		}
		assertReadOnlyHTTP(t, rt)
	})
}

func intStr(n int) string {
	return string(append([]byte{}, []byte("0123456789")[n]))
}
