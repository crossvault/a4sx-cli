package meshcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	fuzzMaxFlowsBytes = 64 * 1024
	fuzzMaxDocBytes   = 32 * 1024
	fuzzMaxArgBytes   = 8 * 1024
	fuzzTestBase      = "reg.example.test"
	fuzzTestMeshID    = "msh_0123456789abcdef0123456789abcdef"
)

func setFuzzEnv(f *testing.F, key, val string) {
	f.Helper()
	old, had := os.LookupEnv(key)
	if err := os.Setenv(key, val); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func unsetFuzzEnv(f *testing.F, key string) {
	f.Helper()
	old, had := os.LookupEnv(key)
	_ = os.Unsetenv(key)
	f.Cleanup(func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func hasAnyControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isStrictAID(s string) bool {
	return len(s) == 44 && s[0] == 'I' && meshStrictAIDRE.MatchString(s)
}

func isValidFlowsAID(s string) bool {
	return s == "*" || isStrictAID(s)
}

func FuzzValidateFlowsJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"version":1,"rev":0,"flows":[]}`),
		[]byte("\ufeff" + `{"version":1,"rev":5,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","from_name":"alpha","to_name":"beta","note":"ok"}],"denies":[{"id":"d1","from_aid":"` + testImportAIDGamma + `","to_aid":"*","note":"block all"}]}`),
		[]byte(`{"version":1,"rev":1,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"both","replies":"allowed","expires":"2099-01-01T00:00:00Z"}]}`),
		[]byte(`{"version":1,"rev":2,"flows":[{"id":"f1","from_aid":"*","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","from_name":"*"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"*","to_aid":"*","direction":"one-way","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDAlpha + `","direction":"one-way","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":-1,"flows":[]}`),
		[]byte(`{"version":2,"rev":0,"flows":[]}`),
		[]byte(`{"version":1.0,"rev":0,"flows":[]}`),
		[]byte(`{"version":true,"rev":0,"flows":[]}`),
		[]byte(`{"version":"1","rev":0,"flows":[]}`),
		[]byte(`{"version":1,"rev":true,"flows":[]}`),
		[]byte(`{"version":1,"rev":1.5,"flows":[]}`),
		[]byte(`{"version":1,"flows":[]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"Ishort","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `x","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"X` + testImportAIDAlpha[1:] + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"sideways","replies":"none"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"maybe"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","expires":null}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","expires":"2026-01-01T00:00:00.123Z"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","expires":"2026-02-30T00:00:00Z"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","from_name":"-bad"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","note":"` + strings.Repeat("a", 200) + `"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","note":"` + strings.Repeat("a", 201) + `"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[{"id":"f1","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `","direction":"one-way","replies":"none","note":"` + strings.Repeat("é", 200) + `"}]}`),
		[]byte(`{"version":1,"version":2,"rev":0,"flows":[]}`),
		[]byte(`{"version":1,"rev":0,"flows":[],"denies":{}}`),
		[]byte(`{"version":1,"rev":0,"flows":[],"denies":[{"id":"","from_aid":"` + testImportAIDAlpha + `","to_aid":"` + testImportAIDBeta + `"}]}`),
		[]byte(`{"version":1,"rev":0,"flows":[],"denies":[{"id":"d1","from_aid":"*","to_aid":"*"}]}`),
		[]byte(`{bad json`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte{0xff, 0xfe, 0x00},
		[]byte(`{"version":1,"rev":0,"flows":[]} trailing`),
		[]byte(strings.Repeat("[", 256) + strings.Repeat("]", 256)),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > fuzzMaxFlowsBytes {
			return
		}
		trimmed := strings.TrimPrefix(string(raw), "\ufeff")
		v, err := cli.LoadsOrdered([]byte(trimmed))
		if err != nil {
			return
		}
		doc, ok := v.(cli.Obj)
		if !ok {
			return
		}
		if !validateFlowsForImport(doc) {
			return
		}

		// Invariant: version is strictly integer 1 (never bool/float/string).
		ver, ok := pyInt(getOrNil(doc, "version"))
		if !ok || ver != 1 {
			t.Fatalf("accepted doc with invalid version: %#v", getOrNil(doc, "version"))
		}
		// Invariant: rev is strictly integer >= 0 (never bool/float/string).
		rev, ok := pyInt(getOrNil(doc, "rev"))
		if !ok || rev < 0 {
			t.Fatalf("accepted doc with invalid rev: %#v", getOrNil(doc, "rev"))
		}
		// Invariant: flows is a slice of validated objects.
		flows, ok := getOrNil(doc, "flows").([]any)
		if !ok {
			t.Fatalf("accepted doc without flows slice: %#v", getOrNil(doc, "flows"))
		}
		for i, item := range flows {
			fo, ok := item.(cli.Obj)
			if !ok {
				t.Fatalf("flow[%d] is not an object", i)
			}
			for _, k := range []string{"id", "from_aid", "to_aid", "direction", "replies"} {
				s, isStr := getOrNil(fo, k).(string)
				if !isStr || s == "" {
					t.Fatalf("flow[%d] invalid required string field %s", i, k)
				}
			}
			fromAID, toAID := cli.GetStr(fo, "from_aid"), cli.GetStr(fo, "to_aid")
			if !isValidFlowsAID(fromAID) || !isValidFlowsAID(toAID) {
				t.Fatalf("flow[%d] accepted invalid AID pair", i)
			}
			if fromAID == "*" && toAID == "*" {
				t.Fatalf("flow[%d] accepted wildcard-to-wildcard", i)
			}
			if fromAID == toAID {
				t.Fatalf("flow[%d] accepted self-flow", i)
			}
			dir, rep := cli.GetStr(fo, "direction"), cli.GetStr(fo, "replies")
			if dir != "one-way" && dir != "both" {
				t.Fatalf("flow[%d] accepted invalid direction %q", i, dir)
			}
			if rep != "none" && rep != "allowed" {
				t.Fatalf("flow[%d] accepted invalid replies %q", i, rep)
			}
			for _, nk := range []string{"from_name", "to_name"} {
				if nv, has := fo.Get(nk); has {
					ns, isStr := nv.(string)
					if !isStr {
						t.Fatalf("flow[%d] %s not string", i, nk)
					}
					if ns != "*" && (hasAnyControlRune(ns) || strings.HasPrefix(ns, "-") || !meshNameRE.MatchString(ns)) {
						t.Fatalf("flow[%d] accepted bad %s", i, nk)
					}
				}
			}
			if ev, has := fo.Get("expires"); has {
				es, isStr := ev.(string)
				if !isStr {
					t.Fatalf("flow[%d] expires not string", i)
				}
				if _, ok := parseTS(es); !ok {
					t.Fatalf("flow[%d] accepted invalid expires", i)
				}
			}
			if nv, has := fo.Get("note"); has {
				ns, isStr := nv.(string)
				if !isStr || utf8.RuneCountInString(ns) > 200 {
					t.Fatalf("flow[%d] accepted invalid note len=%d", i, utf8.RuneCountInString(ns))
				}
			}
		}
		if dv, has := doc.Get("denies"); has {
			denies, ok := dv.([]any)
			if !ok {
				t.Fatalf("accepted doc with non-slice denies")
			}
			for i, item := range denies {
				do, ok := item.(cli.Obj)
				if !ok {
					t.Fatalf("deny[%d] is not an object", i)
				}
				for _, k := range []string{"id", "from_aid", "to_aid"} {
					s, isStr := getOrNil(do, k).(string)
					if !isStr || s == "" {
						t.Fatalf("deny[%d] invalid required string field %s", i, k)
					}
				}
				fromAID, toAID := cli.GetStr(do, "from_aid"), cli.GetStr(do, "to_aid")
				if !isValidFlowsAID(fromAID) || !isValidFlowsAID(toAID) {
					t.Fatalf("deny[%d] accepted invalid AID pair", i)
				}
				if fromAID == "*" && toAID == "*" {
					t.Fatalf("deny[%d] accepted wildcard-to-wildcard", i)
				}
				for _, nk := range []string{"from_name", "to_name"} {
					if nv, has := do.Get(nk); has {
						ns, isStr := nv.(string)
						if !isStr {
							t.Fatalf("deny[%d] %s not string", i, nk)
						}
						if ns != "*" && (hasAnyControlRune(ns) || strings.HasPrefix(ns, "-") || !meshNameRE.MatchString(ns)) {
							t.Fatalf("deny[%d] accepted bad %s", i, nk)
						}
					}
				}
				if nv, has := do.Get("note"); has {
					ns, isStr := nv.(string)
					if !isStr || utf8.RuneCountInString(ns) > 200 {
						t.Fatalf("deny[%d] accepted invalid note", i)
					}
				}
			}
		}

		// Invariant: validation is idempotent and survives canonical JSON round-trip.
		if !validateFlowsForImport(doc) {
			t.Fatalf("validateFlowsForImport not idempotent")
		}
		rtBytes := []byte(cli.DumpsPy(sortJSONKeys(doc), -1))
		rtVal, err := cli.LoadsOrdered(rtBytes)
		if err != nil {
			t.Fatalf("canonical round-trip failed to re-parse: %v", err)
		}
		rtDoc, ok := rtVal.(cli.Obj)
		if !ok || !validateFlowsForImport(rtDoc) {
			t.Fatalf("canonical round-trip failed re-validation")
		}
	})
}

func FuzzImportFlowsMerge(f *testing.F) {
	home := f.TempDir()
	outDir := f.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_STATE_HOME", "LOCALAPPDATA"} {
		setFuzzEnv(f, k, home)
	}
	setFuzzEnv(f, "XDG_CONFIG_HOME", "")
	for _, k := range []string{"AGENT_MDX_BASE", "AGENT_MDX_SESSION", "A4SX_NO_BROWSER", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS"} {
		unsetFuzzEnv(f, k)
	}
	setFuzzEnv(f, "A4SX_BASE", fuzzTestBase)
	setFuzzEnv(f, "A4SX_SESSION", "ge_sess_testtoken12345")

	cfgDir := filepath.Join(home, ".config", cli.BrandSlug)
	if err := cli.EnsurePrivateDir(cfgDir, home); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "amdx.json"), []byte(`{"base":"`+fuzzTestBase+`"}`), 0o600); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"ipc":{"island":"fuzzisl"}}`), 0o600); err != nil {
		f.Fatal(err)
	}
	flowsPath := cli.FlowsFile("fuzzisl")
	if err := os.MkdirAll(filepath.Dir(flowsPath), 0o700); err != nil {
		f.Fatal(err)
	}
	outFile := filepath.Join(outDir, "draft.json")

	grantsPolicyJSON := `{"policy_mode":"grants","preset":"own","version":7,"document":{` +
		`"grants":[{"src":"cell:ins_a","dst":"cell:ins_c","cap":["message"],"note":"existing"}],` +
		`"deny":[{"src":"cell:ins_c","dst":"cell:ins_a"}],` +
		`"groups":{"ops":["cell:ins_a"]},` +
		`"tests":[]}}`
	presetPolicyJSON := `{"policy_mode":"preset","preset":"open","version":2,"document":{` +
		`"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]}],` +
		`"deny":[],"groups":{},"tests":[]}}`

	var activePolicy string
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+fuzzTestMeshID+"/instances":
			return 200, `{"instances":[` +
				`{"instance_id":"ins_a","name":"alpha","aid":"` + testImportAIDAlpha + `","status":"active","member_id":"mbr_1"},` +
				`{"instance_id":"ins_b","name":"beta","aid":"` + testImportAIDBeta + `","status":"active","member_id":"mbr_2"},` +
				`{"instance_id":"ins_c","name":"gamma","aid":"` + testImportAIDGamma + `","status":"active","member_id":"mbr_2"}` +
				`]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+fuzzTestMeshID+"/policy":
			return 200, activePolicy
		}
		return 500, `{"error":{"code":"unexpected","message":"unexpected"}}`
	}}
	oldRT := cli.Transport
	cli.Transport = rt
	f.Cleanup(func() { cli.Transport = oldRT })

	f.Add([]byte(`{"version":1,"rev":1,"flows":[`+
		`{"id":"f1","from_aid":"`+testImportAIDAlpha+`","to_aid":"`+testImportAIDBeta+`","direction":"one-way","replies":"none"},`+
		`{"id":"f2","from_aid":"`+testImportAIDAlpha+`","to_aid":"`+testImportAIDBeta+`","direction":"both","replies":"none"},`+
		`{"id":"f3","from_aid":"`+testImportAIDAlpha+`","to_aid":"*","direction":"both","replies":"allowed"},`+
		`{"id":"f4","from_aid":"*","to_aid":"`+testImportAIDBeta+`","direction":"both","replies":"allowed"},`+
		`{"id":"f5","from_aid":"`+testImportAIDGamma+`","to_aid":"`+testImportAIDBeta+`","direction":"one-way","replies":"none","expires":"2020-01-01T00:00:00Z"},`+
		`{"id":"f6","from_aid":"`+testImportAIDAlpha+`","to_aid":"`+testImportAIDGamma+`","direction":"one-way","replies":"allowed"}`+
		`],"denies":[`+
		`{"id":"d1","from_aid":"`+testImportAIDBeta+`","to_aid":"`+testImportAIDAlpha+`"},`+
		`{"id":"d2","from_aid":"`+testImportAIDBeta+`","to_aid":"`+testImportAIDAlpha+`"},`+
		`{"id":"d3","from_aid":"*","to_aid":"`+testImportAIDAlpha+`"},`+
		`{"id":"d4","from_aid":"`+testImportAIDBeta+`","to_aid":"*"}`+
		`]}`), uint8(0))
	f.Add([]byte(`{"version":1,"rev":1,"flows":[`+
		`{"id":"f1","from_aid":"`+testImportAIDAlpha+`","to_aid":"`+testImportAIDBeta+`","direction":"both","replies":"allowed"},`+
		`{"id":"f2","from_aid":"`+testImportAIDBeta+`","to_aid":"`+testImportAIDAlpha+`","direction":"both","replies":"none"}`+
		`]}`), uint8(1))
	f.Add([]byte(`{corrupt`), uint8(0))
	f.Add([]byte("\ufeff"+`{"version":1,"rev":0,"flows":[]}`), uint8(1))

	f.Fuzz(func(t *testing.T, flowsRaw []byte, mode uint8) {
		if len(flowsRaw) > fuzzMaxFlowsBytes {
			return
		}
		if mode%2 == 0 {
			activePolicy = grantsPolicyJSON
		} else {
			activePolicy = presetPolicyJSON
		}
		if err := os.WriteFile(flowsPath, flowsRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		rt.mu.Lock()
		rt.reqs = nil
		rt.bodies = nil
		rt.mu.Unlock()

		args, err := cli.Parse(cli.Spec{
			Prog:  cli.Prog + " mesh policy",
			Bools: []string{"--import-flows"},
			Vals:  []string{"--out"},
			Pos:   []string{"mesh"},
		}, []string{fuzzTestMeshID, "--import-flows", "--out", outFile})
		if err != nil {
			t.Fatal(err)
		}

		var out, errb strings.Builder
		rc, err := policyImportFlows(cli.Streams{Out: &out, Err: &errb}, args, fuzzTestMeshID, "team", fuzzTestBase, "tok")
		if err != nil || rc != 0 {
			t.Fatalf("policyImportFlows failed: rc=%d err=%v", rc, err)
		}

		// Invariant: only GET HTTP calls are ever made.
		rt.mu.Lock()
		for _, req := range rt.reqs {
			if req.Method != "GET" {
				rt.mu.Unlock()
				t.Fatalf("unexpected non-GET request: %s %s", req.Method, req.URL.Path)
			}
		}
		rt.mu.Unlock()

		draftBytes, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("missing draft output: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(draftBytes, &payload); err != nil {
			t.Fatalf("invalid draft JSON: %v", err)
		}
		doc, ok := payload["document"].(map[string]any)
		if !ok {
			t.Fatalf("missing document object in draft")
		}
		grants, ok := doc["grants"].([]any)
		if !ok {
			t.Fatalf("missing grants slice in draft")
		}
		denies, ok := doc["deny"].([]any)
		if !ok {
			t.Fatalf("missing deny slice in draft")
		}

		// Invariant: zero duplicate (src, dst) permits and no '*' wildcards imported.
		seenG := make(map[[2]string]bool, len(grants))
		for _, raw := range grants {
			g, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("grant entry not an object")
			}
			src, _ := g["src"].(string)
			dst, _ := g["dst"].(string)
			if src == "*" || dst == "*" || strings.Contains(src, "*") || strings.Contains(dst, "*") {
				t.Fatalf("wildcard leaked into grants: %q -> %q", src, dst)
			}
			key := [2]string{src, dst}
			if seenG[key] {
				t.Fatalf("duplicate grant pair: %q -> %q", src, dst)
			}
			seenG[key] = true
			if g["note"] == meshTextImportNote {
				if !strings.HasPrefix(src, "cell:") || !strings.HasPrefix(dst, "cell:") {
					t.Fatalf("imported grant missing cell: prefix: %q -> %q", src, dst)
				}
				caps, _ := g["cap"].([]any)
				if len(caps) != 1 && len(caps) != 2 {
					t.Fatalf("imported grant has unexpected cap count: %d", len(caps))
				}
			}
		}

		// Invariant: zero duplicate (src, dst) denies and no '*' wildcards imported.
		seenD := make(map[[2]string]bool, len(denies))
		for _, raw := range denies {
			d, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("deny entry not an object")
			}
			src, _ := d["src"].(string)
			dst, _ := d["dst"].(string)
			if src == "*" || dst == "*" || strings.Contains(src, "*") || strings.Contains(dst, "*") {
				t.Fatalf("wildcard leaked into deny: %q -> %q", src, dst)
			}
			key := [2]string{src, dst}
			if seenD[key] {
				t.Fatalf("duplicate deny pair: %q -> %q", src, dst)
			}
			seenD[key] = true
			if !strings.HasPrefix(src, "cell:") || !strings.HasPrefix(dst, "cell:") {
				t.Fatalf("deny missing cell: prefix: %q -> %q", src, dst)
			}
		}
	})
}

func FuzzMeshPolicyDocValidation(f *testing.F) {
	seeds := []struct {
		raw   []byte
		ref   string
		state uint8
	}{
		{[]byte(`{"version":1,"document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`), "*", 0},
		{[]byte(`{"version":7,"document":{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]}],"deny":[{"src":"cell:ins_b","dst":"cell:ins_a"}],"groups":{"ops":["cell:ins_a"]},"tests":[{"src":"cell:ins_a","dst":"cell:ins_b","expect":"allow"}]}}`), "group:ops", 1},
		{[]byte(`{"grants":[{"src":"group:ops","dst":"tag:team","cap":["message","reply"]}],"deny":[],"groups":{"ops":["cell:ins_a"]},"tests":[]}`), "tag:team", 2},
		{[]byte(`{"version":true,"grants":"bad","deny":null,"groups":[],"tests":{}}`), "user:mbr_0123456789abcdef0123456789abcdef", 3},
		{[]byte(`{"version":1,"preset":"open","document":{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]},{"src":"cell:ins_a","dst":"cell:ins_b","cap":["reply"]}]}}`), "cell:ins_a", 4},
		{[]byte(`{"reset_removes":0,"grants":[123,null,{}],"deny":[false,"x"]}`), "group:-bad", 0},
		{[]byte(`{"version":1,"document":"not-an-obj"}`), "tag:BAD\n", 1},
		{[]byte(`{invalid`), "user:alice", 2},
		{[]byte(`[]`), "alpha\x00beta", 3},
		{[]byte(strings.Repeat("{", 100) + strings.Repeat("}", 100)), "cell:alpha", 4},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.ref, s.state)
	}

	rows := []cli.Obj{
		{{K: "instance_id", V: "ins_a"}, {K: "name", V: "alpha"}, {K: "member_id", V: "mbr_0123456789abcdef0123456789abcdef"}},
		{{K: "instance_id", V: "ins_b"}, {K: "name", V: "beta"}, {K: "member_id", V: "mbr_fedcba9876543210fedcba9876543210"}},
	}
	names := map[string]string{
		"mbr_0123456789abcdef0123456789abcdef": "alice",
		"mbr_fedcba9876543210fedcba9876543210": "bob",
	}
	states := []string{"both", "a_to_b", "b_to_a", "none", "default"}

	f.Fuzz(func(t *testing.T, raw []byte, ref string, stateIdx uint8) {
		if len(raw) > fuzzMaxDocBytes || len(ref) > fuzzMaxArgBytes {
			return
		}

		v, err := cli.LoadsOrdered(raw)
		if err != nil {
			return
		}
		rawObj, isObj := v.(cli.Obj)
		if !isObj {
			return
		}
		_ = cli.DumpsPy(sortJSONKeys(rawObj), -1)

		// presetOf must always return a known policy.
		if p := presetOf(rawObj); !meshPolicies[p] {
			t.Fatalf("presetOf returned unknown policy %q", p)
		}

		// Snapshot keys of rawObj to verify ensureDocDefaults doesn't mutate caller data.
		origLen := len(rawObj)
		doc := ensureDocDefaults(rawObj)
		if len(rawObj) != origLen {
			t.Fatalf("ensureDocDefaults mutated original object length %d -> %d", origLen, len(rawObj))
		}
		for _, k := range []string{"grants", "deny", "groups", "tests"} {
			if _, has := doc.Get(k); !has {
				t.Fatalf("ensureDocDefaults missing required key %q", k)
			}
		}

		// overridesOf must not panic (only assert >= 0 when reset_removes is absent).
		n := overridesOf(cli.Obj{}, doc)
		if n < 0 {
			t.Fatalf("overridesOf returned negative count %d", n)
		}

		// pairState & setPair must never panic and must maintain exact state & no pair duplicates.
		_ = pairState(doc, "cell:ins_a", "cell:ins_b")
		wantState := states[int(stateIdx)%len(states)]
		setPair(&doc, "cell:ins_a", "cell:ins_b", wantState)
		if got := pairState(doc, "cell:ins_a", "cell:ins_b"); got != wantState {
			t.Fatalf("after setPair(%q), pairState returned %q", wantState, got)
		}
		seenG := map[[2]string]bool{}
		for _, x := range asList(getOrNil(doc, "grants")) {
			o, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			s, d := cli.GetStr(o, "src"), cli.GetStr(o, "dst")
			if (s == "cell:ins_a" && d == "cell:ins_b") || (s == "cell:ins_b" && d == "cell:ins_a") {
				key := [2]string{s, d}
				if seenG[key] {
					t.Fatalf("setPair(%q) left duplicate grant %q->%q", wantState, s, d)
				}
				seenG[key] = true
			}
		}
		seenD := map[[2]string]bool{}
		for _, x := range asList(getOrNil(doc, "deny")) {
			o, ok := x.(cli.Obj)
			if !ok {
				continue
			}
			s, d := cli.GetStr(o, "src"), cli.GetStr(o, "dst")
			if (s == "cell:ins_a" && d == "cell:ins_b") || (s == "cell:ins_b" && d == "cell:ins_a") {
				key := [2]string{s, d}
				if seenD[key] {
					t.Fatalf("setPair(%q) left duplicate deny %q->%q", wantState, s, d)
				}
				seenD[key] = true
			}
		}

		// grantsIdent must never panic and any accepted identity must be strictly shaped without control chars.
		id, idErr := grantsIdent(fuzzTestMeshID, ref, rawObj, rows, names)
		if idErr == nil {
			if hasAnyControlRune(id) || strings.ContainsAny(id, "\r\n\t ") {
				t.Fatalf("grantsIdent accepted identity containing control/whitespace chars")
			}
			switch {
			case id == "*":
			case strings.HasPrefix(id, "group:") && meshGroupNameRE.MatchString(id[6:]):
			case strings.HasPrefix(id, "tag:") && meshTagRE.MatchString(id):
			case strings.HasPrefix(id, "user:") && meshUserIDRE.MatchString(id[5:]):
			case strings.HasPrefix(id, "cell:") && cli.MeshInsIDRE.MatchString(id[5:]):
			default:
				t.Fatalf("grantsIdent returned unexpected identity shape %q", id)
			}
		}
	})
}

func FuzzACLAndInviteValidators(f *testing.F) {
	seeds := []string{
		"",
		"-leading-dash",
		"valid-mesh-name",
		"msh_0123456789abcdef0123456789abcdef",
		"msh_bad\nline",
		"a4sx_minv_0123456789abcdef",
		"https://session-exchange.com/meshes/invite#a4sx_minv_0123456789abcdef",
		"a4sx_minv_0123456789abcdef\n",
		"\ufeffa4sx_minv_0123456789abcdef\r\n",
		"\ufeff\ufeffa4sx_minv_0123456789abcdef",
		"a4sx_minv_0123456789abcdef\x00extra",
		"a4sx_minv_0123456789abcdef\nextra",
		strings.Repeat("a", maxInviteStdinBytes+10),
		"inv_abc123",
		"jrq_abc123",
		"mbr_0123456789abcdef0123456789abcdef",
		"mky_0123456789abcdef0123456789abcdef",
		"tag:team-alpha",
		"tag:-bad",
		"user@example.com",
		"user\r\n@example.com",
		"user@localhost",
		"24h",
		"30m",
		"999999999999d",
		"-5m",
		"1h30m",
		"29s",
		"86401s",
		"2026-12-25T09:00:00Z",
		"2026-12-25T09:00:00+00:00",
		"https://reg.example.test/meshes/confirm/cfi_abc123",
		"http://reg.example.test/meshes/confirm/cfi_abc123",
		"https://user@reg.example.test/meshes/confirm/cfi_abc123",
		"https://reg.example.test/meshes/confirm/cfi_abc123?x=1",
		"https://reg.example.test/meshes/confirm/cfi_abc123#frag",
		"https://evil.example.test/meshes/confirm/cfi_abc123",
		"https://reg.example.test/meshes/confirm/..%2fcfi_abc123",
		"https://reg.example.test\\@evil.test/meshes/confirm/cfi_abc123",
		"alpha\u200b",
		"⟦U+202E⟧alpha",
		"sk-ant-1234567890",
		"0.1.2",
		"-0.1",
		"a4sx.cells",
		"-a4sx.cells",
		"ins_abc123",
		"alpha",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	origTTY := stdinIsTTY
	origReader := stdinReader
	stdinIsTTY = func() bool { return false }
	f.Cleanup(func() {
		stdinIsTTY = origTTY
		stdinReader = origReader
	})

	rows := []cli.Obj{
		{{K: "instance_id", V: "ins_abc123"}, {K: "name", V: "alpha"}, {K: "member_id", V: "mbr_0123456789abcdef0123456789abcdef"}},
	}
	names := map[string]string{
		"mbr_0123456789abcdef0123456789abcdef": "alice",
	}
	noCtrlOrDash := func(t *testing.T, label, s string) {
		t.Helper()
		if s == "" || strings.HasPrefix(s, "-") || hasAnyControlRune(s) || hasHidden(s) {
			t.Fatalf("%s accepted unsafe string (len=%d)", label, len(s))
		}
	}

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > fuzzMaxArgBytes {
			return
		}

		// Mesh IDs, names, groups, tags, protocols, invite/request/user/key IDs.
		if MeshIDRE.MatchString(s) {
			noCtrlOrDash(t, "MeshIDRE", s)
			if !strings.HasPrefix(s, "msh_") {
				t.Fatalf("MeshIDRE accepted missing prefix")
			}
		}
		if meshIDStrictRE.MatchString(s) {
			noCtrlOrDash(t, "meshIDStrictRE", s)
			if len(s) != 36 || !MeshIDRE.MatchString(s) {
				t.Fatalf("meshIDStrictRE invariant violated")
			}
		}
		if MeshRegNameRE.MatchString(s) {
			noCtrlOrDash(t, "MeshRegNameRE", s)
			if strings.HasSuffix(s, "-") || len(s) > 64 {
				t.Fatalf("MeshRegNameRE invariant violated")
			}
		}
		if meshNameRE.MatchString(s) {
			noCtrlOrDash(t, "meshNameRE", s)
			if len(s) > 48 {
				t.Fatalf("meshNameRE invariant violated")
			}
		}
		if meshGroupNameRE.MatchString(s) {
			noCtrlOrDash(t, "meshGroupNameRE", s)
			if strings.HasSuffix(s, "-") || len(s) > 32 {
				t.Fatalf("meshGroupNameRE invariant violated")
			}
		}
		if meshTagRE.MatchString(s) {
			noCtrlOrDash(t, "meshTagRE", s)
			if !strings.HasPrefix(s, "tag:") || strings.HasSuffix(s, "-") {
				t.Fatalf("meshTagRE invariant violated")
			}
		}
		if meshProtocolRE.MatchString(s) {
			// Matches the server's PROTOCOL_RE (^[a-z0-9.+/-]{1,48}\Z), which allows '-' anywhere
			// (including leading '-') because protocol is a JSON field, not a CLI option.
			if s == "" || len(s) > 48 || hasAnyControlRune(s) || hasHidden(s) {
				t.Fatalf("meshProtocolRE accepted unsafe string (len=%d)", len(s))
			}
		}
		if meshProtocolVersionRE.MatchString(s) {
			noCtrlOrDash(t, "meshProtocolVersionRE", s)
		}
		if meshInviteIDRE.MatchString(s) {
			noCtrlOrDash(t, "meshInviteIDRE", s)
		}
		if meshRequestIDRE.MatchString(s) {
			noCtrlOrDash(t, "meshRequestIDRE", s)
		}
		if meshUserIDRE.MatchString(s) {
			noCtrlOrDash(t, "meshUserIDRE", s)
		}
		if keyIDRE.MatchString(s) {
			noCtrlOrDash(t, "keyIDRE", s)
		}
		if stoppedCodeRE.MatchString(s) {
			noCtrlOrDash(t, "stoppedCodeRE", s)
		}
		if meshAIDRE.MatchString(s) {
			noCtrlOrDash(t, "meshAIDRE", s)
		}
		if meshStrictAIDRE.MatchString(s) {
			noCtrlOrDash(t, "meshStrictAIDRE", s)
			if !isStrictAID(s) {
				t.Fatalf("meshStrictAIDRE invariant violated")
			}
		}

		// Invite token parser: direct arg path.
		var out, errb strings.Builder
		if sec, err := inviteSecret(cli.Streams{Out: &out, Err: &errb}, s); err == nil {
			noCtrlOrDash(t, "inviteSecret(arg)", sec)
			if !meshInviteSecretRE.MatchString(sec) || !strings.HasPrefix(sec, "a4sx_minv_") {
				t.Fatalf("inviteSecret(arg) returned invalid token shape")
			}
		} else if len(s) >= 24 && strings.Contains(s, "a4sx_minv_") && strings.Contains(err.Error(), s) {
			t.Fatalf("inviteSecret(arg) echoed raw input in error")
		}

		// Invite token parser: stdin path ('-').
		stdinReader = bytes.NewReader([]byte(s))
		if sec, err := inviteSecret(cli.Streams{Out: &out, Err: &errb}, "-"); err == nil {
			if len(s) > maxInviteStdinBytes {
				t.Fatalf("inviteSecret(stdin) accepted input exceeding %d bytes", maxInviteStdinBytes)
			}
			noCtrlOrDash(t, "inviteSecret(stdin)", sec)
			if !meshInviteSecretRE.MatchString(sec) {
				t.Fatalf("inviteSecret(stdin) returned invalid token shape")
			}
		} else if len(s) >= 24 && strings.Contains(s, "a4sx_minv_") && strings.Contains(err.Error(), s) {
			t.Fatalf("inviteSecret(stdin) echoed raw input in error")
		}

		// Confirm URL validator.
		if intent := confirmURLOK(s, fuzzTestBase); intent != "" {
			noCtrlOrDash(t, "confirmURLOK", intent)
			if !strings.HasPrefix(intent, "cfi_") || !strings.HasPrefix(strings.ToLower(s), cli.SchemeFor(fuzzTestBase)+"://"+fuzzTestBase+"/meshes/confirm/cfi_") {
				t.Fatalf("confirmURLOK accepted non-canonical URL")
			}
			if strings.ContainsAny(s, "@?#\\") || hasAnyControlRune(s) {
				t.Fatalf("confirmURLOK accepted URL with forbidden delimiter/control char")
			}
		}

		// Email validator.
		if validEmail(s) {
			tr := strings.TrimSpace(s)
			if len(tr) == 0 || len(tr) > 320 || hasAnyControlRune(tr) {
				t.Fatalf("validEmail accepted unsafe/oversized email")
			}
			at := strings.IndexByte(tr, '@')
			if at <= 0 || !strings.Contains(tr[at+1:], ".") {
				t.Fatalf("validEmail accepted malformed email")
			}
		}

		// Duration and delivery TTL parsers.
		sp := s
		if secs, err := parseDuration(&sp); err == nil && secs != nil {
			if *secs < 0 || *secs > (1<<30) {
				t.Fatalf("parseDuration out of bounds: %d", *secs)
			}
		}
		if ttl, err := parseDeliveryTTL(s); err == nil {
			if ttl < meshDeliveryTTLMinS || ttl > meshDeliveryTTLMaxS {
				t.Fatalf("parseDeliveryTTL out of bounds: %d", ttl)
			}
		}

		// Timestamp parser, secretish, nameKey, validInvitePreview, aclPick.
		_, _ = parseTS(s)
		_ = secretish(s)
		_ = nameKey(s)
		_ = validInvitePreview(cli.Obj{{K: "card", V: cli.Obj{{K: "name", V: s}, {K: "mesh_id", V: s}}}})
		if picked, err := aclPick(s, fuzzTestMeshID, rows, names, func(id string) string { return id }); err == nil {
			tr := strings.TrimSpace(s)
			if !cli.MeshInsIDRE.MatchString(tr) && hasHidden(tr) {
				t.Fatalf("aclPick accepted hidden characters in non-ID ref")
			}
			if cli.GetStr(picked, "instance_id") != "ins_abc123" {
				t.Fatalf("aclPick returned unexpected row")
			}
		}
	})
}

func TestGrantsLoadFileSeeds(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		wantErr bool
		wantVer int64
		hasVer  bool
	}{
		{"wrapped", `{"version":7,"document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`, false, 7, true},
		{"bare", `{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message"]}]}`, false, 0, false},
		{"bool version ignored", `{"version":true,"grants":[]}`, false, 0, false},
		{"non-object document fallback", `{"version":1,"document":"bad"}`, false, 1, true},
		{"invalid json", `{bad`, true, 0, false},
		{"top-level array", `[]`, true, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			doc, ver, err := grantsLoadFile(p)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.hasVer {
				if ver == nil || *ver != tc.wantVer {
					t.Fatalf("version got %v want %d", ver, tc.wantVer)
				}
			} else if ver != nil {
				t.Fatalf("expected nil version, got %d", *ver)
			}
			_ = cli.DumpsPy(sortJSONKeys(doc), -1)
		})
	}
	if _, _, err := grantsLoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}
