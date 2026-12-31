package status

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestW1ePolicyReadTools(t *testing.T) {
	var calls [][]string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			switch {
			case containsArg(args, "--effective"):
				return CommandOutput{Stdout: []byte(`{"v":1,"effective":{"policy":"own","cells":[{"instance_id":"ins_1","name":"alpha"}]},"local":[]}`)}, nil
			case containsArg(args, "--show-matrix"):
				return CommandOutput{Stdout: []byte(`{"v":1,"mesh_id":"msh_abc","cells":[{"instance_id":"ins_1","name":"alpha"}],"rows":[{"src":"ins_1","out":[]}]}`)}, nil
			case containsArg(args, "--explain"):
				return CommandOutput{Stdout: []byte(`{"v":1,"mesh_id":"msh_abc","explain":{"decision":"allowed","by":"preset"},"local_deny":false}`)}, nil
			case containsArg(args, "--export"):
				return CommandOutput{Stdout: []byte(`{"version":3,"policy_mode":"grants","document":{"grants":[],"deny":[],"groups":{},"tests":[]}}`)}, nil
			default:
				return CommandOutput{Stdout: []byte(`{}`)}, nil
			}
		},
	}

	// Validation rejections must not invoke CLI.
	if res := r.GetMeshPolicyEffective(context.Background(), "bad"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid mesh ID error for effective, got %+v", res)
	}
	if res := r.GetMeshPolicyMatrixForCell(context.Background(), "msh_abc", "--evil"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid cell ref error, got %+v", res)
	}
	if res := r.ExplainMeshTrafficWithCap(context.Background(), "msh_abc", "alpha", "beta", "admin"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid cap error, got %+v", res)
	}
	if res := r.ExplainMeshTrafficWithCap(context.Background(), "msh_abc", "*", "beta", "message"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected wildcard rejection in explain cap, got %+v", res)
	}
	if res := r.ExportMeshPolicy(context.Background(), "bad"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid mesh ID error for export, got %+v", res)
	}
	if len(calls) != 0 {
		t.Fatalf("expected 0 CLI calls for invalid args, got %v", calls)
	}

	effRes := r.GetMeshPolicyEffective(context.Background(), "msh_abc")
	if !effRes.OK || effRes.Summary != "Effective policy: own (1 cells)" {
		t.Fatalf("GetMeshPolicyEffective unexpected: %+v", effRes)
	}
	matRes := r.GetMeshPolicyMatrixForCell(context.Background(), "msh_abc", "alpha")
	if !matRes.OK || matRes.Summary != "Matrix for alpha (1 rows)" {
		t.Fatalf("GetMeshPolicyMatrixForCell unexpected: %+v", matRes)
	}
	expRes := r.ExplainMeshTrafficWithCap(context.Background(), "msh_abc", "alpha", "beta", "reply")
	if !expRes.OK || expRes.Summary != "reply alpha → beta: allowed" {
		t.Fatalf("ExplainMeshTrafficWithCap unexpected: %+v", expRes)
	}
	// Empty cap omits --cap so ExplainMeshTraffic can delegate to ExplainMeshTrafficWithCap.
	expDef := r.ExplainMeshTrafficWithCap(context.Background(), "msh_abc", "alpha", "beta", "")
	if !expDef.OK || !strings.HasPrefix(expDef.Summary, "Explained traffic (alpha → beta)") {
		t.Fatalf("ExplainMeshTrafficWithCap empty cap unexpected: %+v", expDef)
	}
	exRes := r.ExportMeshPolicy(context.Background(), "msh_abc")
	if !exRes.OK || exRes.Summary != "Exported policy document (version 3)" {
		t.Fatalf("ExportMeshPolicy unexpected: %+v", exRes)
	}

	want := [][]string{
		{"mesh", "policy", "msh_abc", "--effective", "--json"},
		{"mesh", "policy", "msh_abc", "--show-matrix", "--cell", "alpha", "--json"},
		{"mesh", "policy", "msh_abc", "--explain", "alpha", "beta", "--cap", "reply", "--json"},
		{"mesh", "policy", "msh_abc", "--explain", "alpha", "beta", "--json"},
		{"mesh", "policy", "msh_abc", "--export"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	// Export must never pass --out.
	for _, c := range calls {
		for _, tok := range c {
			if tok == "--out" {
				t.Fatalf("ExportMeshPolicy must never pass --out: %v", c)
			}
		}
	}
}

func TestW1eTestMeshPolicy(t *testing.T) {
	var lastArgs []string
	var sawTempContent string
	mode := "pass"
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			lastArgs = append([]string{}, args...)
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--file" {
					b, err := os.ReadFile(args[i+1])
					if err != nil {
						t.Fatalf("temp file not readable during CLI run: %v", err)
					}
					sawTempContent = string(b)
				}
			}
			switch mode {
			case "pass":
				return CommandOutput{Stdout: []byte(`{"v":1,"mesh_id":"msh_1","test":{"valid":true,"tests":{"passed":2,"failed":[]}}}`)}, nil
			case "fail":
				return CommandOutput{
					ExitCode: 1,
					Stdout:   []byte(`{"v":1,"mesh_id":"msh_1","test":{"valid":true,"tests":{"passed":1,"failed":[{"name":"t2"}]}}}`),
				}, errExit1()
			case "invalid":
				return CommandOutput{
					ExitCode: 1,
					Stdout:   []byte(`{"v":1,"mesh_id":"msh_1","test":{"valid":false,"errors":[{"reason":"bad_ref","path":"grants[0].src"}]}}`),
				}, errExit1()
			default:
				return CommandOutput{}, nil
			}
		},
	}

	// Reject bad JSON / non-object / oversize before invoking CLI.
	if res := r.TestMeshPolicy(context.Background(), "msh_1", "not-json"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid JSON error, got %+v", res)
	}
	if res := r.TestMeshPolicy(context.Background(), "msh_1", "[1,2,3]"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected non-object JSON error, got %+v", res)
	}
	if res := r.TestMeshPolicy(context.Background(), "msh_1", `{"a":"`+strings.Repeat("x", maxPolicyTestDocBytes)+`"}`); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected oversize error, got %+v", res)
	}
	if len(lastArgs) != 0 {
		t.Fatalf("must not invoke CLI on invalid docJSON, got %v", lastArgs)
	}

	// Pass without file.
	res := r.TestMeshPolicy(context.Background(), "msh_1", "")
	if !res.OK || res.Summary != "Policy check passed (2 passed, 0 failed)" {
		t.Fatalf("TestMeshPolicy pass unexpected: %+v", res)
	}
	wantNoFile := []string{"mesh", "policy", "msh_1", "--test", "--json"}
	if !reflect.DeepEqual(lastArgs, wantNoFile) {
		t.Fatalf("args = %v, want %v", lastArgs, wantNoFile)
	}

	// Pass with inline JSON doc writes temp file and cleans it up.
	doc := `{"grants":[],"deny":[],"groups":{},"tests":[]}`
	resDoc := r.TestMeshPolicy(context.Background(), "msh_1", doc)
	if !resDoc.OK || sawTempContent != doc {
		t.Fatalf("TestMeshPolicy with doc failed: ok=%v saw=%q", resDoc.OK, sawTempContent)
	}
	var tmpPath string
	for i := 0; i < len(lastArgs)-1; i++ {
		if lastArgs[i] == "--file" {
			tmpPath = lastArgs[i+1]
		}
	}
	if tmpPath == "" {
		t.Fatalf("expected --file temp path in args: %v", lastArgs)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s to be deleted after return, stat err=%v", tmpPath, err)
	}

	// Failed test suite returns structured error.
	mode = "fail"
	resFail := r.TestMeshPolicy(context.Background(), "msh_1", "")
	if resFail.OK || resFail.Summary != "Policy check: 1 passed, 1 failed" || resFail.Data == nil {
		t.Fatalf("TestMeshPolicy fail unexpected: %+v", resFail)
	}

	// Invalid document returns reason + path.
	mode = "invalid"
	resInv := r.TestMeshPolicy(context.Background(), "msh_1", "")
	if resInv.OK || resInv.Summary != "Policy document is invalid" || !strings.Contains(resInv.Error, "bad_ref") {
		t.Fatalf("TestMeshPolicy invalid unexpected: %+v", resInv)
	}
}

func TestW1eModeResetAndPluginMutators(t *testing.T) {
	var calls [][]string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			return CommandOutput{Stdout: []byte("ok")}, nil
		},
	}

	// Validation checks.
	if res := r.SetMeshPolicyMode(context.Background(), "msh_1", "custom", ""); res.OK {
		t.Fatalf("expected invalid mode rejection")
	}
	if res := r.SetMeshPolicyMode(context.Background(), "msh_1", "preset", ""); res.OK {
		t.Fatalf("expected preset required rejection")
	}
	if res := r.SetMeshPolicyMode(context.Background(), "msh_1", "grants", "open"); res.OK {
		t.Fatalf("expected preset forbidden for grants mode")
	}
	if res := r.ResetMeshPolicy(context.Background(), "bad"); res.OK {
		t.Fatalf("expected invalid mesh ID rejection for reset")
	}
	if res := r.InstallPlugin(context.Background(), "unknown-harness"); res.OK {
		t.Fatalf("expected invalid harness rejection for install")
	}
	if res := r.UninstallPlugin(context.Background(), "--flag"); res.OK {
		t.Fatalf("expected invalid harness rejection for uninstall")
	}
	if len(calls) != 0 {
		t.Fatalf("must not invoke CLI on invalid args, got %v", calls)
	}

	if res := r.SetMeshPolicyMode(context.Background(), "msh_1", "grants", ""); !res.OK {
		t.Fatalf("SetMeshPolicyMode grants failed: %+v", res)
	}
	if res := r.SetMeshPolicyMode(context.Background(), "msh_1", "preset", "own"); !res.OK {
		t.Fatalf("SetMeshPolicyMode preset failed: %+v", res)
	}
	if res := r.ResetMeshPolicy(context.Background(), "msh_1"); !res.OK {
		t.Fatalf("ResetMeshPolicy failed: %+v", res)
	}
	if res := r.InstallPlugin(context.Background(), "claude-code"); !res.OK {
		t.Fatalf("InstallPlugin failed: %+v", res)
	}
	if res := r.UninstallPlugin(context.Background(), "cursor"); !res.OK {
		t.Fatalf("UninstallPlugin failed: %+v", res)
	}

	want := [][]string{
		{"mesh", "policy", "msh_1", "--mode", "grants", "--wait"},
		{"mesh", "policy", "msh_1", "--mode", "preset", "--preset", "own", "--wait"},
		{"mesh", "policy", "msh_1", "--reset", "--yes", "--wait"},
		{"plugin", "install", "claude-code"},
		{"plugin", "uninstall", "cursor"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}

	// Timeout sets mayHaveGoneThrough text on policy mutators.
	rTimeout := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{}, context.DeadlineExceeded
		},
	}
	if res := rTimeout.ResetMeshPolicy(context.Background(), "msh_1"); res.OK || res.Status != ActionStatusTimeout || res.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout may-have-gone-through on reset, got %+v", res)
	}
	if res := rTimeout.SetMeshPolicyMode(context.Background(), "msh_1", "grants", ""); res.OK || res.Status != ActionStatusTimeout || res.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout may-have-gone-through on mode, got %+v", res)
	}
}

func TestUIPluginMutatorsEnabledDefaultOn(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"0", false},
		{" 0 ", false},
		{"false", false},
		{"FALSE", false},
		{"no", false},
		{"off", false},
		{"OFF", false},
	} {
		t.Setenv(EnvEnableUIPluginMutators, tc.val)
		if got := UIPluginMutatorsEnabled(); got != tc.want {
			t.Errorf("UIPluginMutatorsEnabled(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

func containsArg(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}

type exitErrStub struct{}

func (exitErrStub) Error() string { return "exit status 1" }

func errExit1() error { return exitErrStub{} }
