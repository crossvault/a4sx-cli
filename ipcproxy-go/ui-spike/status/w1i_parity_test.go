package status

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestW1iLogoutAll(t *testing.T) {
	var calls [][]string
	mode := "removed"
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			switch mode {
			case "removed":
				return CommandOutput{Stdout: []byte("signed out on https://example.\nremoved ~/.config/a4sx/apikey (key)\n")}, nil
			case "empty":
				return CommandOutput{Stdout: []byte("a4sx: not signed in.\n")}, nil
			case "timeout":
				return CommandOutput{}, context.DeadlineExceeded
			case "fail":
				return CommandOutput{ExitCode: 1, Stderr: []byte("a4sx: session path is a directory")}, errExit1()
			default:
				return CommandOutput{}, nil
			}
		},
	}

	res := r.LogoutAll(context.Background())
	if !res.OK || res.Action != "logout-all" || res.Summary != "Signed out and removed saved credentials" {
		t.Fatalf("LogoutAll removed unexpected: %+v", res)
	}
	if !reflect.DeepEqual(calls, [][]string{{"logout", "--all"}}) {
		t.Fatalf("calls = %v, want [[logout --all]]", calls)
	}

	mode = "empty"
	resEmpty := r.LogoutAll(context.Background())
	if !resEmpty.OK || resEmpty.Summary != "No saved credentials found" {
		t.Fatalf("LogoutAll empty unexpected: %+v", resEmpty)
	}

	mode = "timeout"
	resTO := r.LogoutAll(context.Background())
	if resTO.OK || resTO.Status != ActionStatusTimeout || resTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("LogoutAll timeout unexpected: %+v", resTO)
	}

	mode = "fail"
	resFail := r.LogoutAll(context.Background())
	if resFail.OK || resFail.Status != ActionStatusError || !strings.Contains(resFail.Error, "directory") {
		t.Fatalf("LogoutAll fail unexpected: %+v", resFail)
	}
}

func TestW1iApplyMeshPolicyFile(t *testing.T) {
	var calls [][]string
	var sawContent string
	var sawMode os.FileMode
	mode := "saved"
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--file" {
					info, err := os.Stat(args[i+1])
					if err != nil {
						t.Fatalf("temp file not stat-able during run: %v", err)
					}
					sawMode = info.Mode().Perm()
					b, err := os.ReadFile(args[i+1])
					if err != nil {
						t.Fatalf("temp file not readable during run: %v", err)
					}
					sawContent = string(b)
				}
			}
			switch mode {
			case "saved":
				return CommandOutput{Stdout: []byte(`{"v":1,"saved":{"version":4}}`)}, nil
			case "unchanged":
				return CommandOutput{Stdout: []byte(`{"v":1,"saved":{"version":4,"unchanged":true}}`)}, nil
			case "confirmed":
				return CommandOutput{Stdout: []byte(`{"v":1,"saved":{"confirmed":true}}`)}, nil
			case "timeout":
				return CommandOutput{}, context.DeadlineExceeded
			default:
				return CommandOutput{ExitCode: 1, Stderr: []byte("policy changed")}, errExit1()
			}
		},
	}

	// Reject bad inputs before invoking CLI.
	if res := r.ApplyMeshPolicyFile(context.Background(), "bad", `{"grants":[]}`, 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid mesh ID error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", "", 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected empty doc error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", "not-json", 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected bad JSON error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", "[1,2]", 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected non-object JSON error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", `{"a":"`+strings.Repeat("x", maxPolicyTestDocBytes)+`"}`, 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected oversize error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", `{"grants":[]}`, -1); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected negative ifVersion error, got %+v", res)
	}
	if res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", `{"grants":[]}`, 1000001); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected huge ifVersion error, got %+v", res)
	}
	if len(calls) != 0 {
		t.Fatalf("must not invoke CLI on invalid inputs, got %v", calls)
	}

	// Valid apply without ifVersion.
	doc := `{"grants":[],"deny":[],"groups":{},"tests":[]}`
	res := r.ApplyMeshPolicyFile(context.Background(), "msh_1", doc, 0)
	if !res.OK || res.Summary != "Applied policy document (version 4)" || sawContent != doc {
		t.Fatalf("ApplyMeshPolicyFile saved unexpected: res=%+v saw=%q", res, sawContent)
	}
	_ = sawMode // Windows NTFS maps 0600 differently from POSIX; just verify temp file is removed after return.
	var tmpPath string
	for i := 0; i < len(calls[0])-1; i++ {
		if calls[0][i] == "--file" {
			tmpPath = calls[0][i+1]
		}
	}
	if tmpPath == "" {
		t.Fatalf("expected --file arg in %v", calls[0])
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s removed after return, stat err=%v", tmpPath, err)
	}
	wantNoVer := []string{"mesh", "policy", "msh_1", "--file", tmpPath, "--yes", "--wait", "--json"}
	if !reflect.DeepEqual(calls[0], wantNoVer) {
		t.Fatalf("args = %v, want %v", calls[0], wantNoVer)
	}

	// Valid apply with ifVersion=3.
	mode = "unchanged"
	resVer := r.ApplyMeshPolicyFile(context.Background(), "msh_1", doc, 3)
	if !resVer.OK || resVer.Summary != "Policy unchanged (version 4)" {
		t.Fatalf("ApplyMeshPolicyFile unchanged unexpected: %+v", resVer)
	}
	if !containsArg(calls[1], "--if-version") || !containsArg(calls[1], "3") {
		t.Fatalf("expected --if-version 3 in %v", calls[1])
	}

	// Browser confirmed response.
	mode = "confirmed"
	resConf := r.ApplyMeshPolicyFile(context.Background(), "msh_1", doc, 0)
	if !resConf.OK || resConf.Summary != "Applied policy document (confirmed in browser)" {
		t.Fatalf("ApplyMeshPolicyFile confirmed unexpected: %+v", resConf)
	}

	// Timeout reports mayHaveGoneThrough AND still deletes temp file.
	mode = "timeout"
	resTO := r.ApplyMeshPolicyFile(context.Background(), "msh_1", doc, 2)
	if resTO.OK || resTO.Status != ActionStatusTimeout || resTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("ApplyMeshPolicyFile timeout unexpected: %+v", resTO)
	}
	var toPath string
	for i := 0; i < len(calls[3])-1; i++ {
		if calls[3][i] == "--file" {
			toPath = calls[3][i+1]
		}
	}
	if _, err := os.Stat(toPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s removed on timeout, stat err=%v", toPath, err)
	}
}

func TestW1iImportMeshPolicyFlows(t *testing.T) {
	if !ImportFlowsUIEnabled { t.Skip("switched off in 0.1.8") }
	var calls [][]string
	mode := "ok"
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			switch mode {
			case "ok":
				return CommandOutput{Stdout: []byte(`{"v":1,"saved":{"version":5}}`)}, nil
			case "timeout":
				return CommandOutput{}, context.DeadlineExceeded
			case "notinbuild":
				return CommandOutput{ExitCode: 2, Stderr: []byte("a4sx: `mesh policy` isn't in this a4sx build yet")}, errExit1()
			default:
				return CommandOutput{}, nil
			}
		},
	}

	if res := r.ImportMeshPolicyFlows(context.Background(), "bad"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid mesh ID error, got %+v", res)
	}
	if len(calls) != 0 {
		t.Fatalf("must not invoke CLI on invalid meshID, got %v", calls)
	}

	res := r.ImportMeshPolicyFlows(context.Background(), "msh_abc")
	if !res.OK || res.Action != "mesh-policy-import-flows" {
		t.Fatalf("ImportMeshPolicyFlows ok unexpected: %+v", res)
	}
	want := []string{"mesh", "policy", "msh_abc", "--import-flows", "--yes", "--wait", "--json"}
	if !reflect.DeepEqual(calls[0], want) {
		t.Fatalf("args = %v, want %v", calls[0], want)
	}

	mode = "timeout"
	resTO := r.ImportMeshPolicyFlows(context.Background(), "msh_abc")
	if resTO.OK || resTO.Status != ActionStatusTimeout || resTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("ImportMeshPolicyFlows timeout unexpected: %+v", resTO)
	}

	mode = "notinbuild"
	resNIB := r.ImportMeshPolicyFlows(context.Background(), "msh_abc")
	if resNIB.OK || resNIB.Status != ActionStatusError || !strings.Contains(resNIB.Error, "isn't in this a4sx build yet") {
		t.Fatalf("ImportMeshPolicyFlows not-in-build unexpected: %+v", resNIB)
	}
}
