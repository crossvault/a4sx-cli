package status

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestW1cMeshPolicyVersionsRollbackAndLoosenBy(t *testing.T) {
	var calls [][]string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			if len(args) >= 4 && args[3] == "--versions" {
				return CommandOutput{Stdout: []byte(`{"versions":[{"version":2,"preset":"own"},{"version":1,"preset":"open"}]}`)}, nil
			}
			return CommandOutput{Stdout: []byte("ok")}, nil
		},
	}

	// Validation rejections must not invoke CLI.
	if res := r.GetMeshPolicyVersions(context.Background(), "bad"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid mesh ID error, got %+v", res)
	}
	if res := r.RollbackMeshPolicy(context.Background(), "msh_abc", 0); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid version 0 error, got %+v", res)
	}
	if res := r.RollbackMeshPolicy(context.Background(), "msh_abc", -3); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected negative version error, got %+v", res)
	}
	if res := r.SetMeshPolicyLoosenBy(context.Background(), "msh_abc", "everyone"); res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected invalid loosen-by error, got %+v", res)
	}
	if len(calls) != 0 {
		t.Fatalf("expected 0 CLI calls for invalid args, got %v", calls)
	}

	// Valid calls.
	vRes := r.GetMeshPolicyVersions(context.Background(), "msh_abc")
	if !vRes.OK || vRes.Data == nil {
		t.Fatalf("GetMeshPolicyVersions failed: %+v", vRes)
	}
	if res := r.RollbackMeshPolicy(context.Background(), "msh_abc", 2); !res.OK {
		t.Fatalf("RollbackMeshPolicy failed: %+v", res)
	}
	if res := r.SetMeshPolicyLoosenBy(context.Background(), "msh_abc", "owner"); !res.OK {
		t.Fatalf("SetMeshPolicyLoosenBy owner failed: %+v", res)
	}
	if res := r.SetMeshPolicyLoosenBy(context.Background(), "msh_abc", "admins"); !res.OK {
		t.Fatalf("SetMeshPolicyLoosenBy admins failed: %+v", res)
	}

	want := [][]string{
		{"mesh", "policy", "msh_abc", "--versions", "--json"},
		{"mesh", "policy", "msh_abc", "--rollback", "2", "--wait"},
		{"mesh", "policy", "msh_abc", "--loosen-by", "owner", "--wait"},
		{"mesh", "policy", "msh_abc", "--loosen-by", "admins", "--wait"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}

	// Timeout sets mayHaveGoneThrough text.
	rTimeout := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{}, context.DeadlineExceeded
		},
	}
	if res := rTimeout.RollbackMeshPolicy(context.Background(), "msh_abc", 2); res.OK || res.Status != ActionStatusTimeout || res.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout may-have-gone-through, got %+v", res)
	}
}

func TestW1cSetMeshSettingsAdvanced(t *testing.T) {
	var gotArgs []string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append([]string{}, args...)
			return CommandOutput{Stdout: []byte("ok")}, nil
		},
	}

	// Validation cases.
	for _, tc := range []struct {
		name     string
		meshID   string
		ttl      string
		offline  string
		queueMax int
		overflow string
		cell     string
	}{
		{"empty", "msh_1", "", "", 0, "", ""},
		{"queue without queue mode", "msh_1", "", "drop", 50, "", ""},
		{"overflow without queue mode", "msh_1", "", "", 0, "drop_oldest", ""},
		{"queue too small", "msh_1", "", "queue", 10, "", ""},
		{"queue too large", "msh_1", "", "queue", 500, "", ""},
		{"bad overflow", "msh_1", "", "queue", 50, "drop_all", ""},
		{"cell without ttl", "msh_1", "", "", 0, "", "dev-box"},
		{"bad cell name", "msh_1", "24h", "", 0, "", "--flag"},
		{"mesh reset without cell", "msh_1", "mesh", "", 0, "", ""},
	} {
		gotArgs = nil
		res := r.SetMeshSettingsAdvanced(context.Background(), tc.meshID, tc.ttl, tc.offline, tc.queueMax, tc.overflow, tc.cell)
		if res.OK || res.Status != ActionStatusError {
			t.Errorf("%s: expected error, got %+v", tc.name, res)
		}
		if len(gotArgs) != 0 {
			t.Errorf("%s: must not invoke CLI on invalid input, got %v", tc.name, gotArgs)
		}
	}

	// Queue + overflow.
	gotArgs = nil
	res := r.SetMeshSettingsAdvanced(context.Background(), "msh_1", "24h", "queue", 100, "drop_oldest", "")
	wantQueue := []string{"mesh", "settings", "msh_1", "--delivery-ttl", "24h", "--offline", "queue", "--queue-max", "100", "--overflow", "drop_oldest", "--wait"}
	if !res.OK || !reflect.DeepEqual(gotArgs, wantQueue) {
		t.Fatalf("queue settings: ok=%v args=%v want=%v err=%q", res.OK, gotArgs, wantQueue, res.Error)
	}

	// Per-cell override reset to mesh default.
	gotArgs = nil
	res = r.SetMeshSettingsAdvanced(context.Background(), "msh_1", "mesh", "", 0, "", "dev-box")
	wantCell := []string{"mesh", "settings", "msh_1", "--delivery-ttl", "mesh", "--cell", "dev-box", "--wait"}
	if !res.OK || !reflect.DeepEqual(gotArgs, wantCell) {
		t.Fatalf("cell reset: ok=%v args=%v want=%v err=%q", res.OK, gotArgs, wantCell, res.Error)
	}
}

func TestW1cDiagnoseCellJSON(t *testing.T) {
	var gotArgs []string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append([]string{}, args...)
			if len(args) >= 3 && args[2] == "peer-a" {
				return CommandOutput{Stdout: []byte(`{"cell":"dev-box","peer":"peer-a","token":"secret-should-redact","ok":true}`)}, nil
			}
			// Simulate older CLI returning plain text.
			return CommandOutput{Stdout: []byte("Cell dev-box looks healthy")}, nil
		},
	}

	if res := r.DiagnoseCellJSON(context.Background(), "../evil", ""); res.OK {
		t.Fatalf("expected invalid cell name rejection, got %+v", res)
	}
	if res := r.DiagnoseCellJSON(context.Background(), "dev-box", "--bad"); res.OK {
		t.Fatalf("expected invalid peer rejection, got %+v", res)
	}

	res := r.DiagnoseCellJSON(context.Background(), "dev-box", "peer-a")
	want := []string{"cell", "diagnose", "peer-a", "--cell", "dev-box", "--json"}
	if !res.OK || !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("diagnose with peer: ok=%v args=%v want=%v", res.OK, gotArgs, want)
	}
	if res.Data["token"] != "[REDACTED]" {
		t.Fatalf("expected token redaction, got %v", res.Data["token"])
	}

	// Plain-text fallback.
	resText := r.DiagnoseCellJSON(context.Background(), "dev-box", "")
	if !resText.OK || !strings.Contains(resText.Output, "looks healthy") {
		t.Fatalf("expected plain text fallback OK, got %+v", resText)
	}
}

func TestW1cUsagePluginStatusCellAutostartAndUninstall(t *testing.T) {
	var calls [][]string
	r := &ActionRunner{
		CLI: Amdx{Bin: "fake-a4sx"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string{}, args...))
			switch args[0] {
			case "mesh":
				return CommandOutput{Stdout: []byte(`{"bytes_today":{"used":2048,"limit":10240},"links":{"open":2,"limit":10},"router":{"requests_today":5,"tokens_today":1200}}`)}, nil
			case "plugin":
				return CommandOutput{Stdout: []byte(`{"harnesses":[{"harness":"claude-code","installed":true,"wake_mode":"auto"},{"harness":"cursor","installed":false,"wake_mode":"pull_only"}]}`)}, nil
			case "cell":
				return CommandOutput{Stdout: []byte(`{"ok":true,"comes_back_after_restart":true}`)}, nil
			case "uninstall":
				return CommandOutput{Stdout: []byte(`{"ok":true,"keys_deleted":false}`)}, nil
			default:
				return CommandOutput{}, errors.New("unexpected")
			}
		},
	}

	uRes := r.GetMeshUsage(context.Background())
	if !uRes.OK || !strings.Contains(uRes.Summary, "2.0 KB / 10.0 KB relay today") || !strings.Contains(uRes.Summary, "1200 tokens today") {
		t.Fatalf("GetMeshUsage unexpected result: %+v", uRes)
	}
	if r.GetMeshUsage(context.Background()).Data["router"].(map[string]any)["tokens_today"] != float64(1200) {
		t.Fatalf("tokens_today numeric counter must not be redacted")
	}

	pRes := r.PluginStatusAll(context.Background())
	if !pRes.OK || pRes.Summary != "1 of 2 plugins installed" {
		t.Fatalf("PluginStatusAll unexpected result: %+v", pRes)
	}

	aRes := r.SetCellAutostart(context.Background(), "dev-box", "msh_abc", true)
	if !aRes.OK {
		t.Fatalf("SetCellAutostart failed: %+v", aRes)
	}

	unRes := r.UninstallA4SX(context.Background(), true)
	if !unRes.OK {
		t.Fatalf("UninstallA4SX failed: %+v", unRes)
	}

	// Verify --delete-keys is NEVER passed!
	for _, c := range calls {
		for _, tok := range c {
			if tok == "--delete-keys" {
				t.Fatalf("UninstallA4SX must NEVER pass --delete-keys: %v", c)
			}
		}
	}
	wantLast := []string{"uninstall", "--keep-plugin", "--json"}
	if !reflect.DeepEqual(calls[len(calls)-1], wantLast) {
		t.Fatalf("last call = %v, want %v", calls[len(calls)-1], wantLast)
	}
}
