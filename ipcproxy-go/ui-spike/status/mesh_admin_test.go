package status

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFocusSessionMockAndValidation(t *testing.T) {
	var gotPID int
	var gotCell, gotHarness, gotFolder string
	runner := &ActionRunner{
		FocusWindowFunc: func(pid int, cellName, harness, folder string) error {
			gotPID, gotCell, gotHarness, gotFolder = pid, cellName, harness, folder
			return nil
		},
	}

	// Reject negative PID or completely empty target without calling hook.
	if res := runner.FocusSession(-1, "cell01", "claude", ""); res.OK || res.Status != ActionStatusError {
		t.Errorf("FocusSession(-1, ...) expected error, got %+v", res)
	}
	if res := runner.FocusSession(0, "", "", ""); res.OK || res.Status != ActionStatusError {
		t.Errorf("FocusSession(0, empty) expected error, got %+v", res)
	}
	if gotPID != 0 || gotCell != "" {
		t.Fatalf("FocusWindowFunc must not be called for invalid targets")
	}

	// Valid PID=0 with cellName/harness/folder delegates cleanly.
	if res := runner.FocusSession(0, "devlaptop-agy", "agy-attach", `C:\work\proj`); !res.OK || gotCell != "devlaptop-agy" || gotHarness != "agy-attach" || gotFolder != `C:\work\proj` {
		t.Fatalf("FocusSession(0, cell, harness, folder) failed: res=%+v", res)
	}

	// Backward-compatible FocusPIDFunc fallback still works.
	var fallbackPID int
	runnerFallback := &ActionRunner{
		FocusPIDFunc: func(pid int) error { fallbackPID = pid; return nil },
	}
	if res := runnerFallback.FocusSession(1234, "", "", ""); !res.OK || fallbackPID != 1234 {
		t.Fatalf("FocusPIDFunc fallback failed: pid=%d res=%+v", fallbackPID, res)
	}

	// Unsupported platform error maps to Unavailable cleanly.
	runnerUnsupported := &ActionRunner{
		FocusWindowFunc: func(int, string, string, string) error { return errFocusUnsupported },
	}
	resU := runnerUnsupported.FocusSession(42, "", "", "")
	if resU.OK || !resU.Unavailable || resU.Status != ActionStatusUnavailable || resU.Summary != "Bringing a session window to the front is only supported on Windows and macOS" {
		t.Fatalf("expected unavailable summary, got %+v", resU)
	}

	// Missing window error maps cleanly.
	runnerErr := &ActionRunner{
		FocusWindowFunc: func(int, string, string, string) error { return errors.New(TextNoOpenWindowForSession) },
	}
	if resE := runnerErr.FocusSession(42, "", "", ""); resE.OK || resE.Status != ActionStatusError || !strings.Contains(resE.Error, "No open window") {
		t.Fatalf("expected error result, got %+v", resE)
	}

	// Window title + harness scoring sanity check.
	if s := scoreFocusWindow("Antigravity.exe", "devlaptop-agy - agent-mdx", "devlaptop-agy", "agy-attach", "agent-mdx"); s != 120 {
		t.Fatalf("expected score 120 (50+40+30), got %d", s)
	}
	if s := scoreFocusWindow("Cursor.exe", "notes.txt", "cell01", "agy-attach", "agent-mdx"); s != 0 {
		t.Fatalf("unrelated window must score 0, got %d", s)
	}
	if s := scoreFocusWindow("WindowsTerminal.exe", "agent-mdx", "", "claude-code", "agent-mdx"); s != 80 {
		t.Fatalf("expected claude terminal + folder score 80, got %d", s)
	}
}

func TestMeshAndCellLifecycleAdminMethods(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			switch {
			case len(args) >= 2 && args[0] == "mesh" && args[1] == "create":
				return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_new1","name":"team-dev"}`)}, nil
			case len(args) >= 3 && args[1] == "cell" && args[2] == "create":
				return CommandOutput{Stdout: []byte(strings.Join([]string{
					"created cell worker-1",
					"pairing: a4sx_mcc_secret_cell_code_999 a4sx_mpc_secret_mesh_code_888",
					"extra: amdx_secret_token_777 clm_secret_claim_666",
					"code: ONE_TIME_RAW_SECRET_555",
				}, "\n"))}, nil
			default:
				return CommandOutput{Stdout: []byte("ok\n")}, nil
			}
		},
	}

	// Invalid inputs refused without running CLI.
	for _, res := range []ActionResult{
		runner.CreateMesh(context.Background(), "--flag", "", ""),
		runner.CreateMesh(context.Background(), "UpperCase", "", ""),
		runner.CreateMesh(context.Background(), "-leading", "", ""),
		runner.CreateMesh(context.Background(), "trailing-", "", ""),
		runner.CreateMesh(context.Background(), "good-mesh", "line1\nline2", ""),
		runner.CreateMesh(context.Background(), "good-mesh", strings.Repeat("a", 281), ""),
		runner.CreateMesh(context.Background(), "good-mesh", "", "invalid-policy"),
		runner.CreateCell(context.Background(), "bad_mesh", "worker-1"),
		runner.CreateCell(context.Background(), "msh_123", "--flag"),
		runner.CreateCell(context.Background(), "msh_123", "Upper"),
		runner.CreateCell(context.Background(), "msh_123", strings.Repeat("a", 49)),
		runner.RenameCell(context.Background(), "--bad", "worker-2", ""),
		runner.RenameCell(context.Background(), "worker-1", "BadUpper", ""),
		runner.RenameCell(context.Background(), "worker-1", "worker-2", "bad_mesh"),
		runner.ForgetCell(context.Background(), "../bad", ""),
		runner.ForgetCell(context.Background(), "worker-1", "--mesh"),
	} {
		if res.OK {
			t.Errorf("action %s should have failed validation, got %+v", res.Action, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must never run for invalid args, got %#v", gotArgs)
	}

	// Valid calls & exact argv.
	if r := runner.CreateMesh(context.Background(), "team-dev", "Dev mesh", "own"); !r.OK || r.Data["mesh_id"] != "msh_new1" {
		t.Fatalf("CreateMesh failed: %+v", r)
	}
	rCell := runner.CreateCell(context.Background(), "msh_new1", "worker-1")
	if !rCell.OK {
		t.Fatalf("CreateCell failed: %+v", rCell)
	}
	if !rCell.Stays {
		t.Error("the message with the only way to the code must stay until it is closed")
	}
	if want := "Cell «worker-1» is added and waiting to start. The command and a one-time code are on the browser page where " +
		"you confirmed it. Copy both before you close that page."; rCell.Summary != want {
		t.Errorf("a person sees %q, want %q", rCell.Summary, want)
	}
	// Verify ALL one-time cell pairing secrets are scrubbed.
	rawCell, _ := json.Marshal(rCell)
	for _, sec := range []string{
		"a4sx_mcc_secret_cell_code_999",
		"a4sx_mpc_secret_mesh_code_888",
		"amdx_secret_token_777",
		"clm_secret_claim_666",
		"ONE_TIME_RAW_SECRET_555",
	} {
		if strings.Contains(string(rawCell), sec) {
			t.Errorf("secret %q leaked into CreateCell result: %s", sec, string(rawCell))
		}
	}

	if r := runner.RenameCell(context.Background(), "worker-1", "worker-2", "msh_new1"); !r.OK {
		t.Fatalf("RenameCell failed: %+v", r)
	}
	if r := runner.ForgetCell(context.Background(), "worker-2", "msh_new1"); !r.OK {
		t.Fatalf("ForgetCell failed: %+v", r)
	}

	wantArgs := [][]string{
		{"mesh", "create", "team-dev", "--description", "Dev mesh", "--policy", "own", "--json"},
		{"mesh", "cell", "create", "msh_new1", "worker-1"},
		{"mesh", "cell", "rename", "worker-1", "worker-2", "--mesh", "msh_new1", "--wait"},
		{"mesh", "cell", "forget", "worker-2", "--mesh", "msh_new1"},
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}
}

// The policy comes with a4sx's own table of pairs, or with what to say in its place: never with half a table.
func TestGetMeshPolicyWithTrafficTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "policy_answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var answers map[string]json.RawMessage
	var rec struct{ Policy, Matrix json.RawMessage }
	if err := json.Unmarshal(raw, &answers); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(answers["cell-rules"], &rec); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("exit status 1")
	for _, c := range []struct {
		name          string
		out           CommandOutput
		err           error
		fault, reason string
	}{
		{"whole answer", CommandOutput{Stdout: rec.Matrix}, nil, "", ""},
		{"cut off", CommandOutput{Stdout: rec.Matrix[:len(rec.Matrix)-9]}, nil, TextCouldntLoadTrafficTable, TextAnswerNotReadable},
		{"longer than what is read", CommandOutput{Stdout: rec.Matrix, Truncated: true}, nil, TextCouldntLoadTrafficTable, TextAnswerNotReadable},
		{"nothing", CommandOutput{}, nil, TextCouldntLoadTrafficTable, TextAnswerNotReadable},
		{"version 2", CommandOutput{Stdout: bytes.Replace(rec.Matrix, []byte(`"v": 1`), []byte(`"v": 2`), 1)}, nil, TextTrafficTableNeedsUpdate, ""},
		{"no version", CommandOutput{Stdout: []byte(`{"rows":[],"cells":[]}`)}, nil, TextTrafficTableNeedsUpdate, ""},
		{"no rows", CommandOutput{Stdout: []byte(`{"v":1,"cells":[]}`)}, nil, TextTrafficTableNeedsUpdate, ""},
		{"older a4sx", CommandOutput{Stderr: []byte("a4sx mesh policy: error: unrecognized arguments: --show-matrix"), ExitCode: 2}, failed, TextTrafficTableNeedsUpdate, ""},
		{"refused", CommandOutput{Stderr: []byte("a4sx: you can't read who can talk to whom in this mesh."), ExitCode: 1}, failed, TextCouldntLoadTrafficTable, "you can't read who can talk to whom in this mesh."},
		{"too slow", CommandOutput{}, context.DeadlineExceeded, TextCouldntLoadTrafficTable, TextTookTooLong},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls [][]string
			runner := &ActionRunner{CLI: Amdx{Bin: "fake"}, RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				calls = append(calls, append([]string(nil), args...))
				if slices.Contains(args, "--show-matrix") {
					if n := stdoutLimit(ctx); n != 8<<20 {
						t.Errorf("the table may have %d bytes", n)
					}
					return c.out, c.err
				}
				if n := stdoutLimit(ctx); n != maxCaptureBytes {
					t.Errorf("the policy may have %d bytes", n)
				}
				return CommandOutput{Stdout: rec.Policy}, nil
			}}
			res := runner.GetMeshPolicy(context.Background(), "msh_abc1")
			if !res.OK || res.Data["preset"] != "open" || res.Data["policy_mode"] != "grants" {
				t.Fatalf("GetMeshPolicy = %+v", res)
			}
			if want := [][]string{{"mesh", "policy", "msh_abc1", "--json"}, {"mesh", "policy", "msh_abc1", "--show-matrix", "--json"}}; !reflect.DeepEqual(calls, want) {
				t.Fatalf("calls = %#v, want %#v", calls, want)
			}
			table, _ := res.Data["matrix"].(*trafficTable)
			if c.fault == "" {
				if table == nil || len(table.Rows) != 3 || len(table.Cells) != 3 || table.Rows[0].Blocked == nil || res.Data["matrix_fault"] != nil {
					t.Fatalf("table = %+v, fault %v", table, res.Data["matrix_fault"])
				}
				return
			}
			if _, has := res.Data["matrix"]; has || res.Data["matrix_fault"] != c.fault || res.Data["matrix_reason"] != c.reason {
				t.Fatalf("matrix %v, fault %q, reason %q; want no matrix, %q, %q", table, res.Data["matrix_fault"], res.Data["matrix_reason"], c.fault, c.reason)
			}
		})
	}

	// `blocked`, also an empty one, says that the person sees every pair: it must arrive as a4sx sent it
	for name, want := range map[string]bool{"open": true, "member": false} {
		var tab trafficTable
		if err := json.Unmarshal(answers[name], &rec); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rec.Matrix, &tab); err != nil {
			t.Fatal(err)
		}
		if b, err := json.Marshal(tab); err != nil || strings.Contains(string(b), `"blocked":[`) != want {
			t.Errorf("%s: %s (%v)", name, b, err)
		}
	}
}

func TestMeshPolicyPresetTrafficRulesAndExplain(t *testing.T) {
	var calls [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string(nil), args...))
			if args[len(args)-1] == "--json" {
				return CommandOutput{Stdout: []byte(`{"allowed":true}`)}, nil
			}
			return CommandOutput{Stdout: []byte("policy updated\n")}, nil
		},
	}

	// Reject bad inputs without running CLI.
	for _, res := range []ActionResult{
		runner.SetMeshPolicyPreset(context.Background(), "msh_1", "public"),
		runner.SetMeshPolicyPreset(context.Background(), "bad", "open"),
		runner.SetMeshTrafficRule(context.Background(), "msh_1", "--from", "cell:b", "both"),
		runner.SetMeshTrafficRule(context.Background(), "msh_1", "cell:a", "--to", "both"),
		runner.SetMeshTrafficRule(context.Background(), "msh_1", "cell:a", "cell:b", "invalid_mode"),
		runner.ExplainMeshTraffic(context.Background(), "msh_1", "*", "cell:b"),
		runner.ExplainMeshTraffic(context.Background(), "msh_1", "cell:a", "*"),
		runner.ExplainMeshTraffic(context.Background(), "msh_1", "-flag", "cell:b"),
	} {
		if res.OK {
			t.Errorf("action %s should have failed validation, got %+v", res.Action, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run for invalid traffic/policy args, got %#v", calls)
	}

	if r := runner.SetMeshPolicyPreset(context.Background(), "msh_1", "closed"); !r.OK {
		t.Fatalf("SetMeshPolicyPreset failed: %+v", r)
	}
	modeFlags := []struct{ mode, flag string }{
		{"both", "--both"},
		{"one_way", "--one-way"},
		{"none", "--none"},
		{"default", "--default"},
		{"block", "--block"},
		{"unblock", "--unblock"},
		{"remove", "--remove"},
	}
	for _, mf := range modeFlags {
		if r := runner.SetMeshTrafficRule(context.Background(), "msh_1", "group:ops", "*", mf.mode); !r.OK {
			t.Fatalf("SetMeshTrafficRule(%s) failed: %+v", mf.mode, r)
		}
	}
	if r := runner.ExplainMeshTraffic(context.Background(), "msh_1", "cell:a", "user:alice@example.com"); !r.OK {
		t.Fatalf("ExplainMeshTraffic failed: %+v", r)
	}

	if !reflect.DeepEqual(calls[0], []string{"mesh", "policy", "msh_1", "closed", "--wait"}) {
		t.Fatalf("unexpected preset argv: %#v", calls[0])
	}
	for i, mf := range modeFlags {
		want := []string{"mesh", "permit", "msh_1", "group:ops", "*", mf.flag, "--wait", "--json"}
		if !reflect.DeepEqual(calls[i+1], want) {
			t.Fatalf("mode %s argv = %#v, want %#v", mf.mode, calls[i+1], want)
		}
	}
	wantExplain := []string{"mesh", "policy", "msh_1", "--explain", "cell:a", "user:alice@example.com", "--json"}
	if !reflect.DeepEqual(calls[len(calls)-1], wantExplain) {
		t.Fatalf("explain argv = %#v, want %#v", calls[len(calls)-1], wantExplain)
	}
}

func TestMeshInvitesAndSettings(t *testing.T) {
	var calls [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string(nil), args...))
			if args[len(args)-1] == "--json" {
				return CommandOutput{Stdout: []byte(`{"invites":[],"delivery_ttl":"2h","offline":"queue"}`)}, nil
			}
			return CommandOutput{Stdout: []byte("done\n")}, nil
		},
	}

	// Refusal cases (must not invoke CLI).
	for _, res := range []ActionResult{
		runner.ListMeshInvites(context.Background(), "bad_id"),
		runner.CreateMeshInvite(context.Background(), "msh_1", "owner", "", 1, "", "", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "-bad@example.com", 1, "", "", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "not-an-email", 1, "", "", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "alice@example.com", 1, "", "", true), // public + email
		runner.CreateMeshInvite(context.Background(), "msh_1", "admin", "", 1, "", "", true),                   // public + admin
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 51, "", "", false),                // non-public > 50
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 5001, "", "", true),               // public > 5000
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", -1, "", "", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 1, "7w", "", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 1, "24h", "bad\nnote", false),
		runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 1, "24h", strings.Repeat("x", 141), false),
		runner.RevokeMeshInvite(context.Background(), "msh_1", "bad_inv"),
		runner.RevokeMeshInvite(context.Background(), "msh_1", "--revoke"),
		runner.GetMeshSettings(context.Background(), "bad_id"),
		runner.SetMeshSettings(context.Background(), "msh_1", "", ""),
		runner.SetMeshSettings(context.Background(), "msh_1", "10d", ""),
		runner.SetMeshSettings(context.Background(), "msh_1", "", "reject"),
	} {
		if res.OK {
			t.Errorf("action %s should have failed validation, got %+v", res.Action, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run for invalid invite/settings args, got %#v", calls)
	}

	// Valid calls & exact argv.
	if r := runner.ListMeshInvites(context.Background(), "msh_1"); !r.OK {
		t.Fatalf("ListMeshInvites failed: %+v", r)
	}
	if r := runner.CreateMeshInvite(context.Background(), "msh_1", "member", "alice@example.com", 5, "24h", "welcome", false); !r.OK {
		t.Fatalf("CreateMeshInvite private failed: %+v", r)
	}
	if r := runner.CreateMeshInvite(context.Background(), "msh_1", "member", "", 500, "7d", "", true); !r.OK {
		t.Fatalf("CreateMeshInvite public failed: %+v", r)
	}
	if r := runner.RevokeMeshInvite(context.Background(), "msh_1", "inv_abc123"); !r.OK {
		t.Fatalf("RevokeMeshInvite failed: %+v", r)
	}
	if r := runner.GetMeshSettings(context.Background(), "msh_1"); !r.OK {
		t.Fatalf("GetMeshSettings failed: %+v", r)
	}
	if r := runner.SetMeshSettings(context.Background(), "msh_1", "1h30m", "queue"); !r.OK {
		t.Fatalf("SetMeshSettings failed: %+v", r)
	}

	want := [][]string{
		{"mesh", "invite", "msh_1", "--list", "--json"},
		{"mesh", "invite", "msh_1", "--role", "member", "--email", "alice@example.com", "--max-uses", "5", "--expires", "24h", "--note", "welcome", "--wait"},
		{"mesh", "invite", "msh_1", "--role", "member", "--max-uses", "500", "--expires", "7d", "--public", "--wait"},
		{"mesh", "invite", "msh_1", "--revoke", "inv_abc123"},
		{"mesh", "settings", "msh_1", "--json"},
		{"mesh", "settings", "msh_1", "--delivery-ttl", "1h30m", "--offline", "queue", "--wait"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", calls, want)
	}
}

func TestMeshApprovalsAndCellModeration(t *testing.T) {
	var calls [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string(nil), args...))
			if args[len(args)-1] == "--json" {
				return CommandOutput{Stdout: []byte(`{"requests":[{"id":"jrq_1","email":"bob@example.com"}]}`)}, nil
			}
			return CommandOutput{Stdout: []byte("ok\n")}, nil
		},
	}

	// Invalid args refused without running CLI.
	for _, res := range []ActionResult{
		runner.ListMeshRequests(context.Background(), "bad_mesh"),
		runner.ApproveMeshRequest(context.Background(), "msh_1", "bad_req"),
		runner.ApproveMeshRequest(context.Background(), "msh_1", "--flag"),
		runner.DenyMeshRequest(context.Background(), "msh_1", "bad_req", ""),
		runner.DenyMeshRequest(context.Background(), "msh_1", "jrq_1", "--leading-flag"),
		runner.DenyMeshRequest(context.Background(), "msh_1", "jrq_1", "line1\nline2"),
		runner.DenyMeshRequest(context.Background(), "msh_1", "jrq_1", strings.Repeat("x", 201)),
		runner.ApproveMeshCell(context.Background(), "bad", "cell01"),
		runner.ApproveMeshCell(context.Background(), "msh_1", "--flag"),
		runner.DenyMeshCell(context.Background(), "msh_1", "../evil"),
		runner.RevokeMeshCell(context.Background(), "msh_1", "bad space"),
	} {
		if res.OK {
			t.Errorf("action %s should have failed validation, got %+v", res.Action, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run for invalid approval/moderation args, got %#v", calls)
	}

	if r := runner.ListMeshRequests(context.Background(), "msh_1"); !r.OK {
		t.Fatalf("ListMeshRequests failed: %+v", r)
	}
	if r := runner.ApproveMeshRequest(context.Background(), "msh_1", "jrq_abc1"); !r.OK {
		t.Fatalf("ApproveMeshRequest failed: %+v", r)
	}
	if r := runner.DenyMeshRequest(context.Background(), "msh_1", "jrq_abc2", "not recognized"); !r.OK {
		t.Fatalf("DenyMeshRequest failed: %+v", r)
	}
	if r := runner.ApproveMeshCell(context.Background(), "msh_1", "ins_cell99"); !r.OK {
		t.Fatalf("ApproveMeshCell failed: %+v", r)
	}
	if r := runner.DenyMeshCell(context.Background(), "msh_1", "waiting-cell"); !r.OK {
		t.Fatalf("DenyMeshCell failed: %+v", r)
	}
	if r := runner.RevokeMeshCell(context.Background(), "msh_1", "old-cell"); !r.OK {
		t.Fatalf("RevokeMeshCell failed: %+v", r)
	}

	want := [][]string{
		{"mesh", "requests", "msh_1", "--status", "pending", "--json"},
		{"mesh", "approve", "msh_1", "jrq_abc1", "--wait"},
		{"mesh", "approve", "msh_1", "jrq_abc2", "--deny", "--reason", "not recognized", "--wait"},
		{"mesh", "cell", "approve", "msh_1", "ins_cell99", "--wait"},
		{"mesh", "cell", "deny", "msh_1", "waiting-cell", "--yes", "--wait"},
		{"mesh", "cell", "revoke", "msh_1", "old-cell", "--yes", "--wait"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", calls, want)
	}
}

func TestAttachSessionToMeshValidationAndArgv(t *testing.T) {
	var calls [][]string
	var deadlines []time.Duration
	runner := NewActionRunner(Amdx{Bin: "fake"})
	runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
		calls = append(calls, append([]string(nil), args...))
		if dl, ok := ctx.Deadline(); ok {
			deadlines = append(deadlines, time.Until(dl))
		}
		return CommandOutput{Stdout: []byte(`{"cell":"dev-cell","state":"attached","plugin_loaded":true}`)}, nil
	}

	// Rejects non-numeric PIDs, out-of-range PIDs, invalid sessionIDs / freeform text, invalid meshIDs, and invalid cellNames.
	for _, tc := range []struct {
		name, pid, sid, harness, mesh, cell string
	}{
		{"empty pid claude", "", "0f6b2c1e-1111-4222-8333-944455556602", "claude", "msh_abc1", "dev-cell"},
		{"zero pid", "0", "", "claude", "msh_abc1", "dev-cell"},
		{"negative pid", "-42", "", "claude", "msh_abc1", "dev-cell"},
		{"alpha pid", "abc", "", "claude", "msh_abc1", "dev-cell"},
		{"mixed pid", "123abc", "", "claude", "msh_abc1", "dev-cell"},
		{"overflow uint32 pid", "4294967296", "", "claude", "msh_abc1", "dev-cell"},
		{"leading zero pid", "0123", "", "claude", "msh_abc1", "dev-cell"},
		{"whitespace pid", " 123", "", "claude", "msh_abc1", "dev-cell"},
		{"flag as pid", "--target-pid", "", "claude", "msh_abc1", "dev-cell"},
		{"freeform title as sessionID claude", "1234", "Fix login bug in app", "claude", "msh_abc1", "dev-cell"},
		{"flag as sessionID claude", "1234", "--evil", "claude", "msh_abc1", "dev-cell"},
		{"traversal sessionID claude", "1234", "../secret", "claude", "msh_abc1", "dev-cell"},
		{"newline sessionID claude", "1234", "abc\ndef", "claude", "msh_abc1", "dev-cell"},
		{"empty sessionID agy", "", "", "antigravity", "msh_abc1", "dev-cell"},
		{"freeform title as sessionID agy", "", "My Antigravity Chat", "antigravity", "msh_abc1", "dev-cell"},
		{"bad meshID", "1234", "", "claude", "not-a-mesh", "dev-cell"},
		{"meshID with shell", "1234", "", "claude", "msh_1;id", "dev-cell"},
		{"bad cellName flag", "1234", "", "claude", "msh_abc1", "--bad"},
		{"bad cellName traversal", "1234", "", "claude", "msh_abc1", "../bad"},
		{"bad cellName space", "1234", "", "claude", "msh_abc1", "my cell"},
	} {
		res := runner.AttachSessionToMesh(context.Background(), tc.pid, tc.sid, tc.harness, tc.mesh, tc.cell)
		if res.OK {
			t.Errorf("%s: expected validation failure, got %+v", tc.name, res)
		}
		if res.NeedsFallback {
			t.Errorf("%s: validation failure should not set NeedsFallback, got %+v", tc.name, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run for invalid AttachSessionToMesh args, got %#v", calls)
	}

	// Unsupported harness returns NeedsFallback without running CLI.
	if res := runner.AttachSessionToMesh(context.Background(), "1234", "sid-1", "claude-desktop", "msh_abc1", "dev-cell"); res.OK || !res.NeedsFallback {
		t.Fatalf("expected NeedsFallback for unsupported harness, got %+v", res)
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run for unsupported harness, got %#v", calls)
	}

	// Valid Antigravity session (with and without cell name).
	rAgy1 := runner.AttachSessionToMesh(context.Background(), "", "0f6b2c1e-1111-4222-8333-944455556602", "antigravity", "msh_abc1", "agy-cell")
	if !rAgy1.OK || rAgy1.Cell != "agy-cell" {
		t.Fatalf("Antigravity attach failed: %+v", rAgy1)
	}
	rAgy2 := runner.AttachSessionToMesh(context.Background(), "", "conv_123", "agy-attach", "msh_abc1", "")
	if !rAgy2.OK {
		t.Fatalf("Antigravity attach without cellName failed: %+v", rAgy2)
	}

	// Valid Claude Code session (with sessionID, without sessionID, and max uint32 PID).
	rCC1 := runner.AttachSessionToMesh(context.Background(), "12345", "550e8400-e29b-41d4-a716-446655440000", "claude", "msh_abc1", "cc-cell")
	if !rCC1.OK || rCC1.Cell != "cc-cell" {
		t.Fatalf("Claude Code attach failed: %+v", rCC1)
	}
	rCC2 := runner.AttachSessionToMesh(context.Background(), "4294967295", "", "", "msh_abc1", "")
	if !rCC2.OK || rCC2.Cell != "dev-cell" {
		t.Fatalf("Claude Code max PID attach failed: %+v", rCC2)
	}

	want := [][]string{
		{"cell", "attach", "--harness", "agy-attach", "--conversation", "0f6b2c1e-1111-4222-8333-944455556602", "--mesh", "msh_abc1", "--as", "agy-cell", "--json"},
		{"cell", "attach", "--harness", "agy-attach", "--conversation", "conv_123", "--mesh", "msh_abc1", "--json"},
		{"cell", "attach", "--mesh", "msh_abc1", "--as", "cc-cell", "--target-pid", "12345", "--target-session", "550e8400-e29b-41d4-a716-446655440000", "--json"},
		{"cell", "attach", "--mesh", "msh_abc1", "--target-pid", "4294967295", "--json"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("AttachSessionToMesh argv mismatch:\n got: %#v\nwant: %#v", calls, want)
	}

	// Verify 120s timeout is NOT clamped to DefaultActionTimeout (30s).
	for i, d := range deadlines {
		if d < 100*time.Second {
			t.Errorf("call %d timeout was clamped to %v (expected ~120s)", i, d)
		}
	}
}

func TestAttachSessionToMeshSecretScrubbing(t *testing.T) {
	runner := NewActionRunner(Amdx{Bin: "fake"})
	runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{
			Stdout: []byte(`{"cell":"sec-cell","claim_url":"https://a4sx.crossvault.de/claim/tok_secret_99#clm_frag_77","approve_url":"https://a4sx.crossvault.de/approve/app_secret_88","poll_secret":"ps_super_secret","token":"ge_sess_secret_123","note":"Authorization: Bearer secret_bearer_token_999"}`),
			Stderr: []byte("code: ONE-TIME-SECRET-99 https://a4sx.crossvault.de/join/join_secret_55#frag_leak\n"),
		}, nil
	}

	res := runner.AttachSessionToMesh(context.Background(), "4321", "sess-1", "claude", "msh_sec1", "sec-cell")
	if !res.OK {
		t.Fatalf("AttachSessionToMesh failed: %+v", res)
	}
	raw, _ := json.Marshal(res)
	s := string(raw)
	for _, secret := range []string{
		"tok_secret_99",
		"clm_frag_77",
		"app_secret_88",
		"ps_super_secret",
		"ge_sess_secret_123",
		"secret_bearer_token_999",
		"ONE-TIME-SECRET-99",
		"join_secret_55",
		"frag_leak",
	} {
		if strings.Contains(s, secret) {
			t.Errorf("secret %q leaked into AttachSessionToMesh result: %s", secret, s)
		}
	}
}

func TestAttachSessionToMeshPluginLoadedAndInboundHostState(t *testing.T) {
	cases := []struct {
		name            string
		stdout          string
		wantPluginNil   bool
		wantPluginVal   bool
		wantInbound     string
		wantSummarySub  []string
		forbidSummaryOf string
	}{
		{
			name:           "plugin_loaded false",
			stdout:         `{"cell":"cc1","state":"attached","plugin_loaded":false}`,
			wantPluginVal:  false,
			wantSummarySub: []string{"can't receive messages yet", "Restart that session"},
		},
		{
			name:            "held_by_host",
			stdout:          `{"cell":"cc2","state":"attached","plugin_loaded":true,"inbound_host_state":"held_by_host"}`,
			wantPluginVal:   true,
			wantInbound:     "held_by_host",
			wantSummarySub:  []string{"hold back incoming messages"},
			forbidSummaryOf: "live",
		},
		{
			name:            "refused_by_host",
			stdout:          `{"cell":"cc3","state":"attached","plugin_loaded":true,"inbound_host_state":"refused_by_host"}`,
			wantPluginVal:   true,
			wantInbound:     "refused_by_host",
			wantSummarySub:  []string{"refuse incoming messages"},
			forbidSummaryOf: "live",
		},
		{
			name:           "plugin_loaded false and held_by_host",
			stdout:         `{"cell":"cc4","state":"attached","plugin_loaded":false,"inbound_host_state":"held_by_host"}`,
			wantPluginVal:  false,
			wantInbound:    "held_by_host",
			wantSummarySub: []string{"can't receive messages yet", "Restart that session"},
		},
		{
			name:          "omitted plugin_loaded",
			stdout:        `{"cell":"agy1","state":"attached"}`,
			wantPluginNil: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := NewActionRunner(Amdx{Bin: "fake"})
			runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(tc.stdout)}, nil
			}
			res := runner.AttachSessionToMesh(context.Background(), "999", "sid-1", "claude", "msh_abc1", "")
			if !res.OK {
				t.Fatalf("expected OK, got %+v", res)
			}
			if tc.wantPluginNil {
				if res.PluginLoaded != nil {
					t.Errorf("expected nil PluginLoaded, got %v", *res.PluginLoaded)
				}
			} else {
				if res.PluginLoaded == nil || *res.PluginLoaded != tc.wantPluginVal {
					t.Errorf("PluginLoaded mismatch: got %v, want %v", res.PluginLoaded, tc.wantPluginVal)
				}
			}
			if res.InboundHostState != tc.wantInbound {
				t.Errorf("InboundHostState = %q, want %q", res.InboundHostState, tc.wantInbound)
			}
			for _, sub := range tc.wantSummarySub {
				if !strings.Contains(strings.ToLower(res.Summary), strings.ToLower(sub)) {
					t.Errorf("summary %q missing %q", res.Summary, sub)
				}
			}
			if tc.forbidSummaryOf != "" && strings.Contains(strings.ToLower(res.Summary), tc.forbidSummaryOf) {
				t.Errorf("summary %q must not contain %q", res.Summary, tc.forbidSummaryOf)
			}
		})
	}
}

func TestAttachSessionToMeshOlderCLIFallbackDetection(t *testing.T) {
	for _, tc := range []struct {
		name         string
		stderr       string
		wantFallback bool
	}{
		{"python argparse", "usage: a4sx cell attach ...\na4sx: error: unrecognized arguments: --target-pid 1234\n", true},
		{"go pflag", "Error: unknown flag: --target-pid\n", true},
		{"go stdlib flag", "flag provided but not defined: -target-pid\n", true},
		{"target-session unknown", "a4sx: error: unrecognized arguments: --target-session abc\n", true},
		{"normal refusal", "PID 1234 is not a live Claude Code session running as your user. Nothing was changed.\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := NewActionRunner(Amdx{Bin: "fake"})
			runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stderr: []byte(tc.stderr), ExitCode: 2}, errors.New("exit status 2")
			}
			res := runner.AttachSessionToMesh(context.Background(), "1234", "sid-1", "claude", "msh_abc1", "c1")
			if res.OK {
				t.Fatalf("expected failure, got %+v", res)
			}
			if res.NeedsFallback != tc.wantFallback {
				t.Errorf("NeedsFallback = %v, want %v (res=%+v)", res.NeedsFallback, tc.wantFallback, res)
			}
			if tc.wantFallback && res.Status != ActionStatusUnavailable {
				t.Errorf("expected status %q on fallback, got %q", ActionStatusUnavailable, res.Status)
			}
		})
	}
}

func TestAttachSessionToMeshAndFinishJSONActionFailedJSONSayError(t *testing.T) {
	const failedSayJSON = `{"v":1,"state":"failed","say":["PID 44788 is not a live Claude Code session"]}`
	const wantMsg = "PID 44788 is not a live Claude Code session"

	t.Run("AttachSessionToMesh_extracts_say_error", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{Stdout: []byte(failedSayJSON), ExitCode: 1}, errors.New("exit status 1")
		}
		res := runner.AttachSessionToMesh(context.Background(), "44788", "sid-1", "claude", "msh_abc1", "c1")
		if res.OK || res.Status != ActionStatusError {
			t.Fatalf("expected error result, got %+v", res)
		}
		if res.Error != wantMsg {
			t.Fatalf("AttachSessionToMesh res.Error = %q, want %q", res.Error, wantMsg)
		}
	})

	t.Run("finishJSONAction_extracts_say_error", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		out := CommandOutput{Stdout: []byte(failedSayJSON), ExitCode: 1}
		res := runner.finishJSONAction(
			context.Background(),
			ActionResult{Action: "test-json"},
			out,
			errors.New("exit status 1"),
			time.Now(),
			"ok",
			"timeout",
			"failed",
		)
		if res.OK || res.Status != ActionStatusError {
			t.Fatalf("expected error result, got %+v", res)
		}
		if res.Error != wantMsg {
			t.Fatalf("finishJSONAction res.Error = %q, want %q", res.Error, wantMsg)
		}
	})

	t.Run("never_falls_back_to_opening_brace", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{Stdout: []byte(`{"v":1,"state":"failed"}`), ExitCode: 1}, errors.New("exit status 1")
		}
		res1 := runner.AttachSessionToMesh(context.Background(), "44788", "sid-1", "claude", "msh_abc1", "c1")
		res2 := runner.finishJSONAction(
			context.Background(),
			ActionResult{Action: "test-json"},
			CommandOutput{Stdout: []byte(`{"v":1,"state":"failed"}`), ExitCode: 1},
			errors.New("exit status 1"),
			time.Now(),
			"ok",
			"timeout",
			"failed",
		)
		for _, res := range []ActionResult{res1, res2} {
			if res.OK || res.Status != ActionStatusError {
				t.Fatalf("%s expected error result, got %+v", res.Action, res)
			}
			if res.Error == "{" || res.Error == "[" || res.Error == "" {
				t.Fatalf("%s res.Error must not be bare JSON brace or empty, got %q", res.Action, res.Error)
			}
		}
	})
}

func TestCreateCellAndAttachSessionTimeoutAndCancelMessages(t *testing.T) {
	t.Run("CreateCell_timeout_never_overwritten_by_stderr_and_gives_account_mismatch_guidance", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		runner.DefaultTimeout = 20 * time.Millisecond
		runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
			<-ctx.Done()
			// Simulate exec.CommandContext returning signal: killed with stderr output when runCtx expires.
			return CommandOutput{
				Stderr:   []byte("creating the cell: This needs you in your browser, signed in within the last 12 hours...\n"),
				ExitCode: -1,
			}, errors.New("signal: killed")
		}

		res := runner.CreateCell(context.Background(), "msh_abc1", "dev-cell")
		if res.OK || res.Status != ActionStatusTimeout {
			t.Fatalf("expected timeout status, got %+v", res)
		}
		if strings.Contains(res.Error, "creating the cell:") {
			t.Fatalf("timeout res.Error must not be overwritten by raw stderr line, got %q", res.Error)
		}
		if !strings.HasPrefix(res.Error, TextMayHaveGoneThroughAnyway+" ") || !strings.Contains(res.Error, "different a4sx account") ||
			!strings.Contains(res.Error, "Browser confirmation timed out") {
			t.Fatalf("expected actionable account-mismatch timeout message, got %q", res.Error)
		}
	})

	t.Run("AttachSessionToMesh_timeout_never_overwritten_by_stderr_and_gives_account_mismatch_guidance", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		runner.DefaultTimeout = 20 * time.Millisecond
		runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
			<-ctx.Done()
			return CommandOutput{
				Stderr:   []byte("attaching cell: This needs you in your browser, signed in within the last 12 hours...\n"),
				ExitCode: -1,
			}, errors.New("signal: killed")
		}

		res := runner.AttachSessionToMesh(context.Background(), "1234", "sid-1", "claude", "msh_abc1", "dev-cell")
		if res.OK || res.Status != ActionStatusTimeout {
			t.Fatalf("expected timeout status, got %+v", res)
		}
		if strings.Contains(res.Error, "attaching cell:") {
			t.Fatalf("timeout res.Error must not be overwritten by raw stderr line, got %q", res.Error)
		}
		if !strings.HasPrefix(res.Error, TextMayHaveGoneThroughAnyway+" ") || !strings.Contains(res.Error, "different a4sx account") ||
			!strings.Contains(res.Error, "Browser confirmation timed out") {
			t.Fatalf("expected actionable account-mismatch timeout message, got %q", res.Error)
		}
	})

	t.Run("CreateCell_and_AttachSessionToMesh_canceled_return_clean_summary_and_empty_error", func(t *testing.T) {
		runner := NewActionRunner(Amdx{Bin: "fake"})
		runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
			<-ctx.Done()
			return CommandOutput{
				Stderr:   []byte("signal: killed\n"),
				ExitCode: -1,
			}, errors.New("signal: killed")
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r1 := runner.CreateCell(ctx, "msh_abc1", "dev-cell")
		if r1.OK || r1.Status != ActionStatusCancelled || r1.Summary != "Canceled" || r1.Error != "" {
			t.Fatalf("CreateCell canceled result mismatch: %+v", r1)
		}

		r2 := runner.AttachSessionToMesh(ctx, "1234", "sid-1", "claude", "msh_abc1", "dev-cell")
		if r2.OK || r2.Status != ActionStatusCancelled || r2.Summary != "Canceled" || r2.Error != "" {
			t.Fatalf("AttachSessionToMesh canceled result mismatch: %+v", r2)
		}
	})
}

func TestAttachSessionToMeshApproveInBrowser(t *testing.T) {
	t.Run("valid_approve_in_browser_opens_url_and_preserves_data_while_scrubbing_output", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			baseURL string
			url     string
			code    string
		}{
			{"apex_host_default", "", "https://session-exchange.com/meshes/claim#clm_secret_claim_12345", "K7M2-P9Q4"},
			{"configured_subdomain_host", "https://app.session-exchange.com", "https://app.session-exchange.com/meshes/claim#clm_sub_98765", "1234-ABCD"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var opened []string
				runner := NewActionRunner(Amdx{Bin: "fake"})
				runner.ApproveBaseURL = tc.baseURL
				runner.OpenURLFn = func(u string) error {
					opened = append(opened, u)
					return nil
				}
				runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
					return CommandOutput{
						Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"` + tc.url + `","user_code":"` + tc.code + `","expires_in":599,"poll_secret":"ps_must_redact_999","say":["Open ` + tc.url + `","code: ` + tc.code + `"]}`),
					}, nil
				}

				res := runner.AttachSessionToMesh(context.Background(), "44788", "sid-1", "claude", "msh_abc1", "dev-cell")
				if !res.OK || res.Status != ActionStatusApproveInBrowser {
					t.Fatalf("expected ok approve_in_browser result, got %+v", res)
				}
				if res.Summary != "Approve in your browser to finish attaching" {
					t.Fatalf("Summary = %q, want %q", res.Summary, "Approve in your browser to finish attaching")
				}
				if gotURL, _ := res.Data["verification_url"].(string); gotURL != tc.url {
					t.Fatalf("res.Data[verification_url] = %q, want %q", gotURL, tc.url)
				}
				if gotCode, _ := res.Data["user_code"].(string); gotCode != tc.code {
					t.Fatalf("res.Data[user_code] = %q, want %q", gotCode, tc.code)
				}
				if !reflect.DeepEqual(opened, []string{tc.url}) {
					t.Fatalf("opened URLs = %#v, want [%q]", opened, tc.url)
				}
				// Output and other fields must stay scrubbed (claim fragment & poll_secret never leak into res.Output).
				frag := tc.url[strings.IndexByte(tc.url, '#')+1:]
				if strings.Contains(res.Output, frag) {
					t.Errorf("claim fragment %q leaked into res.Output:\n%s", frag, res.Output)
				}
				if strings.Contains(res.Output, "ps_must_redact_999") {
					t.Errorf("poll_secret leaked into res.Output:\n%s", res.Output)
				}
				if gotSecret, _ := res.Data["poll_secret"].(string); strings.Contains(gotSecret, "ps_must_redact_999") {
					t.Errorf("poll_secret leaked into res.Data: %q", gotSecret)
				}
			})
		}
	})

	t.Run("untrusted_verification_url_refused_fail_closed_and_never_opened", func(t *testing.T) {
		badURLs := []string{
			"",
			"https://app.session-exchange.com/meshes/claim#clm_unconfigured_sub",
			"https://evil.session-exchange.com/meshes/claim#clm_unconfigured_sub",
			"https://evil.example/meshes/claim#clm_123",
			"https://evil-session-exchange.com/meshes/claim#clm_123",
			"https://session-exchange.com.evil.example/meshes/claim#clm_123",
			"http://session-exchange.com/meshes/claim#clm_123",
			"https://session-exchange.com/other/path#clm_123",
			"https://session-exchange.com/meshes/claim/extra#clm_123",
			"https://session-exchange.com/meshes/claim/../evil#clm_123",
			"https://session-exchange.com/meshes/claim%2f..%2fevil#clm_123",
			"https://user:pass@session-exchange.com/meshes/claim#clm_123",
			"https://session-exchange.com:8443/meshes/claim#clm_123",
			"https://session-exchange.com/meshes/claim?next=https://evil.example#clm_123",
			"javascript:alert(1)",
		}
		for _, badURL := range badURLs {
			var opened []string
			runner := NewActionRunner(Amdx{Bin: "fake"})
			runner.OpenURLFn = func(u string) error {
				opened = append(opened, u)
				return nil
			}
			payload, _ := json.Marshal(map[string]any{
				"v":                1,
				"state":            "approve_in_browser",
				"verification_url": badURL,
				"user_code":        "K7M2-P9Q4",
				"expires_in":       599,
			})
			runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: payload}, nil
			}

			res := runner.AttachSessionToMesh(context.Background(), "44788", "sid-1", "claude", "msh_abc1", "dev-cell")
			if res.OK || res.Status != ActionStatusError {
				t.Errorf("bad URL %q: expected fail-closed error, got %+v", badURL, res)
			}
			if len(opened) != 0 {
				t.Errorf("bad URL %q: OpenURL must never be called, opened=%#v", badURL, opened)
			}
			if _, hasURL := res.Data["verification_url"]; hasURL {
				t.Errorf("bad URL %q: untrusted verification_url must not remain in res.Data: %+v", badURL, res.Data)
			}
		}
	})

	t.Run("invalid_user_code_refused_fail_closed_and_never_opened", func(t *testing.T) {
		for _, badCode := range []string{"", "bad", "abcd-efgh", "ABCD-EFGH-1234", "<script>"} {
			var opened []string
			runner := NewActionRunner(Amdx{Bin: "fake"})
			runner.OpenURLFn = func(u string) error {
				opened = append(opened, u)
				return nil
			}
			payload, _ := json.Marshal(map[string]any{
				"v":                1,
				"state":            "approve_in_browser",
				"verification_url": "https://session-exchange.com/meshes/claim#clm_12345",
				"user_code":        badCode,
				"expires_in":       599,
			})
			runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: payload}, nil
			}

			res := runner.AttachSessionToMesh(context.Background(), "44788", "sid-1", "claude", "msh_abc1", "dev-cell")
			if res.OK || res.Status != ActionStatusError {
				t.Errorf("bad code %q: expected fail-closed error, got %+v", badCode, res)
			}
			if len(opened) != 0 {
				t.Errorf("bad code %q: OpenURL must never be called, opened=%#v", badCode, opened)
			}
		}
	})
}

// Only the setting that was changed reaches a4sx, and a4sx itself refuses "@me" in a traffic rule.
func TestOneSettingIsSentAndA4sxRefusesMe(t *testing.T) {
	const refusal = "a4sx: no cell named '' in this mesh that you can see, so nothing was done."
	var got []string
	r := &ActionRunner{RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
		got = args
		if args[1] == "settings" {
			return CommandOutput{}, nil
		}
		return CommandOutput{ExitCode: 1, Stderr: []byte(refusal + "\n")}, errors.New("exit status 1")
	}}
	ctx := context.Background()
	if res := r.SetMeshSettings(ctx, "msh_1", "2h", ""); !res.OK || !reflect.DeepEqual(got, []string{"mesh", "settings", "msh_1", "--delivery-ttl", "2h", "--wait"}) {
		t.Errorf("sent %q, %+v", got, res)
	}
	got = nil
	if res := r.SetMeshSettings(ctx, "msh_1", "", ""); res.OK || got != nil {
		t.Errorf("nothing changed, but sent %q", got)
	}
	for _, res := range []ActionResult{r.SetMeshTrafficRule(ctx, "msh_1", "@me", "c1", "both"), r.ExplainMeshTraffic(ctx, "msh_1", "c1", "@me")} {
		if res.OK || res.Error != refusal {
			t.Errorf("@me: a person reads %q, want a4sx's own words", res.Error)
		}
	}
	got = nil
	if res := r.SetMeshTrafficRule(ctx, "msh_1", "@-x", "c1", "both"); res.OK || got != nil {
		t.Errorf("@-x reached a4sx: %q", got)
	}
}

func TestAttachSessionToMesh_CLIVersionGatesAndPullHarnessFallback(t *testing.T) {
	t.Run("cliVersionBelow_matrix", func(t *testing.T) {
		for _, tc := range []struct {
			detected string
			minVer   string
			want     bool
		}{
			{"1.0.3", "1.0.6", true},
			{"1.0.3 impl:go", "1.0.5", true},
			{"a4sx 1.0.3", "1.0.5", true},
			{"1.0.5", "1.0.6", true},
			{"1.0.5 impl:go", "1.0.6", true},
			{"a4sx 1.0.5 (server 1.0.6)", "1.0.6", true},
			{"1.0.5", "1.0.5", false},
			{"1.0.6", "1.0.6", false},
			{"1.0.6 impl:go", "1.0.6", false},
			{"1.0.10", "1.0.6", false},
			{"2.0.0", "1.0.6", false},
			{"dev", "1.0.6", false},
			{"dev impl:go", "1.0.5", false},
			{"0.0.0-go impl:go", "1.0.6", false},
			{"0.0.0", "1.0.5", false},
			{"", "1.0.6", false},
		} {
			if got := cliVersionBelow(tc.detected, tc.minVer); got != tc.want {
				t.Errorf("cliVersionBelow(%q, %q) = %v, want %v", tc.detected, tc.minVer, got, tc.want)
			}
		}
	})

	t.Run("pull_harness_103_error_fallback_without_version_probe", func(t *testing.T) {
		for _, h := range []string{"opencode", "codex", "grok", "grok-build", "cursor"} {
			t.Run(h, func(t *testing.T) {
				r := NewActionRunner(Amdx{Bin: "fake"})
				r.RunCmd = func(context.Context, []string) (CommandOutput, error) {
					return CommandOutput{
						Stdout:   []byte(`{"v": 1, "state": "failed", "say": ["not attached: --harness takes claude-attach or agy-attach. Nothing was changed."]}`),
						ExitCode: 1,
					}, errors.New("exit status 1")
				}
				res := r.AttachSessionToMesh(context.Background(), "", "", h, "msh_abc1", "pull-cell")
				if res.OK {
					t.Fatalf("expected failure for %s on CLI 1.0.3 error, got %+v", h, res)
				}
				if !res.NeedsFallback || res.Status != ActionStatusUnavailable {
					t.Errorf("expected NeedsFallback+unavailable for %s, got %+v", h, res)
				}
				if res.Summary != TextA4sxTooOldToAttach {
					t.Errorf("Summary = %q, want %q", res.Summary, TextA4sxTooOldToAttach)
				}
				if res.Error != "" {
					t.Errorf("expected empty raw Error on graceful fallback, got %q", res.Error)
				}
				if got, _ := res.Data["reason_code"].(string); got != AddChatReasonCLITooOld {
					t.Errorf("Data[reason_code] = %q, want %q", got, AddChatReasonCLITooOld)
				}
				if got, _ := res.Data["min_cli_version"].(string); got != MinCLIVersionPullAttach {
					t.Errorf("Data[min_cli_version] = %q, want %q", got, MinCLIVersionPullAttach)
				}
			})
		}
	})

	t.Run("preflight_version_gates_on_AttachSessionToMesh", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			cliVer      string
			harness     string
			pid         string
			sid         string
			wantBlocked bool
			wantMinVer  string
		}{
			{"1.0.3_agy_blocked", "1.0.3", "antigravity", "", "0f6b2c1e-1111-4222-8333-944455556602", true, "1.0.6"},
			{"1.0.3_cursor_blocked", "1.0.3", "cursor", "", "", true, "1.0.6"},
			{"1.0.3_claude_allowed", "1.0.3", "claude", "4242", "sid-1", false, ""},
			{"1.0.5_agy_blocked", "1.0.5", "agy-attach", "", "conv_123", true, "1.0.6"},
			{"1.0.5_codex_blocked", "1.0.5", "codex", "", "", true, "1.0.6"},
			{"1.0.6_codex_allowed", "1.0.6", "codex", "", "", false, ""},
			{"1.0.6_agy_allowed", "1.0.6", "antigravity", "", "conv_123", false, ""},
			{"dev_agy_allowed", "dev", "antigravity", "", "conv_123", false, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				r := NewActionRunner(Amdx{Bin: "fake"})
				r.CLIVersionFn = func(context.Context) string { return tc.cliVer }
				r.RunCmd = func(context.Context, []string) (CommandOutput, error) {
					called = true
					return CommandOutput{Stdout: []byte(`{"ok":true,"cell":"c1"}`)}, nil
				}
				res := r.AttachSessionToMesh(context.Background(), tc.pid, tc.sid, tc.harness, "msh_abc1", "c1")
				if tc.wantBlocked {
					if res.OK || called || !res.NeedsFallback || res.Status != ActionStatusUnavailable {
						t.Fatalf("expected preflight block without RunCmd, called=%v res=%+v", called, res)
					}
					if got, _ := res.Data["min_cli_version"].(string); got != tc.wantMinVer {
						t.Errorf("Data[min_cli_version] = %q, want %q", got, tc.wantMinVer)
					}
				} else {
					if !res.OK || !called {
						t.Fatalf("expected allowed attach, called=%v res=%+v", called, res)
					}
				}
			})
		}
	})

	t.Run("missing_native_cli_blocks_python_106_for_agy_and_pull", func(t *testing.T) {
		installedDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(installedDir, installManifestFileName), []byte(`{"v":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		neverInstalledDir := t.TempDir()
		for _, tc := range []struct {
			name        string
			harness     string
			sid         string
			cli         Amdx
			useMock     bool
			installDir  string
			wantSummary string
		}{
			{"agy_python_106_installed_gone", "antigravity", "0f6b2c1e-1111-4222-8333-944455556602", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, installedDir, TextAttachNeedsNativeCLI},
			{"agy_python_106_never_installed", "antigravity", "0f6b2c1e-1111-4222-8333-944455556602", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, neverInstalledDir, TextAttachNeedsNativeInstall},
			{"codex_python_106", "codex", "", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, installedDir, TextAttachNeedsNativeCLI},
			{"opencode_python_106", "opencode", "", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, neverInstalledDir, TextAttachNeedsNativeInstall},
			{"cursor_python_106", "cursor", "", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, installedDir, TextAttachNeedsNativeCLI},
			{"grok_python_106", "grok-build", "", Amdx{Script: `C:\fake\amdx.py`, Python: "python"}, true, installedDir, TextAttachNeedsNativeCLI},
			{"agy_no_cli_at_all_never_installed", "antigravity", "0f6b2c1e-1111-4222-8333-944455556602", Amdx{}, false, neverInstalledDir, TextAttachNeedsNativeInstall},
			{"codex_no_cli_at_all_installed_gone", "codex", "", Amdx{}, false, installedDir, TextAttachNeedsNativeCLI},
		} {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				r := NewActionRunner(tc.cli)
				r.InstallDir = tc.installDir
				r.CLIVersionFn = func(context.Context) string { return "1.0.6" }
				if tc.useMock {
					r.RunCmd = func(context.Context, []string) (CommandOutput, error) {
						called = true
						return CommandOutput{Stdout: []byte(`{"ok":true}`)}, nil
					}
				}
				res := r.AttachSessionToMesh(context.Background(), "", tc.sid, tc.harness, "msh_abc1", "c1")
				if res.OK || called || !res.NeedsFallback || res.Status != ActionStatusUnavailable {
					t.Fatalf("expected non-native refusal without running CLI, called=%v res=%+v", called, res)
				}
				if res.Summary != tc.wantSummary {
					t.Fatalf("Summary = %q, want %q", res.Summary, tc.wantSummary)
				}
			})
		}
	})
}
