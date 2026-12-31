package status

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestW1bCellsLifecycleAndPermissionsParity(t *testing.T) {
	var calls [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls = append(calls, append([]string(nil), args...))
			switch {
			case len(args) >= 3 && args[0] == "mesh" && args[1] == "cell" && args[2] == "create":
				return CommandOutput{Stdout: []byte("created\ncode: a4sx_mcc_super_secret_code_123456\n")}, nil
			case len(args) >= 2 && args[0] == "cell" && args[1] == "detach":
				return CommandOutput{Stdout: []byte(`{"ok":true,"detached":true,"cell":"w1"}`)}, nil
			case len(args) >= 2 && args[0] == "mesh" && args[1] == "peers":
				return CommandOutput{Stdout: []byte(`{"v":1,"mesh_id":"msh_1","peers":[{"instance_id":"ins_2","name":"alice-box","own":false,"presence":"online","access":"allowed"}]}`)}, nil
			case len(args) >= 2 && args[0] == "mesh" && args[1] == "permit":
				return CommandOutput{Stdout: []byte(`{"ok":true}`)}, nil
			case len(args) >= 3 && args[0] == "mesh" && args[1] == "policy" && args[3] == "--explain":
				return CommandOutput{Stdout: []byte(`{"allowed":false,"decision":"denied"}`)}, nil
			default:
				return CommandOutput{Stdout: []byte("ok\n")}, nil
			}
		},
	}

	// Validation rejections must never invoke CLI.
	for _, res := range []ActionResult{
		runner.CreateCellWithTTL(context.Background(), "msh_1", "worker-1", 4),
		runner.CreateCellWithTTL(context.Background(), "msh_1", "worker-1", 61),
		runner.CreateCellWithTTL(context.Background(), "msh_1", "worker-1", -1),
		runner.StopCellInMesh(context.Background(), "--bad", ""),
		runner.StopCellInMesh(context.Background(), "worker-1", "bad_mesh"),
		runner.DetachCell(context.Background(), "../bad", ""),
		runner.DetachCell(context.Background(), "worker-1", "bad_mesh"),
		runner.ListMeshPeers(context.Background(), "bad_mesh", ""),
		runner.ListMeshPeers(context.Background(), "msh_1", "--flag"),
		runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "block", true),
		runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "none", true),
		runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "default", true),
		runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "unblock", true),
		runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "remove", true),
		runner.ExplainMeshTrafficWithCap(context.Background(), "msh_1", "cell:a", "cell:b", "invalid"),
	} {
		if res.OK {
			t.Errorf("expected validation error for action %s, got %+v", res.Action, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("CLI must not run on invalid W1b inputs, got %#v", calls)
	}

	// CreateCellWithTTL passes --ttl and scrubs pairing secrets.
	rCreate := runner.CreateCellWithTTL(context.Background(), "msh_1", "worker-1", 30)
	if !rCreate.OK {
		t.Fatalf("CreateCellWithTTL failed: %+v", rCreate)
	}
	if strings.Contains(rCreate.Output, "a4sx_mcc_super_secret_code_123456") {
		t.Fatalf("CreateCellWithTTL leaked secret: %q", rCreate.Output)
	}

	// ForgetCell and StopCellInMesh and DetachCell accept "standalone" as meshID.
	if r := runner.ForgetCell(context.Background(), "local-one", "standalone"); !r.OK {
		t.Fatalf("ForgetCell(standalone) failed: %+v", r)
	}
	if r := runner.StopCellInMesh(context.Background(), "local-one", "standalone"); !r.OK {
		t.Fatalf("StopCellInMesh(standalone) failed: %+v", r)
	}
	if r := runner.StopCellInMesh(context.Background(), "local-two", "msh_1"); !r.OK {
		t.Fatalf("StopCellInMesh(msh_1) failed: %+v", r)
	}
	if r := runner.DetachCell(context.Background(), "w1", "msh_1"); !r.OK {
		t.Fatalf("DetachCell(msh_1) failed: %+v", r)
	}
	if r := runner.DetachCell(context.Background(), "w2", "standalone"); !r.OK {
		t.Fatalf("DetachCell(standalone) failed: %+v", r)
	}

	// ListMeshPeers with and without --cell.
	if r := runner.ListMeshPeers(context.Background(), "msh_1", "worker-1"); !r.OK {
		t.Fatalf("ListMeshPeers failed: %+v", r)
	}
	if r := runner.ListMeshPeers(context.Background(), "msh_1", ""); !r.OK {
		t.Fatalf("ListMeshPeers (no cell) failed: %+v", r)
	}

	// SetMeshTrafficRuleNoReplies supports both + noReplies -> --both --no-replies --wait --json,
	// and one_way + noReplies -> --one-way --no-replies --wait --json (PR #4463, CLI >= 1.0.7).
	runner.CLIVersionFn = func(context.Context) string { return MinCLIVersionOneWayNoReplies }
	if r := runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "one_way", true); !r.OK {
		t.Fatalf("SetMeshTrafficRuleNoReplies(one_way, true) failed: %+v", r)
	}
	runner.CLIVersionFn = nil
	if r := runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "both", true); !r.OK {
		t.Fatalf("SetMeshTrafficRuleNoReplies(both, true) failed: %+v", r)
	}
	// Rejects non-grant modes with noReplies.
	if r := runner.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", "none", true); r.OK || !strings.Contains(r.Error, "Both ways or One way") {
		t.Fatalf("SetMeshTrafficRuleNoReplies(none, true) = %+v, want error", r)
	}

	// ExplainMeshTrafficWithCap passes --cap message|reply.
	if r := runner.ExplainMeshTrafficWithCap(context.Background(), "msh_1", "cell:a", "cell:b", "reply"); !r.OK {
		t.Fatalf("ExplainMeshTrafficWithCap failed: %+v", r)
	}

	want := [][]string{
		{"mesh", "cell", "create", "msh_1", "worker-1", "--ttl", "30"},
		{"mesh", "cell", "forget", "local-one", "--mesh", "standalone"},
		{"mesh", "cell", "stop", "local-one", "--mesh", "standalone"},
		{"mesh", "cell", "stop", "local-two", "--mesh", "msh_1"},
		{"cell", "detach", "--as", "w1", "--mesh", "msh_1", "--json"},
		{"cell", "detach", "--as", "w2", "--mesh", "standalone", "--json"},
		{"mesh", "peers", "msh_1", "--cell", "worker-1", "--json"},
		{"mesh", "peers", "msh_1", "--json"},
		{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--one-way", "--no-replies", "--wait", "--json"},
		{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--both", "--no-replies", "--wait", "--json"},
		{"mesh", "policy", "msh_1", "--explain", "cell:a", "cell:b", "--cap", "reply", "--json"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("W1b argv mismatch:\n got: %#v\nwant: %#v", calls, want)
	}
}

func TestOneWayNoRepliesCLIVersionGate(t *testing.T) {
	const wantMsg = `This a4sx is too old for "Message only" with One way. Update a4sx first. Nothing was changed.`

	for _, tc := range []struct {
		name        string
		cliVer      string
		mode        string
		noReplies   bool
		wantBlocked bool
		wantArgs    []string
	}{
		{"one_way_nr_1_0_5_refused", "1.0.5", "one_way", true, true, nil},
		{"one_way_nr_1_0_6_refused", "1.0.6", "one_way", true, true, nil},
		{"one_way_nr_1_0_6_impl_go_refused", "1.0.6 impl:go", "one_way", true, true, nil},
		{"one_way_nr_1_0_6_cand_refused", "1.0.6-candidate.9", "one_way", true, true, nil},
		{"one_way_nr_empty_refused", "", "one_way", true, true, nil},
		{"one_way_nr_whitespace_refused", "   \n", "one_way", true, true, nil},
		{"one_way_nr_unparseable_refused", "error: exit status 1", "one_way", true, true, nil},
		{"one_way_nr_dev_refused", "dev", "one_way", true, true, nil},
		{"one_way_nr_0_0_0_refused", "0.0.0-go", "one_way", true, true, nil},
		{"one_way_nr_1_0_7_refused", "1.0.7", "one_way", true, true, nil},
		{"one_way_nr_1_0_7_cand1_refused", "1.0.7-candidate.1", "one_way", true, true, nil},
		{"one_way_nr_1_0_7_rc2_refused", "1.0.7-rc.2", "one_way", true, true, nil},
		{"one_way_nr_1_0_8_cand_refused", "1.0.8-candidate", "one_way", true, true, nil},
		{"one_way_nr_1_0_8_refused", "1.0.8", "one_way", true, true, nil},
		{"one_way_nr_1_1_0_allowed", "1.1.0", "one_way", true, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--one-way", "--no-replies", "--wait", "--json"}},
		{"one_way_nr_1_1_0_cand1_allowed", "1.1.0-candidate.1", "one_way", true, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--one-way", "--no-replies", "--wait", "--json"}},
		{"both_nr_1_0_6_unaffected", "1.0.6", "both", true, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--both", "--no-replies", "--wait", "--json"}},
		{"both_nr_empty_unaffected", "", "both", true, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--both", "--no-replies", "--wait", "--json"}},
		{"one_way_false_1_0_6_unaffected", "1.0.6", "one_way", false, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--one-way", "--wait", "--json"}},
		{"one_way_false_empty_unaffected", "", "one_way", false, false, []string{"mesh", "permit", "msh_1", "cell:a", "cell:b", "--one-way", "--wait", "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls [][]string
			r := NewActionRunner(Amdx{Bin: "fake"})
			r.CLIVersionFn = func(context.Context) string { return tc.cliVer }
			r.RunCmd = func(_ context.Context, args []string) (CommandOutput, error) {
				calls = append(calls, append([]string(nil), args...))
				return CommandOutput{Stdout: []byte(`{"ok":true}`)}, nil
			}
			res := r.SetMeshTrafficRuleNoReplies(context.Background(), "msh_1", "cell:a", "cell:b", tc.mode, tc.noReplies)
			if tc.wantBlocked {
				if res.OK {
					t.Fatalf("expected refusal, got OK result: %+v", res)
				}
				if len(calls) != 0 {
					t.Fatalf("expected 0 commands run, got %#v", calls)
				}
				if res.Status != ActionStatusUnavailable || !res.NeedsFallback {
					t.Fatalf("expected status=%q NeedsFallback=true, got %+v", ActionStatusUnavailable, res)
				}
				if res.Summary != wantMsg {
					t.Fatalf("Summary = %q, want %q", res.Summary, wantMsg)
				}
				if res.Error != "" {
					t.Fatalf("expected empty Error on cliTooOldAttachResult pattern, got %q", res.Error)
				}
				if got, _ := res.Data["reason_code"].(string); got != AddChatReasonCLITooOld {
					t.Fatalf("Data[reason_code] = %q, want %q", got, AddChatReasonCLITooOld)
				}
				if got, _ := res.Data["min_cli_version"].(string); got != MinCLIVersionOneWayNoReplies {
					t.Fatalf("Data[min_cli_version] = %q, want %q", got, MinCLIVersionOneWayNoReplies)
				}
			} else {
				if !res.OK {
					t.Fatalf("expected OK, got %+v", res)
				}
				if len(calls) != 1 || !reflect.DeepEqual(calls[0], tc.wantArgs) {
					t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", calls, [][]string{tc.wantArgs})
				}
			}
		})
	}
}

func TestCellsLifecycleEnabledFlag(t *testing.T) {
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "")
	if !CellsLifecycleEnabled() {
		t.Fatal("expected CellsLifecycleEnabled default true")
	}
	for _, off := range []string{"0", "false", "off", "no"} {
		t.Setenv("A4SX_CELLS_LIFECYCLE_UI", off)
		if CellsLifecycleEnabled() {
			t.Fatalf("expected CellsLifecycleEnabled false for %q", off)
		}
	}
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "1")
	if !CellsLifecycleEnabled() {
		t.Fatal("expected CellsLifecycleEnabled true for 1")
	}
}
