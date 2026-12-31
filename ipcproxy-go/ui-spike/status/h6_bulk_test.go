package status

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestBulkStartEmptyAndOverLimit(t *testing.T) {
	calls := 0
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls++
			return CommandOutput{Stdout: []byte(`{"state":"ok"}`)}, nil
		},
	}

	empty := r.StartCells(context.Background(), nil)
	if empty.OK || empty.Summary != "No cells selected." || empty.Total != 0 {
		t.Fatalf("empty start = %+v", empty)
	}

	tooMany := make([]CellTarget, MaxBulkCellTargets+1)
	for i := range tooMany {
		tooMany[i] = CellTarget{Name: fmt.Sprintf("cell-%d", i), MeshID: "msh_a"}
	}
	over := r.StopCells(context.Background(), tooMany)
	if over.OK || over.Summary != "Select up to 50 cells at a time." || over.Total != 0 {
		t.Fatalf("over-limit stop = %+v", over)
	}
	if calls != 0 {
		t.Fatalf("expected 0 CLI calls, got %d", calls)
	}
}

func TestBulkDedupByCompositeKey(t *testing.T) {
	var seen [][]string
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			cp := append([]string(nil), args...)
			seen = append(seen, cp)
			return CommandOutput{Stdout: []byte("stopped")}, nil
		},
	}

	res := r.StopCells(context.Background(), []CellTarget{
		{Name: "worker-shared", MeshID: "msh_a"},
		{Name: "worker-shared", MeshID: "msh_a"},
		{Name: "worker-shared", MeshID: "msh_b"},
	})
	if !res.OK || res.Total != 2 || res.Succeeded != 2 || res.Failed != 0 {
		t.Fatalf("dedup stop = %+v", res)
	}
	if res.Summary != "Stopped 2 cells." {
		t.Fatalf("summary = %q, want %q", res.Summary, "Stopped 2 cells.")
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 CLI calls, got %d: %v", len(seen), seen)
	}
}

func TestBulkStopDisambiguatesMeshViaStopCellInMesh(t *testing.T) {
	var gotArgs [][]string
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			return CommandOutput{Stdout: []byte("stopped")}, nil
		},
	}

	res := r.StopCells(context.Background(), []CellTarget{
		{Name: "worker-shared", MeshID: "msh_work"},
		{Name: "worker-shared", MeshID: "msh_home"},
	})
	if !res.OK || res.Succeeded != 2 {
		t.Fatalf("stop result = %+v", res)
	}
	want := [][]string{
		{"mesh", "cell", "stop", "worker-shared", "--mesh", "msh_work"},
		{"mesh", "cell", "stop", "worker-shared", "--mesh", "msh_home"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv = %v, want %v", gotArgs, want)
	}
}

func TestBulkPartialFailureContinuesAndReportsHonestSummary(t *testing.T) {
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			if len(args) >= 4 && args[3] == "bad-cli" {
				return CommandOutput{ExitCode: 1, Stderr: []byte("boom")}, errors.New("exit status 1")
			}
			return CommandOutput{Stdout: []byte("stopped")}, nil
		},
	}

	partial := r.StopCells(context.Background(), []CellTarget{
		{Name: "../evil", MeshID: "msh_a"},
		{Name: "bad-cli", MeshID: "msh_a"},
		{Name: "good-1", MeshID: "msh_a"},
		{Name: "good-2", MeshID: "msh_a"},
	})
	if partial.OK || !partial.Partial {
		t.Fatalf("expected OK=false Partial=true, got %+v", partial)
	}
	if partial.Total != 4 || partial.Succeeded != 2 || partial.Failed != 2 {
		t.Fatalf("counts mismatch: %+v", partial)
	}
	if partial.Summary != "Stopped 2 of 4 cells. 2 failed." {
		t.Fatalf("summary = %q", partial.Summary)
	}

	allFail := r.StopCells(context.Background(), []CellTarget{
		{Name: "../evil", MeshID: "msh_a"},
		{Name: "bad-cli", MeshID: "msh_a"},
		{Name: "bad-mesh", MeshID: "not_a_mesh"},
	})
	if allFail.OK || allFail.Partial || allFail.Failed != 3 || allFail.Succeeded != 0 {
		t.Fatalf("allFail = %+v", allFail)
	}
	if allFail.Summary != "Could not stop any of the 3 selected cells." {
		t.Fatalf("allFail summary = %q", allFail.Summary)
	}
}

func TestBulkStartApproveInBrowserStopsMultiTabStorm(t *testing.T) {
	opened := 0
	r := &ActionRunner{
		ApproveBaseURL: "https://session-exchange.com",
		OpenURLFn: func(rawURL string) error {
			opened++
			return nil
		},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			name := args[3]
			switch name {
			case "approve-1":
				return CommandOutput{Stdout: []byte(`{"state":"approve_in_browser","verification_url":"https://session-exchange.com/meshes/claim","user_code":"ABCD-1234"}`)}, nil
			case "approve-2":
				return CommandOutput{Stdout: []byte(`{"state":"approve_in_browser","verification_url":"https://session-exchange.com/meshes/claim","user_code":"WXYZ-5678"}`)}, nil
			default:
				return CommandOutput{Stdout: []byte(`{"state":"ok"}`)}, nil
			}
		},
	}

	res := r.StartCells(context.Background(), []CellTarget{
		{Name: "ready-1", MeshID: "msh_a"},
		{Name: "approve-1", MeshID: "msh_a"},
		{Name: "approve-2", MeshID: "msh_a"},
	})
	if res.OK || !res.Partial || res.Succeeded != 1 || res.NeedsUser != 2 || res.Failed != 0 {
		t.Fatalf("approve batch = %+v", res)
	}
	if opened != 1 {
		t.Fatalf("OpenURLFn called %d times, want 1", opened)
	}
	if res.Summary != "Started 1 of 3 cells. 2 need approval in your browser." {
		t.Fatalf("summary = %q", res.Summary)
	}
	if res.Items[1].Status != BulkItemStatusApprove || res.Items[1].OK || res.Items[1].VerifyURL != "https://session-exchange.com/meshes/claim" || res.Items[1].VerifyCode != "ABCD-1234" {
		t.Fatalf("item[1] = %+v", res.Items[1])
	}
	if res.Items[2].Status != BulkItemStatusApprove || res.Items[2].OK || res.Items[2].VerifyCode != "WXYZ-5678" {
		t.Fatalf("item[2] = %+v", res.Items[2])
	}
}

func TestBulkStartStopAlreadySettledSkippedIdempotently(t *testing.T) {
	calls := 0
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			calls++
			return CommandOutput{Stdout: []byte(`{"state":"ok"}`)}, nil
		},
	}

	st := r.StartCells(context.Background(), []CellTarget{{Name: "run-1", MeshID: "msh_a", AlreadyRunning: boolPtr(true)}})
	if !st.OK || st.Skipped != 1 || st.Succeeded != 0 || st.Items[0].Status != BulkItemStatusSkipped || !st.Items[0].OK {
		t.Fatalf("start settled = %+v", st)
	}
	sp := r.StopCells(context.Background(), []CellTarget{{Name: "stop-1", MeshID: "msh_a", AlreadyRunning: boolPtr(false)}})
	if !sp.OK || sp.Skipped != 1 || sp.Succeeded != 0 || sp.Items[0].Status != BulkItemStatusSkipped || !sp.Items[0].OK {
		t.Fatalf("stop settled = %+v", sp)
	}
	if calls != 0 {
		t.Fatalf("expected 0 CLI calls, got %d", calls)
	}
}

func TestBulkCancellationMarksRemainingSkipped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			cancel()
			return CommandOutput{Stdout: []byte("stopped")}, nil
		},
	}

	res := r.StopCells(ctx, []CellTarget{
		{Name: "c-1", MeshID: "msh_a"},
		{Name: "c-2", MeshID: "msh_a"},
		{Name: "c-3", MeshID: "msh_a"},
	})
	if res.OK || !res.Partial || res.Succeeded != 1 || res.Skipped != 2 {
		t.Fatalf("cancelled = %+v", res)
	}
	if res.Items[1].Status != BulkItemStatusCancel || res.Items[2].Status != BulkItemStatusCancel {
		t.Fatalf("remaining items = %+v", res.Items)
	}
	if !strings.Contains(res.Summary, "skipped (cancelled).") {
		t.Fatalf("summary = %q", res.Summary)
	}
}

func TestBulkScrubsSecretsFromErrors(t *testing.T) {
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{
				ExitCode: 1,
				Stderr:   []byte("auth failed: Bearer eyJhbGciOiJIUzI1NiJ9 a4sx_rt_secret1234567890 a4sx_mpc_secret1234567890"),
			}, errors.New("exit status 1")
		},
	}

	res := r.StopCells(context.Background(), []CellTarget{{Name: "c-1", MeshID: "msh_a"}})
	blob := res.Summary + "\n" + res.Items[0].Summary + "\n" + res.Items[0].Error
	for _, needle := range []string{"a4sx_rt_secret1234567890", "a4sx_mpc_secret1234567890", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(blob, needle) {
			t.Fatalf("secret %q leaked in %q", needle, blob)
		}
	}
}

func TestBulkTimeoutMayHaveGoneThrough(t *testing.T) {
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{}, context.DeadlineExceeded
		},
	}

	st := r.StartCells(context.Background(), []CellTarget{{Name: "c-1", MeshID: "msh_a"}})
	if st.OK || st.Failed != 1 || st.Items[0].Status != BulkItemStatusTimeout || st.Items[0].Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("start timeout = %+v", st)
	}
	sp := r.StopCells(context.Background(), []CellTarget{{Name: "c-1", MeshID: "msh_a"}})
	if sp.OK || sp.Failed != 1 || sp.Items[0].Status != BulkItemStatusTimeout || sp.Items[0].Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("stop timeout = %+v", sp)
	}
}

func TestBulkStartPreservesMeshID(t *testing.T) {
	var gotArgs [][]string
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			return CommandOutput{Stdout: []byte(`{"state":"ok"}`)}, nil
		},
	}

	res := r.StartCells(context.Background(), []CellTarget{
		{Name: "worker-shared", MeshID: "msh_work"},
		{Name: "worker-shared", MeshID: "msh_home"},
		{Name: "solo-a", MeshID: "standalone"},
		{Name: "solo-b", MeshID: ""},
	})
	if !res.OK || res.Succeeded != 4 || res.Failed != 0 {
		t.Fatalf("start result = %+v", res)
	}
	want := [][]string{
		{"cell", "attach", "--as", "worker-shared", "--mesh", "msh_work", "--json"},
		{"cell", "attach", "--as", "worker-shared", "--mesh", "msh_home", "--json"},
		{"cell", "attach", "--as", "solo-a", "--json"},
		{"cell", "attach", "--as", "solo-b", "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv = %v, want %v", gotArgs, want)
	}

	// Invalid meshID fails before invoking CLI.
	badRes := r.attachCell(context.Background(), "worker-bad", "not_a_mesh", false)
	if badRes.OK || badRes.Error == "" || len(gotArgs) != 4 {
		t.Fatalf("expected invalid meshID failure with no extra CLI call, got %+v calls=%d", badRes, len(gotArgs))
	}
}

func TestBulkSummaryIncludesAlreadySettledCount(t *testing.T) {
	r := &ActionRunner{
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			if len(args) >= 4 && args[3] == "bad-cell" {
				return CommandOutput{ExitCode: 1, Stderr: []byte("boom")}, errors.New("exit status 1")
			}
			return CommandOutput{Stdout: []byte(`{"state":"ok"}`)}, nil
		},
	}

	st := r.StartCells(context.Background(), []CellTarget{
		{Name: "c-1", MeshID: "msh_a", AlreadyRunning: boolPtr(false)},
		{Name: "c-2", MeshID: "msh_a", AlreadyRunning: boolPtr(false)},
		{Name: "c-3", MeshID: "msh_a", AlreadyRunning: boolPtr(true)},
	})
	if !st.OK || st.Succeeded != 2 || st.Skipped != 1 {
		t.Fatalf("mixed start = %+v", st)
	}
	if st.Summary != "Started 2 cells (1 already running)." {
		t.Fatalf("mixed start summary = %q, want %q", st.Summary, "Started 2 cells (1 already running).")
	}

	sp := r.StopCells(context.Background(), []CellTarget{
		{Name: "c-1", MeshID: "msh_a", AlreadyRunning: boolPtr(true)},
		{Name: "c-2", MeshID: "msh_a", AlreadyRunning: boolPtr(false)},
	})
	if !sp.OK || sp.Succeeded != 1 || sp.Skipped != 1 {
		t.Fatalf("mixed stop = %+v", sp)
	}
	if sp.Summary != "Stopped 1 cell (1 already stopped)." {
		t.Fatalf("mixed stop summary = %q, want %q", sp.Summary, "Stopped 1 cell (1 already stopped).")
	}

	part := r.StartCells(context.Background(), []CellTarget{
		{Name: "c-1", MeshID: "msh_a", AlreadyRunning: boolPtr(false)},
		{Name: "c-2", MeshID: "msh_a", AlreadyRunning: boolPtr(true)},
		{Name: "bad-cell", MeshID: "msh_a", AlreadyRunning: boolPtr(false)},
	})
	if part.OK || !part.Partial || part.Succeeded != 1 || part.Skipped != 1 || part.Failed != 1 {
		t.Fatalf("partial mixed start = %+v", part)
	}
	if part.Summary != "Started 1 of 3 cells. 1 already running. 1 failed." {
		t.Fatalf("partial mixed start summary = %q", part.Summary)
	}
}
