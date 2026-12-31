package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlainCLIErrorLineFiltersRawOutput(t *testing.T) {
	const fallback = "Couldn't complete the action."
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "python_102_argparse_usage",
			raw:  "usage: a4sx plugin [-h] {install} ...\namdx.py: error: argument subcmd: invalid choice: 'status' (choose from 'install')",
			want: fallback,
		},
		{
			name: "unrecognized_arguments",
			raw:  "a4sx: error: unrecognized arguments: --json\n",
			want: fallback,
		},
		{
			name: "go_json_decode_error",
			raw:  "invalid character '<' looking for beginning of value",
			want: fallback,
		},
		{
			name: "unexpected_eof_json",
			raw:  "unexpected end of JSON input",
			want: fallback,
		},
		{
			name: "raw_exit_status",
			raw:  "exit status 2",
			want: fallback,
		},
		{
			name: "plain_sentence_kept",
			raw:  "usage: a4sx plugin [-h] {install}\na4sx: That cell is not running right now.\n",
			want: "a4sx: That cell is not running right now.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := plainCLIErrorLine(tc.raw, fallback)
			if got != tc.want {
				t.Fatalf("plainCLIErrorLine(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			low := strings.ToLower(got)
			for _, forbidden := range []string{"usage:", "invalid character", "unrecognized argument", "invalid choice", "exit status"} {
				if strings.Contains(low, forbidden) {
					t.Fatalf("plainCLIErrorLine leaked %q in %q", forbidden, got)
				}
			}
		})
	}
}

func TestHostStatusNotSetUpWithoutOrchestratorDir(t *testing.T) {
	a4sxDir := t.TempDir()
	called := false
	runner := &ActionRunner{
		CLI:     Amdx{Bin: "fake"},
		A4SXDir: a4sxDir,
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			called = true
			return CommandOutput{}, errors.New("should not be called when orchestrator dir is missing")
		},
	}

	res := runner.HostStatus(context.Background())
	if called {
		t.Fatal("HostStatus should return not_set_up without calling CLI when orchestrator dir is missing")
	}
	if res.OK || res.Status != ActionStatusNotSetUp || res.Unavailable {
		t.Fatalf("expected neutral not_set_up, got %+v", res)
	}
	if res.Summary != TextHostStatusNotSetUp {
		t.Fatalf("Summary = %q, want %q", res.Summary, TextHostStatusNotSetUp)
	}
	if strings.Contains(strings.ToLower(res.Summary), "update a4sx") {
		t.Fatalf("not_set_up summary must not ask to update a4sx: %q", res.Summary)
	}
	if res.Error != "" {
		t.Fatalf("not_set_up Error should be empty, got %q", res.Error)
	}
}

func TestHostStatusNotSetUpMessages(t *testing.T) {
	a4sxDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(a4sxDir, "orchestrator"), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, msg := range []string{
		"orchestrator not running",
		"orchestrator not available",
		"orchestrator unavailable",
	} {
		t.Run(strings.ReplaceAll(msg, " ", "_"), func(t *testing.T) {
			runner := &ActionRunner{
				CLI:     Amdx{Bin: "fake"},
				A4SXDir: a4sxDir,
				RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
					return CommandOutput{Stderr: []byte(msg), ExitCode: 1}, errors.New("exit status 1")
				},
			}
			res := runner.HostStatus(context.Background())
			if res.OK || res.Status != ActionStatusNotSetUp || res.Unavailable {
				t.Fatalf("expected not_set_up for %q, got %+v", msg, res)
			}
			if strings.Contains(strings.ToLower(res.Summary), "update a4sx") {
				t.Fatalf("not_set_up summary must not ask to update a4sx: %q", res.Summary)
			}
		})
	}
}

func TestFinishTextActionFiltersPythonArgparseUsage(t *testing.T) {
	r := &ActionRunner{CLI: Amdx{Bin: "fake"}}
	out := CommandOutput{
		Stderr:   []byte("usage: a4sx plugin [-h] {install} ...\namdx.py: error: unrecognized arguments: --json"),
		ExitCode: 2,
	}
	res := r.finishTextAction(
		context.Background(),
		ActionResult{Action: "plugin-status"},
		out,
		errors.New("exit status 2"),
		time.Now(),
		"Done",
		"Timed out",
		"Couldn't check program plugins.",
	)
	if res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected error result, got %+v", res)
	}
	low := strings.ToLower(res.Error)
	if strings.Contains(low, "usage:") || strings.Contains(low, "unrecognized arguments") {
		t.Fatalf("finishTextAction leaked raw CLI output in Error: %q", res.Error)
	}
	if res.Error != "Couldn't check program plugins." {
		t.Fatalf("Error = %q, want fallback summary", res.Error)
	}
}

func TestFinishJSONActionFiltersNonJSONStdout(t *testing.T) {
	r := &ActionRunner{CLI: Amdx{Bin: "fake"}}
	out := CommandOutput{
		Stdout:   []byte("<html><body>502 Bad Gateway</body></html>"),
		ExitCode: 0,
	}
	res := r.finishJSONAction(
		context.Background(),
		ActionResult{Action: "mesh-list"},
		out,
		nil,
		time.Now(),
		"Loaded meshes",
		"Timed out",
		"Couldn't read meshes.",
	)
	if res.OK || res.Status != ActionStatusError {
		t.Fatalf("expected error result, got %+v", res)
	}
	if strings.Contains(strings.ToLower(res.Error), "invalid character") {
		t.Fatalf("finishJSONAction leaked raw JSON decode error: %q", res.Error)
	}
	if res.Error != TextAnswerNotReadable && res.Error != "Couldn't read meshes." {
		t.Fatalf("unexpected non-plain Error: %q", res.Error)
	}
}
