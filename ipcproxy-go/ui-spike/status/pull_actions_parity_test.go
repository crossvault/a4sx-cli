package status

import (
	"context"
	"reflect"
	"testing"
)

// TestActionRunnerPullHarnessDispatchAndFallback verifies Boundary 2 across all 5 pull-only
// harnesses (cursor, codex, opencode, chatgpt, grok) plus claude-desktop:
//   - StopCell, AttachCell, AttachToMesh, and DiagnoseCell dispatch cleanly to a4sx.
//   - AttachSessionToMesh returns NeedsFallback=true without invoking Claude Code --target-pid
//     for every pull-only harness (including claude-desktop).
//   - Focus matching (exeMatchesHarness, guiRootExes, darwinHarnessProcessNames,
//     allowedDarwinFocusApps) covers all 5 pull-only harnesses cleanly.
func TestActionRunnerPullHarnessDispatchAndFallback(t *testing.T) {
	oneClickPullHarnesses := []string{"cursor", "codex", "opencode", "grok"}
	fallbackPullHarnesses := []string{"chatgpt", "claude-desktop"}

	var calls [][]string
	runner := NewActionRunner(Amdx{Bin: "fake"})
	runner.RunCmd = func(_ context.Context, args []string) (CommandOutput, error) {
		calls = append(calls, append([]string(nil), args...))
		if len(args) >= 2 && args[0] == "cell" && args[1] == "attach" {
			return CommandOutput{Stdout: []byte(`{"cell":"pull-cell","state":"attached","harness":"cursor","wake_mode":"pull_only"}`)}, nil
		}
		return CommandOutput{Stdout: []byte("Stopped «pull-cell».")}, nil
	}

	// 1a. AttachSessionToMesh dispatches supported pull-only harnesses via `--harness <h>` (never `--target-pid`).
	var wantAttachCalls [][]string
	for _, h := range oneClickPullHarnesses {
		res := runner.AttachSessionToMesh(context.Background(), "4242", "sid-1", h, "msh_abc1", "pull-cell")
		if !res.OK {
			t.Fatalf("AttachSessionToMesh(%s) = %+v, want OK", h, res)
		}
		if h == "codex" {
			wantAttachCalls = append(wantAttachCalls, []string{"cell", "attach", "--harness", h, "--conversation", "sid-1", "--mesh", "msh_abc1", "--as", "pull-cell", "--json"})
		} else {
			wantAttachCalls = append(wantAttachCalls, []string{"cell", "attach", "--harness", h, "--mesh", "msh_abc1", "--as", "pull-cell", "--json"})
		}
	}
	if !reflect.DeepEqual(calls, wantAttachCalls) {
		t.Fatalf("AttachSessionToMesh pull-harness argv mismatch:\n got: %#v\nwant: %#v", calls, wantAttachCalls)
	}
	calls = nil

	// 1b. Unsupported pull-only harnesses (and chatgpt when A4SX_CHATGPT_ADD_CHAT=0) return NeedsFallback without invoking the CLI.
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "0")
	for _, h := range fallbackPullHarnesses {
		res := runner.AttachSessionToMesh(context.Background(), "4242", "sid-1", h, "msh_abc1", "pull-cell")
		if res.OK || !res.NeedsFallback || res.Status != ActionStatusUnavailable {
			t.Fatalf("AttachSessionToMesh(%s) = %+v, want NeedsFallback+unavailable", h, res)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("AttachSessionToMesh must not run CLI for unsupported pull-only harnesses, got %#v", calls)
	}

	// 2. StopCell, AttachCell, AttachToMesh, DiagnoseCell dispatch cleanly.
	if res := runner.StopCell(context.Background(), "pull-cell"); !res.OK {
		t.Fatalf("StopCell failed: %+v", res)
	}
	if res := runner.AttachCell(context.Background(), "pull-cell", ""); !res.OK {
		t.Fatalf("AttachCell failed: %+v", res)
	}
	if res := runner.AttachToMesh(context.Background(), "msh_abc1", "pull-cell"); !res.OK {
		t.Fatalf("AttachToMesh failed: %+v", res)
	}
	if res := runner.DiagnoseCell(context.Background(), "pull-cell"); !res.OK {
		t.Fatalf("DiagnoseCell failed: %+v", res)
	}

	wantCalls := [][]string{
		{"mesh", "cell", "stop", "pull-cell"},
		{"cell", "attach", "--as", "pull-cell", "--json"},
		{"cell", "attach", "--mesh", "msh_abc1", "--as", "pull-cell", "--json"},
		{"cell", "diagnose", "--cell", "pull-cell"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("ActionRunner argv mismatch:\n got: %#v\nwant: %#v", calls, wantCalls)
	}
}

func TestFocusMatchingCoversAllFivePullHarnesses(t *testing.T) {
	winCases := []struct {
		harness string
		exe     string
	}{
		{"cursor", "Cursor.exe"},
		{"codex", "codex.exe"},
		{"codex", "WindowsTerminal.exe"},
		{"opencode", "opencode.exe"},
		{"opencode", "wt.exe"},
		{"chatgpt", "ChatGPT.exe"},
		{"grok", "grok.exe"},
		{"grok", "WindowsTerminal.exe"},
		{"claude-desktop", "Claude.exe"},
	}
	for _, tc := range winCases {
		if !exeMatchesHarness(tc.exe, tc.harness) {
			t.Errorf("exeMatchesHarness(%q, %q) = false, want true", tc.exe, tc.harness)
		}
	}

	for _, exe := range []string{"cursor.exe", "codex.exe", "opencode.exe", "chatgpt.exe"} {
		if !guiRootExes[exe] {
			t.Errorf("guiRootExes missing %q", exe)
		}
	}

	darwinCases := []struct {
		harness   string
		wantFirst string
	}{
		{"cursor", "Cursor"},
		{"codex", "Codex"},
		{"opencode", "iTerm2"},
		{"chatgpt", "ChatGPT"},
		{"grok", "iTerm2"},
	}
	for _, tc := range darwinCases {
		apps := darwinHarnessProcessNames(tc.harness)
		if len(apps) == 0 || apps[0] != tc.wantFirst {
			t.Errorf("darwinHarnessProcessNames(%q) = %#v, want first %q", tc.harness, apps, tc.wantFirst)
		}
		for _, app := range apps {
			if _, err := buildMacFocusAppScript(app); err != nil {
				t.Errorf("buildMacFocusAppScript(%q) for harness %q failed: %v", app, tc.harness, err)
			}
		}
	}
}
