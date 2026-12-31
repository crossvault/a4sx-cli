//go:build !windows

package proxy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const harnessFlagsEnv = "A4SX_GO_TEST_HARNESS_FLAGS"

// TestHarnessFlagsHelper is the child process of TestHarnessFlagsRefusals; on its own it does nothing.
func TestHarnessFlagsHelper(t *testing.T) {
	args := os.Getenv(harnessFlagsEnv)
	if args == "" {
		t.Skip("child process of TestHarnessFlagsRefusals only")
	}
	MainRun(strings.Split(args, "\x1f"))
	os.Exit(0)
}

// main_run's --harness-kind refusals, word for word: --harness-pid for Codex and
// ACP cells, the --grok-home folder check, the kinds text (:303), and Go's browser refusal. Each exits ExitConfig
// before anything is started.
func TestHarnessFlagsRefusals(t *testing.T) {
	dir, conf, sock := runGateSetup(t)
	gh := filepath.Join(dir, "gh")
	if err := os.Mkdir(gh, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--harness-kind", "codex", "--codex-sock", "/x.sock"}, HarnessCodexPidText},
		{[]string{"--harness-kind", "codex", "--codex-sock", "/x.sock", "--harness-pid", "0"}, HarnessCodexPidText},
		{[]string{"--harness-kind", "codex", "--codex-sock", "rel.sock", "--harness-pid", "7"}, HarnessCodexSockText},
		{[]string{"--harness-kind", "agy", "--acp-sock", "/x.sock"}, "--harness-kind agy needs --harness-pid; nothing was started"},
		{[]string{"--harness-kind", "opencode", "--acp-sock", "/x.sock"}, "--harness-kind opencode needs --harness-pid; nothing was started"},
		{[]string{"--harness-kind", "claude-stream"}, "--harness-kind claude-stream needs --acp-sock, absolute; nothing was started"},
		{[]string{"--harness-kind", "claude"}, HarnessKindsText},
		{[]string{"--harness-kind", "nope"}, HarnessKindsText},
		{[]string{"--harness-kind", ""}, HarnessKindsText},
		{[]string{"--harness-kind", "browser"}, HarnessBrowserGoText},
		{[]string{"--harness-kind", "grok", "--grok-home", gh, "--grok-bin", "rel"}, HarnessGrokPathsText},
		{[]string{"--harness-kind", "grok", "--grok-home", filepath.Join(dir, "missing"), "--grok-bin", "/g"}, GrokHomeMissingText},
		{[]string{"--harness-kind", "grok", "--grok-home", gh, "--grok-bin", "/g"}, GrokHomePrivateText},
		{[]string{"--harness-kind", "grok", "--grok-home", conf, "--grok-bin", "/g"}, GrokHomePrivateText},
	}
	for _, c := range cases {
		// a run that is not refused would serve for good: it is ended after 20 s and counts as not refused
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHarnessFlagsHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), harnessFlagsEnv+"="+strings.Join(append([]string{"--config", conf}, c.args...), "\x1f"),
			"HOME="+dir)
		out, err := cmd.CombinedOutput()
		cancel()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != ExitConfig {
			t.Errorf("%q: exit %v, want %d; %s", c.args, err, ExitConfig, out)
			continue
		}
		if !strings.Contains(string(out), "ipc-proxy: "+c.want+"\n") {
			t.Errorf("%q: said %q, want %q", c.args, out, c.want)
		}
		if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: the link socket was made before the refusal", c.args)
		}
	}
}
