package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// E4: CLI stderr must never leak raw snake_case parser error codes like
// "missing_plugin_root", "missing_config_value", "unknown_flag", "extra_argument", or "invalid_flag".
func TestPluginCLIArgErrorsUsePlainArgparseText(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		wantExit int
		wantSub  string
		forbid   string
	}{
		{
			name:     "status_antigravity_missing_plugin_root",
			argv:     []string{"plugin", "status", "antigravity", "--plugin-root"},
			wantExit: 2,
			wantSub:  "argument --plugin-root: expected one argument",
			forbid:   "missing_plugin_root",
		},
		{
			name:     "status_antigravity_empty_plugin_root_eq",
			argv:     []string{"plugin", "status", "antigravity", "--plugin-root="},
			wantExit: 2,
			wantSub:  "argument --plugin-root: expected one argument",
			forbid:   "missing_plugin_root",
		},
		{
			name:     "status_claude_desktop_missing_config",
			argv:     []string{"plugin", "status", "claude-desktop", "--config"},
			wantExit: 2,
			wantSub:  "argument --config: expected one argument",
			forbid:   "missing_config_value",
		},
		{
			name:     "status_claude_code_unknown_flag",
			argv:     []string{"plugin", "status", "claude-code", "--no-such-flag"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: --no-such-flag",
			forbid:   "unknown_flag",
		},
		{
			name:     "status_claude_code_extra_arg",
			argv:     []string{"plugin", "status", "claude-code", "extra-token"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: extra-token",
			forbid:   "extra_argument",
		},
		{
			name:     "status_all_unknown_flag",
			argv:     []string{"plugin", "status", "--all", "--bogus"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: --bogus",
			forbid:   "unknown_flag",
		},
		{
			name:     "status_all_extra_arg",
			argv:     []string{"plugin", "status", "--all", "extra-token"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: extra-token",
			forbid:   "extra_argument",
		},
		{
			name:     "cursor_missing_config",
			argv:     []string{"plugin", "install", "cursor", "--config"},
			wantExit: 2,
			wantSub:  "argument --config: expected one argument",
			forbid:   "missing_config_value",
		},
		{
			name:     "cursor_unknown_flag",
			argv:     []string{"plugin", "install", "cursor", "--bogus"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: --bogus",
			forbid:   "unknown_flag",
		},
		{
			name:     "codex_missing_config",
			argv:     []string{"plugin", "install", "codex", "--config"},
			wantExit: 2,
			wantSub:  "argument --config: expected one argument",
			forbid:   "missing_config_value",
		},
		{
			name:     "codex_invalid_flag_on_status",
			argv:     []string{"plugin", "status", "codex", "--force"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: --force",
			forbid:   "invalid_flag",
		},
		{
			name:     "codex_extra_arg",
			argv:     []string{"plugin", "install", "codex", "extra-token"},
			wantExit: 2,
			wantSub:  "unrecognized arguments: extra-token",
			forbid:   "extra_argument",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := run(cli.Streams{Out: &out, Err: &errBuf}, tc.argv)
			if rc != tc.wantExit {
				t.Fatalf("rc=%d, want %d (out=%q err=%q)", rc, tc.wantExit, out.String(), errBuf.String())
			}
			got := errBuf.String()
			if strings.Contains(got, tc.forbid) {
				t.Errorf("stderr leaked raw code %q: %q", tc.forbid, got)
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Errorf("stderr=%q, want substring %q", got, tc.wantSub)
			}
		})
	}
}
