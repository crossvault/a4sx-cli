package launch

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestLaunchMovedNotInBuildFlags(t *testing.T) {
	cases := []struct {
		flag string
		args []string
	}{
		{"--upstream", []string{"--cell", "c1", "--upstream", "https://custom.example"}},
		{"--base-url", []string{"--cell", "c1", "--base-url", "https://custom.example"}},
		{"--profile", []string{"--cell", "c1", "--profile", "work"}},
		{"--a4sx-router", []string{"--cell", "c1", "--a4sx-router"}},
		{"--agent-mdx-router", []string{"--cell", "c1", "--agent-mdx-router"}},
	}
	for _, tc := range cases {
		t.Run(tc.flag, func(t *testing.T) {
			_, err := ParseFlags(tc.args)
			if err == nil {
				t.Fatalf("%s: expected not-in-build refusal, got nil", tc.flag)
			}
			want := "`" + tc.flag + "` isn't in this a4sx build yet."
			if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Nothing was changed.") {
				t.Fatalf("%s: want %q + Nothing was changed., got %v", tc.flag, want, err)
			}
		})
	}
}

func TestLaunchIgnoredFlagsPrintOneClearLine(t *testing.T) {
	cases := []struct {
		flag string
		args []string
	}{
		{"--trust-base", []string{"--trust-base"}},
		{"--yes", []string{"--yes"}},
		{"--no-browser", []string{"--no-browser"}},
		{"--no-presets", []string{"--no-presets"}},
		{"--provider", []string{"--provider", "anthropic"}},
	}
	for _, tc := range cases {
		t.Run(tc.flag, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			_ = RunWithDeps(tc.args, cli.Streams{Out: &outBuf, Err: &errBuf}, Deps{GOOS: "linux"})
			errText := errBuf.String()
			lines := strings.Split(strings.TrimSpace(errText), "\n")
			if len(lines) == 0 || !strings.Contains(lines[0], tc.flag) || !strings.Contains(strings.ToLower(lines[0]), "ignored") {
				t.Fatalf("%s: expected 1 clear ignored line on stderr, got %q", tc.flag, errText)
			}
		})
	}
}
