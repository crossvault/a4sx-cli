package backup

import (
	"strings"
	"testing"
)

func TestScrubTextRemovesShortA4sxInviteAndMeshJoinTokens(t *testing.T) {
	secrets := []string{
		"a4sx_inv_T14SECRETINVITE99887766",
		"a4sx_pair_T14SECRETPAIR11223344",
		"a4sx_tok_T14SECRETTOKEN55667788",
		"mesh-join-T14SECRETJOIN99887766",
		"xai-T14SECRETXAITOKEN1234567890",
	}
	in := strings.Join(secrets, " ")
	out, count := ScrubText(in)
	if count < len(secrets) {
		t.Fatalf("ScrubText count = %d, want >= %d (out=%q)", count, len(secrets), out)
	}
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("secret %q leaked in scrubbed output: %q", s, out)
		}
	}
}

func TestNormalizeProgramHandlesCLIAliases(t *testing.T) {
	cases := []struct {
		in        string
		wantID    string
		wantLabel string
	}{
		{"codex-cli", "codex", "Codex"},
		{"codex_cli", "codex", "Codex"},
		{"codex-desktop", "codex", "Codex"},
		{"grok-build", "grok", "Grok"},
		{"open_code", "opencode", "OpenCode"},
		{"claude_code", "claude-code", "Claude Code"},
	}
	for _, tc := range cases {
		id, label := NormalizeProgram(tc.in)
		if id != tc.wantID || label != tc.wantLabel {
			t.Errorf("NormalizeProgram(%q) = (%q, %q), want (%q, %q)", tc.in, id, label, tc.wantID, tc.wantLabel)
		}
	}
}
