package harness

import (
	"runtime"
	"strings"
	"testing"
)

// GrokBridgeEnv: a4sx's and other tools' variables never reach the Grok child, Claude
// Code's import is off; TestPromptFromPython compares it with Python.
func TestGrokBridgeEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names are upper-cased there")
	}
	base := []string{"PATH=/bin", "HOME=/h", "A4SX_MESH_SESSION=x", "ANTHROPIC_API_KEY=k", "OPENAI_API_KEY=k",
		"XAI_API_KEY=k", "CLAUDE_CONFIG_DIR=/c", "GROK_HOME=/evil", "CODEX_HOME=/c", "AGENT_MDX_X=1",
		"polaris_token=1", "Amdx_x=1", "EMIT_TOKEN_FILE=/t", "a4sx_lower=kept", "LANG=C"}
	got := GrokBridgeEnv("/gh", "/auth", base)
	want := []string{"PATH=/bin", "HOME=/h", "a4sx_lower=kept", "LANG=C", "GROK_HOME=/gh", "GROK_AUTH_PATH=/auth",
		"GROK_CLAUDE_MCPS_ENABLED=0", "GROK_CLAUDE_HOOKS_ENABLED=0", "GROK_CLAUDE_SESSIONS_ENABLED=0",
		"GROK_CLAUDE_AGENTS_ENABLED=0"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got := GrokBridgeEnv("/gh", "", nil); strings.Contains(strings.Join(got, "\n"), "GROK_AUTH_PATH") {
		t.Fatalf("GROK_AUTH_PATH without auth: %q", got)
	}
}
