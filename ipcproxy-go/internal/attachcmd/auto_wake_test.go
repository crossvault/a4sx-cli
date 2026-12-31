package attachcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestParseJobAutoWakeStrict(t *testing.T) {
	base := func(extra string) []byte {
		return []byte(`{"session_id":"s1","claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_AAAAAAAAAAAAAAAAAAAAAA","base":"127.0.0.1:8080","ttl":60` + extra + `}`)
	}
	for _, tc := range []struct {
		extra string
		want  string
	}{
		{``, ""},
		{`,"auto_wake":null`, ""},
		{`,"auto_wake":"on"`, "on"},
		{`,"auto_wake":"off"`, "off"},
	} {
		j, ok := parseJob(base(tc.extra))
		if !ok || j.autoWake != tc.want {
			t.Fatalf("extra=%s: got (ok=%v, autoWake=%q), want (true, %q)", tc.extra, ok, j.autoWake, tc.want)
		}
	}
	for _, bad := range []string{
		`,"auto_wake":"yes"`,
		`,"auto_wake":""`,
		`,"auto_wake":true`,
		`,"auto_wake":1`,
		`,"auto_wake":[]`,
	} {
		if _, ok := parseJob(base(bad)); ok {
			t.Fatalf("parseJob accepted invalid auto_wake %s", bad)
		}
	}
}

func TestCmdAutoWakeFlagValidation(t *testing.T) {
	var out, errb bytes.Buffer
	s := cli.Streams{Out: &out, Err: &errb}

	// Invalid value rejected via UsageError.
	if _, err := Cmd(s, []string{"--harness", "opencode", "--wake", "maybe"}); err == nil {
		t.Fatal("expected usage error for --wake maybe")
	}

	// Old flag name --auto-wake must not be accepted.
	if _, err := Cmd(s, []string{"--harness", "opencode", "--auto-wake", "on"}); err == nil {
		t.Fatal("expected usage error for removed --auto-wake flag")
	}

	// Rejected for non-wake harnesses.
	for _, h := range []string{"claude-desktop", "claude-code", "antigravity"} {
		out.Reset()
		errb.Reset()
		rc, err := Cmd(s, []string{"--harness", h, "--wake", "on"})
		if err != nil || rc != 1 || !strings.Contains(errb.String(), textAutoWakeUnsupportedHarness) {
			t.Fatalf("harness=%s: rc=%d err=%v errb=%q", h, rc, err, errb.String())
		}
	}

	// Helper agrees across the 4 supported programs.
	for _, h := range []string{
		cli.OpenCodeHarness,
		cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness,
		cli.GrokHarness, cli.GrokBuildHarness,
		cli.CursorHarness,
	} {
		if !isAutoWakeMCPHarness(h) {
			t.Fatalf("expected %s to support auto-wake", h)
		}
	}
	for _, h := range []string{cli.ClaudeDesktopHarness, cli.ChatGPTHarness, cli.CellAttachHarness, cli.AgyAttachHarness} {
		if isAutoWakeMCPHarness(h) {
			t.Fatalf("expected %s not to support auto-wake", h)
		}
	}
}

func TestAttachWakeOnOpenCodePrintsVerbatimWarningWithConsent(t *testing.T) {
	const wantWarn = "OpenCode can read and write files, run commands and open web pages without asking you. A message from another cell can start that, even while nobody is here."
	wantConsent := "New messages from other cells can start work in this chat by themselves. That uses your OpenCode plan or credit. You can turn this off at any time in the cell's settings."

	var out, errb bytes.Buffer
	on := "on"
	c := &ctx{
		s:        cli.Streams{Out: &out, Err: &errb},
		autoWake: &on,
	}
	cs := cli.Obj{
		{K: "verification_url", V: "https://example.invalid/approve"},
		{K: "user_code", V: "ABCD-1234"},
		{K: "expires_at", V: "2099-01-01T00:00:00Z"},
		{K: "mesh_id", V: "msh_0123456789abcdef0123456789abcdef"},
	}
	rc := c.pendingMCP(cli.OpenCodeHarness, "sess_oc_wake_test", cs, false)
	if rc != 0 {
		t.Fatalf("pendingMCP rc = %d, want 0; err=%q", rc, errb.String())
	}
	got := out.String() + errb.String()
	if !strings.Contains(got, wantConsent) {
		t.Fatalf("--wake on for opencode missing existing wake consent sentence; out=%q", got)
	}
	if !strings.Contains(got, wantWarn) {
		t.Fatalf("--wake on for opencode missing exact OpenCode warning sentence; out=%q", got)
	}
}
