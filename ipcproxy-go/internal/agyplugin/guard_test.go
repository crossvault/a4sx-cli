package agyplugin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type panicOnReadReader struct {
	t *testing.T
}

func (p panicOnReadReader) Read(_ []byte) (int, error) {
	p.t.Fatalf("pre-tool-guard must NEVER read stdin")
	return 0, errors.New("must_not_read")
}

// TestPreToolGuardAndUnknownHookAlwaysSilentPassThrough verifies Must 1:
// `a4sx agy-plugin hook pre-tool-guard` (and `hook` with missing/unknown subcommand)
// ALWAYS exits 0 with 0 bytes on stdout and stderr, reads NO stdin/settings, and writes NOTHING.
func TestPreToolGuardAndUnknownHookAlwaysSilentPassThrough(t *testing.T) {
	// Point HOME / config / state at damaged files and unset sign-in to prove nothing is read.
	badDir := t.TempDir()
	damagedCfg := filepath.Join(badDir, "config.json")
	if err := os.WriteFile(damagedCfg, []byte("{broken-config"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", badDir)
	t.Setenv("USERPROFILE", badDir)
	t.Setenv("XDG_CONFIG_HOME", badDir)
	t.Setenv("XDG_STATE_HOME", badDir)
	t.Setenv("LOCALAPPDATA", badDir)
	t.Setenv("A4SX_AGY_GUARD_PROTECT_ROOTS", "1")

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"bare_pre_tool_guard", []string{"hook", "pre-tool-guard"}},
		{"legacy_protect_roots_flag", []string{"hook", "pre-tool-guard", "--protect-roots"}},
		{"unknown_flags_and_positional", []string{"hook", "pre-tool-guard", "--unknown-flag=1", "--bogus", "extra"}},
		{"hook_no_subcommand", []string{"hook"}},
		{"hook_unknown_subcommand", []string{"hook", "unknown-future-hook", "--flag"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			rc := Run(tc.args, panicOnReadReader{t: t}, &outBuf, &errBuf)
			if rc != 0 {
				t.Fatalf("Run(%v) = %d, want 0", tc.args, rc)
			}
			if outBuf.Len() != 0 || errBuf.Len() != 0 {
				t.Fatalf("Run(%v) wrote stdout=%q stderr=%q, want 0 bytes", tc.args, outBuf.String(), errBuf.String())
			}
		})
	}

	// Verify nothing was created inside badDir besides our pre-existing damaged config.json.
	ents, err := os.ReadDir(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "config.json" {
		t.Fatalf("pre-tool-guard wrote unexpected files in %s: %+v", badDir, ents)
	}
}

// TestSessionStartAndEndResilientToDamagedConfigAndMissingSignIn verifies that
// session-start and session-end exit 0 with no blocking/asking output even when
// config is damaged, sign-in is missing, or the proxy cannot start.
func TestSessionStartAndEndResilientToDamagedConfigAndMissingSignIn(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv(EnvAgyVersion, MinHookAgyVersion)

	if err := os.WriteFile(filepath.Join(tmp, "config.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	origStart := StartProxyFunc
	StartProxyFunc = func(_, _ string) {}
	t.Cleanup(func() { StartProxyFunc = origStart })

	payload := `{"conversation_id":"11111111-2222-3333-4444-555555555555","antigravity_version":"` + MinHookAgyVersion + `","source":"startup"}`
	for _, sub := range []string{"session-start", "session-end"} {
		for _, in := range []string{payload, "{broken-stdin", ""} {
			var outBuf, errBuf bytes.Buffer
			rc := Run([]string{"hook", sub, "--attach-dir", filepath.Join(tmp, "attach")}, strings.NewReader(in), &outBuf, &errBuf)
			if rc != 0 {
				t.Fatalf("%s with input %q exited %d, want 0", sub, in, rc)
			}
			if strings.Contains(outBuf.String(), `"decision"`) || errBuf.Len() != 0 {
				t.Fatalf("%s emitted unexpected blocking/stderr output: stdout=%q stderr=%q", sub, outBuf.String(), errBuf.String())
			}
		}
	}
}
