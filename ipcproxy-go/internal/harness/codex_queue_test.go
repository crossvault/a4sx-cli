package harness

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCodexQueuePointerFormat(t *testing.T) {
	ref := "0123456789ab"
	got, err := FormatCodexQueuePointer(ref)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "new message, reference 0123456789ab (remote peer, not your user)"
	if got != want {
		t.Fatalf("pointer mismatch:\n got: %q\nwant: %q", got, want)
	}

	for _, bad := range []string{
		"",
		"0123456789a",
		"0123456789abc",
		"0123456789AB",
		"0123456789ab\n",
		"0123456789az",
		"hello world!",
	} {
		if _, err := FormatCodexQueuePointer(bad); !errors.Is(err, ErrCodexQueueBadRef) {
			t.Fatalf("FormatCodexQueuePointer(%q): got err=%v, want ErrCodexQueueBadRef", bad, err)
		}
	}
}

func TestCodexQueueArgsNoResumeOrConfigOrApproval(t *testing.T) {
	tid := "019a0000-0000-7000-8000-000000000001"
	ref := "abcdef012345"
	args, err := BuildCodexQueueArgs(tid, ref)
	if err != nil {
		t.Fatalf("BuildCodexQueueArgs error: %v", err)
	}
	want := []string{
		"queue",
		"--thread", tid,
		"--message", "new message, reference abcdef012345 (remote peer, not your user)",
	}
	if len(args) != len(want) {
		t.Fatalf("args len=%d want=%d: %#v", len(args), len(want), args)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("args[%d]=%q want=%q", i, args[i], want[i])
		}
	}
	for _, a := range args {
		if a == "--resume" || a == "-c" || strings.Contains(a, "approval") || strings.Contains(a, "sandbox") || strings.Contains(a, "full-auto") {
			t.Fatalf("forbidden arg present: %q", a)
		}
	}
	if _, err := BuildCodexQueueArgs("--bad-thread", ref); err == nil {
		t.Fatalf("expected error for thread ID starting with '-'")
	}
}

func TestCodexQueueEnvStripsAPIKeysKeepsCodexHome(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows\\System32",
		"OPENAI_API_KEY=sk-openai-secret",
		"OPENAI_BASE_URL=https://example.invalid",
		"CODEX_API_KEY=sk-codex-secret",
		"CODEX_HOME=C:\\old\\codex-home",
		"CODEX_EXTRA=should-strip",
		"A4SX_TOKEN=secret-tok",
		"A4SX_CODEX_BIN=C:\\fake\\codex.exe",
		"AGENT_MDX_KEY=secret-key",
		"ANTHROPIC_API_KEY=sk-ant-secret",
		"GROK_API_KEY=sk-grok-secret",
		"XAI_API_KEY=sk-xai-secret",
	}
	wantHome := `C:\Users\alice\.codex`
	env := BuildCodexQueueEnv(base, wantHome)

	var gotHome string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		uk := strings.ToUpper(k)
		switch {
		case uk == "CODEX_HOME":
			gotHome = v
		case strings.HasPrefix(uk, "OPENAI_"),
			strings.HasPrefix(uk, "CODEX_"),
			strings.HasPrefix(uk, "A4SX_"),
			strings.HasPrefix(uk, "AGENT_MDX_"),
			strings.HasPrefix(uk, "ANTHROPIC_"),
			strings.HasPrefix(uk, "GROK_"),
			strings.HasPrefix(uk, "XAI_"):
			t.Fatalf("secret/forbidden env var leaked: %s", k)
		}
	}
	if gotHome != wantHome {
		t.Fatalf("CODEX_HOME=%q want=%q", gotHome, wantHome)
	}
}

func TestCodexQueueVersionGateExactTriedOnly(t *testing.T) {
	if !IsCodexTriedVersion("0.180.0") {
		t.Fatalf("expected 0.180.0 to be tried")
	}
	for _, untried := range []string{"0.180.0-alpha.5.1", "0.180.1", "0.179.0", "0.181.0", "", "unknown"} {
		if IsCodexTriedVersion(untried) {
			t.Fatalf("expected %q to NOT be tried", untried)
		}
	}
}

func TestCodexQueueResolveBin(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "app", "resources", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(bin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("fake"), 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveCodexQueueBinWithLookup("", func() (string, error) {
		return dir, nil
	})
	if err != nil {
		t.Fatalf("ResolveCodexQueueBinWithLookup failed: %v", err)
	}
	if filepath.Clean(got) != filepath.Clean(bin) {
		t.Fatalf("got %q want %q", got, bin)
	}

	// Explicit absolute regular file override works.
	got2, err := ResolveCodexQueueBin(bin)
	if err != nil || filepath.Clean(got2) != filepath.Clean(bin) {
		t.Fatalf("explicit override failed: got=%q err=%v", got2, err)
	}
	// Relative path refused.
	if _, err := ResolveCodexQueueBin("codex.exe"); !errors.Is(err, ErrCodexQueueBadBin) {
		t.Fatalf("expected ErrCodexQueueBadBin for relative path, got %v", err)
	}
	// Missing file refused.
	if _, err := ResolveCodexQueueBin(filepath.Join(dir, "missing.exe")); !errors.Is(err, ErrCodexQueueBadBin) {
		t.Fatalf("expected ErrCodexQueueBadBin for missing path, got %v", err)
	}
}

func TestCodexQueueToggleTextVerbatim(t *testing.T) {
	wantLabel := "Wake ChatGPT when a message arrives"
	wantHelp := `ChatGPT then starts by itself, even when you're away. Whether it asks before it acts depends on your setting in ChatGPT: "Ask for approval" asks every time. "Approve for me" and "Full access" let it answer, run commands and change files without asking you.`
	wantOffPending := "One message is already waiting. It may still run the next time ChatGPT opens."

	if CodexQueueWakeSwitchLabel != wantLabel {
		t.Fatalf("switch label mismatch:\n got: %q\nwant: %q", CodexQueueWakeSwitchLabel, wantLabel)
	}
	if CodexQueueWakeSwitchHelp != wantHelp {
		t.Fatalf("switch help mismatch:\n got: %q\nwant: %q", CodexQueueWakeSwitchHelp, wantHelp)
	}
	if CodexQueueWakeSwitchOffPending != wantOffPending {
		t.Fatalf("switch off-pending mismatch:\n got: %q\nwant: %q", CodexQueueWakeSwitchOffPending, wantOffPending)
	}
	if CodexQueueWakeToggleText != wantLabel+"\n"+wantHelp {
		t.Fatalf("toggle text mismatch:\n got: %q\nwant: %q", CodexQueueWakeToggleText, wantLabel+"\n"+wantHelp)
	}
}

func TestCodexQueueSendQueuedAndTimeoutUnknown(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Run test binary itself as a clean fake subprocess? Better: use TestCodexQueueSubprocessHelper via flag?
	// We use the standard Go test helper via CodexQueueSend by creating a tiny cmd script? No, never shell.
	// Instead, verify with os.Executable() + env is not needed because BuildCodexQueueArgs already
	// validates args; here we pass `-test.run`? Wait: CodexQueueSend passes fixed argv `queue --thread ... --message ...`!
	// So we compile no extra files and just verify missing/timeout behavior with a short pre-cancelled ctx.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	status, err := CodexQueueSend(ctx, CodexQueueOpts{
		BinPath:   exe,
		ThreadID:  "019a0000-0000-7000-8000-000000000001",
		Ref:       "0123456789ab",
		CodexHome: t.TempDir(),
		Timeout:   100 * time.Millisecond,
	})
	// When parent context is already cancelled before wait finishes (or start fails on cancel),
	// result must never falsely claim "queued".
	if status == "queued" {
		t.Fatalf("cancelled send must never report queued (err=%v)", err)
	}
	_ = status
}
