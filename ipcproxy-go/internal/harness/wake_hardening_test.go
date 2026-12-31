package harness

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWakeTurnLimitFromEnv(t *testing.T) {
	if got := WakeTurnLimitFromEnv(func(string) string { return "" }); got != 2*time.Hour {
		t.Fatalf("default turn limit = %v, want 2h", got)
	}
	if got := WakeTurnLimitFromEnv(func(string) string { return "90m" }); got != 90*time.Minute {
		t.Fatalf("duration turn limit = %v, want 90m", got)
	}
	if got := WakeTurnLimitFromEnv(func(string) string { return "120" }); got != 120*time.Second {
		t.Fatalf("seconds turn limit = %v, want 120s", got)
	}
	if got := WakeTurnLimitFromEnv(func(string) string { return "bogus" }); got != 2*time.Hour {
		t.Fatalf("invalid turn limit = %v, want 2h fallback", got)
	}
}

func TestCursorExecRunnerSanitizesEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stand-in")
	}
	t.Setenv("A4SX_CELL_SECRET", "top-secret-cell-val")
	t.Setenv("AGENT_MDX_KEY", "top-secret-mdx-val")
	t.Setenv("EMIT_TOKEN_FILE", "/tmp/secret-emit-tok")
	t.Setenv("XAI_API_KEY", "xai-secret-val")
	t.Setenv("OPENAI_API_KEY", "openai-secret-val")
	t.Setenv("ANTHROPIC_API_KEY", "anthropic-secret-val")
	t.Setenv("AMDX_LEGACY_SECRET", "legacy-secret-val")

	dir := t.TempDir()
	envOut := filepath.Join(dir, "env.txt")
	bin := filepath.Join(dir, "fake-cursor-agent")
	script := "#!/usr/bin/env sh\nenv > '" + envOut + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (CursorExecRunner{}).Run(context.Background(), bin, []string{"-p"}); err != nil {
		t.Fatalf("CursorExecRunner.Run: %v", err)
	}
	raw, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, leaked := range []string{
		"A4SX_CELL_SECRET=",
		"AGENT_MDX_KEY=",
		"EMIT_TOKEN_FILE=",
		"XAI_API_KEY=",
		"OPENAI_API_KEY=",
		"ANTHROPIC_API_KEY=",
		"AMDX_LEGACY_SECRET=",
	} {
		if strings.Contains(got, leaked) {
			t.Fatalf("cursor-agent inherited sensitive env var %q", leaked)
		}
	}
}

func TestCursorExecRunnerPostStartFailureIsNotKnown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stand-in")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fail-cursor-agent")
	if err := os.WriteFile(bin, []byte("#!/usr/bin/env sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := (CursorExecRunner{}).Run(context.Background(), bin, []string{"-p"})
	var re *RefusedErr
	var ue *UncertainErr
	if errors.As(err, &re) {
		t.Fatalf("broken cursor run must never return RefusedErr, got %v", err)
	}
	if !errors.As(err, &ue) || ue.Kind != "not_known" {
		t.Fatalf("broken cursor run err = %v, want UncertainErr(not_known)", err)
	}
}

func TestCodexExecResumeDoesNotKillAt10s(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stand-in")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "done.marker")
	bin := filepath.Join(dir, "slow-codex")
	script := "#!/usr/bin/env sh\nsleep 12\nprintf 'completed' > '" + marker + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CodexExecResume(context.Background(), bin, "thr_long_turn_01", "pointer", 0); err != nil {
		t.Fatalf("CodexExecResume killed slow turn: %v", err)
	}
	b, err := os.ReadFile(marker)
	if err != nil || string(b) != "completed" {
		t.Fatalf("marker file not written: err=%v content=%q", err, string(b))
	}
}
