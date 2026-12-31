package harness

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Finding 4a: execGrokResume must not deadlock when stdout exceeds GrokLineMax.
func TestB4GrokResumeLargeStdoutNoDeadlock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake grok script")
	}
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "grok")
	// Emit > GrokLineMax (256 KiB) of output so a stalled reader would block the child pipe.
	script := "#!/usr/bin/env sh\n" +
		"printf '{\"sessionId\":\"%s\"}\\n' \"$2\"\n" +
		"dd if=/dev/zero bs=1024 count=1536 2>/dev/null | tr '\\0' 'X'\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := GrokWakeConfig{
		Enabled:   true,
		Bin:       fakeBin,
		SessionID: testGrokWakeSID,
		Timeout:   5 * time.Second,
	}
	res, err := GrokWakeSession(context.Background(), cfg, "a4sx: check inbox")
	if err != nil {
		t.Fatalf("large stdout should not deadlock or fail: %v", err)
	}
	if res.Method != "resume" || res.SessionID != testGrokWakeSID {
		t.Fatalf("unexpected res: %+v", res)
	}
}

// Finding 4b: GrokWakeSession must not panic on nil ctx and must reject flag-like prompts.
func TestB4GrokWakeNilCtxAndLeadingDashPrompt(t *testing.T) {
	cfg := GrokWakeConfig{
		Enabled:   true,
		Bin:       filepath.Join(t.TempDir(), "grok"),
		SessionID: testGrokWakeSID,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			return []byte(`{"sessionId":"` + testGrokWakeSID + `"}`), nil
		},
	}
	// Leading-dash prompt must be refused before spawning subprocess.
	_, err := GrokWakeSession(context.Background(), cfg, "--dangerously-skip-permissions")
	var re *RefusedErr
	if !errors.As(err, &re) || re.Kind != "bad_prompt" {
		t.Fatalf("leading-dash prompt: err=%v, want RefusedErr(bad_prompt)", err)
	}
	// Nil context must not panic.
	res, err := GrokWakeSession(nil, cfg, "a4sx: check inbox") //nolint:staticcheck
	if err != nil || res.Method != "resume" {
		t.Fatalf("nil ctx wake: res=%+v err=%v", res, err)
	}
}

// Finding 5: CursorWaker.Wake must not panic on nil ctx, and ResolveBin must reject control chars / leading '-'.
func TestB4CursorWakeNilCtxAndBadBinPath(t *testing.T) {
	for _, bad := range []string{"--evil", "-x", "/bin/foo\nbar", "/bin/foo\x00bar"} {
		w := &CursorWaker{BinPath: bad}
		if got, err := w.ResolveBin(); err == nil {
			t.Fatalf("ResolveBin(%q) = %q, nil; want error", bad, got)
		}
	}
	w := &CursorWaker{
		BinPath:   "/usr/local/bin/cursor-agent",
		ChatID:    "chat-b4-1",
		EnabledFn: func() bool { return true },
		Runner: cursorRunnerFunc(func(ctx context.Context, bin string, args []string) error {
			if ctx == nil {
				t.Fatal("runner received nil ctx")
			}
			return nil
		}),
	}
	if err := w.Wake(nil, "0123456789ab"); err != nil { //nolint:staticcheck
		t.Fatalf("Wake(nil, ref) failed: %v", err)
	}
}

type cursorRunnerFunc func(ctx context.Context, bin string, args []string) error

func (f cursorRunnerFunc) Run(ctx context.Context, bin string, args []string) error {
	return f(ctx, bin, args)
}
