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

// #143 SHOULD 4: the pre-start refusal texts are matched in stderr only. If the model's own words
// on stdout contain them, the run had started and must count as started (UncertainErr).
func TestCodexExecResumeRefusalTextsOnStdoutCountAsStarted(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()
	for i, text := range []string{"Missing environment variable: OPENAI_API_KEY.", CodexNonGitStderrNeedle} {
		var bin string
		if runtime.GOOS == "windows" {
			bin = filepath.Join(dir, "fake-codex-stdout"+string(rune('a'+i))+".cmd")
			if err := os.WriteFile(bin, []byte("@echo off\r\necho The model says: "+text+"\r\nexit /b 1\r\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			bin = filepath.Join(dir, "fake-codex-stdout"+string(rune('a'+i)))
			if err := os.WriteFile(bin, []byte("#!/usr/bin/env sh\necho 'The model says: "+text+"'\nexit 1\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		err := CodexExecResumeWithOpts(context.Background(), CodexExecResumeOpts{
			BinPath:   bin,
			ThreadID:  "thr_stdout_0001",
			Text:      "pointer",
			Timeout:   5 * time.Second,
			CodexHome: home,
		})
		var nge *CodexNonGitDirErr
		if errors.As(err, &nge) || errors.Is(err, ErrCodexMissingEnv) {
			t.Fatalf("stdout text %q must not be read as a pre-start refusal, got %v", text, err)
		}
		var ue *UncertainErr
		if !errors.As(err, &ue) {
			t.Fatalf("stdout text %q: run must count as started (UncertainErr), got %T %v", text, err, err)
		}
	}
}
