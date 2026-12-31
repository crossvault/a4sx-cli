//go:build unix

package ccplugin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func setDetachedSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// TestRegisterWithClaudeCtxSIGINTAborts verifies B2: SIGINT during step 1 (even on reinstall=true
// where step 1 is the tolerated marketplace update) aborts registration immediately and never runs
// steps 2-3 or returns ok=true.
func TestRegisterWithClaudeCtxSIGINTAborts(t *testing.T) {
	stubDir, err := os.MkdirTemp(testTempRoot, "reg-sigint-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stubDir) })
	mktDir := filepath.Join(stubDir, "mkt")
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(stubDir, "steps.log")
	readyPath := filepath.Join(stubDir, "step1.ready")
	stubPath := filepath.Join(stubDir, "claude-sigint")
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> \"" + logPath + "\"\n" +
		"if [ \"$3\" = \"update\" ]; then\n" +
		"  echo ready > \"" + readyPath + "\"\n" +
		"  sleep 30\n" +
		"  exit 1\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_CLAUDE", stubPath)

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyPath); err == nil {
				_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	start := time.Now()
	ok, reinstalled, detail, regErr := RegisterWithClaudeCtxErr(context.Background(), mktDir, true)
	<-sent
	elapsed := time.Since(start)

	if ok {
		t.Fatalf("SIGINT must abort registration, got ok=true (reinstalled=%v detail=%q err=%v)", reinstalled, detail, regErr)
	}
	if !reinstalled || !errors.Is(regErr, ErrRegisterInterrupted) {
		t.Fatalf("SIGINT result: reinstalled=%v detail=%q err=%v, want reinstalled=true ErrRegisterInterrupted", reinstalled, detail, regErr)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("SIGINT abort took too long: %v", elapsed)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read steps.log: %v", err)
	}
	logStr := string(raw)
	if !strings.Contains(logStr, "plugin marketplace update a4sx") {
		t.Fatalf("steps.log missing step 1: %q", logStr)
	}
	if strings.Contains(logStr, "marketplace add") || strings.Contains(logStr, "plugin install") {
		t.Fatalf("SIGINT did not abort before steps 2-3; steps.log=%q", logStr)
	}
}

// TestRunPluginInstallSIGINTExits130 verifies B1: `plugin install claude-code` returns exit 130
// on SIGINT (matching Python amdx.py) and does not print TextPluginClaudeFailed or return 0.
func TestRunPluginInstallSIGINTExits130(t *testing.T) {
	stubDir, err := os.MkdirTemp(testTempRoot, "reg-cli-sigint-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stubDir) })
	t.Setenv("XDG_STATE_HOME", filepath.Join(stubDir, "state"))

	readyPath := filepath.Join(stubDir, "cli.ready")
	stubPath := filepath.Join(stubDir, "claude-cli-sigint")
	script := "#!/bin/sh\necho ready > \"" + readyPath + "\"\nsleep 30\nexit 0\n"
	if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_CLAUDE", stubPath)

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyPath); err == nil {
				_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	var stdout, stderr bytes.Buffer
	code := runPluginInstall([]string{"claude-code"}, &stdout, &stderr)
	<-sent

	if code != 130 {
		t.Fatalf("runPluginInstall on SIGINT returned exit %d, want 130 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("runPluginInstall on SIGINT should not print failed text; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
