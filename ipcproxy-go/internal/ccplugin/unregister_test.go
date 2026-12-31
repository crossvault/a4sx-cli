package ccplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeStubClaudeScript(t *testing.T, dir, logPath, mode string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, "fake-claude.cmd")
		var body string
		switch mode {
		case "ok":
			body = "@echo off\r\necho %*>>\"" + logPath + "\"\r\nexit /b 0\r\n"
		case "sleep":
			// Wait longer than the test context timeout using ping to loopback.
			body = "@echo off\r\nping -n 30 127.0.0.1 >nul\r\nexit /b 0\r\n"
		case "fail":
			body = "@echo off\r\necho permission denied removing plugin 1>&2\r\nexit /b 1\r\n"
		}
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatalf("write fake-claude.cmd: %v", err)
		}
		return p
	}
	p := filepath.Join(dir, "fake-claude")
	var body string
	switch mode {
	case "ok":
		body = "#!/bin/sh\necho \"$*\" >> \"" + logPath + "\"\nexit 0\n"
	case "sleep":
		body = "#!/bin/sh\nsleep 30\nexit 0\n"
	case "fail":
		body = "#!/bin/sh\necho \"permission denied removing plugin\" >&2\nexit 1\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake-claude: %v", err)
	}
	return p
}

func TestUnregisterFromClaudeCtxNotFound(t *testing.T) {
	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return "" }

	ok, detail := UnregisterFromClaudeCtx(context.Background())
	if ok || detail != "" {
		t.Fatalf("expected (false, \"\") when claude not found, got (%v, %q)", ok, detail)
	}
}

func TestUnregisterFromClaudeCtxHappyPath(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "invocations.log")
	stub := writeStubClaudeScript(t, tmp, logPath, "ok")

	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return stub }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok, detail := UnregisterFromClaudeCtx(ctx)
	if !ok || detail != "" {
		t.Fatalf("expected (true, \"\"), got (%v, %q)", ok, detail)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read invocations.log: %v", err)
	}
	logged := string(raw)
	if !strings.Contains(logged, "plugin uninstall a4sx-mesh@a4sx") {
		t.Errorf("missing plugin uninstall step in log:\n%s", logged)
	}
	if !strings.Contains(logged, "plugin marketplace remove a4sx") {
		t.Errorf("missing marketplace remove step in log:\n%s", logged)
	}
}

func TestUnregisterFromClaudeCtxTimeoutAndCancel(t *testing.T) {
	tmp := t.TempDir()
	stub := writeStubClaudeScript(t, tmp, filepath.Join(tmp, "unused.log"), "sleep")

	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return stub }

	t.Run("already_canceled_context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ok, detail := UnregisterFromClaudeCtx(ctx)
		if ok || detail == "" {
			t.Fatalf("expected (false, non-empty) on canceled ctx, got (%v, %q)", ok, detail)
		}
	})

	t.Run("deadline_exceeded_kills_child", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		ok, detail := UnregisterFromClaudeCtx(ctx)
		elapsed := time.Since(start)
		if ok || detail != "timeout" {
			t.Fatalf("expected (false, \"timeout\"), got (%v, %q)", ok, detail)
		}
		if elapsed > 10*time.Second {
			t.Fatalf("timeout did not bound child process: took %v", elapsed)
		}
	})
}

func setupInstalledPluginForUninstallTest(t *testing.T, stateDir string) {
	t.Helper()
	mktDir := filepath.Join(stateDir, "a4sx", pluginDirName, pluginName)
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatalf("mkdir plugin dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mktDir, ".mcp.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write .mcp.json: %v", err)
	}
}

func assertUnregisterNoticeOutput(t *testing.T, out string) {
	t.Helper()
	wantHeader := "The plugin files are removed, but Claude Code may still list the plugin. To remove it there, run:"
	wantUninstall := "  claude plugin uninstall " + pluginName + "@" + pluginMarketplace
	wantRemoveMkt := "  claude plugin marketplace remove " + pluginMarketplace
	for _, want := range []string{wantHeader, wantUninstall, wantRemoveMkt} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q; got:\n%s", want, out)
		}
	}
}

func TestRunPluginUninstallUnregisterFailed(t *testing.T) {
	tmp := t.TempDir()
	stub := writeStubClaudeScript(t, tmp, filepath.Join(tmp, "unused.log"), "fail")

	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return stub }

	// Text mode
	stateText := filepath.Join(tmp, "state-text")
	t.Setenv("XDG_STATE_HOME", stateText)
	setupInstalledPluginForUninstallTest(t, stateText)

	var stdout, stderr bytes.Buffer
	if rc := RunPlugin([]string{"uninstall", "claude-code"}, &stdout, &stderr); rc != 0 {
		t.Fatalf("text uninstall rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	assertUnregisterNoticeOutput(t, stdout.String())

	// JSON mode
	stateJSON := filepath.Join(tmp, "state-json")
	t.Setenv("XDG_STATE_HOME", stateJSON)
	setupInstalledPluginForUninstallTest(t, stateJSON)

	stdout.Reset()
	stderr.Reset()
	if rc := RunPlugin([]string{"uninstall", "claude-code", "--json"}, &stdout, &stderr); rc != 0 {
		t.Fatalf("json uninstall rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v (raw=%q)", err, stdout.String())
	}
	if payload["removed"] != true || payload["unregistered"] != false {
		t.Fatalf("unexpected flags in payload: %v", payload)
	}
	detail, _ := payload["unregister_detail"].(string)
	if strings.TrimSpace(detail) == "" {
		t.Fatalf("expected non-empty unregister_detail in --json, got %v", payload)
	}
}

func TestRunPluginUninstallClaudeNotFound(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PATH", filepath.Join(tmp, "empty-path"))

	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return "" }

	// Text mode
	stateText := filepath.Join(tmp, "state-text")
	t.Setenv("XDG_STATE_HOME", stateText)
	setupInstalledPluginForUninstallTest(t, stateText)

	var stdout, stderr bytes.Buffer
	if rc := RunPlugin([]string{"uninstall", "claude-code"}, &stdout, &stderr); rc != 0 {
		t.Fatalf("text uninstall rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	assertUnregisterNoticeOutput(t, stdout.String())

	// JSON mode
	stateJSON := filepath.Join(tmp, "state-json")
	t.Setenv("XDG_STATE_HOME", stateJSON)
	setupInstalledPluginForUninstallTest(t, stateJSON)

	stdout.Reset()
	stderr.Reset()
	if rc := RunPlugin([]string{"uninstall", "claude-code", "--json"}, &stdout, &stderr); rc != 0 {
		t.Fatalf("json uninstall rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v (raw=%q)", err, stdout.String())
	}
	if payload["removed"] != true || payload["unregistered"] != false {
		t.Fatalf("unexpected flags in payload: %v", payload)
	}
	detail, _ := payload["unregister_detail"].(string)
	if strings.TrimSpace(detail) == "" {
		t.Fatalf("expected non-empty unregister_detail in --json, got %v", payload)
	}
}
