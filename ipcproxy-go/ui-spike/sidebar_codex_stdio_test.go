package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestCellLaunchSupportedOnOSCodexWindows(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	// Codex, OpenCode, and Grok direct stdio helpers do not wire a proxy/mesh, so they must stay OFF on Windows.
	if cellLaunchSupportedOnOS("codex", "windows") {
		t.Fatalf("expected cellLaunchSupportedOnOS(codex, windows) == false (unwired proxy/mesh)")
	}
	if !cellLaunchSupportedOnOS("codex", "linux") || !cellLaunchSupportedOnOS("codex", "darwin") {
		t.Fatalf("expected codex supported on linux and darwin as well")
	}
	if cellLaunchSupportedOnOS("grok", "windows") {
		t.Fatalf("expected grok disabled on windows (unwired proxy/mesh)")
	}
	if cellLaunchSupportedOnOS("opencode", "windows") {
		t.Fatalf("expected opencode disabled on windows (unwired proxy/mesh)")
	}
	if !cellLaunchSupportedOnOS("antigravity", "windows") {
		t.Fatalf("expected antigravity supported on windows")
	}

	// Verify Codex is hidden in Launch as cell menu on Windows even when the binary is present.
	ui := &UI{
		prefsDir: t.TempDir(),
		goosFn:   func() string { return "windows" },
		detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{ID: "claude-code", Name: "Claude Code", Installed: true},
				{ID: "codex", Name: "Codex", Installed: true, Version: "0.180.0"},
			}
		},
	}
	fakeCodex := filepath.Join(t.TempDir(), "codex.exe")
	if err := os.WriteFile(fakeCodex, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}
	ui.codexBinaryFn = func() (string, error) { return "", errors.New("not found") }
	withoutBin := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
	foundWithout := false
	for _, opt := range withoutBin.Programs {
		if opt.Program == sessionbackup.ProgramCodex {
			foundWithout = true
			if !opt.Disabled || opt.CanCarryOver || opt.DisabledReason == "" {
				t.Fatalf("expected Codex on Windows shown as disabled with reason, got %+v", opt)
			}
		}
	}
	if !foundWithout {
		t.Fatalf("expected Codex listed as disabled on Windows when installed, got %+v", withoutBin.Programs)
	}

	ui.codexBinaryFn = func() (string, error) { return fakeCodex, nil }
	withBin := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
	foundWith := false
	for _, opt := range withBin.Programs {
		if opt.Program == sessionbackup.ProgramCodex {
			foundWith = true
			if !opt.Disabled || opt.CanCarryOver || opt.DisabledReason == "" {
				t.Fatalf("expected Codex on Windows shown as disabled with reason even with binary present, got %+v", opt)
			}
		}
	}
	if !foundWith {
		t.Fatalf("expected Codex listed as disabled on Windows even when binary is available, got %+v", withBin.Programs)
	}

	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "win-codex-cell",
		HarnessKey: "codex",
	}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
		t.Fatalf("planSidebarCellLaunch(codex, windows) should refuse honestly on windows, got err=%v", err)
	}

	// Even with native a4sx.exe present and zero amdx.py, Codex remains disabled on Windows.
	installTestSidebarLaunchers(t, ui, true, false)
	withNative := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
	foundNative := false
	for _, opt := range withNative.Programs {
		if opt.Program == sessionbackup.ProgramCodex {
			foundNative = true
			if !opt.Disabled || opt.CanCarryOver || opt.DisabledReason == "" {
				t.Fatalf("expected Codex on Windows disabled even with native a4sx, got %+v", opt)
			}
		}
	}
	if !foundNative {
		t.Fatalf("expected Codex listed as disabled on Windows even with native a4sx, got %+v", withNative.Programs)
	}
	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "win-codex-cell",
		HarnessKey: "codex",
	}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
		t.Fatalf("planSidebarCellLaunch(codex, windows) with native a4sx should refuse on windows, got err=%v", err)
	}
}

func TestCodexStdioThreadIDPersistsAcrossStopAndRelaunch(t *testing.T) {
	dir := t.TempDir()
	fakeCodex := filepath.Join(dir, "codex.exe")
	if err := os.WriteFile(fakeCodex, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}

	var seenCfg []harness.CodexStdioConfig
	ui := &UI{
		prefsDir:      dir,
		goosFn:        func() string { return "windows" },
		codexBinaryFn: func() (string, error) { return fakeCodex, nil },
		startCodexStdioFn: func(_ context.Context, cfg harness.CodexStdioConfig) (codexStdioStarterSession, error) {
			seenCfg = append(seenCfg, cfg)
			tid := cfg.ThreadID
			if tid == "" {
				tid = "thr_persisted_abc123"
			}
			return &fakeCodexStdioSession{threadID: tid}, nil
		},
	}

	// First launch starts a new thread and persists its ID.
	if err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "my-codex-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	}); err != nil {
		t.Fatalf("first launch failed: %v", err)
	}
	if len(seenCfg) != 1 || seenCfg[0].ThreadID != "" {
		t.Fatalf("expected first launch with empty ThreadID, got %+v", seenCfg)
	}
	if got := loadSidebarCodexThreadID(dir, "my-codex-cell"); got != "thr_persisted_abc123" {
		t.Fatalf("expected persisted thread ID thr_persisted_abc123, got %q", got)
	}

	// Stop closes the session but keeps the persisted thread ID.
	if stopped := ui.stopSidebarCodexStdioCell("my-codex-cell"); !stopped {
		t.Fatalf("expected stopSidebarCodexStdioCell to report stopped=true")
	}
	if got := loadSidebarCodexThreadID(dir, "my-codex-cell"); got != "thr_persisted_abc123" {
		t.Fatalf("expected thread ID preserved after stop, got %q", got)
	}

	// Relaunch resumes the exact same thread ID.
	if err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "my-codex-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	}); err != nil {
		t.Fatalf("relaunch failed: %v", err)
	}
	if len(seenCfg) != 2 || seenCfg[1].ThreadID != "thr_persisted_abc123" {
		t.Fatalf("expected second launch to resume thr_persisted_abc123, got %+v", seenCfg)
	}
}

func TestCodexStdioApprovalForwardingStrict(t *testing.T) {
	dir := t.TempDir()
	fakeCodex := filepath.Join(dir, "codex.exe")
	if err := os.WriteFile(fakeCodex, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}

	var capturedCfg harness.CodexStdioConfig
	ui := &UI{
		prefsDir:      dir,
		goosFn:        func() string { return "windows" },
		codexBinaryFn: func() (string, error) { return fakeCodex, nil },
		startCodexStdioFn: func(_ context.Context, cfg harness.CodexStdioConfig) (codexStdioStarterSession, error) {
			capturedCfg = cfg
			return &fakeCodexStdioSession{threadID: "thr_approval_1"}, nil
		},
	}

	// 1. Without an approval handler, OnApproval must strictly refuse (never quietly allow).
	if err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "approval-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	}); err != nil {
		t.Fatalf("launch failed: %v", err)
	}
	if capturedCfg.ApprovalPolicy != "on-request" {
		t.Fatalf("expected ApprovalPolicy == on-request, got %q", capturedCfg.ApprovalPolicy)
	}
	if capturedCfg.OnApproval == nil {
		t.Fatalf("expected non-nil OnApproval handler that refuses by default")
	}
	res, rpcErr := capturedCfg.OnApproval("item/commandExecution/requestApproval", map[string]any{"command": "rm -rf /"})
	if res != nil || rpcErr == nil {
		t.Fatalf("expected strict refusal without approval handler, got res=%v rpcErr=%v", res, rpcErr)
	}

	// 2. With an approval handler configured, requests are forwarded strictly to it.
	forwardedMethod := ""
	ui.codexApprovalFn = func(method string, params map[string]any) (any, map[string]any) {
		forwardedMethod = method
		return nil, map[string]any{"code": -32000, "message": "denied by user"}
	}
	if err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "approval-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	}); err != nil {
		t.Fatalf("relaunch failed: %v", err)
	}
	_, rpcErr = capturedCfg.OnApproval("item/fileChange/requestApproval", map[string]any{"path": "README.md"})
	if forwardedMethod != "item/fileChange/requestApproval" {
		t.Fatalf("expected approval request forwarded, got method=%q", forwardedMethod)
	}
	if rpcErr == nil || rpcErr["message"] != "denied by user" {
		t.Fatalf("expected forwarded handler error preserved, got %v", rpcErr)
	}
}

func TestCodexStdioScrubsSecretsInLogsAndErrors(t *testing.T) {
	dir := t.TempDir()
	fakeCodex := filepath.Join(dir, "codex.exe")
	if err := os.WriteFile(fakeCodex, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}

	secretBearer := "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SUPERSECRET"
	secretSK := "sk-proj-VERY_SECRET_KEY_1234567890"
	secretEnv := "OPENAI_API_KEY=sk-secret-env-9876543210"

	var stderrBuf bytes.Buffer
	ui := &UI{
		prefsDir:      dir,
		goosFn:        func() string { return "windows" },
		codexBinaryFn: func() (string, error) { return fakeCodex, nil },
		codexStderr:   &stderrBuf,
		startCodexStdioFn: func(_ context.Context, cfg harness.CodexStdioConfig) (codexStdioStarterSession, error) {
			if cfg.Stderr != nil {
				_, _ = cfg.Stderr.Write([]byte("auth " + secretBearer + " key=" + secretSK + " " + secretEnv + "\n"))
			}
			return nil, errors.New("handshake failed: " + secretBearer + " " + secretSK)
		},
	}

	err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "scrub-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	})
	if err == nil {
		t.Fatalf("expected launch error")
	}
	for _, needle := range []string{"SUPERSECRET", "VERY_SECRET_KEY_1234567890", "sk-secret-env-9876543210"} {
		if strings.Contains(err.Error(), needle) {
			t.Fatalf("error leaked secret %q: %q", needle, err.Error())
		}
		if strings.Contains(stderrBuf.String(), needle) {
			t.Fatalf("stderr log leaked secret %q: %q", needle, stderrBuf.String())
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED]") || !strings.Contains(stderrBuf.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in scrubbed error=%q stderr=%q", err.Error(), stderrBuf.String())
	}
}

func TestResolveCodexBinaryWindowsRealNamesAndIsolatedHome(t *testing.T) {
	dir := t.TempDir()
	for _, wantName := range []string{
		"codex.exe",
		"codex-x86_64-pc-windows-msvc.exe",
		"codex-aarch64-pc-windows-msvc.exe",
	} {
		t.Run(wantName, func(t *testing.T) {
			binDir := t.TempDir()
			binPath := filepath.Join(binDir, wantName)
			if err := os.WriteFile(binPath, []byte("MZ"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir)
			ui := &UI{
				prefsDir: dir,
				goosFn:   func() string { return "windows" },
			}
			got, err := ui.resolveCodexBinary()
			if err != nil {
				t.Fatalf("resolveCodexBinary() failed for %s on PATH: %v", wantName, err)
			}
			if !strings.EqualFold(filepath.Base(got), wantName) {
				t.Fatalf("resolveCodexBinary() = %q, want %s", got, wantName)
			}
		})
	}

	// Verify CodexHome is strictly isolated under prefsDir/codex-cells/<cellName>.
	var gotHome string
	ui := &UI{
		prefsDir:      dir,
		goosFn:        func() string { return "windows" },
		codexBinaryFn: func() (string, error) { return filepath.Join(dir, "codex-x86_64-pc-windows-msvc.exe"), nil },
		startCodexStdioFn: func(_ context.Context, cfg harness.CodexStdioConfig) (codexStdioStarterSession, error) {
			gotHome = cfg.CodexHome
			return &fakeCodexStdioSession{threadID: "thr_iso_1"}, nil
		},
	}
	if err := ui.startSidebarCodexStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "iso-cell",
		HarnessKey: "codex",
		WorkDir:    dir,
	}); err != nil {
		t.Fatalf("startSidebarCodexStdioCell failed: %v", err)
	}
	wantHome := filepath.Join(dir, "codex-cells", "iso-cell")
	if gotHome != wantHome {
		t.Fatalf("CodexHome = %q, want isolated %q", gotHome, wantHome)
	}
}

type fakeCodexStdioSession struct {
	threadID string
	closed   bool
}

func (f *fakeCodexStdioSession) ThreadID() string { return f.threadID }
func (f *fakeCodexStdioSession) Close() error {
	f.closed = true
	return nil
}
