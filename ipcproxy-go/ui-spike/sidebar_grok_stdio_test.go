package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

type fakeGrokStdioSession struct {
	sessionID string
	closed    bool
}

func (f *fakeGrokStdioSession) SessionID() string { return f.sessionID }
func (f *fakeGrokStdioSession) Close() error      { f.closed = true; return nil }

func TestSidebarGrokStdioWindowsPlanAndResume(t *testing.T) {
	prefs := t.TempDir()
	var seen []harness.GrokStdioConfig
	var active *fakeGrokStdioSession
	var stderrBuf bytes.Buffer

	ui := &UI{
		prefsDir:   prefs,
		goosFn:     func() string { return "windows" },
		grokStderr: &stderrBuf,
		grokBinaryFn: func() (string, error) {
			return `C:\Users\exampleuser\AppData\Local\Microsoft\WinGet\Links\grok.exe`, nil
		},
		startGrokStdioFn: func(_ context.Context, cfg harness.GrokStdioConfig) (grokStdioStarterSession, error) {
			seen = append(seen, cfg)
			sid := cfg.SessionID
			if sid == "" {
				sid = "ses_win_grok_1"
			}
			active = &fakeGrokStdioSession{sessionID: sid}
			return active, nil
		},
	}

	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
		t.Fatalf("expected planSidebarCellLaunch(grok, windows) to refuse honestly on windows, got err=%v", err)
	}

	// Even with native a4sx.exe present, Grok launch on Windows stays disabled (no proxy/mesh wired).
	installTestSidebarLaunchers(t, ui, true, false)
	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
		t.Fatalf("expected planSidebarCellLaunch(grok, windows) with native a4sx to refuse on windows, got err=%v", err)
	}
	if err := ui.execSidebarLaunchCell(context.Background(), SidebarCellExecRequest{
		WorkDir:    t.TempDir(),
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
		t.Fatalf("expected execSidebarLaunchCell(grok, windows) to refuse on windows, got err=%v", err)
	}
	// Direct stdio helper still starts/stops/resumes cleanly in isolation.
	if err := ui.startSidebarGrokStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err != nil {
		t.Fatalf("startSidebarGrokStdioCell: %v", err)
	}
	if len(seen) != 1 || seen[0].SessionID != "" {
		t.Fatalf("expected fresh session on first direct start, got %+v", seen)
	}
	if !ui.stopSidebarGrokStdioCell("grok-cell-1") {
		t.Fatalf("expected stopSidebarGrokStdioCell to close session")
	}

	if err := ui.startSidebarGrokStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err != nil {
		t.Fatalf("resume launch after native start: %v", err)
	}
	if len(seen) != 2 || seen[1].SessionID != "ses_win_grok_1" {
		t.Fatalf("expected second launch to resume ses_win_grok_1, got %+v", seen)
	}
	return
}

func TestSidebarGrokStdioFirstLaunchAndStopResume(t *testing.T) {
	prefs := t.TempDir()
	var seen []harness.GrokStdioConfig
	var active *fakeGrokStdioSession
	var stderrBuf bytes.Buffer
	ui := &UI{
		prefsDir:   prefs,
		goosFn:     func() string { return "windows" },
		grokStderr: &stderrBuf,
		grokBinaryFn: func() (string, error) {
			return `C:\Users\exampleuser\AppData\Local\Microsoft\WinGet\Links\grok.exe`, nil
		},
		startGrokStdioFn: func(_ context.Context, cfg harness.GrokStdioConfig) (grokStdioStarterSession, error) {
			seen = append(seen, cfg)
			sid := cfg.SessionID
			if sid == "" {
				sid = "ses_win_grok_1"
			}
			active = &fakeGrokStdioSession{sessionID: sid}
			return active, nil
		},
	}

	if err := ui.startSidebarGrokStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err != nil {
		t.Fatalf("first launch: %v", err)
	}
	if len(seen) != 1 || seen[0].SessionID != "" {
		t.Fatalf("expected fresh session on first launch, got %+v", seen)
	}

	// Verify strict fail-closed approval forwarding.
	res, rpcErr := seen[0].OnApproval("session/request_permission", map[string]any{"tool": "bash"})
	if res != nil || rpcErr == nil || rpcErr["code"] != -32601 {
		t.Fatalf("expected fail-closed -32601, got res=%#v err=%#v", res, rpcErr)
	}

	// Verify stderr scrubbing.
	_, _ = seen[0].Stderr.Write([]byte("GROK_API_KEY=leakme_grok\n"))
	if strings.Contains(stderrBuf.String(), "leakme_grok") {
		t.Fatalf("stderr leaked secret: %q", stderrBuf.String())
	}

	if err := ui.stopSidebarCell(context.Background(), "this computer", "grok-cell-1"); err != nil {
		t.Fatalf("stopSidebarCell: %v", err)
	}
	if !active.closed {
		t.Fatal("expected active session to be closed on stop")
	}

	if err := ui.startSidebarGrokStdioCell(context.Background(), SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err != nil {
		t.Fatalf("second launch: %v", err)
	}
	if len(seen) != 2 || seen[1].SessionID != "ses_win_grok_1" {
		t.Fatalf("expected resumed session ses_win_grok_1, got %+v", seen)
	}
}

func TestSidebarGrokStdioMissingBinaryReturnsError(t *testing.T) {
	ui := &UI{
		goosFn:       func() string { return "windows" },
		grokBinaryFn: func() (string, error) { return "", errors.New("not found") },
	}
	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "grok-cell-1",
		HarnessKey: "grok",
	}); err == nil {
		t.Fatal("expected error when grok binary is missing")
	}
}
