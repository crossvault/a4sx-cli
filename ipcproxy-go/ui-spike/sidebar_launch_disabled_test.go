package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestNonClaudeCellLaunchDisabledAllOSes(t *testing.T) {
	if allowNonClaudeCellLaunch {
		t.Fatalf("allowNonClaudeCellLaunch must be false on app-018")
	}

	oses := []string{"windows", "darwin", "linux"}
	disabledPrograms := []struct {
		key  string
		name string
	}{
		{key: "codex", name: sessionbackup.ProgramCodex},
		{key: "grok", name: sessionbackup.ProgramGrok},
		{key: "opencode", name: sessionbackup.ProgramOpenCode},
	}

	for _, goos := range oses {
		goos := goos
		t.Run(goos, func(t *testing.T) {
			if !cellLaunchSupportedOnOS("claude", goos) {
				t.Fatalf("claude cell launch must remain supported on %s", goos)
			}

			u := &UI{
				goosFn: func() string { return goos },
				detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
					return []status.HarnessInfo{
						{ID: "claude-code", Name: "Claude Code", Installed: true},
						{ID: "codex", Name: "Codex", Installed: true},
						{ID: "grok", Name: "Grok", Installed: true},
						{ID: "opencode", Name: "OpenCode", Installed: true},
					}
				},
			}

			// Menu (ListLaunchProgramsForChat) must not offer codex, grok, or opencode.
			menu := u.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
			for _, opt := range menu.Programs {
				for _, dp := range disabledPrograms {
					if opt.HarnessKey == dp.key {
						t.Fatalf("menu on %s must not offer %s", goos, dp.key)
					}
				}
			}

			// cellLaunchSupportedOnOS and direct LaunchChatAsCell must refuse all three.
			for _, dp := range disabledPrograms {
				if cellLaunchSupportedOnOS(dp.key, goos) {
					t.Fatalf("cellLaunchSupportedOnOS(%q, %s) must be false", dp.key, goos)
				}
				res := u.LaunchChatAsCell(SidebarLaunchRequest{
					ChatID:        "chat-1",
					SourceProgram: sessionbackup.ProgramClaudeCode,
					TargetProgram: dp.name,
				})
				if res.OK {
					t.Fatalf("LaunchChatAsCell(%q) on %s must be refused", dp.name, goos)
				}
				if !res.OldChatPreserved {
					t.Fatalf("LaunchChatAsCell(%q) on %s must preserve old chat", dp.name, goos)
				}
				if res.NeedsFirstLaunchConsent {
					t.Fatalf("LaunchChatAsCell(%q) on %s should refuse before consent prompt", dp.name, goos)
				}
			}
		})
	}
}
