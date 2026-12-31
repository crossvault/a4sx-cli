package status

import "testing"

func TestSelectFocusWindowAncestorResolution(t *testing.T) {
	const (
		hwndCode1     uintptr = 0x1001
		hwndCode2     uintptr = 0x1002
		hwndClaudeDsk uintptr = 0x2001
		hwndAgy       uintptr = 0x3001
		hwndTerminal  uintptr = 0x4001
		hwndExplorer  uintptr = 0x5001
	)

	cases := []struct {
		name        string
		windows     []visibleWindow
		startPID    uint32
		parentByPID map[uint32]uint32
		exeByPID    map[uint32]string
		cellName    string
		harness     string
		folderBase  string
		wantHWND    uintptr
	}{
		{
			name: "vscode_claude_resolves_to_code_even_when_claude_desktop_is_open",
			// Claude Desktop appears FIRST in EnumWindows order and even has cellName in its title;
			// the real ancestor chain code.exe -> node.exe -> claude.exe must still win.
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "devlaptop-cell01 - Claude"},
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
			},
			startPID: 2000,
			parentByPID: map[uint32]uint32{
				2000: 1500, // claude.exe -> node.exe
				1500: 1050, // node.exe -> code.exe (extensionHost)
				1050: 1000, // code.exe (extensionHost) -> code.exe (main)
				1000: 500,  // code.exe -> explorer.exe
				5000: 500,  // claude.exe (Desktop) -> explorer.exe
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				1000: "Code.exe",
				1050: "Code.exe",
				1500: "node.exe",
				2000: "claude.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude",
			folderBase: "agent-mdx",
			wantHWND:   hwndCode1,
		},
		{
			name: "vscode_claude_sibling_code_window_never_matches_claude_desktop",
			// Extension host code.exe (1050) has no visible window and its parent exited;
			// another code.exe (900) owns the VS Code window. Outermost GUI root is code.exe,
			// NOT claude.exe, so Claude Desktop (5000) must NOT win.
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "devlaptop-cell01 - Claude"},
				{hwnd: hwndCode1, pid: 900, exe: "Code.exe", title: "Welcome - Visual Studio Code"},
			},
			startPID: 2000,
			parentByPID: map[uint32]uint32{
				2000: 1500,
				1500: 1050,
				1050: 9999, // dead parent
				900:  500,
				5000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				900:  "Code.exe",
				1050: "Code.exe",
				1500: "node.exe",
				2000: "claude.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude",
			folderBase: "agent-mdx",
			wantHWND:   hwndCode1,
		},
		{
			name: "antigravity_language_server_resolves_to_antigravity_window",
			windows: []visibleWindow{
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
				{hwnd: hwndAgy, pid: 3000, exe: "Antigravity.exe", title: "agent-mdx - Antigravity"},
			},
			startPID: 3100,
			parentByPID: map[uint32]uint32{
				3100: 3000,
				3000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				1000: "Code.exe",
				3000: "Antigravity.exe",
				3100: "language_server_windows_x64.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-agy",
			harness:    "agy-attach",
			folderBase: "agent-mdx",
			wantHWND:   hwndAgy,
		},
		{
			name: "claude_desktop_worker_resolves_to_claude_desktop_window",
			windows: []visibleWindow{
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
			},
			startPID: 5050,
			parentByPID: map[uint32]uint32{
				5050: 5000,
				5000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				1000: "Code.exe",
				5000: "Claude.exe",
				5050: "Claude.exe",
			},
			cellName:   "cell-desktop",
			harness:    "claude",
			folderBase: "agent-mdx",
			wantHWND:   hwndClaudeDsk,
		},
		{
			name: "cli_claude_in_windows_terminal_resolves_to_terminal_host",
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
				{hwnd: hwndTerminal, pid: 4000, exe: "WindowsTerminal.exe", title: "PowerShell"},
			},
			startPID: 4200,
			parentByPID: map[uint32]uint32{
				4200: 4100, // claude.exe -> pwsh.exe
				4100: 4000, // pwsh.exe -> WindowsTerminal.exe
				4000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				4000: "WindowsTerminal.exe",
				4100: "pwsh.exe",
				4200: "claude.exe",
				5000: "Claude.exe",
			},
			cellName:   "cell-cli",
			harness:    "claude",
			folderBase: "",
			wantHWND:   hwndTerminal,
		},
		{
			name: "multiple_vscode_windows_same_pid_tiebreaks_by_folder_title",
			windows: []visibleWindow{
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "other-project - Visual Studio Code"},
				{hwnd: hwndCode2, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
			},
			startPID: 2000,
			parentByPID: map[uint32]uint32{
				2000: 1500,
				1500: 1000,
			},
			exeByPID: map[uint32]string{
				1000: "Code.exe",
				1500: "node.exe",
				2000: "claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude-vscode",
			folderBase: "agent-mdx",
			wantHWND:   hwndCode2,
		},
		{
			name: "deep_ancestor_chain_over_8_hops_resolves_to_code",
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "Visual Studio Code"},
			},
			startPID: 1012,
			parentByPID: map[uint32]uint32{
				1012: 1011, 1011: 1010, 1010: 1009, 1009: 1008,
				1008: 1007, 1007: 1006, 1006: 1005, 1005: 1004,
				1004: 1003, 1003: 1002, 1002: 1001, 1001: 1000,
			},
			exeByPID: map[uint32]string{
				1000: "Code.exe",
				1012: "claude.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude",
			folderBase: "",
			wantHWND:   hwndCode1,
		},
		{
			name: "fallback_when_pid_is_zero_uses_vscode_harness_not_claude_desktop",
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
			},
			startPID:    0,
			parentByPID: map[uint32]uint32{},
			exeByPID: map[uint32]string{
				1000: "Code.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude-vscode",
			folderBase: "agent-mdx",
			wantHWND:   hwndCode1,
		},
		{
			name: "fallback_when_pid_is_dead_uses_harness_and_title",
			windows: []visibleWindow{
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "other - Visual Studio Code"},
				{hwnd: hwndAgy, pid: 3000, exe: "Antigravity.exe", title: "agent-mdx - Antigravity"},
			},
			startPID: 99999, // dead PID not in process snapshot
			parentByPID: map[uint32]uint32{
				1000: 500,
				3000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				1000: "Code.exe",
				3000: "Antigravity.exe",
			},
			cellName:   "devlaptop-agy",
			harness:    "agy-attach",
			folderBase: "agent-mdx",
			wantHWND:   hwndAgy,
		},
		{
			name: "orphaned_headless_claude_cli_does_not_falsely_sibling_match_claude_desktop",
			windows: []visibleWindow{
				{hwnd: hwndClaudeDsk, pid: 5000, exe: "Claude.exe", title: "Claude"},
				{hwnd: hwndCode1, pid: 1000, exe: "Code.exe", title: "agent-mdx - Visual Studio Code"},
			},
			startPID: 2000, // orphaned claude.exe CLI (parent exited, no visible window of its own)
			parentByPID: map[uint32]uint32{
				2000: 88888, // dead parent
				1000: 500,
				5000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				1000: "Code.exe",
				2000: "claude.exe",
				5000: "Claude.exe",
			},
			cellName:   "devlaptop-cell01",
			harness:    "claude-vscode",
			folderBase: "agent-mdx",
			wantHWND:   hwndCode1,
		},
		{
			name: "cycle_in_parent_pid_map_terminates_cleanly_and_falls_back",
			windows: []visibleWindow{
				{hwnd: hwndAgy, pid: 3000, exe: "Antigravity.exe", title: "agent-mdx - Antigravity"},
			},
			startPID: 100,
			parentByPID: map[uint32]uint32{
				100: 200,
				200: 100, // 2-node cycle
			},
			exeByPID: map[uint32]string{
				100:  "node.exe",
				200:  "cmd.exe",
				3000: "Antigravity.exe",
			},
			cellName:   "devlaptop-agy",
			harness:    "agy-attach",
			folderBase: "agent-mdx",
			wantHWND:   hwndAgy,
		},
		{
			name: "self_loop_in_parent_pid_map_terminates_cleanly",
			windows: []visibleWindow{
				{hwnd: hwndExplorer, pid: 500, exe: "explorer.exe", title: "Program Manager"},
			},
			startPID: 100,
			parentByPID: map[uint32]uint32{
				100: 100,
			},
			exeByPID: map[uint32]string{
				100: "node.exe",
				500: "explorer.exe",
			},
			cellName:   "orphan-cell",
			harness:    "agy-attach",
			folderBase: "agent-mdx",
			wantHWND:   0,
		},
		{
			name: "stops_at_explorer_boundary_and_never_focuses_explorer",
			windows: []visibleWindow{
				{hwnd: hwndExplorer, pid: 500, exe: "explorer.exe", title: "File Explorer"},
			},
			startPID: 2000,
			parentByPID: map[uint32]uint32{
				2000: 500,
			},
			exeByPID: map[uint32]string{
				500:  "explorer.exe",
				2000: "node.exe",
			},
			cellName:   "cell01",
			harness:    "claude",
			folderBase: "repo",
			wantHWND:   0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := selectFocusWindow(
				tc.windows,
				tc.startPID,
				tc.parentByPID,
				tc.exeByPID,
				tc.cellName,
				tc.harness,
				tc.folderBase,
			)
			if got != tc.wantHWND {
				t.Fatalf("selectFocusWindow() = 0x%x, want 0x%x", got, tc.wantHWND)
			}
		})
	}
}

func TestExeMatchesHarnessSpecificity(t *testing.T) {
	if !exeMatchesHarness("Code.exe", "claude-vscode") {
		t.Errorf("Code.exe should match claude-vscode")
	}
	if !exeMatchesHarness("Code - Insiders.exe", "claude-vscode") {
		t.Errorf("Code - Insiders.exe should match claude-vscode")
	}
	if exeMatchesHarness("Claude.exe", "claude-vscode") {
		t.Errorf("Claude.exe (Claude Desktop) must NOT match claude-vscode")
	}
	if !exeMatchesHarness("Claude.exe", "claude-desktop") {
		t.Errorf("Claude.exe should match claude-desktop")
	}
	if exeMatchesHarness("Code.exe", "claude-desktop") {
		t.Errorf("Code.exe must NOT match claude-desktop")
	}
}
