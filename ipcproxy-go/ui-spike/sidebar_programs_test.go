package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestSidebarProgramsInstalledOnlyOriginFirstAndNotes(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	t.Run("installed_only_excludes_missing_and_unsupported_harnesses", func(t *testing.T) {
		var forceCalls atomic.Int32
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, force bool) []status.HarnessInfo {
				if force {
					forceCalls.Add(1)
				}
				return []status.HarnessInfo{
					{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.0"},
					{ID: "claude-desktop", Name: "Claude Desktop", Installed: true},
					{ID: "chatgpt", Name: "ChatGPT", Installed: true},
					{ID: "cursor", Name: "Cursor", Installed: true},
					{ID: "codex", Name: "Codex", Installed: true, Version: "0.42.0"},
					{ID: "opencode", Name: "OpenCode", Installed: false},
					{ID: "grok", Name: "Grok Build", Installed: false},
					{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.9.0"},
				}
			},
		}

		installTestSidebarLaunchers(t, ui, true, true)
		got := ui.ListLaunchProgramsForChat("Codex")
		if forceCalls.Load() != 1 {
			t.Fatalf("expected 1 fresh force probe, got %d", forceCalls.Load())
		}
		if got.Refreshing {
			t.Fatalf("expected Refreshing=false on cold synchronous probe")
		}
		if got.OriginProgram != sessionbackup.ProgramCodex {
			t.Fatalf("OriginProgram=%q, want %q", got.OriginProgram, sessionbackup.ProgramCodex)
		}
		if len(got.Programs) != 3 {
			t.Fatalf("expected 3 installed supported programs, got %d: %+v", len(got.Programs), got.Programs)
		}

		// Origin program MUST be first with IsOrigin=true and empty CarryOverNote.
		if got.Programs[0].Program != sessionbackup.ProgramCodex || !got.Programs[0].IsOrigin || got.Programs[0].CarryOverNote != "" {
			t.Fatalf("expected Codex first as origin with empty note, got %+v", got.Programs[0])
		}

		// Remaining installed programs follow in canonical order with one crisp grey line each.
		if got.Programs[1].Program != sessionbackup.ProgramClaudeCode || got.Programs[1].IsOrigin {
			t.Fatalf("expected Claude Code second (non-origin), got %+v", got.Programs[1])
		}
		if got.Programs[1].CarryOverNote != SidebarCarryOverNoteNewChat {
			t.Fatalf("Claude Code CarryOverNote=%q, want %q", got.Programs[1].CarryOverNote, SidebarCarryOverNoteNewChat)
		}

		if got.Programs[2].Program != sessionbackup.ProgramAntigravity || got.Programs[2].IsOrigin {
			t.Fatalf("expected Antigravity third (non-origin), got %+v", got.Programs[2])
		}
		if got.Programs[2].CarryOverNote != sessionbackup.LimitationNoteAntigravity {
			t.Fatalf("Antigravity CarryOverNote=%q, want %q", got.Programs[2].CarryOverNote, sessionbackup.LimitationNoteAntigravity)
		}
	})

	t.Run("all_five_installed_origin_always_first_and_all_notes_single_line", func(t *testing.T) {
		allInstalled := []status.HarnessInfo{
			{ID: "antigravity", Name: "Antigravity", Installed: true},
			{ID: "grok", Name: "Grok Build", Installed: true},
			{ID: "opencode", Name: "OpenCode", Installed: true},
			{ID: "codex", Name: "Codex", Installed: true},
			{ID: "claude-code", Name: "Claude Code", Installed: true},
		}

		cases := []struct {
			inputOrigin string
			wantOrigin  string
		}{
			{"claude", sessionbackup.ProgramClaudeCode},
			{"codex", sessionbackup.ProgramCodex},
			{"opencode", sessionbackup.ProgramOpenCode},
			{"grok build", sessionbackup.ProgramGrok},
			{"agy", sessionbackup.ProgramAntigravity},
		}

		expectedNotes := map[string]string{
			sessionbackup.ProgramClaudeCode:  SidebarCarryOverNoteNewChat,
			sessionbackup.ProgramCodex:       SidebarCarryOverNoteNewChat,
			sessionbackup.ProgramOpenCode:    sessionbackup.LimitationNoteOpenCode,
			sessionbackup.ProgramGrok:        sessionbackup.LimitationNoteGrok,
			sessionbackup.ProgramAntigravity: sessionbackup.LimitationNoteAntigravity,
		}

		for _, tc := range cases {
			ui := &UI{
				prefsDir: t.TempDir(),
				goosFn:   func() string { return "linux" },
				detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
					return allInstalled
				},
			}
			installTestSidebarLaunchers(t, ui, true, true)
			got := ui.ListLaunchProgramsForChat(tc.inputOrigin)
			wantLen := 5
			if tc.wantOrigin == sessionbackup.ProgramAntigravity {
				wantLen = 4 // Antigravity -> Codex pair is omitted (not a verbatim restore).
			}
			if len(got.Programs) != wantLen {
				t.Fatalf("origin=%q: expected %d programs, got %d", tc.inputOrigin, wantLen, len(got.Programs))
			}
			if got.Programs[0].Program != tc.wantOrigin || !got.Programs[0].IsOrigin || got.Programs[0].CarryOverNote != "" {
				t.Fatalf("origin=%q: first entry = %+v, want origin %q with empty note", tc.inputOrigin, got.Programs[0], tc.wantOrigin)
			}
			for i := 1; i < len(got.Programs); i++ {
				opt := got.Programs[i]
				if opt.IsOrigin {
					t.Fatalf("origin=%q: non-first entry %+v has IsOrigin=true", tc.inputOrigin, opt)
				}
				wantNote := expectedNotes[opt.Program]
				if opt.CarryOverNote != wantNote {
					t.Fatalf("origin=%q, target=%q: CarryOverNote=%q, want %q", tc.inputOrigin, opt.Program, opt.CarryOverNote, wantNote)
				}
				if strings.Contains(opt.CarryOverNote, "\n") {
					t.Fatalf("target=%q: CarryOverNote must be a single line, got %q", opt.Program, opt.CarryOverNote)
				}
			}
		}
	})

	t.Run("origin_not_installed_omits_origin_and_keeps_installed_targets", func(t *testing.T) {
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return []status.HarnessInfo{
					{ID: "claude-code", Name: "Claude Code", Installed: false},
					{ID: "codex", Name: "Codex", Installed: true},
					{ID: "grok", Name: "Grok Build", Installed: true},
				}
			},
		}

		installTestSidebarLaunchers(t, ui, true, true)
		got := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		if len(got.Programs) != 2 {
			t.Fatalf("expected 2 installed programs, got %d: %+v", len(got.Programs), got.Programs)
		}
		if got.Programs[0].Program != sessionbackup.ProgramCodex || got.Programs[0].IsOrigin {
			t.Fatalf("expected Codex (non-origin) first, got %+v", got.Programs[0])
		}
		if got.Programs[0].CarryOverNote != SidebarCarryOverNoteNewChat {
			t.Fatalf("Codex CarryOverNote=%q, want %q", got.Programs[0].CarryOverNote, SidebarCarryOverNoteNewChat)
		}
		if got.Programs[1].Program != sessionbackup.ProgramGrok || got.Programs[1].IsOrigin {
			t.Fatalf("expected Grok (non-origin) second, got %+v", got.Programs[1])
		}
	})

	t.Run("cached_fast_path_and_background_fresh_refresh_on_menu_open", func(t *testing.T) {
		var mu sync.Mutex
		probeCount := 0
		releaseSecondProbe := make(chan struct{})
		secondProbeStarted := make(chan struct{})

		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			snap: &status.Snapshot{
				HostSetup: &status.HostSetup{
					Harnesses: []status.HarnessInfo{
						{ID: "claude-code", Name: "Claude Code", Installed: true},
					},
				},
			},
			detectHarnessesFn: func(_ context.Context, force bool) []status.HarnessInfo {
				if !force {
					t.Errorf("expected force=true on fresh sidebar probe")
				}
				mu.Lock()
				probeCount++
				n := probeCount
				mu.Unlock()

				if n == 1 {
					close(secondProbeStarted)
					<-releaseSecondProbe
					return []status.HarnessInfo{
						{ID: "claude-code", Name: "Claude Code", Installed: true},
						{ID: "codex", Name: "Codex", Installed: true},
					}
				}
				return []status.HarnessInfo{
					{ID: "claude-code", Name: "Claude Code", Installed: true},
					{ID: "codex", Name: "Codex", Installed: true},
					{ID: "antigravity", Name: "Antigravity", Installed: true},
				}
			},
		}

		installTestSidebarLaunchers(t, ui, true, true)

		// Menu open #1: returns snapshot-seeded cache instantly with Refreshing=true while probing fresh in background.
		first := ui.ListLaunchProgramsForChat("Claude Code")
		if !first.Refreshing {
			t.Fatalf("expected Refreshing=true on instant cached fast-path")
		}
		if len(first.Programs) != 1 || first.Programs[0].Program != sessionbackup.ProgramClaudeCode {
			t.Fatalf("expected cached [Claude Code] immediately, got %+v", first.Programs)
		}

		select {
		case <-secondProbeStarted:
		case <-time.After(2 * time.Second):
			t.Fatalf("background probe did not start")
		}

		// Calling again while refresh is in flight coalesces without spawning a second probe.
		whileInFlight := ui.ListLaunchProgramsForChat("Claude Code")
		if !whileInFlight.Refreshing {
			t.Fatalf("expected Refreshing=true while background probe is still running")
		}
		mu.Lock()
		gotCount := probeCount
		mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("expected coalesced probe count=1 while in flight, got %d", gotCount)
		}

		// Complete background probe #1 and wait for its completion channel.
		ui.sidebarPrograms.mu.Lock()
		ch1 := ui.sidebarPrograms.refreshCh
		ui.sidebarPrograms.mu.Unlock()
		close(releaseSecondProbe)
		select {
		case <-ch1:
		case <-time.After(2 * time.Second):
			t.Fatalf("background probe #1 did not finish")
		}

		// Re-query delivers the newly streamed result with Refreshing=false (now includes Codex!).
		afterBg := ui.ListLaunchProgramsForChat("Claude Code")
		if afterBg.Refreshing {
			t.Fatalf("expected Refreshing=false when delivering completed fresh probe")
		}
		if len(afterBg.Programs) != 2 || afterBg.Programs[1].Program != sessionbackup.ProgramCodex {
			t.Fatalf("expected [Claude Code, Codex] after refresh, got %+v", afterBg.Programs)
		}

		// Menu open #2 triggers a fresh probe again (instant cached fast-path + Refreshing=true).
		secondOpen := ui.ListLaunchProgramsForChat("Claude Code")
		if !secondOpen.Refreshing {
			t.Fatalf("expected Refreshing=true on subsequent menu open")
		}
		ui.sidebarPrograms.mu.Lock()
		ch2 := ui.sidebarPrograms.refreshCh
		ui.sidebarPrograms.mu.Unlock()
		select {
		case <-ch2:
		case <-time.After(2 * time.Second):
			t.Fatalf("background probe #2 did not finish")
		}

		final := ui.ListLaunchProgramsForChat("Claude Code")
		if final.Refreshing {
			t.Fatalf("expected Refreshing=false after probe #2 completed")
		}
		if len(final.Programs) != 3 || final.Programs[2].Program != sessionbackup.ProgramAntigravity {
			t.Fatalf("expected 3 programs including Antigravity after probe #2, got %+v", final.Programs)
		}
	})

	t.Run("nil_ui_and_empty_installed_return_non_nil_slice", func(t *testing.T) {
		var nilUI *UI
		res := nilUI.ListLaunchProgramsForChat("Claude Code")
		if res.Programs == nil || len(res.Programs) != 0 {
			t.Fatalf("expected non-nil empty slice for nil UI, got %#v", res.Programs)
		}

		emptyUI := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return nil
			},
		}
		res2 := emptyUI.ListLaunchProgramsForChat("Claude Code")
		if res2.Programs == nil || len(res2.Programs) != 0 {
			t.Fatalf("expected non-nil empty slice when nothing installed, got %#v", res2.Programs)
		}
	})
}

func TestSidebarProgramsExcludesUnlaunchablePrograms(t *testing.T) {
	allInstalled := []status.HarnessInfo{
		{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.0"},
		{ID: "codex", Name: "Codex", Installed: true, Version: "0.42.0"},
		{ID: "opencode", Name: "OpenCode", Installed: true, Version: "2.0.0"},
		{ID: "grok", Name: "Grok Build", Installed: true, Version: "0.5.0"},
		{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.9.0"},
	}

	programNames := func(list LaunchProgramList) []string {
		out := make([]string, 0, len(list.Programs))
		for _, p := range list.Programs {
			out = append(out, p.Program)
		}
		return out
	}

	t.Run("native_only_without_python_shows_only_claude_code", func(t *testing.T) {
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		installTestSidebarLaunchers(t, ui, true, false)

		got := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		want := []string{sessionbackup.ProgramClaudeCode}
		if strings.Join(programNames(got), ",") != strings.Join(want, ",") {
			t.Fatalf("programs = %v, want %v (non-Claude must be hidden without amdx.py)", programNames(got), want)
		}
	})

	t.Run("missing_script_or_python_excludes_non_claude", func(t *testing.T) {
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		_, _, scriptPath, _ := installTestSidebarLaunchers(t, ui, true, true)
		if err := os.Remove(scriptPath); err != nil {
			t.Fatalf("remove fake script: %v", err)
		}
		// Verify missing Python executable with an existing script also hides non-Claude programs.
		otherScript := filepath.Join(t.TempDir(), "amdx.py")
		if err := os.WriteFile(otherScript, []byte("# fake\n"), 0o600); err != nil {
			t.Fatalf("write other script: %v", err)
		}
		writeTestMCPConfig(t, ui.prefsDir, "/nonexistent/python3", otherScript)

		got := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		want := []string{sessionbackup.ProgramClaudeCode}
		if strings.Join(programNames(got), ",") != strings.Join(want, ",") {
			t.Fatalf("programs = %v, want %v when amdx.py/python missing", programNames(got), want)
		}
	})

	t.Run("no_native_and_no_python_returns_empty", func(t *testing.T) {
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		got := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		if got.Programs == nil || len(got.Programs) != 0 {
			t.Fatalf("programs = %#v, want empty non-nil slice when no launcher exists", got.Programs)
		}
	})

	t.Run("python_only_shows_all_five_on_linux", func(t *testing.T) {
		ui := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "linux" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		installTestSidebarLaunchers(t, ui, false, true)

		got := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		if !allowNonClaudeCellLaunch {
			want := []string{sessionbackup.ProgramClaudeCode, sessionbackup.ProgramAntigravity}
			if strings.Join(programNames(got), ",") != strings.Join(want, ",") {
				t.Fatalf("programs = %v, want %v when !allowNonClaudeCellLaunch", programNames(got), want)
			}
			return
		}
		if len(got.Programs) != 5 {
			t.Fatalf("programs = %v, want all 5 with Python amdx.py on linux", programNames(got))
		}
	})

	t.Run("os_gating_filters_unlaunchable_programs", func(t *testing.T) {
		winUI := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "windows" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		// Install Windows-shaped .exe launcher stub in .mcp.json so Windows validation passes.
		winDir := t.TempDir()
		winPy := filepath.Join(winDir, "python.exe")
		winScript := filepath.Join(winDir, "amdx.py")
		if err := os.WriteFile(winPy, []byte("MZ"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(winScript, []byte("# fake"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeTestMCPConfig(t, winUI.prefsDir, winPy, winScript)

		winUI.codexBinaryFn = func() (string, error) { return "", os.ErrNotExist }
		winUI.openCodeBinaryFn = func() (string, error) { return "", os.ErrNotExist }
		winUI.grokBinaryFn = func() (string, error) { return "", os.ErrNotExist }
		winGot := winUI.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		wantWin := []string{
			sessionbackup.ProgramClaudeCode,
			sessionbackup.ProgramCodex,
			sessionbackup.ProgramOpenCode,
			sessionbackup.ProgramGrok,
		}
		if !allowNonClaudeCellLaunch {
			wantWin = []string{sessionbackup.ProgramClaudeCode}
		}
		if strings.Join(programNames(winGot), ",") != strings.Join(wantWin, ",") {
			t.Fatalf("windows programs (python-only) = %v, want %v", programNames(winGot), wantWin)
		}
		for _, opt := range winGot.Programs {
			if opt.Program == sessionbackup.ProgramClaudeCode {
				if opt.Disabled {
					t.Fatalf("%q should be enabled on Windows with amdx.py present, got %+v", opt.Program, opt)
				}
			} else if !opt.Disabled || !strings.Contains(strings.ToLower(opt.DisabledReason), "cannot be launched on windows") {
				t.Fatalf("%q should be disabled on Windows until stdio proxy/mesh is wired, got %+v", opt.Program, opt)
			}
		}

		// With native a4sx present alongside Python amdx.py, Windows also includes Antigravity
		// via `a4sx agy-plugin attach`. Claude Code and Antigravity are enabled; Codex, OpenCode,
		// and Grok remain disabled until their Windows stdio proxy/mesh wiring is complete.
		privDir := filepath.Join(winDir, "priv")
		if err := pf.MkdirPrivate(privDir); err != nil {
			t.Fatal(err)
		}
		nativeName := "a4sx.exe"
		if runtime.GOOS != "windows" {
			nativeName = "a4sx" // NewNativeCLI refuses .exe outside Windows
		}
		winNative := filepath.Join(privDir, nativeName)
		nf, err := createPrivateTestFile(winNative)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nf.Write([]byte("MZ")); err != nil {
			_ = nf.Close()
			t.Fatal(err)
		}
		if err := nf.Close(); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(winNative, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		winUI.amdx = status.NewNativeCLI(winNative)
		if !winUI.amdx.IsNative() {
			t.Fatalf("expected private fake native %q to pass NewNativeCLI", winNative)
		}
		winNativeGot := winUI.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		wantWinNative := []string{
			sessionbackup.ProgramClaudeCode,
			sessionbackup.ProgramCodex,
			sessionbackup.ProgramOpenCode,
			sessionbackup.ProgramGrok,
			sessionbackup.ProgramAntigravity,
		}
		if !allowNonClaudeCellLaunch {
			wantWinNative = []string{
				sessionbackup.ProgramClaudeCode,
				sessionbackup.ProgramAntigravity,
			}
		}
		if strings.Join(programNames(winNativeGot), ",") != strings.Join(wantWinNative, ",") {
			t.Fatalf("windows programs (native+python) = %v, want %v", programNames(winNativeGot), wantWinNative)
		}
		for _, opt := range winNativeGot.Programs {
			if opt.Program == sessionbackup.ProgramClaudeCode || opt.Program == sessionbackup.ProgramAntigravity {
				if opt.Disabled {
					t.Fatalf("program %q Disabled=true, want false with native+python (%+v)", opt.Program, opt)
				}
			} else if !opt.Disabled || !strings.Contains(strings.ToLower(opt.DisabledReason), "cannot be launched on windows") {
				t.Fatalf("program %q should be disabled on Windows until stdio proxy/mesh is wired, got %+v", opt.Program, opt)
			}
		}

		// With native a4sx ONLY and zero amdx.py, Windows MUST still list all five programs,
		// with Claude Code and Antigravity enabled and the unwired stdio programs disabled.
		winNativeOnlyUI := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "windows" },
			amdx:     status.NewNativeCLI(winNative),
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		winNativeOnlyGot := winNativeOnlyUI.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		if strings.Join(programNames(winNativeOnlyGot), ",") != strings.Join(wantWinNative, ",") {
			t.Fatalf("windows programs (native-only, zero amdx.py) = %v, want %v", programNames(winNativeOnlyGot), wantWinNative)
		}
		for _, opt := range winNativeOnlyGot.Programs {
			if opt.Program == sessionbackup.ProgramClaudeCode || opt.Program == sessionbackup.ProgramAntigravity {
				if opt.Disabled || !opt.CanCarryOver || opt.DisabledReason != "" {
					t.Fatalf("program %q must be enabled with native a4sx and zero amdx.py, got %+v", opt.Program, opt)
				}
			} else if !opt.Disabled || !strings.Contains(strings.ToLower(opt.DisabledReason), "cannot be launched on windows") {
				t.Fatalf("program %q should be disabled on Windows until stdio proxy/mesh is wired, got %+v", opt.Program, opt)
			}
		}

		macUI := &UI{
			prefsDir: t.TempDir(),
			goosFn:   func() string { return "darwin" },
			detectHarnessesFn: func(_ context.Context, _ bool) []status.HarnessInfo {
				return allInstalled
			},
		}
		installTestSidebarLaunchers(t, macUI, false, true)
		macGot := macUI.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
		wantMac := []string{sessionbackup.ProgramClaudeCode, sessionbackup.ProgramCodex, sessionbackup.ProgramGrok}
		if !allowNonClaudeCellLaunch {
			wantMac = []string{sessionbackup.ProgramClaudeCode}
		}
		if strings.Join(programNames(macGot), ",") != strings.Join(wantMac, ",") {
			t.Fatalf("darwin programs = %v, want %v", programNames(macGot), wantMac)
		}
	})
}
