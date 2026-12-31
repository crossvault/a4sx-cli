package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Patch 0012 Finding A:
// "End anyway" after > 60 s says "expired" (invalid_plan) while Antigravity is
// still running; pressing Restart again must NOT open Antigravity twice because
// the first background late-exit watcher is still running and sees the old PIDs
// exit during the second Restart.
func TestRestart0012_A_SecondRestartCancelsFirstWatcherNoDoubleOpen(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("expired_end_anyway_then_second_restart_opens_only_once", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               91000,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000091000,
				ExePath:           mainExe,
				BundlePath:        bundle,
				BundleID:          bundleIDAntigravity,
				MemoryBytes:       3 * 1024 * 1024 * 1024,
			},
		}
		now := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
		relaunchCount := 0
		gracefulAttempt := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				PlanTTL:               60 * time.Second,
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  100 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      5 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					gracefulAttempt++
					att := gracefulAttempt
					mu.Unlock()
					if att == 1 {
						// Restart #1: Antigravity stays open (e.g. "Save?" dialog).
						return nil
					}
					// Restart #2: Antigravity closes cleanly, and there is a small
					// real-time gap before Restart #2's relaunch completes so any
					// still-running watcher #1 will definitely poll and race!
					mu.Lock()
					procs = nil
					mu.Unlock()
					time.Sleep(60 * time.Millisecond)
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					pid := 91100 + relaunchCount
					procs = []ProcSample{
						{
							PID:               pid,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000191000 + int64(relaunchCount),
							ExePath:           mainExe,
							BundlePath:        bundle,
							BundleID:          bundleIDAntigravity,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		// Step 1: Restart #1 times out -> NeedsSecondQuestion + watcher #1 running.
		plan1 := u.PrepareProgramRestart("antigravity")
		if !plan1.OK {
			t.Fatalf("PrepareProgramRestart #1 failed: %+v", plan1)
		}
		res1 := u.ExecuteProgramRestart(plan1.PlanID, true)
		if !res1.NeedsSecondQuestion || res1.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion on Restart #1, got %+v", res1)
		}

		// Step 2: > 60 s elapses while Antigravity is still running; "End anyway" says expired.
		mu.Lock()
		now = now.Add(90 * time.Second)
		mu.Unlock()
		expRes := u.ForceEndProgramRestart(res1.ForcePlanID, true)
		if expRes.OK || expRes.Code != "invalid_plan" {
			t.Fatalf("expected invalid_plan (expired) while Antigravity still running, got %+v", expRes)
		}

		// Step 3: User runs Restart #2 -> Antigravity closes cleanly and reopens.
		plan2 := u.PrepareProgramRestart("antigravity")
		if !plan2.OK {
			t.Fatalf("PrepareProgramRestart #2 failed: %+v", plan2)
		}
		res2 := u.ExecuteProgramRestart(plan2.PlanID, true)
		if !res2.OK || res2.Code != "restarted" {
			t.Fatalf("ExecuteProgramRestart #2 failed: %+v", res2)
		}

		// Step 4: Wait past watcher #1's poll window to ensure it NEVER double-opens Antigravity!
		time.Sleep(80 * time.Millisecond)
		mu.Lock()
		gotRelaunches := relaunchCount
		mu.Unlock()
		if gotRelaunches != 1 {
			t.Fatalf("0012-A RED: Antigravity was opened %d times (want 1); stale first watcher raced with second Restart", gotRelaunches)
		}
	})

	t.Run("fresh_restart_supersedes_active_watcher_even_without_expired_force_click", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               91200,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000091200,
				ExePath:           mainExe,
				BundlePath:        bundle,
				BundleID:          bundleIDAntigravity,
				MemoryBytes:       3 * 1024 * 1024 * 1024,
			},
		}
		now := time.Date(2026, 12, 30, 3, 5, 0, 0, time.UTC)
		relaunchCount := 0
		gracefulAttempt := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  100 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      5 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					gracefulAttempt++
					att := gracefulAttempt
					mu.Unlock()
					if att == 1 {
						return nil
					}
					mu.Lock()
					procs = nil
					mu.Unlock()
					time.Sleep(60 * time.Millisecond)
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = []ProcSample{
						{
							PID:               91290 + relaunchCount,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000191290 + int64(relaunchCount),
							ExePath:           mainExe,
							BundlePath:        bundle,
							BundleID:          bundleIDAntigravity,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan1 := u.PrepareProgramRestart("antigravity")
		res1 := u.ExecuteProgramRestart(plan1.PlanID, true)
		if !res1.NeedsSecondQuestion {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res1)
		}

		plan2 := u.PrepareProgramRestart("antigravity")
		res2 := u.ExecuteProgramRestart(plan2.PlanID, true)
		if !res2.OK || res2.Code != "restarted" {
			t.Fatalf("ExecuteProgramRestart #2 failed: %+v", res2)
		}

		time.Sleep(80 * time.Millisecond)
		mu.Lock()
		got := relaunchCount
		mu.Unlock()
		if got != 1 {
			t.Fatalf("0012-A RED: fresh Restart opened Antigravity %d times (want 1)", got)
		}
	})
}

// Patch 0012 Finding B:
// An unrelated child program (such as Chrome/Firefox) started from Antigravity's
// terminal that outlives Antigravity must NOT block Restart (must NOT trigger
// "didn't close, end it anyway?") and must NEVER be killed by "End anyway".
func TestRestart0012_B_OutlivingBrowserInTerminalLeavesBrowserAloneAndReopens(t *testing.T) {
	enableProgramsRestartSwitches(t)

	t.Run("windows_outliving_chrome_leaves_browser_alone_and_reopens", func(t *testing.T) {
		agyExe := `C:\Users\alice\AppData\Local\Programs\antigravity\Antigravity.exe`
		psExe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		chromeExe := `C:\Program Files\Google\Chrome\Application\chrome.exe`

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 500, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000500, ExePath: agyExe, MemoryBytes: 2 * 1024 * 1024 * 1024},
			{PID: 501, ParentPID: 500, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000501, ExePath: agyExe, CommandLine: `"Antigravity.exe" --type=renderer`, MemoryBytes: 500 * 1024 * 1024},
			{PID: 510, ParentPID: 500, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000510, ExePath: psExe, MemoryBytes: 30 * 1024 * 1024},
			{PID: 502, ParentPID: 510, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000502, ExePath: chromeExe, MemoryBytes: 400 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 3, 10, 0, 0, time.UTC)
		signaledPIDs := []int{}
		forceKilledPIDs := []int{}
		relaunchCount := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return NewProgramsLiveScanner(ProgramsLiveEnv{
				GOOS:          "windows",
				HomeDir:       `C:\Users\alice`,
				LocalAppData:  `C:\Users\alice\AppData\Local`,
				CurrentUserID: func() string { return "S-1-5-21-1000" },
				IsElevated:    func() bool { return false },
				ListProcesses: func(context.Context) ([]ProcSample, error) {
					mu.Lock()
					defer mu.Unlock()
					return append([]ProcSample(nil), procs...), nil
				},
				Stat: func(p string) (fs.FileInfo, error) {
					if p == agyExe {
						return fakeFileInfo{name: "Antigravity.exe"}, nil
					}
					return nil, os.ErrNotExist
				},
				ReadFile:       func(string) ([]byte, error) { return nil, os.ErrNotExist },
				LookPath:       func(string) (string, error) { return "", errors.New("not found") },
				EvalSymlinks:   func(p string) (string, error) { return p, nil },
				IsWritable:     func(string) bool { return true },
				ReadExeVersion: func(string) (string, error) { return "2.43.1", nil },
				RunCommand:     func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                  func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:      100 * time.Millisecond,
				PollInterval:         25 * time.Millisecond,
				VerifyRestartTimeout: 100 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				LateWatchTimeout:     -1,
				GracefulCloseApp: func(_ context.Context, target restartTargetProc) error {
					mu.Lock()
					signaledPIDs = append(signaledPIDs, target.PID)
					// Antigravity main (500), helper (501), and terminal shell (510) exit;
					// unrelated browser chrome.exe (502) STAYS ALIVE!
					procs = []ProcSample{
						{PID: 502, ParentPID: 510, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000502, ExePath: chromeExe, MemoryBytes: 400 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
				ForceEndProc: func(_ context.Context, target restartTargetProc) error {
					mu.Lock()
					forceKilledPIDs = append(forceKilledPIDs, target.PID)
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = append(procs, ProcSample{
						PID:               599,
						ParentPID:         1,
						OwnerID:           "S-1-5-21-1000",
						StartTimeUnixNano: 1700000090599,
						ExePath:           agyExe,
						MemoryBytes:       2 * 1024 * 1024 * 1024,
					})
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.OK || res.Code != "restarted" || res.NeedsSecondQuestion {
			t.Fatalf("0012-B RED: outliving chrome.exe blocked Restart or prompted End anyway: res=%+v", res)
		}
		if relaunchCount != 1 {
			t.Fatalf("expected relaunchCount=1, got %d", relaunchCount)
		}
		for _, pid := range signaledPIDs {
			if pid == 502 {
				t.Fatalf("0012-B RED: browser PID 502 was gracefully signaled! signaledPIDs=%v", signaledPIDs)
			}
		}
		if len(forceKilledPIDs) != 0 {
			t.Fatalf("0012-B RED: ForceEndProc should not have been called, got %v", forceKilledPIDs)
		}
	})

	t.Run("linux_force_end_never_kills_outliving_firefox_in_terminal", func(t *testing.T) {
		agyExe := "/opt/antigravity/antigravity"
		bashExe := "/bin/bash"
		firefoxExe := "/usr/bin/firefox"

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 500, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000000500, ExePath: agyExe, MemoryBytes: 2 * 1024 * 1024 * 1024},
			{PID: 501, ParentPID: 500, OwnerID: "1000", StartTimeUnixNano: 1700000000501, ExePath: agyExe, CommandLine: "/opt/antigravity/antigravity --type=gpu-process", MemoryBytes: 300 * 1024 * 1024},
			{PID: 510, ParentPID: 500, OwnerID: "1000", StartTimeUnixNano: 1700000000510, ExePath: bashExe, MemoryBytes: 15 * 1024 * 1024},
			{PID: 502, ParentPID: 510, OwnerID: "1000", StartTimeUnixNano: 1700000000502, ExePath: firefoxExe, MemoryBytes: 600 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 3, 15, 0, 0, time.UTC)
		forceKilledPIDs := []int{}
		relaunchCount := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return NewProgramsLiveScanner(ProgramsLiveEnv{
				GOOS:          "linux",
				HomeDir:       "/home/alice",
				CurrentUserID: func() string { return "1000" },
				IsElevated:    func() bool { return false },
				ListProcesses: func(context.Context) ([]ProcSample, error) {
					mu.Lock()
					defer mu.Unlock()
					return append([]ProcSample(nil), procs...), nil
				},
				Stat: func(p string) (fs.FileInfo, error) {
					if p == agyExe {
						return fakeFileInfo{name: "antigravity"}, nil
					}
					return nil, os.ErrNotExist
				},
				ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
				LookPath:     func(string) (string, error) { return "", errors.New("not found") },
				EvalSymlinks: func(p string) (string, error) { return p, nil },
				IsWritable:   func(string) bool { return true },
				RunCommand:   func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                  func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:      50 * time.Millisecond,
				ForceTimeout:         50 * time.Millisecond,
				PollInterval:         25 * time.Millisecond,
				VerifyRestartTimeout: 100 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				LateWatchTimeout:     -1,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					// Antigravity hangs -> triggers "End anyway".
					return nil
				},
				ForceEndProc: func(_ context.Context, target restartTargetProc) error {
					mu.Lock()
					forceKilledPIDs = append(forceKilledPIDs, target.PID)
					kept := procs[:0]
					for _, p := range procs {
						if p.PID != target.PID {
							kept = append(kept, p)
						}
					}
					procs = kept
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = append(procs, ProcSample{
						PID:               598,
						ParentPID:         1,
						OwnerID:           "1000",
						StartTimeUnixNano: 1700000090598,
						ExePath:           agyExe,
						MemoryBytes:       2 * 1024 * 1024 * 1024,
					})
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion when Antigravity hangs, got %+v", res)
		}
		for _, pid := range res.RemainingPIDs {
			if pid == 502 {
				t.Fatalf("0012-B RED: unrelated firefox PID 502 included in RemainingPIDs=%v", res.RemainingPIDs)
			}
		}

		fres := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if !fres.OK || fres.Code != "restarted_after_force" || relaunchCount != 1 {
			t.Fatalf("ForceEndProgramRestart failed: fres=%+v relaunchCount=%d", fres, relaunchCount)
		}
		for _, pid := range forceKilledPIDs {
			if pid == 502 {
				t.Fatalf("0012-B RED: ForceEndProgramRestart killed unrelated firefox PID 502! forceKilledPIDs=%v", forceKilledPIDs)
			}
		}

		// Confirm firefox PID 502 is still alive in procs!
		mu.Lock()
		firefoxAlive := false
		for _, p := range procs {
			if p.PID == 502 {
				firefoxAlive = true
			}
		}
		mu.Unlock()
		if !firefoxAlive {
			t.Fatalf("0012-B RED: firefox PID 502 did not survive ForceEndProgramRestart!")
		}
	})

	t.Run("macos_waits_for_own_helper_but_not_unrelated_chrome_bundle", func(t *testing.T) {
		bundle := "/Applications/Antigravity.app"
		mainExe := bundle + "/Contents/MacOS/Antigravity"
		helperExe := bundle + "/Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper (Renderer)"
		chromeBundle := "/Applications/Google Chrome.app"
		chromeExe := chromeBundle + "/Contents/MacOS/Google Chrome"

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 500, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000000500, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
			{PID: 501, ParentPID: 500, OwnerID: "501", StartTimeUnixNano: 1700000000501, ExePath: helperExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 500 * 1024 * 1024},
			{PID: 502, ParentPID: 500, OwnerID: "501", StartTimeUnixNano: 1700000000502, ExePath: chromeExe, BundlePath: chromeBundle, BundleID: "com.google.Chrome", MemoryBytes: 700 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 3, 20, 0, 0, time.UTC)
		pollCount := 0
		relaunchedAtPoll := -1

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep: func(_ context.Context, d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					pollCount++
					if pollCount == 2 {
						// Helper 501 exits on poll 2; Chrome 502 remains alive!
						procs = []ProcSample{
							{PID: 502, ParentPID: 500, OwnerID: "501", StartTimeUnixNano: 1700000000502, ExePath: chromeExe, BundlePath: chromeBundle, BundleID: "com.google.Chrome", MemoryBytes: 700 * 1024 * 1024},
						}
					}
					mu.Unlock()
				},
				GracefulTimeout:      300 * time.Millisecond,
				PollInterval:         50 * time.Millisecond,
				VerifyRestartTimeout: 100 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				LateWatchTimeout:     -1,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					// Main 500 exits immediately, helper 501 stays alive briefly, Chrome 502 stays alive forever.
					procs = procs[1:]
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchedAtPoll = pollCount
					procs = append(procs, ProcSample{
						PID:               597,
						ParentPID:         1,
						OwnerID:           "501",
						StartTimeUnixNano: 1700000090597,
						ExePath:           mainExe,
						BundlePath:        bundle,
						BundleID:          bundleIDAntigravity,
						MemoryBytes:       2 * 1024 * 1024 * 1024,
					})
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.OK || res.Code != "restarted" || res.NeedsSecondQuestion {
			t.Fatalf("0012-B RED (macOS): Chrome.app blocked Restart: res=%+v", res)
		}
		if relaunchedAtPoll < 2 {
			t.Fatalf("must still wait for Antigravity Helper (PID 501) before relaunching; relaunchedAtPoll=%d", relaunchedAtPoll)
		}
	})
}

// Patch 0012 Finding C:
// After Cancel, the restart journal MUST be removed immediately from disk and
// NEVER written back (not even as closed_after_cancel), so if the user closes
// Antigravity by hand hours later and starts a fresh a4sx session,
// GetPendingProgramRestart returns HasPending=false (no false interrupted/closed story).
func TestRestart0012_C_CancelRemovesJournalNoFalseStoryOnLaterStartup(t *testing.T) {
	enableProgramsRestartSwitches(t)

	prefsDir := t.TempDir()
	journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)
	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	var mu sync.Mutex
	procs := []ProcSample{
		{
			PID:               93000,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000093000,
			ExePath:           mainExe,
			BundlePath:        bundle,
			BundleID:          bundleIDAntigravity,
			MemoryBytes:       3 * 1024 * 1024 * 1024,
		},
	}
	now := time.Date(2026, 12, 30, 3, 30, 0, 0, time.UTC)

	makeUI := func() *UI {
		u := &UI{
			prefsDir: prefsDir,
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  50 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
			}
		}
		return u
	}

	// Step 1: Restart -> times out -> NeedsSecondQuestion -> journal exists on disk.
	u1 := makeUI()
	plan := u1.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}
	res := u1.ExecuteProgramRestart(plan.PlanID, true)
	if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
		t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("expected journal on disk before Cancel: %v", err)
	}

	// Step 2: User clicks Cancel -> journal MUST be deleted immediately!
	cres := u1.CancelProgramRestart(res.ForcePlanID)
	if !cres.OK {
		t.Fatalf("CancelProgramRestart failed: %+v", cres)
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("0012-C RED: journal file %s STILL exists on disk after Cancel (err=%v)", journalPath, err)
	}

	// Step 3: Even if Antigravity closes later while the session is still running,
	// Cancel MUST NOT write a journal back to disk (in-memory notice only)!
	mu.Lock()
	procs = nil
	mu.Unlock()
	time.Sleep(50 * time.Millisecond)

	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("0012-C RED: journal file %s was written back to disk after Cancel (err=%v)", journalPath, err)
	}

	// Step 4: Fresh a4sx startup hours later -> MUST see HasPending == false!
	u2 := makeUI()
	pending := u2.GetPendingProgramRestart()
	if !pending.OK || pending.HasPending || pending.Code != "none" {
		t.Fatalf("0012-C RED: fresh a4sx startup after Cancel showed a false story: %+v", pending)
	}
}
