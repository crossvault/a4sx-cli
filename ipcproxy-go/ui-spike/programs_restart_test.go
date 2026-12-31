package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func enableProgramsRestartSwitches(t *testing.T) {
	t.Helper()
	t.Setenv(envAppProgramsLive, "1")
	t.Setenv(envAppProgramsRestart, "1")
}

func makeFakeAntigravityMacFixture(
	bundlePath string,
	procsFn func() []ProcSample,
) *ProgramsLiveScanner {
	plistPath := bundlePath + "/Contents/Info.plist"
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.google.antigravity</string>
  <key>CFBundleDisplayName</key><string>Antigravity</string>
  <key>CFBundleShortVersionString</key><string>2.43.1</string>
</dict></plist>`

	return NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "darwin",
		HomeDir:       "/Users/alice",
		AppBundleDirs: []string{filepath.ToSlash(filepath.Dir(bundlePath))},
		CurrentUserID: func() string { return "501" },
		ReadDir: func(dir string) ([]fs.DirEntry, error) {
			if dir == filepath.ToSlash(filepath.Dir(bundlePath)) {
				return []fs.DirEntry{fakeDirEntry{name: filepath.Base(bundlePath), dir: true}}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == plistPath {
				return []byte(plistXML), nil
			}
			return nil, os.ErrNotExist
		},
		Stat: func(p string) (fs.FileInfo, error) {
			if p == bundlePath || p == plistPath {
				return fakeFileInfo{name: filepath.Base(p)}, nil
			}
			return nil, os.ErrNotExist
		},
		IsWritable:    func(string) bool { return true },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		EvalSymlinks:  func(p string) (string, error) { return p, nil },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return procsFn(), nil },
		RunCommand:    func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
	})
}

func makeSnapWithCells(cells []map[string]any) *status.Snapshot {
	raw := make([]any, len(cells))
	for i, c := range cells {
		raw[i] = c
	}
	return &status.Snapshot{
		Cells: map[string]any{
			"cells": raw,
		},
	}
}

func TestProgramsRestartSwitchDefaultOff(t *testing.T) {
	t.Setenv(envAppProgramsLive, "")
	t.Setenv(envAppProgramsRestart, "")

	u := &UI{}
	if programsRestartEnabled() {
		t.Fatal("programsRestartEnabled() must default to false")
	}
	info := u.Info()
	if got, _ := info["programs_restart"].(bool); got {
		t.Fatalf("UI.Info()[programs_restart] = %v, want false by default", got)
	}

	if p := u.PrepareProgramRestart("antigravity"); p.OK || p.Code != "disabled" {
		t.Fatalf("PrepareProgramRestart with switches off: got %+v, want Code=disabled", p)
	}
	if r := u.ExecuteProgramRestart("rpl_fake", true); r.OK || r.Code != "disabled" {
		t.Fatalf("ExecuteProgramRestart with switches off: got %+v, want Code=disabled", r)
	}
	if r := u.ForceEndProgramRestart("fpl_fake", true); r.OK || r.Code != "disabled" {
		t.Fatalf("ForceEndProgramRestart with switches off: got %+v, want Code=disabled", r)
	}

	// With the whole page switched off, A4SX_APP_PROGRAMS_RESTART=1 alone does nothing.
	t.Setenv(envAppProgramsLive, "0")
	t.Setenv(envAppProgramsRestart, "1")
	info = u.Info()
	if got, _ := info["programs_restart"].(bool); got {
		t.Fatalf("UI.Info()[programs_restart] must stay false when A4SX_APP_PROGRAMS_LIVE is off")
	}
	if p := u.PrepareProgramRestart("antigravity"); p.OK || p.Code != "disabled" {
		t.Fatalf("PrepareProgramRestart without PROGRAMS_LIVE: got %+v, want Code=disabled", p)
	}

	// Both switches ON -> Info() exposes true.
	t.Setenv(envAppProgramsLive, "1")
	info = u.Info()
	if got, _ := info["programs_restart"].(bool); !got {
		t.Fatalf("UI.Info()[programs_restart] = %v, want true when both switches are on", got)
	}
}

func TestProgramsRestartRefusesUnnamedCellsOrUnreadableSnapshot(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	procs := []ProcSample{
		{
			PID:               1200,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000000100,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       4 * 1024 * 1024 * 1024,
		},
	}

	// Case 1: Unreadable snapshot (u.snap == nil) -> refused with cells_unnamed.
	u := &UI{}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
	}
	gracefulCalls := 0
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				gracefulCalls++
				return nil
			},
			ForceEndProc: func(context.Context, restartTargetProc) error {
				gracefulCalls++
				return nil
			},
			RelaunchApp: func(context.Context, AppRelaunchSpec) error { return nil },
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if plan.OK || plan.Code != "cells_unnamed" || plan.PlanID != "" {
		t.Fatalf("unreadable snapshot: got %+v, want OK=false Code=cells_unnamed PlanID=''", plan)
	}
	if !strings.Contains(plan.Summary, "couldn't be named") {
		t.Fatalf("unexpected cells_unnamed summary: %q", plan.Summary)
	}

	// Case 2: Readable snapshot with an unnamed cell -> refused with cells_unnamed.
	u.snap = makeSnapWithCells([]map[string]any{
		{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		{"name": "   ", "harness": "antigravity", "state": "running", "busy": true},
	})
	plan = u.PrepareProgramRestart("antigravity")
	if plan.OK || plan.Code != "cells_unnamed" || plan.PlanID != "" {
		t.Fatalf("unnamed cell: got %+v, want OK=false Code=cells_unnamed PlanID=''", plan)
	}

	// Case 3: Cells named during Prepare, then become unnamed before Execute -> ZERO signals sent!
	u.snap = makeSnapWithCells([]map[string]any{
		{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
	})
	plan = u.PrepareProgramRestart("antigravity")
	if !plan.OK || plan.PlanID == "" {
		t.Fatalf("expected valid plan when cells named, got %+v", plan)
	}
	u.snap = makeSnapWithCells([]map[string]any{
		{"name": "", "harness": "antigravity", "state": "running", "busy": true},
	})
	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK || res.Code != "cells_unnamed" {
		t.Fatalf("execute after cells became unnamed: got %+v, want Code=cells_unnamed", res)
	}
	if gracefulCalls != 0 {
		t.Fatalf("expected ZERO signals when cells unnamed, got %d", gracefulCalls)
	}
}

func TestProgramsRestartPIDAndStartTimeRecheckPreventsReuse(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	var mu sync.Mutex
	procs := []ProcSample{
		{
			PID:               2200,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000000555,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       6 * 1024 * 1024 * 1024,
		},
	}

	signaled := 0
	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
			mu.Lock()
			defer mu.Unlock()
			out := make([]ProcSample, len(procs))
			copy(out, procs)
			return out
		})
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
			ForceEndProc: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
			RelaunchApp: func(context.Context, AppRelaunchSpec) error { return nil },
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK || plan.PlanID == "" {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}

	// Simulate PID 2200 reuse race: same PID, DIFFERENT StartTimeUnixNano!
	mu.Lock()
	procs[0].StartTimeUnixNano = 1700000099999
	mu.Unlock()

	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK || res.Code != "pid_start_time_mismatch" {
		t.Fatalf("expected pid_start_time_mismatch on PID reuse, got %+v", res)
	}
	if signaled != 0 {
		t.Fatalf("must send ZERO signals on PID reuse, sent %d", signaled)
	}

	// Single-use plan cannot be replayed either!
	replay := u.ExecuteProgramRestart(plan.PlanID, true)
	if replay.OK || replay.Code != "invalid_plan" {
		t.Fatalf("replayed plan must fail with invalid_plan, got %+v", replay)
	}

	// Also verify ExePath mismatch fails closed!
	mu.Lock()
	procs[0].StartTimeUnixNano = 1700000000555
	mu.Unlock()
	plan2 := u.PrepareProgramRestart("antigravity")
	if !plan2.OK {
		t.Fatalf("PrepareProgramRestart #2 failed: %+v", plan2)
	}
	mu.Lock()
	procs[0].ExePath = "/usr/bin/unrelated-app"
	mu.Unlock()
	res2 := u.ExecuteProgramRestart(plan2.PlanID, true)
	if res2.OK || res2.Code != "pid_start_time_mismatch" {
		t.Fatalf("expected pid_start_time_mismatch on ExePath change, got %+v", res2)
	}
	if signaled != 0 {
		t.Fatalf("must send ZERO signals on ExePath mismatch, sent %d", signaled)
	}
}

func TestProgramsRestartCurrentUserOnly(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	var mu sync.Mutex
	// Only another user ("502") runs Antigravity; current user is "501".
	procs := []ProcSample{
		{
			PID:               3100,
			ParentPID:         1,
			OwnerID:           "502",
			StartTimeUnixNano: 1700000001000,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       3 * 1024 * 1024 * 1024,
		},
	}

	signaled := 0
	u := &UI{
		snap: makeSnapWithCells([]map[string]any{}),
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
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
			ForceEndProc: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
			RelaunchApp: func(context.Context, AppRelaunchSpec) error { return nil },
		}
	}

	// Prepare sees no current-user Antigravity process -> not_running.
	plan := u.PrepareProgramRestart("antigravity")
	if plan.OK || plan.Code != "not_running" {
		t.Fatalf("foreign-user-only process should report not_running, got %+v", plan)
	}

	// Now suppose current user ("501") runs PID 3200, Prepare succeeds, and BEFORE Execute
	// PID 3200 somehow belongs to user "502" -> Execute refuses with owner_mismatch and 0 signals!
	mu.Lock()
	procs = []ProcSample{
		{
			PID:               3200,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000002000,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       3 * 1024 * 1024 * 1024,
		},
	}
	mu.Unlock()

	plan2 := u.PrepareProgramRestart("antigravity")
	if !plan2.OK {
		t.Fatalf("PrepareProgramRestart for own proc failed: %+v", plan2)
	}

	mu.Lock()
	procs[0].OwnerID = "502"
	mu.Unlock()

	res := u.ExecuteProgramRestart(plan2.PlanID, true)
	if res.OK || res.Code != "owner_mismatch" {
		t.Fatalf("expected owner_mismatch when PID owner changed, got %+v", res)
	}
	if signaled != 0 {
		t.Fatalf("must send ZERO signals on owner_mismatch, got %d", signaled)
	}
}

func TestProgramsRestartNoHardEndWithoutSecondQuestion(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	var mu sync.Mutex
	procs := []ProcSample{
		{
			PID:               4100,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000004100,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       8 * 1024 * 1024 * 1024,
		},
	}

	now := time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC)
	gracefulPIDs := []int{}
	forcePIDs := []int{}
	relaunched := []AppRelaunchSpec{}

	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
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
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Sleep: func(_ context.Context, d time.Duration) {
				mu.Lock()
				now = now.Add(d)
				mu.Unlock()
			},
			GracefulTimeout:      100 * time.Millisecond,
			ForceTimeout:         100 * time.Millisecond,
			PollInterval:         25 * time.Millisecond,
			VerifyRestartTimeout: 100 * time.Millisecond,
			VerifyPollInterval:   10 * time.Millisecond,
			GracefulCloseApp: func(_ context.Context, target restartTargetProc) error {
				gracefulPIDs = append(gracefulPIDs, target.PID)
				// Process stubbornly stays alive (e.g. unsaved file prompt) -> simulates timeout!
				return nil
			},
			ForceEndProc: func(_ context.Context, target restartTargetProc) error {
				forcePIDs = append(forcePIDs, target.PID)
				mu.Lock()
				procs = nil // exits upon hard-end
				mu.Unlock()
				return nil
			},
			RelaunchApp: func(_ context.Context, spec AppRelaunchSpec) error {
				relaunched = append(relaunched, spec)
				mu.Lock()
				// Simulate new Antigravity instance coming alive after relaunch.
				procs = []ProcSample{
					{
						PID:               4199,
						ParentPID:         1,
						OwnerID:           "501",
						StartTimeUnixNano: 1700000094199,
						ExePath:           bundle + "/Contents/MacOS/Antigravity",
						BundlePath:        bundle,
						MemoryBytes:       2 * 1024 * 1024 * 1024,
					},
				}
				mu.Unlock()
				return nil
			},
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}

	// Execute with confirmed=false must refuse without signaling.
	unconf := u.ExecuteProgramRestart(plan.PlanID, false)
	if unconf.OK || unconf.Code != "not_confirmed" {
		t.Fatalf("expected not_confirmed when confirmed=false, got %+v", unconf)
	}
	if len(gracefulPIDs) != 0 || len(forcePIDs) != 0 {
		t.Fatalf("must send zero signals when confirmed=false")
	}

	// Execute with confirmed=true -> sends graceful close, times out -> ZERO hard kills!
	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK || res.Code != "still_running_needs_second_question" || !res.NeedsSecondQuestion || res.ForcePlanID == "" {
		t.Fatalf("expected still_running_needs_second_question with ForcePlanID, got %+v", res)
	}
	if len(gracefulPIDs) != 1 || gracefulPIDs[0] != 4100 {
		t.Fatalf("expected 1 graceful signal to PID 4100, got %v", gracefulPIDs)
	}
	if len(forcePIDs) != 0 {
		t.Fatalf("RULE 3 VIOLATION: hard-end called before second confirmation! forcePIDs=%v", forcePIDs)
	}
	if len(relaunched) != 0 {
		t.Fatalf("must not relaunch while still running, relaunched=%v", relaunched)
	}
	if res.SecondQuestionTitle != "Antigravity didn't close on its own. End it anyway?" {
		t.Fatalf("unexpected SecondQuestionTitle: %q", res.SecondQuestionTitle)
	}
	if !strings.Contains(res.SecondQuestionWarning, "including its terminals and whatever is running in them. Unsaved files will be lost.") {
		t.Fatalf("unexpected SecondQuestionWarning: %q", res.SecondQuestionWarning)
	}

	// ForceEnd with confirmedSecondQuestion=false must refuse with 0 hard kills!
	refusedForce := u.ForceEndProgramRestart(res.ForcePlanID, false)
	if refusedForce.OK || refusedForce.Code != "not_confirmed" || len(forcePIDs) != 0 {
		t.Fatalf("ForceEnd(false) must fail closed with 0 kills, got %+v forcePIDs=%v", refusedForce, forcePIDs)
	}

	// Sub-case A: PID reuse BEFORE second confirmation -> REFUSED with pid_start_time_mismatch and 0 hard kills!
	mu.Lock()
	procs[0].StartTimeUnixNano = 1700099999999
	mu.Unlock()
	reuseForce := u.ForceEndProgramRestart(res.ForcePlanID, true)
	if reuseForce.OK || reuseForce.Code != "pid_start_time_mismatch" {
		t.Fatalf("PID reuse before second confirmation must be refused, got %+v", reuseForce)
	}
	if len(forcePIDs) != 0 {
		t.Fatalf("ZERO hard kills allowed on PID reuse before second confirmation, got %v", forcePIDs)
	}

	// Sub-case B: Fresh graceful timeout -> confirmed second question with intact PID+StartTime -> succeeds!
	mu.Lock()
	procs[0].StartTimeUnixNano = 1700000004100
	mu.Unlock()
	plan2 := u.PrepareProgramRestart("antigravity")
	res2 := u.ExecuteProgramRestart(plan2.PlanID, true)
	if !res2.NeedsSecondQuestion || res2.ForcePlanID == "" {
		t.Fatalf("expected second question plan, got %+v", res2)
	}
	forceRes := u.ForceEndProgramRestart(res2.ForcePlanID, true)
	if !forceRes.OK || forceRes.Code != "restarted_after_force" {
		t.Fatalf("expected restarted_after_force, got %+v", forceRes)
	}
	if len(forcePIDs) != 1 || forcePIDs[0] != 4100 {
		t.Fatalf("expected hard-end on verified PID 4100, got %v", forcePIDs)
	}
	if len(relaunched) != 1 || relaunched[0].BundlePath != bundle {
		t.Fatalf("expected relaunch of exact bundle %q, got %+v", bundle, relaunched)
	}
}

func TestProgramsRestartQuestionDisclosesUnknownUnsavedAndTurn(t *testing.T) {
	enableProgramsRestartSwitches(t)

	const GiB = 1024 * 1024 * 1024
	bundle := "/Applications/Antigravity.app"
	procs := []ProcSample{
		{
			PID:               5100,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000005100,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       14*GiB + 200*1024*1024,
		},
	}

	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
			{"name": "docs-bot", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			IsSelfHost: func(context.Context, ProgramLiveEntry, []restartTargetProc) bool { return true },
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}

	// Exact title matching owner drawing!
	wantTitle := "Antigravity uses 14 GB and has 2 cells at work. Restart it?"
	if plan.Title != wantTitle {
		t.Fatalf("Title = %q, want %q", plan.Title, wantTitle)
	}
	if plan.RunningTurnStatus != restartTurnUnknown {
		t.Fatalf("RunningTurnStatus = %q, want %q", plan.RunningTurnStatus, restartTurnUnknown)
	}
	if plan.UnsavedWorkStatus != restartUnsavedUnknown {
		t.Fatalf("UnsavedWorkStatus = %q, want %q", plan.UnsavedWorkStatus, restartUnsavedUnknown)
	}
	if !plan.IsSelfHost {
		t.Fatal("expected IsSelfHost=true")
	}

	if plan.WhatHappens != "Closes all Antigravity windows, waits until the program has really ended, and opens it again." {
		t.Fatalf("unexpected approved WhatHappens: %q", plan.WhatHappens)
	}
	if plan.HowCellsComeBack != "Open the chat of each cell again once Antigravity is back. Messages that came meanwhile wait in its inbox." {
		t.Fatalf("unexpected approved HowCellsComeBack: %q", plan.HowCellsComeBack)
	}

	joinedLost := strings.Join(plan.WhatCouldBeLost, " | ")
	if !strings.Contains(joinedLost, "a4sx can't tell whether a window has unsaved files. Save them first, to be sure.") {
		t.Fatalf("missing approved unknown unsaved work disclosure: %q", joinedLost)
	}
	if !strings.Contains(joinedLost, "a4sx can't tell whether an answer is being written right now. It would be cut off.") {
		t.Fatalf("missing approved unknown running turn disclosure: %q", joinedLost)
	}
	if !strings.Contains(joinedLost, "hosting this session") {
		t.Fatalf("missing self-host disclosure: %q", joinedLost)
	}

	// Singular: 1 cell at work.
	u.snap = makeSnapWithCells([]map[string]any{
		{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
	})
	plan1 := u.PrepareProgramRestart("antigravity")
	want1 := "Antigravity uses 14 GB and has 1 cell at work. Restart it?"
	if plan1.Title != want1 {
		t.Fatalf("singular Title = %q, want %q", plan1.Title, want1)
	}

	// Zero cells at work.
	u.snap = makeSnapWithCells([]map[string]any{})
	plan0 := u.PrepareProgramRestart("antigravity")
	want0 := "Antigravity uses 14 GB. Restart it?"
	if plan0.Title != want0 {
		t.Fatalf("zero-cell Title = %q, want %q", plan0.Title, want0)
	}
}

func TestProgramsRestartAntigravityWaitsForLanguageServerAndRelaunchesExactPath(t *testing.T) {
	enableProgramsRestartSwitches(t)

	// Non-standard custom .app bundle path — relaunch MUST use this exact bundle path, never "Antigravity"!
	customBundle := "/Users/alice/Apps/Antigravity Nightly.app"
	mainExe := customBundle + "/Contents/MacOS/Antigravity"
	langExe := customBundle + "/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm64"

	var mu sync.Mutex
	procs := []ProcSample{
		{
			PID:               6100,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000006100,
			ExePath:           mainExe,
			BundlePath:        customBundle,
			MemoryBytes:       2 * 1024 * 1024 * 1024,
		},
		{
			PID:               6101,
			ParentPID:         1, // reparented to launchd!
			OwnerID:           "501",
			StartTimeUnixNano: 1700000006101,
			ExePath:           langExe,
			BundlePath:        customBundle,
			MemoryBytes:       12 * 1024 * 1024 * 1024,
		},
	}

	now := time.Date(2026, 12, 29, 22, 10, 0, 0, time.UTC)
	pollCount := 0
	relaunchedAtPoll := -1
	var relaunchedSpec AppRelaunchSpec

	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(customBundle, func() []ProcSample {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProcSample(nil), procs...)
		})
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Sleep: func(_ context.Context, d time.Duration) {
				mu.Lock()
				now = now.Add(d)
				pollCount++
				// Main Antigravity exited right away, language_server takes 2 more polls to exit!
				if pollCount == 2 {
					procs = nil
				}
				mu.Unlock()
			},
			GracefulTimeout:      500 * time.Millisecond,
			PollInterval:         50 * time.Millisecond,
			VerifyRestartTimeout: 100 * time.Millisecond,
			VerifyPollInterval:   10 * time.Millisecond,
			GracefulCloseApp: func(_ context.Context, target restartTargetProc) error {
				if target.PID != 6100 {
					t.Errorf("graceful close sent to non-root PID %d", target.PID)
				}
				mu.Lock()
				// Main Antigravity exits immediately, but language_server (6101) stays alive briefly!
				procs = procs[1:]
				mu.Unlock()
				return nil
			},
			RelaunchApp: func(_ context.Context, spec AppRelaunchSpec) error {
				mu.Lock()
				relaunchedAtPoll = pollCount
				relaunchedSpec = spec
				if len(procs) != 0 {
					t.Errorf("BUG: relaunched while language_server was still alive! procs=%+v", procs)
				}
				// New Antigravity process starts after relaunch.
				procs = []ProcSample{
					{
						PID:               6199,
						ParentPID:         1,
						OwnerID:           "501",
						StartTimeUnixNano: 1700000096199,
						ExePath:           mainExe,
						BundlePath:        customBundle,
						MemoryBytes:       2 * 1024 * 1024 * 1024,
					},
				}
				mu.Unlock()
				return nil
			},
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK || !plan.HasLanguageServer || plan.TargetProcessCount != 2 {
		t.Fatalf("expected HasLanguageServer=true and TargetProcessCount=2, got %+v", plan)
	}

	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if !res.OK || res.Code != "restarted" {
		t.Fatalf("ExecuteProgramRestart failed: %+v", res)
	}
	if relaunchedAtPoll < 2 {
		t.Fatalf("expected wait until poll 2 for language_server exit, relaunched at poll %d", relaunchedAtPoll)
	}
	if relaunchedSpec.BundlePath != customBundle || res.RelaunchedPath != customBundle {
		t.Fatalf("must relaunch exact custom .app bundle %q, got spec=%+v res=%+v", customBundle, relaunchedSpec, res)
	}
}

func TestProgramsRestartRefusesClaudeCodeInV1(t *testing.T) {
	enableProgramsRestartSwitches(t)

	const claudeBinPath = "/home/alice/.local/bin/claude"
	procs := []ProcSample{
		{
			PID:               7100,
			ParentPID:         1,
			OwnerID:           "1000",
			StartTimeUnixNano: 1700000007100,
			ExePath:           claudeBinPath,
			MemoryBytes:       420 * 1024 * 1024,
		},
	}
	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "design-review", "harness": "claude-code", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "linux",
			HomeDir:       "/home/alice",
			CurrentUserID: func() string { return "1000" },
			LookPath: func(name string) (string, error) {
				if name == "claude" {
					return claudeBinPath, nil
				}
				return "", errors.New("not found")
			},
			EvalSymlinks:  func(p string) (string, error) { return p, nil },
			Stat:          func(p string) (fs.FileInfo, error) { return fakeFileInfo{name: filepath.Base(p)}, nil },
			IsWritable:    func(string) bool { return true },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
			RunCommand: func(_ context.Context, name string, _ ...string) ([]byte, error) {
				if name == claudeBinPath {
					return []byte("2.1.358 (Claude Code)"), nil
				}
				return nil, errors.New("not found")
			},
		})
	}

	plan := u.PrepareProgramRestart("claude-code")
	if plan.OK || plan.Code != "not_supported" || plan.PlanID != "" {
		t.Fatalf("v1 Restart must refuse claude-code with not_supported, got %+v", plan)
	}
}

func TestProgramsRestartWindowsNoVisibleWindowNeverRoutesToForceEnd(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	procs := []ProcSample{
		{
			PID:               8100,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000008100,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       3 * 1024 * 1024 * 1024,
		},
	}

	forceCalls := 0
	relaunchCalls := 0
	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulTimeout: 50 * time.Millisecond,
			PollInterval:    10 * time.Millisecond,
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				// Simulate Windows closedCount == 0 (no visible top-level window reached).
				return errNoVisibleWindow
			},
			ForceEndProc: func(context.Context, restartTargetProc) error {
				forceCalls++
				return nil
			},
			RelaunchApp: func(context.Context, AppRelaunchSpec) error {
				relaunchCalls++
				return nil
			},
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK || plan.PlanID == "" {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}

	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK {
		t.Fatalf("expected OK=false on zero visible windows, got %+v", res)
	}
	if res.Code != "no_visible_window" {
		t.Fatalf("Code = %q, want %q (res=%+v)", res.Code, "no_visible_window", res)
	}
	if res.NeedsSecondQuestion {
		t.Fatalf("zero visible windows MUST NEVER route to NeedsSecondQuestion=true! got %+v", res)
	}
	if res.ForcePlanID != "" {
		t.Fatalf("zero visible windows MUST NEVER mint a ForcePlanID! got %q", res.ForcePlanID)
	}
	if forceCalls != 0 || relaunchCalls != 0 {
		t.Fatalf("expected 0 force kills and 0 relaunches, got force=%d relaunch=%d", forceCalls, relaunchCalls)
	}
	if !strings.Contains(res.Summary, "window") {
		t.Fatalf("expected plain-English window explanation in Summary, got %q", res.Summary)
	}
}

func TestProgramsRestartSecondQuestionWarnsAboutTerminalsBelow(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	procs := []ProcSample{
		{
			PID:               8200,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000008200,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       4 * 1024 * 1024 * 1024,
		},
	}

	now := time.Date(2026, 12, 29, 23, 0, 0, 0, time.UTC)
	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			Now:             func() time.Time { return now },
			Sleep:           func(_ context.Context, d time.Duration) { now = now.Add(d) },
			GracefulTimeout: 50 * time.Millisecond,
			PollInterval:    25 * time.Millisecond,
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				return nil // stays running -> second question
			},
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}
	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if !res.NeedsSecondQuestion || res.Code != "still_running_needs_second_question" {
		t.Fatalf("expected second question, got %+v", res)
	}
	want := "Ending Antigravity this way also stops everything running under it — including its terminals and whatever is running in them. Unsaved files will be lost."
	if res.SecondQuestionWarning != want {
		t.Fatalf("SecondQuestionWarning = %q, want %q", res.SecondQuestionWarning, want)
	}
}

func TestProgramsRestartReadsCellsFreshBeforeStop(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	procs := []ProcSample{
		{
			PID:               8300,
			ParentPID:         1,
			OwnerID:           "501",
			StartTimeUnixNano: 1700000008300,
			ExePath:           bundle + "/Contents/MacOS/Antigravity",
			BundlePath:        bundle,
			MemoryBytes:       4 * 1024 * 1024 * 1024,
		},
	}

	// u.snap stays STALE and valid ("build-box" named), while the fresh reader
	// reports a newly appeared unnamed cell right before Execute stops the app!
	freshReads := 0
	gracefulCalls := 0
	freshStateUnnamed := false

	u := &UI{
		snap: makeSnapWithCells([]map[string]any{
			{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
		}),
	}
	u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
		freshReads++
		if freshStateUnnamed {
			return []ProgramLiveCell{
				{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
				{Name: "", Harness: "antigravity", State: "running", Busy: true},
			}, true
		}
		return []ProgramLiveCell{
			{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
		}, true
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				gracefulCalls++
				return nil
			},
		}
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}
	if freshReads < 1 {
		t.Fatalf("expected Prepare to read cells fresh, got freshReads=%d", freshReads)
	}

	// Even though stale u.snap still looks clean, fresh cells now has an unnamed cell!
	freshStateUnnamed = true
	beforeExecReads := freshReads

	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK || res.Code != "cells_unnamed" {
		t.Fatalf("expected Execute to refuse via fresh cells read with cells_unnamed, got %+v", res)
	}
	if freshReads <= beforeExecReads {
		t.Fatalf("expected Execute to read cells fresh right before stopping, before=%d after=%d", beforeExecReads, freshReads)
	}
	if gracefulCalls != 0 {
		t.Fatalf("expected ZERO close signals when fresh cells check fails, got %d", gracefulCalls)
	}
}

func TestProgramsRestartVerifiesNewProcessAndReportsPartialCellRecovery(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	// Subtest 1: New process NEVER appears after relaunch -> OK=false, Code=restart_incomplete!
	t.Run("no_new_process_after_relaunch", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               8401,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000008401,
				ExePath:           mainExe,
				BundlePath:        bundle,
				MemoryBytes:       3 * 1024 * 1024 * 1024,
			},
		}
		now := time.Date(2026, 12, 29, 23, 5, 0, 0, time.UTC)
		u := &UI{}
		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			return []ProgramLiveCell{
				{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
			}, true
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
				Now:                  func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:      50 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   25 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					procs = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					// Relaunch returns nil, but no new process ever shows up!
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if res.OK || res.Code != "restart_incomplete" || res.NewProcessAlive {
			t.Fatalf("expected OK=false Code=restart_incomplete NewProcessAlive=false, got %+v", res)
		}
	})

	// Subtest 2: New process appears, 1 of 3 cells comes back ("build-box"), 2 do NOT ("docs-bot", "studio-runner")!
	t.Run("partial_cell_recovery_names_both", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               8402,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000008402,
				ExePath:           mainExe,
				BundlePath:        bundle,
				MemoryBytes:       4 * 1024 * 1024 * 1024,
			},
		}
		liveCells := []ProgramLiveCell{
			{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
			{Name: "docs-bot", Harness: "antigravity", State: "running", Busy: true},
			{Name: "studio-runner", Harness: "antigravity", State: "running", Busy: true},
		}
		now := time.Date(2026, 12, 29, 23, 6, 0, 0, time.UTC)

		u := &UI{}
		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProgramLiveCell(nil), liveCells...), true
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
				Now:                  func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:      50 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   25 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					procs = nil
					liveCells = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					// New Antigravity process appears, but ONLY 1 of 3 cells comes back!
					procs = []ProcSample{
						{
							PID:               8499,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000098499,
							ExePath:           mainExe,
							BundlePath:        bundle,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					liveCells = []ProgramLiveCell{
						{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
					}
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
		if res.OK || res.Code != "partial_recovery" || !res.NewProcessAlive || res.NewProcessPID != 8499 {
			t.Fatalf("expected OK=false Code=partial_recovery NewProcessAlive=true PID=8499, got %+v", res)
		}
		if strings.Join(res.RestoredCells, ",") != "build-box" {
			t.Fatalf("RestoredCells = %v, want [build-box]", res.RestoredCells)
		}
		if strings.Join(res.MissingCells, ",") != "docs-bot,studio-runner" {
			t.Fatalf("MissingCells = %v, want [docs-bot studio-runner]", res.MissingCells)
		}
		for _, mustMention := range []string{"build-box", "docs-bot", "studio-runner"} {
			if !strings.Contains(res.Summary, mustMention) {
				t.Fatalf("Summary must name %q, got %q", mustMention, res.Summary)
			}
		}
	})

	// Subtest 3: Full verified restart (new process alive AND all 3 cells back -> OK=true, Code=restarted!)
	t.Run("full_verified_restart", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               8403,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000008403,
				ExePath:           mainExe,
				BundlePath:        bundle,
				MemoryBytes:       4 * 1024 * 1024 * 1024,
			},
		}
		liveCells := []ProgramLiveCell{
			{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
			{Name: "docs-bot", Harness: "antigravity", State: "running", Busy: true},
			{Name: "studio-runner", Harness: "antigravity", State: "running", Busy: true},
		}
		u := &UI{}
		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProgramLiveCell(nil), liveCells...), true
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
				GracefulTimeout:      50 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					procs = nil
					liveCells = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					procs = []ProcSample{
						{
							PID:               8500,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000098500,
							ExePath:           mainExe,
							BundlePath:        bundle,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					liveCells = []ProgramLiveCell{
						{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
						{Name: "docs-bot", Harness: "antigravity", State: "running", Busy: true},
						{Name: "studio-runner", Harness: "antigravity", State: "running", Busy: true},
					}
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
		if !res.OK || res.Code != "restarted" || !res.NewProcessAlive || res.NewProcessPID != 8500 {
			t.Fatalf("expected full verified restart, got %+v", res)
		}
		if len(res.MissingCells) != 0 || len(res.RestoredCells) != 3 {
			t.Fatalf("expected all 3 cells restored and 0 missing, got restored=%v missing=%v", res.RestoredCells, res.MissingCells)
		}
	})
}

func TestProgramsRestartWindowsSingleCallbackAndVisibleCheck(t *testing.T) {
	winRaw, err := os.ReadFile("programs_restart_windows.go")
	if err != nil {
		t.Fatalf("read programs_restart_windows.go: %v", err)
	}
	src := string(winRaw)

	if !strings.Contains(src, `NewProc("IsWindowVisible")`) || !strings.Contains(src, "procIsWindowVisible.Call") {
		t.Fatal("programs_restart_windows.go must check IsWindowVisible before posting WM_CLOSE")
	}
	if !strings.Contains(src, "sync.Once") {
		t.Fatal("programs_restart_windows.go must allocate EnumWindows callback once via sync.Once")
	}
	if count := strings.Count(src, "syscall.NewCallback("); count != 1 {
		t.Fatalf("expected exactly 1 syscall.NewCallback call in programs_restart_windows.go, got %d", count)
	}
	if !strings.Contains(src, "errNoVisibleWindow") {
		t.Fatal("programs_restart_windows.go must return errNoVisibleWindow when 0 visible windows are reached")
	}
	if strings.Contains(src, `"--resume"`) {
		t.Fatal("programs_restart_windows.go must NOT spawn detached `--resume` processes")
	}
}

func TestProgramsRestartRefusesUnsupportedPrograms(t *testing.T) {
	enableProgramsRestartSwitches(t)

	u := &UI{snap: makeSnapWithCells([]map[string]any{})}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "linux",
			CurrentUserID: func() string { return "1000" },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
			LookPath:      func(string) (string, error) { return "", errors.New("not found") },
			Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
		})
	}

	for _, id := range []string{"claude-code", "codex", "cursor", "grok", "opencode", "chatgpt", "unknown", ""} {
		plan := u.PrepareProgramRestart(id)
		if plan.OK || plan.Code != "not_supported" || plan.PlanID != "" {
			t.Errorf("program %q: got %+v, want OK=false Code=not_supported PlanID=''", id, plan)
		}
	}
}

func TestProgramsRestartFrontendModalContracts(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/programs_live.js")
	if err != nil {
		t.Fatalf("missing assets/programs_live.js: %v", err)
	}
	jsSrc := string(jsBytes)
	if strings.Contains(jsSrc, "innerHTML") {
		t.Fatal("assets/programs_live.js must not use innerHTML")
	}
	if regexp.MustCompile(`(?i)coming\s+soon`).MatchString(jsSrc) {
		t.Fatal("assets/programs_live.js must not contain 'coming soon'")
	}

	// Verify white-card background & full-width polish in assets/app.css (approval ID: 2026-12-29-programs).
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("missing assets/app.css: %v", err)
	}
	cssStr := string(cssBytes)
	if !strings.Contains(cssStr, ".l4-more-settings-host .settings-content") || !strings.Contains(cssStr, "background: transparent;") {
		t.Fatal("assets/app.css missing white-card transparent rule for .l4-more-settings-host .settings-content")
	}
	if !strings.Contains(cssStr, ".l4-more-settings-host .ssec") || !strings.Contains(cssStr, "max-width: none;") {
		t.Fatal("assets/app.css missing full-width max-width: none rule for .l4-more-settings-host .ssec")
	}
	if !strings.Contains(cssStr, `.programs-list[data-programs-live-hidden="true"]`) {
		t.Fatal("assets/app.css missing display:none rule for hidden legacy #programs-list")
	}

	// Verify darwin restart code NEVER uses AppleScript / osascript or `open -a`.
	darwinSrc, err := os.ReadFile("programs_restart_darwin.go")
	if err != nil {
		t.Fatalf("read programs_restart_darwin.go: %v", err)
	}
	dStr := string(darwinSrc)
	if strings.Contains(dStr, "osascript") || strings.Contains(dStr, "System Events") {
		t.Fatal("programs_restart_darwin.go must NEVER use AppleScript / osascript")
	}
	if strings.Contains(dStr, `"-a"`) {
		t.Fatal("programs_restart_darwin.go must NEVER launch via `open -a` display name")
	}
	if !strings.Contains(dStr, "NSRunningApplication") {
		t.Fatal("programs_restart_darwin.go must use NSRunningApplication.terminate()")
	}
	if !strings.Contains(dStr, "runtime.LockOSThread()") || !strings.Contains(dStr, "objc_autoreleasePoolPush") || !strings.Contains(dStr, "objc_autoreleasePoolPop") {
		t.Fatal("programs_restart_darwin.go must wrap NSRunningApplication ObjC calls with runtime.LockOSThread() and an autorelease pool")
	}
	if strings.Contains(dStr, "exec.CommandContext(") {
		t.Fatal("programs_restart_darwin.go defaultRelaunchApp must use exec.Command + Start(), never exec.CommandContext")
	}

	// Verify the stack-move safety & RSS metric fallback in programs_live_proc_darwin.go.
	darwinProcSrc, err := os.ReadFile("programs_live_proc_darwin.go")
	if err != nil {
		t.Fatalf("read programs_live_proc_darwin.go: %v", err)
	}
	dpStr := string(darwinProcSrc)
	if strings.Contains(dpStr, "uintptr(unsafe.Pointer(&buf[0]))") {
		t.Fatal("programs_live_proc_darwin.go must pass unsafe.Pointer(&buf[0]), never uintptr(unsafe.Pointer(&buf[0]))")
	}
	if !strings.Contains(dpStr, `memMetric := "rss"`) {
		t.Fatal("programs_live_proc_darwin.go must set MemoryMetric to \"rss\" when falling back to ps RSS")
	}

	// Verify none of the OS defaultRelaunchApp implementations use exec.CommandContext.
	for _, fname := range []string{"programs_restart_darwin.go", "programs_restart_windows.go", "programs_restart_linux.go"} {
		raw, err := os.ReadFile(fname)
		if err != nil {
			t.Fatalf("read %s: %v", fname, err)
		}
		if strings.Contains(string(raw), "exec.CommandContext(") {
			t.Fatalf("%s must use exec.Command + Start(), never exec.CommandContext", fname)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	// Syntax-check ESM module directly.
	tmpMJS := filepath.Join(t.TempDir(), "programs_live.mjs")
	if err := os.WriteFile(tmpMJS, jsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", tmpMJS).CombinedOutput(); err != nil {
		t.Fatalf("node --check assets/programs_live.js failed: %v\n%s", err, out)
	}

	// Run Part 2 modal contracts test suite.
	if out, err := exec.Command(node, filepath.Join("testdata", "programs_restart_test.js")).CombinedOutput(); err != nil {
		t.Fatalf("testdata/programs_restart_test.js failed: %v\n%s", err, out)
	}
}
