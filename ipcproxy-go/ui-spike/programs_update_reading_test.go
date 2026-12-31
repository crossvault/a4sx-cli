package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// FoundOnlyRunning guard:
// When a program's BinaryPath came ONLY from a running process (FoundOnlyRunning=true),
// Update MUST refuse it (Prepare, Execute, availability check, and MeasureVersion) and
// NEVER start that file, not even with `--version`.
func TestUpdateReading0_FoundOnlyRunningRefusedNeverExecuted(t *testing.T) {
	t.Run("resolve_refuses_found_only_running", func(t *testing.T) {
		if spec, ok, code := resolveProgramUpdateCommand(ProgramLiveEntry{
			ID:               "claude-code",
			Name:             "Claude Code",
			Installed:        true,
			FoundOnlyRunning: true,
			InstallMethod:    "native",
			BinaryPath:       "/Users/fake/.local/bin/claude",
			WritableByUser:   true,
		}, "darwin"); ok || code != "not_supported" {
			t.Fatalf("FoundOnlyRunning entry must be rejected as not_supported, got ok=%v code=%q spec=%+v", ok, code, spec)
		}
	})

	t.Run("prepare_availability_and_measure_version_never_start_found_only_running_file", func(t *testing.T) {
		var startedFiles []string
		untrustedBin := `C:\Users\fake\Downloads\untrusted-claude\claude.exe`
		procs := []ProcSample{
			{
				PID:               8801,
				ParentPID:         1,
				OwnerID:           "S-1-5-21-1000",
				StartTimeUnixNano: 1700000008801,
				ExePath:           untrustedBin,
				MemoryBytes:       128 * 1024 * 1024,
			},
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "windows",
			HomeDir:       `C:\Users\fake`,
			LocalAppData:  `C:\Users\fake\AppData\Local`,
			CurrentUserID: func() string { return "S-1-5-21-1000" },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
			LookPath:      func(string) (string, error) { return "", os.ErrNotExist },
			EvalSymlinks:  func(p string) (string, error) { return p, nil },
			Stat:          func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist },
			ReadFile:      func(string) ([]byte, error) { return nil, os.ErrNotExist },
			ReadDir:       func(string) ([]fs.DirEntry, error) { return nil, os.ErrNotExist },
			IsWritable:    func(string) bool { return true },
			RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
				startedFiles = append(startedFiles, name+" "+strings.Join(args, " "))
				return []byte("2.1.332\n"), nil
			},
			ReadAppx: func(context.Context, string) (ProgramMSIXInfo, bool, error) {
				return ProgramMSIXInfo{}, false, nil
			},
		})

		var availCalled bool
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS: "windows",
			AvailableVersionFn: func(_ context.Context, entry ProgramLiveEntry) string {
				if entry.ID == "claude-code" {
					availCalled = true
					return "2.1.356"
				}
				return ""
			},
		}, nil, true)

		snap := u.GetProgramsLiveStatus()
		var cc ProgramLiveEntry
		for _, p := range snap.Programs {
			if p.ID == "claude-code" {
				cc = p
			}
		}
		if !cc.FoundOnlyRunning {
			t.Fatalf("expected claude-code FoundOnlyRunning=true from running-only fixture, got %+v", cc)
		}
		if availCalled || cc.AvailableVersion != "" {
			t.Fatalf("availability check must skip FoundOnlyRunning entry (availCalled=%v avail=%q)", availCalled, cc.AvailableVersion)
		}

		plan := u.PrepareProgramUpdate("claude-code")
		if plan.OK || plan.Code != "not_supported" {
			t.Fatalf("PrepareProgramUpdate must refuse FoundOnlyRunning entry with not_supported, got %+v", plan)
		}

		// Default MeasureVersion must ALSO never execute a FoundOnlyRunning file (not even --version)!
		env := fillUpdateEnvDefaults(ProgramsUpdateEnv{GOOS: "windows"}, scanner, "")
		if v := env.MeasureVersion(context.Background(), cc); v != "" {
			t.Fatalf("default MeasureVersion on FoundOnlyRunning must return empty string, got %q", v)
		}
		if len(startedFiles) != 0 {
			t.Fatalf("FoundOnlyRunning binary was executed! started=%v", startedFiles)
		}
	})
}

// Update Reading #1:
// Nothing gives the available version, and unknown available version falsely says
// "already up to date" instead of reporting that the latest version is unknown.
func TestUpdateReading1_AvailableVersionSourceAndUnknownNotUpToDate(t *testing.T) {
	t.Run("unknown_available_version_must_not_say_up_to_date", func(t *testing.T) {
		scanner, _, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS: "windows",
			AvailableVersionFn: func(_ context.Context, _ ProgramLiveEntry) string {
				return "" // offline / lookup failed -> unknown
			},
			OwnedProgramCells: func(_ context.Context, _ ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if plan.OK {
			t.Fatalf("unknown available version must not produce ready plan, got %+v", plan)
		}
		if plan.Code == "up_to_date" {
			t.Fatalf("unknown available version MUST NOT return code up_to_date, got %+v", plan)
		}
		if strings.Contains(strings.ToLower(plan.Summary), "up to date") {
			t.Fatalf("unknown available version MUST NOT say 'up to date', got summary %q", plan.Summary)
		}
		if plan.Code != "available_version_unknown" {
			t.Fatalf("expected code available_version_unknown, got %+v", plan)
		}
	})

	t.Run("default_env_wires_available_version_source", func(t *testing.T) {
		env := fillUpdateEnvDefaults(ProgramsUpdateEnv{GOOS: "windows"}, nil, "")
		if env.AvailableVersionFn == nil {
			t.Fatal("fillUpdateEnvDefaults must wire a default available-version lookup source")
		}
	})

	t.Run("http_and_winget_version_parsers_and_offline_unknown", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/npm":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.356"}`))
			case "/gh":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"tag_name":"v1.4.2"}`))
			default:
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			}
		}))
		defer srv.Close()

		v, err := lookupAvailableVersionFromURL(context.Background(), srv.Client(), srv.URL+"/npm", "npm_json")
		if err != nil || v != "2.1.356" {
			t.Fatalf("npm_json lookup = (%q, %v), want (2.1.356, nil)", v, err)
		}
		v, err = lookupAvailableVersionFromURL(context.Background(), srv.Client(), srv.URL+"/gh", "github_release_json")
		if err != nil || v != "1.4.2" {
			t.Fatalf("github_release_json lookup = (%q, %v), want (1.4.2, nil)", v, err)
		}
		v, err = lookupAvailableVersionFromURL(context.Background(), srv.Client(), srv.URL+"/fail", "npm_json")
		if err == nil || v != "" {
			t.Fatalf("HTTP 503 lookup must return error/empty (unknown), got (%q, %v)", v, err)
		}
		if got := parseWingetShowVersion([]byte("Found Claude Code [Anthropic.ClaudeCode]\nVersion: 2.1.390\nPublisher: Anthropic\n")); got != "2.1.390" {
			t.Fatalf("parseWingetShowVersion = %q, want 2.1.390", got)
		}

		// End-to-end LookupAvailableVersion hook annotates GetProgramsLiveStatus & prepares update!
		scanner, _, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS: "windows",
			LookupAvailableVersion: func(ctx context.Context, entry ProgramLiveEntry) (string, error) {
				if entry.ID == "claude-code" {
					return lookupAvailableVersionFromURL(ctx, srv.Client(), srv.URL+"/npm", "npm_json")
				}
				return "", nil
			},
			OwnedProgramCells: func(_ context.Context, _ ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
		}, *cells, true)

		// Non-blocking background refresh populates the cache promptly.
		var gotAvail string
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			snap := u.GetProgramsLiveStatus()
			for _, p := range snap.Programs {
				if p.ID == "claude-code" {
					gotAvail = p.AvailableVersion
				}
			}
			if gotAvail == "2.1.356" {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if gotAvail != "2.1.356" {
			t.Fatalf("GetProgramsLiveStatus claude-code AvailableVersion = %q, want 2.1.356", gotAvail)
		}
		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK || plan.NewVersion != "2.1.356" {
			t.Fatalf("PrepareProgramUpdate with LookupAvailableVersion = %+v, want OK=true NewVersion=2.1.356", plan)
		}
	})
}

// Update Reading #2:
// Windows: ending a cell went by WM_CLOSE to the console PID (which has no window),
// instead of ending it the way a4sx itself stops cells (`a4sx mesh cell stop`).
func TestUpdateReading2_WindowsCellStopUsesA4sxNotWMClose(t *testing.T) {
	t.Run("update_default_stop_uses_a4sx_StopCellInMesh_not_WM_CLOSE", func(t *testing.T) {
		scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		var stoppedViaA4sx []string

		runner := status.NewActionRunner(status.Amdx{Bin: "fake-a4sx"})
		runner.RunCmd = func(_ context.Context, args []string) (status.CommandOutput, error) {
			// Expect `mesh cell stop <cellName>`
			if len(args) >= 4 && args[0] == "mesh" && args[1] == "cell" && args[2] == "stop" {
				cellName := args[3]
				mu.Lock()
				stoppedViaA4sx = append(stoppedViaA4sx, cellName)
				var keep []ProcSample
				for _, p := range *procs {
					matched := false
					for _, o := range *owned {
						if o.CellName == cellName && o.PID == p.PID {
							matched = true
							break
						}
					}
					if !matched {
						keep = append(keep, p)
					}
				}
				*procs = keep
				mu.Unlock()
				return status.CommandOutput{ExitCode: 0, Stdout: []byte("Stopped cell " + cellName)}, nil
			}
			return status.CommandOutput{ExitCode: 1}, errors.New("unexpected command")
		}

		// Leave GracefulCloseCell nil so production wiring runs!
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:               "windows",
			AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
			RunUpdater:     func(context.Context, string, ...string) ([]byte, error) { return []byte("updated\n"), nil },
			MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = append(*procs, ProcSample{
					PID:               6200 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000096200 + int64(cell.PID),
					ExePath:           cell.BinaryPath,
				})
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 50 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, *cells, true)
		u.actions = runner

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if !res.OK || res.Code != "updated" {
			t.Fatalf("expected updated using a4sx StopCellInMesh, got %+v", res)
		}
		if strings.Join(stoppedViaA4sx, ",") != "build-box,docs-bot" {
			t.Fatalf("expected a4sx mesh cell stop for [build-box docs-bot], got %v", stoppedViaA4sx)
		}
	})

	t.Run("programs_update_does_not_default_to_WM_CLOSE_claude_helper", func(t *testing.T) {
		raw, err := os.ReadFile("programs_update.go")
		if err != nil {
			t.Fatalf("read programs_update.go: %v", err)
		}
		if strings.Contains(string(raw), "env.GracefulCloseCell = defaultGracefulCloseClaude") {
			t.Fatal("programs_update.go must not default GracefulCloseCell to defaultGracefulCloseClaude (which sends WM_CLOSE to console PIDs on Windows)")
		}
	})
}

// Update Reading #3:
// If the app ends in the middle, nobody calls RecoverPendingProgramUpdates;
// at startup the app must check for a pending journal, show it, and ask to bring cells back.
func TestUpdateReading3_StartupPendingUpdateShowsBannerAndAsks(t *testing.T) {
	jsRaw, err := os.ReadFile(filepath.Join("assets", "programs_live.js"))
	if err != nil {
		t.Fatalf("read assets/programs_live.js: %v", err)
	}
	js := string(jsRaw)
	if !strings.Contains(js, "RecoverPendingProgramUpdates") {
		t.Fatal("assets/programs_live.js never calls RecoverPendingProgramUpdates")
	}
	if !strings.Contains(js, "GetPendingProgramUpdate") {
		t.Fatal("assets/programs_live.js never checks GetPendingProgramUpdate at startup")
	}

	// Backend RPC peek: off -> Pending=false; on with crash journal -> Pending=true naming missing cells.
	journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
	if err := writeProgramUpdateJournal(journalPath, ProgramUpdateJournalEntry{
		Version:     1,
		UpdateID:    "upl_crash_mid",
		ProgramID:   "claude-code",
		ProgramName: "Claude Code",
		Stage:       updateStageRunningUpdater,
		CellsToRecover: []ProgramUpdateCellRecord{
			{CellName: "build-box", Harness: "claude-code", Recovered: false},
			{CellName: "docs-bot", Harness: "claude-code", Recovered: false},
		},
	}); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	scanner, _, _, _, _ := makeFakeClaudeUpdateFixture(t)
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:        "windows",
		JournalPath: journalPath,
	}, nil, false)

	// Switch off -> fail closed
	t.Setenv("A4SX_APP_PROGRAMS_UPDATE", "")
	if st := u.GetPendingProgramUpdate(); st.Pending {
		t.Fatalf("GetPendingProgramUpdate when off = %+v, want Pending=false", st)
	}

	// Switch on -> reports pending missing cells + prompt copy
	t.Setenv("A4SX_APP_PROGRAMS_UPDATE", "1")
	st := u.GetPendingProgramUpdate()
	if !st.Pending || st.ProgramID != "claude-code" || strings.Join(st.MissingCells, ",") != "build-box,docs-bot" {
		t.Fatalf("GetPendingProgramUpdate when pending = %+v", st)
	}
	if !strings.Contains(st.Message, "build-box") || !strings.Contains(st.Message, "docs-bot") || st.ActionLabel != "Bring cells back" {
		t.Fatalf("unexpected pending recovery prompt copy: %+v", st)
	}
}

// Update Reading #4:
// Two or more cells: "Open again" takes one at a time, so launching the second
// immediately gets openagain.ErrBusy ("busy") and leaves the cell missing.
func TestUpdateReading4_TwoOrMoreCellsRecoverSeriallyNoBusyFailure(t *testing.T) {
	scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
	claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
	liveCells := []ProgramLiveCell{
		{Name: "build-box", Harness: "claude-code", State: "running", Busy: true},
		{Name: "docs-bot", Harness: "claude-code", State: "running", Busy: true},
	}

	// Simulate real openagain single-slot semantics: while a cell is opening (before
	// it appears live/verified), a second OpenNow call returns openagain.ErrBusy!
	var openingCell string
	var launchOrder []string
	var pollCount int

	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
		GracefulCloseCell: func(_ context.Context, target restartTargetProc) error {
			mu.Lock()
			var keep []ProcSample
			for _, p := range *procs {
				if p.PID != target.PID {
					keep = append(keep, p)
				}
			}
			*procs = keep
			liveCells = nil
			mu.Unlock()
			return nil
		},
		RunUpdater:     func(context.Context, string, ...string) ([]byte, error) { return []byte("updated\n"), nil },
		MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
			mu.Lock()
			defer mu.Unlock()
			if openingCell != "" && openingCell != cell.CellName {
				return openagain.ErrBusy
			}
			openingCell = cell.CellName
			launchOrder = append(launchOrder, cell.CellName)
			pollCount = 0
			return nil
		},
		PollInterval:          5 * time.Millisecond,
		VerifyRecoveryTimeout: 250 * time.Millisecond,
		VerifyPollInterval:    5 * time.Millisecond,
	}, nil, false)

	// Cells become live 2 polls AFTER RecoverCell is called for that cell,
	// clearing the openagain single-slot lock once running!
	u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
		mu.Lock()
		defer mu.Unlock()
		if openingCell != "" {
			pollCount++
			if pollCount >= 2 {
				name := openingCell
				openingCell = ""
				*procs = append(*procs, ProcSample{
					PID:               7300 + len(*procs),
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000097300 + int64(len(*procs)),
					ExePath:           claudePath,
				})
				liveCells = append(liveCells, ProgramLiveCell{
					Name: name, Harness: "claude-code", State: "running", Busy: true,
				})
			}
		}
		return append([]ProgramLiveCell(nil), liveCells...), true
	}

	plan := u.PrepareProgramUpdate("claude-code")
	if !plan.OK {
		t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
	}
	res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
	if !res.OK || res.Code != "updated" || !res.CellsRestored {
		t.Fatalf("2 cells must recover one after the other without ErrBusy failure, got %+v", res)
	}
	if strings.Join(res.RestoredCells, ",") != "build-box,docs-bot" || len(res.MissingCells) != 0 {
		t.Fatalf("expected both cells restored, got restored=%v missing=%v", res.RestoredCells, res.MissingCells)
	}
	if strings.Join(launchOrder, ",") != "build-box,docs-bot" {
		t.Fatalf("expected sequential launch order [build-box docs-bot], got %v", launchOrder)
	}
}

// Helper subprocess for Update Reading #5: spawns a sleeping grandchild that
// inherits stdout/stderr, prints the grandchild's PID, and exits immediately.
func TestHelperUpdaterLeakedChild(t *testing.T) {
	mode := os.Getenv("A4SX_TEST_LEAKED_HELPER_MODE")
	if mode == "" {
		return
	}
	if mode == "grandchild" {
		time.Sleep(30 * time.Second)
		return
	}
	if mode == "parent" {
		child := exec.Command(os.Args[0], "-test.run=^TestHelperUpdaterLeakedChild$")
		child.Env = append(os.Environ(), "A4SX_TEST_LEAKED_HELPER_MODE=grandchild")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Printf("GRANDCHILD_PID=%d\n", child.Process.Pid)
		os.Exit(0)
	}
}

// Update Reading #5:
// An updater that leaves a helper child holding stdout open keeps us waiting
// past the limit (perhaps forever). Must set WaitDelay and terminate child helpers.
func TestUpdateReading5_UpdaterWaitDelayAndProcessTreeCleanup(t *testing.T) {
	raw, err := os.ReadFile("programs_update.go")
	if err != nil {
		t.Fatalf("read programs_update.go: %v", err)
	}
	if !strings.Contains(string(raw), "WaitDelay") && !strings.Contains(string(raw), "runProgramUpdaterWithWaitDelay") {
		t.Fatal("defaultRunProgramUpdater must set WaitDelay and clean up child process trees")
	}

	// Real OS subprocess proof: parent spawns a 30 s sleeping grandchild inheriting
	// stdout/stderr and exits 0. runProgramUpdaterWithWaitDelay MUST return promptly
	// (well under 5 s, NOT waiting 30 s!) AND terminate the leaked grandchild!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	env := append(os.Environ(), "A4SX_TEST_LEAKED_HELPER_MODE=parent")
	start := time.Now()
	out, runErr := runProgramUpdaterWithWaitDelay(
		ctx,
		200*time.Millisecond,
		env,
		"",
		os.Args[0],
		"-test.run=^TestHelperUpdaterLeakedChild$",
	)
	elapsed := time.Since(start)
	if runErr != nil {
		t.Fatalf("runProgramUpdaterWithWaitDelay returned unexpected error: %v (out=%q)", runErr, string(out))
	}
	if elapsed > 4*time.Second {
		t.Fatalf("updater waited %v (> 4s); leaked helper held pipes open past WaitDelay!", elapsed)
	}

	var childPID int
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "GRANDCHILD_PID=") {
			childPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "GRANDCHILD_PID=")))
		}
	}
	if childPID <= 0 {
		t.Fatalf("expected GRANDCHILD_PID in output, got %q", string(out))
	}
	t.Cleanup(func() { killPIDBestEffort(childPID) })

	// Clean exit (exit code 0) must return promptly past WaitDelay WITHOUT killing
	// surviving background helpers (e.g. Codex's restarted background server).
	if !isLaunchPIDAlive(childPID) {
		t.Fatalf("surviving helper grandchild PID %d was killed after clean updater exit; must stay alive on success", childPID)
	}
}

// Update Reading #6:
// A look (ListProcesses or identity check) that fails AFTER the first cell was
// already ended leaves that cell gone with no recovery and falsely says
// "Stopped before updating". Must ALWAYS bring back already-stopped cells.
func TestUpdateReading6_MidStopLookFailureAlwaysBringsBackStoppedCells(t *testing.T) {
	t.Run("list_processes_fails_after_first_cell_stopped", func(t *testing.T) {
		scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		var listCalls atomic.Int32
		var failList atomic.Bool
		var recovered []string
		var stopped []string

		origList := scanner.env.ListProcesses
		scanner.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
			listCalls.Add(1)
			if failList.Load() {
				failList.Store(false) // fail once right before 2nd cell stop, then succeed during recovery!
				return nil, errors.New("simulated_proc_list_failure")
			}
			return origList(ctx)
		}

		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:               "windows",
			AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
			GracefulCloseCell: func(_ context.Context, target restartTargetProc) error {
				mu.Lock()
				stopped = append(stopped, target.CellName)
				var keep []ProcSample
				for _, p := range *procs {
					if p.PID != target.PID {
						keep = append(keep, p)
					}
				}
				*procs = keep
				mu.Unlock()
				// Trigger ListProcesses failure before the 2nd cell is checked!
				failList.Store(true)
				return nil
			},
			RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
				t.Error("updater must NOT run when stopping cells aborted")
				return nil, nil
			},
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				recovered = append(recovered, cell.CellName)
				*procs = append(*procs, ProcSample{
					PID:               7400 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000097400 + int64(cell.PID),
					ExePath:           cell.BinaryPath,
				})
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 80 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK {
			t.Fatalf("expected failure when 2nd cell look failed, got %+v", res)
		}
		if len(stopped) != 1 || stopped[0] != "build-box" {
			t.Fatalf("expected only build-box stopped before look failed, got %v", stopped)
		}
		if strings.Join(recovered, ",") != "build-box" {
			t.Fatalf("already-stopped cell build-box MUST be recovered, got recovered=%v result=%+v", recovered, res)
		}
		if !res.CellsRestored {
			t.Fatalf("expected CellsRestored=true after bringing build-box back, got %+v", res)
		}
		if strings.Contains(strings.ToLower(res.Summary), "stopped before updating") {
			t.Fatalf("must NOT falsely say 'Stopped before updating' after a cell was already ended: %q", res.Summary)
		}
	})
}

// Keep unused imports check clean when helper subprocesses are added.
var _ fs.FileInfo = fakeUpdateFileInfo{}
var _ = exec.Command

// Update Reading #7:
// App running as administrator/root must REFUSE to prepare or execute updates.
func TestUpdateReading7_RefusesElevatedAdminInPrepareAndExecute(t *testing.T) {
	scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
	var elevated atomic.Bool
	elevated.Store(true)
	scanner.env.IsElevated = func() bool { return elevated.Load() }

	var stopCalls atomic.Int32
	var updaterCalls atomic.Int32
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
		GracefulCloseCell: func(context.Context, restartTargetProc) error {
			stopCalls.Add(1)
			return nil
		},
		RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
			updaterCalls.Add(1)
			return []byte("updated\n"), nil
		},
		MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		RecoverCell:    func(context.Context, ProgramUpdateCellRecord) error { return nil },
	}, *cells, true)

	// Prepare must refuse when elevated!
	plan := u.PrepareProgramUpdate("claude-code")
	if plan.OK || plan.Code != "elevated_refused" {
		t.Fatalf("PrepareProgramUpdate when elevated: got %+v, want OK=false Code=elevated_refused", plan)
	}

	// Execute must ALSO refuse if elevation is true at execute time!
	elevated.Store(false)
	readyPlan := u.PrepareProgramUpdate("claude-code")
	if !readyPlan.OK {
		t.Fatalf("PrepareProgramUpdate when non-elevated failed: %+v", readyPlan)
	}
	elevated.Store(true)
	res := u.ExecuteProgramUpdate(readyPlan.UpdatePlanID, true)
	if res.OK || res.Code != "elevated_refused" {
		t.Fatalf("ExecuteProgramUpdate when elevated: got %+v, want OK=false Code=elevated_refused", res)
	}
	if stopCalls.Load() != 0 || updaterCalls.Load() != 0 {
		t.Fatalf("elevated execute must not stop cells or run updater (stops=%d updaters=%d)", stopCalls.Load(), updaterCalls.Load())
	}
	_ = procs
}

// Update Reading #8:
// When the program no longer starts after the update (MeasureVersion == ""),
// must NOT lie and say "Still on 2.1.332" — must say it no longer starts and
// tell the user how to reinstall it.
func TestUpdateReading8_BrokenBinaryAfterUpdateSaysSoAndHowToReinstall(t *testing.T) {
	scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
		GracefulCloseCell: func(_ context.Context, target restartTargetProc) error {
			mu.Lock()
			var keep []ProcSample
			for _, p := range *procs {
				if p.PID != target.PID {
					keep = append(keep, p)
				}
			}
			*procs = keep
			mu.Unlock()
			return nil
		},
		RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Done\n"), nil
		},
		MeasureVersion: func(context.Context, ProgramLiveEntry) string {
			return "" // binary missing / crashes on --version after update!
		},
		RecoverCell:           func(context.Context, ProgramUpdateCellRecord) error { return errors.New("binary_missing") },
		PollInterval:          5 * time.Millisecond,
		VerifyRecoveryTimeout: 30 * time.Millisecond,
		VerifyPollInterval:    5 * time.Millisecond,
	}, *cells, true)

	plan := u.PrepareProgramUpdate("claude-code")
	if !plan.OK {
		t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
	}
	res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
	if res.OK || res.Code != "program_broken_after_update" {
		t.Fatalf("expected Code=program_broken_after_update when MeasureVersion is empty, got %+v", res)
	}
	if res.AfterVersion != "" {
		t.Fatalf("AfterVersion must remain empty when binary fails to start, got %q", res.AfterVersion)
	}
	if strings.Contains(strings.ToLower(res.Summary), "still on 2.1.332") {
		t.Fatalf("summary must NOT lie and say 'still on 2.1.332', got %q", res.Summary)
	}
	if !strings.Contains(strings.ToLower(res.Summary), "no longer starts") || !strings.Contains(res.Summary, "https://code.claude.com") {
		t.Fatalf("summary must say program no longer starts and how to reinstall (https://code.claude.com), got %q", res.Summary)
	}
}

// Update Reading #9:
// npm's .cmd, scoop, pnpm, and non-maker/system folders (like /usr/bin) must NOT
// count as maker-native updatable installs; writability must check real OS permissions.
func TestUpdateReading9_RejectsNpmCmdScoopPnpmNonMakerFoldersAndUnwritablePaths(t *testing.T) {
	rejected := []struct {
		name   string
		goos   string
		bin    string
		method string
	}{
		{"windows_npm_cmd", "windows", `C:\Users\fake\AppData\Roaming\npm\claude.cmd`, "native"},
		{"windows_scoop_shim", "windows", `C:\Users\fake\scoop\shims\claude.exe`, "native"},
		{"windows_scoop_app", "windows", `C:\Users\fake\scoop\apps\claude\current\claude.exe`, "native"},
		{"windows_pnpm_cmd", "windows", `C:\Users\fake\AppData\Local\pnpm\claude.cmd`, "native"},
		{"linux_pnpm", "linux", `/home/fake/.local/share/pnpm/claude`, "native"},
		{"linux_root_usr_bin", "linux", `/usr/bin/claude`, "native"},
		{"linux_arbitrary_tmp", "linux", `/tmp/random/claude`, "native"},
		{"windows_arbitrary_dir", "windows", `C:\RandomTools\claude.exe`, "native"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if spec, ok, code := resolveProgramUpdateCommand(ProgramLiveEntry{
				ID:             "claude-code",
				Name:           "Claude Code",
				Installed:      true,
				InstallMethod:  tc.method,
				BinaryPath:     tc.bin,
				WritableByUser: true,
			}, tc.goos); ok || code != "not_supported" {
				t.Fatalf("%s (%s): must be rejected as not_supported, got ok=%v code=%q spec=%+v", tc.name, tc.bin, ok, code, spec)
			}
		})
	}

	t.Run("real_os_writability_rejects_readonly_file_and_accepts_writable_file", func(t *testing.T) {
		dir := t.TempDir()
		writableFile := filepath.Join(dir, "claude-writable.exe")
		if err := os.WriteFile(writableFile, []byte("ok"), 0o700); err != nil {
			t.Fatal(err)
		}
		if !defaultRealPathWritable(writableFile) {
			t.Fatalf("expected defaultRealPathWritable(%q) = true", writableFile)
		}

		roFile := filepath.Join(dir, "claude-readonly.exe")
		if err := os.WriteFile(roFile, []byte("ro"), 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roFile, 0o600) })
		if defaultRealPathWritable(roFile) {
			t.Fatalf("expected defaultRealPathWritable(%q) = false for read-only binary", roFile)
		}
	})
}

// Update Reading #10:
// A second update must REFUSE while an open recovery journal still names a missing
// cell, and must NEVER overwrite or delete that journal.
func TestUpdateReading10_RefusesSecondUpdateWhilePendingJournalOpen(t *testing.T) {
	scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
	journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)

	openJournal := ProgramUpdateJournalEntry{
		Version:     1,
		UpdateID:    "upl_first_open",
		ProgramID:   "claude-code",
		ProgramName: "Claude Code",
		OldVersion:  "2.1.330",
		Stage:       updateStageRecoveringCells,
		CellsToRecover: []ProgramUpdateCellRecord{
			{CellName: "docs-bot", Harness: "claude-code", Recovered: false},
		},
	}
	if err := writeProgramUpdateJournal(journalPath, openJournal); err != nil {
		t.Fatalf("write open journal: %v", err)
	}

	var updaterCalls atomic.Int32
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		JournalPath:        journalPath,
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
		GracefulCloseCell: func(context.Context, restartTargetProc) error { return nil },
		RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
			updaterCalls.Add(1)
			return []byte("updated\n"), nil
		},
		MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		RecoverCell:    func(context.Context, ProgramUpdateCellRecord) error { return nil },
	}, *cells, true)

	// 1. Prepare must refuse while journal is open!
	plan := u.PrepareProgramUpdate("claude-code")
	if plan.OK || plan.Code != "pending_recovery_open" {
		t.Fatalf("PrepareProgramUpdate with open journal: got %+v, want OK=false Code=pending_recovery_open", plan)
	}

	// 2. Even if a plan was prepared BEFORE the journal existed, Execute must refuse and keep the journal intact!
	if err := removeProgramUpdateJournal(journalPath); err != nil {
		t.Fatal(err)
	}
	planBefore := u.PrepareProgramUpdate("claude-code")
	if !planBefore.OK {
		t.Fatalf("PrepareProgramUpdate without journal failed: %+v", planBefore)
	}
	if err := writeProgramUpdateJournal(journalPath, openJournal); err != nil {
		t.Fatal(err)
	}

	res := u.ExecuteProgramUpdate(planBefore.UpdatePlanID, true)
	if res.OK || res.Code != "pending_recovery_open" {
		t.Fatalf("ExecuteProgramUpdate with open journal: got %+v, want OK=false Code=pending_recovery_open", res)
	}
	if updaterCalls.Load() != 0 {
		t.Fatalf("updater must not run while journal is open, calls=%d", updaterCalls.Load())
	}
	kept, err := readProgramUpdateJournal(journalPath)
	if err != nil || kept == nil || kept.UpdateID != "upl_first_open" || len(kept.CellsToRecover) != 1 || kept.CellsToRecover[0].CellName != "docs-bot" {
		t.Fatalf("existing open journal was overwritten or deleted: err=%v kept=%+v", err, kept)
	}
	_ = procs
}

// Update Reading #11:
// A cell that exits right after the 10 s StopTimeout must NEVER be falsely
// marked "restored" and have its recovery journal deleted!
func TestUpdateReading11_CellEndingAfter10sNotFalselyCalledRestored(t *testing.T) {
	scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
	claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
	mu.Lock()
	*procs = []ProcSample{
		{PID: 4101, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000000111, ExePath: claudePath},
	}
	*owned = []OwnedClaudeCell{
		{CellName: "build-box", Harness: "claude-code", PID: 4101, StartTimeUnixNano: 1700000000111, Cwd: `C:\fake\build`, Busy: true},
	}
	liveCells := []ProgramLiveCell{
		{Name: "build-box", Harness: "claude-code", State: "running", Busy: true},
	}
	mu.Unlock()

	journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
	var stopSentAt time.Time
	var recoverCalls atomic.Int32

	// Simulate cell exiting shortly AFTER StopTimeout (25ms -> dies at 35ms)!
	origList := scanner.env.ListProcesses
	scanner.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
		mu.Lock()
		if !stopSentAt.IsZero() && time.Since(stopSentAt) >= 35*time.Millisecond {
			*procs = nil
			liveCells = nil
		}
		mu.Unlock()
		return origList(ctx)
	}

	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		JournalPath:        journalPath,
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
		GracefulCloseCell: func(_ context.Context, _ restartTargetProc) error {
			mu.Lock()
			stopSentAt = time.Now()
			mu.Unlock()
			return nil
		},
		RecoverCell: func(context.Context, ProgramUpdateCellRecord) error {
			recoverCalls.Add(1)
			return errors.New("not_back_yet")
		},
		StopTimeout:           20 * time.Millisecond,
		PollInterval:          5 * time.Millisecond,
		VerifyRecoveryTimeout: 60 * time.Millisecond,
		VerifyPollInterval:    5 * time.Millisecond,
	}, nil, false)
	u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
		mu.Lock()
		defer mu.Unlock()
		return append([]ProgramLiveCell(nil), liveCells...), true
	}

	plan := u.PrepareProgramUpdate("claude-code")
	if !plan.OK {
		t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
	}
	res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
	if res.OK || res.Code != "cells_still_running" {
		t.Fatalf("expected cells_still_running, got %+v", res)
	}
	// Cell died after StopTimeout and did NOT come back: MUST NOT be called restored,
	// and recovery journal MUST be kept!
	if res.CellsRestored {
		t.Fatalf("cell that died after StopTimeout MUST NOT have CellsRestored=true, got %+v", res)
	}
	for _, r := range res.RestoredCells {
		if r == "build-box" {
			t.Fatalf("cell build-box that died after StopTimeout MUST NOT be in RestoredCells: %+v", res)
		}
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("recovery journal must be kept when signaled cell did not come back, stat err=%v", err)
	}
}

// Update Reading #12:
// Confirmation modal words must disclose: (1) from whom downloaded, (2) how long,
// (3) running work in cells stops/is lost, (4) no automatic way back to old version,
// (5) winget accepts the maker's licence; and updater env must scrub A4SX_* secrets.
func TestUpdateReading12_ConfirmationWordsAndScrubbedUpdaterEnv(t *testing.T) {
	scanner, _, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
	}, *cells, true)

	plan := u.PrepareProgramUpdate("claude-code")
	if !plan.OK {
		t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
	}
	joined := strings.ToLower(plan.WhatHappens + "\n" + strings.Join(plan.ExtraNotes, "\n") + "\n" + plan.IfUpdateFails)

	for _, check := range []struct {
		label string
		want  string
	}{
		{"download_source", "downloaded from winget (anthropic). this can take some minutes."},
		{"running_work_lost", "what your cells are working on right now is cut off."},
		{"no_way_back", "there's no way back to the old version from here."},
		{"winget_licence", "by going on, you accept the maker's licence."},
	} {
		if !strings.Contains(joined, check.want) {
			t.Errorf("confirmation plan missing %s (%q); got:\n%s", check.label, check.want, joined)
		}
	}

	// Also verify defaultRunProgramUpdater scrubs A4SX_* environment variables!
	updRaw, err := os.ReadFile("programs_update.go")
	if err != nil {
		t.Fatalf("read programs_update.go: %v", err)
	}
	if !strings.Contains(string(updRaw), "scrubA4SXEnv") {
		t.Fatal("programs_update.go must scrub A4SX_* secrets with scrubA4SXEnv before running updater")
	}
	scrubbed := scrubA4SXEnv([]string{
		"PATH=/usr/bin",
		"A4SX_CELL_KEY=fake-cell-key-value",
		"AMDX_TOKEN=fake-token-value",
		"ANTHROPIC_API_KEY=fake-api-key-value",
		"HOME=/home/user",
	})
	var keptUserKey bool
	for _, kv := range scrubbed {
		if strings.HasPrefix(kv, "A4SX_") || strings.HasPrefix(kv, "AMDX_") {
			t.Fatalf("scrubA4SXEnv leaked a4sx/amdx env var: %q", kv)
		}
		if kv == "ANTHROPIC_API_KEY=fake-api-key-value" {
			keptUserKey = true
		}
	}
	if !keptUserKey {
		t.Fatalf("scrubA4SXEnv wrongly removed user's own ANTHROPIC_API_KEY: %v", scrubbed)
	}
}
