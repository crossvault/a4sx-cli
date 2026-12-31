package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	if goos := os.Getenv(asProgramEnv); goos != "" {
		targetOSFunc = func() string { return goos }
		installHooks.macLaunchAgentsDir = testLaunchAgentsDir()
		main()
	}
	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	if runtime.GOOS == "windows" {
		// Isolate t.TempDir() from host %TEMP% inherited non-owner ACEs (e.g. AppContainer/sandbox SIDs)
		// so CLI test fixtures created under t.TempDir() inherit a protected owner+SYSTEM DACL matching
		// a clean Windows user profile without touching production ACL checks.
		privTmp := filepath.Join(testiso.Root(), "wtmp") // "tmp" is testiso's own
		if err := pf.MkdirPrivate(privTmp); err != nil {
			fmt.Fprintln(os.Stderr, "cmd/a4sx test tmp:", err)
			done()
			os.Exit(1)
		}
		for _, k := range []string{"TMP", "TEMP"} {
			if err := os.Setenv(k, privTmp); err != nil {
				fmt.Fprintln(os.Stderr, "cmd/a4sx test", k+":", err)
				done()
				os.Exit(1)
			}
		}
	}
	install.GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	orchestrator.GuardSideEffectsForTest()
	launch.NoSystemPolicyForTest()
	endWatchdogTaskFunc = func(taskName string) error {
		panic(fmt.Sprintf("cmd/a4sx test guard: real EndWatchdogTask(%q) blocked; stub endWatchdogTaskFunc", taskName))
	}
	runningCellsFunc = func() []cli.RunningCell {
		panic("cmd/a4sx test guard: real cli.RunningCells() blocked; stub runningCellsFunc")
	}
	procLookupFunc = func(pid int) *cli.ProcFacts {
		panic(fmt.Sprintf("cmd/a4sx test guard: real cli.Proc(%d) blocked; stub procLookupFunc", pid))
	}
	signalVerifiedFunc = func(pid int, start string) string {
		panic(fmt.Sprintf("cmd/a4sx test guard: real cli.SignalVerified(%d, %q) blocked; stub signalVerifiedFunc", pid, start))
	}
	attachStopMarkFunc = func(iid string, on bool) {
		panic(fmt.Sprintf("cmd/a4sx test guard: real ccattach.StopMark(%q, %v) blocked; stub attachStopMarkFunc", iid, on))
	}
	code := watch.Verify(m.Run())
	done()
	os.Exit(code)
}

// #3342 round 3 point 5: no test here reaches the person's real a4sx or Claude Code folders.
func TestIsolatedFromTheRealSetup(t *testing.T) {
	dir, err := install.DefaultInstallDir()
	if err != nil {
		t.Fatalf("DefaultInstallDir: %v", err)
	}
	sm, err := install.DefaultStartMenuDir()
	if err != nil {
		t.Fatalf("DefaultStartMenuDir: %v", err)
	}
	paths := []string{cli.Home(), cli.StateHome(), cli.CfgDir(), dir}
	if sm != "" {
		paths = append(paths, sm)
	}
	testiso.Check(t, paths...)
}
