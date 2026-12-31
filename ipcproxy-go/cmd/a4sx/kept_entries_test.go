package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

const keptTask = `\a4sx\host-watchdog-0123456789ab`

func TestKeptEntryTexts(t *testing.T) {
	const other, unknown = " Only if you don't use that copy any more, remove it with: ", " Only if you don't use a4sx on this computer any more, remove it with: "
	task := install.KeptEntry{Kind: install.EntryTask, Name: keptTask}
	run := install.KeptEntry{Kind: install.EntryRunValue, Name: "a4sx"}
	agent := install.KeptEntry{Kind: install.EntryLaunchAgent, Name: "com.crossvault.a4sx.watchdog", Path: "/Users/Jörg M/Library/LaunchAgents/com.crossvault.a4sx.watchdog.plist"}
	for _, c := range []struct {
		e              install.KeptEntry
		entry, command string
	}{
		{task, "scheduled task " + keptTask, `schtasks /Delete /TN "\a4sx\host-watchdog-0123456789ab" /F`},
		{run, "autostart entry a4sx", `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v a4sx /f`},
		{agent, "LaunchAgent com.crossvault.a4sx.watchdog", `launchctl bootout gui/$(id -u)/com.crossvault.a4sx.watchdog; rm "/Users/Jörg M/Library/LaunchAgents/com.crossvault.a4sx.watchdog.plist"`},
	} {
		if got, want := keptEntryText(c.e), "a4sx couldn't tell which copy the "+c.entry+" belongs to, so it stays."+unknown+c.command; got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
		c.e.Dir = `C:\Jörg's 100%`
		if got, want := keptEntryText(c.e), "The "+c.entry+` belongs to another a4sx copy in C:\Jörg's 100% and stays, so that copy still starts by itself.`+other+c.command; got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestKeptEntryShowsNoCommandThatIsntSafe(t *testing.T) {
	for _, bad := range []string{`"`, "'", "$", "`", "%", "!", "\n", "\r", "\t", "\x1b", "\u202e", "“", "’"} {
		for _, e := range []install.KeptEntry{
			{Kind: install.EntryTask, Name: "a" + bad},
			{Kind: install.EntryRunValue, Name: "a" + bad},
			{Kind: install.EntryLaunchAgent, Name: "a" + bad, Path: "/x"},
			{Kind: install.EntryLaunchAgent, Name: "a", Path: "/x" + bad},
		} {
			for _, dir := range []string{"", "/d" + bad} {
				e.Dir = dir
				got := keptEntryText(e)
				if strings.Contains(got, "remove it") || !strings.Contains(got, "stays") {
					t.Errorf("%q: %q", bad, got)
				}
				if strings.ContainsAny(got, "\n\r\t\x1b\u202e") {
					t.Errorf("%q not escaped: %q", bad, got)
				}
			}
		}
	}
	if got := keptEntryText(install.KeptEntry{Kind: install.EntryTask, Name: "a", Dir: "x\ny\x1b"}); !strings.Contains(got, "x⟦U+000A⟧y⟦U+001B⟧") {
		t.Errorf("got %q", got)
	}
	for _, e := range []install.KeptEntry{{Kind: install.EntryRunValue, Name: "a b"}, {Kind: install.EntryLaunchAgent, Name: "a b", Path: "/x"}, {Kind: install.EntryLaunchAgent, Name: "a", Path: `/x\`}} {
		if got := keptEntryText(e); strings.Contains(got, "remove it") {
			t.Errorf("%+v: %q", e, got)
		}
	}
}

// Two copies of one user: the older one's uninstall leaves the newer one's entries and its running watchdog, and says so.
func TestUninstallLeavesAnotherCopyRunning(t *testing.T) {
	root := isolateW5Env(t)
	origInstall, origUninstall, origProc, origExe := installHooks, uninstallHooks, procLookupFunc, procExeFunc
	origSignal, origEnd, origPID := signalVerifiedFunc, endWatchdogTaskFunc, watchdogPIDPathFunc
	t.Cleanup(func() {
		installHooks, uninstallHooks, procLookupFunc, procExeFunc = origInstall, origUninstall, origProc, origExe
		signalVerifiedFunc, endWatchdogTaskFunc, watchdogPIDPathFunc = origSignal, origEnd, origPID
	})
	src := filepath.Join(root, "src-"+install.ExeName())
	if err := os.WriteFile(src, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	const user = "S-1-5-21-9-8-7-1009"
	task, err := install.WatchdogTaskNameForUser(user)
	if err != nil {
		t.Fatal(err)
	}
	reg, tasks := newTestMemReg(), newTestMemTaskRunner()
	older, newer := filepath.Join(root, "a4sx"), filepath.Join(root, "a4sx2")
	pidPath := filepath.Join(root, "watchdog.pid")
	watchdogPIDPathFunc = func() string { return pidPath }
	var ended []string
	endWatchdogTaskFunc = func(name string) error { ended = append(ended, name); return nil }
	alive, signaled := true, 0
	argv := []string{"a4sx", "orchestrate"}
	procLookupFunc = func(pid int) *cli.ProcFacts {
		if pid != 7373 || !alive {
			return nil
		}
		return &cli.ProcFacts{Argv: argv, Start: "990011", Mine: true}
	}
	signalVerifiedFunc = func(pid int, _ string) string { signaled, alive = pid, false; return "" }
	setup := func(exeOf func(int) (string, error)) {
		t.Helper()
		installHooks = installTestHooks{sourceExe: src, reg: reg, taskRunner: tasks, taskUserID: user, skipStartMenu: true}
		uninstallHooks = uninstallTestHooks{reg: reg, taskRunner: tasks}
		for _, dir := range []string{older, newer} {
			if rc, out, errOut := runCapture([]string{"install", "--dir", dir, "--autostart"}); rc != 0 {
				t.Fatalf("install: %d %s %s", rc, out, errOut)
			}
		}
		if err := orchestrator.WriteHostPIDRecord(pidPath, 7373, "990011"); err != nil {
			t.Fatal(err)
		}
		procExeFunc, ended, alive, signaled = exeOf, nil, true, 0
	}
	runs := func(dir string) func(int) (string, error) {
		return func(int) (string, error) { return filepath.Join(dir, install.ExeName()), nil }
	}
	cantTell := func(int) (string, error) { return "", errors.New("denied") }
	says := []string{"The scheduled task " + task + " belongs to another a4sx copy in " + newer + " and stays",
		"The autostart entry a4sx belongs to another a4sx copy in " + newer + " and stays"}

	setup(runs(newer))
	rc, _, errOut := runCapture([]string{"install", "--dir", older, "--no-autostart"})
	for _, s := range says {
		if rc != 0 || !strings.Contains(errOut, s) {
			t.Fatalf("--no-autostart: %d %q", rc, errOut)
		}
	}
	setup(runs(newer))
	rc, _, errOut = runCapture([]string{"uninstall", "--dir", older, "--skip-stop-proxies"})
	for _, s := range says {
		if rc != 0 || !strings.Contains(errOut, s) {
			t.Fatalf("uninstall: %d %q", rc, errOut)
		}
	}
	if signaled != 0 || len(ended) != 0 || len(tasks.created) != 1 || len(reg.vals) != 1 || strings.Contains(errOut, "process") {
		t.Fatalf("the other copy was touched: signaled=%d ended=%v tasks=%d reg=%v err=%q", signaled, ended, len(tasks.created), reg.vals, errOut)
	}

	// The same in JSON.
	setup(runs(newer))
	for _, argv := range [][]string{{"install", "--dir", older, "--no-autostart", "--json"}, {"uninstall", "--dir", older, "--skip-stop-proxies", "--json"}} {
		if argv[0] == "uninstall" { // --no-autostart took the entries out of the manifest
			setup(runs(newer))
		}
		rc, out, errOut := runCapture(argv)
		kept, _ := decodeJSONMap(t, out)["kept_entries"].([]any)
		if rc != 0 || errOut != "" || len(kept) != 2 || kept[1].(map[string]any)["belongs_to"] != newer || kept[1].(map[string]any)["name"] != task {
			t.Fatalf("%v: %d %s %s", argv, rc, out, errOut)
		}
	}

	// Its program can't be told: it keeps running, and that is said.
	setup(cantTell)
	rc, _, errOut = runCapture([]string{"uninstall", "--dir", newer, "--skip-stop-proxies"})
	if want := "a4sx couldn't tell which copy the running watchdog (process 7373) belongs to, so it keeps running. It ends when you restart the computer, unless another copy starts it.\n"; rc != 0 || errOut != want || signaled != 0 {
		t.Fatalf("%d signaled=%d %q", rc, signaled, errOut)
	}
	setup(cantTell)
	if rc, out, _ := runCapture([]string{"uninstall", "--dir", newer, "--skip-stop-proxies", "--json"}); rc != 0 || decodeJSONMap(t, out)["watchdog_left_running"] != float64(7373) {
		t.Fatalf("%d %s", rc, out)
	}

	// Its own one is stopped, by its image or by its command line.
	for i, exeOf := range []func(int) (string, error){runs(newer), cantTell} {
		if i == 1 {
			argv = []string{filepath.Join(newer, install.ExeName()), "orchestrate"}
		}
		setup(exeOf)
		rc, _, errOut = runCapture([]string{"uninstall", "--dir", newer, "--skip-stop-proxies"})
		if rc != 0 || errOut != "" || signaled != 7373 || len(ended) != 1 || len(tasks.created) != 0 || len(reg.vals) != 0 {
			t.Fatalf("own: %d %q signaled=%d ended=%v", rc, errOut, signaled, ended)
		}
	}
}

func TestDarwinSaysWhichLaunchAgentStays(t *testing.T) {
	root := setupDarwinCLITest(t)
	kept := []install.KeptEntry{{Kind: install.EntryLaunchAgent, Name: "com.crossvault.a4sx.watchdog", Path: "/p.plist", Dir: "/Applications/a4sx Mesh.app"}}
	var gotDir string
	macDisableAutostartFunc = func(o install.MacDisableAutostartOptions) (*install.MacDisableAutostartResult, error) {
		gotDir = o.AppsDir
		return &install.MacDisableAutostartResult{KeptEntries: kept}, nil
	}
	macUninstallRunFunc = func(install.MacUninstallOptions) (*install.MacUninstallResult, error) {
		return &install.MacUninstallResult{KeptEntries: kept}, nil
	}
	apps := filepath.Join(root, "Applications")
	installHooks.macAppsDir, uninstallHooks.macAppsDir = apps, apps
	for _, argv := range [][]string{{"install", "--no-autostart"}, {"uninstall", "--skip-stop-proxies"}} {
		rc, _, errOut := runCapture(argv)
		if rc != 0 || errOut != keptEntryText(kept[0])+"\n" {
			t.Fatalf("%v: %d %q", argv, rc, errOut)
		}
		rc, out, errOut := runCapture(append(argv, "--json"))
		if list, _ := decodeJSONMap(t, out)["kept_entries"].([]any); rc != 0 || errOut != "" || len(list) != 1 {
			t.Fatalf("%v: %d %s %q", argv, rc, out, errOut)
		}
	}
	if gotDir != apps {
		t.Fatalf("the hook's folder wasn't used: %q", gotDir)
	}
	if rc, _, errOut := runCapture([]string{"install", "--no-autostart", "--dir", "/Applications"}); rc != 0 || gotDir != "/Applications" {
		t.Fatalf("--dir wasn't used: %d %q %q", rc, gotDir, errOut)
	}
}
