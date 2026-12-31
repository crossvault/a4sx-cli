//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"golang.org/x/sys/windows"
)

// againFakePrograms knows Claude Desktop and Antigravity and starts nothing.
type againFakePrograms struct {
	away   bool
	state  openagain.State
	opened []string
	err    error
}

func (*againFakePrograms) SessionKey() string { return "1/77" }
func (f *againFakePrograms) Away() bool       { return f.away }
func (*againFakePrograms) Knows(kind string) bool {
	return kind == cli.ClaudeDesktopHarness || kind == cli.AgyAttachHarness || kind == cli.CursorHarness || kind == cli.ChatGPTHarness
}
func (f *againFakePrograms) Look(kind string) openagain.Look {
	if !f.Knows(kind) {
		return openagain.Look{}
	}
	return openagain.Look{State: f.state}
}
func (f *againFakePrograms) Open(kind string) error {
	if !f.Knows(kind) {
		return errors.New("not known")
	}
	f.opened = append(f.opened, kind)
	return f.err
}

const againExe = `C:\made up\a4sx.exe`

type againStart struct {
	dir, exe string
	args     []string
}

func newAgainFakeWindows(t *testing.T) (*againFakePrograms, againWindows, *[]againStart) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("LOCALAPPDATA", dir)
	starts := &[]againStart{}
	f := &againFakePrograms{state: openagain.Missing}
	return f, againWindows{againPrograms: f, args: []string{"--hidden", install.SignInFlag},
		firstCLI: func() string { return againExe }, ownCLI: func() string { return againExe }, version: func(string) string { return againCLIFrom },
		terminal: func(dir, exe string, args []string) error {
			*starts = append(*starts, againStart{dir, exe, args})
			return nil
		}}, starts
}

func TestAgainWindowsTargetsLookOpen(t *testing.T) {
	f, w, starts := newAgainFakeWindows(t)
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const alpha, beta, gamma, delta, eps, zeta = "ins_00000000000000a1", "ins_00000000000000b2", "ins_00000000000000c3", "ins_00000000000000d4", "ins_00000000000000e5", "ins_00000000000000f6"
	againStore(t, "alpha", alpha, work) // a terminal cell
	againStore(t, "beta", beta, "")
	againStore(t, "gamma", gamma, work) // was in a terminal once, now in Antigravity
	againStore(t, "delta", delta, "")   // nothing brings it back
	againStore(t, "eps", eps, work)     // a program a4sx can't open
	againStore(t, "zeta", zeta, "")
	againBind(t, "sess-beta-1", "beta", beta, cli.ClaudeDesktopHarness)
	againBind(t, "sess-zeta-1", "zeta", zeta, cli.ClaudeDesktopHarness)
	againBind(t, "sess-gamma-1", "gamma", gamma, cli.AgyAttachHarness)
	againBind(t, "sess-eps-1", "eps", eps, cli.OpenCodeHarness)

	all := []string{alpha, beta, gamma, delta, eps, zeta, "ins_00000000000000ff", "../x"}
	claude := openagain.Target{Key: "program:claude-desktop", Cells: []string{beta, zeta}}
	agy := openagain.Target{Key: "program:agy-attach", Cells: []string{gamma}}
	terminal := openagain.Target{Key: "cell:" + alpha, Cells: []string{alpha}, Held: openagain.HeldUnknown}
	if got, want := w.Targets(all), []openagain.Target{claude, agy, terminal}; !reflect.DeepEqual(got, want) {
		t.Fatalf("targets\n%+v\nwant\n%+v", got, want)
	}
	none := w
	none.firstCLI = func() string { return "" }
	if got, want := none.Targets(all), []openagain.Target{claude, agy}; !reflect.DeepEqual(got, want) {
		t.Fatalf("without an own a4sx: %+v", got)
	}
	ccattach.StopMark(beta, true)
	if w.Targets(all)[0].Stopped {
		t.Error("one of two cells was stopped, and the program counts as stopped")
	}
	ccattach.StopMark(zeta, true)
	ccattach.StopMark(alpha, true)
	if got := w.Targets(all); !got[0].Stopped || got[1].Stopped || !got[2].Stopped {
		t.Errorf("stopped by the person: %+v", got)
	}

	if w.Look(claude).State != openagain.Missing || w.Look(terminal).State != openagain.Missing {
		t.Error("nothing runs")
	}
	f.state = openagain.Updating
	if w.Look(agy).State != openagain.Updating {
		t.Error("the program's own state is lost")
	}
	lock, err := launch.AcquireLaunchLock("alpha", "isle-one", &cli.Cell{})
	if err != nil {
		t.Fatal(err)
	}
	if w.Look(terminal).State != openagain.Running {
		t.Error("alpha is running")
	}
	lock.Release()
	locks := launch.AgentStateDir("alpha")
	if err := os.Mkdir(filepath.Join(locks, "launch-x.lock"), 0o700); err != nil { // one that can't be looked at
		t.Fatal(err)
	}
	if got := w.Look(terminal); got.State != openagain.Unknown {
		t.Errorf("nobody can say whether alpha runs: %+v", got)
	}
	if err := os.Remove(filepath.Join(locks, "launch-x.lock")); err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"", alpha, "program:opencode", "program:", "claude-desktop", "cell:" + eps, "cell:" + gamma, "cell:" + delta, "cell:ins_00000000000000ff", "cell:../x"} {
		if got := w.Look(openagain.Target{Key: key}); got.State != openagain.Unknown && key != "cell:"+delta {
			t.Errorf("%q looks like %+v", key, got)
		}
		if w.Open(openagain.Target{Key: key}) == nil {
			t.Errorf("%q was opened", key)
		}
	}
	if len(f.opened)+len(*starts) != 0 {
		t.Fatalf("opened %q %+v", f.opened, *starts)
	}

	f.err = errors.New("refused")
	if err := w.Open(claude); !errors.Is(err, f.err) || !reflect.DeepEqual(f.opened, []string{cli.ClaudeDesktopHarness}) || len(*starts) != 0 {
		t.Errorf("Claude Desktop: %v %q", err, f.opened)
	}
	if err := w.Open(terminal); !errors.Is(err, errAgainGone) || len(*starts) != 0 {
		t.Fatalf("opened by itself, with nothing known about it: %v %+v", err, *starts)
	}
	terminal.Asked = true
	if err := w.Open(terminal); !errors.Is(err, errAgainNoProgram) || len(*starts) != 0 {
		t.Fatalf("asked for, and nobody knows which program ran there last: %v", err)
	}
	againSnapshot(t, "alpha", againMesh, 77)
	old := w
	old.version = func(string) string { return "1.0.2" } // nothing in this command that an older one doesn't know
	if err := old.Open(terminal); err != nil || len(*starts) != 1 {
		t.Fatalf("alpha: %v %+v", err, *starts)
	}
	if got, want := (*starts)[0], (againStart{work, againExe, []string{"launch", "--cell", "alpha", "--mesh", againMesh}}); !reflect.DeepEqual(got, want) {
		t.Errorf("started %+v, want %+v", got, want)
	}
	broken := w
	broken.ownCLI = func() string { return "" }
	if err := broken.Open(terminal); !errors.Is(err, openagain.ErrNoTarget) || len(*starts) != 1 {
		t.Errorf("a4sx.exe isn't whole any more: %v", err)
	}
	if err := os.Remove(filepath.Join(cli.CellsRoot(), againMesh, "alpha.key")); err != nil {
		t.Fatal(err)
	}
	if err := w.Open(terminal); !errors.Is(err, errAgainGone) || len(*starts) != 1 {
		t.Errorf("a cell that's gone: %v", err)
	}
}

// The start that was compared with the tick needs an a4sx that can check it. With an older one the cell waits, and nothing
// is opened without the check.
func TestAgainWindowsWithAnOlderCLI(t *testing.T) {
	_, w, starts := newAgainFakeWindows(t)
	const alpha, beta = "ins_00000000000000a1", "ins_00000000000000b2"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	againStore(t, "beta", beta, work) // nobody knows how it was started
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder = work })
	for version, held := range map[string]string{"1.0.2": openagain.HeldOlder, "1.0.3": openagain.HeldOlder, "1.0.4": openagain.HeldOlder, "1.0.5": openagain.HeldOlder, "": openagain.HeldOlder, "0.0.0-go": openagain.HeldOlder,
		"1.0.6-beta": openagain.HeldOlder, "1.0.6-dev.1": openagain.HeldOlder, // no release of the command has such a version
		"1.0.6": "", "1.0.10": "", "2.0.0": ""} {
		*starts = nil
		w.version = func(exe string) string {
			if exe != againExe {
				t.Errorf("the version of %q", exe)
			}
			return version
		}
		ts := w.Targets([]string{alpha, beta})
		if len(ts) != 2 || ts[0].Held != held || ts[1].Held != openagain.HeldUnknown {
			t.Fatalf("%q: %+v", version, ts)
		}
		for _, ts[0].Asked = range []bool{false, true} {
			err := w.Open(ts[0])
			if held == "" && (err != nil || !slices.Contains((*starts)[len(*starts)-1].args, "--hold-window")) || held != "" && !errors.Is(err, errAgainOlder) {
				t.Errorf("%q, asked %v: %v", version, ts[0].Asked, err)
			}
		}
		if held != "" && len(*starts) != 0 {
			t.Errorf("%q: started %+v", version, *starts)
		}
		if held != "" {
			continue
		}
		if len(*starts) != 2 || (*starts)[0].dir != work {
			t.Fatalf("%q: started %+v", version, *starts)
		}
		for _, option := range []string{"--only-in-mode", "--only-in-folder", "--only-with-settings"} { // an older one knows none of them
			if !slices.Contains((*starts)[0].args, option) {
				t.Errorf("%q: started without %s: %+v", version, option, *starts)
			}
		}
	}
	if err := os.Remove(work); err != nil {
		t.Fatal(err)
	}
	if ts := w.Targets([]string{alpha}); !errors.Is(w.Open(ts[0]), errAgainNoFolder) {
		t.Errorf("without its folder: %+v", ts)
	}
}

func TestAgainWindowsStartedBySignIn(t *testing.T) {
	_, w, _ := newAgainFakeWindows(t)
	if !w.StartedBySignIn() {
		t.Error("the sign-in entry's start isn't recognised")
	}
	if w.args = []string{"--hidden"}; w.StartedBySignIn() { // older entries and a restart of the app
		t.Error("--hidden alone counts as the sign-in")
	}
	if w.OwnStartOff(openagain.Target{Key: "program:claude-desktop"}) {
		t.Error("nobody can say that a program doesn't start by itself")
	}
}

// With the rules: after the sign-in a program is opened once, and not again when the person closed it. A terminal cell
// waits as long as the a4sx is too old to check its start, and opens as soon as it isn't.
func TestAgainWindowsWithTheRules(t *testing.T) {
	f, w, starts := newAgainFakeWindows(t)
	const alpha, beta = "ins_00000000000000a1", "ins_00000000000000b2"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	start := againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder = work }).Key()
	cliNow := "1.0.3"
	w.version = func(string) string { return cliNow }
	againStore(t, "beta", beta, "")
	againBind(t, "sess-beta-1", "beta", beta, cli.ClaudeDesktopHarness)
	now := time.Unix(1_800_000_000, 0)
	engine := func() *openagain.Engine {
		return openagain.New(cli.StateA4sx(), cli.StateHome(), w, func() time.Time { return now })
	}
	if err := engine().SetChoice(true, []string{alpha, beta}, map[string]string{alpha: start, beta: ""}); err != nil {
		t.Fatal(err)
	}
	e := engine()
	ticks := func(d time.Duration) {
		for end := now.Add(d); now.Before(end); now = now.Add(5 * time.Second) {
			e.Tick()
			if len(f.opened) > 0 && f.state == openagain.Missing && len(f.opened) == 1 {
				f.state = openagain.Running
			}
		}
	}
	f.away = true
	ticks(10 * time.Minute)
	f.away = false
	ticks(2 * time.Minute)
	if len(f.opened)+len(*starts) != 0 {
		t.Fatalf("opened behind the locked screen or too early: %q %+v", f.opened, *starts)
	}
	ticks(5 * time.Minute)
	if len(f.opened) != 1 || len(*starts) != 0 {
		t.Fatalf("opened %q %+v", f.opened, *starts)
	}
	cliNow = againCLIFrom
	ticks(10 * time.Second)
	if len(*starts) != 1 {
		t.Fatalf("the terminal cell: %+v", *starts)
	}
	f.opened = append(f.opened, "") // from here on the stand-in stays closed
	f.state = openagain.Missing
	ticks(30 * time.Second)
	if len(f.opened) != 2 {
		t.Errorf("closed by the person, and opened again: %q", f.opened)
	}
}

// "unnamed" is no mode for an older a4sx: it never gets that word, also when it's put back right after the look.
func TestAgainWindowsNeverSaysUnnamedToAnOlderCLI(t *testing.T) {
	_, w, starts := newAgainFakeWindows(t)
	const alpha = "ins_00000000000000a1"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder, r.Mode = work, launch.ModeUnnamed })
	now := againCLIFrom
	w.version = func(string) string { return now }
	good := w.Targets([]string{alpha})
	if len(good) != 1 || good[0].Held != "" {
		t.Fatalf("%+v", good)
	}
	for _, now = range []string{"1.0.2", "1.0.3", "1.0.4", "1.0.5", "", "0.0.0-go", "1.0.6-beta"} {
		if ts := w.Targets([]string{alpha}); len(ts) != 1 || ts[0].Held != openagain.HeldOlder {
			t.Errorf("%q: %+v", now, ts)
		}
		for _, good[0].Asked = range []bool{false, true} {
			if err := w.Open(good[0]); !errors.Is(err, errAgainOlder) || len(*starts) != 0 {
				t.Fatalf("%q, asked %v: %v %+v", now, good[0].Asked, err, *starts)
			}
		}
	}
	now, good[0].Asked = againCLIFrom, false
	if err := w.Open(good[0]); err != nil || len(*starts) != 1 {
		t.Fatal(err, *starts)
	}
	args := (*starts)[0].args
	if i := slices.Index(args, "--only-in-mode"); i < 0 || args[i+1] != launch.ModeUnnamed {
		t.Errorf("by itself: %q", args)
	}
	good[0].Asked = true
	if err := w.Open(good[0]); err != nil || slices.Contains((*starts)[1].args, launch.ModeUnnamed) {
		t.Errorf("asked for: %v %q", err, (*starts)[1].args)
	}
}

// A program that only a variable names is good for a developer, not for opening by itself.
func TestAgainOwnCLIIsAnInstalledOne(t *testing.T) {
	newAgainFakeWindows(t)
	dir := t.TempDir()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatalf("pf.UserSID(): %v", err)
	}
	sd, err := windows.SecurityDescriptorFromString(pf.PrivateSDDL(me, true))
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL(): %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", dir, err)
	}
	exe := filepath.Join(dir, "a4sx.exe")
	if err := os.WriteFile(exe, []byte("no program"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_CLI_BIN", exe)
	if c := status.FindCLI(""); c.Origin != status.CLIOriginEnv {
		t.Fatalf("the test needs a program from the variable: %+v", c)
	}
	if got := againOwnCLI(); got != "" {
		t.Errorf("would start %s", got)
	}
}

func TestAgainSystemOnWindows(t *testing.T) {
	w, ok := againSystem(time.Now()).(againWindows)
	if !ok {
		t.Fatal("Windows has no part of its own")
	}
	exe := filepath.Join(t.TempDir(), "a4sx.exe")
	if err := os.WriteFile(exe, []byte("no program"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Error("a test could open a real console")
		}
	}()
	_ = w.terminal(t.TempDir(), exe, nil)
}

// The button "Open": one of our programs, or the app's own a4sx when it's whole and new enough.
func TestOpenACellOnWindows(t *testing.T) {
	f, w, starts := newAgainFakeWindows(t)
	version := againCLIFrom
	w.version = func(string) string { return version }
	if !w.OpensPrograms(cli.ClaudeDesktopHarness) || !w.OpensPrograms(cli.CursorHarness) || w.OpensPrograms(cli.CellAttachHarness) || !w.OpensTerminals() {
		t.Error("what a4sx can open")
	}
	if err := w.OpenProgram(cli.ClaudeDesktopHarness); err != nil || !slices.Equal(f.opened, []string{cli.ClaudeDesktopHarness}) {
		t.Errorf("%v %q", err, f.opened)
	}
	args := []string{"launch", "--cell", "a"}
	if err := w.OpenInTerminal(`C:\w`, args); err != nil || !reflect.DeepEqual(*starts, []againStart{{`C:\w`, againExe, args}}) {
		t.Errorf("%v %+v", err, *starts)
	}
	if version = "1.0.5"; !errors.Is(w.OpenInTerminal(`C:\w`, args), errAgainOlder) {
		t.Error("an a4sx that is too old")
	}
	version = againCLIFrom
	w.ownCLI = func() string { return "" }
	if !errors.Is(w.OpenInTerminal(`C:\w`, args), openagain.ErrNoTarget) || len(*starts) != 1 {
		t.Errorf("a4sx.exe isn't whole any more: %+v", *starts)
	}
	if w.firstCLI = w.ownCLI; w.OpensTerminals() {
		t.Error("no a4sx.exe here")
	}
}
