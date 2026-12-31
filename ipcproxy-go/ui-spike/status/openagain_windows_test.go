//go:build windows

package status

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

const (
	oaStoreName = "Claude_1.2.3.0_x64__pzs8sxrjxfjjc"
	oaStorePath = `C:\Program Files\WindowsApps\` + oaStoreName + `\app\Claude.exe`
)

// oaWorld is a made-up computer: made-up program files in a temp folder, nothing real is asked or started.
type oaWorld struct {
	*OpenAgain
	sess   wtsSession
	procs  []sessionProcess
	wins   []visibleWindow
	pkgs   []string
	err    error // of the process list
	unsafe bool
	opened []string
}

func newOAWorld(t *testing.T) *oaWorld {
	t.Helper()
	dir, err := realPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &oaWorld{sess: wtsSession{ID: 1, State: windows.WTSActive, Flags: wtsUnlocked, LogonTime: 77}}
	w.OpenAgain = &OpenAgain{local: filepath.Join(dir, "Local"), elevated: func() bool { return false },
		session: func() (wtsSession, error) { return w.sess, nil },
		processes: func(id uint32) ([]sessionProcess, error) {
			if id != w.sess.ID {
				t.Errorf("asked for session %d", id)
			}
			return w.procs, w.err
		},
		windows:  func() []visibleWindow { return w.wins },
		packages: func() ([]string, error) { return w.pkgs, nil },
		safe:     func(string) bool { return !w.unsafe },
		run:      func(exe string) error { w.opened = append(w.opened, exe); return nil },
		activate: func(name string) error { w.opened = append(w.opened, name); return nil },
	}
	w.file(t, w.local, `AnthropicClaude\claude.exe`)
	w.file(t, w.local, `Programs\Antigravity\Antigravity.exe`)
	w.file(t, w.local, `Programs\cursor\Cursor.exe`)
	w.file(t, w.local, `Programs\ChatGPT\ChatGPT.exe`)
	return w
}

func (w *oaWorld) file(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("made up"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (w *oaWorld) proc(owner processOwner, path string) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(w.local, path)
	}
	w.procs = append(w.procs, sessionProcess{pid: uint32(100 + len(w.procs)), name: filepath.Base(path), path: path, owner: owner})
}

const oaClaude, oaAntigravity = cli.ClaudeDesktopHarness, cli.AgyAttachHarness

func TestOpenAgainSession(t *testing.T) {
	w := newOAWorld(t)
	if got := w.SessionKey(); got != "1/77" {
		t.Errorf("key %q", got)
	}
	for name, s := range map[string]wtsSession{"session of the services": {ID: 0, LogonTime: 77}, "no sign-in time": {ID: 1}} {
		w.sess = s
		if got := w.SessionKey(); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	w = newOAWorld(t)
	w.elevated = func() bool { return true }
	if got := w.SessionKey(); got != "" {
		t.Errorf("with administrator rights: %q", got)
	}
	w.elevated = func() bool { return false }
	w.session = func() (wtsSession, error) { return w.sess, errors.New("no") }
	if w.SessionKey() != "" || !w.Away() || w.Look(oaClaude).State != openagain.Unknown {
		t.Error("a session that can't be read is used")
	}
}

func TestOpenAgainAway(t *testing.T) {
	w := newOAWorld(t)
	if w.Away() {
		t.Error("at the screen, and away")
	}
	for name, s := range map[string]wtsSession{
		"locked":           {State: windows.WTSActive, Flags: 0},
		"lock not known":   {State: windows.WTSActive, Flags: -1},
		"another user":     {State: windows.WTSDisconnected, Flags: wtsUnlocked},
		"signing in still": {State: windows.WTSConnected, Flags: wtsUnlocked},
	} {
		if w.sess = s; !w.Away() {
			t.Errorf("%s: not away", name)
		}
	}
}

func TestOpenAgainKnows(t *testing.T) {
	w := newOAWorld(t)
	for kind, want := range map[string]bool{
		oaClaude: true, oaAntigravity: true, cli.CursorHarness: true, cli.ChatGPTHarness: true,
		cli.CellAttachHarness: false, cli.OpenCodeHarness: false, cli.GrokHarness: false, cli.GrokBuildHarness: false,
		cli.CodexHarness: false, cli.CodexCLIHarness: false, cli.CodexDesktopHarness: false,
		"": false, `C:\x.exe`: false,
	} {
		if w.Knows(kind) != want {
			t.Errorf("%q: got %v, want %v", kind, !want, want)
		}
	}
	if err := os.Remove(filepath.Join(w.local, `AnthropicClaude\claude.exe`)); err != nil {
		t.Fatal(err)
	}
	if got := w.Look(oaClaude); !w.Knows(oaClaude) || got.State != openagain.Unknown {
		t.Errorf("its file is away, and nothing says why: %+v", got)
	}
	w.proc(ownerMe, `AnthropicClaude\Update.exe`)
	if got := w.Look(oaClaude); got.State != openagain.Updating {
		t.Errorf("its file is away in an update: %+v", got)
	}
	w.known.Clear() // a4sx starts and never saw it
	if w.Knows(oaClaude) || w.Look(oaClaude).State != openagain.Unknown {
		t.Error("a program that isn't here is known")
	}
}

func TestOpenAgainLook(t *testing.T) {
	const app = `anthropicclaude\APP-1.2.3\Claude.exe` // Windows doesn't care about the case
	for name, c := range map[string]struct {
		set  func(w *oaWorld)
		t    string
		want openagain.State
	}{
		"nothing runs":                 {func(w *oaWorld) {}, oaClaude, openagain.Missing},
		"runs":                         {func(w *oaWorld) { w.proc(ownerMe, app) }, oaClaude, openagain.Running},
		"runs, from the Store":         {func(w *oaWorld) { w.proc(ownerMe, oaStorePath) }, oaClaude, openagain.Running},
		"Store, another program of it": {func(w *oaWorld) { w.proc(ownerMe, strings.Replace(oaStorePath, "Claude.exe", "helper.exe", 1)) }, oaClaude, openagain.Missing},
		"Store, another maker":         {func(w *oaWorld) { w.proc(ownerMe, strings.Replace(oaStorePath, "pzs8", "aaaa", 1)) }, oaClaude, openagain.Missing},
		"Antigravity runs":             {func(w *oaWorld) { w.proc(ownerMe, `Programs\antigravity\Antigravity.exe`) }, oaAntigravity, openagain.Running},
		"Claude Code runs":             {func(w *oaWorld) { w.proc(ownerMe, `C:\Users\x\.local\bin\claude.exe`) }, oaClaude, openagain.Missing},
		"only its starter runs":        {func(w *oaWorld) { w.proc(ownerMe, `AnthropicClaude\claude.exe`) }, oaClaude, openagain.Missing},
		"another Antigravity":          {func(w *oaWorld) { w.proc(ownerMe, `Programs\Antigravity IDE\Antigravity.exe`) }, oaAntigravity, openagain.Missing},
		"somebody else's":              {func(w *oaWorld) { w.proc(ownerOther, app) }, oaClaude, openagain.Missing},
		"nobody knows whose":           {func(w *oaWorld) { w.proc(ownerUnknown, app) }, oaClaude, openagain.Unknown},
		"path not known":               {func(w *oaWorld) { w.procs = []sessionProcess{{pid: 9, name: "Claude.exe", owner: ownerMe}} }, oaClaude, openagain.Unknown},
		"another one's path":           {func(w *oaWorld) { w.procs = []sessionProcess{{pid: 9, name: "x.exe", owner: ownerMe}} }, oaClaude, openagain.Missing},
		"list not known":               {func(w *oaWorld) { w.err = errors.New("no") }, oaClaude, openagain.Unknown},
		"updating":                     {func(w *oaWorld) { w.proc(ownerMe, `AnthropicClaude\Update.exe`) }, oaClaude, openagain.Updating},
		"Antigravity's installer":      {func(w *oaWorld) { w.proc(ownerMe, `antigravity-updater\pending\new.exe`) }, oaAntigravity, openagain.Updating},
		"runs and updates": {func(w *oaWorld) { w.proc(ownerMe, `AnthropicClaude\Update.exe`); w.proc(ownerMe, app) }, oaClaude,
			openagain.Running},
		"updating, and one not known": {func(w *oaWorld) {
			w.proc(ownerMe, `AnthropicClaude\Update.exe`)
			w.proc(ownerUnknown, app)
		}, oaClaude, openagain.Unknown},
		"not installed":  {func(w *oaWorld) { _ = os.RemoveAll(filepath.Join(w.local, "AnthropicClaude")) }, oaClaude, openagain.Unknown},
		"no such target": {func(w *oaWorld) {}, `C:\x.exe`, openagain.Unknown},
	} {
		w := newOAWorld(t)
		c.set(w)
		if got := w.Look(c.t); got.State != c.want || got.Window {
			t.Errorf("%s: %+v, want state %d without a window", name, got, c.want)
		}
	}
}

func TestOpenAgainWindow(t *testing.T) {
	w := newOAWorld(t)
	w.proc(ownerMe, `AnthropicClaude\app-1.2.3\claude.exe`)
	w.proc(ownerMe, `C:\Users\x\.local\bin\claude.exe`)
	w.wins = []visibleWindow{{pid: 101}}
	if w.Look(oaClaude).Window {
		t.Error("the window of another program counts")
	}
	w.wins = append(w.wins, visibleWindow{pid: 100})
	if !w.Look(oaClaude).Window {
		t.Error("its window isn't seen")
	}
}

func TestOpenAgainOpen(t *testing.T) {
	w := newOAWorld(t)
	if err := w.Open(oaClaude); err != nil || len(w.opened) != 1 || !strings.EqualFold(w.opened[0], filepath.Join(w.local, `AnthropicClaude\claude.exe`)) {
		t.Errorf("%v %q", err, w.opened)
	}
	w.opened, w.unsafe = nil, true
	if err := w.Open(oaClaude); !errors.Is(err, errProgramNotSafe) || len(w.opened) != 0 {
		t.Errorf("others can change it: %v %q", err, w.opened)
	}
	w.unsafe = false
	if err := w.Open(`C:\Windows\System32\calc.exe`); !errors.Is(err, errProgramNotFound) || len(w.opened) != 0 {
		t.Errorf("not in the list: %v %q", err, w.opened)
	}
	w.run = func(exe string) error {
		return &os.PathError{Op: "fork/exec", Path: exe, Err: windows.ERROR_ELEVATION_REQUIRED}
	}
	if err := w.Open(oaClaude); err == nil || err.Error() != "refused:740" {
		t.Errorf("refused by Windows: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(w.local, "AnthropicClaude")); err != nil {
		t.Fatal(err)
	}
	if err := w.Open(oaClaude); !errors.Is(err, errProgramNotFound) {
		t.Errorf("not here: %v", err)
	}
	w.pkgs = []string{"Claude_9.0.0.0_x64__somebodyelse0", "Claude_1.2.2.0_x64__pzs8sxrjxfjjc", oaStoreName}
	if err := w.Open(oaClaude); err != nil || !slices.Equal(w.opened, []string{oaStoreName}) {
		t.Errorf("from the Store: %v %q", err, w.opened)
	}
}

// The person moved the folder Local to another drive: Windows shows the real path of what runs.
func TestOpenAgainMovedLocalFolder(t *testing.T) {
	w := newOAWorld(t)
	real := w.local
	w.local += " link"
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", w.local, real).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	w.proc(ownerMe, filepath.Join(real, `Programs\Antigravity\Antigravity.exe`))
	if got := w.Look(oaAntigravity); got.State != openagain.Running {
		t.Errorf("it runs, and looks like %+v", got)
	}
}

// A link instead of the program's folder: its processes would show another path, and it would seem not to run.
func TestOpenAgainLeavesLinksAlone(t *testing.T) {
	w := newOAWorld(t)
	dir := filepath.Join(w.local, "Programs")
	if err := os.Rename(dir, dir+"2"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", dir, dir+"2").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	w.proc(ownerMe, `Programs2\Antigravity\Antigravity.exe`) // so Windows shows it
	if got := w.Look(oaAntigravity); got.State != openagain.Unknown {
		t.Errorf("it runs, and looks like %+v", got)
	}
	if w.Knows(oaAntigravity) {
		t.Error("it counts as known")
	}
	if err := w.Open(oaAntigravity); !errors.Is(err, errProgramNotFound) || len(w.opened) != 0 {
		t.Errorf("%v %q", err, w.opened)
	}
}

// The start itself: the file, no argument, no a4sx environment. Only looked at, not run.
func TestOpenAgainProgramCmd(t *testing.T) {
	t.Setenv("A4SX_OPEN_AGAIN_TEST", "made up")
	exe := `C:\made up\x.exe`
	cmd, err := programCmd(exe)
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != exe || !slices.Equal(cmd.Args, []string{exe}) || cmd.Dir != `C:\made up` || cmd.SysProcAttr != nil {
		t.Errorf("%q %q in %q", cmd.Path, cmd.Args, cmd.Dir)
	}
	has := func(name string) bool {
		return slices.ContainsFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(strings.ToUpper(kv), name+"=") })
	}
	if has("A4SX_OPEN_AGAIN_TEST") || !has("SYSTEMROOT") || !has("LOCALAPPDATA") {
		t.Error("not the environment of a fresh sign-in")
	}
}

func TestOpenAgainRealStartsAreBlockedInTests(t *testing.T) {
	mustBeBlocked(t, "a program", func() { _ = runProgram(`C:\made up\x.exe`) })
	mustBeBlocked(t, "a Store program", func() { _ = activateStoreApp(oaStoreName) })
}

// What Windows says about this test itself. It only reads.
func TestOpenAgainReadsWindows(t *testing.T) {
	var mine uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &mine); err != nil {
		t.Fatal(err)
	}
	s, err := currentWTSSession()
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != mine {
		t.Errorf("session %d, want %d", s.ID, mine)
	}
	if at := time.Unix(0, (&windows.Filetime{LowDateTime: uint32(s.LogonTime), HighDateTime: uint32(s.LogonTime >> 32)}).Nanoseconds()); s.ID != 0 && (at.After(time.Now()) || at.Year() < 2020) {
		t.Errorf("signed in at %v", at)
	} else {
		t.Logf("session %d, state %d, flags %d, signed in %v", s.ID, s.State, s.Flags, at)
	}
	procs, err := sessionProcesses(mine)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	i := slices.IndexFunc(procs, func(p sessionProcess) bool { return p.pid == windows.GetCurrentProcessId() })
	if i < 0 || procs[i].owner != ownerMe || !strings.EqualFold(filepath.Base(procs[i].path), filepath.Base(self)) || !strings.EqualFold(procs[i].name, filepath.Base(self)) {
		t.Errorf("this test isn't in the list as it is (%d of %d)", i, len(procs))
	}
	count := map[string]int{}
	for _, p := range procs {
		count[map[processOwner]string{ownerMe: "mine", ownerOther: "others", ownerUnknown: "owner unknown"}[p.owner]]++
		if p.path == "" {
			count["path unknown"]++
		}
	}
	t.Logf("processes: %v", count)
	if other, err := sessionProcesses(mine + 100_000); err != nil || len(other) != 0 {
		t.Errorf("a session that doesn't exist has %d processes: %v", len(other), err)
	}
}

func TestOpenAgainStoreAppID(t *testing.T) {
	if id, err := storeAppID(oaStoreName + "x"); err == nil {
		t.Errorf("made up, and has the id %q", id)
	}
	names, _ := listStorePackages()
	i := slices.IndexFunc(names, func(n string) bool {
		return strings.HasPrefix(n, "Microsoft.WindowsCalculator_") && !strings.Contains(n, "~")
	})
	if i < 0 {
		t.Skip("no Calculator here")
	}
	if id, err := storeAppID(names[i]); err != nil || id != "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App" {
		t.Errorf("%q %v", id, err)
	}
	// The part of Windows that opens Store programs is there under this id. Nothing is opened.
	if err := withActivationManager(func(*comObject) error { return nil }); err != nil && !errors.Is(err, syscall.Errno(windows.REGDB_E_CLASSNOTREG)) {
		t.Error(err)
	} else {
		t.Logf("activation manager: %v", err)
	}
}

func TestOpenAgainCursorAndChatGPT(t *testing.T) {
	const oaChatGPTStore = "OpenAI.ChatGPT-Desktop_1.2.3.0_x64__2p2nqsd0c76g0"
	const oaChatGPTStorePath = `C:\Program Files\WindowsApps\` + oaChatGPTStore + `\app\ChatGPT.exe`

	t.Run("cursor exe and updaters", func(t *testing.T) {
		w := newOAWorld(t)
		if got := w.Look(cli.CursorHarness); got.State != openagain.Missing {
			t.Fatalf("cursor missing: got %+v", got)
		}
		w.proc(ownerMe, `Programs\cursor\tools\inno_updater.exe`)
		if got := w.Look(cli.CursorHarness); got.State != openagain.Updating {
			t.Fatalf("cursor inno_updater: got %+v", got)
		}
		w.procs = nil
		w.proc(ownerMe, `cursor-updater\pending\CursorSetup.exe`)
		if got := w.Look(cli.CursorHarness); got.State != openagain.Updating {
			t.Fatalf("cursor-updater pending: got %+v", got)
		}
		w.proc(ownerMe, `Programs\Cursor\Cursor.exe`)
		if got := w.Look(cli.CursorHarness); got.State != openagain.Running {
			t.Fatalf("cursor running: got %+v", got)
		}
		if err := w.Open(cli.CursorHarness); err != nil || len(w.opened) != 1 || !strings.EqualFold(w.opened[0], filepath.Join(w.local, `Programs\cursor\Cursor.exe`)) {
			t.Fatalf("cursor open: err=%v opened=%q", err, w.opened)
		}
	})

	t.Run("chatgpt exe and store package", func(t *testing.T) {
		w := newOAWorld(t)
		if got := w.Look(cli.ChatGPTHarness); got.State != openagain.Missing {
			t.Fatalf("chatgpt missing: got %+v", got)
		}
		w.proc(ownerMe, `Programs\ChatGPT\ChatGPT.exe`)
		if got := w.Look(cli.ChatGPTHarness); got.State != openagain.Running {
			t.Fatalf("chatgpt running: got %+v", got)
		}
		if err := w.Open(cli.ChatGPTHarness); err != nil || len(w.opened) != 1 || !strings.EqualFold(w.opened[0], filepath.Join(w.local, `Programs\ChatGPT\ChatGPT.exe`)) {
			t.Fatalf("chatgpt open exe: err=%v opened=%q", err, w.opened)
		}
		// Remove local exe and fall back to verified Store package.
		w.opened, w.procs = nil, nil
		if err := os.RemoveAll(filepath.Join(w.local, `Programs\ChatGPT`)); err != nil {
			t.Fatal(err)
		}
		w.pkgs = []string{"OpenAI.ChatGPT-Desktop_9.9.9.0_x64__otherpub00000", oaChatGPTStore}
		if got := w.Look(cli.ChatGPTHarness); got.State != openagain.Missing {
			t.Fatalf("chatgpt store missing: got %+v", got)
		}
		w.proc(ownerMe, oaChatGPTStorePath)
		if got := w.Look(cli.ChatGPTHarness); got.State != openagain.Running {
			t.Fatalf("chatgpt store running: got %+v", got)
		}
		if err := w.Open(cli.ChatGPTHarness); err != nil || !slices.Equal(w.opened, []string{oaChatGPTStore}) {
			t.Fatalf("chatgpt open store: err=%v opened=%q", err, w.opened)
		}
	})

	t.Run("store-only entry with empty start never matches local dir", func(t *testing.T) {
		const testKind = "test-store-only"
		prev, existed := desktopPrograms[testKind]
		desktopPrograms[testKind] = desktopProgram{exe: "chatgpt.exe", store: chatgptStorePackage}
		t.Cleanup(func() {
			if existed {
				desktopPrograms[testKind] = prev
			} else {
				delete(desktopPrograms, testKind)
			}
		})
		w := newOAWorld(t)
		if exe, pkg := w.find(testKind); exe != "" || pkg != "" {
			t.Fatalf("empty start/packages matched exe=%q pkg=%q", exe, pkg)
		}
		w.pkgs = []string{oaChatGPTStore}
		if exe, pkg := w.find(testKind); exe != "" || pkg != oaChatGPTStore {
			t.Fatalf("empty start with store pkg got exe=%q pkg=%q", exe, pkg)
		}
		w.proc(ownerMe, filepath.Join(w.local, "chatgpt.exe"))
		if got := w.Look(testKind); got.State != openagain.Missing {
			t.Fatalf("empty runs should not match local exe, got %+v", got)
		}
		w.proc(ownerMe, oaChatGPTStorePath)
		if got := w.Look(testKind); got.State != openagain.Running {
			t.Fatalf("store process should match, got %+v", got)
		}
	})
}

// Only asked: nobody is being signed out while this test runs.
func TestNobodyIsBeingSignedOut(t *testing.T) {
	if SessionEnding() {
		t.Error("Windows says that the sign-out has begun")
	}
}
