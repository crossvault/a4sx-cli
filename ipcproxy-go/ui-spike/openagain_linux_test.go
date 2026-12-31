//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

type againLinuxStart struct {
	dir, exe string
	args     []string
}

func newAgainFakeLinux(t *testing.T, env map[string]string, activeUnlocked bool) (againLinux, *[]againLinuxStart) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	starts := &[]againLinuxStart{}
	const exe = "/opt/a4sx/a4sx"
	return againLinux{
		args:                  []string{"--hidden", install.SignInFlag},
		euid:                  func() int { return 1000 },
		bootID:                func() string { return "boot-1234" },
		getenv:                func(k string) string { return env[k] },
		sessionActiveUnlocked: func(string) bool { return activeUnlocked },
		firstCLI:              func() string { return exe },
		ownCLI:                func() string { return exe },
		version:               func(string) string { return againCLIFrom },
		terminal: func(dir, exe string, args []string) error {
			*starts = append(*starts, againLinuxStart{dir, exe, args})
			return nil
		},
	}, starts
}

func TestAgainLinuxSessionAndAway(t *testing.T) {
	env := map[string]string{"XDG_SESSION_ID": "42", "DISPLAY": ":0"}
	l, _ := newAgainFakeLinux(t, env, true)

	if got := l.SessionKey(); got != "boot-1234/42" {
		t.Fatalf("SessionKey = %q, want boot-1234/42", got)
	}
	if l.Away() {
		t.Fatal("Away = true for active unlocked graphical session")
	}
	if !l.StartedBySignIn() {
		t.Fatal("StartedBySignIn = false when SignInFlag present")
	}
	if l.OwnStartOff(openagain.Target{}) {
		t.Fatal("OwnStartOff = true, want false")
	}

	// Root never gets a session key.
	lRoot := l
	lRoot.euid = func() int { return 0 }
	if got := lRoot.SessionKey(); got != "" {
		t.Fatalf("root SessionKey = %q, want empty", got)
	}

	// Missing boot_id or XDG_SESSION_ID => empty SessionKey and Away=true.
	lNoBoot := l
	lNoBoot.bootID = func() string { return "" }
	if got := lNoBoot.SessionKey(); got != "" {
		t.Fatalf("no boot_id SessionKey = %q, want empty", got)
	}

	lNoDisplay, _ := newAgainFakeLinux(t, map[string]string{"XDG_SESSION_ID": "42"}, true)
	if !lNoDisplay.Away() {
		t.Fatal("Away = false without DISPLAY/WAYLAND_DISPLAY")
	}

	lLocked, _ := newAgainFakeLinux(t, env, false)
	if !lLocked.Away() {
		t.Fatal("Away = false when sessionActiveUnlocked=false")
	}

	lManual := l
	lManual.args = []string{"--hidden"}
	if lManual.StartedBySignIn() {
		t.Fatal("StartedBySignIn = true without SignInFlag")
	}
}

func TestAgainLinuxTargetsLookOpenAndVersionGate(t *testing.T) {
	env := map[string]string{"XDG_SESSION_ID": "42", "WAYLAND_DISPLAY": "wayland-0"}
	l, starts := newAgainFakeLinux(t, env, true)

	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const alpha = "ins_00000000000000a1"
	const beta = "ins_00000000000000b2"
	againStore(t, "alpha", alpha, work)
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder = work })
	againStore(t, "beta", beta, work)
	againBind(t, "s1", "beta", beta, cli.ClaudeDesktopHarness) // desktop-bound, not a Linux terminal target

	ts := l.Targets([]string{alpha, beta})
	if len(ts) != 1 || ts[0].Key != againCellKey+alpha || ts[0].Held != "" {
		t.Fatalf("Targets = %+v, want single unheld target for alpha", ts)
	}

	if look := l.Look(ts[0]); look.State != openagain.Missing {
		t.Fatalf("Look(alpha) = %+v, want Missing", look)
	}

	if err := l.Open(ts[0]); err != nil {
		t.Fatalf("Open(alpha): %v", err)
	}
	if len(*starts) != 1 || (*starts)[0].dir != work || (*starts)[0].exe != "/opt/a4sx/a4sx" {
		t.Fatalf("starts = %+v", *starts)
	}

	// Older CLI (1.0.3 and 1.0.5) holds terminal targets and refuses Open with errAgainOlder.
	for _, oldVer := range []string{"1.0.3", "1.0.5"} {
		lOld := l
		lOld.version = func(string) string { return oldVer }
		tsOld := lOld.Targets([]string{alpha})
		if len(tsOld) != 1 || tsOld[0].Held != openagain.HeldOlder {
			t.Fatalf("older CLI %s Targets = %+v, want HeldOlder", oldVer, tsOld)
		}
		if err := lOld.Open(ts[0]); !errors.Is(err, errAgainOlder) {
			t.Fatalf("older CLI %s Open = %v, want errAgainOlder", oldVer, err)
		}
	}

	// Missing ownCLI drops terminal targets and refuses Open with ErrNoTarget.
	lNoCLI := l
	lNoCLI.firstCLI = func() string { return "" }
	lNoCLI.ownCLI = func() string { return "" }
	if got := lNoCLI.Targets([]string{alpha}); len(got) != 0 {
		t.Fatalf("no CLI Targets = %+v, want empty", got)
	}
	if err := lNoCLI.Open(ts[0]); !errors.Is(err, openagain.ErrNoTarget) {
		t.Fatalf("no CLI Open = %v, want ErrNoTarget", err)
	}

	// A click starts nothing while nobody knows which program ran there last. When it was Claude Code, launch.OpenArgs
	// still opens it with an older CLI, also without a StartRecord.
	const gamma = "ins_00000000000000c3"
	againStore(t, "gamma", gamma, work)
	asked := openagain.Target{Key: againCellKey + gamma, Cells: []string{gamma}, Asked: true}
	before := len(*starts)
	if err := l.Open(asked); !errors.Is(err, errAgainNoProgram) || len(*starts) != before {
		t.Fatalf("Open(Asked) without the program = %v, %d starts, want errAgainNoProgram and none", err, len(*starts)-before)
	}
	againSnapshot(t, "gamma", againMesh, 77)
	lOld := l
	lOld.version = func(string) string { return "1.0.5" }
	if err := lOld.Open(asked); err != nil {
		t.Fatalf("older CLI Open(Asked): %v", err)
	}
	if last := (*starts)[len(*starts)-1]; !slices.Equal(last.args, launch.OpenArgs("gamma", againMesh)) {
		t.Fatalf("Asked open args = %q", last.args)
	}
}

// The app read the version the way that only works on Windows. So every a4sx counted as too old, and no chat came back.
// The other tests put a made-up version in its place, therefore this one looks at what the app itself uses.
func TestAgainLinuxAsksTheProgramForItsVersion(t *testing.T) {
	version := againSystem(time.Now()).(againLinux).version
	exe, ran := filepath.Join(t.TempDir(), "a4sx"), filepath.Join(t.TempDir(), "ran")
	write := func(answer string) {
		t.Helper()
		_ = os.Remove(exe)
		script := "#!/bin/sh\n[ \"$1\" = __version-plain ] || exit 3\necho x >> '" + ran + "'\n" + answer + "\n"
		if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("echo " + againCLIFrom + " impl:go")
	for range 3 {
		if got := version(exe); got != againCLIFrom {
			t.Fatalf("version = %q, want %q", got, againCLIFrom)
		}
	}
	if b, _ := os.ReadFile(ran); len(b) != 2 {
		t.Errorf("started %d times for one file, want once", len(b)/2)
	}
	write("echo 1.0.31 impl:go")
	if got := version(exe); got != "1.0.31" {
		t.Errorf("after another a4sx took its place: %q", got)
	}
	for _, answer := range []string{"exit 1", "true"} {
		write(answer + " # " + answer)
		if got := version(exe); got != "" {
			t.Errorf("%q gave the version %q", answer, got)
		}
	}
	if got := version(exe + "-gone"); got != "" {
		t.Errorf("a missing program has the version %q", got)
	}
}

// A CLI whose __version-plain exits with an error (e.g. a Python 1.0.6 binary without that hidden command) must be held
// and never started by Open.
func TestAgainLinuxHoldsWhenVersionPlainFails(t *testing.T) {
	l, starts := newAgainFakeLinux(t, map[string]string{"XDG_SESSION_ID": "1"}, true)
	const alpha = "ins_00000000000000a1"
	work := againFolder(t)
	againStore(t, "alpha", alpha, work)
	againRecord(t, "alpha", alpha, func(r *launch.StartRecord) { r.Folder = work })

	exe := filepath.Join(t.TempDir(), "a4sx")
	script := "#!/bin/sh\n[ \"$1\" = __version-plain ] && exit 2\nexit 3\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	l.firstCLI = func() string { return exe }
	l.ownCLI = func() string { return exe }
	l.version = linuxCLIVersion()

	ts := l.Targets([]string{alpha})
	if len(ts) != 1 || ts[0].Held != openagain.HeldOlder {
		t.Fatalf("Targets with failing __version-plain = %+v, want HeldOlder", ts)
	}
	if err := l.Open(ts[0]); !errors.Is(err, errAgainOlder) {
		t.Fatalf("Open with failing __version-plain = %v, want errAgainOlder", err)
	}
	if len(*starts) != 0 {
		t.Fatalf("Open started terminal despite failing __version-plain: %+v", *starts)
	}
}
