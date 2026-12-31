//go:build darwin && cgo

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func againSwap[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestAgainMacTargetsLookOpen(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("HOME", state)
	work := t.TempDir()
	const alpha, beta, gamma, delta, eps = "ins_00000000000000a1", "ins_00000000000000b2", "ins_00000000000000c3", "ins_00000000000000d4", "ins_00000000000000e5"
	againStore(t, "alpha", alpha, work) // a terminal cell
	againStore(t, "beta", beta, "")     // Claude Desktop
	againStore(t, "gamma", gamma, "")   // Claude Desktop too
	againStore(t, "delta", delta, "")   // nothing brings it back
	againStore(t, "eps", eps, work)     // a program a4sx can't open
	againBind(t, "sess-beta-1", "beta", beta, cli.ClaudeDesktopHarness)
	againBind(t, "sess-gamma-1", "gamma", gamma, cli.ClaudeDesktopHarness)
	againBind(t, "sess-eps-1", "eps", eps, cli.CursorHarness)

	m := againMac{ownCLI: func() string { return "/app/a4sx" }}
	all := []string{alpha, beta, gamma, delta, eps, "ins_00000000000000ff", "../x"}
	program := openagain.Target{Key: "program:claude-desktop", Cells: []string{beta, gamma}}
	terminal := openagain.Target{Key: "cell:" + alpha, Cells: []string{alpha}, Held: openagain.HeldUnknown}
	if got, want := m.Targets(all), []openagain.Target{program, terminal}; !reflect.DeepEqual(got, want) {
		t.Fatalf("targets\n%+v\nwant\n%+v", got, want)
	}
	if got := (againMac{ownCLI: func() string { return "" }}).Targets(all); len(got) != 1 || got[0].Key != program.Key {
		t.Fatalf("without a whole a4sx in the app: %+v", got)
	}

	stop := func(id string) { ccattach.StopMark(id, true) }
	stop(beta)
	if got := m.Targets(all); got[0].Stopped {
		t.Fatal("one stopped cell keeps the other one's program closed")
	}
	stop(gamma)
	stop(alpha)
	if got := m.Targets(all); !got[0].Stopped || !got[1].Stopped {
		t.Fatalf("stopped by the person, not seen: %+v", got)
	}

	var asked []macApp
	runs := false
	againSwap(t, &againAppRunning, func(a macApp) bool { asked = append(asked, a); return runs })
	if m.Look(program).State != openagain.Missing {
		t.Fatal("Claude Desktop isn't running")
	}
	runs = true
	if m.Look(program).State != openagain.Running || asked[0].Ident != "com.anthropic.claudefordesktop" {
		t.Fatal("Claude Desktop is running")
	}
	if m.Look(terminal).State != openagain.Missing {
		t.Fatal("alpha isn't running")
	}
	lock, err := launch.AcquireLaunchLock("alpha", "isle-one", &cli.Cell{})
	if err != nil {
		t.Fatal(err)
	}
	if m.Look(terminal).State != openagain.Running {
		t.Fatal("alpha is running")
	}
	lock.Release()
	for _, key := range []string{"", "program:cursor", "cell:" + eps, "cell:ins_00000000000000ff", "other"} {
		if m.Look(openagain.Target{Key: key}).State != openagain.Unknown || m.Open(openagain.Target{Key: key}) == nil {
			t.Fatalf("%q was looked at or opened", key)
		}
	}

	opened := 0
	againSwap(t, &againAppOpen, func(a macApp) error { opened++; return errAppEnded })
	if err := m.Open(program); !errors.Is(err, errAppEnded) || opened != 1 {
		t.Fatalf("open Claude Desktop: %v, %d times", err, opened)
	}
	var dir, exe string
	var args []string
	againSwap(t, &againTerminal, func(d, e string, a []string) error { dir, exe, args = d, e, a; return nil })
	if err := m.Open(terminal); !errors.Is(err, errAgainGone) || dir != "" {
		t.Fatalf("opened by itself, with nothing known about it: %v", err)
	}
	terminal.Asked = true
	if err := m.Open(terminal); !errors.Is(err, errAgainNoProgram) || dir != "" {
		t.Fatalf("asked for, and nobody knows which program ran there last: %v", err)
	}
	againSnapshot(t, "alpha", againMesh, 77)
	if err := m.Open(terminal); err != nil {
		t.Fatal(err)
	}
	if want := []string{"launch", "--cell", "alpha", "--mesh", againMesh}; dir != work || exe != "/app/a4sx" || !reflect.DeepEqual(args, want) {
		t.Fatalf("terminal: %q %q %q", dir, exe, args)
	}
	if err := os.Remove(filepath.Join(cli.CellsRoot(), againMesh, "alpha.key")); err != nil {
		t.Fatal(err)
	}
	if err := m.Open(terminal); !errors.Is(err, errAgainGone) {
		t.Fatalf("a cell that's gone: %v", err)
	}
}

func TestAgainMacStartedBySignIn(t *testing.T) {
	in := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		after time.Duration
		known bool
		want  bool
	}{{20 * time.Second, true, true}, {-500 * time.Millisecond, true, true}, {signInStart, true, false}, {-time.Hour, true, false}, {20 * time.Second, false, false}} {
		againSwap(t, &againSignedInAt, func() (time.Time, bool) { return in, c.known })
		if got := newAgainMac(in.Add(c.after)).StartedBySignIn(); got != c.want {
			t.Errorf("%v after the sign-in (known %v): %v", c.after, c.known, got)
		}
	}
}
