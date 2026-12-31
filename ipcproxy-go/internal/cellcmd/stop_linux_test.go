//go:build linux

package cellcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestStopSignalLinuxWithSystemdUnitEnabled(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	pid, start, ended := sleeper(t)
	c := cli.Cell{}
	c.Name = "my-agy"
	c.InstanceID = "ins_abcdef1234567890"
	wantUnit := "a4sx-agy-my-agy-abcdef12.service"

	cgroupFile := filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(cgroupFile, []byte("0::/user.slice/user-1000.slice/user@1000.service/app.slice/"+wantUnit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(t.TempDir(), "systemd", "user")
	if err := os.MkdirAll(filepath.Join(unitDir, "default.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(unitDir, wantUnit)
	if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unitPath, filepath.Join(unitDir, "default.target.wants", wantUnit)); err != nil {
		t.Fatal(err)
	}

	var calls []string
	var markAtStop bool
	mockSC := func(args ...string) (string, bool, bool) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		switch {
		case len(args) == 2 && args[0] == "stop" && args[1] == wantUnit:
			markAtStop = ccattach.Stopped(c.InstanceID)
			// Simulate systemd stopping the service's MainPID cleanly.
			if got := cli.SignalVerified(pid, start); got != "" {
				t.Errorf("mock systemctl stop failed to kill sleeper: %s", got)
				return "", true, false
			}
			return "", true, true
		case len(args) == 2 && args[0] == "is-enabled" && args[1] == wantUnit:
			return "enabled\n", true, true
		default:
			return "", true, false
		}
	}

	var out bytes.Buffer
	rc, err := stopSignalLinux(
		cli.Streams{Out: &out, Err: &out},
		c,
		cli.RunningCell{InstanceID: c.InstanceID, Name: c.Name, LauncherPid: pid, LauncherStart: start, HarnessKind: agyHarness},
		mockSC,
		cgroupFile,
		unitDir,
	)
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q", rc, err, out.String())
	}
	if !markAtStop {
		t.Fatal("expected stopped mark to be written BEFORE systemctl --user stop")
	}
	if !ccattach.Stopped(c.InstanceID) {
		t.Fatal("expected stopped mark to remain set after stop")
	}
	if !ended() {
		t.Fatal("expected sleeper to exit after systemctl --user stop")
	}
	if len(calls) < 2 || calls[0] != "stop "+wantUnit || calls[1] != "is-enabled "+wantUnit {
		t.Fatalf("unexpected systemctl calls: %v", calls)
	}
	gotOut := out.String()
	for _, want := range []string{
		"«my-agy» stopped.",
		"Autostart (" + wantUnit + ") is still enabled:",
		"systemctl --user disable --now " + wantUnit,
		"with the Python a4sx: `a4sx launch --cell my-agy --mesh standalone --harness agy --agy-auth own-signin --agy-signin-home <folder>` ",
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("output missing %q:\n%s", want, gotOut)
		}
	}
}

// The command after a stop names the folder the cell was last started with, so it works as shown; as one word for the
// shell. What isn't ours alone to write, or can't be shown, isn't.
func TestTheStopHintNamesTheSigninFolder(t *testing.T) {
	state, iid := t.TempDir(), "ins_abcdef1234567890"
	t.Setenv("XDG_STATE_HOME", state)
	rec := filepath.Join(state, "a4sx", "agy", "own-"+iid, "signin-home.json")
	if err := os.MkdirAll(filepath.Dir(rec), 0o700); err != nil {
		t.Fatal(err)
	}
	const none = "<folder>"
	if got := AgySigninHome(iid); got != none {
		t.Errorf("without a record: %q", got)
	}
	for home, want := range map[string]string{"/home/me/agy-home": "/home/me/agy-home", "/home/me/my agy": "'/home/me/my agy'",
		"agy-home": none, "": none, "/a`b": none, "/a\nb": none} {
		b, _ := json.Marshal(map[string]any{"v": 1, "home": home, "name": "x"})
		if err := os.WriteFile(rec, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := AgySigninHome(iid); got != want {
			t.Errorf("%q: %q, want %q", home, got, want)
		}
	}
	if err := errors.Join(os.WriteFile(rec, []byte(`{"home": "/home/me/agy-home"}`), 0o600), os.Chmod(rec, 0o666)); err != nil {
		t.Fatal(err)
	}
	if got := AgySigninHome(iid); got != none {
		t.Errorf("a record anybody can write: %q", got)
	}
}

// This client can't start a Grok worker, so the command after a stop is the one that its autostart runs: the right program,
// with every flag it was given. Not --grok-worker-as-allowed: a start with that counts as automatic, and is refused
// while the cell is stopped.
func TestTheStopHintOfAGrokWorkerIsItsOwnStartLine(t *testing.T) {
	c := cli.Cell{}
	c.Name, c.InstanceID, c.MeshID = "grok-w", "ins_11223344aabbccdd", "msh_1"
	unit, conf := "a4sx-grok-worker-grok-w-11223344.service", t.TempDir()
	dir := filepath.Join(conf, "systemd", "user")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", conf) // as at a real stop: no folder is named
	on := func(args ...string) (string, bool, bool) { return "enabled\n", true, true }
	const old = "`a4sx launch --cell grok-w --mesh msh_1 --harness grok --grok-worker` "
	for line, want := range map[string]string{
		`ExecStart="/usr/bin/python3" "-I" "/opt/my tools/a4sx.py" "launch" "--cell" "grok-w" "--mesh" "msh_1" "--harness" "grok" "--grok-worker" "--grok-worker-as-allowed" "--grok-always-approve" "--worker-tasks-from" "50%%$$x"`: "yourself: `cd '/my work/100%' && /usr/bin/python3 -I '/opt/my tools/a4sx.py' launch --cell grok-w --mesh msh_1 --harness grok --grok-worker --grok-always-approve --worker-tasks-from '50%$x'` ",
		`ExecStart="/opt/a4sx" "launch" "--cell" "another" "--grok-worker"`:              old,
		`ExecStart="/opt/a` + "`" + `b/a4sx" "launch" "--cell" "grok-w" "--grok-worker"`: old,
		`ExecStart="/opt/a4sx" "launch" "--cell" "grok-w" "--grok-worker`:                old,
		`Type=simple`: old,
	} {
		if err := os.WriteFile(filepath.Join(dir, unit), []byte("[Service]\nWorkingDirectory=/my work/100%%\n"+line+"\nRestart=always\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := linuxCellStopAutostartNote(c, unit, "", on); !strings.Contains(got, want) {
			t.Errorf("%s\n got %s\nwant %s", line, got, want)
		}
	}
}

func TestStopSignalLinuxWithGrokUnitDisabledAndAutostartOff(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	pid, start, ended := sleeper(t)
	c := cli.Cell{}
	c.Name = "grok-w"
	c.InstanceID = "ins_11223344aabbccdd"
	wantUnit := "a4sx-grok-worker-grok-w-11223344.service"

	cgroupFile := filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(cgroupFile, []byte("0::/user.slice/user-1000.slice/user@1000.service/app.slice/"+wantUnit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(t.TempDir(), "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, wantUnit), []byte("[Unit]\nDescription=test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls []string
	var markAtStop bool
	mockSC := func(args ...string) (string, bool, bool) {
		calls = append(calls, strings.Join(args, " "))
		switch {
		case len(args) == 2 && args[0] == "stop" && args[1] == wantUnit:
			markAtStop = ccattach.Stopped(c.InstanceID)
			_ = cli.SignalVerified(pid, start)
			return "", true, true
		case len(args) == 2 && args[0] == "is-enabled" && args[1] == wantUnit:
			return "disabled\n", true, false
		default:
			return "", true, false
		}
	}

	var out bytes.Buffer
	rc, err := stopSignalLinux(
		cli.Streams{Out: &out, Err: &out},
		c,
		cli.RunningCell{InstanceID: c.InstanceID, Name: c.Name, LauncherPid: pid, LauncherStart: start}, // empty HarnessKind inferred from unit prefix
		mockSC,
		cgroupFile,
		unitDir,
	)
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q", rc, err, out.String())
	}
	if !markAtStop {
		t.Fatal("expected stopped mark written before stop even when HarnessKind is empty and unit has a4sx-grok-worker- prefix")
	}
	if !ended() {
		t.Fatal("expected sleeper to exit")
	}
	gotOut := out.String()
	want := "Autostart is off: «grok-w» will not come back at the next restart of this computer."
	if !strings.Contains(gotOut, want) {
		t.Fatalf("output missing %q:\n%s", want, gotOut)
	}
}
