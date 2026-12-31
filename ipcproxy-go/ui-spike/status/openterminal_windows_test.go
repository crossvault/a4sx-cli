//go:build windows

package status

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// terminalReport is what the stand-in (a copy of this test program) saw in its console.
type terminalReport struct {
	Dir            string
	Args           []string
	Console, Shown bool
	Marker, NoCwd  string
}

// terminalStandIn is a file next to the stand-in. The stand-in knows itself by that, never by what OpenTerminal hands it:
// with a mistake there it would run these tests, and start the next one, without end.
const terminalStandIn = "stand-in"

func init() { // before anything of the tests: the stand-in only writes its report, next to itself, and ends
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(exe), terminalStandIn)); err != nil {
		return
	}
	r := terminalReport{Args: os.Args[1:], Marker: os.Getenv("A4SX_OPEN_TERMINAL_TEST"), NoCwd: os.Getenv("NoDefaultCurrentDirectoryInExePath")}
	r.Dir, _ = os.Getwd()
	var in, out uint32
	r.Console = windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &in) == nil && windows.GetConsoleMode(windows.Handle(os.Stdout.Fd()), &out) == nil
	w, _, _ := kernel32DLL.NewProc("GetConsoleWindow").Call()
	vis, _, _ := procIsWindowVisible.Call(w)
	r.Shown = vis != 0
	b, _ := json.Marshal(r)
	tmp := filepath.Join(filepath.Dir(exe), "report.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(filepath.Dir(exe), "report.json"))
	}
	os.Exit(0)
}

// hideTerminals: a test's console never shows.
func hideTerminals(t *testing.T) {
	t.Helper()
	old := terminalStartup
	t.Cleanup(func() { terminalStartup = old })
	terminalStartup = windows.StartupInfo{Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE}
}

func copyTestProgram(t *testing.T, to string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
}

func TestOpenTerminalEverythingArrivesUnchanged(t *testing.T) {
	hideTerminals(t)
	t.Setenv("A4SX_OPEN_TERMINAL_TEST", "a4sx's own")
	args := []string{"launch", "--cell", "a & calc.exe & b", "100%PATH%", "^caret^", `say "hi"`, `ends with \`, `\\"x\\`, "Büro 漢字", "", " ", "-n",
		"two\nlines", "a|b>c<d;(e)!f!", "'single'", "$HOME `id`"}
	for _, name := range []string{"plain", "with space", "Büro & Co", "100%TEMP% ^x", "it's (1) !y!;,=", "漢字"} {
		root, err := realPath(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root, "folder "+name)
		place := filepath.Join(root, "program "+name)
		for _, d := range []string{dir, place} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		exe := filepath.Join(place, "a4sx.exe")
		if err := os.WriteFile(filepath.Join(place, terminalStandIn), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		copyTestProgram(t, exe)
		undo := install.AllowProgramInTests(exe)
		err = OpenTerminal(dir, exe, args)
		undo()
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		var got terminalReport
		for end := time.Now().Add(20 * time.Second); !readJSON(filepath.Join(place, "report.json"), 1<<20, &got); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%q: the stand-in wrote no report", name)
			}
		}
		if got.Dir != dir || !slices.Equal(got.Args, args) {
			t.Errorf("%q: in %q with %q", name, got.Dir, got.Args)
		}
		if !got.Console || got.Shown {
			t.Errorf("%q: own console %v, shown %v", name, got.Console, got.Shown)
		}
		if got.Marker != "" {
			t.Errorf("%q: it got a4sx's own environment", name)
		}
		if got.NoCwd != "1" {
			t.Errorf("%q: cmd.exe may take programs from the folder", name)
		}
	}
}

// An older npm launcher calls plain `node`: a node.exe that lies in the project folder must not run then.
func TestTerminalDoesNotRunTheProjectsNode(t *testing.T) {
	hideTerminals(t)
	project, npm := t.TempDir(), t.TempDir()
	copyTestProgram(t, filepath.Join(project, "node.exe"))
	if err := os.WriteFile(filepath.Join(project, terminalStandIn), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	shim, done, ran := filepath.Join(npm, "claude.cmd"), filepath.Join(npm, "done"), filepath.Join(project, "report.json")
	if err := os.WriteFile(shim, []byte("@ECHO off\r\nnode \"%~dp0\\cli.js\" %*\r\necho x> \"%~dp0\\done\"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	args := []string{"/d", "/c", "call", shim, "--resume", "x"}

	// Without the variable it does run, so the test would see it.
	old := exec.Command(cmdExe, args...)
	old.Dir = project
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "NODEFAULTCURRENTDIRECTORYINEXEPATH=") {
			old.Env = append(old.Env, kv)
		}
	}
	hideConsole(old)
	_ = old.Run()
	if _, err := os.Stat(ran); err != nil {
		t.Fatalf("the project's node.exe didn't run without the variable: %v", err)
	}
	_ = os.Remove(ran)
	_ = os.Remove(done)

	if err := startInNewConsole(project, cmdExe, append([]string{cmdExe}, args...)); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); !isRegularFile(done); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the launcher didn't end")
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the project's node.exe ran")
	}
}

func TestOpenTerminalRefuses(t *testing.T) {
	hideTerminals(t)
	dir := t.TempDir()
	put := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("made up"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Chdir(dir) // so the relative ones exist
	exe, cmd, text := put("x.exe"), put("x.cmd"), put("text")
	folder := filepath.Join(dir, "folder.exe")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, c := range [][3]string{{filepath.Join(dir, "gone"), exe, ""}, {text, exe, ""}, {".", exe, ""}, {`\`, exe, ""},
		{dir, filepath.Join(dir, "gone.exe"), ""}, {dir, text, ""}, {dir, cmd, ""}, {dir, folder, ""}, {dir, "x.exe", ""}, {dir, exe, "a\x00b"}} {
		if err := OpenTerminal(c[0], c[1], []string{c[2]}); !errors.Is(err, ErrTerminalRefused) || strings.HasPrefix(err.Error(), "no_folder:") != (i < 4) || strings.Contains(err.Error(), dir) {
			t.Errorf("%q: %v", c, err)
		}
	}
	mustBeBlocked(t, "a real program", func() { _ = OpenTerminal(dir, exe, nil) })
	defer install.AllowProgramInTests(exe)()
	if err := OpenTerminal(dir, exe, nil); err == nil || errors.Is(err, ErrTerminalRefused) || strings.Contains(err.Error(), dir) {
		t.Errorf("a file that is no program: %v", err) // Windows' refusal, without a path in its text
	}
}
