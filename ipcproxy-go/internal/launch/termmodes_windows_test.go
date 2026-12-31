//go:build windows

package launch

// #2343: the Windows console is as before when the Go launcher ends. The simulated console shows an escape code as
// text while its VT output is off, as conhost does; tests/test_cli_win_term_modes_2343.py does the same for Python and
// checks that both write the same codes.

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	termCooked = 0x01F7 // cmd's input mode
	termRaw    = 0x0218 // a full-screen program's: no line input, no echo
	termVTOff  = 0x3
	termVTOn   = 0x7
)

var (
	termLeftOn = []string{"?1000", "?1002", "?1003", "?1004", "?1006", "?2004", "?2031", "?9001"}
	termCodeRE = regexp.MustCompile(`\x1b\[(\?\d+)([hl])`)
)

type simConsole struct {
	in, out             windows.Handle
	inMode, outMode     uint32
	stdinCon, stdoutCon bool // is that std handle the console (else NUL, a pipe or a file)
	noVT, writeFails    bool
	hidden              bool
	on                  map[string]bool
	text                string
	writes, sets        int
	pids                []uint32
}

func (c *simConsole) api() termAPI {
	return termAPI{
		get: func(h windows.Handle, m *uint32) error {
			switch {
			case h == c.in && c.stdinCon:
				*m = c.inMode
			case h == c.out && c.stdoutCon:
				*m = c.outMode
			default:
				return windows.ERROR_INVALID_HANDLE
			}
			return nil
		},
		set: func(h windows.Handle, m uint32) error {
			c.sets++
			switch {
			case h == c.in && c.stdinCon:
				c.inMode = m
			case h == c.out && c.stdoutCon && !(c.noVT && m&4 != 0):
				c.outMode = m
			default:
				return windows.ERROR_INVALID_PARAMETER
			}
			return nil
		},
		write: func(h windows.Handle, s string) error {
			if c.writes++; h != c.out || !c.stdoutCon {
				panic("written to something that isn't the console")
			}
			if c.writeFails {
				return errors.New("WriteConsoleW")
			}
			c.show(s)
			return nil
		},
		pids: func() []uint32 { return slices.Clone(c.pids) },
	}
}

func (c *simConsole) show(s string) {
	if c.outMode&5 != 5 {
		c.text += s
		return
	}
	for _, m := range termCodeRE.FindAllStringSubmatch(s, -1) {
		if m[1] == "?25" {
			c.hidden = m[2] == "l"
		} else if m[2] == "h" {
			c.on[m[1]] = true
		} else {
			delete(c.on, m[1])
		}
	}
	c.text += termCodeRE.ReplaceAllString(s, "")
}

// harness leaves what a full-screen harness that is killed leaves.
func (c *simConsole) harness() {
	c.inMode, c.outMode = termRaw, 0xD
	c.show("\x1b[?25l\x1b[" + strings.Join(termLeftOn, "h\x1b[") + "h")
}

func (c *simConsole) clean() bool { return len(c.on) == 0 && !c.hidden && c.text == "" }

// newSimConsole also gives the two files whose handles stand for stdin and stdout.
func newSimConsole(t *testing.T, inMode, outMode uint32) (*simConsole, *os.File, *os.File) {
	t.Helper()
	files := make([]*os.File, 2)
	for i := range files {
		f, err := os.Create(filepath.Join(t.TempDir(), "std"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		files[i] = f
	}
	return &simConsole{in: windows.Handle(files[0].Fd()), out: windows.Handle(files[1].Fd()), inMode: inMode,
		outMode: outMode, stdinCon: true, stdoutCon: true, on: map[string]bool{},
		pids: []uint32{77, 78}}, files[0], files[1]
}

func TestTermModesResetCodes(t *testing.T) {
	var off []string
	for _, m := range termCodeRE.FindAllStringSubmatch(termModesReset, -1) {
		if m[2] == "l" {
			off = append(off, m[1])
		}
	}
	slices.Sort(off)
	if !slices.Equal(off, termLeftOn) || termCodeRE.ReplaceAllString(termModesReset, "") != "" ||
		!strings.HasSuffix(termModesReset, "\x1b[?25h") {
		t.Fatalf("codes: %q", termModesReset)
	}
}

const (
	termHarness     = 4242
	termCrash       = 0xC0000005
	termCtrlC       = 0xC000013A
	termStopProcess = 0xFFFFFFFF
)

func TestTermModesAKilledHarnessLeavesACleanConsole(t *testing.T) {
	for _, end := range []struct {
		code    int
		stopped bool
	}{{termCrash, false}, {termCtrlC, false}, {1, false}, {termStopProcess, false}, {-1, false}, {1, true}} {
		for _, out := range []uint32{termVTOff, termVTOn, 0x1, 0xF} {
			c, in, o := newSimConsole(t, termCooked, out)
			m := saveTermModes(c.api(), in, o)
			c.harness()
			c.pids = append(c.pids, termHarness) // the console can still list it for a moment
			m.ended(end.code, end.stopped, termHarness)
			if !c.clean() || c.inMode != termCooked || c.outMode != out {
				t.Errorf("%+v from %#x: %+v", end, out, c)
			}
			sets := c.sets
			if m.ended(-1, true, termHarness); c.writes != 1 || c.sets != sets {
				t.Errorf("%+v from %#x: the second call did something", end, out)
			}
		}
	}
}

// The accepted limit: a stop resets even with a second a4sx in the console.
func TestTermModesAStopResetsEvenWithASecondA4sx(t *testing.T) {
	c, in, o := newSimConsole(t, termCooked, termVTOff)
	m := saveTermModes(c.api(), in, o)
	c.harness()
	c.pids = append(c.pids, 91, 92)
	if m.ended(15, true, termHarness); !c.clean() || c.inMode != termCooked {
		t.Errorf("%+v", c)
	}
}

func TestStopMarkedIsOnlyThisLaunchsMarkAndTakesItAway(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, ProxyStderrLogFile)
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	mark := func(pid int, start string) string {
		return filepath.Join(dir, "cell-stop-"+strconv.Itoa(pid)+"-"+start+".mark")
	}
	other, mine := mark(os.Getpid(), "1"), mark(os.Getpid(), start)
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if stopMarked(log) || stopMarked("") {
		t.Fatal("another launch's mark was taken")
	}
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !stopMarked(log) || stopMarked(log) {
		t.Fatal("the mark counts once")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another launch's mark is gone")
	}
}

func TestTermModesLeftAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		code    int
		stopped bool
		start   func(c *simConsole)
		atEnd   func(c *simConsole)
	}{
		"ended with 0":           {code: 0},
		"stopped, 0":             {code: 0, stopped: true},
		"a crash, a second a4sx": {code: termCrash, atEnd: func(c *simConsole) { c.pids = append(c.pids, 91, 92) }},
		"a second a4sx came":     {code: 1, atEnd: func(c *simConsole) { c.pids = append(c.pids, 91, 92) }},
		"the keys are cooked":    {code: 1, atEnd: func(c *simConsole) { c.inMode = termCooked }},
		"no list at the end":     {code: termStopProcess, atEnd: func(c *simConsole) { c.pids = nil }},
		"no list at the start":   {code: 1, start: func(c *simConsole) { c.pids = nil }, atEnd: func(c *simConsole) { c.pids = []uint32{77} }},
		"input redirected":       {code: termCrash, start: func(c *simConsole) { c.stdinCon = false }},
		"output redirected":      {code: termCrash, start: func(c *simConsole) { c.stdoutCon = false }},
		"another program's":      {code: termCrash, start: func(c *simConsole) { c.inMode = termRaw }},
	} {
		c, in, o := newSimConsole(t, termCooked, termVTOff)
		if tc.start != nil {
			tc.start(c)
		}
		m := saveTermModes(c.api(), in, o)
		c.harness()
		if tc.atEnd != nil {
			tc.atEnd(c)
		}
		if m.ended(tc.code, tc.stopped, termHarness); c.sets != 0 || c.writes != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
	c, in, _ := newSimConsole(t, termCooked, termVTOff)
	saveTermModes(c.api(), in, io.Discard).ended(termCrash, false, termHarness) // a4sx copies the output itself
	saveTermModes(c.api(), nil, nil).ended(termCrash, false, termHarness)
	if c.sets != 0 || c.writes != 0 {
		t.Errorf("no console: %+v", c)
	}
}

func TestTermModesVTRefusedAndFailedWrite(t *testing.T) {
	c, in, o := newSimConsole(t, termCooked, termVTOff)
	c.noVT = true
	if saveTermModes(c.api(), in, o).ended(termCrash, false, termHarness); c.writes != 0 || c.outMode != termVTOff {
		t.Errorf("no VT: %+v", c)
	}
	c, in, o = newSimConsole(t, termCooked, termVTOff)
	c.writeFails = true
	m := saveTermModes(c.api(), in, o)
	c.harness()
	if m.ended(termCrash, false, termHarness); c.inMode != termCooked || c.outMode != termVTOff {
		t.Errorf("failed write: %+v", c)
	}
}

// --- a real console: a pseudo-console (ConPTY), no window ---

type termSeen struct {
	In, Out uint32
	Cursor  bool
}

type termResult struct {
	RC            int
	Before, After termSeen
	Screen        string
}

var (
	termK32         = windows.NewLazySystemDLL("kernel32.dll")
	termCursorInfo  = termK32.NewProc("GetConsoleCursorInfo")
	termReadConsole = termK32.NewProc("ReadConsoleOutputCharacterW")
)

func termLook(t *testing.T) (s termSeen) {
	t.Helper()
	var cur struct {
		size    uint32
		visible int32
	}
	if err := errors.Join(windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &s.In),
		windows.GetConsoleMode(windows.Handle(os.Stdout.Fd()), &s.Out)); err != nil {
		t.Fatal(err)
	}
	if r, _, err := termCursorInfo.Call(os.Stdout.Fd(), uintptr(unsafe.Pointer(&cur))); r == 0 {
		t.Fatal(err)
	}
	s.Cursor = cur.visible != 0
	return s
}

// TestTermModesHelper is the program inside the pseudo-console: the launcher, and the harness it starts.
func TestTermModesHelper(t *testing.T) {
	setModes := func(in, out uint32) {
		if err := errors.Join(windows.SetConsoleMode(windows.Handle(os.Stdin.Fd()), in),
			windows.SetConsoleMode(windows.Handle(os.Stdout.Fd()), out)); err != nil {
			t.Fatal(err)
		}
	}
	args := strings.Split(os.Getenv("A4SX_TEST_TERM"), "|")
	switch args[0] {
	default:
		t.Skip("only as a child of TestTermModesInARealPseudoConsole")
	case "harness":
		setModes(termRaw, 0xF)
		if err := writeConsole(windows.Handle(os.Stdout.Fd()), "\x1b[?25l\x1b[?1003h\x1b[?1006h\x1b[?2004h"); err != nil {
			t.Fatal(err)
		}
		if termLook(t).Cursor {
			t.Fatal("the cursor is still there")
		}
		os.Exit(7)
	case "linger":
		time.Sleep(20 * time.Second)
		os.Exit(0)
	case "launcher":
		in, _ := strconv.ParseUint(args[2], 10, 32)
		out, _ := strconv.ParseUint(args[3], 10, 32)
		setModes(uint32(in), uint32(out))
		var r termResult
		r.Before = termLook(t)
		cfg := SuperviseConfig{HarnessArgv: []string{os.Args[0], "-test.run=^TestTermModesHelper$"},
			HarnessEnv: append(os.Environ(), "A4SX_TEST_TERM=harness"), Stdin: os.Stdin,
			Streams: cli.Streams{Out: os.Stdout, Err: os.Stderr}}
		if args[4] == "early" { // an early return: the required proxy can't start
			bad := filepath.Join(t.TempDir(), "proxy.exe")
			if err := os.WriteFile(bad, []byte("not a program"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg.RequireProxy, cfg.ProxyArgv = true, []string{bad}
			cfg.OnHarnessStart = func(int) {
				for i := 0; i < 200 && termLook(t).Cursor; i++ { // until the harness hid it
					time.Sleep(50 * time.Millisecond)
				}
			}
		}
		if args[4] == "stopped" { // a stop in the moment of the start, when the harness has already changed the console
			cfg.StopAsked = func() (int, bool) {
				for i := 0; i < 200 && termLook(t).Cursor; i++ {
					time.Sleep(50 * time.Millisecond)
				}
				return 130, true
			}
		}
		if args[4] == "marked" || args[4] == "second" { // another program is in this console when the harness ends
			cfg.ProxyLogPath = filepath.Join(t.TempDir(), ProxyStderrLogFile)
			linger := exec.Command(os.Args[0], "-test.run=^TestTermModesHelper$")
			linger.Env = append(os.Environ(), "A4SX_TEST_TERM=linger")
			defer func() { _ = linger.Process.Kill(); _ = linger.Wait() }()
			cfg.OnHarnessStart = func(int) {
				if err := linger.Start(); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 200 && !slices.Contains(consolePIDs(), uint32(linger.Process.Pid)); i++ {
					time.Sleep(20 * time.Millisecond)
				}
				if args[4] == "marked" { // as `mesh cell stop` leaves it, from another window
					start, _ := pf.ProcStart(os.Getpid())
					mark := cli.Format(cli.MeshCellStopMark, "pid", strconv.Itoa(os.Getpid()), "start", start)
					if err := os.WriteFile(filepath.Join(filepath.Dir(cfg.ProxyLogPath), mark), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		r.RC, _ = Supervise(cfg)
		r.After = termLook(t)
		buf, n := make([]uint16, 80*25), uint32(0)
		_, _, _ = termReadConsole.Call(os.Stdout.Fd(), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0,
			uintptr(unsafe.Pointer(&n)))
		r.Screen = strings.TrimSpace(windows.UTF16ToString(buf[:n]))
		raw, _ := json.Marshal(r)
		if err := os.WriteFile(args[1], raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// runInPseudoConsole runs this test binary's helper in a new pseudo-console and returns what the console sent.
func runInPseudoConsole(t *testing.T, helper string) string {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inW.Close()
	defer outR.Close()
	var pc windows.Handle
	err = windows.CreatePseudoConsole(windows.Coord{X: 80, Y: 25}, windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), 0, &pc)
	_, _ = inR.Close(), outW.Close()
	if err != nil {
		t.Skipf("this Windows has no pseudo-console: %v", err)
	}
	sent := make(chan string, 1)
	go func() {
		var all []byte
		buf := make([]byte, 4096)
		for {
			n, err := outR.Read(buf)
			all = append(all, buf[:n]...)
			if strings.Contains(string(buf[:n]), "\x1b[c") { // conhost asks what terminal this is and waits
				_, _ = inW.WriteString("\x1b[?61c")
			}
			if err != nil {
				sent <- string(all)
				return
			}
		}
	}()
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&pc)), unsafe.Sizeof(pc)); err != nil {
		t.Fatal(err)
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb, si.Flags = uint32(unsafe.Sizeof(si)), windows.STARTF_USESTDHANDLES // none given: the new console's own
	t.Setenv("A4SX_TEST_TERM", helper)
	cmd := windows.StringToUTF16Ptr(windows.ComposeCommandLine([]string{os.Args[0], "-test.run=^TestTermModesHelper$"}))
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmd, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT, nil, nil, &si.StartupInfo, &pi); err != nil {
		windows.ClosePseudoConsole(pc)
		t.Fatal(err)
	}
	if ev, _ := windows.WaitForSingleObject(pi.Process, 60_000); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 99)
		t.Error("the helper took over a minute")
	}
	_, _ = windows.CloseHandle(pi.Thread), windows.CloseHandle(pi.Process)
	windows.ClosePseudoConsole(pc)
	return <-sent
}

func TestTermModesInARealPseudoConsole(t *testing.T) {
	if _, err := exec.LookPath(os.Args[0]); err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct {
		name    string
		in, out uint32
		how     string
		rc      int
		cursor  bool
	}{
		{"cmd with VT off", termCooked, termVTOff, "run", 7, true},
		{"VT on", termCooked, termVTOn, "run", 7, true},
		{"the proxy does not start", termCooked, termVTOff, "early", 1, true},
		{"stopped while it starts", termCooked, termVTOff, "stopped", 1, true},
		// another program reads the keys itself: the hidden cursor is left alone
		{"inside another program", termRaw, 0xF, "run", 7, false},
		{"mesh cell stop, a second program there", termCooked, termVTOff, "marked", 7, true},
		{"killed, a second program there", termCooked, termVTOff, "second", 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := filepath.Join(t.TempDir(), "result.json")
			sent := runInPseudoConsole(t, strings.Join([]string{"launcher", result, strconv.Itoa(int(tc.in)),
				strconv.Itoa(int(tc.out)), tc.how}, "|"))
			raw, err := os.ReadFile(result)
			if err != nil {
				t.Fatalf("%v\n%q", err, sent)
			}
			var r termResult
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if want := (termSeen{tc.in, tc.out, true}); r.RC != tc.rc || r.Before != want {
				t.Fatalf("%+v", r)
			}
			want := termSeen{tc.in, tc.out, true}
			if !tc.cursor { // left as the harness had it
				want = termSeen{termRaw, 0xF, false}
			}
			if r.After != want || strings.Contains(r.Screen, "[?") {
				t.Fatalf("%+v", r)
			}
		})
	}
}
