//go:build windows

package launch

import (
	"os"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// termModesReset (#2343, #2309 G4) is what a harness may leave on in the Windows console when it ends: the mouse, focus
// reports, bracketed paste, colour scheme reports, win32-input-mode, a hidden cursor. Never ?1049l (the other screen) or a clear: they'd
// change what is shown. TERM_MODES_RESET in cli/amdx.py is the same.
const termModesReset = "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[?2031l\x1b[?9001l\x1b[?25h"

const termVTOutput = windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING

// termAPI has the console calls; the tests put a simulated console behind them.
type termAPI struct {
	get   func(windows.Handle, *uint32) error
	set   func(windows.Handle, uint32) error
	write func(windows.Handle, string) error
	// pids gives the programs in this console; nil when Windows doesn't say, or there are too many.
	pids func() []uint32
}

var termWinAPI = termAPI{get: windows.GetConsoleMode, set: windows.SetConsoleMode, write: writeConsole, pids: consolePIDs}

func writeConsole(h windows.Handle, s string) error {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return err
	}
	var n uint32
	return windows.WriteConsole(h, &u[0], uint32(len(u)-1), &n, nil)
}

var procConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

func consolePIDs() []uint32 {
	buf := make([]uint32, 512)
	n, _, _ := procConsoleProcessList.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n > uintptr(len(buf)) {
		return nil
	}
	return buf[:n]
}

type termStd struct {
	h    windows.Handle
	mode uint32
}

// termModes is the console before the harness starts, and the way back when that harness left it on; _TermModes in
// cli/amdx.py has the same rules. in and out are set only where GetConsoleMode answers. Without both, or when another
// program was reading the keys itself at the start (an outer a4sx's harness, an editor), the console isn't this
// a4sx's to put back (own).
type termModes struct {
	api     termAPI
	in, out *termStd
	own     bool
	pids    []uint32
	once    sync.Once
}

// saveTermModes takes the streams the harness gets: one that isn't an *os.File reaches it as a pipe or NUL.
func saveTermModes(api termAPI, stdin, stdout any) *termModes {
	t := &termModes{api: api}
	t.in, t.out, t.pids = t.std(stdin), t.std(stdout), api.pids()
	t.own = t.in != nil && t.out != nil && t.in.mode&windows.ENABLE_LINE_INPUT != 0
	return t
}

func (t *termModes) std(stream any) *termStd {
	f, ok := stream.(*os.File)
	if !ok || f == nil {
		return nil
	}
	s := &termStd{h: windows.Handle(f.Fd())}
	if t.api.get(s.h, &s.mode) != nil {
		return nil
	}
	return s
}

// leftOn: did this harness leave the console on? 0: it ended by itself and put it back. Stopped by a4sx (also `mesh cell
// stop` from another window: stopMarked): yes. Any other code says nothing: 1 is `taskkill /F` and also a harness's own
// error, -1 is Stop-Process, 0xC0000005 a crash. Then only when the keys are still read raw and no program came into
// this console since the start that could have done it (a second a4sx).
func (t *termModes) leftOn(code int, stopped bool, pid int) bool {
	if !t.own || code == 0 {
		return false
	}
	if stopped {
		return true
	}
	var mode uint32
	now := t.api.pids()
	if t.api.get(t.in.h, &mode) != nil || mode&windows.ENABLE_LINE_INPUT != 0 || len(t.pids) == 0 || len(now) == 0 {
		return false
	}
	return !slices.ContainsFunc(now, func(p uint32) bool { return p != uint32(pid) && !slices.Contains(t.pids, p) })
}

// ended puts the console back when the harness left it on; only the first call does anything. VT output on, the resets
// written, then both modes back: in a console whose VT was off the codes would otherwise show up as text and reset
// nothing.
func (t *termModes) ended(code int, stopped bool, pid int) {
	t.once.Do(func() {
		if !t.leftOn(code, stopped, pid) {
			return
		}
		if t.api.set(t.out.h, t.out.mode|termVTOutput) == nil {
			_ = t.api.write(t.out.h, termModesReset)
		}
		_ = t.api.set(t.out.h, t.out.mode)
		_ = t.api.set(t.in.h, t.in.mode)
	})
}
