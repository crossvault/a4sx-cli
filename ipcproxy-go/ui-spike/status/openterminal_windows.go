//go:build windows

package status

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// ErrTerminalRefused: the folder or the program isn't one that a terminal may be opened with. Nothing was opened.
// Before it stands the code that the page puts into words (againSaid in assets/app.js).
var ErrTerminalRefused = errors.New("terminal")

// terminalStartup says how the window looks; the tests hide it.
var terminalStartup windows.StartupInfo

// OpenTerminal opens a new console window in the folder dir that runs exe with args, on Windows, the way the Python
// a4sx does it for "Open a terminal": the program itself in a new console, without cmd.exe or "start", so no character
// in a folder or an argument means anything. Windows shows it in the terminal the person chose. The program has the
// environment of a fresh sign-in, and cmd.exe takes no program from the folder dir by itself. nil means that Windows started exe, not that it goes on running.
//
// Every program of this account can read a command line: never put a key, a token or a cell code into args.
func OpenTerminal(dir, exe string, args []string) error {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !filepath.IsAbs(dir) {
		return fmt.Errorf("no_folder:%w", ErrTerminalRefused)
	}
	// Windows would hand a .cmd or .bat to cmd.exe, which reads the arguments in its own way.
	if fi, err := os.Stat(exe); err != nil || !fi.Mode().IsRegular() || !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Ext(exe), ".exe") {
		return fmt.Errorf("no_target:%w", ErrTerminalRefused)
	}
	argv := append([]string{exe}, args...)
	for _, s := range append([]string{dir}, argv...) {
		if strings.ContainsRune(s, 0) {
			return fmt.Errorf("no_target:%w", ErrTerminalRefused)
		}
	}
	install.BlockProgramInTests("a terminal", exe)
	return cantOpen(startInNewConsole(dir, exe, argv))
}

// OpenTerminalScrubbed delegates to OpenTerminal on Windows because CreateEnvironmentBlock
// already builds a fresh sign-in environment without a4sx's own variables.
func OpenTerminalScrubbed(dir, exe string, args []string) error {
	return OpenTerminal(dir, exe, args)
}

// startInNewConsole can't use exec.Cmd: that ties the program's input and output to files, never to its new console.
func startInNewConsole(dir, exe string, argv []string) error {
	var text [3]*uint16
	for i, s := range []string{exe, windows.ComposeCommandLine(argv), dir} {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			return err
		}
		text[i] = p
	}
	fresh, err := windows.GetCurrentProcessToken().Environ(false)
	if err != nil {
		return err
	}
	var env []uint16
	for _, kv := range pf.NoCurrentDirPrograms(fresh) {
		env = append(append(env, utf16.Encode([]rune(kv))...), 0)
	}
	env = append(env, 0)
	si := terminalStartup
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(text[0], text[1], nil, nil, false,
		windows.CREATE_NEW_CONSOLE|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], text[2], &si, &pi); err != nil {
		return err
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
