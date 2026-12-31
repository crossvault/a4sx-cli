//go:build windows

package meshcmd

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func isTTY(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

var echoRestoreSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}

func defaultOnEchoSignal(sig os.Signal) {
	if sig == syscall.SIGTERM {
		os.Exit(143)
	}
	os.Exit(130)
}

var procFlushConsoleInputBuffer = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushConsoleInputBuffer")

func flushStdinTTY() {
	if stdinReader != os.Stdin {
		return
	}
	_, _, _ = procFlushConsoleInputBuffer.Call(os.Stdin.Fd())
}

func disableStdinEcho() (func(), error) {
	if stdinReader != os.Stdin {
		return func() {}, nil
	}
	return disableEchoWithSignalGuard(func() (func(), error) {
		h := windows.Handle(os.Stdin.Fd())
		var mode uint32
		if err := windows.GetConsoleMode(h, &mode); err != nil {
			return nil, err
		}
		if err := windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
			return nil, err
		}
		return func() {
			_ = windows.SetConsoleMode(h, mode)
		}, nil
	})
}
