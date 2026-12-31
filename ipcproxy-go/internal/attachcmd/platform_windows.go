//go:build windows

package attachcmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func isLinux() bool { return false }

var isWindows = func() bool { return true }

// shortName is the last part of path in its short form (C:/Program Files -> PROGRA~1); "" when the drive has none.
func shortName(path string) string {
	in, err := windows.UTF16PtrFromString(strings.ReplaceAll(path, "/", `\`))
	if err != nil {
		return ""
	}
	b := make([]uint16, 1024)
	n, err := windows.GetShortPathName(in, &b[0], uint32(len(b)))
	if err != nil || int(n) >= len(b) {
		return ""
	}
	s := windows.UTF16ToString(b[:n])
	return s[strings.LastIndex(s, `\`)+1:]
}

func hideConsoleWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}

// machineFacts is platform.node(), platform.system() and platform.release() on Windows: the computer name,
// "Windows", and "11" from build 22000 on, else the major version ("10").
func machineFacts() (string, string, string) {
	node, _ := os.Hostname()
	v := windows.RtlGetVersion()
	rel := fmt.Sprint(v.MajorVersion)
	if v.MajorVersion == 10 && v.BuildNumber >= 22000 {
		rel = "11"
	}
	return node, "Windows", rel
}

func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// hideInput switches echo off on the console f; show switches it back on.
func hideInput(f *os.File) (show func(), err error) {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(h, mode) }, nil
}

// seeParts: a console shows dropInput half a line anyway.
func seeParts(*os.File) {}

// inputWaits reports whether something was typed or pasted that nobody has read.
func inputWaits(f *os.File) bool {
	n := uint32(0)
	_ = windows.GetNumberOfConsoleInputEvents(windows.Handle(f.Fd()), &n)
	return n > 0
}

// dropInput throws away what is still waiting on the console f (best effort).
func dropInput(f *os.File) { _ = windows.FlushConsoleInputBuffer(windows.Handle(f.Fd())) }

// readHidden is getpass.getpass(prompt) on Windows: the console's echo off for one line.
func readHidden(w io.Writer, prompt string) (string, error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return "", err
	}
	if err := windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
		return "", err
	}
	defer windows.SetConsoleMode(h, mode)
	fmt.Fprint(w, prompt)
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, inviteReadMax)).ReadString('\n')
	fmt.Fprintln(w)
	if err != nil && err != io.EOF {
		return "", err
	}
	if err == io.EOF && line == "" {
		return "", io.EOF
	}
	return strings.TrimRight(line, "\r\n"), nil
}
