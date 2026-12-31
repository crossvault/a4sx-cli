//go:build !windows

package attachcmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

func isLinux() bool { return runtime.GOOS == "linux" }

var isWindows = func() bool { return false }

func shortName(string) string { return "" }

func hideConsoleWindow(*exec.Cmd) {}

// machineFacts is platform.node(), platform.system() and platform.release() (uname).
func machineFacts() (string, string, string) {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return "", "", ""
	}
	return unix.ByteSliceToString(u.Nodename[:]), unix.ByteSliceToString(u.Sysname[:]), unix.ByteSliceToString(u.Release[:])
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	return err == nil
}

// hideInput switches echo off on the terminal f without throwing away what was typed ahead; show switches it back on.
func hideInput(f *os.File) (show func(), err error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return nil, err
	}
	nw := *old
	nw.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &nw); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, ioctlSetTermios, old) }, nil
}

// seeParts lets inputWaits notice half a line as well; hideInput's show takes it back.
func seeParts(f *os.File) {
	fd := int(f.Fd())
	if tio, err := unix.IoctlGetTermios(fd, ioctlGetTermios); err == nil {
		tio.Lflag &^= unix.ICANON
		tio.Cc[unix.VMIN], tio.Cc[unix.VTIME] = 1, 0
		_ = unix.IoctlSetTermios(fd, ioctlSetTermios, tio)
	}
}

// inputWaits reports whether something was typed or pasted that nobody has read.
func inputWaits(f *os.File) bool {
	n, _ := unix.Poll([]unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}, 0)
	return n > 0
}

// dropInput throws away what is still waiting on the terminal f (best effort).
func dropInput(f *os.File) { flushInput(int(f.Fd())) }

// readHidden is getpass.getpass(prompt): the prompt on the terminal, echo off, one line.
func readHidden(w io.Writer, prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", err
	}
	nw := *old
	nw.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &nw); err != nil {
		return "", err
	}
	defer unix.IoctlSetTermios(fd, ioctlSetTermios, old)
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
