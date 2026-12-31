//go:build !windows && !darwin

package status

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

func hideConsole(*exec.Cmd) {}

func isElevated() bool { return os.Geteuid() == 0 }

// procStart on macOS/Linux: the spike only checks that the pid is alive ("alive"); the recorded start-time format
// there is not matched yet (UNVERIFIED on macOS — M3 proper takes liveness from the proxy's /v1/status).
func procStart(pid int) string {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return ""
	}
	return "alive"
}

// procCmdline reads /proc/<pid>/cmdline on Linux (returns "" on macOS without spawning external commands).
func procCmdline(pid int) string {
	if pid <= 0 || runtime.GOOS != "linux" {
		return ""
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 4096 {
		b = b[:4096]
	}
	return string(bytes.ReplaceAll(b, []byte{0}, []byte{' '}))
}

func windowsExplorerPath() (string, error) {
	return "", errors.New("windows explorer not supported on this OS")
}

func windowsRundll32Path() (string, error) {
	return "", errors.New("windows rundll32 not supported on this OS")
}
