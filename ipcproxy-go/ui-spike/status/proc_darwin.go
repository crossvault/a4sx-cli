//go:build darwin

package status

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	macProcInfoCallPidInfo    = 2    // <sys/proc_info.h> PROC_INFO_CALL_PIDINFO
	macProcPidPathInfo        = 11   // PROC_PIDPATHINFO
	macProcPidPathInfoMaxSize = 4096 // PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN)
	macProcStatZombie         = 5    // <sys/proc.h> SZOMB
)

func hideConsole(*exec.Cmd) {}

func isElevated() bool { return os.Geteuid() == 0 }

func macKinfoProc(pid int) (*unix.KinfoProc, error) {
	if pid <= 0 {
		return nil, syscall.ESRCH
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, syscall.ESRCH
		}
		return nil, err
	}
	if kp == nil || int(kp.Proc.P_pid) != pid || kp.Proc.P_stat == macProcStatZombie {
		return nil, syscall.ESRCH
	}
	return kp, nil
}

// procStart returns the process creation time in the exact `ps -o lstart=` (LC_ALL=C, TZ=UTC) format
// recorded by Claude Code and a4sx on macOS, read directly via kern.proc.pid sysctl without spawning /bin/ps.
func procStart(pid int) string {
	kp, err := macKinfoProc(pid)
	if err != nil {
		return ""
	}
	return formatMacLstart(kp.Proc.P_starttime.Sec)
}

// macProcPPid returns the parent PID of pid from kern.proc.pid, or 0 if unavailable.
func macProcPPid(pid int) int {
	kp, err := macKinfoProc(pid)
	if err != nil {
		return 0
	}
	return int(kp.Eproc.Ppid)
}

// macProcPidPath returns the kernel-verified executable path of pid via PROC_PIDPATHINFO.
func macProcPidPath(pid int) string {
	if pid <= 0 {
		return ""
	}
	buf := make([]byte, macProcPidPathInfoMaxSize)
	_, _, errno := unix.Syscall6(
		unix.SYS_PROC_INFO,
		macProcInfoCallPidInfo,
		uintptr(pid),
		macProcPidPathInfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if errno != 0 {
		return ""
	}
	n := bytes.IndexByte(buf, 0)
	if n < 0 {
		n = len(buf)
	}
	if n == 0 {
		return ""
	}
	exe := string(buf[:n])
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved
	}
	return exe
}

// procCmdline returns a best-effort non-secret command line or executable path for pid on macOS,
// reading kern.procargs2 via sysctl and falling back to PROC_PIDPATHINFO (capped at 4096 bytes).
func procCmdline(pid int) string {
	if pid <= 0 {
		return ""
	}
	const maxCmdlineBytes = 4096
	var out string
	if raw, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		if exe, argv, err := parseMacProcArgs2(raw); err == nil {
			var parts []string
			for _, a := range argv {
				if a != "" {
					parts = append(parts, a)
				}
			}
			if len(parts) > 0 {
				out = strings.Join(parts, " ")
			} else {
				out = exe
			}
		}
	}
	if out == "" {
		out = macProcPidPath(pid)
	}
	if len(out) > maxCmdlineBytes {
		out = out[:maxCmdlineBytes]
	}
	return out
}

func windowsExplorerPath() (string, error) {
	return "", errors.New("windows explorer not supported on this OS")
}

func windowsRundll32Path() (string, error) {
	return "", errors.New("windows rundll32 not supported on this OS")
}
