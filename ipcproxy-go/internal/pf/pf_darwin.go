//go:build darwin

package pf

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"golang.org/x/sys/unix"
)

// SockPathMax is the longest unix socket path on macOS (sun_path is 104 bytes with its NUL).
const SockPathMax = 103

const (
	macPTDenyAttach           = 31   // <sys/ptrace.h> PT_DENY_ATTACH
	macProcInfoCallPidInfo    = 2    // <sys/proc_info.h> PROC_INFO_CALL_PIDINFO
	macProcPidPathInfo        = 11   // PROC_PIDPATHINFO
	macProcPidPathInfoMaxSize = 4096 // PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN)
)

// PeerCred returns (pid, uid) of the process at the other end of a macOS unix domain socket.
// Matches cli/ipc_proxy.py _pf_mac_peer_cred: LOCAL_PEERPID + LOCAL_PEERCRED.
func PeerCred(c *net.UnixConn) (int, int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var pid int
	var cred *unix.Xucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		pid, serr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if serr != nil {
			return
		}
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if serr != nil {
		return 0, 0, serr
	}
	return pid, int(cred.Uid), nil
}

func kinfoProc(pid int) (*unix.KinfoProc, error) {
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
	if kp == nil || int(kp.Proc.P_pid) != pid {
		return nil, syscall.ESRCH
	}
	return kp, nil
}

// ProcStart returns the process start string in the exact `ps -o lstart=` (LC_ALL=C, TZ=UTC) format
// Claude Code records on macOS, read directly from kern.proc.pid without spawning /bin/ps.
func ProcStart(pid int) (string, error) {
	kp, err := kinfoProc(pid)
	if err != nil {
		return "", err
	}
	return FormatMacLstart(kp.Proc.P_starttime.Sec), nil
}

// PPid returns the parent pid of `pid` from kern.proc.pid.
func PPid(pid int) (int, error) {
	kp, err := kinfoProc(pid)
	if err != nil {
		return 0, err
	}
	return int(kp.Eproc.Ppid), nil
}

// ProcArgv returns the argv of `pid` from kern.procargs2 (empty args omitted, matching ipc_proxy.py).
func ProcArgv(pid int) ([]string, error) {
	if pid <= 0 {
		return nil, syscall.ESRCH
	}
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	_, argv, err := ParseMacProcArgs2(raw)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(argv))
	for _, a := range argv {
		if a != "" {
			out = append(out, pyjson.DecodeReplace([]byte(a)))
		}
	}
	return out, nil
}

// ExePath is the executable path of `pid` the way libproc's proc_pidpath gets it (cli/ipc_proxy.py pf_mac_exe):
// the proc_info syscall, PROC_PIDPATHINFO, which the kernel answers from the process's executable vnode, as
// /proc/<pid>/exe does on Linux. Never the exec path in KERN_PROCARGS2: that lives in the process's own memory,
// so the process can overwrite it.
func ExePath(pid int) (string, error) {
	if pid <= 0 {
		return "", syscall.ESRCH
	}
	buf := make([]byte, macProcPidPathInfoMaxSize)
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, macProcInfoCallPidInfo, uintptr(pid), macProcPidPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", errno
	}
	n := bytes.IndexByte(buf, 0)
	if n < 0 {
		n = len(buf)
	}
	if n == 0 {
		return "", syscall.ESRCH
	}
	exe := string(buf[:n])
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		return r, nil
	}
	return exe, nil
}

// SetNonDumpable is pf_mac_harden_process, the macOS stand-in for PR_SET_DUMPABLE=0: no core dump (the soft
// RLIMIT_CORE 0; the hard limit stays) and no debugger can attach (ptrace PT_DENY_ATTACH). True when both were set.
func SetNonDumpable() bool {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return false
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: lim.Max}); err != nil {
		return false
	}
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, macPTDenyAttach, 0, 0, 0, 0, 0)
	return errno == 0
}

// DieWithParent watches the parent pid via kqueue EVFILT_PROC NOTE_EXIT (zero polling) and exits when it dies.
func DieWithParent(want string) {
	if want == "" {
		return
	}
	wantPid, err := strconv.Atoi(want)
	if err != nil || wantPid <= 1 {
		return
	}
	if os.Getppid() != wantPid {
		os.Exit(1)
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return
	}
	ev := []unix.Kevent_t{{
		Ident:  uint64(wantPid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	if _, err := unix.Kevent(kq, ev, nil, nil); err != nil {
		_ = unix.Close(kq)
		if os.Getppid() != wantPid {
			os.Exit(1)
		}
		return
	}
	if os.Getppid() != wantPid {
		_ = unix.Close(kq)
		os.Exit(1)
	}
	go func() {
		defer unix.Close(kq)
		out := make([]unix.Kevent_t, 1)
		for {
			n, err := unix.Kevent(kq, nil, out, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n > 0 {
				os.Exit(1)
			}
		}
	}()
}

// SetPdeathsig is a no-op on macOS (children watch their parent via DieWithParent / kqueue NOTE_EXIT).
func SetPdeathsig(_ *exec.Cmd) {}

// CheckUnixStreamFd verifies that fd is an open AF_UNIX SOCK_STREAM socket on macOS (which lacks SO_DOMAIN).
func CheckUnixStreamFd(fd int) string {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return HostControlFdNotOpenText
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return HostControlFdNotSocketText
	}
	sa, err1 := unix.Getsockname(fd)
	typ, err2 := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err1 != nil {
		return "--host-control-fd: " + StrError(err1)
	}
	if err2 != nil {
		return "--host-control-fd: " + StrError(err2)
	}
	if _, ok := sa.(*unix.SockaddrUnix); !ok || typ != unix.SOCK_STREAM {
		return HostControlFdNotUnixText
	}
	return ""
}

// SocketpairUnix creates a connected AF_UNIX SOCK_STREAM socket pair and marks both ends CLOEXEC.
func SocketpairUnix() ([2]int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return [2]int{}, err
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	return fds, nil
}

// FdPath is mesh_read_key_fd's path of the key fd; "" in this build. Its one user, tier (a)'s settings check, never
// runs on macOS: mesh_conf_from_args refuses any tier but reduced there first.
func FdPath(fd int) (string, error) { return "", nil }
