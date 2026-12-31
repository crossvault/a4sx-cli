//go:build linux

// Package pf is the cross-OS platform layer (ipc_proxy.py's PLATFORM block): peer credentials, process start
// times and parents, flock, and process hardening calls across Linux, macOS (M2), and Windows (M2).
package pf

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"golang.org/x/sys/unix"
)

// SockPathMax is the longest unix socket path (sun_path is 108 bytes with its NUL).
const SockPathMax = 107

// PeerCred is (pid, uid) of the process at the other end of a unix socket (fixed at connect/listen time).
func PeerCred(c *net.UnixConn) (int, int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if serr != nil {
		return 0, 0, serr
	}
	return int(cred.Pid), int(cred.Uid), nil
}

func procStat(pid int) ([]string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 > len(s) {
		return nil, errors.New("bad /proc stat")
	}
	return strings.Split(s[i+2:], " "), nil
}

// ProcStart is what Claude Code records as a process's start (procStart): /proc stat field 22. Of a running process: one
// that ended but that nobody has reaped yet (a zombie: a container without an init keeps it) is gone, as an exited one
// is on Windows. macOS: the kernel still names its start until its parent, or launchd, reaps it.
func ProcStart(pid int) (string, error) {
	f, err := procStat(pid)
	if err != nil {
		return "", err
	}
	if len(f) < 20 {
		return "", errors.New("short /proc stat")
	}
	if f[0] == "Z" || f[0] == "X" || f[0] == "x" {
		return "", syscall.ESRCH
	}
	return f[19], nil
}

// PPid is the parent pid of `pid`.
func PPid(pid int) (int, error) {
	f, err := procStat(pid)
	if err != nil {
		return 0, err
	}
	if len(f) < 2 {
		return 0, errors.New("short /proc stat")
	}
	return strconv.Atoi(f[1])
}

// ProcArgv is the argv of `pid` (empty arguments left out, as the Python proxy does).
func ProcArgv(pid int) ([]string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range strings.Split(string(b), "\x00") {
		if a != "" {
			out = append(out, pyjson.DecodeReplace([]byte(a)))
		}
	}
	return out, nil
}

// ExePath is realpath(/proc/<pid>/exe).
func ExePath(pid int) (string, error) {
	return filepath.EvalSymlinks("/proc/" + strconv.Itoa(pid) + "/exe")
}

// SetNonDumpable is PR_SET_DUMPABLE=0: same-uid processes can't read this one's memory through /proc or ptrace.
func SetNonDumpable() bool {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) == nil
}

// DieWithParent is PR_SET_PDEATHSIG(SIGTERM), then exit at once if the parent is not `want` any more (it died
// before prctl took effect).
func DieWithParent(want string) {
	_ = unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0)
	if want != "" && strconv.Itoa(os.Getppid()) != want {
		os.Exit(1)
	}
}

// SetPdeathsig configures cmd to receive SIGTERM when its parent thread exits on Linux.
func SetPdeathsig(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

// CheckUnixStreamFd verifies that fd is an open AF_UNIX SOCK_STREAM socket; returns "" if valid or the error reason.
func CheckUnixStreamFd(fd int) string {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return HostControlFdNotOpenText
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return HostControlFdNotSocketText
	}
	dom, err1 := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
	typ, err2 := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err1 != nil {
		return "--host-control-fd: " + StrError(err1)
	}
	if err2 != nil {
		return "--host-control-fd: " + StrError(err2)
	}
	if dom != syscall.AF_UNIX || typ != syscall.SOCK_STREAM {
		return HostControlFdNotUnixText
	}
	return ""
}

// SocketpairUnix creates a connected AF_UNIX SOCK_STREAM socket pair with CLOEXEC set.
func SocketpairUnix() ([2]int, error) {
	return syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
}

// FdPath is mesh_read_key_fd's `os.readlink(f"/proc/self/fd/{fd}")`: the path the fd was opened at, or the error
// when it can't be read (mesh_read_key_fd then refuses the key: "cannot read the mesh key fd (...)").
func FdPath(fd int) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
}
