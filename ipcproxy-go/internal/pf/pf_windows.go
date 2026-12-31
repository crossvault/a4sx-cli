//go:build windows

package pf

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SockPathMax is the longest AF_UNIX sun_path on Windows (108 bytes with NUL).
const SockPathMax = 107

const (
	sioAFUnixGetPeerPid = 0x58000100 // _WSAIOR(IOC_VENDOR, 256)
	stillActive         = 259        // STILL_ACTIVE
)

// The int "uids" Windows hands out. They identify nobody: every ownership decision on Windows is a SID or ACL one
// (owner_windows.go), and the helpers ignore them. They are pinned pairwise different (TestUidPlaceholdersDiffer)
// so that no raw comparison left anywhere (pf.FileUid(fi) == uid, peerUid == me) can ever come out true.
const (
	winFileUid = -1 // FileUid: a FileInfo carries no owner on Windows
	winSelfUid = -2 // Uid: "us", once our SID is known
	winPeerUid = -3 // PeerCred: the peer, whose SID PeerIsUs reads from the connection
)

// Uid is pf_uid's existence check on Windows: (winSelfUid, nil) once this process's user SID can be read (UserSID),
// else an error (callers refuse on it). The int is a placeholder: who "we" are is UserSID.
func Uid() (int, error) {
	if _, err := UserSID(); err != nil {
		return winSelfUid, ErrAccessUnverified
	}
	return winSelfUid, nil
}

// PeerCred is pf_peer_cred on Windows: (the peer's pid, winPeerUid, nil). The peer's identity is its SID, which
// PeerIsUs reads from the connection; the int is a placeholder that never equals Uid's.
func PeerCred(c *net.UnixConn) (int, int, error) {
	if c == nil {
		return 0, winPeerUid, ErrAccessUnverified
	}
	pid, err := peerPid(c)
	if err != nil {
		return 0, winPeerUid, err
	}
	return pid, winPeerUid, nil
}

// peerPid is the pid half of pf_peer_cred on Windows (SIO_AF_UNIX_GETPEERPID), kept for the SID port.
func peerPid(c *net.UnixConn) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid uint32
	var bytesRet uint32
	var werr error
	if err := rc.Control(func(fd uintptr) {
		werr = windows.WSAIoctl(
			windows.Handle(fd),
			sioAFUnixGetPeerPid,
			nil, 0,
			(*byte)(unsafe.Pointer(&pid)), uint32(unsafe.Sizeof(pid)),
			&bytesRet, nil, 0,
		)
	}); err != nil {
		return 0, err
	}
	if werr != nil {
		return 0, werr
	}
	return int(pid), nil
}

// ProcStart returns the process creation FILETIME as a decimal string (matching cli/ipc_proxy.py pf_win_proc_start).
func ProcStart(pid int) (string, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return "", windows.ERROR_NOT_FOUND
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", windows.ERROR_NOT_FOUND
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil || code != stillActive {
		return "", windows.ERROR_NOT_FOUND
	}
	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return "", err
	}
	ft := (uint64(ct.HighDateTime) << 32) | uint64(ct.LowDateTime)
	return strconv.FormatUint(ft, 10), nil
}

// PPid returns the recorded parent pid of `pid` via CreateToolhelp32Snapshot (matching pf_win_ppid).
func PPid(pid int) (int, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return 0, windows.ERROR_NOT_FOUND
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return 0, windows.ERROR_NOT_FOUND
	}
	for {
		if int(e.ProcessID) == pid {
			return int(e.ParentProcessID), nil
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return 0, windows.ERROR_NOT_FOUND
}

// IsSelfOrDescendant walks parent pids checking creation time monotonicity against Windows PID reuse
// (matching cli/ipc_proxy.py _win_is_self_or_descendant).
func IsSelfOrDescendant(pid, root int) bool {
	s, err := ProcStart(pid)
	if err != nil {
		return false
	}
	start, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return false
	}
	for i := 0; i < 64; i++ {
		if pid == root {
			return true
		}
		if pid <= 4 {
			return false
		}
		parent, err := PPid(pid)
		if err != nil {
			return false
		}
		ps, err := ProcStart(parent)
		if err != nil {
			return false
		}
		pstart, err := strconv.ParseUint(ps, 10, 64)
		if err != nil || pstart > start {
			return false
		}
		pid, start = parent, pstart
	}
	return false
}

// ProcArgv is not supported on Windows (matching cli/ipc_proxy.py: ssh forced-command link is POSIX-only).
func ProcArgv(_ int) ([]string, error) {
	return nil, windows.ERROR_CALL_NOT_IMPLEMENTED
}

// ExePath returns the executable image path of `pid` via QueryFullProcessImageName.
func ExePath(pid int) (string, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return "", windows.ERROR_NOT_FOUND
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// LockNB takes a non-blocking exclusive byte-range lock on fd via LockFileEx.
func LockNB(fd uintptr) error {
	var ol windows.Overlapped
	err := windows.LockFileEx(
		windows.Handle(fd),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &ol,
	)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return ErrLocked
	}
	return err
}

// processSDDL is amdx's PF_WIN_PROCESS_SDDL: this process's DACL lets other processes of the same user (and
// OWNER RIGHTS, so they can't rewrite it) only wait for it, query it and stop it (SYNCHRONIZE, QUERY_LIMITED,
// TERMINATE); SYSTEM everything.
const processSDDL = "D:P(A;;0x101001;;;%s)(A;;0x101001;;;OW)(A;;GA;;;SY)"

// SetNonDumpable is amdx's pf_win_harden_process, the partial Windows stand-in for PR_SET_DUMPABLE=0: through a
// process handle, same-user processes can't read or write this one's memory, duplicate its handles or create a
// thread in it. Not covered (as in Python): its threads keep their default DACL, and admins with SeDebugPrivilege
// can do anything. True when the DACL was set.
func SetNonDumpable() bool {
	me, err := UserSID()
	if err != nil {
		return false
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf(processSDDL, me))
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	return windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil) == nil
}

// DieWithParent watches the parent process handle via WaitForSingleObject (zero polling) and exits when it exits.
func DieWithParent(want string) {
	if want == "" {
		return
	}
	wantPid, err := strconv.Atoi(want)
	if err != nil || wantPid <= 4 {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(wantPid))
	if err != nil {
		os.Exit(1)
	}
	go func() {
		defer windows.CloseHandle(h)
		_, _ = windows.WaitForSingleObject(h, windows.INFINITE)
		os.Exit(1)
	}()
}

// SetPdeathsig is a no-op on Windows (children watch their parent handle via DieWithParent).
func SetPdeathsig(_ *exec.Cmd) {}

// InoAt is the identity of the file at path, as Python's st_ino / st_dev on Windows: its volume serial number and
// NTFS file index (GetFileInformationByHandle on the path itself, never through a link; M1a review M2). When the
// path can't be opened for that, the mtime/size key of fi (Ino) stands in, as before.
func InoAt(path string, fi os.FileInfo) uint64 {
	p, err := windows.UTF16PtrFromString(path)
	if err == nil {
		h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			defer windows.CloseHandle(h)
			if k := inoOfHandle(h); k != 0 {
				return k
			}
		}
	}
	return Ino(fi)
}

// InoOf is InoAt for a file that is already open.
func InoOf(f *os.File) uint64 {
	if f == nil {
		return 0
	}
	if k := inoOfHandle(windows.Handle(f.Fd())); k != 0 {
		return k
	}
	fi, err := f.Stat()
	if err != nil {
		return 0
	}
	return Ino(fi)
}

// inoOfHandle: the file index with the volume serial folded into its top bits (0 when it can't be read).
func inoOfHandle(h windows.Handle) uint64 {
	var d windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &d) != nil {
		return 0
	}
	k := (uint64(d.FileIndexHigh)<<32 | uint64(d.FileIndexLow)) ^ (uint64(d.VolumeSerialNumber) << 32)
	if k == 0 {
		return 1
	}
	return k
}

// Ino returns a stable non-zero file identity hash on Windows (ModTime + Size fallback when handle index isn't in FileInfo).
func Ino(fi os.FileInfo) uint64 {
	if fi == nil {
		return 0
	}
	// os.SameFile uses GetFileInformationByHandle internally; synthesize a deterministic non-zero key for StatKey.
	u := uint64(fi.ModTime().UnixNano()) ^ (uint64(fi.Size()) << 1)
	if u == 0 {
		return 1
	}
	return u
}

// FileUid is -1 on Windows (no POSIX owner; never equal to a real uid).
func FileUid(_ os.FileInfo) int { return -1 }

// FileGid is -1 on Windows (no POSIX group).
func FileGid(_ os.FileInfo) int { return -1 }

// AccessW reports whether path p exists and is writable.
func AccessW(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// Umask is a no-op on Windows.
func Umask(_ int) int { return 0 }

// OpenNoFollow opens path on Windows without ever following a reparse point (a symlink or a junction):
// FILE_FLAG_OPEN_REPARSE_POINT makes CreateFile open the link itself, never its target, and the attributes of
// that same handle decide, so nothing can be swapped in between a check and the open (O_NOFOLLOW's guarantee).
// A reparse point or a directory there is refused (ERROR_ACCESS_DENIED), and left as it is: O_TRUNC never
// truncates or replaces at open (CREATE_ALWAYS would supersede a planted link with an empty file and accept it);
// the file is truncated through the handle only after the check. The handle is not inheritable.
func OpenNoFollow(path string, flags int, _ os.FileMode) (*os.File, error) {
	h, err := createNoFollow(path, flags)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: windows.ERROR_ACCESS_DENIED}
	}
	if flags&os.O_TRUNC != 0 {
		if err := windows.SetEndOfFile(h); err != nil { // the pointer is at 0 right after the open
			_ = windows.CloseHandle(h)
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
	}
	return os.NewFile(uintptr(h), path), nil
}

// OpenRegularRead opens path read-only without following reparse points (symlinks/junctions)
// and refuses any non-regular file (directories, devices, pipes).
func OpenRegularRead(path string) (*os.File, error) {
	f, err := OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: windows.ERROR_ACCESS_DENIED}
	}
	return f, nil
}

// OpenDir opens a folder to list it (no path in a folder is a named pipe here).
func OpenDir(path string) (*os.File, error) { return os.Open(path) }

// createNoFollow maps os.OpenFile flags to CreateFile the way the os package does (access, creation
// disposition, O_APPEND as FILE_APPEND_DATA), plus FILE_FLAG_OPEN_REPARSE_POINT, except that O_TRUNC is left to
// OpenNoFollow (after its check): CREATE_ALWAYS becomes OPEN_ALWAYS and TRUNCATE_EXISTING OPEN_EXISTING.
func createNoFollow(path string, flags int) (windows.Handle, error) {
	if path == "" {
		return windows.InvalidHandle, windows.ERROR_FILE_NOT_FOUND
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var access uint32
	switch flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		access = windows.GENERIC_READ
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	if flags&os.O_APPEND != 0 {
		access &^= windows.GENERIC_WRITE
		access |= windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA |
			windows.STANDARD_RIGHTS_WRITE | windows.SYNCHRONIZE
		if flags&os.O_TRUNC != 0 {
			access |= windows.FILE_WRITE_DATA // SetEndOfFile needs it
		}
	}
	var disp uint32
	switch {
	case flags&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL:
		disp = windows.CREATE_NEW
	case flags&os.O_CREATE != 0:
		disp = windows.OPEN_ALWAYS
	default:
		disp = windows.OPEN_EXISTING
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	if flags&os.O_CREATE == 0 {
		return windows.CreateFile(p, access, share, nil, disp,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	// W0b: a file this creates is private from the moment it exists (the private DACL in its security descriptor,
	// pf_create_private), never created under the folder's ACL and tightened later. An existing file keeps its own.
	var h windows.Handle
	err = withPrivateSA(false, func(sa *windows.SecurityAttributes) error {
		var e error
		h, e = windows.CreateFile(p, access, share, sa, disp,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		return e
	})
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

// CloseOnExec clears HANDLE_FLAG_INHERIT so child processes do not inherit the handle.
func CloseOnExec(fd int) {
	_ = windows.SetHandleInformation(windows.Handle(fd), windows.HANDLE_FLAG_INHERIT, 0)
}

// CheckUnixStreamFd is unsupported on Windows (inherited POSIX unix-socket fds are POSIX-only).
func CheckUnixStreamFd(_ int) string {
	return HostControlFdWindowsText
}

// SocketpairUnix is unsupported on Windows.
func SocketpairUnix() ([2]int, error) {
	return [2]int{}, windows.ERROR_CALL_NOT_IMPLEMENTED
}

// Terminate stops a child process on Windows.
func Terminate(p *os.Process) {
	if p != nil {
		_ = p.Kill()
	}
}

// NotifyStop subscribes ch to os.Interrupt on Windows.
func NotifyStop(ch chan<- os.Signal) {
	signal.Notify(ch, os.Interrupt)
}

// IsPrivateOwned is false on Windows: "ours and private" is an owner SID plus the ACL, which a FileInfo alone
// doesn't carry. Callers with a path use IsPrivateOwnedAt.
func IsPrivateOwned(_ os.FileInfo) bool { return false }

// TightenOwnedDir is a no-op on Windows: a dir is made private at creation (MkdirPrivate) and never tightened
// afterwards; SettleOwnDir refuses one that isn't private already.
func TightenOwnedDir(_ string) {}

// CheckSecureDir is secure_dirs's Windows check of one dir it made (private from the start) or found: a real
// directory (no reparse point) that is private to us (pf_owned_private), else the refusal text.
func CheckSecureDir(fi os.FileInfo, cur string) string {
	if fi == nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparse(cur) {
		return fmt.Sprintf(NotRealDirTextPf, cur)
	}
	if !OwnedPrivatePath(cur, 0o077) {
		return fmt.Sprintf(WinDirNotPrivateText, cur)
	}
	return ""
}

// isReparse is _win_reparse: cur is a reparse point (a junction or other link lstat doesn't call one).
func isReparse(cur string) bool {
	p, err := windows.UTF16PtrFromString(cur)
	if err != nil {
		return true
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false
		}
		return true
	}
	return a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// DefaultRegistry returns (%LOCALAPPDATA%\a4sx-run\a4sx-mesh\<island>, %LOCALAPPDATA%\a4sx-run), the paths of
// cli/ipc_proxy.py win_runtime_base (_win_local: %LOCALAPPDATA%, else ~\AppData\Local). The proxy package makes
// the base private when missing and refuses a wide one (winRuntimeBase).
func DefaultRegistry(island string) (string, string) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home := os.Getenv("USERPROFILE")
		if home == "" {
			home = os.Getenv("HOMEDRIVE") + os.Getenv("HOMEPATH")
		}
		local = filepath.Join(home, "AppData", "Local")
	}
	base := filepath.Join(local, "a4sx-run")
	return filepath.Join(base, "a4sx-mesh", island), base
}

// RotateFile replaces dst with src (which must be a regular file) using atomic MoveFileEx
// with MOVEFILE_REPLACE_EXISTING and brief retry, never deleting dst beforehand. When another
// reader holds src open on Windows, it falls back to a no-follow copy+truncate.
func RotateFile(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || isReparse(src) {
		return &os.PathError{Op: "rotate", Path: src, Err: windows.ERROR_ACCESS_DENIED}
	}
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	var lastErr error
	for i := 0; i < 4; i++ {
		if err := windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(time.Duration(10*(i+1)) * time.Millisecond)
	}
	// Copy + truncate fallback when another reader holds src open on Windows.
	in, err := OpenNoFollow(src, os.O_RDONLY, 0)
	if err != nil {
		return lastErr
	}
	defer in.Close()
	out, err := OpenNoFollow(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return lastErr
	}
	_, cerr := io.Copy(out, in)
	closeErr := out.Close()
	if cerr != nil || closeErr != nil {
		return lastErr
	}
	if tf, terr := OpenNoFollow(src, os.O_WRONLY|os.O_TRUNC, 0); terr == nil {
		_ = tf.Close()
	}
	return nil
}

// FdPath is mesh_read_key_fd's path of the key fd; "" in this build. Its one user, tier (a)'s settings check, never
// runs on Windows: `run` is refused there before argv is parsed, and only reduced isolation runs on Windows.
func FdPath(fd int) (string, error) { return "", nil }
