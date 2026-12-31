//go:build windows

package pf

// The Windows identity and ACL checks of cli/ipc_proxy.py, ported (pf_uid, _pf_win_proc_sid, pf_owned_private,
// pf_mkdir_private, pf_create_private, pf_make_private, pf_win_pipe_server, pf_peer_cred's SID half). On Windows
// "we" are a SID, never a uid: these helpers take and give SID strings ("S-1-5-21-…").
//
// Not ported yet: _pf_win_admin_member (#2110, A5: an enabled user account in the local Administrators group counts
// as trusted in an ACE). Here no such account is trusted, so a folder whose ACL names one is refused (fail closed).

import (
	"errors"
	"net"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	userSIDOnce sync.Once
	userSID     string
	userSIDErr  error
)

// UserSID is pf_uid on Windows: the SID string of the user this process runs as (cached per process).
func UserSID() (string, error) {
	userSIDOnce.Do(func() {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			userSIDErr = err
			return
		}
		userSID = u.User.Sid.String()
		if userSID == "" {
			userSIDErr = ErrAccessUnverified
		}
	})
	return userSID, userSIDErr
}

// ProcSID is _pf_win_proc_sid: the user SID process `pid` runs as; an error when it is gone or not ours to query.
func ProcSID(pid int) (string, error) {
	if pid <= 0 {
		return "", windows.ERROR_NOT_FOUND
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// PeerSID is pf_peer_cred on Windows: (pid, user SID) of the process at the other end of an AF_UNIX connection.
func PeerSID(c *net.UnixConn) (int, string, error) {
	pid, err := peerPid(c)
	if err != nil {
		return 0, "", err
	}
	sid, err := ProcSID(pid)
	if err != nil {
		return pid, "", err
	}
	return pid, sid, nil
}

// PipeServer is pf_win_pipe_server: (pid, user SID) of the process serving the named pipe opened as handle h.
func PipeServer(h windows.Handle) (int, string, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return 0, "", err
	}
	sid, err := ProcSID(int(pid))
	if err != nil {
		return int(pid), "", err
	}
	return int(pid), sid, nil
}

// ReadACL is _pf_win_read_acl: the owner SID and the DACL of `path` (nullDACL true for a NULL DACL). The path is
// read without following a final link only as far as GetNamedSecurityInfo does; callers that care open the object
// themselves first.
func ReadACL(path string) (owner string, aces []ACE, nullDACL bool, err error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, false, err
	}
	return parseSD(sd)
}

// ReadACLHandle is ReadACL for an object already open as h (GetSecurityInfo): the very object that was opened, so
// nothing can be swapped in between the open and the check (fstat's guarantee on POSIX).
func ReadACLHandle(h windows.Handle) (owner string, aces []ACE, nullDACL bool, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, false, err
	}
	return parseSD(sd)
}

func parseSD(sd *windows.SECURITY_DESCRIPTOR) (owner string, aces []ACE, nullDACL bool, err error) {
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "", nil, false, ErrAccessUnverified
	}
	owner = o.String()
	dacl, _, derr := sd.DACL()
	if errors.Is(derr, windows.ERROR_OBJECT_NOT_FOUND) || (derr == nil && dacl == nil) {
		return owner, nil, true, nil // no DACL present, or a NULL one: everyone gets everything
	}
	if derr != nil {
		return "", nil, false, derr
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "", nil, false, err
		}
		a := ACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		if a.Type == 0 || a.Type == 1 {
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		aces = append(aces, a)
	}
	return owner, aces, false, nil
}

// OwnedPrivatePath is pf_owned_private on Windows: `path` is owned by us (or SYSTEM/Administrators) and no ACE
// grants anyone else the access in mask (0o077: any access; 0 or 0o022: write access). Any error is false.
func OwnedPrivatePath(path string, mask int) bool {
	me, err := UserSID()
	if err != nil {
		return false
	}
	owner, aces, null, err := ReadACL(path)
	if err != nil {
		return false
	}
	return ACLPrivate(me, owner, aces, null, mask&0o044 == 0, nil)
}

// OwnedPrivateHandle is OwnedPrivatePath for an object already open as h (ReadACLHandle).
func OwnedPrivateHandle(h windows.Handle, mask int) bool {
	me, err := UserSID()
	if err != nil {
		return false
	}
	owner, aces, null, err := ReadACLHandle(h)
	if err != nil {
		return false
	}
	return ACLPrivate(me, owner, aces, null, mask&0o044 == 0, nil)
}

// withPrivateSA calls fn with SECURITY_ATTRIBUTES holding the private DACL (PrivateSDDL) for us and SYSTEM.
func withPrivateSA(isDir bool, fn func(*windows.SecurityAttributes) error) error {
	me, err := UserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(PrivateSDDL(me, isDir))
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return fn(sa)
}

// MkdirPrivate is pf_mkdir_private: CreateDirectory with the private DACL in its security descriptor, so the folder
// is private from the moment it exists. An existing one is os.ErrExist: the caller checks it (OwnedPrivatePath).
func MkdirPrivate(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = withPrivateSA(true, func(sa *windows.SecurityAttributes) error { return windows.CreateDirectory(p, sa) })
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: path, Err: os.ErrExist}
	}
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// MkdirAllPrivate is pf_makedirs_private: each missing folder of `path` made by MkdirPrivate; existing ones are
// left as they are (the caller checks `path`).
func MkdirAllPrivate(path string) error {
	var missing []string
	for p := path; ; {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			break
		}
		missing = append(missing, p)
		parent := parentDir(p)
		if parent == p {
			break
		}
		p = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := MkdirPrivate(missing[i]); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func parentDir(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			if i == 0 || p[i-1] == ':' {
				return p[:i+1]
			}
			return p[:i]
		}
	}
	return p
}

// CreatePrivate is pf_create_private (used by tests and kept for the Go CLI): `path` created exclusively for writing (os.ErrExist when it exists), with the
// private DACL in its security descriptor, never through a reparse point; no byte of it exists under a wider ACL.
func CreatePrivate(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	err = withPrivateSA(false, func(sa *windows.SecurityAttributes) error {
		var e error
		h, e = windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		return e
	})
	if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
