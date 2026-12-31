//go:build windows

package pf

import (
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The ownership helpers on Windows (see owner_unix.go). Who "we" are is a SID there and ownership is an ACL, so
// every helper here IGNORES its uid arguments and decides from the connection, the open handle or the path alone
// (winsec_windows.go). Anything that can't be read is "not ours" (fail closed).

// PeerIsUs: the process at the other end of c runs as our user SID (pf_peer_cred's _pf_win_proc_sid). peerUid and
// me are ignored.
func PeerIsUs(c *net.UnixConn, _, _ int) bool {
	if c == nil {
		return false
	}
	me, err := UserSID()
	if err != nil {
		return false
	}
	_, sid, err := PeerSID(c)
	return err == nil && sid != "" && sid == me
}

// OwnedPrivateFile: the object open as f is owned by us (or SYSTEM/Administrators) and its DACL grants nobody else
// the access in mask (pf_owned_private on the very handle: 0o077 any access, 0 or 0o022 write access). fi and me
// are ignored: the decision is the handle's ACL.
func OwnedPrivateFile(f *os.File, _ os.FileInfo, _ int, mask os.FileMode) bool {
	if f == nil {
		return false
	}
	return OwnedPrivateHandle(windows.Handle(f.Fd()), int(mask))
}

// IsPrivateOwnedAt: the folder at path is ours and private (pf_owned_private with mask 0o077). fi only has to say
// it is a folder.
func IsPrivateOwnedAt(path string, fi os.FileInfo) bool {
	return fi != nil && fi.IsDir() && path != "" && OwnedPrivatePath(path, 0o077)
}

// FileOwnedBy is false on Windows: a FileInfo alone carries no owner there (FileUid is -1 for every file), so
// nothing can be shown to be ours from it (fail closed). Its callers are the Codex, ACP and Grok socket checks,
// which are not ported to Windows.
func FileOwnedBy(_ os.FileInfo, _ int, _ os.FileMode) bool { return false }

// FileOwnedByOrRoot is false on Windows, for FileOwnedBy's reason.
func FileOwnedByOrRoot(_ os.FileInfo, _ int) bool { return false }

// ioReparseTagAFUnix is Microsoft's IO_REPARSE_TAG_AF_UNIX, the NTFS reparse tag Windows puts on AF_UNIX sockets.
const ioReparseTagAFUnix uint32 = 0x80000023

type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

// IsOwnedPrivateUnixSocket reports whether path is a real AF_UNIX socket (not a symlink, junction, directory,
// regular file, or other reparse point) owned by the current user (or SYSTEM/Administrators) with a private DACL.
// Opens the reparse point itself (FILE_FLAG_OPEN_REPARSE_POINT) and inspects both its reparse tag and its ACL on
// that single handle; fails closed on any error.
func IsOwnedPrivateUnixSocket(path string) bool {
	if path == "" {
		return false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		p,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var tag fileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(
		h,
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&tag)),
		uint32(unsafe.Sizeof(tag)),
	); err != nil {
		return false
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		tag.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 ||
		tag.ReparseTag != ioReparseTagAFUnix {
		return false
	}
	return OwnedPrivateHandle(h, 0o077)
}

// OwnedPrivateDir: the directory at path is ours and its ACL grants nobody else the access in `mask`.
func OwnedPrivateDir(path string, _ os.FileInfo, mask os.FileMode) bool {
	return OwnedPrivatePath(path, int(mask))
}
