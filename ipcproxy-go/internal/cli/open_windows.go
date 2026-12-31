//go:build windows

package cli

import (
	"errors"
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"golang.org/x/sys/windows"
)

// sharingViolation: another process holds the file through a handle that shares nothing (a lock file in the instant
// between its private create and that handle's close).
func sharingViolation(err error) bool { return errors.Is(err, windows.ERROR_SHARING_VIOLATION) }

// openNonblock opens path read-only (Windows has no FIFOs in the file system; a folder opens and fails the regular
// file check).
func openNonblock(path string) (*os.File, error) {
	return os.Open(path)
}

func decodeReplace(b []byte) string { return pyjson.DecodeReplace(b) }

// policyOpenFlags opens a policy file read-only (Windows reparse points and directories are refused by pf.OpenNoFollow).
const policyOpenFlags = os.O_RDONLY

// openNoFollow opens path read-only, refusing a link or other reparse point (amdx's _mesh_read_small: O_NOFOLLOW,
// which Python's Windows build doesn't have; the Lstat check is the caller's PrivateFileOK).
func openNoFollow(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDONLY, 0)
}

// ownedPrivate is pf_owned_private on Windows: owned by us (or SYSTEM/Administrators) and no ACE grants anyone else
// the access in mask.
func ownedPrivate(path string, _ os.FileInfo, mask os.FileMode) bool {
	return pf.OwnedPrivatePath(path, int(mask))
}

// createPrivate makes a new file with the private DACL (you and SYSTEM) at create time; os.ErrExist when it is there.
func createPrivate(path string) (*os.File, error) {
	f, err := pf.CreatePrivate(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) && errors.Is(pe.Err, os.ErrExist) {
			return nil, os.ErrExist
		}
	}
	return f, err
}

// openLockFile opens an existing lock file read-write, refusing a link or reparse point.
func openLockFile(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDWR, 0)
}

// dirOursPrivate: a folder that is ours and private (the private DACL); one that isn't is refused, never repaired.
func dirOursPrivate(path string, _ os.FileInfo) bool {
	return pf.OwnedPrivatePath(path, 0o077)
}

// isReparseDir reports whether path is a Windows reparse point (symlink or junction).
func isReparseDir(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	a, err := windows.GetFileAttributes(p)
	return err != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
