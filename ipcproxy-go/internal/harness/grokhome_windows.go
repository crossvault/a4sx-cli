//go:build windows

package harness

import (
	"os"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// GrokHomePrivate verifies on Windows that home exists, is a real directory (not a symlink, junction,
// or other reparse point via FILE_FLAG_OPEN_REPARSE_POINT), and has an owner-private DACL checked
// directly on that open handle (TOCTOU-free). Fails closed on any error.
func GrokHomePrivate(home string) bool {
	if home == "" {
		return false
	}
	if _, err := pfUid(); err != nil {
		return false
	}
	p, err := windows.UTF16PtrFromString(home)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		p,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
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
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
		return false
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	return pf.OwnedPrivateHandle(h, 0o077)
}

// openNonblockNoFollow opens a regular disk file read-only on Windows without following symlinks or
// reparse points (FILE_FLAG_OPEN_REPARSE_POINT + attribute check) and verifies an owner-private DACL
// on the open handle (TOCTOU-free).
func openNonblockNoFollow(path string) (*os.File, error) {
	if _, err := pfUid(); err != nil {
		return nil, os.ErrPermission
	}
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
		_ = f.Close()
		return nil, os.ErrPermission
	}
	if !pf.OwnedPrivateHandle(h, 0o077) {
		_ = f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}

// openRegular opens path read-only on Windows refusing symlinks/reparse points, non-regular files,
// and files without an owner-private DACL on the opened handle.
func openRegular(path string) (*os.File, error) {
	f, err := openNonblockNoFollow(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}
