//go:build windows

package agyplugin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func checkNotRootMutatingUserOwned(_ string) error { return nil }

func isPermissionOrReadOnlyErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err == nil {
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return nil, fmt.Errorf("symlink_refused: %s", path)
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return nil, fmt.Errorf("%w: %s", errNotRegular, path)
		}
	}
	return pf.OpenNoFollow(path, os.O_RDONLY, 0)
}

// openLockFileNoFollow opens or creates the exclusive lock file without following reparse
// points, with a private owner-only DACL at creation, and verifies the opened file is regular.
func openLockFileNoFollow(path string) (*os.File, error) {
	f, err := pf.OpenNoFollow(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if rerr := checkNotSymlinkOrJunction(path); rerr != nil {
				return nil, rerr
			}
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", errNotRegular, path)
	}
	return f, nil
}

func checkNotSymlinkOrJunction(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("symlink_refused: %s", path)
	}
	return nil
}

func winFinalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) {
		if err == nil {
			err = errors.New("final_path_failed")
		}
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// safeUnlinkRel verifies rootDir and target handles via FILE_FLAG_OPEN_REPARSE_POINT and
// GetFinalPathNameByHandle before deleting via FileDispositionInfo.
func safeUnlinkRel(rootDir, rel string) error {
	cleanRel := filepath.FromSlash(filepath.Clean(rel))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return fmt.Errorf("invalid_rel_path: %s", rel)
	}
	rp, err := windows.UTF16PtrFromString(rootDir)
	if err != nil {
		return err
	}
	rh, err := windows.CreateFile(rp, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(rh)
	var rinfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(rh, &rinfo); err != nil {
		return err
	}
	if rinfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || rinfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("symlink_refused: %s", rootDir)
	}
	rootFinal, err := winFinalPath(rh)
	if err != nil {
		return err
	}
	full := filepath.Join(rootDir, cleanRel)
	if err := checkNoSymlinkChain(filepath.Dir(full), rootDir); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("symlink_refused: %s", full)
	}
	fileFinal, err := winFinalPath(h)
	if err != nil {
		return err
	}
	prefix := strings.ToLower(strings.TrimRight(rootFinal, `\`)) + `\`
	if !strings.HasPrefix(strings.ToLower(fileFinal), prefix) {
		return fmt.Errorf("symlink_refused: %s", full)
	}
	disp := byte(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disp, 1)
}
