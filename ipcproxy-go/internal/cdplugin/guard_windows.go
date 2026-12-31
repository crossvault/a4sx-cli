//go:build windows

package cdplugin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// checkSingleComponentNoReparse checks a single path component via GetFileAttributes,
// refusing symlinks, NTFS junctions, and other reparse points (FILE_ATTRIBUTE_REPARSE_POINT).
// When requireDir is true, an existing component must also be a directory.
func checkSingleComponentNoReparse(path string, requireDir bool) error {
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
		return wrapPathErr(ErrSymlinkRefused, path)
	}
	if requireDir && attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return wrapPathErr(ErrPathRefused, path)
	}
	return nil
}

// checkPathNoSymlinks enforces a strict no-reparse-point check on BOTH the last folder
// (filepath.Dir(target)) AND the target itself, while permitting junctions/reparse points
// in ancestor folders above filepath.Dir(target) (e.g. moved Windows profiles or OneDrive).
func checkPathNoSymlinks(path string, targetIsDir bool) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	clean := filepath.Clean(absPath)
	if targetIsDir {
		return checkSingleComponentNoReparse(clean, true)
	}
	parent := filepath.Dir(clean)
	if parent != clean {
		if err := checkSingleComponentNoReparse(parent, true); err != nil {
			return err
		}
	}
	return checkSingleComponentNoReparse(clean, false)
}

func checkNotSymlinkOrJunction(path string) error {
	return checkPathNoSymlinks(path, false)
}

func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDONLY, 0)
}

func checkNotRootMutatingUserOwned(_, _ string) error {
	return nil
}
