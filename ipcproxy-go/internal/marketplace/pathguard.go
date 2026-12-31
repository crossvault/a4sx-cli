package marketplace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var errUnsafeSkillPath = errors.New("unsafe skill path")

var winReservedSkillNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

func isRootSystemSymlink(cur string) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	if filepath.Dir(cur) != "/" {
		return false
	}
	switch filepath.Base(cur) {
	case "tmp", "var", "etc", "run":
		return true
	}
	return false
}

func checkNoSymlinkPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("%w: empty path", errUnsafeSkillPath)
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("%w: NUL byte in path", errUnsafeSkillPath)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return fmt.Errorf("%w: %v", errUnsafeSkillPath, err)
	}
	cur := filepath.Clean(abs)
	for {
		if !isRootSystemSymlink(cur) {
			if pf.IsReparsePoint(cur) {
				return fmt.Errorf("%w: reparse point at %q", errUnsafeSkillPath, filepath.Base(cur))
			}
			if fi, err := os.Lstat(cur); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: symlink at %q", errUnsafeSkillPath, filepath.Base(cur))
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: cannot stat %q: %v", errUnsafeSkillPath, filepath.Base(cur), err)
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func readSafeRegularFile(p string, maxBytes int64) ([]byte, error) {
	if err := checkNoSymlinkPath(p); err != nil {
		return nil, err
	}
	f, err := pf.OpenRegularRead(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular file %q", errUnsafeSkillPath, filepath.Base(p))
	}
	if nlink := fileHardlinkCount(f, fi); nlink > 1 {
		return nil, fmt.Errorf("%w: hardlinked file %q (nlink=%d)", errUnsafeSkillPath, filepath.Base(p), nlink)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds limit", errUnsafeSkillPath)
	}
	if maxBytes > 0 {
		raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("%w: file exceeds limit", errUnsafeSkillPath)
		}
		return raw, nil
	}
	return io.ReadAll(f)
}
