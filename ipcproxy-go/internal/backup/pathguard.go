package backup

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

// ErrUnsafePath is returned when a file or directory path is a symlink,
// junction/reparse point, hardlink (nlink > 1), or attempts path traversal.
var ErrUnsafePath = errors.New("unsafe file path")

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

func checkNoSymlinkPath(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafePath)
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("%w: NUL byte in path", ErrUnsafePath)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	cur := filepath.Clean(abs)
	for {
		if !isRootSystemSymlink(cur) {
			if pf.IsReparsePoint(cur) {
				return fmt.Errorf("%w: reparse point at %q", ErrUnsafePath, filepath.Base(cur))
			}
			if fi, err := os.Lstat(cur); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: symlink at %q", ErrUnsafePath, filepath.Base(cur))
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: cannot stat %q: %v", ErrUnsafePath, filepath.Base(cur), err)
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

func checkNoSymlinkUnder(root, target string) error {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return fmt.Errorf("%w: empty root or target", ErrUnsafePath)
	}
	if strings.ContainsRune(root, 0) || strings.ContainsRune(target, 0) {
		return fmt.Errorf("%w: NUL byte in path", ErrUnsafePath)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("%w: path escapes root", ErrUnsafePath)
	}
	if err := checkNoSymlinkPath(absRoot); err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	cur := absRoot
	for _, seg := range strings.Split(rel, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if pf.IsReparsePoint(cur) {
			return fmt.Errorf("%w: reparse point at %q", ErrUnsafePath, seg)
		}
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink at %q", ErrUnsafePath, seg)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: cannot stat %q: %v", ErrUnsafePath, seg, err)
		}
	}
	return nil
}

func openSafeRegularRead(path string) (*os.File, os.FileInfo, error) {
	if err := checkNoSymlinkPath(path); err != nil {
		return nil, nil, err
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: non-regular file %q", ErrUnsafePath, filepath.Base(path))
	}
	if nlink := fileHardlinkCount(f, fi); nlink > 1 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: hardlinked file %q (nlink=%d)", ErrUnsafePath, filepath.Base(path), nlink)
	}
	return f, fi, nil
}

func readSafeRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, fi, err := openSafeRegularRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("%q is too large for a single snapshot (limit %d MB)", path, maxBytes/(1024*1024))
	}
	if maxBytes > 0 {
		raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("%q is too large for a single snapshot (limit %d MB)", path, maxBytes/(1024*1024))
		}
		return raw, nil
	}
	return io.ReadAll(f)
}
