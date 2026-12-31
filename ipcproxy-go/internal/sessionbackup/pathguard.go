package sessionbackup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// ErrUnsafePath is returned when a file or directory path is a symlink,
// junction/reparse point, hardlink (nlink > 1), or attempts path traversal.
var ErrUnsafePath = errors.New("unsafe file path")

var winReservedDeviceNames = map[string]bool{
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
	parent := filepath.Dir(cur)
	if parent != "/" {
		return false
	}
	switch filepath.Base(cur) {
	case "tmp", "var", "etc", "run":
		return true
	}
	return false
}

// checkNoSymlinkPath verifies that path and every existing non-root-level
// ancestor component of path are not symlinks or Windows reparse points.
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
			fi, err := os.Lstat(cur)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("%w: cannot stat %q: %v", ErrUnsafePath, filepath.Base(cur), err)
				}
			} else {
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: symlink at %q", ErrUnsafePath, filepath.Base(cur))
				}
				if pf.IsReparsePoint(cur) {
					return fmt.Errorf("%w: reparse point at %q", ErrUnsafePath, filepath.Base(cur))
				}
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

// checkNoSymlinkUnder verifies that target stays lexically inside root and that
// neither root nor any existing component from root down to target is a symlink
// or Windows reparse point.
func checkNoSymlinkUnder(root, target string) error {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return fmt.Errorf("%w: empty root or target", ErrUnsafePath)
	}
	if strings.ContainsRune(target, 0) || strings.ContainsRune(root, 0) {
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
		fi, err := os.Lstat(cur)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: cannot stat %q: %v", ErrUnsafePath, seg, err)
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink at %q", ErrUnsafePath, seg)
		}
		if pf.IsReparsePoint(cur) {
			return fmt.Errorf("%w: reparse point at %q", ErrUnsafePath, seg)
		}
	}
	return nil
}

// openSafeRegularRead opens path read-only without following symlinks, refusing
// symlinked parent directories, reparse points, non-regular files, and hardlinks (nlink > 1).
func openSafeRegularRead(path string) (*os.File, error) {
	if err := checkNoSymlinkPath(path); err != nil {
		return nil, err
	}
	f, err := pf.OpenRegularRead(path)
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
		return nil, fmt.Errorf("%w: non-regular file %q", ErrUnsafePath, filepath.Base(path))
	}
	if nlink := fileHardlinkCount(f, fi); nlink > 1 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: hardlinked file %q (nlink=%d)", ErrUnsafePath, filepath.Base(path), nlink)
	}
	return f, nil
}

// validateSafeRelPath validates a relative path (e.g. manifest/tar/snapshot entry),
// normalizing both '/' and '\' separators and rejecting traversal, absolute paths,
// Windows drive/UNC prefixes, NUL bytes, invalid Windows characters, and reserved names.
func validateSafeRelPath(rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("%w: empty relative path", ErrUnsafePath)
	}
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: NUL byte in path", ErrUnsafePath)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("%w: absolute path not allowed: %q", ErrUnsafePath, rel)
	}
	if len(rel) >= 2 && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z')) && rel[1] == ':' {
		return "", fmt.Errorf("%w: drive path not allowed: %q", ErrUnsafePath, rel)
	}
	norm := strings.ReplaceAll(rel, `\`, "/")
	parts := strings.Split(norm, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("%w: parent directory traversal not allowed: %q", ErrUnsafePath, rel)
		}
		if strings.ContainsAny(p, `<>:"|?*`) {
			return "", fmt.Errorf("%w: invalid filename character in %q", ErrUnsafePath, rel)
		}
		upper := strings.ToUpper(p)
		if dot := strings.IndexByte(upper, '.'); dot >= 0 {
			upper = upper[:dot]
		}
		if winReservedDeviceNames[upper] {
			return "", fmt.Errorf("%w: reserved Windows filename not allowed: %q", ErrUnsafePath, rel)
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", fmt.Errorf("%w: empty relative path", ErrUnsafePath)
	}
	return strings.Join(cleanParts, "/"), nil
}

// validateSingleFileName validates that name is a single safe filename component
// with no directory separators ('/' or '\'), no traversal, no NUL bytes, and no reserved names.
func validateSingleFileName(name string) (string, error) {
	if strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("%w: path separator not allowed in filename %q", ErrUnsafePath, name)
	}
	clean, err := validateSafeRelPath(name)
	if err != nil {
		return "", err
	}
	if strings.Contains(clean, "/") {
		return "", fmt.Errorf("%w: nested path not allowed in filename %q", ErrUnsafePath, name)
	}
	return clean, nil
}
