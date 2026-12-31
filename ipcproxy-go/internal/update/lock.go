package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const lockFileName = "update.lock"

// Lock holds an exclusive OS file lock on <installDir>/update.lock.
type Lock struct {
	file *os.File
	path string
}

// AcquireLock verifies installDir is a real private directory (no symlinks/reparse points)
// and acquires a non-blocking exclusive lock on <installDir>/update.lock.
func AcquireLock(installDir string) (*Lock, error) {
	if err := validateInstallDir(installDir); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(installDir, lockFileName)
	f, err := pf.OpenNoFollow(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		_ = f.Close()
		if errors.Is(err, pf.ErrLocked) {
			return nil, ErrUpdateLocked
		}
		return nil, err
	}
	return &Lock{file: f, path: lockPath}, nil
}

// Release releases the exclusive update lock.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	return f.Close()
}

func validateInstallDir(dir string) error {
	if dir == "" {
		return ErrUnsafePath
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if err := pf.SecureDir(abs, abs); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	return nil
}

func validateTargetExe(exePath string) error {
	if exePath == "" {
		return ErrUnsafePath
	}
	fi, err := os.Lstat(exePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(exePath) || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrUnsafePath, exePath)
	}
	return nil
}

// resolveInstallLayout detects whether exePath lives under Python's `current` symlink layout
// (`<app>/current/a4sx` where `<app>/current` -> `<ver>-<id>` or `<app>/<ver>-<id>/a4sx` with
// `<app>/current` pointing to `<ver>-<id>`). Returns (lockDir, currentLinkPath, realExePath, err).
// For `current` symlink layouts, lockDir and currentLinkPath are canonicalized via
// filepath.EvalSymlinks so symlinked ancestor directories (such as macOS /var -> /private/var,
// /tmp -> /private/tmp, or a symlinked custom install root) resolve consistently and Case 1 and
// Case 2 always serialize on the exact same lock directory.
// For direct layouts (not using `current`), currentLinkPath is empty and lockDir is dir(exePath).
func resolveInstallLayout(exePath string) (lockDir, currentLink, realExe string, err error) {
	if exePath == "" {
		return "", "", "", ErrUnsafePath
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}

	parent := filepath.Dir(absExe)
	base := filepath.Base(absExe)

	// Case 1: caller passed `<app>/current/a4sx` where `current` is a symlink/junction to a sibling dir.
	if sameBaseName(filepath.Base(parent), "current") {
		if lfi, lerr := os.Lstat(parent); lerr == nil && (lfi.Mode()&os.ModeSymlink != 0 || isReparsePath(parent)) {
			resolvedParent, rerr := filepath.EvalSymlinks(parent)
			if rerr != nil {
				return "", "", "", fmt.Errorf("%w: %v", ErrUnsafePath, rerr)
			}
			appDir := filepath.Dir(parent)
			resolvedAppDir, aerr := filepath.EvalSymlinks(appDir)
			if aerr != nil {
				return "", "", "", fmt.Errorf("%w: %v", ErrUnsafePath, aerr)
			}
			// Verify `current` points strictly to an immediate child directory of resolvedAppDir
			// (neither equal to resolvedAppDir nor escaping outside it).
			if sameResolvedPath(resolvedParent, resolvedAppDir) || !sameResolvedPath(filepath.Dir(resolvedParent), resolvedAppDir) {
				return "", "", "", fmt.Errorf("%w: current_escape", ErrUnsafePath)
			}
			pfi, serr := os.Lstat(resolvedParent)
			if serr != nil || !pfi.IsDir() {
				return "", "", "", fmt.Errorf("%w: current_not_dir", ErrUnsafePath)
			}
			realExe = filepath.Join(resolvedParent, base)
			if err := validateTargetExe(realExe); err != nil {
				return "", "", "", err
			}
			return resolvedAppDir, filepath.Join(resolvedAppDir, "current"), realExe, nil
		}
	}

	// Case 2: caller passed `<app>/<build>/a4sx` and `<app>/current` is a symlink pointing to `<app>/<build>`.
	if err := validateTargetExe(absExe); err != nil {
		return "", "", "", err
	}
	appDir := filepath.Dir(parent)
	candCur := filepath.Join(appDir, "current")
	if lfi, lerr := os.Lstat(candCur); lerr == nil && (lfi.Mode()&os.ModeSymlink != 0 || isReparsePath(candCur)) {
		resolvedCur, rerr := filepath.EvalSymlinks(candCur)
		resolvedParent, perr := filepath.EvalSymlinks(parent)
		resolvedAppDir, aerr := filepath.EvalSymlinks(appDir)
		if rerr == nil && perr == nil && aerr == nil && sameResolvedPath(resolvedCur, resolvedParent) {
			if sameResolvedPath(resolvedCur, resolvedAppDir) || !sameResolvedPath(filepath.Dir(resolvedCur), resolvedAppDir) {
				return "", "", "", fmt.Errorf("%w: current_escape", ErrUnsafePath)
			}
			return resolvedAppDir, filepath.Join(resolvedAppDir, "current"), filepath.Join(resolvedParent, base), nil
		}
	}

	// Direct layout: `<installDir>/a4sx[.exe]`.
	return parent, "", absExe, nil
}

func sameResolvedPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func sameBaseName(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
