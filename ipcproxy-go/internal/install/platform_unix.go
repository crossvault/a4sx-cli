//go:build unix

package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/unix"
)

// DefaultInstallDir returns $XDG_DATA_HOME/a4sx or ~/.local/share/a4sx.
func DefaultInstallDir() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "a4sx"), nil
}

// DefaultStartMenuDir returns empty on Unix (no Windows Start Menu).
func DefaultStartMenuDir() (string, error) {
	return "", nil
}

// ExeName returns the installed binary filename for Unix.
func ExeName() string {
	return "a4sx"
}

// ProxyExeName returns the installed IPC proxy binary filename for Unix.
func ProxyExeName() string {
	return "a4sx-ipc-proxy"
}

// TrayExeName returns the installed desktop tray binary filename for Unix.
func TrayExeName() string {
	return "a4sx-mesh"
}

// WatchdogExeName returns the watchdog binary filename for Unix.
func WatchdogExeName() string {
	return "a4sx-watchdog"
}

// RecoverExeName returns the post-update recovery starter binary filename for Unix.
func RecoverExeName() string {
	return "a4sx-recover"
}

func ensurePrivateDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	checkPathNotRealForTest("private dir", abs)
	if isReparseOrSymlink(abs) {
		return ErrUnsafePath
	}
	parent := filepath.Dir(abs)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	return pf.SecureDir(abs, parent)
}

func createPrivateTemp(dir, prefix string) (*os.File, error) {
	checkPathNotRealForTest("file", dir)
	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		p := filepath.Join(dir, prefix+hex.EncodeToString(buf[:])+".tmp")
		f, err := pf.OpenNoFollow(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return nil, os.ErrExist
}

func isReparseOrSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

func isInUseErr(err error) bool {
	return errors.Is(err, unix.ETXTBSY) || errors.Is(err, unix.EBUSY)
}

// programRunsFrom reports whether path is a program that runs now, and what the system answered.
func programRunsFrom(path string) (bool, PrevLook) {
	f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == nil {
		_ = f.Close()
	}
	var errno unix.Errno
	_ = errors.As(err, &errno)
	return errno == unix.ETXTBSY, PrevLook{Write: int(errno)}
}

func setExeMode(path string) error {
	return os.Chmod(path, 0o755)
}

type noopRegBackend struct{}

func defaultRegBackend() RegBackend {
	mustNotUseRealSideEffect("RegBackend (Windows Registry Run key)")
	return noopRegBackend{}
}

func (noopRegBackend) SetString(_, _, _ string) error {
	return ErrUnsupportedOS
}

func (noopRegBackend) DeleteValue(_, _ string) error {
	return nil
}

func (noopRegBackend) GetString(_, _ string) (string, bool, error) {
	return "", false, nil
}

func defaultCreateShortcut(shortcutPath, _ string) error {
	mustNotUseRealSideEffect("CreateShortcut(" + shortcutPath + ")")
	return ErrUnsupportedOS
}

// validateTaskExeSecurity verifies that the watchdog executable exists, is a regular
// non-symlink file, and neither the file nor its parent dir is writable by group or others.
func validateTaskExeSecurity(exePath string) error {
	fi, err := os.Lstat(exePath)
	if err != nil {
		return fmt.Errorf("%w: exe_stat", ErrUnsafeTask)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: exe_not_regular", ErrUnsafeTask)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: exe_writable_by_others", ErrUnsafeTask)
	}
	pfi, err := os.Lstat(filepath.Dir(exePath))
	if err != nil || pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() || pfi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: parent_writable_by_others", ErrUnsafeTask)
	}
	return nil
}

// fileProductVersion: programs outside Windows carry no version resource.
func fileProductVersion(string) string { return "" }
