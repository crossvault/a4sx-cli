//go:build windows

package update

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func createPrivateTemp(dir string) (*os.File, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + tu.User.Sid.String() + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		p := filepath.Join(dir, "a4sx-update-"+hex.EncodeToString(buf[:])+".tmp")
		up, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			up,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, // exclusive: no other process can read/write/delete while handle is open
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err == nil {
			return os.NewFile(uintptr(h), p), nil
		}
		if !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_FILE_EXISTS) && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, err
		}
	}
	return nil, os.ErrExist
}

func prepareExecutable(_ string) error {
	return nil
}

func isInUseErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func isReparsePath(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func cleanEnv() []string {
	keys := []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "PATHEXT"}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func swapExecutableToPrev(exePath, stagedPath, prevPath string) error {
	if err := os.Rename(exePath, prevPath); err != nil {
		return err
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Rename(prevPath, exePath)
		return err
	}
	return nil
}

// swapExecutables on Windows performs a rename-aside plus rename-in: it renames the
// running exe aside to <exe>.prev (falling back to unique <exe>.prev-<n> when an older
// .prev is still mapped by a running process), then renames stagedPath into exePath.
func swapExecutables(exePath, stagedPath string) (string, error) {
	candidates := make([]string, 0, 17)
	candidates = append(candidates, exePath+prevSuffix)
	var buf [4]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err == nil {
			candidates = append(candidates, exePath+prevSuffix+"-"+hex.EncodeToString(buf[:]))
		}
	}

	var prevPath string
	var lastErr error
	for _, cand := range candidates {
		if err := os.Rename(exePath, cand); err == nil {
			prevPath = cand
			break
		} else {
			lastErr = err
			if !isInUseErr(err) {
				return "", err
			}
		}
	}
	if prevPath == "" {
		return "", lastErr
	}

	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Rename(prevPath, exePath)
		return "", err
	}
	return prevPath, nil
}
