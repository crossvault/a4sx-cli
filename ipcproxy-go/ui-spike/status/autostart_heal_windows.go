//go:build windows

package status

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsRunSubKey             = `Software\Microsoft\Windows\CurrentVersion\Run`
	windowsStartupApprovedSubKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
)

type hkcuRunStore struct {
	runSubKey      string
	approvedSubKey string
}

func (s hkcuRunStore) ReadRunValue(name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, s.runSubKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer k.Close()

	val, _, err := k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return val, true, nil
}

func (s hkcuRunStore) WriteRunValue(name, val string) error {
	install.BlockRealInTests("sign-in registry entry")
	k, err := registry.OpenKey(registry.CURRENT_USER, s.runSubKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, val)
}

func (s hkcuRunStore) ReadStartupApproved(name string) ([]byte, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, s.approvedSubKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer k.Close()

	data, _, err := k.GetBinaryValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// isSafeToStartAtSignIn: exe and its folder can only be changed by this user, administrators and Windows itself.
func isSafeToStartAtSignIn(exe string) bool {
	return isTrustedExecutableDir(filepath.Dir(exe)) && isTrustedExecutableFile(exe, "windows")
}

func selfHealDesktopAutostartOS(currentExe string) (bool, error) {
	store := hkcuRunStore{
		runSubKey:      windowsRunSubKey,
		approvedSubKey: windowsStartupApprovedSubKey,
	}
	return healWindowsRunAutostartAll(store, []string{DesktopAutostartID, install.RunValueName}, currentExe, os.Stat, isSafeToStartAtSignIn)
}
