//go:build windows

package install

import (
	"path/filepath"
	"strings"
)

// ApplyDesktopWindows extracts a verified Windows desktop .zip into an owner-private sibling
// staging dir (pf.SecureDir), verifies expected executables (a4sx-mesh.exe, a4sx.exe,
// a4sx-ipc-proxy.exe), atomically swaps each binary via rename-aside (exe -> exe.old.<rand>,
// staged -> exe) with rollback on partial failure, and returns the relaunch executable path.
func ApplyDesktopWindows(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	targetDir := strings.TrimSpace(opts.TargetPath)
	if targetDir == "" {
		execPath, err := ResolveDesktopExecPath(opts.ExecPath)
		if err != nil {
			return nil, err
		}
		targetDir = filepath.Dir(execPath)
	}
	return applyDesktopWindowsZipCore(opts, targetDir)
}

func applyDesktopPlatform(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	return ApplyDesktopWindows(opts)
}
