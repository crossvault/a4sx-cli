//go:build darwin

package install

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// ApplyDesktopDarwin extracts a verified macOS .app.tar.gz into an owner-private same-filesystem
// staging dir beside the running a4sx Mesh.app bundle, verifies Contents/MacOS/{a4sx-mesh,
// a4sx,a4sx-ipc-proxy} and Contents/Info.plist, atomically swaps the bundle in place via
// renamex_np(..., RENAME_SWAP) (verifying the new bundle in place before removing the old one,
// swapping back atomically if post-swap verification fails, and falling back unchanged to
// rename-aside on ENOTSUP/EXDEV/EINVAL), and returns the relaunch executable path.
func ApplyDesktopDarwin(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	appPath := strings.TrimSpace(opts.TargetPath)
	if appPath == "" {
		execPath, err := ResolveDesktopExecPath(opts.ExecPath)
		if err != nil {
			return nil, err
		}
		var rerr error
		appPath, rerr = ResolveMacAppBundleFromExec(execPath)
		if rerr != nil {
			return nil, rerr
		}
	}
	return applyDesktopDarwinBundleCore(opts, appPath)
}

func applyDesktopPlatform(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	return ApplyDesktopDarwin(opts)
}

func desktopDarwinAtomicSwapOS(stagedApp, currentApp string) error {
	return unix.RenamexNp(stagedApp, currentApp, unix.RENAME_SWAP)
}

func isDarwinAtomicSwapFallbackErr(err error) bool {
	return errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.EINVAL)
}
