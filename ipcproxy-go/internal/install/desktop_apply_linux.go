//go:build linux

package install

import "strings"

// ApplyDesktopLinux extracts a verified Linux desktop .tar.gz into an owner-private
// same-filesystem staging dir, verifies the desktop binary, performs an atomic os.Rename
// swap over the target binary or directory with rollback on error, and returns the relaunch path.
func ApplyDesktopLinux(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	targetPath := strings.TrimSpace(opts.TargetPath)
	if targetPath == "" {
		execPath, err := ResolveDesktopExecPath(opts.ExecPath)
		if err != nil {
			return nil, err
		}
		targetPath = execPath
	}
	return applyDesktopLinuxTarGzCore(opts, targetPath)
}

func applyDesktopPlatform(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	return ApplyDesktopLinux(opts)
}
