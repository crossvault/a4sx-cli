//go:build !windows && !darwin && !linux

package install

func applyDesktopPlatform(_ DesktopApplyOptions) (*DesktopApplyResult, error) {
	return nil, ErrUnsupportedOS
}
