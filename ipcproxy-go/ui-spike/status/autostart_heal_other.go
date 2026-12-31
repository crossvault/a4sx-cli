//go:build !windows && !linux && !darwin

package status

func selfHealDesktopAutostartOS(currentExe string) (bool, error) {
	return false, nil
}
