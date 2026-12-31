//go:build !linux

package install

// UninstallAllLinuxUnits is a no-op on non-Linux platforms.
func UninstallAllLinuxUnits(_ string, _ SystemdRunner) ([]string, error) {
	return nil, nil
}
