package install

import "path/filepath"

// RunningInstallDir is the folder of the installed copy that exe belongs to, "" when no install record lies beside it.
func RunningInstallDir(exe string) string {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return ""
	}
	if _, err := ReadManifest(filepath.Join(filepath.Dir(real), ManifestFileName)); err != nil {
		return ""
	}
	return filepath.Dir(real)
}
