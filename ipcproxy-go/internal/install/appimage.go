package install

import (
	"os"
	"path"
	"runtime"
	"strings"
)

// AppImagePath returns the validated $APPIMAGE path when running inside a Linux AppImage,
// or "" otherwise. It requires APPIMAGE to be an absolute POSIX path without control
// characters referring to an existing regular non-symlink file, AND requires APPDIR to be
// an absolute POSIX directory that strictly contains the current executable path (preventing
// spoofed or inherited APPIMAGE env vars from affecting non-AppImage runs).
func AppImagePath() string {
	exe, err := InitialDesktopExecPath()
	if err != nil {
		return ""
	}
	return resolveAppImagePath(
		os.Getenv("APPIMAGE"),
		os.Getenv("APPDIR"),
		exe,
		runtime.GOOS,
		os.Lstat,
	)
}

// DesktopLaunchExecPath returns the user-facing executable path for relaunch and autostart:
// the validated $APPIMAGE path when running inside a Linux AppImage (so callers never persist
// or re-exec an ephemeral /tmp/.mount_* FUSE path), or InitialDesktopExecPath otherwise.
//
// Callers that locate bundled sibling binaries (a4sx, a4sx-ipc-proxy, a4sx-watchdog) MUST
// continue using InitialDesktopExecPath, because siblings live inside $APPDIR/usr/bin.
func DesktopLaunchExecPath() (string, error) {
	if p := AppImagePath(); p != "" {
		return p, nil
	}
	return InitialDesktopExecPath()
}

func hasPOSIXControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func resolveAppImagePath(appImageEnv, appDirEnv, execPath, goos string, lstatFn func(string) (os.FileInfo, error)) string {
	if goos != "linux" {
		return ""
	}
	appImage := strings.TrimSpace(appImageEnv)
	if appImage == "" || !strings.HasPrefix(appImage, "/") || hasPOSIXControlRune(appImage) {
		return ""
	}
	appDir := strings.TrimSpace(appDirEnv)
	if appDir == "" || !strings.HasPrefix(appDir, "/") || hasPOSIXControlRune(appDir) {
		return ""
	}
	execClean := strings.TrimSpace(execPath)
	if execClean == "" || !strings.HasPrefix(execClean, "/") || hasPOSIXControlRune(execClean) {
		return ""
	}

	cleanDir := path.Clean(appDir)
	cleanExec := path.Clean(execClean)
	if cleanDir == "/" {
		return ""
	}
	if !strings.HasPrefix(cleanExec, cleanDir+"/") {
		return ""
	}

	cleanImg := path.Clean(appImage)
	if cleanImg == "/" {
		return ""
	}
	if lstatFn == nil {
		lstatFn = os.Lstat
	}
	fi, err := lstatFn(cleanImg)
	if err != nil {
		return ""
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ""
	}
	return cleanImg
}
