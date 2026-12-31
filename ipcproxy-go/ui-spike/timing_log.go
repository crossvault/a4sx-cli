package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const timingLogFilename = "a4sx-mesh-timing.txt"

// defaultTimingLogLocation resolves the startup timing log path without touching disk.
func defaultTimingLogLocation() (logPath, privateBase string) {
	return timingLogLocationForEnv(
		os.Getenv("XDG_STATE_HOME"),
		os.Getenv("LOCALAPPDATA"),
		cli.Home(),
		runtime.GOOS,
		os.TempDir(),
	)
}

// timingLogLocationForEnv places the timing log in a user-private directory under the state home:
// <state>/a4sx/logs/a4sx-mesh-timing.txt (respecting XDG_STATE_HOME on every OS so isolated profiles
// and tests stay isolated, else %LOCALAPPDATA%\a4sx\logs on Windows or ~/.local/state/a4sx/logs on POSIX).
// It falls back to <temp>/a4sx-logs[-<uid>]/a4sx-mesh-timing.txt only when no absolute state home can be derived.
func timingLogLocationForEnv(xdgStateHome, localAppData, userHome, goos, tempDir string) (logPath, privateBase string) {
	if stateHome := resolveTimingStateHome(xdgStateHome, localAppData, userHome, goos); stateHome != "" {
		return joinForOS(goos, stateHome, cli.BrandSlug, "logs", timingLogFilename), stateHome
	}
	temp := strings.TrimSpace(tempDir)
	if temp == "" || !isAbsForOS(temp, goos) {
		return "", ""
	}
	temp = cleanForOS(temp, goos)
	sub := timingTempSubdir(goos, os.Getuid())
	return joinForOS(goos, temp, sub, timingLogFilename), temp
}

func resolveTimingStateHome(xdgStateHome, localAppData, userHome, goos string) string {
	if v := strings.TrimSpace(xdgStateHome); v != "" {
		if !isAbsForOS(v, goos) {
			// Do not fall through to the user's default state dir when an explicit XDG_STATE_HOME is unusable.
			return ""
		}
		return cleanForOS(v, goos)
	}
	if goos == "windows" {
		if v := strings.TrimSpace(localAppData); v != "" && isAbsForOS(v, goos) {
			return cleanForOS(v, goos)
		}
		if h := strings.TrimSpace(userHome); h != "" && isAbsForOS(h, goos) {
			return joinForOS(goos, h, "AppData", "Local")
		}
		return ""
	}
	if h := strings.TrimSpace(userHome); h != "" && isAbsForOS(h, goos) {
		return joinForOS(goos, h, ".local", "state")
	}
	return ""
}

func timingTempSubdir(goos string, uid int) string {
	if goos != "windows" && uid >= 0 {
		return fmt.Sprintf("%s-logs-%d", cli.BrandSlug, uid)
	}
	return cli.BrandSlug + "-logs"
}

func isAbsForOS(p, goos string) bool {
	if goos == "windows" {
		if strings.HasPrefix(p, `\\`) {
			return true
		}
		return len(p) >= 3 &&
			((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) &&
			p[1] == ':' &&
			(p[2] == '\\' || p[2] == '/')
	}
	return strings.HasPrefix(p, "/")
}

func cleanForOS(p, goos string) string {
	if goos == runtime.GOOS {
		return filepath.Clean(p)
	}
	if goos == "windows" {
		return strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)
	}
	if p == "/" {
		return "/"
	}
	return strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/")
}

func joinForOS(goos string, parts ...string) string {
	if goos == runtime.GOOS {
		return filepath.Join(parts...)
	}
	sep := "/"
	if goos == "windows" {
		sep = `\`
	}
	cleaned := make([]string, 0, len(parts))
	for i, part := range parts {
		if i == 0 {
			cleaned = append(cleaned, cleanForOS(part, goos))
			continue
		}
		p := strings.Trim(strings.ReplaceAll(part, `\`, sep), sep)
		p = strings.Trim(strings.ReplaceAll(p, "/", sep), sep)
		if p != "" {
			cleaned = append(cleaned, p)
		}
	}
	return strings.Join(cleaned, sep)
}

// ensureTimingLogDir ensures dir below base is a real, user-private directory chain (0700 / private DACL),
// refusing symlinks/junctions or directories owned by / writable by other users.
func ensureTimingLogDir(dir, base string) error {
	if strings.TrimSpace(base) == "" {
		return nil
	}
	return cli.EnsurePrivateDir(dir, base)
}

// writeTimingFilePrivate writes data to path without following symlinks/reparse points, creating new files
// with private permissions (0600 on POSIX, private DACL on Windows) from the moment they exist.
// When checkPrivate is true and path already exists, a Windows file with a non-private ACL is refused;
// on POSIX an existing file of ours is tightened to 0600 on the open handle before writing.
func writeTimingFilePrivate(path string, data []byte, checkPrivate bool) error {
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("timing log is not a regular file")
		}
		if checkPrivate && runtime.GOOS == "windows" && !cli.PrivateFileOK(path) {
			return errors.New("timing log is not private")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return err
		}
		return errors.New("timing log is not a regular file")
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
