package status

import (
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// ErrBundleSymlinkEscape is returned when a candidate executable inside a macOS .app bundle
// resolves via symlink to a path outside the enclosing .app bundle root.
var ErrBundleSymlinkEscape = errors.New("bundle executable symlink escapes .app bundle")

// ErrBundleInvalidExecutable is returned when a candidate executable inside a macOS .app bundle
// is missing, not a regular file, or not executable.
var ErrBundleInvalidExecutable = errors.New("bundle executable is missing or not a regular executable")

// ErrBundleUnsafePermissions is returned on Unix when a bundle executable is group- or world-writable.
var ErrBundleUnsafePermissions = errors.New("bundle executable is group- or world-writable")

// ErrBundleUnsafeOwner is returned on Unix when a bundle executable is owned by neither the current user nor root.
var ErrBundleUnsafeOwner = errors.New("bundle executable is not owned by current user or root")

// AppBundleRoot reports whether exePath lies inside a macOS application bundle's
// `<Name>.app/Contents/MacOS/<binary>` layout. When true, it returns the cleaned
// `.app` bundle root and its `Contents/MacOS` directory.
func AppBundleRoot(exePath string) (bundleRoot, macOSDir string, ok bool) {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" || !filepath.IsAbs(exePath) {
		return "", "", false
	}
	clean := filepath.Clean(exePath)
	macOS := filepath.Dir(clean)
	if filepath.Base(macOS) != "MacOS" {
		return "", "", false
	}
	contents := filepath.Dir(macOS)
	if filepath.Base(contents) != "Contents" {
		return "", "", false
	}
	root := filepath.Dir(contents)
	base := filepath.Base(root)
	if len(base) <= len(".app") || !strings.HasSuffix(base, ".app") {
		return "", "", false
	}
	return root, macOS, true
}

// isSafeBinaryName validates a bare companion executable name (no path separators or traversal).
func isSafeBinaryName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return filepath.Base(name) == name
}

func exeNameForOS(name, goos string) string {
	if goos == "windows" && !strings.EqualFold(filepath.Ext(name), ".exe") {
		return name + ".exe"
	}
	return name
}

// pathWithinDir reports whether target is equal to or strictly inside rootDir.
// Both paths must be absolute and cleaned (ideally symlink-resolved).
func pathWithinDir(rootDir, target string) bool {
	return pathWithinDirOS(runtime.GOOS, rootDir, target)
}

func pathWithinDirOS(goos, rootDir, target string) bool {
	if goos == "windows" {
		cleanRoot := filepath.Clean(rootDir)
		cleanTarget := filepath.Clean(target)
		lr := strings.ToLower(strings.ReplaceAll(cleanRoot, "/", `\`))
		lt := strings.ToLower(strings.ReplaceAll(cleanTarget, "/", `\`))
		if lr == lt {
			return true
		}
		prefix := lr
		if !strings.HasSuffix(prefix, `\`) {
			prefix += `\`
		}
		return strings.HasPrefix(lt, prefix)
	}
	// Use POSIX slash-based, case-sensitive comparison regardless of host OS
	// (on Windows, filepath.Rel compares path components case-insensitively).
	cr := path.Clean(strings.ReplaceAll(rootDir, `\`, "/"))
	ct := path.Clean(strings.ReplaceAll(target, `\`, "/"))
	if cr == ct {
		return true
	}
	prefix := cr
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return strings.HasPrefix(ct, prefix)
}

func isExecutableRegularFile(path, goos string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if goos == "windows" {
		return strings.EqualFold(filepath.Ext(path), ".exe")
	}
	// On Windows hosts, os.Stat never populates POSIX execute bits (0111), so only enforce
	// the POSIX executable bit check when running on a Unix host (macOS / Linux).
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o111 == 0 {
		return false
	}
	return true
}

// ValidateBundleExecutable verifies that cand is an absolute path inside a `.app/Contents/MacOS/`
// bundle, exists on disk as a regular executable, and does not escape the enclosing `.app` bundle
// via symlinks. It returns the cleaned canonical bundle path on success.
func ValidateBundleExecutable(cand, goos string) (string, error) {
	bundleRoot, _, ok := AppBundleRoot(cand)
	if !ok {
		return "", ErrBundleInvalidExecutable
	}
	cleanCand := filepath.Clean(cand)

	if _, err := os.Lstat(cleanCand); err != nil {
		return "", ErrBundleInvalidExecutable
	}
	realBundle, err := filepath.EvalSymlinks(bundleRoot)
	if err != nil {
		return "", ErrBundleInvalidExecutable
	}
	realCand, err := filepath.EvalSymlinks(cleanCand)
	if err != nil {
		return "", ErrBundleInvalidExecutable
	}
	if !pathWithinDir(realBundle, realCand) {
		return "", ErrBundleSymlinkEscape
	}
	st, err := os.Stat(realCand)
	if err != nil || !st.Mode().IsRegular() {
		return "", ErrBundleInvalidExecutable
	}
	if !isExecutableRegularFile(realCand, goos) {
		return "", ErrBundleInvalidExecutable
	}
	if err := validateBundleExecutableOS(st, filepath.Dir(realCand)); err != nil {
		return "", err
	}
	return cleanCand, nil
}

// ResolveBundleSibling resolves a companion binary (e.g. "a4sx" or "a4sx-ipc-proxy") inside
// the same `.app/Contents/MacOS/` directory as exePath. It returns ("", false) when exePath
// is not inside a `.app` bundle, when the sibling is missing/non-executable, or when the
// sibling resolves via symlink outside the `.app` bundle.
func ResolveBundleSibling(exePath, name string) (string, bool) {
	return resolveBundleSibling(exePath, name, runtime.GOOS)
}

func resolveBundleSibling(exePath, name, goos string) (string, bool) {
	if !isSafeBinaryName(name) {
		return "", false
	}
	_, macOSDir, ok := AppBundleRoot(exePath)
	if !ok {
		// If exePath itself is a symlink pointing into a .app/Contents/MacOS/ bundle, follow it once.
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != exePath {
			_, macOSDir, ok = AppBundleRoot(resolved)
		}
		if !ok {
			return "", false
		}
	}
	cand := filepath.Join(macOSDir, exeNameForOS(name, goos))
	clean, err := ValidateBundleExecutable(cand, goos)
	if err != nil {
		return "", false
	}
	return clean, true
}

// FindSiblingBinary resolves a companion executable ("a4sx", "a4sx-ipc-proxy", etc.):
//  1. When running inside `<App>.app/Contents/MacOS/`, prefers the validated sibling in
//     `Contents/MacOS/<name>` (regular executable, refusing symlinks escaping the bundle).
//  2. Otherwise, checks for a regular executable sibling in the same directory as the running binary.
//  3. Falls back to PATH via exec.LookPath.
func FindSiblingBinary(name string) (string, bool) {
	return findSiblingBinaryWith(name, runtime.GOOS, install.InitialDesktopExecPath, exec.LookPath)
}

// FindProxyBinary resolves the companion `a4sx-ipc-proxy` binary (bundle sibling first, then PATH).
func FindProxyBinary() (string, bool) {
	if envBin := strings.TrimSpace(os.Getenv("A4SX_IPC_PROXY_BIN")); envBin != "" {
		if clean, ok := validateNativeCLIBin(envBin, runtime.GOOS); ok {
			return clean, true
		}
	}
	return FindSiblingBinary("a4sx-ipc-proxy")
}

// verifySiblingExe validates a non-bundle sibling executable fail-closed using validateExeSecurity
// (absolute path, non-symlink/non-reparse binary & parent dir, regular executable, private/trusted owner & ACL/mode).
func verifySiblingExe(cand, goos string) (string, bool) {
	return validateExeSecurity(cand, goos)
}

func findSiblingBinaryWith(name, goos string, exeFn func() (string, error), lookPathFn func(string) (string, error)) (string, bool) {
	if !isSafeBinaryName(name) {
		return "", false
	}
	exeName := exeNameForOS(name, goos)

	if exeFn != nil {
		if exe, err := exeFn(); err == nil && strings.TrimSpace(exe) != "" {
			if _, _, inBundle := AppBundleRoot(exe); inBundle {
				// Fail closed inside a .app bundle: never fall through to PATH.
				return resolveBundleSibling(exe, name, goos)
			}
			if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != exe {
				if _, _, inResolvedBundle := AppBundleRoot(resolved); inResolvedBundle {
					// Fail closed inside a .app bundle: never fall through to PATH.
					return resolveBundleSibling(resolved, name, goos)
				}
			}
			sib := filepath.Join(filepath.Dir(exe), exeName)
			if clean, ok := verifySiblingExe(sib, goos); ok {
				return clean, true
			}
		}
	}

	if lookPathFn != nil {
		if found, err := lookPathFn(exeName); err == nil && strings.TrimSpace(found) != "" {
			if clean, ok := validatePATHCandidate(found, goos); ok {
				return clean, true
			}
		}
	}
	return "", false
}
