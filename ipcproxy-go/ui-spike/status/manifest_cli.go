package status

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var isReparseOrSymlinkFn = isReparseOrSymlink

const (
	installManifestFileName = "install-manifest.json"
	installManifestVersion  = 1
	maxInstallManifestBytes = 1 << 20
)

type installManifest struct {
	V          int               `json:"v"`
	InstallDir string            `json:"install_dir"`
	ExePath    string            `json:"exe_path"`
	Files      []string          `json:"files"`
	SHA256     string            `json:"sha256,omitempty"`
	FileHashes map[string]string `json:"file_hashes,omitempty"`
}

func sameCleanPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// ResolveInstalledNativeCLI verifies and returns the installed native Go a4sx CLI binary
// recorded in install-manifest.json inside installDir (or DefaultInstallDir() when empty).
//
// Security invariants (PRE-SIBLING-EXE-CHECKED):
//   - Never resolves an arbitrary unverified sibling executable.
//   - installDir must be an absolute, existing, private, non-symlink/non-reparse directory.
//   - install-manifest.json must be a regular, non-symlink/non-reparse file (<= 1 MiB) with v == 1.
//   - manifest.InstallDir and manifest.ExePath must match installDir and <installDir>/<nativeExeName>.
//   - The native CLI binary must be explicitly listed in manifest.Files.
//   - The binary on disk must be a regular, non-symlink/non-reparse file passing validateNativeCLIBin.
//   - If the manifest records a legacy top-level SHA-256 digest (`sha256`) for the binary, the
//     on-disk file MUST match it. Hash drift in desktop companion `file_hashes` inside a verified
//     private ACL-checked install directory (e.g. after `a4sx update` replaces a4sx.exe) is treated
//     as normal and does NOT mark the installed CLI as damaged/unusable.
func ResolveInstalledNativeCLI(installDir string) (string, bool) {
	exe, ok, _ := CheckInstalledNativeCLI(installDir)
	return exe, ok
}

// CheckInstalledNativeCLI verifies and returns the installed native Go a4sx CLI binary
// recorded in install-manifest.json. When ok is false, missing is true ONLY when nothing usable is
// there: the install directory or install-manifest.json does not exist (os.ErrNotExist), or the
// manifest is valid but the CLI isn't listed in it or is gone from disk (an interrupted install, a
// deleted a4sx[.exe]). It is never true when an existing directory, manifest, or binary fails
// privacy, symlink, schema, or hash checks.
func CheckInstalledNativeCLI(installDir string) (exe string, ok bool, missing bool) {
	exe, _, ok, missing = checkInstalledNativeCLI(installDir)
	return exe, ok, missing
}

// DesktopInstallNeeded reports whether the app should offer "Install a4sx": CheckInstalledNativeCLI finds nothing
// usable, or the CLI is installed without the app or the watchdog (a CLI-only installation, a deleted
// a4sx-mesh[.exe], or an a4sx-watchdog[.exe] that a virus scanner removed: without it the CLI up to 1.0.2 would
// quietly let the task run the console program).
// Damaged or unsafe installations return false: they are refused, never installed over.
//
// runningDir is the folder of the running app. An app that runs from the installation itself can't install itself over
// it: there only a program that is listed and gone counts, and everything else is left to the installed CLI
// (install-native.ps1 up to 1.0.2 lists only a4sx.exe, with the app next to it).
func DesktopInstallNeeded(installDir, runningDir string) bool {
	exe, files, ok, missing := checkInstalledNativeCLI(installDir)
	if !ok {
		return missing
	}
	dir := filepath.Dir(exe)
	inPlace := sameCleanPath(runningDir, dir)
	if !inPlace && !installerAcceptsManifest(dir) {
		return false
	}
	for _, name := range []string{install.TrayExeName(), install.WatchdogExeName()} {
		p := filepath.Join(dir, name)
		if !manifestListsFile(files, dir, p) {
			if inPlace {
				continue
			}
			return true
		}
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// installerAcceptsManifest: the installer itself can read and carry over this manifest. If it can't, it would start a
// new one and forget what the old one recorded (the registered plugin, the shortcut).
func installerAcceptsManifest(dir string) bool {
	m, err := install.ReadManifest(filepath.Join(dir, install.ManifestFileName))
	return err == nil && install.ValidateManifestScope(m, install.ManifestScope{InstallDir: dir}) == nil
}

func manifestListsFile(files []string, dir, want string) bool {
	for _, f := range files {
		fTrim := strings.TrimSpace(f)
		if fTrim == "" {
			continue
		}
		if sameCleanPath(fTrim, want) {
			return true
		}
		if !filepath.IsAbs(fTrim) && filepath.Base(fTrim) == fTrim && sameCleanPath(filepath.Join(dir, fTrim), want) {
			return true
		}
	}
	return false
}

func checkInstalledNativeCLI(installDir string) (exe string, files []string, ok bool, missing bool) {
	dir := strings.TrimSpace(installDir)
	if dir == "" {
		var err error
		dir, err = DefaultInstallDir()
		if err != nil || strings.TrimSpace(dir) == "" {
			return "", nil, false, false
		}
	}
	if !filepath.IsAbs(dir) {
		return "", nil, false, false
	}
	cleanDir := filepath.Clean(dir)
	if _, err := os.Lstat(cleanDir); err != nil {
		if os.IsNotExist(err) {
			return "", nil, false, true
		}
		return "", nil, false, false
	}
	if !isPrivateInstallDir(cleanDir) {
		return "", nil, false, false
	}

	manifestPath := filepath.Join(cleanDir, installManifestFileName)
	mfi, err := os.Lstat(manifestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil, false, true
		}
		return "", nil, false, false
	}
	if !mfi.Mode().IsRegular() || mfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(manifestPath) {
		return "", nil, false, false
	}
	mf, err := pf.OpenRegularRead(manifestPath)
	if err != nil {
		return "", nil, false, false
	}
	defer mf.Close()
	mfStat, err := mf.Stat()
	if err != nil || !mfStat.Mode().IsRegular() || mfStat.Size() <= 0 || mfStat.Size() > maxInstallManifestBytes {
		return "", nil, false, false
	}
	raw, err := io.ReadAll(io.LimitReader(mf, maxInstallManifestBytes+1))
	if err != nil || len(raw) > maxInstallManifestBytes {
		return "", nil, false, false
	}

	var m installManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return "", nil, false, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", nil, false, false
	}
	if m.V != installManifestVersion {
		return "", nil, false, false
	}
	if !sameCleanPath(m.InstallDir, cleanDir) {
		return "", nil, false, false
	}

	exeName := nativeExeName()
	wantExe := filepath.Join(cleanDir, exeName)
	if !sameCleanPath(m.ExePath, wantExe) {
		return "", nil, false, false
	}

	if !manifestListsFile(m.Files, cleanDir, wantExe) {
		return "", nil, false, installerAcceptsManifest(cleanDir)
	}
	if _, err := os.Lstat(wantExe); os.IsNotExist(err) {
		return "", nil, false, installerAcceptsManifest(cleanDir)
	}

	if !isPrivateInstallFile(wantExe) || isReparseOrSymlinkFn(wantExe) {
		return "", nil, false, false
	}
	cleanExe, ok := validateNativeCLIBin(wantExe, runtime.GOOS)
	if !ok {
		return "", nil, false, false
	}

	if wantHash := strings.TrimSpace(m.SHA256); wantHash != "" {
		if !verifyFileSHA256(cleanExe, wantHash) {
			return "", nil, false, false
		}
	}
	// Note: companion file_hashes drift inside a verified private ACL-checked directory
	// (after isPrivateInstallDir, isPrivateInstallFile, reparse/symlink, and validateNativeCLIBin
	// all passed) is expected after `a4sx update` replaces a4sx.exe and MUST NOT mark the
	// installed CLI as damaged or unusable.

	return cleanExe, m.Files, true, false
}

func verifyFileSHA256(path, expectedHex string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(expectedHex))
	if err != nil || len(want) != sha256.Size {
		return false
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	got := h.Sum(nil)
	return subtle.ConstantTimeCompare(got, want) == 1
}
