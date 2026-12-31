package install

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

const (
	// DesktopInstallVersion is the schema version of desktop-install.json.
	DesktopInstallVersion = 1

	// DesktopInstallFileName is the companion metadata file stored beside install-manifest.json
	// so install-manifest.json stays 100% compatible with released CLI 1.0.1/1.0.2 parsers.
	DesktopInstallFileName = "desktop-install.json"

	// Offline, but the first start of a new program can take long: virus scanners look at it first.
	installedCLIProbeTimeout = 20 * time.Second
)

// DesktopInstall stores desktop bundle metadata (versions, SHA-256 digests, the 4th
// binary a4sx-ipc-proxy[.exe], and optional recovery starter metadata) separately from
// install-manifest.json.
//
// Compatibility invariant: pre-#4016 decoders parse desktop-install.json without
// DisallowUnknownFields (ignoring unknown top-level keys) while validating ExtraFiles
// against a4sx-ipc-proxy[.exe] only and FileHashes against the 4 core binaries only.
// Keep a4sx-recover[.exe] strictly in RecoverFile / RecoverSHA256 — never in ExtraFiles
// or FileHashes.
type DesktopInstall struct {
	V             int               `json:"v"`
	CLIVersion    string            `json:"cli_version,omitempty"`
	AppVersion    string            `json:"app_version,omitempty"`
	FileHashes    map[string]string `json:"file_hashes,omitempty"`
	ExtraFiles    []string          `json:"extra_files,omitempty"`
	RecoverFile   string            `json:"recover_file,omitempty"`
	RecoverSHA256 string            `json:"recover_sha256,omitempty"`
}

func (d *DesktopInstall) isEmpty() bool {
	if d == nil {
		return true
	}
	return d.CLIVersion == "" &&
		d.AppVersion == "" &&
		len(d.FileHashes) == 0 &&
		len(d.ExtraFiles) == 0 &&
		d.RecoverFile == "" &&
		d.RecoverSHA256 == ""
}

func desktopInstallHasFile(d *DesktopInstall, target string) bool {
	if d == nil {
		return false
	}
	if d.RecoverFile != "" && sameCleanPath(d.RecoverFile, target) {
		return true
	}
	for _, f := range d.ExtraFiles {
		if sameCleanPath(f, target) {
			return true
		}
	}
	return false
}

// ValidateDesktopInstallScope strictly validates every field in d against the closed allowlist
// for installDir: ExtraFiles may only reference <installDir>/a4sx-ipc-proxy[.exe], FileHashes
// may only reference the 4 core binary basenames with 64-hex lowercase SHA-256 digests,
// RecoverFile (if set) may only reference <installDir>/a4sx-recover[.exe], and RecoverSHA256
// (if set) must be a 64-hex lowercase SHA-256 digest.
func ValidateDesktopInstallScope(d *DesktopInstall, installDir string) error {
	if d == nil || d.V != DesktopInstallVersion || installDir == "" {
		return ErrManifestInvalid
	}
	absInstall, err := filepath.Abs(installDir)
	if err != nil {
		return ErrManifestInvalid
	}
	wantProxyExe := filepath.Join(absInstall, ProxyExeName())
	wantRecoverExe := filepath.Join(absInstall, RecoverExeName())
	for _, f := range d.ExtraFiles {
		if !sameCleanPath(f, wantProxyExe) {
			return fmt.Errorf("%w: extra_file %q outside allowlist", ErrManifestInvalid, f)
		}
	}
	for name, digest := range d.FileHashes {
		if !isAllowedBinaryBaseName(name) || !isValidLowerHexSHA256(digest) {
			return fmt.Errorf("%w: file_hash %q invalid", ErrManifestInvalid, name)
		}
	}
	if d.RecoverFile != "" && !sameCleanPath(d.RecoverFile, wantRecoverExe) {
		return fmt.Errorf("%w: recover_file %q outside allowlist", ErrManifestInvalid, d.RecoverFile)
	}
	if d.RecoverSHA256 != "" && !isValidLowerHexSHA256(d.RecoverSHA256) {
		return fmt.Errorf("%w: recover_sha256 invalid", ErrManifestInvalid)
	}
	return nil
}

// WriteDesktopInstall atomically writes d to path using a private temporary file (0600 on Unix,
// protected owner-only DACL on Windows), refusing symlinks/reparse points.
func WriteDesktopInstall(path string, d *DesktopInstall) error {
	if d == nil || d.V != DesktopInstallVersion {
		return ErrManifestInvalid
	}
	if isReparseOrSymlink(path) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	tmp, err := createPrivateTemp(dir, "a4sx-desktop-install-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := pf.Replace(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// UpdateDesktopInstallAppVersion atomically updates app_version in an existing, valid,
// regular desktop-install.json inside installDir (refusing symlinks/reparse points and
// leaving non-companion installs untouched).
func UpdateDesktopInstallAppVersion(installDir, newAppVersion string) error {
	return UpdateDesktopInstallAfterSwap(installDir, newAppVersion, nil)
}

// UpdateDesktopInstallAfterSwap atomically updates app_version (when valid) and core-binary
// file_hashes in an existing, valid, regular desktop-install.json inside installDir,
// preserving cli_version, extra_files, recover_file, and recover_sha256 untouched.
// Never creates desktop-install.json if absent and never adds a4sx-recover to file_hashes.
func UpdateDesktopInstallAfterSwap(installDir, newAppVersion string, fileHashes map[string]string) error {
	if strings.TrimSpace(installDir) == "" {
		return nil
	}
	normApp := ""
	if v := strings.TrimSpace(newAppVersion); v != "" && v != "0.0.0-target" {
		normApp = normalizeInstallVersion(v)
	}
	if normApp == "" && len(fileHashes) == 0 {
		return nil
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absDir) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, absDir)
	}
	desktopPath := filepath.Join(absDir, DesktopInstallFileName)
	d, err := ReadDesktopInstall(desktopPath)
	if err != nil {
		if err == ErrManifestMissing {
			return nil
		}
		return err
	}
	if err := ValidateDesktopInstallScope(d, absDir); err != nil {
		return err
	}
	changed := false
	if normApp != "" && d.AppVersion != normApp {
		d.AppVersion = normApp
		changed = true
	}
	if len(fileHashes) > 0 && d.FileHashes != nil {
		for rawName, rawDigest := range fileHashes {
			base := filepath.Base(filepath.FromSlash(rawName))
			digest := strings.ToLower(strings.TrimSpace(rawDigest))
			if !isAllowedBinaryBaseName(base) || !isValidLowerHexSHA256(digest) {
				continue
			}
			if d.FileHashes[base] != digest {
				d.FileHashes[base] = digest
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	return WriteDesktopInstall(desktopPath, d)
}

// ReadDesktopInstall loads desktop-install.json, refusing symlinks, reparse points, oversized files, and trailing
// tokens. Fields it doesn't know are ignored: a later version may add some, and its record must still count.
// Callers check the known ones with ValidateDesktopInstallScope.
func ReadDesktopInstall(path string) (*DesktopInstall, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrManifestMissing
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrManifestMissing
		}
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	if fi.Size() > maxManifestBytes {
		return nil, ErrManifestInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxManifestBytes {
		return nil, ErrManifestInvalid
	}
	var d DesktopInstall
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrManifestInvalid
	}
	if d.V != DesktopInstallVersion {
		return nil, ErrManifestInvalid
	}
	return &d, nil
}

var (
	ansiSeqRE = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	semverRE  = regexp.MustCompile(`(?:^|[^0-9A-Za-z.-])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)(?:$|[^0-9A-Za-z.-])`)
)

// ExtractVersionString extracts a strict SemVer 2.0.0 version string from CLI --version output.
func ExtractVersionString(raw string) string {
	clean := strings.TrimSpace(ansiSeqRE.ReplaceAllString(raw, ""))
	if clean == "" {
		return ""
	}
	for _, ln := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if m := semverRE.FindStringSubmatch(t); m != nil {
			return normalizeInstallVersion(m[1])
		}
		break
	}
	return ""
}

func safeProbeEnv() []string {
	if runtime.GOOS == "windows" {
		var env []string
		for _, k := range []string{"SystemRoot", "WINDIR", "SystemDrive", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	return []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
}

// probeInstalledCLIVersion executes exePath __version-plain directly ONLY after folder and file
// ACL/reparse/owner checks pass, using a bounded timeout and minimal safe environment.
// Never --version: that one also asks the server, and hangs without a network.
func probeInstalledCLIVersion(ctx context.Context, exePath string) (string, error) {
	if err := validateTaskExeSecurity(exePath); err != nil {
		return "", fmt.Errorf("%w: %v", ErrVersionUnknown, err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, installedCLIProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, exePath, update.SelfCheckArg)
	cmd.Dir = filepath.Dir(exePath)
	cmd.Env = safeProbeEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w: probe_failed: %v", ErrVersionUnknown, err)
	}
	ver := ExtractVersionString(string(out))
	if ver == "" {
		return "", fmt.Errorf("%w: unparseable_version", ErrVersionUnknown)
	}
	return ver, nil
}
