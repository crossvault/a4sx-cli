package status

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// MissingCLINotice reports that a4sx was installed into InstallDir (a valid install-manifest.json
// exists) on Windows, but a4sx.exe is no longer present there (for example, removed by a virus scanner).
// When the running app's own folder still contains all required Windows programs (e.g. a freshly unpacked
// folder), CanInstallFromSelf is true and the UI offers "Install again". Otherwise (the usual case when
// opened from the installed folder where a4sx.exe is gone), CanInstallFromSelf is false and the UI offers
// "Open the download page" pointing to DownloadURL.
type MissingCLINotice struct {
	InstallDir         string `json:"install_dir,omitempty"`
	ExePath            string `json:"exe_path,omitempty"`
	CanInstallFromSelf bool   `json:"can_install_from_self"`
	DownloadURL        string `json:"download_url,omitempty"`
	Message            string `json:"message"`
	ButtonLabel        string `json:"button_label"`
	SwitchesNote       string `json:"switches_note,omitempty"`
}

// Overridable in unit tests so Snapshot and status tests on Linux can exercise the notice.
var (
	missingCLINoticeFn = func() *MissingCLINotice {
		return ReadMissingCLINotice("", runtime.GOOS)
	}
	missingCLIAppDirFn = defaultMissingCLIAppDir
)

func defaultMissingCLIAppDir() string {
	exe, err := install.InitialDesktopExecPath()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	return filepath.Dir(exe)
}

func sameCleanPathForOS(a, b, goos string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if goos == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func manifestListsFileForOS(files []string, dir, want, goos string) bool {
	for _, f := range files {
		fTrim := strings.TrimSpace(f)
		if fTrim == "" {
			continue
		}
		if sameCleanPathForOS(fTrim, want, goos) {
			return true
		}
		if !filepath.IsAbs(fTrim) && filepath.Base(fTrim) == fTrim && sameCleanPathForOS(filepath.Join(dir, fTrim), want, goos) {
			return true
		}
	}
	return false
}

// appDirHasAllWindowsPrograms reports whether appDir is an existing, non-symlink directory
// containing regular non-symlink copies of all four Windows desktop bundle programs.
func appDirHasAllWindowsPrograms(appDir string) bool {
	dir := strings.TrimSpace(appDir)
	if dir == "" || !filepath.IsAbs(dir) {
		return false
	}
	cleanDir := filepath.Clean(dir)
	fi, err := os.Lstat(cleanDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(cleanDir) {
		return false
	}
	for _, name := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"} {
		p := filepath.Join(cleanDir, name)
		pfi, err := os.Lstat(p)
		if err != nil || !pfi.Mode().IsRegular() || pfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(p) {
			return false
		}
	}
	return true
}

// ReadMissingCLINotice reports when a4sx.exe is missing from an installed Windows folder,
// checking the running app's own folder via missingCLIAppDirFn to decide whether "Install again"
// or "Open the download page" should be shown.
func ReadMissingCLINotice(installDir, goos string) *MissingCLINotice {
	return ReadMissingCLINoticeForAppDir(installDir, missingCLIAppDirFn(), goos)
}

// ReadMissingCLINoticeForAppDir reports when a4sx.exe is missing from an installed Windows folder.
// Returns nil when goos != "windows", when a4sx was never installed (missing folder or manifest),
// when the folder/manifest fails safety or schema checks, or when a4sx.exe is present.
func ReadMissingCLINoticeForAppDir(installDir, appDir, goos string) *MissingCLINotice {
	if goos != "windows" {
		return nil
	}
	dir := strings.TrimSpace(installDir)
	if dir == "" {
		var err error
		dir, err = DefaultInstallDir()
		if err != nil || strings.TrimSpace(dir) == "" {
			return nil
		}
	}
	if !filepath.IsAbs(dir) {
		return nil
	}
	cleanDir := filepath.Clean(dir)
	if _, err := os.Lstat(cleanDir); err != nil {
		return nil
	}
	if !isPrivateInstallDir(cleanDir) {
		return nil
	}

	manifestPath := filepath.Join(cleanDir, installManifestFileName)
	mfi, err := os.Lstat(manifestPath)
	if err != nil {
		return nil
	}
	if !mfi.Mode().IsRegular() || mfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(manifestPath) {
		return nil
	}
	mf, err := pf.OpenRegularRead(manifestPath)
	if err != nil {
		return nil
	}
	defer mf.Close()
	mfStat, err := mf.Stat()
	if err != nil || !mfStat.Mode().IsRegular() || mfStat.Size() <= 0 || mfStat.Size() > maxInstallManifestBytes {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(mf, maxInstallManifestBytes+1))
	if err != nil || len(raw) > maxInstallManifestBytes {
		return nil
	}

	var m installManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}
	if m.V != installManifestVersion {
		return nil
	}
	if !sameCleanPathForOS(m.InstallDir, cleanDir, goos) {
		return nil
	}

	wantExe := filepath.Join(cleanDir, "a4sx.exe")
	if !sameCleanPathForOS(m.ExePath, wantExe, goos) {
		return nil
	}
	if !manifestListsFileForOS(m.Files, cleanDir, wantExe, goos) {
		return nil
	}
	if _, err := os.Lstat(wantExe); os.IsNotExist(err) {
		if appDirHasAllWindowsPrograms(appDir) {
			return &MissingCLINotice{
				InstallDir:         cleanDir,
				ExePath:            wantExe,
				CanInstallFromSelf: true,
				Message:            TextMissingA4sxExeNotice,
				ButtonLabel:        TextMissingA4sxExeButton,
				SwitchesNote:       TextMissingA4sxExeSwitchesNote,
			}
		}
		return &MissingCLINotice{
			InstallDir:         cleanDir,
			ExePath:            wantExe,
			CanInstallFromSelf: false,
			DownloadURL:        DefaultDownloadPageURL,
			Message:            TextMissingA4sxExeRedownloadNotice,
			ButtonLabel:        TextMissingA4sxExeOpenDownloadButton,
			SwitchesNote:       TextMissingA4sxExeSwitchesNote,
		}
	}
	return nil
}
