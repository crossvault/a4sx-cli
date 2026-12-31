package status

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func writeAllWindowsPrograms(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("MZ-"+name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadMissingCLINotice(t *testing.T) {
	const wantInstallMsg = "a4sx.exe is missing. A virus scanner may have removed it. Install it again to connect your chats."
	const wantInstallBtn = "Install again"
	const wantRedownloadMsg = "a4sx.exe is missing. A virus scanner may have removed it. Download the app again, unpack it and open it from there. Your cells and settings stay."
	const wantRedownloadBtn = "Open the download page"
	const wantSwitchesNote = "This works again once a4sx.exe is back."

	t.Run("windows_manifest_present_exe_missing_appdir_has_all_programs", func(t *testing.T) {
		dir := t.TempDir()
		appDir := t.TempDir()
		writeAllWindowsPrograms(t, appDir)
		exePath := filepath.Join(dir, "a4sx.exe")
		writeJSONFile(t, filepath.Join(dir, "install-manifest.json"), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		got := ReadMissingCLINoticeForAppDir(dir, appDir, "windows")
		if got == nil {
			t.Fatal("ReadMissingCLINoticeForAppDir returned nil, want non-nil notice")
		}
		if !got.CanInstallFromSelf {
			t.Fatalf("CanInstallFromSelf = false, want true")
		}
		if got.Message != wantInstallMsg {
			t.Fatalf("Message = %q, want %q", got.Message, wantInstallMsg)
		}
		if got.ButtonLabel != wantInstallBtn {
			t.Fatalf("ButtonLabel = %q, want %q", got.ButtonLabel, wantInstallBtn)
		}
		if got.SwitchesNote != wantSwitchesNote {
			t.Fatalf("SwitchesNote = %q, want %q", got.SwitchesNote, wantSwitchesNote)
		}
		if got.InstallDir != dir || got.ExePath != exePath {
			t.Fatalf("paths = (%q, %q), want (%q, %q)", got.InstallDir, got.ExePath, dir, exePath)
		}
	})

	t.Run("windows_manifest_present_exe_missing_appdir_also_missing_exe", func(t *testing.T) {
		dir := t.TempDir()
		exePath := filepath.Join(dir, "a4sx.exe")
		// Simulate opening a4sx-mesh.exe from the installed folder where a4sx.exe was removed.
		for _, name := range []string{"a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("MZ"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		writeJSONFile(t, filepath.Join(dir, "install-manifest.json"), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		got := ReadMissingCLINoticeForAppDir(dir, dir, "windows")
		if got == nil {
			t.Fatal("ReadMissingCLINoticeForAppDir returned nil, want non-nil redownload notice")
		}
		if got.CanInstallFromSelf {
			t.Fatalf("CanInstallFromSelf = true, want false")
		}
		if got.Message != wantRedownloadMsg {
			t.Fatalf("Message = %q, want %q", got.Message, wantRedownloadMsg)
		}
		if got.ButtonLabel != wantRedownloadBtn {
			t.Fatalf("ButtonLabel = %q, want %q", got.ButtonLabel, wantRedownloadBtn)
		}
		if got.DownloadURL != DefaultDownloadPageURL {
			t.Fatalf("DownloadURL = %q, want %q", got.DownloadURL, DefaultDownloadPageURL)
		}
		if got.SwitchesNote != wantSwitchesNote {
			t.Fatalf("SwitchesNote = %q, want %q", got.SwitchesNote, wantSwitchesNote)
		}
	})

	t.Run("windows_manifest_present_exe_missing_appdir_missing_companion", func(t *testing.T) {
		dir := t.TempDir()
		appDir := t.TempDir()
		// a4sx.exe exists in appDir, but a4sx-watchdog.exe is missing -> cannot install from self.
		for _, name := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-mesh.exe"} {
			if err := os.WriteFile(filepath.Join(appDir, name), []byte("MZ"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		exePath := filepath.Join(dir, "a4sx.exe")
		writeJSONFile(t, filepath.Join(dir, "install-manifest.json"), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		got := ReadMissingCLINoticeForAppDir(dir, appDir, "windows")
		if got == nil || got.CanInstallFromSelf {
			t.Fatalf("incomplete appDir = %+v, want redownload notice (CanInstallFromSelf=false)", got)
		}
		if got.Message != wantRedownloadMsg || got.ButtonLabel != wantRedownloadBtn || got.DownloadURL != DefaultDownloadPageURL {
			t.Fatalf("incomplete appDir notice = %+v", got)
		}
	})

	t.Run("windows_manifest_present_exe_exists", func(t *testing.T) {
		dir := t.TempDir()
		exePath := filepath.Join(dir, "a4sx.exe")
		if err := os.WriteFile(exePath, []byte("MZ"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(dir, "install-manifest.json"), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "windows"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir with existing a4sx.exe = %+v, want nil", got)
		}
	})

	t.Run("never_installed_missing_dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "not-installed")
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "windows"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir on missing dir = %+v, want nil", got)
		}
	})

	t.Run("never_installed_no_manifest", func(t *testing.T) {
		dir := t.TempDir()
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "windows"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir without manifest = %+v, want nil", got)
		}
	})

	t.Run("non_windows_ignored", func(t *testing.T) {
		dir := t.TempDir()
		exePath := filepath.Join(dir, "a4sx.exe")
		writeJSONFile(t, filepath.Join(dir, "install-manifest.json"), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "linux"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir on linux = %+v, want nil", got)
		}
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "darwin"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir on darwin = %+v, want nil", got)
		}
	})

	t.Run("corrupt_manifest_fail_closed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "install-manifest.json"), []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := ReadMissingCLINoticeForAppDir(dir, dir, "windows"); got != nil {
			t.Fatalf("ReadMissingCLINoticeForAppDir on corrupt manifest = %+v, want nil", got)
		}
	})
}

func TestSnapshotIncludesMissingCLINotice(t *testing.T) {
	orig := missingCLINoticeFn
	t.Cleanup(func() { missingCLINoticeFn = orig })
	want := &MissingCLINotice{
		InstallDir:         `C:\Users\alice\AppData\Local\Programs\a4sx\native`,
		ExePath:            `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`,
		CanInstallFromSelf: false,
		DownloadURL:        DefaultDownloadPageURL,
		Message:            TextMissingA4sxExeRedownloadNotice,
		ButtonLabel:        TextMissingA4sxExeOpenDownloadButton,
		SwitchesNote:       TextMissingA4sxExeSwitchesNote,
	}
	missingCLINoticeFn = func() *MissingCLINotice { return want }

	snap := TakeInDir(Amdx{}, t.TempDir(), t.TempDir(), defaultLoopbackClient)
	if snap.MissingCLINotice == nil {
		t.Fatal("Snapshot.MissingCLINotice is nil, want populated")
	}
	if snap.MissingCLINotice.Message != TextMissingA4sxExeRedownloadNotice ||
		snap.MissingCLINotice.ButtonLabel != TextMissingA4sxExeOpenDownloadButton ||
		snap.MissingCLINotice.DownloadURL != DefaultDownloadPageURL ||
		snap.MissingCLINotice.SwitchesNote != TextMissingA4sxExeSwitchesNote {
		t.Fatalf("Snapshot.MissingCLINotice = %+v", snap.MissingCLINotice)
	}
}

func TestReinstallFromUnpackedFolderPreservesCellsKeysAndSettings(t *testing.T) {
	base := t.TempDir()
	stateHome := filepath.Join(base, "state")
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)
	stateRoot := filepath.Join(stateHome, "a4sx")

	// Seed cells, keys, and settings with exact known bytes.
	preserved := map[string][]byte{
		filepath.Join(stateRoot, "cells.json"):                                                []byte("{\"v\":1,\"cells\":[{\"name\":\"cell01\",\"instance_id\":\"ins_KeepMe01\"}]}\n"),
		filepath.Join(stateRoot, "cells", "cell01", "state.json"):                             []byte("{\"cell\":\"cell01\",\"keep\":true}\n"),
		filepath.Join(stateRoot, "keys", "cell01", "mesh", "msh_0123456789abcdef", "key.jwk"): []byte("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"kept\"}\n"),
		filepath.Join(stateRoot, "config.json"):                                               []byte("{\"theme\":\"dark\",\"custom\":42}\n"),
		filepath.Join(stateRoot, "ui-prefs.json"):                                             []byte("{\"v\":1,\"back_to_last_good\":true}\n"),
	}
	for p, content := range preserved {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Create existing installDir with manifest and missing CLI binary.
	installDir := filepath.Join(base, "installed-native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exeInInstall := filepath.Join(installDir, install.ExeName())
	writeJSONFile(t, filepath.Join(installDir, install.ManifestFileName), map[string]any{
		"v":           1,
		"install_dir": installDir,
		"exe_path":    exeInInstall,
		"files":       []string{exeInInstall},
	})

	// Create freshly unpacked folder with all 4 binaries + matching pins.
	unpackedDir := filepath.Join(base, "unpacked-app")
	if err := os.MkdirAll(unpackedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shaOf := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	cliBytes := []byte("#!/bin/sh\necho a4sx 1.0.7\n")
	proxyBytes := []byte("proxy-bin-content")
	wdBytes := []byte("watchdog-bin-content")
	trayBytes := []byte("tray-bin-content")
	for name, data := range map[string][]byte{
		install.ExeName():         cliBytes,
		install.ProxyExeName():    proxyBytes,
		install.WatchdogExeName(): wdBytes,
		install.TrayExeName():     trayBytes,
	} {
		if err := os.WriteFile(filepath.Join(unpackedDir, name), data, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	disableTask := false
	installer := &DesktopInstaller{
		ExecPathFn:         func() (string, error) { return filepath.Join(unpackedDir, install.TrayExeName()), nil },
		InstallDir:         installDir,
		SourceCLIVersion:   "1.0.7",
		SourceAppVersionFn: func() string { return "0.1.7" },
		PinsFn: func() BundledPins {
			return BundledPins{
				CLI:      shaOf(cliBytes),
				Proxy:    shaOf(proxyBytes),
				Watchdog: shaOf(wdBytes),
			}
		},
		IsTrustedDirFn:     func(string) bool { return true },
		SkipStartMenu:      true,
		EnableWatchdogTask: &disableTask,
		Reg:                &memInstallReg{},
	}
	res := installer.InstallAndEnableAutostart(context.Background())
	if !res.OK {
		t.Fatalf("reinstall failed: %+v", res)
	}
	if _, err := os.Stat(exeInInstall); err != nil {
		t.Fatalf("expected reinstalled CLI at %s: %v", exeInInstall, err)
	}

	// Verify every cell, key, and settings file is byte-for-byte identical.
	for p, want := range preserved {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("expected preserved file %s to remain: %v", p, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("preserved file %s changed!\ngot:  %q\nwant: %q", p, got, want)
		}
	}
}
