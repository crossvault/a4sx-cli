package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallAllowDowngradeRefusedByDefaultAndAllowedWhenOptedIn(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "install")
	stateDir := filepath.Join(tmp, "state", "a4sx")
	keysDir := filepath.Join(stateDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cellsPath := filepath.Join(stateDir, "cells.json")
	keyPath := filepath.Join(keysDir, "cell01.key")
	prefsPath := filepath.Join(stateDir, "ui-prefs.json")
	cellsWant := `{"cells":[{"name":"cell01","mesh_id":"msh_123456","instance_id":"inst_abc"}]}` + "\n"
	keyWant := "private-key-material-must-stay-intact\n"
	prefsWant := "{\n  \"start_hidden\": true,\n  \"back_to_last_good\": true\n}\n"

	for p, body := range map[string]string{
		cellsPath: cellsWant,
		keyPath:   keyWant,
		prefsPath: prefsWant,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	reg := &memReg{}

	// 1. Install newer 4-binary bundle (CLI 1.0.2 / App 0.1.6-beta).
	newDir := filepath.Join(tmp, "src-new")
	newExe, newHashes := writeFourBinaryBundle(t, newDir, "new")
	restoreWDNew := SetExpectedWatchdogSHA256ForTest(newHashes[WatchdogExeName()])
	resNew, err := Install(InstallOptions{
		InstallDir:                installDir,
		StateDir:                  stateDir,
		SourceExe:                 newExe,
		ExpectedHashes:            newHashes,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		SourceCLIVersion:          "1.0.2",
		SourceAppVersion:          "0.1.6-beta",
		ProbeInstalledCLIVersion:  staticProbeVersion("1.0.2", nil),
		Reg:                       reg,
	})
	restoreWDNew()
	if err != nil {
		t.Fatalf("install newer bundle: %v", err)
	}
	origManifest, err := os.ReadFile(resNew.ManifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}

	// 2. Older bundle (CLI 1.0.1 / App 0.1.5-beta) with AllowDowngrade=false (default) MUST be refused.
	oldDir := filepath.Join(tmp, "src-old")
	oldExe, oldHashes := writeFourBinaryBundle(t, oldDir, "old")
	restoreWDOld := SetExpectedWatchdogSHA256ForTest(oldHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:                installDir,
		StateDir:                  stateDir,
		SourceExe:                 oldExe,
		ExpectedHashes:            oldHashes,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		SourceCLIVersion:          "1.0.1",
		SourceAppVersion:          "0.1.5-beta",
		ProbeInstalledCLIVersion:  staticProbeVersion("1.0.2", nil),
		Reg:                       reg,
	})
	restoreWDOld()
	var de *DowngradeError
	if !errors.As(err, &de) || !errors.Is(err, ErrDowngradeRefused) {
		t.Fatalf("expected DowngradeError with default AllowDowngrade=false, got %v", err)
	}
	for name, wantBody := range map[string]string{
		ExeName():         "cli-new",
		ProxyExeName():    "proxy-new",
		WatchdogExeName(): "watchdog-new",
		TrayExeName():     "mesh-new",
	} {
		if got, rerr := os.ReadFile(filepath.Join(installDir, name)); rerr != nil || string(got) != wantBody {
			t.Fatalf("newer binary %s changed after refused downgrade: got=%q err=%v want=%q", name, string(got), rerr, wantBody)
		}
	}
	if gotM, _ := os.ReadFile(resNew.ManifestPath); string(gotM) != string(origManifest) {
		t.Fatalf("manifest changed after refused downgrade")
	}

	// 3. Security invariant: even with AllowDowngrade=true, a mismatched checksum MUST still fail closed.
	badHashes := make(map[string]string, len(oldHashes))
	for k, v := range oldHashes {
		badHashes[k] = v
	}
	badHashes[ProxyExeName()] = "0000000000000000000000000000000000000000000000000000000000000000"
	restoreWDBad := SetExpectedWatchdogSHA256ForTest(oldHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:                installDir,
		StateDir:                  stateDir,
		SourceExe:                 oldExe,
		ExpectedHashes:            badHashes,
		SkipStartMenu:             true,
		AllowDowngrade:            true,
		RequireAllDesktopBinaries: true,
		SourceCLIVersion:          "1.0.1",
		SourceAppVersion:          "0.1.5-beta",
		ProbeInstalledCLIVersion:  staticProbeVersion("1.0.2", nil),
		Reg:                       reg,
	})
	restoreWDBad()
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch even with AllowDowngrade=true, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, ExeName())); string(got) != "cli-new" {
		t.Fatalf("newer binary overwritten on failed checksum with AllowDowngrade=true: %q", string(got))
	}

	// 4. Older bundle with AllowDowngrade=true replaces all 4 binaries cleanly while preserving state!
	restoreWDOld2 := SetExpectedWatchdogSHA256ForTest(oldHashes[WatchdogExeName()])
	resOld, err := Install(InstallOptions{
		InstallDir:                installDir,
		StateDir:                  stateDir,
		SourceExe:                 oldExe,
		ExpectedHashes:            oldHashes,
		SkipStartMenu:             true,
		AllowDowngrade:            true,
		RequireAllDesktopBinaries: true,
		SourceCLIVersion:          "1.0.1",
		SourceAppVersion:          "0.1.5-beta",
		ProbeInstalledCLIVersion:  staticProbeVersion("1.0.2", nil),
		Reg:                       reg,
	})
	restoreWDOld2()
	if err != nil {
		t.Fatalf("install older bundle with AllowDowngrade=true: %v", err)
	}
	for name, wantBody := range map[string]string{
		ExeName():         "cli-old",
		ProxyExeName():    "proxy-old",
		WatchdogExeName(): "watchdog-old",
		TrayExeName():     "mesh-old",
	} {
		if got, rerr := os.ReadFile(filepath.Join(installDir, name)); rerr != nil || string(got) != wantBody {
			t.Fatalf("downgraded binary %s = %q (err=%v), want %q", name, string(got), rerr, wantBody)
		}
	}
	if resOld.DesktopInstall == nil || resOld.DesktopInstall.CLIVersion != "1.0.1" || resOld.DesktopInstall.AppVersion != "0.1.5-beta" {
		t.Fatalf("desktop-install.json not updated to downgraded versions: %+v", resOld.DesktopInstall)
	}

	// Verify cells.json, key file, and ui-prefs.json are 100% untouched.
	for p, want := range map[string]string{
		cellsPath: cellsWant,
		keyPath:   keyWant,
		prefsPath: prefsWant,
	} {
		got, rerr := os.ReadFile(p)
		if rerr != nil {
			t.Fatalf("read preserved state %s: %v", p, rerr)
		}
		if string(got) != want {
			t.Fatalf("state file %s altered by downgrade:\ngot:  %q\nwant: %q", p, string(got), want)
		}
	}
}
