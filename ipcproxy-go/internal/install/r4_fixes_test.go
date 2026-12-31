package install

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIsLegacyA4sxMeshRunValue(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{`"C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx-mesh.exe" --hidden`, true},
		{`"C:\Program Files\a4sx Mesh\A4SX-MESH.EXE" --hidden`, true},
		{`"C:\Program Files\a4sx Mesh\a4sx-mesh.exe"`, true},
		{`C:\a4sx\a4sx-mesh.exe --hidden`, true},
		{`%LOCALAPPDATA%\Programs\a4sx\native\a4sx-mesh.exe --hidden`, true},
		{`"C:\Tools\other.exe" --flag`, false},
		{`"C:\Tools\other.exe" C:\a4sx-mesh.exe`, false},
		{`C:\Tools\a4sx-mesh.exe.bak --hidden`, false},
		{`C:\Tools\my-a4sx-mesh.exe`, false},
		{`"C:\a4sx\a4sx-mesh.exe`, false},
		{``, false},
		{`   `, false},
	}
	for _, tc := range cases {
		if got := isLegacyA4sxMeshRunValue(tc.val); got != tc.want {
			t.Errorf("isLegacyA4sxMeshRunValue(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

func TestLegacyA4sxMeshRunCleanup(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	srcExe, hashes := writeFourBinaryBundle(t, srcDir, "leg")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])
	defer restoreWD()

	a4sxKey := RunKeyPath + "\\" + RunValueName
	meshKey := RunKeyPath + "\\" + DesktopAutostartValueName

	// (a) Old a4sx-mesh entry only -> Install writes a4sx and deletes legacy a4sx-mesh.
	t.Run("install_old_mesh_only", func(t *testing.T) {
		reg := newMemReg()
		reg.vals[meshKey] = `"C:\Old\a4sx-mesh.exe" --hidden`
		installDir := filepath.Join(tmp, "inst-a")
		if _, err := Install(InstallOptions{
			InstallDir:      installDir,
			SourceExe:       srcExe,
			ExpectedHashes:  hashes,
			SkipStartMenu:   true,
			EnableAutostart: true,
			Reg:             reg,
		}); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if _, ok := reg.vals[a4sxKey]; !ok {
			t.Fatalf("expected %s created", a4sxKey)
		}
		if got, ok := reg.vals[meshKey]; ok {
			t.Fatalf("expected legacy %s deleted, still %q", meshKey, got)
		}
	})

	// (b) Both a4sx and a4sx-mesh entries -> Install updates a4sx and deletes legacy a4sx-mesh.
	t.Run("install_both_entries", func(t *testing.T) {
		reg := newMemReg()
		reg.vals[a4sxKey] = `"C:\Old\a4sx.exe" orchestrate`
		reg.vals[meshKey] = `"C:\Program Files\a4sx\A4SX-MESH.EXE" --hidden`
		installDir := filepath.Join(tmp, "inst-b")
		if _, err := Install(InstallOptions{
			InstallDir:      installDir,
			SourceExe:       srcExe,
			ExpectedHashes:  hashes,
			SkipStartMenu:   true,
			EnableAutostart: true,
			Reg:             reg,
		}); err != nil {
			t.Fatalf("Install: %v", err)
		}
		wantA4sx := `"` + filepath.Join(installDir, TrayExeName()) + `" --hidden --signin`
		if got := reg.vals[a4sxKey]; got != wantA4sx {
			t.Fatalf("a4sx = %q, want %q", got, wantA4sx)
		}
		if got, ok := reg.vals[meshKey]; ok {
			t.Fatalf("expected legacy %s deleted, still %q", meshKey, got)
		}
	})

	// (c) Foreign program under a4sx-mesh is left untouched on Install, DisableAutostart, and Uninstall.
	t.Run("foreign_mesh_untouched", func(t *testing.T) {
		foreignVal := `"C:\Tools\other.exe" --flag`
		reg := newMemReg()
		reg.vals[meshKey] = foreignVal
		installDir := filepath.Join(tmp, "inst-c")
		if _, err := Install(InstallOptions{
			InstallDir:      installDir,
			SourceExe:       srcExe,
			ExpectedHashes:  hashes,
			SkipStartMenu:   true,
			EnableAutostart: true,
			Reg:             reg,
		}); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if got := reg.vals[meshKey]; got != foreignVal {
			t.Fatalf("Install modified foreign a4sx-mesh: got %q, want %q", got, foreignVal)
		}

		// DisableAutostart leaves foreign a4sx-mesh alone, removes a4sx.
		if _, err := DisableAutostart(DisableAutostartOptions{
			InstallDir: installDir,
			Reg:        reg,
			TaskRunner: newMemTaskRunner(),
			TaskUserID: "S-1-5-21-1000-2000-3000-1001",
		}); err != nil {
			t.Fatalf("DisableAutostart: %v", err)
		}
		if _, ok := reg.vals[a4sxKey]; ok {
			t.Fatalf("expected a4sx removed by DisableAutostart")
		}
		if got := reg.vals[meshKey]; got != foreignVal {
			t.Fatalf("DisableAutostart modified foreign a4sx-mesh: got %q, want %q", got, foreignVal)
		}

		// Uninstall leaves foreign a4sx-mesh alone.
		if _, err := Uninstall(UninstallOptions{
			InstallDir:      installDir,
			SkipStopProxies: true,
			Reg:             reg,
			TaskRunner:      newMemTaskRunner(),
		}); err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		if got := reg.vals[meshKey]; got != foreignVal {
			t.Fatalf("Uninstall modified foreign a4sx-mesh: got %q, want %q", got, foreignVal)
		}
	})

	// (d) DisableAutostart (--no-autostart) with nothing installed removes both a4sx and legacy a4sx-mesh.
	t.Run("disable_autostart_nothing_installed", func(t *testing.T) {
		reg := newMemReg()
		missingDir := filepath.Join(tmp, "does-not-exist-yet")
		reg.vals[a4sxKey] = `"` + filepath.Join(missingDir, ExeName()) + `" orchestrate`
		reg.vals[meshKey] = `"C:\Old\a4sx-mesh.exe" --hidden`
		res, err := DisableAutostart(DisableAutostartOptions{
			InstallDir: missingDir,
			Reg:        reg,
			TaskRunner: newMemTaskRunner(),
			TaskUserID: "S-1-5-21-1000-2000-3000-1001",
		})
		if err != nil {
			t.Fatalf("DisableAutostart(nothing installed): %v", err)
		}
		if !res.RegistryRemoved {
			t.Fatalf("expected RegistryRemoved=true")
		}
		if _, ok := reg.vals[a4sxKey]; ok {
			t.Fatalf("expected a4sx removed")
		}
		if _, ok := reg.vals[meshKey]; ok {
			t.Fatalf("expected legacy a4sx-mesh removed")
		}
	})

	// (e) Uninstall removes legacy a4sx-mesh even when manifest has no RegistryValues.
	t.Run("uninstall_removes_legacy_mesh", func(t *testing.T) {
		reg := newMemReg()
		installDir := filepath.Join(tmp, "inst-e")
		if _, err := Install(InstallOptions{
			InstallDir:      installDir,
			SourceExe:       srcExe,
			ExpectedHashes:  hashes,
			SkipStartMenu:   true,
			EnableAutostart: false,
			Reg:             reg,
		}); err != nil {
			t.Fatalf("Install: %v", err)
		}
		reg.vals[meshKey] = `"C:\Legacy\a4sx-mesh.exe" --hidden`
		if _, err := Uninstall(UninstallOptions{
			InstallDir:      installDir,
			SkipStopProxies: true,
			Reg:             reg,
			TaskRunner:      newMemTaskRunner(),
		}); err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		if got, ok := reg.vals[meshKey]; ok {
			t.Fatalf("expected legacy a4sx-mesh removed on Uninstall, still %q", got)
		}
	})
}

func TestInstallRollbackPreservesRegistryValueType(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	srcExe, hashes := writeFourBinaryBundle(t, srcDir, "regtype")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])
	defer restoreWD()

	a4sxKey := RunKeyPath + "\\" + RunValueName
	meshKey := RunKeyPath + "\\" + DesktopAutostartValueName

	// 1. Both a4sx and legacy a4sx-mesh stored as REG_EXPAND_SZ -> rollback preserves exact value AND type.
	reg := newMemReg()
	origA4sx := `"%LOCALAPPDATA%\Old\a4sx-mesh.exe" --custom`
	origMesh := `"%LOCALAPPDATA%\Legacy\a4sx-mesh.exe" --hidden`
	_ = reg.SetStringWithType(RunKeyPath, RunValueName, origA4sx, RegTypeExpandSZ)
	_ = reg.SetStringWithType(RunKeyPath, DesktopAutostartValueName, origMesh, RegTypeExpandSZ)

	tr := newMemTaskRunner()
	tr.failCreate = errors.New("schtasks create failed")

	installDir := filepath.Join(tmp, "inst-expand")
	_, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 srcExe,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes[ExeName()],
			ProxyExeName():    hashes[ProxyExeName()],
			WatchdogExeName(): hashes[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       "S-1-5-21-1000-2000-3000-1001",
		Reg:              reg,
		TaskRunner:       tr,
	})
	if err == nil {
		t.Fatal("expected install error")
	}
	var rbe *InstallRollbackError
	if errors.As(err, &rbe) {
		t.Fatalf("expected clean rollback, got %v", err)
	}
	if got := reg.vals[a4sxKey]; got != origA4sx {
		t.Fatalf("a4sx value = %q, want %q", got, origA4sx)
	}
	if got := reg.types[a4sxKey]; got != RegTypeExpandSZ {
		t.Fatalf("a4sx type = %d, want REG_EXPAND_SZ (%d)", got, RegTypeExpandSZ)
	}
	if got := reg.vals[meshKey]; got != origMesh {
		t.Fatalf("a4sx-mesh value = %q, want %q", got, origMesh)
	}
	if got := reg.types[meshKey]; got != RegTypeExpandSZ {
		t.Fatalf("a4sx-mesh type = %d, want REG_EXPAND_SZ (%d)", got, RegTypeExpandSZ)
	}

	// 2. REG_SZ stays REG_SZ on rollback.
	regSZ := newMemReg()
	_ = regSZ.SetStringWithType(RunKeyPath, RunValueName, `"C:\Old\a4sx.exe" orchestrate`, RegTypeSZ)
	_, err = Install(InstallOptions{
		InstallDir:                filepath.Join(tmp, "inst-sz"),
		SourceExe:                 srcExe,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes[ExeName()],
			ProxyExeName():    hashes[ProxyExeName()],
			WatchdogExeName(): hashes[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       "S-1-5-21-1000-2000-3000-1001",
		Reg:              regSZ,
		TaskRunner:       tr,
	})
	if err == nil {
		t.Fatal("expected install error")
	}
	if got := regSZ.types[a4sxKey]; got != RegTypeSZ {
		t.Fatalf("a4sx type = %d, want REG_SZ (%d)", got, RegTypeSZ)
	}
}

func TestInstallClearsTaskManagerDisabledStartupApprovedAndRollsBack(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	srcExe, hashes := writeFourBinaryBundle(t, srcDir, "sa")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])
	defer restoreWD()

	disabledBytes := []byte{0x03, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x00}
	a4sxApprovedKey := StartupApprovedKeyPath + "\\" + RunValueName
	meshApprovedKey := StartupApprovedKeyPath + "\\" + DesktopAutostartValueName

	// 1. Failing install rolls back cleared StartupApproved\Run\a4sx bytes verbatim.
	regRB := newMemReg()
	regRB.vals[RunKeyPath+"\\"+RunValueName] = `"C:\Old\a4sx-mesh.exe" --hidden`
	_ = regRB.SetBinary(StartupApprovedKeyPath, RunValueName, disabledBytes)
	_ = regRB.SetBinary(StartupApprovedKeyPath, DesktopAutostartValueName, disabledBytes)
	trFail := newMemTaskRunner()
	trFail.failCreate = errors.New("schtasks denied")

	_, err := Install(InstallOptions{
		InstallDir:                filepath.Join(tmp, "sa-rb"),
		SourceExe:                 srcExe,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes[ExeName()],
			ProxyExeName():    hashes[ProxyExeName()],
			WatchdogExeName(): hashes[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       "S-1-5-21-1000-2000-3000-1001",
		Reg:              regRB,
		TaskRunner:       trFail,
	})
	if err == nil {
		t.Fatal("expected install error")
	}
	if !bytes.Equal(regRB.bins[a4sxApprovedKey], disabledBytes) {
		t.Fatalf("rollback failed to restore StartupApproved\\Run\\a4sx: got %x, want %x", regRB.bins[a4sxApprovedKey], disabledBytes)
	}
	if !bytes.Equal(regRB.bins[meshApprovedKey], disabledBytes) {
		t.Fatalf("unexpected change to StartupApproved\\Run\\a4sx-mesh")
	}

	// 2. Successful explicit Install clears StartupApproved\Run\a4sx so the new entry starts ON.
	regOK := newMemReg()
	regOK.vals[RunKeyPath+"\\"+RunValueName] = `"C:\Old\a4sx-mesh.exe" --hidden`
	_ = regOK.SetBinary(StartupApprovedKeyPath, RunValueName, disabledBytes)
	_ = regOK.SetBinary(StartupApprovedKeyPath, DesktopAutostartValueName, disabledBytes)
	if _, err := Install(InstallOptions{
		InstallDir:      filepath.Join(tmp, "sa-ok"),
		SourceExe:       srcExe,
		ExpectedHashes:  hashes,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             regOK,
	}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got, exists := regOK.bins[a4sxApprovedKey]; exists {
		t.Fatalf("expected StartupApproved\\Run\\a4sx cleared on explicit Install, still %x", got)
	}
	if !bytes.Equal(regOK.bins[meshApprovedKey], disabledBytes) {
		t.Fatalf("unexpected change to StartupApproved\\Run\\a4sx-mesh")
	}
}

func TestUninstallToleratesDamagedOrUnknownDesktopInstallAndRefusesSymlink(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	srcExe, hashes := writeFourBinaryBundle(t, srcDir, "dmg")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])
	defer restoreWD()

	outsideFile := filepath.Join(tmp, "outside-keep.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"damaged_json", `{corrupt json`},
		{"unknown_field", `{"v":1,"unknown_future_field":"boom","extra_files":["` + filepath.ToSlash(filepath.Join(tmp, "inst-unknown_field", ProxyExeName())) + `"]}`},
		{"out_of_scope_extra_file", `{"v":1,"extra_files":[` + `"` + filepath.ToSlash(outsideFile) + `"` + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installDir := filepath.Join(tmp, "inst-"+tc.name)
			res, err := Install(InstallOptions{
				InstallDir:       installDir,
				SourceExe:        srcExe,
				ExpectedHashes:   hashes,
				SkipStartMenu:    true,
				SourceCLIVersion: "1.0.1",
				SourceAppVersion: "0.1.4-beta",
				Reg:              newMemReg(),
			})
			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			if err := os.WriteFile(res.DesktopInstallPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			ures, err := Uninstall(UninstallOptions{
				InstallDir:      installDir,
				SkipStopProxies: true,
				Reg:             newMemReg(),
			})
			if err != nil {
				t.Fatalf("Uninstall(%s): %v", tc.name, err)
			}
			if ures.ManifestKept {
				t.Fatalf("expected clean uninstall")
			}
			proxyPath := filepath.Join(installDir, ProxyExeName())
			if _, serr := os.Stat(proxyPath); !os.IsNotExist(serr) {
				t.Fatalf("expected %s removed, stat err=%v", proxyPath, serr)
			}
			if _, serr := os.Stat(res.DesktopInstallPath); !os.IsNotExist(serr) {
				t.Fatalf("expected %s removed, stat err=%v", res.DesktopInstallPath, serr)
			}
			if _, serr := os.Stat(outsideFile); serr != nil {
				t.Fatalf("outside file must remain untouched: %v", serr)
			}
		})
	}

	// Symlink / junction in place of desktop-install.json MUST still be refused!
	t.Run("reparse_or_symlink_refused", func(t *testing.T) {
		installDir := filepath.Join(tmp, "inst-link")
		res, err := Install(InstallOptions{
			InstallDir:       installDir,
			SourceExe:        srcExe,
			ExpectedHashes:   hashes,
			SkipStartMenu:    true,
			SourceCLIVersion: "1.0.1",
			SourceAppVersion: "0.1.4-beta",
			Reg:              newMemReg(),
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		if err := os.Remove(res.DesktopInstallPath); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			targetDir := filepath.Join(tmp, "junction-target")
			if err := os.MkdirAll(targetDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
			if os.Getenv("SystemRoot") == "" {
				cmdExe = `C:\Windows\System32\cmd.exe`
			}
			cmd := exec.Command(cmdExe, "/C", "mklink", "/J", res.DesktopInstallPath, targetDir)
			if out, jerr := cmd.CombinedOutput(); jerr != nil {
				t.Fatalf("mklink /J failed: %v (%s)", jerr, out)
			}
		} else {
			if err := os.Symlink(outsideFile, res.DesktopInstallPath); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		}
		_, err = Uninstall(UninstallOptions{
			InstallDir:      installDir,
			SkipStopProxies: true,
			Reg:             newMemReg(),
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for symlink/junction desktop-install.json, got %v", err)
		}
	})
}

func TestUpdateDesktopInstallAppVersion(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "native")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatal(err)
	}

	// Missing file is a harmless no-op.
	if err := UpdateDesktopInstallAppVersion(installDir, "0.1.5-beta"); err != nil {
		t.Fatalf("missing desktop-install.json: %v", err)
	}
	desktopPath := filepath.Join(installDir, DesktopInstallFileName)
	if _, err := os.Stat(desktopPath); !os.IsNotExist(err) {
		t.Fatalf("should not create desktop-install.json when absent")
	}

	// Seed valid companion file.
	wantHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	proxyPath := filepath.Join(installDir, ProxyExeName())
	if err := WriteDesktopInstall(desktopPath, &DesktopInstall{
		V:          DesktopInstallVersion,
		CLIVersion: "1.0.1",
		AppVersion: "0.1.4-beta",
		FileHashes: map[string]string{ExeName(): wantHash},
		ExtraFiles: []string{proxyPath},
	}); err != nil {
		t.Fatal(err)
	}

	// Update app_version -> persists and preserves all other fields.
	if err := UpdateDesktopInstallAppVersion(installDir, "0.1.5-beta"); err != nil {
		t.Fatalf("UpdateDesktopInstallAppVersion: %v", err)
	}
	got, err := ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.AppVersion != "0.1.5-beta" || got.CLIVersion != "1.0.1" || got.FileHashes[ExeName()] != wantHash || !desktopInstallHasFile(got, proxyPath) {
		t.Fatalf("unexpected desktop-install.json after update: %+v", got)
	}

	// Invalid version leaves file untouched.
	if err := UpdateDesktopInstallAppVersion(installDir, "dev"); err != nil {
		t.Fatalf("dev version: %v", err)
	}
	got2, err := ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatal(err)
	}
	if got2.AppVersion != "0.1.5-beta" {
		t.Fatalf("dev version overwrote app_version: %q", got2.AppVersion)
	}
}
