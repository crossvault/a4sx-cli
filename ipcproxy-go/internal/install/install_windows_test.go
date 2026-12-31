//go:build windows

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func assertProtectedPrivateDACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	sddl := sd.String()
	// Protected DACL must have D:P (SE_DACL_PROTECTED) so parent ACEs cannot inherit in.
	if !strings.Contains(sddl, "D:P(") && !strings.Contains(sddl, "D:PAI(") {
		t.Fatalf("path %s does not have protected DACL (D:P): %s", path, sddl)
	}
	// Must not grant Everyone (WD), Users (BU), or Authenticated Users (AU).
	for _, bad := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(sddl, bad) {
			t.Fatalf("path %s DACL grants broad principal %s: %s", path, bad, sddl)
		}
	}
}

func TestWindowsInstallProtectedDACL(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-dacl-test"))
	installDir := filepath.Join(tmp, "Programs", "a4sx")

	res, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	assertProtectedPrivateDACL(t, res.InstallDir)
	assertProtectedPrivateDACL(t, res.ExePath)
	assertProtectedPrivateDACL(t, res.ManifestPath)
}

func TestWindowsUninstallKeepsReducedManifestWhenExeInUse(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-running-exe"))
	installDir := filepath.Join(tmp, "Programs", "a4sx")

	res, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	// Open the installed exe with share-mode 0 (no delete sharing) to simulate a running binary.
	p16, err := windows.UTF16PtrFromString(res.ExePath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile lock: %v", err)
	}

	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		SkipStopProxies: true,
		Reg:             newMemReg(),
	})
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("Uninstall while exe in use: %v", err)
	}
	if len(ures.KeptInUse) != 1 || ures.KeptInUse[0] != res.ExePath {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected exe in KeptInUse, got %v", ures.KeptInUse)
	}
	if !ures.ManifestKept {
		_ = windows.CloseHandle(h)
		t.Fatal("expected reduced manifest kept when exe is in use")
	}
	if _, err := os.Stat(res.ManifestPath); err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("reduced manifest missing: %v", err)
	}

	// Release the handle and verify a follow-up Uninstall finishes cleanly.
	_ = windows.CloseHandle(h)
	ures2, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		SkipStopProxies: true,
		Reg:             newMemReg(),
	})
	if err != nil {
		t.Fatalf("follow-up Uninstall: %v", err)
	}
	if ures2.ManifestKept || len(ures2.KeptInUse) != 0 {
		t.Fatalf("expected clean follow-up uninstall, got kept=%v manifestKept=%v", ures2.KeptInUse, ures2.ManifestKept)
	}
	if _, err := os.Stat(res.ExePath); !os.IsNotExist(err) {
		t.Fatalf("expected exe removed on follow-up uninstall, stat err=%v", err)
	}
	if _, err := os.Stat(res.ManifestPath); !os.IsNotExist(err) {
		t.Fatalf("expected manifest removed on follow-up uninstall, stat err=%v", err)
	}
}

func TestWindowsDefaultInstallUsesNativeSubdirAndNeverShadowsCmdLaunchers(t *testing.T) {
	// Binding rule: default Windows install dir MUST be
	// %LOCALAPPDATA%\Programs\a4sx\native\ (off PATH) so a4sx.exe never shadows
	// Programs\a4sx\a4sx.cmd or amdx.cmd under PATHEXT (.EXE before .CMD).
	tmp := t.TempDir()
	localAppData := filepath.Join(tmp, "LocalAppData")
	t.Setenv("LOCALAPPDATA", localAppData)

	programsA4sx := filepath.Join(localAppData, "Programs", "a4sx")
	if err := os.MkdirAll(programsA4sx, 0o700); err != nil {
		t.Fatalf("mkdir Programs\\a4sx: %v", err)
	}
	a4sxCmd := filepath.Join(programsA4sx, "a4sx.cmd")
	amdxCmd := filepath.Join(programsA4sx, "amdx.cmd")
	cmdContentA := []byte("@echo off\r\nREM python launcher a4sx.cmd\r\n")
	cmdContentB := []byte("@echo off\r\nREM python launcher amdx.cmd\r\n")
	if err := os.WriteFile(a4sxCmd, cmdContentA, 0o600); err != nil {
		t.Fatalf("write a4sx.cmd: %v", err)
	}
	if err := os.WriteFile(amdxCmd, cmdContentB, 0o600); err != nil {
		t.Fatalf("write amdx.cmd: %v", err)
	}

	pathBefore := os.Getenv("PATH")
	reg := newMemReg()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-native-exe"))

	res, err := Install(InstallOptions{
		// Leave InstallDir empty to test DefaultInstallDir().
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           reg,
	})
	if err != nil {
		t.Fatalf("Install (default dir): %v", err)
	}

	wantDir := filepath.Join(programsA4sx, "native")
	if !sameCleanPath(res.InstallDir, wantDir) {
		t.Fatalf("DefaultInstallDir = %q, want %q", res.InstallDir, wantDir)
	}
	if !sameCleanPath(res.ExePath, filepath.Join(wantDir, "a4sx.exe")) {
		t.Fatalf("ExePath = %q, want %q", res.ExePath, filepath.Join(wantDir, "a4sx.exe"))
	}

	// No a4sx.exe may appear directly in Programs\a4sx\.
	if _, err := os.Stat(filepath.Join(programsA4sx, "a4sx.exe")); !os.IsNotExist(err) {
		t.Fatalf("a4sx.exe must NEVER be placed directly in Programs\\a4sx\\ (shadows a4sx.cmd)")
	}

	// PATH must remain completely unchanged and no registry PATH entry written.
	if os.Getenv("PATH") != pathBefore {
		t.Fatalf("Install mutated PATH: before=%q after=%q", pathBefore, os.Getenv("PATH"))
	}
	if len(reg.vals) != 0 {
		t.Fatalf("Install must not write registry values when autostart is off: %v", reg.vals)
	}

	// Programs\a4sx\a4sx.cmd and amdx.cmd must be untouched after Install AND after Uninstall.
	if got, err := os.ReadFile(a4sxCmd); err != nil || string(got) != string(cmdContentA) {
		t.Fatalf("a4sx.cmd modified by Install: err=%v", err)
	}
	if got, err := os.ReadFile(amdxCmd); err != nil || string(got) != string(cmdContentB) {
		t.Fatalf("amdx.cmd modified by Install: err=%v", err)
	}

	if _, err := Uninstall(UninstallOptions{
		// Leave InstallDir empty to test DefaultInstallDir() on Uninstall too.
		SkipStopProxies: true,
		Reg:             reg,
	}); err != nil {
		t.Fatalf("Uninstall (default dir): %v", err)
	}
	if got, err := os.ReadFile(a4sxCmd); err != nil || string(got) != string(cmdContentA) {
		t.Fatalf("a4sx.cmd modified/removed by Uninstall: err=%v", err)
	}
	if got, err := os.ReadFile(amdxCmd); err != nil || string(got) != string(cmdContentB) {
		t.Fatalf("amdx.cmd modified/removed by Uninstall: err=%v", err)
	}
}

func TestWindowsInstallInPlaceSucceedsWhileBinariesLocked(t *testing.T) {
	tmp := t.TempDir()
	stageDir := filepath.Join(tmp, "stage")
	if err := ensurePrivateDir(stageDir); err != nil {
		t.Fatalf("ensurePrivateDir(stageDir): %v", err)
	}
	srcExe := filepath.Join(stageDir, ExeName())
	if err := os.WriteFile(srcExe, []byte("a4sx-win-in-place"), 0o700); err != nil {
		t.Fatalf("write srcExe: %v", err)
	}
	wdPayload := []byte("a4sx-watchdog-win-in-place")
	srcWatchdog := filepath.Join(stageDir, WatchdogExeName())
	if err := os.WriteFile(srcWatchdog, wdPayload, 0o700); err != nil {
		t.Fatalf("write srcWatchdog: %v", err)
	}
	prevStamp := expectedWatchdogSHA256
	expectedWatchdogSHA256 = testSHA256Hex(wdPayload)
	t.Cleanup(func() { expectedWatchdogSHA256 = prevStamp })

	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	reg := newMemReg()
	res1, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           reg,
	})
	if err != nil {
		t.Fatalf("initial Install: %v", err)
	}

	// Lock BOTH a4sx.exe and a4sx-watchdog.exe with FILE_SHARE_READ only (no FILE_SHARE_DELETE)
	// to simulate running Windows binaries when invoking `native\a4sx.exe install --autostart` in-place.
	lockReadOnly := func(path string) windows.Handle {
		t.Helper()
		p16, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatalf("UTF16PtrFromString(%s): %v", path, err)
		}
		h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatalf("CreateFile(%s): %v", path, err)
		}
		t.Cleanup(func() { _ = windows.CloseHandle(h) })
		return h
	}
	lockReadOnly(res1.ExePath)
	lockReadOnly(filepath.Join(installDir, WatchdogExeName()))

	res2, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       res1.ExePath,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             reg,
	})
	if err != nil {
		t.Fatalf("in-place Install while binaries locked failed: %v", err)
	}
	regKey := RunKeyPath + "\\" + RunValueName
	if got, want := reg.vals[regKey], `"`+res2.ExePath+`" orchestrate`; got != want {
		t.Fatalf("HKCU Run value = %q, want %q", got, want)
	}
}

// Another program that holds the old file (a backup, a scanner) is never called a running a4sx, whatever it shares.
func TestWindowsAHeldFileIsNotCalledARunningProgram(t *testing.T) {
	const r, w, d = windows.FILE_SHARE_READ, windows.FILE_SHARE_WRITE, windows.FILE_SHARE_DELETE
	hold := func(t *testing.T, p string, share uint32) {
		p16, err := windows.UTF16PtrFromString(p)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(p16, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = windows.CloseHandle(h) })
	}
	for _, share := range []uint32{0, r, r | d, r | w, r | w | d} {
		p := filepath.Join(t.TempDir(), "a4sx.exe.prev")
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		hold(t, p, share)
		if runs, look := programRunsFrom(p); runs || look.Alone != int(windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("share %d: %v %+v", share, runs, look)
		}
	}
	// Both at once: a4sx can't tell, so it doesn't say it.
	p := filepath.Join(t.TempDir(), "a4sx.exe.prev.exe")
	if err := os.WriteFile(p, testProgram(t), 0o700); err != nil {
		t.Fatal(err)
	}
	startOld(t, p)
	hold(t, p, r|d)
	if runs, look := programRunsFrom(p); runs {
		t.Fatalf("held and running: %+v", look)
	}
}

func TestFileProductVersion(t *testing.T) {
	if got := fileProductVersion(filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")); got == "" {
		t.Fatal("no product version read from notepad.exe")
	}
	plain := filepath.Join(t.TempDir(), "plain.exe")
	if err := os.WriteFile(plain, []byte("no resource"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := fileProductVersion(plain); got != "" {
		t.Fatalf("version of a file without one = %q", got)
	}
	if got := fileProductVersion(plain + ".missing"); got != "" {
		t.Fatalf("version of a missing file = %q", got)
	}
}

// While a file stays, a manifest stays with which the next uninstall finishes, whichever a4sx.exe starts it.
func TestUninstallKeepsTheManifestWhileAFileStays(t *testing.T) {
	for name, held := range map[string][]string{
		"the desktop record":                 {DesktopInstallFileName},
		"the old a4sx.exe of an update":      {ExeName() + ".prev"},
		"the old app of an update":           {TrayExeName() + ".prev"},
		"the old proxy of an update":         {ProxyExeName() + ".prev"},
		"the old watchdog and the record":    {WatchdogExeName() + ".prev", DesktopInstallFileName},
		"the proxy and the record":           {ProxyExeName(), DesktopInstallFileName},
		"a4sx.exe, which started it, itself": {ExeName()},
		"a4sx.exe and the record":            {ExeName(), DesktopInstallFileName},
		"the manifest":                       {ManifestFileName},
	} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			srcExe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "unzipped"), "v1")
			defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
			dir := filepath.Join(tmp, "Programs", "a4sx", "native")
			reg, tr := newMemReg(), newMemTaskRunner()
			if _, err := Install(InstallOptions{
				InstallDir: dir, SourceExe: srcExe, SkipStartMenu: true, EnableAutostart: true, EnableWatchdogTask: true, RequireAllDesktopBinaries: true, ExpectedHashes: hashes,
				SourceCLIVersion: "1.0.4", SourceAppVersion: "0.1.6-beta", TaskUserID: "S-1-5-21-1-2-3-1001", Reg: reg, TaskRunner: tr, AgyHomeDir: tmp,
			}); err != nil {
				t.Fatalf("Install: %v", err)
			}
			uninstall := func() *UninstallResult {
				t.Helper()
				res, err := Uninstall(UninstallOptions{InstallDir: dir, SkipStopProxies: true, Reg: reg, TaskRunner: tr, AgyHomeDir: tmp})
				if err != nil {
					t.Fatalf("Uninstall: %v", err)
				}
				return res
			}
			var release []windows.Handle
			for _, n := range held {
				p := filepath.Join(dir, n)
				if strings.HasSuffix(n, ".prev") {
					if err := os.WriteFile(p, []byte("old"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				p16, err := windows.UTF16PtrFromString(p)
				if err != nil {
					t.Fatal(err)
				}
				// Others may read and write it, but not delete or replace it, like a running program or a scanner.
				h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
				if err != nil {
					t.Fatal(err)
				}
				release = append(release, h)
			}
			for range 2 { // a second try while the file is still held changes nothing
				res := uninstall()
				if len(res.KeptInUse) != len(held) {
					t.Errorf("kept %v, want %v", res.KeptInUse, held)
				}
				m, err := ReadManifest(filepath.Join(dir, ManifestFileName))
				if err != nil {
					t.Fatalf("files stay, but no manifest: %v", err)
				}
				if err := ValidateManifestScope(m, ManifestScope{InstallDir: dir}); err != nil {
					t.Fatal(err)
				}
			}
			for _, h := range release {
				_ = windows.CloseHandle(h)
			}
			if res := uninstall(); len(res.KeptInUse) != 0 || res.ManifestKept {
				t.Fatalf("last uninstall kept %v", res.KeptInUse)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				es, _ := os.ReadDir(dir)
				t.Fatalf("the program folder must be gone: %v %v", err, es)
			}
		})
	}
}
