package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failingReg struct {
	*memReg
	setErr error
	delErr error
}

func (f *failingReg) SetString(keyPath, name, value string) error {
	if f.setErr != nil {
		return f.setErr
	}
	return f.memReg.SetString(keyPath, name, value)
}

func (f *failingReg) SetStringWithType(keyPath, name, value string, valType uint32) error {
	if f.setErr != nil {
		return f.setErr
	}
	return f.memReg.SetStringWithType(keyPath, name, value, valType)
}

func (f *failingReg) SetBinary(keyPath, name string, data []byte) error {
	if f.setErr != nil {
		return f.setErr
	}
	return f.memReg.SetBinary(keyPath, name, data)
}

func (f *failingReg) DeleteValue(keyPath, name string) error {
	if f.delErr != nil {
		return f.delErr
	}
	return f.memReg.DeleteValue(keyPath, name)
}

func staticProbeVersion(ver string, err error) func(context.Context, string) (string, error) {
	return func(context.Context, string) (string, error) {
		return ver, err
	}
}

func writeFourBinaryBundle(t *testing.T, dir, tag string) (cliPath string, hashes map[string]string) {
	t.Helper()
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatalf("ensurePrivateDir(%s): %v", dir, err)
	}
	files := map[string][]byte{
		ExeName():         []byte("cli-" + tag),
		ProxyExeName():    []byte("proxy-" + tag),
		WatchdogExeName(): []byte("watchdog-" + tag),
		TrayExeName():     []byte("mesh-" + tag),
	}
	hashes = make(map[string]string, len(files))
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o700); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(sum[:])
	}
	return filepath.Join(dir, ExeName()), hashes
}

// legacyManifest101 mirrors the EXACT (CLI 1.0.1/1.0.2) Manifest struct.
type legacyManifest101 struct {
	V                 int             `json:"v"`
	InstalledAt       string          `json:"installed_at"`
	InstallDir        string          `json:"install_dir"`
	ExePath           string          `json:"exe_path"`
	Files             []string        `json:"files"`
	ShortcutPath      string          `json:"shortcut_path,omitempty"`
	PluginDir         string          `json:"plugin_dir,omitempty"`
	MarketplaceDir    string          `json:"marketplace_dir,omitempty"`
	PluginRegistered  bool            `json:"plugin_registered,omitempty"`
	PluginPreExisting bool            `json:"plugin_pre_existing,omitempty"`
	RegistryValues    []RegistryEntry `json:"registry_values,omitempty"`
	ScheduledTask     string          `json:"scheduled_task,omitempty"`
}

func TestInstallAllFourBinariesAndUninstallLeavesNothing(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	srcExe, hashes := writeFourBinaryBundle(t, srcDir, "v1")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])
	defer restoreWD()

	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	smDir := filepath.Join(tmp, "StartMenu")
	reg := newMemReg()
	tr := newMemTaskRunner()

	res, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 srcExe,
		StartMenuDir:              smDir,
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
		CreateShortcut: func(lnk, target string) error {
			if err := os.MkdirAll(filepath.Dir(lnk), 0o700); err != nil {
				return err
			}
			return os.WriteFile(lnk, []byte(target), 0o600)
		},
	})
	if err != nil {
		t.Fatalf("Install(4 binaries): %v", err)
	}

	// Verify install-manifest.json strictly parses under CLI 1.0.1/1.0.2 DisallowUnknownFields
	// and does NOT contain a4sx-ipc-proxy[.exe] in files.
	rawM, err := os.ReadFile(res.ManifestPath)
	if err != nil {
		t.Fatalf("read install-manifest.json: %v", err)
	}
	var leg legacyManifest101
	dec := json.NewDecoder(bytes.NewReader(rawM))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&leg); err != nil {
		t.Fatalf("CLI 1.0.1/1.0.2 strict ReadManifest failed on install-manifest.json: %v\nraw=%s", err, rawM)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("trailing JSON in install-manifest.json")
	}
	wantExe := filepath.Join(installDir, ExeName())
	wantProxy := filepath.Join(installDir, ProxyExeName())
	wantWD := filepath.Join(installDir, WatchdogExeName())
	wantTray := filepath.Join(installDir, TrayExeName())
	for _, f := range leg.Files {
		if sameCleanPath(f, wantProxy) {
			t.Fatalf("install-manifest.json MUST NOT contain %s (breaks CLI 1.0.1/1.0.2): %v", wantProxy, leg.Files)
		}
		if !sameCleanPath(f, wantExe) && !sameCleanPath(f, wantTray) && !sameCleanPath(f, wantWD) {
			t.Fatalf("unexpected file in install-manifest.json: %s", f)
		}
	}

	// Verify desktop-install.json companion holds versions, hashes, and the 4th file.
	if res.DesktopInstall == nil || res.DesktopInstallPath == "" {
		t.Fatalf("expected companion desktop-install.json populated")
	}
	diskDesktop, err := ReadDesktopInstall(res.DesktopInstallPath)
	if err != nil {
		t.Fatalf("ReadDesktopInstall: %v", err)
	}
	if err := ValidateDesktopInstallScope(diskDesktop, installDir); err != nil {
		t.Fatalf("ValidateDesktopInstallScope: %v", err)
	}
	if diskDesktop.CLIVersion != "1.0.1" || diskDesktop.AppVersion != "0.1.4-beta" {
		t.Fatalf("companion versions = cli:%q app:%q, want 1.0.1 / 0.1.4-beta", diskDesktop.CLIVersion, diskDesktop.AppVersion)
	}
	if !desktopInstallHasFile(diskDesktop, wantProxy) {
		t.Fatalf("companion ExtraFiles missing %s: %v", wantProxy, diskDesktop.ExtraFiles)
	}
	for _, name := range []string{ExeName(), ProxyExeName(), WatchdogExeName(), TrayExeName()} {
		dst := filepath.Join(installDir, name)
		if got := diskDesktop.FileHashes[name]; got != hashes[name] {
			t.Fatalf("companion FileHashes[%s] = %q, want %q", name, got, hashes[name])
		}
		if _, err := os.Stat(dst); err != nil {
			t.Fatalf("installed binary missing %s: %v", dst, err)
		}
	}

	regKey := RunKeyPath + "\\" + RunValueName
	wantRun := `"` + filepath.Join(installDir, TrayExeName()) + `" --hidden --signin`
	if got := reg.vals[regKey]; got != wantRun {
		t.Fatalf("HKCU Run value = %q, want %q", got, wantRun)
	}
	if res.Manifest.ScheduledTask == "" {
		t.Fatal("expected ScheduledTask recorded in manifest")
	}

	// Uninstall must remove ALL 4 binaries, manifest, companion, shortcut, Run value, and Scheduled Task.
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StartMenuDir:    smDir,
		SkipStopProxies: true,
		Reg:             reg,
		TaskRunner:      tr,
	})
	if err != nil {
		t.Fatalf("Uninstall(4 binaries): %v", err)
	}
	if ures.ManifestKept || len(ures.KeptInUse) != 0 {
		t.Fatalf("expected clean uninstall, got kept=%v manifestKept=%v", ures.KeptInUse, ures.ManifestKept)
	}
	if ures.RemovedTask == "" {
		t.Fatal("expected Uninstall to remove ScheduledTask")
	}
	if _, ok := reg.vals[regKey]; ok {
		t.Fatalf("expected HKCU Run value removed, still %q", reg.vals[regKey])
	}
	if _, err := os.Stat(res.Manifest.ShortcutPath); !os.IsNotExist(err) {
		t.Fatalf("expected shortcut removed, stat err=%v", err)
	}
	if _, err := os.Stat(res.DesktopInstallPath); !os.IsNotExist(err) {
		t.Fatalf("expected companion desktop-install.json removed, stat err=%v", err)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty install dir removed, stat err=%v", err)
	}
}

func TestDesktopInstallValidationRejectsHostileFieldsAndPaths(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "native")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(installDir, DesktopInstallFileName)

	// A field a later version added is ignored; the known ones still count.
	if err := os.WriteFile(p, []byte(`{"v":1,"app_version":"0.2.0","bogus":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := ReadDesktopInstall(p); err != nil || d.AppVersion != "0.2.0" {
		t.Fatalf("unknown field: got (%+v, %v), want app_version 0.2.0", d, err)
	}
	if err := os.WriteFile(p, []byte(`{"v":1} {"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDesktopInstall(p); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("trailing content: got %v, want ErrManifestInvalid", err)
	}

	// Out-of-scope ExtraFiles refused.
	evil := &DesktopInstall{V: DesktopInstallVersion, ExtraFiles: []string{filepath.Join(tmp, "evil.exe")}}
	if err := ValidateDesktopInstallScope(evil, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("outside extra_file: got %v, want ErrManifestInvalid", err)
	}

	// Non-proxy ExtraFiles refused (even inside installDir).
	nonProxy := &DesktopInstall{V: DesktopInstallVersion, ExtraFiles: []string{filepath.Join(installDir, "other.exe")}}
	if err := ValidateDesktopInstallScope(nonProxy, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("non-proxy extra_file: got %v, want ErrManifestInvalid", err)
	}

	// Invalid hash digest refused.
	badHash := &DesktopInstall{V: DesktopInstallVersion, FileHashes: map[string]string{ExeName(): "not-a-sha256"}}
	if err := ValidateDesktopInstallScope(badHash, installDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("bad hash: got %v, want ErrManifestInvalid", err)
	}
}

func TestInstallRequireAllDesktopBinariesMissingOrBadChecksum(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")

	// 1. Missing sibling binary (no a4sx-ipc-proxy) -> ErrBundleIncomplete, nothing written.
	missDir := filepath.Join(tmp, "missing-proxy")
	srcExe, hashes := writeFourBinaryBundle(t, missDir, "miss")
	if err := os.Remove(filepath.Join(missDir, ProxyExeName())); err != nil {
		t.Fatal(err)
	}
	_, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 srcExe,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes[ExeName()],
			ProxyExeName():    hashes[ProxyExeName()],
			WatchdogExeName(): hashes[WatchdogExeName()],
		},
		Reg: newMemReg(),
	})
	if !errors.Is(err, ErrBundleIncomplete) {
		t.Fatalf("expected ErrBundleIncomplete, got %v", err)
	}
	if _, serr := os.Stat(installDir); !os.IsNotExist(serr) {
		t.Fatalf("expected nothing written on missing sibling, stat err=%v", serr)
	}

	// 2. Bad checksum for each of the 3 companions -> ErrChecksumMismatch, nothing written.
	fullDir := filepath.Join(tmp, "full")
	srcExe2, hashes2 := writeFourBinaryBundle(t, fullDir, "ok")
	restoreWD := SetExpectedWatchdogSHA256ForTest(hashes2[WatchdogExeName()])
	defer restoreWD()
	badHash := "0000000000000000000000000000000000000000000000000000000000000000"
	for _, target := range []string{ExeName(), ProxyExeName(), WatchdogExeName()} {
		exp := map[string]string{
			ExeName():         hashes2[ExeName()],
			ProxyExeName():    hashes2[ProxyExeName()],
			WatchdogExeName(): hashes2[WatchdogExeName()],
		}
		exp[target] = badHash
		_, err = Install(InstallOptions{
			InstallDir:                installDir,
			SourceExe:                 srcExe2,
			SkipStartMenu:             true,
			RequireAllDesktopBinaries: true,
			ExpectedHashes:            exp,
			Reg:                       newMemReg(),
		})
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("tampered %s: expected ErrChecksumMismatch, got %v", target, err)
		}
		if _, serr := os.Stat(installDir); !os.IsNotExist(serr) {
			t.Fatalf("tampered %s: expected nothing written, stat err=%v", target, serr)
		}
	}

	// 3. Incomplete ExpectedHashes -> ErrChecksumMismatch, nothing written.
	_, err = Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 srcExe2,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes:            map[string]string{ExeName(): hashes2[ExeName()]},
		Reg:                       newMemReg(),
	})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("incomplete ExpectedHashes: expected ErrChecksumMismatch, got %v", err)
	}
}

func TestInstallNoDowngradeProbeLiveBinaryAndFailClosed(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	reg := newMemReg()

	// Seed v1.0.2 + app 0.1.5-beta.
	newDir := filepath.Join(tmp, "new")
	newExe, newHashes := writeFourBinaryBundle(t, newDir, "new")
	restoreWD := SetExpectedWatchdogSHA256ForTest(newHashes[WatchdogExeName()])
	defer restoreWD()

	res1, err := Install(InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 newExe,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         newHashes[ExeName()],
			ProxyExeName():    newHashes[ProxyExeName()],
			WatchdogExeName(): newHashes[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.2",
		SourceAppVersion: "0.1.5-beta",
		Reg:              reg,
	})
	if err != nil {
		t.Fatalf("seed Install: %v", err)
	}
	origManifest, err := os.ReadFile(res1.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Live probe says 1.0.2 (even if companion file were stale 1.0.0) -> older CLI 1.0.1 refused!
	staleDesktop := &DesktopInstall{
		V:          DesktopInstallVersion,
		CLIVersion: "1.0.0",
		AppVersion: "0.1.5-beta",
		ExtraFiles: []string{filepath.Join(installDir, ProxyExeName())},
	}
	if err := WriteDesktopInstall(res1.DesktopInstallPath, staleDesktop); err != nil {
		t.Fatal(err)
	}
	oldCLIDir := filepath.Join(tmp, "old-cli")
	oldCLIExe, oldCLIHashes := writeFourBinaryBundle(t, oldCLIDir, "old-cli")
	restoreWD2 := SetExpectedWatchdogSHA256ForTest(oldCLIHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                oldCLIExe,
		ExpectedHashes:           oldCLIHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.1",
		SourceAppVersion:         "0.1.5-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      reg,
	})
	restoreWD2()
	var de *DowngradeError
	if !errors.As(err, &de) || !errors.Is(err, ErrDowngradeRefused) || de.Component != "cli" || de.MissingApp {
		t.Fatalf("expected CLI DowngradeError (MissingApp=false), got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, ExeName())); string(got) != "cli-new" {
		t.Fatalf("existing CLI binary overwritten on downgrade: %q", string(got))
	}
	if gotM, _ := os.ReadFile(res1.ManifestPath); string(gotM) != string(origManifest) {
		t.Fatalf("existing manifest altered on downgrade")
	}

	// 2. Unknown/unparseable installed --version MUST fail closed (refuse to replace)!
	restoreWDU := SetExpectedWatchdogSHA256ForTest(oldCLIHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                oldCLIExe,
		ExpectedHashes:           oldCLIHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.3",
		SourceAppVersion:         "0.1.6-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("garbage", nil),
		Reg:                      reg,
	})
	restoreWDU()
	if !errors.Is(err, ErrVersionUnknown) {
		t.Fatalf("expected ErrVersionUnknown for unparseable version, got %v", err)
	}
	restoreWDE := SetExpectedWatchdogSHA256ForTest(oldCLIHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                oldCLIExe,
		ExpectedHashes:           oldCLIHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.3",
		SourceAppVersion:         "0.1.6-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("", errors.New("exit 1")),
		Reg:                      reg,
	})
	restoreWDE()
	if !errors.Is(err, ErrVersionUnknown) {
		t.Fatalf("expected ErrVersionUnknown for probe error, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, ExeName())); string(got) != "cli-new" {
		t.Fatalf("existing CLI binary overwritten when version unknown: %q", string(got))
	}

	// 3. Same CLI (1.0.2) but older App (0.1.4-beta vs 0.1.5-beta) refused, untouched.
	restoreWD3 := SetExpectedWatchdogSHA256ForTest(oldCLIHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                oldCLIExe,
		ExpectedHashes:           oldCLIHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.2",
		SourceAppVersion:         "0.1.4-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      reg,
	})
	restoreWD3()
	if !errors.As(err, &de) || de.Component != "app" || de.Installed != "0.1.5-beta" || de.Source != "0.1.4-beta" {
		t.Fatalf("expected App DowngradeError, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, TrayExeName())); string(got) != "mesh-new" {
		t.Fatalf("existing app binary overwritten on downgrade: %q", string(got))
	}

	// 4. Same version reinstall IS allowed.
	if _, err := Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                newExe,
		ExpectedHashes:           newHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.2",
		SourceAppVersion:         "0.1.5-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      reg,
	}); err != nil {
		t.Fatalf("same-version reinstall failed: %v", err)
	}

	// 5. Newer version upgrade succeeds cleanly.
	upDir := filepath.Join(tmp, "upgrade")
	upExe, upHashes := writeFourBinaryBundle(t, upDir, "up")
	restoreWD4 := SetExpectedWatchdogSHA256ForTest(upHashes[WatchdogExeName()])
	resUp, err := Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                upExe,
		ExpectedHashes:           upHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.3",
		SourceAppVersion:         "0.1.6-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      reg,
	})
	restoreWD4()
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	if resUp.DesktopInstall.CLIVersion != "1.0.3" || resUp.DesktopInstall.AppVersion != "0.1.6-beta" {
		t.Fatalf("upgraded companion versions mismatch: %+v", resUp.DesktopInstall)
	}

	// 6. CLI-only-newer missing-app edge case (1.0.2 installed with NO desktop-install.json at all!).
	cliOnlyInstallDir := filepath.Join(tmp, "cli-only-install")
	cliOnlySrcDir := filepath.Join(tmp, "cli-only-src")
	if err := ensurePrivateDir(cliOnlySrcDir); err != nil {
		t.Fatal(err)
	}
	cliOnlyExe := filepath.Join(cliOnlySrcDir, ExeName())
	if err := os.WriteFile(cliOnlyExe, []byte("cli-102"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(InstallOptions{
		InstallDir:    cliOnlyInstallDir,
		SourceExe:     cliOnlyExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	}); err != nil {
		t.Fatalf("CLI-only seed Install: %v", err)
	}
	// Simulate 1.0.2 install with no companion file; live binary reports 1.0.2.
	_ = os.Remove(filepath.Join(cliOnlyInstallDir, DesktopInstallFileName))

	// 6a. Older app bundle (CLI 1.0.1 < live 1.0.2) -> DowngradeError with MissingApp=true.
	restoreWD5 := SetExpectedWatchdogSHA256ForTest(oldCLIHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               cliOnlyInstallDir,
		SourceExe:                oldCLIExe,
		ExpectedHashes:           oldCLIHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.1",
		SourceAppVersion:         "0.1.4-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      newMemReg(),
	})
	restoreWD5()
	if !errors.As(err, &de) || !de.MissingApp || de.Component != "cli" {
		t.Fatalf("expected MissingApp DowngradeError, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(cliOnlyInstallDir, ExeName())); string(got) != "cli-102" {
		t.Fatalf("newer CLI overwritten in missing-app mismatch: %q", string(got))
	}

	// 6b. Matching app bundle (CLI 1.0.2 == live 1.0.2) -> adds missing app/proxy/watchdog!
	matchDir := filepath.Join(tmp, "match-102")
	matchExe, matchHashes := writeFourBinaryBundle(t, matchDir, "match102")
	restoreWD6 := SetExpectedWatchdogSHA256ForTest(matchHashes[WatchdogExeName()])
	resMatch, err := Install(InstallOptions{
		InstallDir:               cliOnlyInstallDir,
		SourceExe:                matchExe,
		ExpectedHashes:           matchHashes,
		SkipStartMenu:            true,
		EnableAutostart:          true,
		SourceCLIVersion:         "1.0.2",
		SourceAppVersion:         "0.1.4-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg:                      newMemReg(),
	})
	restoreWD6()
	if err != nil {
		t.Fatalf("matching CLI missing-app install failed: %v", err)
	}
	if !manifestHasFile(resMatch.Manifest, filepath.Join(cliOnlyInstallDir, TrayExeName())) {
		t.Fatalf("expected tray added to manifest.Files: %v", resMatch.Manifest.Files)
	}
	if !desktopInstallHasFile(resMatch.DesktopInstall, filepath.Join(cliOnlyInstallDir, ProxyExeName())) {
		t.Fatalf("expected proxy added to companion ExtraFiles: %v", resMatch.DesktopInstall.ExtraFiles)
	}
}

func TestInstallIgnoresStaleDesktopInstallWhenExeMissing(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "install")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatal(err)
	}

	// Simulate stale desktop-install.json left behind by an older 1.0.2 uninstaller
	// after a4sx[.exe] was removed.
	if err := WriteDesktopInstall(filepath.Join(installDir, DesktopInstallFileName), &DesktopInstall{
		V:          DesktopInstallVersion,
		CLIVersion: "9.9.9",
		AppVersion: "9.9.9-beta",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Source with lower CLI & app versions succeeds cleanly when a4sx[.exe] is absent.
	srcDir := filepath.Join(tmp, "src-014")
	srcExe, srcHashes := writeFourBinaryBundle(t, srcDir, "v014")
	restoreWD := SetExpectedWatchdogSHA256ForTest(srcHashes[WatchdogExeName()])
	res, err := Install(InstallOptions{
		InstallDir:       installDir,
		SourceExe:        srcExe,
		ExpectedHashes:   srcHashes,
		SkipStartMenu:    true,
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		Reg:              newMemReg(),
	})
	restoreWD()
	if err != nil {
		t.Fatalf("expected stale desktop-install.json ignored when exe missing, got %v", err)
	}
	if res.DesktopInstall == nil || res.DesktopInstall.CLIVersion != "1.0.1" || res.DesktopInstall.AppVersion != "0.1.4-beta" {
		t.Fatalf("unexpected desktop-install versions after fresh install: %+v", res.DesktopInstall)
	}

	// 2. Even without source versions, stale cli_version/app_version are not inherited when exe is absent.
	installDirNoVer := filepath.Join(tmp, "install-nover")
	if err := ensurePrivateDir(installDirNoVer); err != nil {
		t.Fatal(err)
	}
	if err := WriteDesktopInstall(filepath.Join(installDirNoVer, DesktopInstallFileName), &DesktopInstall{
		V:          DesktopInstallVersion,
		CLIVersion: "9.9.9",
		AppVersion: "9.9.9-beta",
	}); err != nil {
		t.Fatal(err)
	}
	restoreWD2 := SetExpectedWatchdogSHA256ForTest(srcHashes[WatchdogExeName()])
	resNoVer, err := Install(InstallOptions{
		InstallDir:     installDirNoVer,
		SourceExe:      srcExe,
		ExpectedHashes: srcHashes,
		SkipStartMenu:  true,
		Reg:            newMemReg(),
	})
	restoreWD2()
	if err != nil {
		t.Fatalf("expected fresh install without source versions to succeed, got %v", err)
	}
	if resNoVer.DesktopInstall != nil && (resNoVer.DesktopInstall.CLIVersion == "9.9.9" || resNoVer.DesktopInstall.AppVersion == "9.9.9-beta") {
		t.Fatalf("stale versions leaked into new desktop-install.json: %+v", resNoVer.DesktopInstall)
	}

	// 3. When a4sx[.exe] IS installed, downgrade against app_version in desktop-install.json is still refused.
	if err := WriteDesktopInstall(filepath.Join(installDir, DesktopInstallFileName), &DesktopInstall{
		V:          DesktopInstallVersion,
		CLIVersion: "1.0.1",
		AppVersion: "9.9.9-beta",
	}); err != nil {
		t.Fatal(err)
	}
	restoreWD3 := SetExpectedWatchdogSHA256ForTest(srcHashes[WatchdogExeName()])
	_, err = Install(InstallOptions{
		InstallDir:               installDir,
		SourceExe:                srcExe,
		ExpectedHashes:           srcHashes,
		SkipStartMenu:            true,
		SourceCLIVersion:         "1.0.1",
		SourceAppVersion:         "0.1.4-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.1", nil),
		Reg:                      newMemReg(),
	})
	restoreWD3()
	var de *DowngradeError
	if !errors.As(err, &de) || de.Component != "app" || de.Installed != "9.9.9-beta" || de.Source != "0.1.4-beta" {
		t.Fatalf("expected app DowngradeError when exe is present, got %v", err)
	}
}

func TestInstallExactRollbackAndIncompleteRollbackError(t *testing.T) {
	tmp := t.TempDir()
	userID := "S-1-5-21-1000-2000-3000-9999"
	taskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh install failing at task write removes newly created a4sx.lnk, Run value, companion, manifest, and dir.
	src1 := filepath.Join(tmp, "src1")
	srcExe1, hashes1 := writeFourBinaryBundle(t, src1, "rb1")
	restoreWD1 := SetExpectedWatchdogSHA256ForTest(hashes1[WatchdogExeName()])
	defer restoreWD1()

	freshDir := filepath.Join(tmp, "fresh-rollback")
	freshSM := filepath.Join(tmp, "fresh-sm")
	freshReg := newMemReg()
	freshTR := newMemTaskRunner()
	freshTR.failCreate = errors.New("schtasks denied")

	_, err = Install(InstallOptions{
		InstallDir:                freshDir,
		SourceExe:                 srcExe1,
		StartMenuDir:              freshSM,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes1[ExeName()],
			ProxyExeName():    hashes1[ProxyExeName()],
			WatchdogExeName(): hashes1[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       userID,
		Reg:              freshReg,
		TaskRunner:       freshTR,
		CreateShortcut: func(lnk, target string) error {
			if err := os.MkdirAll(filepath.Dir(lnk), 0o700); err != nil {
				return err
			}
			return os.WriteFile(lnk, []byte("new-lnk"), 0o600)
		},
	})
	if err == nil {
		t.Fatal("expected error when TaskRunner.CreateFromXML fails")
	}
	var rbe *InstallRollbackError
	if errors.As(err, &rbe) {
		t.Fatalf("expected clean rollback (no InstallRollbackError), got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(freshSM, "a4sx.lnk")); !os.IsNotExist(serr) {
		t.Fatalf("expected newly created a4sx.lnk removed on rollback, err=%v", serr)
	}
	if _, ok := freshReg.vals[RunKeyPath+"\\"+RunValueName]; ok {
		t.Fatalf("expected HKCU Run value deleted on rollback, got %q", freshReg.vals[RunKeyPath+"\\"+RunValueName])
	}
	if _, serr := os.Stat(freshDir); !os.IsNotExist(serr) {
		entries, _ := os.ReadDir(freshDir)
		t.Fatalf("expected freshDir removed on rollback, stat err=%v entries=%v", serr, entries)
	}

	// 2. Upgrade with pre-existing Run value, Task XML, a4sx.lnk bytes, manifest, and companion:
	// failing AFTER task overwrite (at WriteManifest or simulated post-task failure) restores EVERYTHING verbatim!
	upgDir := filepath.Join(tmp, "upg-rollback")
	upgSM := filepath.Join(tmp, "upg-sm")
	if err := os.MkdirAll(upgSM, 0o700); err != nil {
		t.Fatal(err)
	}
	lnkPath := filepath.Join(upgSM, "a4sx.lnk")
	origLnk := []byte("ORIGINAL-SHORTCUT-BYTES")
	if err := os.WriteFile(lnkPath, origLnk, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := newMemReg()
	origRunVal := `"C:\Old\a4sx-mesh.exe" --custom`
	reg.vals[RunKeyPath+"\\"+RunValueName] = origRunVal
	tr := newMemTaskRunner()
	origTaskXML := EncodeUTF16LE("<Task><Actions><Exec><Command>C:\\Old\\a4sx.exe</Command></Exec></Actions></Task>")
	tr.created[taskName] = origTaskXML

	resOld, err := Install(InstallOptions{
		InstallDir:       upgDir,
		SourceExe:        srcExe1,
		ExpectedHashes:   hashes1,
		SkipStartMenu:    true,
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		Reg:              reg,
		TaskRunner:       tr,
	})
	if err != nil {
		t.Fatalf("seed old install: %v", err)
	}
	oldManifest, err := os.ReadFile(resOld.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	oldDesktop, err := os.ReadFile(resOld.DesktopInstallPath)
	if err != nil {
		t.Fatal(err)
	}

	src2 := filepath.Join(tmp, "src2")
	srcExe2, hashes2 := writeFourBinaryBundle(t, src2, "rb2")
	restoreWD2 := SetExpectedWatchdogSHA256ForTest(hashes2[WatchdogExeName()])
	tr.failCreate = nil
	_, err = Install(InstallOptions{
		InstallDir:                upgDir,
		SourceExe:                 srcExe2,
		StartMenuDir:              upgSM,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes2[ExeName()],
			ProxyExeName():    hashes2[ProxyExeName()],
			WatchdogExeName(): hashes2[WatchdogExeName()],
		},
		SourceCLIVersion:         "1.0.2",
		SourceAppVersion:         "0.1.5-beta",
		ProbeInstalledCLIVersion: staticProbeVersion("1.0.1", nil),
		TaskUserID:               userID,
		Reg:                      &failingReg{memReg: reg, setErr: errors.New("reg denied")},
		TaskRunner:               tr,
		CreateShortcut: func(lnk, target string) error {
			return os.WriteFile(lnk, []byte("NEW-SHORTCUT-BYTES"), 0o600)
		},
	})
	restoreWD2()
	if err == nil {
		t.Fatal("expected error on upgrade Reg.SetString failure")
	}
	if errors.As(err, &rbe) {
		t.Fatalf("expected clean upgrade rollback, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(upgDir, ExeName())); string(got) != "cli-rb1" {
		t.Fatalf("rollback failed to restore CLI binary: got %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(upgDir, TrayExeName())); string(got) != "mesh-rb1" {
		t.Fatalf("rollback failed to restore tray binary: got %q", string(got))
	}
	if gotLnk, _ := os.ReadFile(lnkPath); !bytes.Equal(gotLnk, origLnk) {
		t.Fatalf("rollback failed to restore exact a4sx.lnk bytes: got %q", string(gotLnk))
	}
	if got := reg.vals[RunKeyPath+"\\"+RunValueName]; got != origRunVal {
		t.Fatalf("rollback failed to restore exact Run value: got %q, want %q", got, origRunVal)
	}
	if !bytes.Equal(tr.created[taskName], origTaskXML) {
		t.Fatalf("rollback failed to restore exact prior task XML")
	}
	if gotM, _ := os.ReadFile(resOld.ManifestPath); !bytes.Equal(gotM, oldManifest) {
		t.Fatalf("rollback failed to restore exact previous manifest bytes")
	}
	if gotD, _ := os.ReadFile(resOld.DesktopInstallPath); !bytes.Equal(gotD, oldDesktop) {
		t.Fatalf("rollback failed to restore exact previous companion bytes")
	}

	// 3. Simulated rollback failure (task delete fails after task create when reg restore fails):
	// MUST return *InstallRollbackError with RollbackOK == false.
	failDir := filepath.Join(tmp, "incomplete-rb")
	failReg := &failingReg{memReg: newMemReg(), delErr: errors.New("reg rollback denied")}
	failTR := newMemTaskRunner()
	failTR.failCreate = errors.New("create failed")
	// Trigger rollback on Reg via failCreate AFTER wroteReg=true (reg was written, rollback DeleteValue fails).
	_, err = Install(InstallOptions{
		InstallDir:                failDir,
		SourceExe:                 srcExe1,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes1[ExeName()],
			ProxyExeName():    hashes1[ProxyExeName()],
			WatchdogExeName(): hashes1[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       userID,
		Reg:              failReg,
		TaskRunner:       failTR,
	})
	if !errors.As(err, &rbe) || rbe.RollbackOK {
		t.Fatalf("expected InstallRollbackError{RollbackOK: false}, got %T (%v)", err, err)
	}
	if !strings.Contains(rbe.InstallDir, "incomplete-rb") {
		t.Fatalf("expected InstallDir on InstallRollbackError, got %q", rbe.InstallDir)
	}

	// 4. Running Install a second time into failDir (after incomplete rollback) repairs it cleanly.
	repairReg := newMemReg()
	repairTR := newMemTaskRunner()
	resRepair, err := Install(InstallOptions{
		InstallDir:                failDir,
		SourceExe:                 srcExe1,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes1[ExeName()],
			ProxyExeName():    hashes1[ProxyExeName()],
			WatchdogExeName(): hashes1[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.1",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       userID,
		Reg:              repairReg,
		TaskRunner:       repairTR,
	})
	if err != nil {
		t.Fatalf("second Install into incomplete-rollback dir failed: %v", err)
	}
	if resRepair == nil || resRepair.ManifestPath == "" {
		t.Fatalf("expected valid InstallResult after repair, got %+v", resRepair)
	}
	if _, err := os.Stat(resRepair.ManifestPath); err != nil {
		t.Fatalf("expected repaired manifest on disk: %v", err)
	}
}

func TestInstallCLIModeRefusesUntrustedSiblingAndTOCTOUHashBeforeRename(t *testing.T) {
	tmp := t.TempDir()
	// 1. Single-pass hash-before-rename refuses mismatched digest without touching dstPath.
	srcDir := filepath.Join(tmp, "toctou-src")
	dstDir := filepath.Join(tmp, "toctou-dst")
	if err := ensurePrivateDir(srcDir); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(dstDir); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(srcDir, ExeName())
	dst := filepath.Join(dstDir, ExeName())
	if err := os.WriteFile(src, []byte("swapped-evil-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("original-good-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	badHex := strings.Repeat("a", 64)
	if _, err := copyFileAtomicRollback(src, dst, dstDir, badHex); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on hash-before-rename, got %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "original-good-bytes" {
		t.Fatalf("dst overwritten despite hash mismatch: %q", string(got))
	}

	// 2. CLI mode (RequireAllDesktopBinaries=false) refuses sibling a4sx-ipc-proxy or a4sx-mesh
	// in a non-private / world-writable folder (or passing validateTaskExeSecurity failure).
	weakDir := filepath.Join(tmp, "weak-dir")
	if err := os.MkdirAll(weakDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makeWorldWritableForTest(t, weakDir)
	weakCLI := filepath.Join(weakDir, ExeName())
	weakTray := filepath.Join(weakDir, TrayExeName())
	if err := os.WriteFile(weakCLI, []byte("cli"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(weakTray, []byte("planted-tray"), 0o700); err != nil {
		t.Fatal(err)
	}
	makeWorldWritableForTest(t, weakTray)
	if err := validateTaskExeSecurity(weakTray); err == nil {
		t.Fatalf("expected weakDir sibling %s to fail validateTaskExeSecurity", weakTray)
	}
	_, err := Install(InstallOptions{
		InstallDir:                filepath.Join(tmp, "cli-install-out"),
		SourceExe:                 weakCLI,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: false,
		Reg:                       newMemReg(),
	})
	if err != nil {
		t.Fatalf("CLI mode should leave an unchecked sibling tray alone, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "cli-install-out", TrayExeName())); !os.IsNotExist(err) {
		t.Fatalf("CLI mode adopted an unchecked sibling tray (err=%v)", err)
	}
	// Even a matching checksum doesn't help a sibling others can write to.
	_, err = Install(InstallOptions{
		InstallDir:     filepath.Join(tmp, "cli-install-out-pinned"),
		SourceExe:      weakCLI,
		SkipStartMenu:  true,
		ExpectedHashes: map[string]string{TrayExeName(): sha256HexBytes([]byte("planted-tray"))},
		Reg:            newMemReg(),
	})
	if !errors.Is(err, ErrSourceUntrusted) {
		t.Fatalf("CLI mode should refuse an untrusted sibling tray with a checksum, got %v", err)
	}
	if err := os.Remove(weakTray); err != nil {
		t.Fatal(err)
	}
	weakProxy := filepath.Join(weakDir, ProxyExeName())
	if err := os.WriteFile(weakProxy, []byte("planted-proxy"), 0o700); err != nil {
		t.Fatal(err)
	}
	makeWorldWritableForTest(t, weakProxy)
	_, err = Install(InstallOptions{
		InstallDir:                filepath.Join(tmp, "cli-install-out2"),
		SourceExe:                 weakCLI,
		SkipStartMenu:             true,
		RequireAllDesktopBinaries: false,
		Reg:                       newMemReg(),
	})
	if err != nil {
		t.Fatalf("CLI mode should leave an unchecked sibling proxy alone, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "cli-install-out2", ProxyExeName())); !os.IsNotExist(err) {
		t.Fatalf("CLI mode adopted an unchecked sibling proxy (err=%v)", err)
	}
}
