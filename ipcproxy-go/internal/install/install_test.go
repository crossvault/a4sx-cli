package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	if os.Getenv(oldProgramEnv) != "" { // startOld: an installed program that runs until its stdin closes
		_, _ = os.Stdout.WriteString("up\n")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		panic(err)
	}
	emptyPath := filepath.Join(testiso.Root(), "empty-path")
	_ = os.MkdirAll(emptyPath, 0o700)
	_ = os.Setenv("PATH", emptyPath)
	GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	code := watch.Verify(m.Run())
	done()
	os.Exit(code)
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	dir, err := DefaultInstallDir()
	if err != nil {
		t.Fatalf("DefaultInstallDir: %v", err)
	}
	sm, err := DefaultStartMenuDir()
	if err != nil {
		t.Fatalf("DefaultStartMenuDir: %v", err)
	}
	paths := []string{dir}
	if sm != "" {
		paths = append(paths, sm)
	}
	testiso.Check(t, paths...)
}

type memReg struct {
	vals     map[string]string
	types    map[string]uint32
	bins     map[string][]byte
	deleted  []string
	failRead error
}

func newMemReg() *memReg {
	return &memReg{
		vals:  map[string]string{},
		types: map[string]uint32{},
		bins:  map[string][]byte{},
	}
}

func (r *memReg) SetString(keyPath, name, value string) error {
	k := keyPath + "\\" + name
	r.vals[k] = value
	if r.types == nil {
		r.types = map[string]uint32{}
	}
	r.types[k] = RegTypeSZ
	return nil
}

func (r *memReg) DeleteValue(keyPath, name string) error {
	k := keyPath + "\\" + name
	delete(r.vals, k)
	delete(r.types, k)
	delete(r.bins, k)
	r.deleted = append(r.deleted, k)
	return nil
}

func (r *memReg) GetString(keyPath, name string) (string, bool, error) {
	v, ok := r.vals[keyPath+"\\"+name]
	return v, ok, r.failRead
}

func (r *memReg) GetStringWithType(keyPath, name string) (RegTypedEntry, bool, error) {
	k := keyPath + "\\" + name
	v, ok := r.vals[k]
	if !ok {
		return RegTypedEntry{}, false, nil
	}
	vt := r.types[k]
	if vt == 0 {
		vt = RegTypeSZ
	}
	return RegTypedEntry{Value: v, Type: vt}, true, nil
}

func (r *memReg) SetStringWithType(keyPath, name, value string, valType uint32) error {
	k := keyPath + "\\" + name
	r.vals[k] = value
	if r.types == nil {
		r.types = map[string]uint32{}
	}
	if valType == 0 {
		valType = RegTypeSZ
	}
	r.types[k] = valType
	return nil
}

func (r *memReg) GetBinary(keyPath, name string) ([]byte, bool, error) {
	b, ok := r.bins[keyPath+"\\"+name]
	if !ok {
		return nil, false, nil
	}
	cp := append([]byte(nil), b...)
	return cp, true, nil
}

func (r *memReg) SetBinary(keyPath, name string, data []byte) error {
	if r.bins == nil {
		r.bins = map[string][]byte{}
	}
	r.bins[keyPath+"\\"+name] = append([]byte(nil), data...)
	return nil
}

func stubShortcut(shortcutPath, targetExe string) error {
	if err := os.MkdirAll(filepath.Dir(shortcutPath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(shortcutPath, []byte("TARGET="+targetExe+"\n"), 0o600)
}

func writeFakeSourceExe(t *testing.T, dir string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, "source-"+ExeName())
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatalf("write fake source exe: %v", err)
	}
	return p
}

func stubRegisterPlugin(_ context.Context, _ string, _ bool) (bool, string) {
	return true, ""
}

func stubUnregisterPlugin(_ context.Context, _ string) (bool, error) {
	return true, nil
}

func TestInstallDefaultAutostartOffAndPluginStablePath(t *testing.T) {
	tmp := t.TempDir()
	srcBytes := []byte("a4sx-release-binary-v0.59.160")
	srcExe := writeFakeSourceExe(t, tmp, srcBytes)

	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	startMenuDir := filepath.Join(tmp, "StartMenu")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	registeredMkt := ""
	res, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		StateDir:        stateDir,
		StartMenuDir:    startMenuDir,
		InstallPlugin:   true, // explicitly opt in to plugin install
		EnableAutostart: false,
		Reg:             reg,
		CreateShortcut:  stubShortcut,
		RegisterPlugin: func(_ context.Context, mktDir string, _ bool) (bool, string) {
			registeredMkt = mktDir
			return true, ""
		},
	})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !res.PluginRegistered || registeredMkt != res.Manifest.MarketplaceDir {
		t.Fatalf("expected plugin registered at %q, got registered=%v mkt=%q",
			res.Manifest.MarketplaceDir, res.PluginRegistered, registeredMkt)
	}

	wantExe := filepath.Join(installDir, ExeName())
	if res.ExePath != wantExe {
		t.Fatalf("ExePath = %q, want %q", res.ExePath, wantExe)
	}
	gotBytes, err := os.ReadFile(res.ExePath)
	if err != nil || !bytes.Equal(gotBytes, srcBytes) {
		t.Fatalf("installed exe mismatch: err=%v", err)
	}

	// Verify manifest written and readable.
	m, err := ReadManifest(res.ManifestPath)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if m.V != ManifestVersion || m.ExePath != wantExe {
		t.Fatalf("unexpected manifest: %+v", m)
	}

	// Start Menu shortcut recorded and points to stable exe.
	wantLnk := filepath.Join(startMenuDir, "a4sx.lnk")
	if m.ShortcutPath != wantLnk {
		t.Fatalf("ShortcutPath = %q, want %q", m.ShortcutPath, wantLnk)
	}
	lnkBody, err := os.ReadFile(wantLnk)
	if err != nil || !strings.Contains(string(lnkBody), wantExe) {
		t.Fatalf("shortcut missing stable exe path: err=%v body=%q", err, lnkBody)
	}

	// HKCU\...\Run MUST NOT be written when EnableAutostart is false.
	if len(reg.vals) != 0 || len(m.RegistryValues) != 0 {
		t.Fatalf("expected no Run registry entry when EnableAutostart=false, got reg=%v manifest=%v", reg.vals, m.RegistryValues)
	}

	// Plugin installed and references stable exe path (never .prev or .tmp).
	if res.Plugin == nil || m.MarketplaceDir == "" || m.PluginDir == "" {
		t.Fatalf("expected plugin installed and recorded in manifest: %+v", m)
	}
	if _, err := os.Stat(m.PluginDir); err != nil {
		t.Fatalf("plugin dir missing: %v", err)
	}
	// Check plugin hooks/mcp config references stable exe, not .prev/.tmp.
	foundStable := false
	_ = filepath.WalkDir(m.MarketplaceDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		s := string(b)
		if strings.Contains(s, ".prev") || strings.Contains(s, ".tmp") {
			t.Errorf("plugin file %s references unstable path: %s", p, s)
		}
		if strings.Contains(s, ExeName()) {
			foundStable = true
		}
		return nil
	})
	if !foundStable {
		t.Fatalf("plugin files did not reference stable %s", ExeName())
	}
}

func TestInstallAutostartOnAndManifestDrivenUninstall(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))

	installDir := filepath.Join(tmp, "Programs", "a4sx")
	startMenuDir := filepath.Join(tmp, "StartMenu")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	res, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		StateDir:        stateDir,
		StartMenuDir:    startMenuDir,
		InstallPlugin:   true,
		EnableAutostart: true,
		Reg:             reg,
		CreateShortcut:  stubShortcut,
		RegisterPlugin:  stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	regKey := RunKeyPath + "\\" + RunValueName
	gotVal, ok := reg.vals[regKey]
	if !ok {
		t.Fatalf("expected HKCU Run value written when EnableAutostart=true")
	}
	wantVal := `"` + res.ExePath + `" orchestrate`
	if gotVal != wantVal {
		t.Fatalf("Run value = %q, want %q", gotVal, wantVal)
	}

	// Add an unrelated file in installDir and cell keys + cells.json in stateDir.
	unrelated := filepath.Join(installDir, "unrelated-user-file.txt")
	if err := os.WriteFile(unrelated, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write unrelated: %v", err)
	}
	keysDir := filepath.Join(stateDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatalf("mkdir keys: %v", err)
	}
	keyFile := filepath.Join(keysDir, "cell.key")
	if err := os.WriteFile(keyFile, []byte("secret-cell-key"), 0o600); err != nil {
		t.Fatalf("write keyFile: %v", err)
	}
	cellsFile := filepath.Join(stateDir, "cells.json")
	if err := os.WriteFile(cellsFile, []byte(`{"cells":[]}`), 0o600); err != nil {
		t.Fatalf("write cellsFile: %v", err)
	}

	stoppedBeforeRemove := false
	unregisteredMkt := ""
	ures, err := Uninstall(UninstallOptions{
		InstallDir:   installDir,
		StartMenuDir: startMenuDir,
		StateDir:     stateDir,
		KeysDir:      keysDir,
		CellsFile:    cellsFile,
		DeleteKeys:   false,
		StopProxies: func() error {
			// Verify exe is still present when StopProxies runs.
			if _, err := os.Stat(res.ExePath); err != nil {
				t.Errorf("exe already removed before StopProxies ran")
			}
			stoppedBeforeRemove = true
			return nil
		},
		UnregisterPlugin: func(_ context.Context, mktDir string) (bool, error) {
			unregisteredMkt = mktDir
			return true, nil
		},
		Reg: reg,
	})
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if !stoppedBeforeRemove || !ures.ProxiesStopped {
		t.Fatal("StopProxies was not called before uninstall")
	}
	if !ures.PluginUnregistered || unregisteredMkt != res.Manifest.MarketplaceDir {
		t.Fatalf("expected plugin unregistered at %q, got unregistered=%v mkt=%q",
			res.Manifest.MarketplaceDir, ures.PluginUnregistered, unregisteredMkt)
	}
	if ures.KeysDeleted {
		t.Fatal("KeysDeleted should be false when DeleteKeys=false")
	}

	// Recorded artifacts removed.
	for _, p := range []string{res.ExePath, res.ManifestPath, res.Manifest.ShortcutPath, res.Manifest.MarketplaceDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected recorded artifact %s to be removed, stat err=%v", p, err)
		}
	}
	if _, stillSet := reg.vals[regKey]; stillSet {
		t.Fatal("expected HKCU Run value removed on uninstall")
	}

	// Unrelated file and cell keys + cells.json MUST remain untouched.
	for _, keep := range []string{unrelated, keyFile, cellsFile} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("expected %s to be kept, stat err=%v", keep, err)
		}
	}
}

func TestUninstallDeleteKeysRequiresInteractiveConfirmation(t *testing.T) {
	setup := func(t *testing.T) (installDir, keysDir, cellsFile string, reg *memReg) {
		t.Helper()
		tmp := t.TempDir()
		srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
		installDir = filepath.Join(tmp, "Programs", "a4sx")
		stateDir := filepath.Join(tmp, "state")
		reg = newMemReg()
		_, err := Install(InstallOptions{
			InstallDir:    installDir,
			SourceExe:     srcExe,
			SkipStartMenu: true,
			Reg:           reg,
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		keysDir = filepath.Join(stateDir, "keys")
		if err := os.MkdirAll(keysDir, 0o700); err != nil {
			t.Fatalf("mkdir keys: %v", err)
		}
		if err := os.WriteFile(filepath.Join(keysDir, "cell.key"), []byte("key"), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		cellsFile = filepath.Join(stateDir, "cells.json")
		if err := os.WriteFile(cellsFile, []byte("{}"), 0o600); err != nil {
			t.Fatalf("write cells: %v", err)
		}
		return installDir, keysDir, cellsFile, reg
	}

	t.Run("nil_confirm_callback_refused", func(t *testing.T) {
		installDir, keysDir, cellsFile, reg := setup(t)
		_, err := Uninstall(UninstallOptions{
			InstallDir:        installDir,
			KeysDir:           keysDir,
			CellsFile:         cellsFile,
			DeleteKeys:        true,
			ConfirmDeleteKeys: nil,
			SkipStopProxies:   true,
			Reg:               reg,
		})
		if !errors.Is(err, ErrKeyDeleteDenied) {
			t.Fatalf("expected ErrKeyDeleteDenied, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(keysDir, "cell.key")); err != nil {
			t.Fatalf("keys must remain intact when denied: %v", err)
		}
		if _, err := os.Stat(cellsFile); err != nil {
			t.Fatalf("cells.json must remain intact when denied: %v", err)
		}
	})

	t.Run("confirm_returns_false_refused", func(t *testing.T) {
		installDir, keysDir, cellsFile, reg := setup(t)
		_, err := Uninstall(UninstallOptions{
			InstallDir:        installDir,
			KeysDir:           keysDir,
			CellsFile:         cellsFile,
			DeleteKeys:        true,
			ConfirmDeleteKeys: func() (bool, error) { return false, nil },
			SkipStopProxies:   true,
			Reg:               reg,
		})
		if !errors.Is(err, ErrKeyDeleteDenied) {
			t.Fatalf("expected ErrKeyDeleteDenied, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(keysDir, "cell.key")); err != nil {
			t.Fatalf("keys must remain intact when user declines: %v", err)
		}
	})

	t.Run("confirm_returns_true_deletes_keys", func(t *testing.T) {
		installDir, keysDir, cellsFile, reg := setup(t)
		ures, err := Uninstall(UninstallOptions{
			InstallDir:        installDir,
			KeysDir:           keysDir,
			CellsFile:         cellsFile,
			DeleteKeys:        true,
			ConfirmDeleteKeys: func() (bool, error) { return true, nil },
			SkipStopProxies:   true,
			Reg:               reg,
		})
		if err != nil {
			t.Fatalf("Uninstall with confirmed DeleteKeys failed: %v", err)
		}
		if !ures.KeysDeleted {
			t.Fatal("expected KeysDeleted=true")
		}
		if _, err := os.Stat(keysDir); !os.IsNotExist(err) {
			t.Fatalf("expected keysDir deleted, stat err=%v", err)
		}
		if _, err := os.Stat(cellsFile); !os.IsNotExist(err) {
			t.Fatalf("expected cellsFile deleted, stat err=%v", err)
		}
	})
}

func TestInstallRefusesSymlinkOrJunctionInstallDir(t *testing.T) {
	tmp := t.TempDir()
	realTarget := filepath.Join(tmp, "real-target")
	if err := os.MkdirAll(realTarget, 0o700); err != nil {
		t.Fatalf("mkdir realTarget: %v", err)
	}
	linkDir := filepath.Join(tmp, "link-install")
	if runtime.GOOS == "windows" {
		// Directory junctions work without admin privileges on Windows.
		cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
		if os.Getenv("SystemRoot") == "" {
			cmdExe = `C:\Windows\System32\cmd.exe`
		}
		cmd := exec.Command(cmdExe, "/c", "mklink", "/J", linkDir, realTarget)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
	} else {
		if err := os.Symlink(realTarget, linkDir); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}

	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
	_, err := Install(InstallOptions{
		InstallDir:    linkDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for symlink/junction installDir, got %v", err)
	}
	// Verify nothing was written into realTarget.
	entries, err := os.ReadDir(realTarget)
	if err != nil {
		t.Fatalf("ReadDir(realTarget): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected nothing written through symlink/junction, found %d entries", len(entries))
	}
}

func TestUninstallRefusesNilStopProxiesWithoutOptOut(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx")
	if _, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	_, err := Uninstall(UninstallOptions{
		InstallDir: installDir,
		Reg:        newMemReg(),
	})
	if !errors.Is(err, ErrStopProxiesReq) {
		t.Fatalf("expected ErrStopProxiesReq when StopProxies is nil and SkipStopProxies is false, got %v", err)
	}
}

func TestUninstallRefusesHostileManifest(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "Programs", "a4sx")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatalf("ensurePrivateDir: %v", err)
	}
	wantExe := filepath.Join(installDir, ExeName())
	if err := os.WriteFile(wantExe, []byte("exe"), 0o700); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	victimDir := filepath.Join(tmp, "victim-home")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	victimFile := filepath.Join(victimDir, "precious.txt")
	if err := os.WriteFile(victimFile, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatalf("write victimFile: %v", err)
	}

	manifestPath := filepath.Join(installDir, ManifestFileName)
	cases := []struct {
		name string
		m    *Manifest
	}{
		{
			name: "hostile_marketplace_dir",
			m: &Manifest{
				V:              ManifestVersion,
				InstalledAt:    "2026-12-19T00:00:00Z",
				InstallDir:     installDir,
				ExePath:        wantExe,
				Files:          []string{wantExe},
				MarketplaceDir: victimDir,
			},
		},
		{
			name: "hostile_file_outside_install_dir",
			m: &Manifest{
				V:           ManifestVersion,
				InstalledAt: "2026-12-19T00:00:00Z",
				InstallDir:  installDir,
				ExePath:     wantExe,
				Files:       []string{wantExe, victimFile},
			},
		},
		{
			name: "hostile_shortcut_path",
			m: &Manifest{
				V:            ManifestVersion,
				InstalledAt:  "2026-12-19T00:00:00Z",
				InstallDir:   installDir,
				ExePath:      wantExe,
				Files:        []string{wantExe},
				ShortcutPath: victimFile,
			},
		},
		{
			name: "hostile_registry_value",
			m: &Manifest{
				V:           ManifestVersion,
				InstalledAt: "2026-12-19T00:00:00Z",
				InstallDir:  installDir,
				ExePath:     wantExe,
				Files:       []string{wantExe},
				RegistryValues: []RegistryEntry{
					{Hive: "HKCU", Key: RunKeyPath, Name: "OtherApp", Value: "evil"},
				},
			},
		},
		{
			name: "hostile_install_dir_mismatch",
			m: &Manifest{
				V:           ManifestVersion,
				InstalledAt: "2026-12-19T00:00:00Z",
				InstallDir:  victimDir,
				ExePath:     wantExe,
				Files:       []string{wantExe},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := WriteManifest(manifestPath, tc.m); err != nil {
				t.Fatalf("WriteManifest: %v", err)
			}
			reg := newMemReg()
			_, err := Uninstall(UninstallOptions{
				InstallDir:      installDir,
				StartMenuDir:    filepath.Join(tmp, "StartMenu"),
				StateDir:        filepath.Join(tmp, "state"),
				SkipStopProxies: true,
				Reg:             reg,
			})
			if !errors.Is(err, ErrManifestInvalid) {
				t.Fatalf("case %s: expected ErrManifestInvalid, got %v", tc.name, err)
			}
			if _, err := os.Stat(victimFile); err != nil {
				t.Fatalf("case %s: victim file was deleted: %v", tc.name, err)
			}
			if len(reg.deleted) != 0 {
				t.Fatalf("case %s: registry was mutated: %v", tc.name, reg.deleted)
			}
		})
	}
}

func TestReinstallPreservesExistingManifestAndPartialFailureKeepsRecord(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-v1"))
	installDir := filepath.Join(tmp, "Programs", "a4sx")
	startMenuDir := filepath.Join(tmp, "StartMenu")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	// Initial install with autostart + shortcut + plugin.
	res1, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		StateDir:        stateDir,
		StartMenuDir:    startMenuDir,
		InstallPlugin:   true,
		EnableAutostart: true,
		Reg:             reg,
		CreateShortcut:  stubShortcut,
		RegisterPlugin:  stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("initial Install: %v", err)
	}

	// Reinstall without EnableAutostart and with SkipStartMenu: must preserve Run entry & shortcut in manifest.
	srcExe2 := writeFakeSourceExe(t, tmp, []byte("a4sx-v2"))
	res2, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe2,
		StateDir:        stateDir,
		StartMenuDir:    startMenuDir,
		SkipStartMenu:   true,
		InstallPlugin:   true,
		EnableAutostart: false,
		Reg:             reg,
		RegisterPlugin:  stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	if res2.Manifest.ShortcutPath != res1.Manifest.ShortcutPath {
		t.Fatalf("reinstall lost ShortcutPath: got %q, want %q", res2.Manifest.ShortcutPath, res1.Manifest.ShortcutPath)
	}
	if len(res2.Manifest.RegistryValues) != 1 {
		t.Fatalf("reinstall lost RegistryValues: got %+v", res2.Manifest.RegistryValues)
	}

	// Partial failure on fresh install (shortcut creation fails): manifest must still exist recording exe.
	installDir2 := filepath.Join(tmp, "Programs", "a4sx-partial")
	_, err = Install(InstallOptions{
		InstallDir:   installDir2,
		SourceExe:    srcExe2,
		StartMenuDir: startMenuDir,
		Reg:          reg,
		CreateShortcut: func(_, _ string) error {
			return errors.New("shortcut_failed")
		},
	})
	if err == nil {
		t.Fatal("expected shortcut error")
	}
	m, rerr := ReadManifest(filepath.Join(installDir2, ManifestFileName))
	if rerr != nil {
		t.Fatalf("partial install left no manifest: %v", rerr)
	}
	if m.ExePath != filepath.Join(installDir2, ExeName()) {
		t.Fatalf("partial manifest missing ExePath: %+v", m)
	}
}

func TestUninstallJunctionInsidePluginTreePreservesTarget(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	res, err := Install(InstallOptions{
		InstallDir:     installDir,
		SourceExe:      srcExe,
		StateDir:       stateDir,
		SkipStartMenu:  true,
		InstallPlugin:  true,
		Reg:            reg,
		RegisterPlugin: stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	outsideTarget := filepath.Join(tmp, "outside-secret")
	if err := os.MkdirAll(outsideTarget, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	sentinel := filepath.Join(outsideTarget, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("must-survive"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	nestedLink := filepath.Join(res.Manifest.PluginDir, "nested-link")
	if runtime.GOOS == "windows" {
		cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
		if os.Getenv("SystemRoot") == "" {
			cmdExe = `C:\Windows\System32\cmd.exe`
		}
		cmd := exec.Command(cmdExe, "/c", "mklink", "/J", nestedLink, outsideTarget)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
	} else {
		if err := os.Symlink(outsideTarget, nestedLink); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}

	if _, err := Uninstall(UninstallOptions{
		InstallDir:       installDir,
		StateDir:         stateDir,
		SkipStopProxies:  true,
		UnregisterPlugin: stubUnregisterPlugin,
		Reg:              reg,
	}); err != nil {
		t.Fatalf("Uninstall with junction inside plugin tree: %v", err)
	}

	if _, err := os.Stat(res.Manifest.MarketplaceDir); !os.IsNotExist(err) {
		t.Fatalf("expected marketplace dir removed, stat err=%v", err)
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || string(got) != "must-survive" {
		t.Fatalf("outside target was damaged through nested junction/symlink: err=%v got=%q", err, got)
	}
}

func TestUninstallDefaultUnregisterPluginCalledWhenHookNil(t *testing.T) {
	// Verify that when UnregisterPlugin is nil and `claude` is not found,
	// Uninstall invokes the default ccplugin.UnregisterFromClaudeCtx path cleanly,
	// removes the marketplace tree, and sets PluginUnregistered=false (skipped).
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	res, err := Install(InstallOptions{
		InstallDir:     installDir,
		SourceExe:      srcExe,
		StateDir:       stateDir,
		SkipStartMenu:  true,
		InstallPlugin:  true,
		Reg:            reg,
		RegisterPlugin: stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	ures, err := Uninstall(UninstallOptions{
		InstallDir:       installDir,
		StateDir:         stateDir,
		SkipStopProxies:  true,
		UnregisterPlugin: nil, // exercises default ccplugin.UnregisterFromClaudeCtx
		Reg:              reg,
	})
	if err != nil {
		t.Fatalf("Uninstall with default UnregisterPlugin: %v", err)
	}
	if ures.PluginUnregistered {
		t.Fatal("expected PluginUnregistered=false when claude CLI is not found")
	}
	if _, err := os.Stat(res.Manifest.MarketplaceDir); !os.IsNotExist(err) {
		t.Fatalf("expected marketplace dir removed, stat err=%v", err)
	}
}

func TestDefaultInstallAndUninstallLeavePythonSharedPluginUntouched(t *testing.T) {
	// C-S1: By default (InstallPlugin=false), native Install MUST NOT touch any pre-existing
	// Python-created shared Claude Code plugin tree, and default Uninstall MUST NOT remove or
	// unregister it.
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-native-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	pyPluginDir := filepath.Join(stateDir, "a4sx", "claude-code-plugin", "a4sx-mesh")
	if err := pf.SecureDir(pyPluginDir, stateDir); err != nil {
		t.Fatalf("secure pyPluginDir: %v", err)
	}
	pySentinel := filepath.Join(pyPluginDir, "python-owned.json")
	sentinelBody := []byte(`{"owner":"python-amdx"}`)
	if err := os.WriteFile(pySentinel, sentinelBody, 0o600); err != nil {
		t.Fatalf("write pySentinel: %v", err)
	}

	registerCalled := false
	res, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
		// InstallPlugin intentionally omitted (defaults to false).
		Reg: reg,
		RegisterPlugin: func(_ context.Context, _ string, _ bool) (bool, string) {
			registerCalled = true
			return true, ""
		},
	})
	if err != nil {
		t.Fatalf("default Install: %v", err)
	}
	if registerCalled || res.Plugin != nil || res.PluginRegistered {
		t.Fatalf("default Install must not touch plugin: called=%v plugin=%v reg=%v",
			registerCalled, res.Plugin, res.PluginRegistered)
	}
	if res.Manifest.MarketplaceDir != "" || res.Manifest.PluginDir != "" || res.Manifest.PluginRegistered {
		t.Fatalf("default Install manifest must not claim shared plugin: %+v", res.Manifest)
	}
	if got, err := os.ReadFile(pySentinel); err != nil || !bytes.Equal(got, sentinelBody) {
		t.Fatalf("default Install modified pre-existing Python plugin: err=%v got=%q", err, got)
	}

	unregisterCalled := false
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		UnregisterPlugin: func(_ context.Context, _ string) (bool, error) {
			unregisterCalled = true
			return true, nil
		},
		Reg: reg,
	})
	if err != nil {
		t.Fatalf("default Uninstall: %v", err)
	}
	if unregisterCalled || ures.PluginUnregistered {
		t.Fatalf("default Uninstall must not unregister Python-owned plugin: called=%v flag=%v",
			unregisterCalled, ures.PluginUnregistered)
	}
	if got, err := os.ReadFile(pySentinel); err != nil || !bytes.Equal(got, sentinelBody) {
		t.Fatalf("default Uninstall damaged Python-owned plugin: err=%v got=%q", err, got)
	}
}

func TestOptInPluginInstallPreservesPreExistingPythonPluginOnUninstall(t *testing.T) {
	// S4: When opt-in InstallPlugin=true runs and a shared Python plugin tree already
	// existed beforehand, Manifest.PluginPreExisting=true is recorded and Uninstall
	// MUST NOT remove or unregister the pre-existing plugin.
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-native-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	pyPluginDir := filepath.Join(stateDir, "a4sx", "claude-code-plugin", "a4sx-mesh")
	if err := pf.SecureDir(pyPluginDir, stateDir); err != nil {
		t.Fatalf("secure pyPluginDir: %v", err)
	}
	pySentinel := filepath.Join(pyPluginDir, "pre-existing-marker.txt")
	if err := os.WriteFile(pySentinel, []byte("python-was-here"), 0o600); err != nil {
		t.Fatalf("write pySentinel: %v", err)
	}

	res, err := Install(InstallOptions{
		InstallDir:     installDir,
		SourceExe:      srcExe,
		StateDir:       stateDir,
		SkipStartMenu:  true,
		InstallPlugin:  true,
		Reg:            reg,
		RegisterPlugin: stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("Install(InstallPlugin=true): %v", err)
	}
	if !res.Manifest.PluginPreExisting {
		t.Fatal("expected Manifest.PluginPreExisting=true when plugin dir existed before install")
	}

	unregisterCalled := false
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		UnregisterPlugin: func(_ context.Context, _ string) (bool, error) {
			unregisterCalled = true
			return true, nil
		},
		Reg: reg,
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if unregisterCalled || ures.PluginUnregistered {
		t.Fatalf("Uninstall must not unregister pre-existing plugin: called=%v flag=%v",
			unregisterCalled, ures.PluginUnregistered)
	}
	if _, err := os.Stat(pySentinel); err != nil {
		t.Fatalf("Uninstall deleted pre-existing plugin tree: %v", err)
	}
}

func TestOptInPluginUninstallSkipsUnregisterWhenNeverRegistered(t *testing.T) {
	// S5: When opt-in InstallPlugin=true ran but registration did not succeed (e.g. claude
	// not installed at install time), Manifest.PluginRegistered=false, so Uninstall removes
	// the newly created plugin tree WITHOUT calling UnregisterPlugin.
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-native-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	res, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
		InstallPlugin: true,
		Reg:           reg,
		RegisterPlugin: func(_ context.Context, _ string, _ bool) (bool, string) {
			return false, "" // claude not found
		},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if res.Manifest.PluginRegistered || res.Manifest.PluginPreExisting {
		t.Fatalf("unexpected manifest flags: registered=%v preExisting=%v",
			res.Manifest.PluginRegistered, res.Manifest.PluginPreExisting)
	}

	unregisterCalled := false
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		UnregisterPlugin: func(_ context.Context, _ string) (bool, error) {
			unregisterCalled = true
			return true, nil
		},
		Reg: reg,
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if unregisterCalled || ures.PluginUnregistered {
		t.Fatalf("Uninstall must not call UnregisterPlugin when never registered: called=%v flag=%v",
			unregisterCalled, ures.PluginUnregistered)
	}
	if _, err := os.Stat(res.Manifest.MarketplaceDir); !os.IsNotExist(err) {
		t.Fatalf("expected newly created marketplace dir removed, stat err=%v", err)
	}
}

func TestInstallPackageHasNoDirectPathOrRegistryWritesOutsideRegBackend(t *testing.T) {
	// C-S2: Source-level guard confirming internal/install contains no PATH mutations
	// or direct Windows Registry / Environment writes outside winRegBackend in platform_windows.go.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		src := string(raw)
		for _, forbidden := range []string{
			`os.Setenv("PATH"`,
			`HKCU\Environment`,
			`CurrentControlSet\Control\Session Manager\Environment`,
			`setx`,
		} {
			if strings.Contains(src, forbidden) {
				t.Errorf("%s contains forbidden PATH/Environment mutation %q", name, forbidden)
			}
		}
		if name != "platform_windows.go" && strings.Contains(src, "golang.org/x/sys/windows/registry") {
			t.Errorf("%s imports windows/registry directly outside platform_windows.go", name)
		}
	}
}

func TestUninstallKeepPluginPreservesPluginAndSkipsUnregister(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-v0.59.191"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	startMenuDir := filepath.Join(tmp, "StartMenu")
	stateDir := filepath.Join(tmp, "state")
	reg := newMemReg()

	res, err := Install(InstallOptions{
		InstallDir:     installDir,
		SourceExe:      srcExe,
		StateDir:       stateDir,
		StartMenuDir:   startMenuDir,
		InstallPlugin:  true,
		Reg:            reg,
		CreateShortcut: stubShortcut,
		RegisterPlugin: stubRegisterPlugin,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	unregCalled := false
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StartMenuDir:    startMenuDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		KeepPlugin:      true,
		UnregisterPlugin: func(_ context.Context, _ string) (bool, error) {
			unregCalled = true
			return true, nil
		},
		Reg: reg,
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if unregCalled || ures.PluginUnregistered || !ures.PluginKept {
		t.Fatalf("KeepPlugin=true must preserve plugin: called=%v unreg=%v kept=%v",
			unregCalled, ures.PluginUnregistered, ures.PluginKept)
	}
	if _, err := os.Stat(res.Manifest.MarketplaceDir); err != nil {
		t.Fatalf("expected marketplace dir preserved, stat err=%v", err)
	}
}

func TestInstallAutostartUsesTrayBinaryOnlyWhenRecordedInManifest(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatalf("ensurePrivateDir: %v", err)
	}
	trayExe := filepath.Join(installDir, TrayExeName())
	if err := os.WriteFile(trayExe, []byte("a4sx-mesh-tray"), 0o700); err != nil {
		t.Fatalf("write fake tray exe: %v", err)
	}

	// 1. Unrecorded sibling a4sx-mesh.exe MUST NOT be auto-adopted into HKCU\Run or manifest.Files.
	reg := newMemReg()
	res, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             reg,
	})
	if err != nil {
		t.Fatalf("Install with unrecorded sibling tray binary failed: %v", err)
	}
	regKey := RunKeyPath + "\\" + RunValueName
	wantHeadlessVal := `"` + res.ExePath + `" orchestrate`
	if got := reg.vals[regKey]; got != wantHeadlessVal {
		t.Fatalf("unrecorded sibling must not be adopted: got %q, want %q", got, wantHeadlessVal)
	}
	for _, f := range res.Manifest.Files {
		if sameCleanPath(f, trayExe) {
			t.Fatalf("unrecorded sibling %q must not be added to manifest.Files: %+v", trayExe, res.Manifest.Files)
		}
	}

	// 2. When the verified manifest explicitly records trayExe in Files (e.g. desktop installer),
	// Install preserves it and writes "<trayExe>" --hidden --signin to HKCU\Run\a4sx.
	res.Manifest.Files = append(res.Manifest.Files, trayExe)
	if err := WriteManifest(res.ManifestPath, res.Manifest); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	res2, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             reg,
	})
	if err != nil {
		t.Fatalf("Install with manifest-recorded tray binary failed: %v", err)
	}
	wantTrayVal := `"` + trayExe + `" --hidden --signin`
	if got := reg.vals[regKey]; got != wantTrayVal {
		t.Fatalf("Run value with recorded tray = %q, want %q", got, wantTrayVal)
	}
	if len(res2.Manifest.RegistryValues) != 1 || res2.Manifest.RegistryValues[0].Value != wantTrayVal {
		t.Fatalf("manifest registry value = %+v, want %q", res2.Manifest.RegistryValues, wantTrayVal)
	}

	// 3. Headless fallback: when sibling tray binary is absent on disk, falls back to "<exe>" orchestrate.
	if err := os.Remove(trayExe); err != nil {
		t.Fatalf("remove tray exe: %v", err)
	}
	res3, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       srcExe,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             reg,
	})
	if err != nil {
		t.Fatalf("Install after removing tray binary failed: %v", err)
	}
	if got := reg.vals[regKey]; got != wantHeadlessVal {
		t.Fatalf("Run value without sibling tray = %q, want %q", got, wantHeadlessVal)
	}
	if len(res3.Manifest.RegistryValues) != 1 || res3.Manifest.RegistryValues[0].Value != wantHeadlessVal {
		t.Fatalf("manifest headless registry value = %+v, want %q", res3.Manifest.RegistryValues, wantHeadlessVal)
	}
}

func TestInstallInPlaceSameFileSkipsSelfCopyAndWatchdog(t *testing.T) {
	tmp := t.TempDir()
	stageDir := filepath.Join(tmp, "stage")
	if err := ensurePrivateDir(stageDir); err != nil {
		t.Fatalf("ensurePrivateDir(stageDir): %v", err)
	}
	srcExe := filepath.Join(stageDir, ExeName())
	if err := os.WriteFile(srcExe, []byte("a4sx-in-place-bin"), 0o700); err != nil {
		t.Fatalf("write srcExe: %v", err)
	}
	wdPayload := []byte("a4sx-watchdog-in-place-bin")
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

	// Re-run Install in-place using the already-installed binary as SourceExe (e.g. `native\a4sx.exe install --autostart`).
	res2, err := Install(InstallOptions{
		InstallDir:      installDir,
		SourceExe:       res1.ExePath,
		SkipStartMenu:   true,
		EnableAutostart: true,
		Reg:             reg,
	})
	if err != nil {
		t.Fatalf("in-place Install failed: %v", err)
	}
	if !sameCleanPath(res2.ExePath, res1.ExePath) {
		t.Fatalf("ExePath = %q, want %q", res2.ExePath, res1.ExePath)
	}
	// Self-copy must be skipped, so no .prev files should be created.
	for _, p := range []string{res2.ExePath + ".prev", filepath.Join(installDir, WatchdogExeName()) + ".prev"} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("unexpected .prev file %s after in-place install (err=%v)", p, err)
		}
	}
	regKey := RunKeyPath + "\\" + RunValueName
	if got, want := reg.vals[regKey], `"`+res2.ExePath+`" orchestrate`; got != want {
		t.Fatalf("HKCU Run value = %q, want %q", got, want)
	}
}

func testSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
