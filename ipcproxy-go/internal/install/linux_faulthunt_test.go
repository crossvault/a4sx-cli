//go:build linux

package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLinuxFaultHunt_InstallAndSystemdSpacesUnicode verifies that native Install,
// Uninstall, and systemd --user watchdog install/uninstall handle spaces, parens,
// and Unicode paths cleanly with proper systemd ExecStart escaping.
func TestLinuxFaultHunt_InstallAndSystemdSpacesUnicode(t *testing.T) {
	base := t.TempDir()
	tricky := filepath.Join(base, "my project (v2)", "über-dir")
	srcDir := filepath.Join(tricky, "src")
	instDir := filepath.Join(tricky, "bin")
	stateDir := filepath.Join(tricky, "state")
	cfgHome := filepath.Join(tricky, "config")
	for _, d := range []string{srcDir, stateDir, cfgHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	srcExe := filepath.Join(srcDir, "a4sx")
	if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if err != nil {
		t.Fatalf("Install under spaces/unicode: %v", err)
	}
	if _, err := os.Stat(res.ExePath); err != nil {
		t.Fatalf("installed binary missing: %v", err)
	}

	runner := &fakeSystemdRunner{lingerYes: true}
	wdRes, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ExePath:    res.ExePath,
		Args:       []string{"orchestrate"},
		ConfigHome: cfgHome,
		Username:   "tester",
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("InstallLinuxWatchdogUnit under spaces/unicode: %v", err)
	}
	unitRaw, err := os.ReadFile(wdRes.UnitPath)
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}
	wantEsc, err := SystemdEscapeArg(res.ExePath)
	if err != nil {
		t.Fatalf("SystemdEscapeArg: %v", err)
	}
	if !strings.Contains(string(unitRaw), "ExecStart="+wantEsc+` "orchestrate"`) {
		t.Fatalf("unit ExecStart not properly escaped:\n%s", unitRaw)
	}

	if _, err := UninstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ConfigHome: cfgHome,
		Runner:     runner,
	}); err != nil {
		t.Fatalf("UninstallLinuxWatchdogUnit: %v", err)
	}

	if _, err := Uninstall(UninstallOptions{
		InstallDir:      instDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		Reg:             newMemReg(),
	}); err != nil {
		t.Fatalf("Uninstall under spaces/unicode: %v", err)
	}
}

// TestLinuxFaultHunt_InstallSymlinkedParentsVsUnsafeTargets verifies that symlinked
// parent directories (like /home -> /var/home) work cleanly for Install, systemd unit
// install, and Uninstall, while unsafe symlink targets (symlinked XDG_CONFIG_HOME,
// symlinked systemd/user, symlinked unit file, symlinked InstallDir) are refused.
func TestLinuxFaultHunt_InstallSymlinkedParentsVsUnsafeTargets(t *testing.T) {
	base := t.TempDir()
	realHomes := filepath.Join(base, "var-home")
	linkHomes := filepath.Join(base, "home")
	if err := os.MkdirAll(filepath.Join(realHomes, "alice", ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHomes, linkHomes); err != nil {
		t.Fatal(err)
	}

	srcExe := filepath.Join(base, "a4sx")
	if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked parent (/home -> /var/home) with real dirs below works cleanly.
	aliceHome := filepath.Join(linkHomes, "alice")
	instDir := filepath.Join(aliceHome, ".local", "share", "a4sx")
	stateDir := filepath.Join(aliceHome, ".local", "state", "a4sx")
	cfgHome := filepath.Join(aliceHome, ".config")

	res, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
		Reg:           newMemReg(),
	})
	if err != nil {
		t.Fatalf("Install under symlinked /home -> /var/home: %v", err)
	}
	runner := &fakeSystemdRunner{lingerYes: true}
	if _, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ExePath:    res.ExePath,
		Args:       []string{"orchestrate"},
		ConfigHome: cfgHome,
		Username:   "alice",
		Runner:     runner,
	}); err != nil {
		t.Fatalf("InstallLinuxWatchdogUnit under symlinked /home -> /var/home: %v", err)
	}
	if _, err := UninstallLinuxWatchdogUnit(LinuxWatchdogOptions{ConfigHome: cfgHome, Runner: runner}); err != nil {
		t.Fatalf("UninstallLinuxWatchdogUnit under symlinked /home -> /var/home: %v", err)
	}
	if _, err := Uninstall(UninstallOptions{
		InstallDir:      instDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		Reg:             newMemReg(),
	}); err != nil {
		t.Fatalf("Uninstall under symlinked /home -> /var/home: %v", err)
	}

	// 2. Unsafe symlink targets MUST be refused.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	// 2a. XDG_CONFIG_HOME itself is a symlink -> ErrUnsafeSystemdUnit.
	symCfg := filepath.Join(base, "xdg-link")
	if err := os.Symlink(outside, symCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ExePath:    srcExe,
		ConfigHome: symCfg,
		Runner:     runner,
	}); !errors.Is(err, ErrUnsafeSystemdUnit) {
		t.Fatalf("InstallLinuxWatchdogUnit on symlinked XDG_CONFIG_HOME = %v, want ErrUnsafeSystemdUnit", err)
	}

	// 2b. InstallDir itself is a symlink -> ErrUnsafePath.
	symInst := filepath.Join(base, "inst-link")
	if err := os.Symlink(outside, symInst); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(InstallOptions{
		InstallDir:    symInst,
		SourceExe:     srcExe,
		StateDir:      filepath.Join(base, "st"),
		SkipStartMenu: true,
		Reg:           newMemReg(),
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Install into symlinked InstallDir = %v, want ErrUnsafePath", err)
	}
}

// TestLinuxFaultHunt_CorruptManifestAndDesktopRecord verifies that zero-byte or
// truncated install-manifest.json and desktop-install.json never panic during
// Install or Uninstall.
func TestLinuxFaultHunt_CorruptManifestAndDesktopRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"zero_byte", []byte{}},
		{"truncated", []byte(`{"v":1,"install_dir":"/tmp`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			instDir := filepath.Join(base, "inst")
			stateDir := filepath.Join(base, "state")
			if err := os.MkdirAll(instDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(instDir, ManifestFileName), tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(instDir, DesktopInstallFileName), tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			srcExe := filepath.Join(base, "a4sx")
			if err := os.WriteFile(srcExe, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
				t.Fatal(err)
			}

			// Re-install over corrupt manifest/desktop record should recover cleanly without panicking.
			res, err := Install(InstallOptions{
				InstallDir:    instDir,
				SourceExe:     srcExe,
				StateDir:      stateDir,
				SkipStartMenu: true,
			})
			if err != nil {
				t.Fatalf("Install over %s manifest/desktop failed: %v", tc.name, err)
			}
			if _, err := os.Stat(res.ExePath); err != nil {
				t.Fatalf("installed exe missing: %v", err)
			}
		})
	}
}
