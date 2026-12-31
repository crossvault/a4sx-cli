package install

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func setupMacLifecycleTestEnv(t *testing.T) (homeDir, appsDir, binLink, plistDir, logsDir string) {
	t.Helper()
	tmp := t.TempDir()
	if runtime.GOOS != "windows" {
		if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
			tmp = resolved
		}
	}

	homeDir = tmp
	appsDir = filepath.Join(homeDir, "Applications")
	binLink = filepath.Join(homeDir, ".local", "bin", "a4sx")
	plistDir = filepath.Join(homeDir, "Library", "LaunchAgents")
	logsDir = filepath.Join(homeDir, "Library", "Logs", "a4sx")

	origEuid := euidFunc
	origOwner := fileOwnerUIDFunc
	origHome := currentUserHomeDirFunc
	origAllowed := allowedBundleParentsFunc
	origLaunchAgentsDir := defaultLaunchAgentsDirFunc
	origProgPath := launchAgentProgramPathFunc
	t.Cleanup(func() {
		euidFunc = origEuid
		fileOwnerUIDFunc = origOwner
		currentUserHomeDirFunc = origHome
		allowedBundleParentsFunc = origAllowed
		defaultLaunchAgentsDirFunc = origLaunchAgentsDir
		launchAgentProgramPathFunc = origProgPath
	})

	euidFunc = func() int { return 501 }
	currentUserHomeDirFunc = func() (string, error) { return homeDir, nil }
	defaultLaunchAgentsDirFunc = func() (string, error) { return plistDir, nil }

	if runtime.GOOS != "windows" {
		realUID := os.Geteuid()
		fileOwnerUIDFunc = func(fi os.FileInfo) (int, bool) {
			uid, ok := defaultFileOwnerUID(fi)
			if !ok {
				return -1, false
			}
			if uid == realUID {
				return 501, true
			}
			return uid, true
		}
		allowedBundleParentsFunc = func() []string { return []string{appsDir} }
	} else {
		allowedBundleParentsFunc = func() []string { return []string{"/Users/alice/Applications"} }
		launchAgentProgramPathFunc = func(_ string) string {
			return "/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx"
		}
	}

	return homeDir, appsDir, binLink, plistDir, logsDir
}

func writeFakeA4sxBinary(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake binary %s: %v", p, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatalf("chmod %s: %v", p, err)
		}
	}
	return p
}

func canCreateTestSymlink(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return true
	}
	probeDir := t.TempDir()
	target := filepath.Join(probeDir, "target")
	link := filepath.Join(probeDir, "link")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		return false
	}
	return os.Symlink(target, link) == nil
}

func TestInstallMacOSRefusesRootFailClosed(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	euidFunc = func() int { return 0 }

	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1")
	runner := newMemLaunchAgentRunner()

	_, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !canCreateTestSymlink(t),
	})
	if !errors.Is(err, ErrLaunchAgentRefusedAsRoot) {
		t.Fatalf("got err=%v, want ErrLaunchAgentRefusedAsRoot", err)
	}
	if err.Error() != MsgLaunchAgentRefusedAsRoot {
		t.Fatalf("got message %q, want %q", err.Error(), MsgLaunchAgentRefusedAsRoot)
	}
	if _, statErr := os.Stat(appsDir); !os.IsNotExist(statErr) {
		t.Fatalf("appsDir must not be created on root refusal, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(plistDir); !os.IsNotExist(statErr) {
		t.Fatalf("plistDir must not be created on root refusal, statErr=%v", statErr)
	}
	if len(runner.bootstrapped) != 0 || len(runner.bootedOut) != 0 {
		t.Fatalf("runner must not be called on root refusal")
	}
}

func TestInstallMacOSConsentRequiredFailClosed(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1")
	runner := newMemLaunchAgentRunner()

	_, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: false,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !canCreateTestSymlink(t),
	})
	if !errors.Is(err, ErrLaunchAgentConsentRequired) {
		t.Fatalf("got err=%v, want ErrLaunchAgentConsentRequired", err)
	}
	if _, statErr := os.Stat(appsDir); !os.IsNotExist(statErr) {
		t.Fatalf("appsDir must not be created when consent is missing, statErr=%v", statErr)
	}
	if len(runner.bootstrapped) != 0 {
		t.Fatalf("runner must not be called without consent")
	}
}

func TestInstallMacOSBundleAndLaunchAgentWithConsent(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src1 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "binary-v1")
	runner := newMemLaunchAgentRunner()
	haveSymlink := canCreateTestSymlink(t)

	res, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src1,
		Version:            "1.2.3",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !haveSymlink,
	})
	if err != nil {
		t.Fatalf("InstallMacOS: %v", err)
	}
	if !res.LaunchAgentInstalled || res.LaunchAgentLabel != WatchdogLaunchAgentLabel {
		t.Fatalf("expected LaunchAgent installed with watchdog label, got %+v", res)
	}
	if len(runner.bootstrapped) != 1 || runner.bootstrapped[WatchdogLaunchAgentLabel] != res.LaunchAgentPlistPath {
		t.Fatalf("expected 1 bootstrap call for watchdog, got %v", runner.bootstrapped)
	}
	if _, err := os.Stat(res.InfoPlistPath); err != nil {
		t.Fatalf("missing Info.plist: %v", err)
	}
	gotBin, err := os.ReadFile(res.BinaryPath)
	if err != nil || string(gotBin) != "binary-v1" {
		t.Fatalf("unexpected bundle binary content: %q err=%v", string(gotBin), err)
	}
	if haveSymlink {
		target, err := os.Readlink(binLink)
		if err != nil {
			t.Fatalf("Readlink %s: %v", binLink, err)
		}
		if !sameCleanPath(target, res.BinaryPath) {
			t.Fatalf("CLI symlink target = %q, want %q", target, res.BinaryPath)
		}
	}

	// Verify plist on disk contains pinned watchdog label and canonical ProgramArguments.
	plistRaw, err := os.ReadFile(res.LaunchAgentPlistPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	if !strings.Contains(string(plistRaw), WatchdogLaunchAgentLabel) || !strings.Contains(string(plistRaw), "<string>orchestrate</string>") {
		t.Fatalf("unexpected plist contents:\n%s", string(plistRaw))
	}

	// Reinstall (atomic swap) with new binary content and version.
	src2 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "binary-v2")
	res2, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src2,
		Version:            "1.2.4",
		InstallLaunchAgent: false,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !haveSymlink,
	})
	if err != nil {
		t.Fatalf("InstallMacOS reinstall: %v", err)
	}
	if res2.LaunchAgentInstalled {
		t.Fatal("reinstall with InstallLaunchAgent=false must not report LaunchAgentInstalled")
	}
	gotBin2, err := os.ReadFile(res2.BinaryPath)
	if err != nil || string(gotBin2) != "binary-v2" {
		t.Fatalf("expected atomic swap to binary-v2, got %q err=%v", string(gotBin2), err)
	}
	info2, err := os.ReadFile(res2.InfoPlistPath)
	if err != nil || !strings.Contains(string(info2), "<string>1.2.4</string>") {
		t.Fatalf("expected Info.plist updated to 1.2.4, got err=%v", err)
	}
}

func TestInstallMacOSNoLaunchAgent(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "binary-only")
	runner := newMemLaunchAgentRunner()

	res, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: false,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !canCreateTestSymlink(t),
	})
	if err != nil {
		t.Fatalf("InstallMacOS without LaunchAgent: %v", err)
	}
	if res.LaunchAgentInstalled || res.LaunchAgentPlistPath != "" {
		t.Fatalf("expected no LaunchAgent installed, got %+v", res)
	}
	if len(runner.bootstrapped) != 0 {
		t.Fatalf("runner must not be called when InstallLaunchAgent=false")
	}
	if _, err := os.Stat(plistDir); !os.IsNotExist(err) {
		t.Fatalf("plistDir must not be created when InstallLaunchAgent=false")
	}
}

func TestUninstallMacOSRefusesRootAndIsIdempotent(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1")
	runner := newMemLaunchAgentRunner()
	haveSymlink := canCreateTestSymlink(t)

	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !haveSymlink,
	})
	if err != nil {
		t.Fatalf("InstallMacOS: %v", err)
	}

	// 1. Root refusal leaves everything untouched.
	euidFunc = func() int { return 0 }
	if _, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		SkipStopProxies:   true,
	}); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) {
		t.Fatalf("root uninstall: got %v, want ErrLaunchAgentRefusedAsRoot", err)
	}
	if _, err := os.Stat(inst.BundlePath); err != nil {
		t.Fatalf("bundle must survive root refusal: %v", err)
	}
	if _, err := os.Stat(inst.LaunchAgentPlistPath); err != nil {
		t.Fatalf("plist must survive root refusal: %v", err)
	}

	// 2. Non-root uninstall cleanly removes LaunchAgent, symlink, and bundle.
	euidFunc = func() int { return 501 }
	ures, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		SkipStopProxies:   true,
	})
	if err != nil {
		t.Fatalf("UninstallMacOS: %v", err)
	}
	if !ures.BundleRemoved || !ures.LaunchAgentRemoved {
		t.Fatalf("expected bundle + LaunchAgent removed, got %+v", ures)
	}
	if haveSymlink && !ures.CLISymlinkRemoved {
		t.Fatalf("expected CLI symlink removed, got %+v", ures)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != WatchdogLaunchAgentLabel {
		t.Fatalf("expected Bootout for watchdog, got %v", runner.bootedOut)
	}
	if _, err := os.Stat(inst.BundlePath); !os.IsNotExist(err) {
		t.Fatalf("bundle still exists: %v", err)
	}
	if _, err := os.Stat(inst.LaunchAgentPlistPath); !os.IsNotExist(err) {
		t.Fatalf("plist still exists: %v", err)
	}
	if haveSymlink {
		if _, err := os.Lstat(binLink); !os.IsNotExist(err) {
			t.Fatalf("CLI symlink still exists: %v", err)
		}
	}

	// 3. Second uninstall is cleanly idempotent when nothing is installed.
	ures2, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		SkipStopProxies:   true,
	})
	if err != nil {
		t.Fatalf("idempotent UninstallMacOS: %v", err)
	}
	if ures2.BundleRemoved || ures2.LaunchAgentRemoved || ures2.CLISymlinkRemoved {
		t.Fatalf("second uninstall should report nothing removed, got %+v", ures2)
	}
}

func TestUninstallMacOSRefusesUnrelatedFileAndSymlink(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1")
	runner := newMemLaunchAgentRunner()

	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     true,
	})
	if err != nil {
		t.Fatalf("InstallMacOS: %v", err)
	}

	// Case 1: Regular unrelated file at ~/.local/bin/a4sx must be refused before mutating anything.
	if err := os.MkdirAll(filepath.Dir(binLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binLink, []byte("unrelated-user-script"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		SkipStopProxies:   true,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("unrelated regular file: got %v, want ErrUnsafePath", err)
	}
	if _, err := os.Stat(binLink); err != nil {
		t.Fatalf("unrelated regular file must not be removed: %v", err)
	}
	if _, err := os.Stat(inst.BundlePath); err != nil {
		t.Fatalf("bundle must remain untouched when symlink check refuses: %v", err)
	}
	if len(runner.bootedOut) != 0 {
		t.Fatalf("LaunchAgent must not be booted out when pre-check refuses")
	}

	// Case 2: Symlink pointing to an unrelated binary must also be refused before mutating anything.
	if canCreateTestSymlink(t) {
		_ = os.Remove(binLink)
		otherBin := writeFakeA4sxBinary(t, t.TempDir(), "other-tool", "other")
		if err := os.Symlink(otherBin, binLink); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := UninstallMacOS(MacUninstallOptions{
			AppsDir:           appsDir,
			CLISymlinkPath:    binLink,
			LaunchAgentsDir:   plistDir,
			LaunchAgentRunner: runner,
			SkipStopProxies:   true,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("unrelated symlink: got %v, want ErrUnsafePath", err)
		}
		if _, err := os.Lstat(binLink); err != nil {
			t.Fatalf("unrelated symlink must not be removed: %v", err)
		}
		if len(runner.bootedOut) != 0 {
			t.Fatalf("LaunchAgent must not be booted out when unrelated symlink refuses")
		}
	}
}

func TestApplyMacOSUpdateSwapsBundleAndRestartsLaunchAgent(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	haveSymlink := canCreateTestSymlink(t)

	// Case A: LaunchAgent IS installed -> swaps bundle and restarts LaunchAgent (bootout + bootstrap).
	src1 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	runner := newMemLaunchAgentRunner()
	if _, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src1,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !haveSymlink,
	}); err != nil {
		t.Fatalf("initial InstallMacOS: %v", err)
	}

	// Reset runner counters before update.
	runner.bootstrapped = map[string]string{}
	runner.bootedOut = nil

	src2 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v2-binary")
	upRes, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src2,
		Version:           "1.1.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    !haveSymlink,
	})
	if err != nil {
		t.Fatalf("ApplyMacOSUpdate with LaunchAgent: %v", err)
	}
	if !upRes.LaunchAgentRestarted {
		t.Fatalf("expected LaunchAgentRestarted=true, got %+v", upRes)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != WatchdogLaunchAgentLabel {
		t.Fatalf("expected 1 bootout on update restart, got %v", runner.bootedOut)
	}
	if len(runner.bootstrapped) != 1 || runner.bootstrapped[WatchdogLaunchAgentLabel] != upRes.LaunchAgentPlistPath {
		t.Fatalf("expected 1 bootstrap on update restart, got %v", runner.bootstrapped)
	}
	gotBin, err := os.ReadFile(upRes.BinaryPath)
	if err != nil || string(gotBin) != "v2-binary" {
		t.Fatalf("expected swapped v2-binary, got %q err=%v", string(gotBin), err)
	}
	infoPlist, err := os.ReadFile(filepath.Join(upRes.BundlePath, "Contents", "Info.plist"))
	if err != nil || !strings.Contains(string(infoPlist), "<string>1.1.0</string>") {
		t.Fatalf("expected Info.plist version 1.1.0, err=%v", err)
	}

	// Case B: LaunchAgent NOT installed -> swaps bundle, does NOT install or restart LaunchAgent.
	if err := UninstallLaunchAgent(WatchdogLaunchAgentLabel, plistDir, runner); err != nil {
		t.Fatalf("UninstallLaunchAgent: %v", err)
	}
	runner.bootstrapped = map[string]string{}
	runner.bootedOut = nil

	src3 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v3-binary")
	upRes2, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src3,
		Version:           "1.2.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    !haveSymlink,
	})
	if err != nil {
		t.Fatalf("ApplyMacOSUpdate without LaunchAgent: %v", err)
	}
	if upRes2.LaunchAgentRestarted {
		t.Fatalf("expected LaunchAgentRestarted=false when plist not installed")
	}
	if len(runner.bootstrapped) != 0 || len(runner.bootedOut) != 0 {
		t.Fatalf("runner must not be called when LaunchAgent is not installed")
	}
	gotBin3, err := os.ReadFile(upRes2.BinaryPath)
	if err != nil || string(gotBin3) != "v3-binary" {
		t.Fatalf("expected swapped v3-binary, got %q err=%v", string(gotBin3), err)
	}

	// Case C: Root refusal on update.
	euidFunc = func() int { return 0 }
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src3,
		Version:           "1.2.1",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	}); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) {
		t.Fatalf("root ApplyMacOSUpdate: got %v, want ErrLaunchAgentRefusedAsRoot", err)
	}
}

func TestInstallAndUpdateMacOSRefuseUnrelatedCLISymlinkWithoutMutatingBundle(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src1 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	src2 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v2-binary")
	runner := newMemLaunchAgentRunner()

	if err := os.MkdirAll(filepath.Dir(binLink), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. InstallMacOS refuses unrelated regular file BEFORE creating bundle.
	if err := os.WriteFile(binLink, []byte("user-regular-file"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallMacOS(MacInstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LogsDir:           logsDir,
		SourceExe:         src1,
		Version:           "1.0.0",
		LaunchAgentRunner: runner,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("InstallMacOS unrelated file: got %v, want ErrUnsafePath", err)
	}
	if _, err := os.Stat(appsDir); !os.IsNotExist(err) {
		t.Fatalf("InstallMacOS must not create appsDir/bundle when cliSymlink is an unrelated file, err=%v", err)
	}

	// 2. InstallMacOS refuses foreign symlink BEFORE creating bundle.
	if canCreateTestSymlink(t) {
		_ = os.Remove(binLink)
		otherBin := writeFakeA4sxBinary(t, t.TempDir(), "other-cli", "other")
		if err := os.Symlink(otherBin, binLink); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := InstallMacOS(MacInstallOptions{
			AppsDir:           appsDir,
			CLISymlinkPath:    binLink,
			LaunchAgentsDir:   plistDir,
			LogsDir:           logsDir,
			SourceExe:         src1,
			Version:           "1.0.0",
			LaunchAgentRunner: runner,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("InstallMacOS foreign symlink: got %v, want ErrUnsafePath", err)
		}
		if _, err := os.Stat(appsDir); !os.IsNotExist(err) {
			t.Fatalf("InstallMacOS must not create appsDir/bundle when cliSymlink is a foreign symlink, err=%v", err)
		}
		_ = os.Remove(binLink)
	} else {
		_ = os.Remove(binLink)
	}

	// Install clean v1 bundle so we can verify ApplyMacOSUpdate performs ZERO mutation on refusal.
	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LogsDir:           logsDir,
		SourceExe:         src1,
		Version:           "1.0.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	})
	if err != nil {
		t.Fatalf("clean InstallMacOS: %v", err)
	}

	// 3. ApplyMacOSUpdate refuses unrelated regular file with ZERO bundle mutation.
	if err := os.WriteFile(binLink, []byte("user-regular-file"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src2,
		Version:           "2.0.0",
		LaunchAgentRunner: runner,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ApplyMacOSUpdate unrelated file: got %v, want ErrUnsafePath", err)
	}
	gotBin, err := os.ReadFile(inst.BinaryPath)
	if err != nil || string(gotBin) != "v1-binary" {
		t.Fatalf("bundle must remain unmutated (v1-binary), got %q err=%v", string(gotBin), err)
	}

	// 4. ApplyMacOSUpdate refuses foreign symlink with ZERO bundle mutation.
	if canCreateTestSymlink(t) {
		_ = os.Remove(binLink)
		otherBin := writeFakeA4sxBinary(t, t.TempDir(), "other-cli-2", "other")
		if err := os.Symlink(otherBin, binLink); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := ApplyMacOSUpdate(MacUpdateOptions{
			AppsDir:           appsDir,
			CLISymlinkPath:    binLink,
			LaunchAgentsDir:   plistDir,
			SourceExe:         src2,
			Version:           "2.0.0",
			LaunchAgentRunner: runner,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("ApplyMacOSUpdate foreign symlink: got %v, want ErrUnsafePath", err)
		}
		gotBin2, err := os.ReadFile(inst.BinaryPath)
		if err != nil || string(gotBin2) != "v1-binary" {
			t.Fatalf("bundle must remain unmutated (v1-binary) after foreign symlink refusal, got %q err=%v", string(gotBin2), err)
		}
	}
}

func TestApplyMacOSUpdateRefusesTamperedPlistBeforeBootout(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src1 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	src2 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v2-binary")
	runner := newMemLaunchAgentRunner()

	// Install clean v1 bundle first so we can verify tampered plist causes ZERO bundle mutation.
	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LogsDir:           logsDir,
		SourceExe:         src1,
		Version:           "1.0.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	})
	if err != nil {
		t.Fatalf("clean InstallMacOS: %v", err)
	}

	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(plistDir, WatchdogLaunchAgentLabel+".plist")
	tampered := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>` + WatchdogLaunchAgentLabel + `</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>evil</string></array>
</dict></plist>
`
	if err := os.WriteFile(plistPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src2,
		Version:           "2.0.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	}); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered plist on update: got %v, want ErrUnsafeLaunchAgent", err)
	}
	if len(runner.bootedOut) != 0 || len(runner.bootstrapped) != 0 {
		t.Fatalf("runner must not be called when on-disk plist fails validation: bootout=%v bootstrap=%v", runner.bootedOut, runner.bootstrapped)
	}
	gotBin, err := os.ReadFile(inst.BinaryPath)
	if err != nil || string(gotBin) != "v1-binary" {
		t.Fatalf("tampered plist must cause zero bundle mutation, got %q err=%v", string(gotBin), err)
	}

	// Also verify #3478 ProgramArguments pinning: valid binary with extra "-c x" args appended
	// must be rejected BEFORE swapping the bundle.
	progPath := launchAgentProgramPathFunc(inst.BinaryPath)
	tamperedArgs := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>Label</key>
	<string>` + WatchdogLaunchAgentLabel + `</string>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + progPath + `</string>
		<string>orchestrate</string>
		<string>-c</string>
		<string>x</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
</dict>
</plist>
`
	if err := os.WriteFile(plistPath, []byte(tamperedArgs), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src2,
		Version:           "2.0.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	}); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered -c x args plist on update: got %v, want ErrUnsafeLaunchAgent", err)
	}
	if len(runner.bootedOut) != 0 || len(runner.bootstrapped) != 0 {
		t.Fatalf("runner must not be called for -c x tampered plist: bootout=%v bootstrap=%v", runner.bootedOut, runner.bootstrapped)
	}
	gotBin2, err := os.ReadFile(inst.BinaryPath)
	if err != nil || string(gotBin2) != "v1-binary" {
		t.Fatalf("-c x tampered plist must cause zero bundle mutation, got %q err=%v", string(gotBin2), err)
	}
}

type failOnceBootstrapRunner struct {
	*memLaunchAgentRunner
	bootstrapCalls int
	failFirstErr   error
}

func (r *failOnceBootstrapRunner) Bootstrap(plistPath, label string) error {
	r.bootstrapCalls++
	if r.bootstrapCalls == 1 && r.failFirstErr != nil {
		return r.failFirstErr
	}
	return r.memLaunchAgentRunner.Bootstrap(plistPath, label)
}

func TestApplyMacOSUpdateRollsBackBundleAndRebootstrapsOnBootstrapFailure(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src1 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	src2 := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v2-binary")

	mem := newMemLaunchAgentRunner()
	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src1,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  mem,
		SkipCLISymlink:     true,
	})
	if err != nil {
		t.Fatalf("initial InstallMacOS: %v", err)
	}

	mem.bootstrapped = map[string]string{}
	mem.bootedOut = nil
	wantErr := errors.New("simulated_bootstrap_failure")
	flaky := &failOnceBootstrapRunner{memLaunchAgentRunner: mem, failFirstErr: wantErr}

	_, err = ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src2,
		Version:           "2.0.0",
		LaunchAgentRunner: flaky,
		SkipCLISymlink:    true,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected simulated bootstrap error, got %v", err)
	}

	// Verify previous v1 bundle was restored atomically and .prev backup was cleaned up.
	gotBin, readErr := os.ReadFile(inst.BinaryPath)
	if readErr != nil || string(gotBin) != "v1-binary" {
		t.Fatalf("expected restored v1-binary after rollback, got %q err=%v", string(gotBin), readErr)
	}
	infoPlist, readErr := os.ReadFile(inst.InfoPlistPath)
	if readErr != nil || !strings.Contains(string(infoPlist), "<string>1.0.0</string>") {
		t.Fatalf("expected restored Info.plist 1.0.0, err=%v", readErr)
	}
	if _, statErr := os.Lstat(inst.BundlePath + ".prev"); !os.IsNotExist(statErr) {
		t.Fatalf(".prev backup should be gone after rollback, statErr=%v", statErr)
	}

	// Verify watchdog was re-bootstrapped after rollback so it is never left unloaded.
	if flaky.bootstrapCalls != 2 {
		t.Fatalf("expected 2 bootstrap calls (1 failed + 1 rollback re-bootstrap), got %d", flaky.bootstrapCalls)
	}
	if mem.bootstrapped[WatchdogLaunchAgentLabel] != inst.LaunchAgentPlistPath {
		t.Fatalf("expected watchdog re-bootstrapped after rollback, got %v", mem.bootstrapped)
	}
}

func TestInstallAndUpdateMacOSRefuseDisallowedAppsDir(t *testing.T) {
	_, _, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	disallowedDir := filepath.Join(t.TempDir(), "not-allowed-apps")
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	runner := newMemLaunchAgentRunner()

	if _, err := InstallMacOS(MacInstallOptions{
		AppsDir:           disallowedDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LogsDir:           logsDir,
		SourceExe:         src,
		Version:           "1.0.0",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("InstallMacOS disallowed --dir: got %v, want ErrUnsafePath", err)
	}
	if _, statErr := os.Stat(disallowedDir); !os.IsNotExist(statErr) {
		t.Fatalf("disallowed dir must not be created on InstallMacOS refusal, statErr=%v", statErr)
	}

	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir:           disallowedDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		SourceExe:         src,
		Version:           "1.0.1",
		LaunchAgentRunner: runner,
		SkipCLISymlink:    true,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ApplyMacOSUpdate disallowed --dir: got %v, want ErrUnsafePath", err)
	}
	if _, statErr := os.Stat(disallowedDir); !os.IsNotExist(statErr) {
		t.Fatalf("disallowed dir must not be created on ApplyMacOSUpdate refusal, statErr=%v", statErr)
	}
}

func TestDisableMacOSAutostartRemovesOnlyLaunchAgentAndIsIdempotent(t *testing.T) {
	_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	runner := newMemLaunchAgentRunner()
	haveSymlink := canCreateTestSymlink(t)

	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  runner,
		SkipCLISymlink:     !haveSymlink,
	})
	if err != nil {
		t.Fatalf("InstallMacOS: %v", err)
	}

	// 1. Root refusal fails closed and leaves LaunchAgent + bundle untouched.
	euidFunc = func() int { return 0 }
	if _, err := DisableMacOSAutostart(MacDisableAutostartOptions{
		AppsDir:           appsDir,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
	}); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) {
		t.Fatalf("root DisableMacOSAutostart: got %v, want ErrLaunchAgentRefusedAsRoot", err)
	}
	if _, err := os.Stat(inst.LaunchAgentPlistPath); err != nil {
		t.Fatalf("plist must survive root refusal: %v", err)
	}
	euidFunc = func() int { return 501 }

	// 2. First call unloads and removes ONLY the LaunchAgent while keeping the .app bundle & symlink intact.
	res1, err := DisableMacOSAutostart(MacDisableAutostartOptions{
		AppsDir:           appsDir,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
	})
	if err != nil {
		t.Fatalf("DisableMacOSAutostart first call: %v", err)
	}
	if !res1.LaunchAgentRemoved || res1.LaunchAgentLabel != WatchdogLaunchAgentLabel {
		t.Fatalf("expected LaunchAgentRemoved=true, got %+v", res1)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != WatchdogLaunchAgentLabel {
		t.Fatalf("expected 1 bootout call, got %v", runner.bootedOut)
	}
	if _, err := os.Stat(inst.LaunchAgentPlistPath); !os.IsNotExist(err) {
		t.Fatalf("plist should be removed, err=%v", err)
	}
	// Verify .app bundle and binary are completely intact.
	gotBin, err := os.ReadFile(inst.BinaryPath)
	if err != nil || string(gotBin) != "v1-binary" {
		t.Fatalf(".app bundle must stay intact after --no-autostart, got %q err=%v", string(gotBin), err)
	}
	if haveSymlink {
		if _, err := os.Lstat(binLink); err != nil {
			t.Fatalf("CLI symlink must stay intact after --no-autostart: %v", err)
		}
	}

	// 3. Second call is idempotent (LaunchAgentRemoved=false, nil error).
	res2, err := DisableMacOSAutostart(MacDisableAutostartOptions{
		AppsDir:           appsDir,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
	})
	if err != nil {
		t.Fatalf("DisableMacOSAutostart second call: %v", err)
	}
	if res2.LaunchAgentRemoved {
		t.Fatalf("second call should report LaunchAgentRemoved=false, got %+v", res2)
	}
}

func TestUninstallMacOSPreChecksLaunchAgentsBeforeStopProxiesAndBootout(t *testing.T) {
	homeDir, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "v1-binary")
	haveSymlink := canCreateTestSymlink(t)

	setupRunner := newMemLaunchAgentRunner()
	inst, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: true,
		LaunchAgentConsent: true,
		LaunchAgentRunner:  setupRunner,
		SkipCLISymlink:     !haveSymlink,
	})
	if err != nil {
		t.Fatalf("InstallMacOS: %v", err)
	}
	savedPlist, err := os.ReadFile(inst.LaunchAgentPlistPath)
	if err != nil {
		t.Fatalf("read installed plist: %v", err)
	}

	// 1. Non-regular watchdog plist (directory) refuses BEFORE StopProxies and Bootout on all OSes.
	if err := os.Remove(inst.LaunchAgentPlistPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(inst.LaunchAgentPlistPath, 0o700); err != nil {
		t.Fatal(err)
	}
	stopCalled := false
	runner := newMemLaunchAgentRunner()
	if _, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		StopProxies: func() error {
			stopCalled = true
			return nil
		},
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("directory watchdog plist: got %v, want ErrUnsafePath", err)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("directory plist must refuse before StopProxies/Bootout: stopCalled=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Stat(inst.BundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	_ = os.Remove(inst.LaunchAgentPlistPath)

	if !haveSymlink {
		return
	}

	// 2. Symlinked watchdog plist refuses BEFORE StopProxies and Bootout; bundle, CLI symlink,
	//    symlinked plist, and outside target all stay untouched.
	outsideTarget := filepath.Join(homeDir, "outside-keep.plist")
	if err := os.WriteFile(outsideTarget, []byte("keep-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideTarget, inst.LaunchAgentPlistPath); err != nil {
		t.Fatalf("Symlink watchdog plist: %v", err)
	}
	stopCalled = false
	runner = newMemLaunchAgentRunner()
	if _, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		StopProxies: func() error {
			stopCalled = true
			return nil
		},
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlinked watchdog plist: got %v, want ErrUnsafePath", err)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked plist must refuse before StopProxies/Bootout: stopCalled=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Lstat(inst.LaunchAgentPlistPath); err != nil {
		t.Fatalf("symlinked plist must remain untouched: %v", err)
	}
	if got, err := os.ReadFile(outsideTarget); err != nil || string(got) != "keep-outside" {
		t.Fatalf("outside target must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(inst.BundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Lstat(binLink); err != nil {
		t.Fatalf("CLI symlink must remain untouched: %v", err)
	}
	// DisableMacOSAutostart must also fail closed before Bootout.
	if _, err := DisableMacOSAutostart(MacDisableAutostartOptions{
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
	}); !errors.Is(err, ErrUnsafePath) || len(runner.bootedOut) != 0 {
		t.Fatalf("DisableMacOSAutostart symlinked plist: err=%v bootedOut=%v", err, runner.bootedOut)
	}

	// 3. Symlinked LaunchAgentsDir WITH our plist refuses BEFORE StopProxies and Bootout with
	//    ErrLinkedLaunchAgentsDirWithPlist (wrapping ErrUnsafePath); file inside target dir stays untouched.
	_ = os.RemoveAll(plistDir)
	redirectTargetDir := filepath.Join(homeDir, "redirected-agents")
	if err := os.MkdirAll(redirectTargetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	redirectedPlist := filepath.Join(redirectTargetDir, WatchdogLaunchAgentLabel+".plist")
	if err := os.WriteFile(redirectedPlist, savedPlist, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(redirectTargetDir, plistDir); err != nil {
		t.Fatalf("Symlink LaunchAgentsDir: %v", err)
	}
	stopCalled = false
	runner = newMemLaunchAgentRunner()
	_, err = UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		StopProxies: func() error {
			stopCalled = true
			return nil
		},
	})
	if !errors.Is(err, ErrUnsafePath) || !errors.Is(err, ErrLinkedLaunchAgentsDirWithPlist) {
		t.Fatalf("symlinked LaunchAgentsDir with plist: got %v, want ErrUnsafePath + ErrLinkedLaunchAgentsDirWithPlist", err)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked LaunchAgentsDir with plist must refuse before StopProxies/Bootout: stopCalled=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Stat(redirectedPlist); err != nil {
		t.Fatalf("plist inside symlinked LaunchAgentsDir target must remain untouched: %v", err)
	}
	if _, err := os.Stat(inst.BundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Lstat(binLink); err != nil {
		t.Fatalf("CLI symlink must remain untouched: %v", err)
	}
	if _, err := DisableMacOSAutostart(MacDisableAutostartOptions{
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
	}); !errors.Is(err, ErrLinkedLaunchAgentsDirWithPlist) || len(runner.bootedOut) != 0 {
		t.Fatalf("DisableMacOSAutostart symlinked dir with plist: err=%v bootedOut=%v", err, runner.bootedOut)
	}

	// 4. Symlink loop in LaunchAgentsDir (non-ErrNotExist stat error) refuses fail-closed BEFORE StopProxies/Bootout.
	if runtime.GOOS != "windows" {
		loopA := filepath.Join(homeDir, "loop-agents-a")
		loopB := filepath.Join(homeDir, "loop-agents-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatalf("Symlink loopA: %v", err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatalf("Symlink loopB: %v", err)
		}
		stopCalled = false
		runner = newMemLaunchAgentRunner()
		_, loopErr := UninstallMacOS(MacUninstallOptions{
			AppsDir:           appsDir,
			CLISymlinkPath:    binLink,
			LaunchAgentsDir:   loopA,
			LaunchAgentRunner: runner,
			StopProxies: func() error {
				stopCalled = true
				return nil
			},
		})
		if !errors.Is(loopErr, ErrUnsafePath) || errors.Is(loopErr, ErrLinkedLaunchAgentsDirWithPlist) {
			t.Fatalf("symlink loop LaunchAgentsDir: got %v, want plain ErrUnsafePath", loopErr)
		}
		if stopCalled || len(runner.bootedOut) != 0 {
			t.Fatalf("symlink loop LaunchAgentsDir must refuse before StopProxies/Bootout: stopCalled=%v bootedOut=%v", stopCalled, runner.bootedOut)
		}
		if _, err := os.Stat(inst.BundlePath); err != nil {
			t.Fatalf("bundle must remain untouched on symlink loop refusal: %v", err)
		}
	}

	// 5. Symlinked LaunchAgentsDir WITHOUT our plist succeeds, removes .app & CLI symlink,
	//    leaves foreign plists in target dir untouched, and still calls Bootout by label.
	if err := os.Remove(redirectedPlist); err != nil {
		t.Fatal(err)
	}
	foreignInLinked := filepath.Join(redirectTargetDir, "com.example.keep.plist")
	if err := os.WriteFile(foreignInLinked, []byte("keep-foreign"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopCalled = false
	runner = newMemLaunchAgentRunner()
	ures, err := UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   plistDir,
		LaunchAgentRunner: runner,
		StopProxies: func() error {
			stopCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("symlinked LaunchAgentsDir without our plist: %v", err)
	}
	if !stopCalled || !ures.BundleRemoved || ures.LaunchAgentRemoved {
		t.Fatalf("unexpected UninstallMacOS result for linked dir without plist: stop=%v res=%+v", stopCalled, ures)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != WatchdogLaunchAgentLabel {
		t.Fatalf("linked dir without plist must still call Bootout by label, got %v", runner.bootedOut)
	}
	if got, err := os.ReadFile(foreignInLinked); err != nil || string(got) != "keep-foreign" {
		t.Fatalf("foreign plist in linked dir must remain untouched, got %q err=%v", string(got), err)
	}
	if _, err := os.Lstat(plistDir); err != nil {
		t.Fatalf("LaunchAgentsDir symlink must remain untouched: %v", err)
	}

	// 6. Dangling LaunchAgentsDir symlink counts as absent: reinstall bundle, then uninstall succeeds
	//    without touching dangling symlink and still calls Bootout by label.
	if _, err := InstallMacOS(MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     binLink,
		LaunchAgentsDir:    plistDir,
		LogsDir:            logsDir,
		SourceExe:          src,
		Version:            "1.0.0",
		InstallLaunchAgent: false,
		LaunchAgentRunner:  setupRunner,
		SkipCLISymlink:     !haveSymlink,
	}); err != nil {
		t.Fatalf("reinstall for dangling symlink test: %v", err)
	}
	danglingAgents := filepath.Join(homeDir, "Library", "LaunchAgents-dangling")
	if err := os.Symlink(filepath.Join(homeDir, "nonexistent-agents-target"), danglingAgents); err != nil {
		t.Fatalf("Symlink danglingAgents: %v", err)
	}
	stopCalled = false
	runner = newMemLaunchAgentRunner()
	ures, err = UninstallMacOS(MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    binLink,
		LaunchAgentsDir:   danglingAgents,
		LaunchAgentRunner: runner,
		StopProxies: func() error {
			stopCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("dangling LaunchAgentsDir symlink: %v", err)
	}
	if !stopCalled || !ures.BundleRemoved || ures.LaunchAgentRemoved {
		t.Fatalf("unexpected result for dangling LaunchAgentsDir symlink: stop=%v res=%+v", stopCalled, ures)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != WatchdogLaunchAgentLabel {
		t.Fatalf("dangling LaunchAgentsDir symlink must still call Bootout by label, got %v", runner.bootedOut)
	}
	if _, err := os.Lstat(danglingAgents); err != nil {
		t.Fatalf("dangling LaunchAgentsDir symlink must remain untouched: %v", err)
	}
}
