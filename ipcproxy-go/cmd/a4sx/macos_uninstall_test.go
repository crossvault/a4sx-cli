package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

type spyLaunchAgentRunner struct {
	bootstrapped []string
	bootedOut    []string
}

func (r *spyLaunchAgentRunner) Bootstrap(_, label string) error {
	r.bootstrapped = append(r.bootstrapped, label)
	return nil
}

func (r *spyLaunchAgentRunner) Bootout(label, _ string) error {
	r.bootedOut = append(r.bootedOut, label)
	return nil
}

func (r *spyLaunchAgentRunner) Print(string) (string, error) { return "", nil }

func canCreateDarwinTestSymlink(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return true
	}
	probe := t.TempDir()
	target := filepath.Join(probe, "target")
	link := filepath.Join(probe, "link")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		return false
	}
	return os.Symlink(target, link) == nil
}

// needsNormalAccount skips a test that goes through the real uninstall: the program refuses to uninstall as root, and it should.
func needsNormalAccount(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("run as root: a4sx refuses to uninstall as root. Run this test as a normal user")
	}
}

type darwinUninstallFixture struct {
	root          string
	appsDir       string
	bundlePath    string
	binLink       string
	plistDir      string
	watchdogPlist string
}

// buildDarwinUninstallFixture sets up an isolated macOS bundle, optional CLI symlink, and
// LaunchAgents directory inside t.TempDir(), keeping macUninstallRunFunc wired to the real
// install.UninstallMacOS implementation.
func buildDarwinUninstallFixture(t *testing.T, createSymlink bool) darwinUninstallFixture {
	t.Helper()
	root := setupDarwinCLITest(t)

	fakeSrc := filepath.Join(root, "src-a4sx")
	if err := os.WriteFile(fakeSrc, []byte("darwin-a4sx-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	appsDir := filepath.Join(root, "Applications")
	binLink := filepath.Join(root, ".local", "bin", "a4sx")
	plistDir := filepath.Join(root, "Library", "LaunchAgents")

	linkOpt := ""
	if createSymlink {
		linkOpt = binLink
	}
	bundleRes, err := install.BuildAppBundle(install.AppBundleOptions{
		DestDir:    appsDir,
		AppDirName: install.DefaultMacAppDirName,
		Spec: install.BundleSpec{
			BundleName: install.DefaultMacBundleName,
			BundleID:   install.DefaultMacBundleID,
			Executable: "a4sx",
			Version:    "0.59.210",
		},
		MainBinary:     fakeSrc,
		CLISymlinkPath: linkOpt,
		Overwrite:      true,
	})
	if err != nil {
		t.Fatalf("BuildAppBundle: %v", err)
	}
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	watchdogPlist := filepath.Join(plistDir, install.WatchdogLaunchAgentLabel+".plist")
	if err := os.WriteFile(watchdogPlist, []byte("<plist><dict><key>Label</key><string>"+install.WatchdogLaunchAgentLabel+"</string><key>Program</key><string>"+install.MacAppBundleCLIBinary(bundleRes.BundlePath)+"</string></dict></plist>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return darwinUninstallFixture{
		root:          root,
		appsDir:       appsDir,
		bundlePath:    bundleRes.BundlePath,
		binLink:       binLink,
		plistDir:      plistDir,
		watchdogPlist: watchdogPlist,
	}
}

func TestDarwinUninstallRealIsolationAndOwnership(t *testing.T) {
	needsNormalAccount(t)
	haveSymlink := canCreateDarwinTestSymlink(t)
	fx := buildDarwinUninstallFixture(t, haveSymlink)

	// Sibling .app bundle, sibling CLI binary, foreign LaunchAgent plists, and cell keys/cells.json
	// must all remain completely untouched by macOS uninstall.
	otherAppBin := filepath.Join(fx.appsDir, "Other.app", "Contents", "MacOS", "other")
	if err := os.MkdirAll(filepath.Dir(otherAppBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherAppBin, []byte("other-app"), 0o755); err != nil {
		t.Fatal(err)
	}

	otherCLI := filepath.Join(filepath.Dir(fx.binLink), "other-cli")
	if err := os.MkdirAll(filepath.Dir(otherCLI), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherCLI, []byte("other-cli"), 0o755); err != nil {
		t.Fatal(err)
	}

	foreignPlist := filepath.Join(fx.plistDir, "com.example.unrelated.plist")
	if err := os.WriteFile(foreignPlist, []byte("foreign-plist-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	var foreignSymPlist string
	if haveSymlink {
		foreignTarget := filepath.Join(fx.root, "foreign-target.plist")
		if err := os.WriteFile(foreignTarget, []byte("foreign-target"), 0o600); err != nil {
			t.Fatal(err)
		}
		foreignSymPlist = filepath.Join(fx.plistDir, "com.example.symlinked.plist")
		if err := os.Symlink(foreignTarget, foreignSymPlist); err != nil {
			t.Fatalf("Symlink foreign plist: %v", err)
		}
	}

	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(keysDir, "cell.key")
	if err := os.WriteFile(keyFile, []byte("keep-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cellsFile := cli.CellsListPath()
	if err := os.WriteFile(cellsFile, []byte(`{"cells":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &spyLaunchAgentRunner{}
	stopCalls := 0
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx.appsDir,
		macCLISymlinkPath:  fx.binLink,
		macLaunchAgentsDir: fx.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalls++
			return nil
		},
	}

	rc, out, errOut := runCapture([]string{"uninstall", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("real darwin uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true ||
		doc["bundle_removed"] != true ||
		doc["launch_agent_removed"] != true ||
		doc["launch_agent_label"] != install.WatchdogLaunchAgentLabel ||
		doc["proxies_stopped"] != true ||
		doc["keys_deleted"] != false ||
		doc["cli_symlink_removed"] != haveSymlink {
		t.Fatalf("unexpected real darwin uninstall JSON: %v", doc)
	}
	if stopCalls != 1 {
		t.Fatalf("expected 1 StopProxies call, got %d", stopCalls)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != install.WatchdogLaunchAgentLabel {
		t.Fatalf("expected bootout ONLY for %q, got %v", install.WatchdogLaunchAgentLabel, runner.bootedOut)
	}

	// Verify our artifacts were removed.
	if _, err := os.Lstat(fx.bundlePath); !os.IsNotExist(err) {
		t.Fatalf("expected bundle removed, err=%v", err)
	}
	if _, err := os.Lstat(fx.watchdogPlist); !os.IsNotExist(err) {
		t.Fatalf("expected watchdog plist removed, err=%v", err)
	}
	if haveSymlink {
		if _, err := os.Lstat(fx.binLink); !os.IsNotExist(err) {
			t.Fatalf("expected CLI symlink removed, err=%v", err)
		}
	}

	// Verify foreign/sibling artifacts and user keys were NOT touched.
	if got, err := os.ReadFile(foreignPlist); err != nil || string(got) != "foreign-plist-content" {
		t.Fatalf("foreign plist must remain untouched: got %q err=%v", string(got), err)
	}
	if foreignSymPlist != "" {
		if _, err := os.Lstat(foreignSymPlist); err != nil {
			t.Fatalf("foreign symlinked plist must remain untouched: %v", err)
		}
	}
	if got, err := os.ReadFile(otherAppBin); err != nil || string(got) != "other-app" {
		t.Fatalf("sibling .app bundle must remain untouched: got %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(otherCLI); err != nil || string(got) != "other-cli" {
		t.Fatalf("sibling CLI binary must remain untouched: got %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(keyFile); err != nil || string(got) != "keep-key" {
		t.Fatalf("cell key must remain untouched by default: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(cellsFile); err != nil {
		t.Fatalf("cells.json must remain untouched by default: %v", err)
	}
}

func TestDarwinUninstallRealRefusesForeignCLISymlinkAndRegularFile(t *testing.T) {
	needsNormalAccount(t)
	fx := buildDarwinUninstallFixture(t, false)
	foreignPlist := filepath.Join(fx.plistDir, "com.example.other.plist")
	if err := os.WriteFile(foreignPlist, []byte("keep-foreign"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Regular unrelated file at ~/.local/bin/a4sx -> refused with unsafe_path, zero side effects.
	if err := os.MkdirAll(filepath.Dir(fx.binLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.binLink, []byte("user-owned-script"), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &spyLaunchAgentRunner{}
	stopCalled := false
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx.appsDir,
		macCLISymlinkPath:  fx.binLink,
		macLaunchAgentsDir: fx.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalled = true
			return nil
		},
	}

	rc, out, _ := runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("unrelated regular file: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("unrelated regular file must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if got, err := os.ReadFile(fx.binLink); err != nil || string(got) != "user-owned-script" {
		t.Fatalf("unrelated regular file must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Stat(fx.watchdogPlist); err != nil {
		t.Fatalf("watchdog plist must remain untouched: %v", err)
	}
	if _, err := os.Stat(foreignPlist); err != nil {
		t.Fatalf("foreign plist must remain untouched: %v", err)
	}

	if !canCreateDarwinTestSymlink(t) {
		return
	}

	// 2. Foreign symlink pointing outside a4sx Mesh.app -> refused with unsafe_path, zero side effects.
	_ = os.Remove(fx.binLink)
	outsideBin := filepath.Join(fx.root, "other-tool")
	if err := os.WriteFile(outsideBin, []byte("other-tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideBin, fx.binLink); err != nil {
		t.Fatalf("Symlink foreign CLI: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("foreign CLI symlink: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("foreign CLI symlink must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Lstat(fx.binLink); err != nil {
		t.Fatalf("foreign CLI symlink must remain untouched: %v", err)
	}
	if _, err := os.Stat(outsideBin); err != nil {
		t.Fatalf("foreign CLI target must remain untouched: %v", err)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Stat(fx.watchdogPlist); err != nil {
		t.Fatalf("watchdog plist must remain untouched: %v", err)
	}

	// 3. Symlinked parent directory (~/.local/bin -> outside) -> refused with unsafe_path, zero side effects.
	binDir := filepath.Dir(fx.binLink)
	_ = os.RemoveAll(binDir)
	realBinTarget := filepath.Join(fx.root, "real-bin-target")
	if err := os.MkdirAll(realBinTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realBinTarget, binDir); err != nil {
		t.Fatalf("Symlink binDir: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("symlinked CLI parent dir: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked CLI parent dir must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
}

func TestDarwinUninstallRealRefusesSymlinkedLaunchAgentsDirAndPlist(t *testing.T) {
	needsNormalAccount(t)
	haveSymlink := canCreateDarwinTestSymlink(t)
	fx := buildDarwinUninstallFixture(t, haveSymlink)

	// 1. Directory at watchdog plist path -> refused before StopProxies/Bootout on all OSes.
	_ = os.Remove(fx.watchdogPlist)
	if err := os.Mkdir(fx.watchdogPlist, 0o700); err != nil {
		t.Fatal(err)
	}
	runner := &spyLaunchAgentRunner{}
	stopCalled := false
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx.appsDir,
		macCLISymlinkPath:  fx.binLink,
		macLaunchAgentsDir: fx.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalled = true
			return nil
		},
	}

	rc, out, _ := runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("directory watchdog plist: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("directory watchdog plist must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	_ = os.Remove(fx.watchdogPlist)

	if !haveSymlink {
		return
	}

	// 2. Symlinked watchdog plist -> refused before StopProxies/Bootout; symlink, target,
	//    foreign plist, bundle, and CLI symlink all remain untouched.
	outsideTarget := filepath.Join(fx.root, "outside-secret.plist")
	if err := os.WriteFile(outsideTarget, []byte("keep-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	foreignPlist := filepath.Join(fx.plistDir, "com.example.other.plist")
	if err := os.WriteFile(foreignPlist, []byte("keep-foreign"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideTarget, fx.watchdogPlist); err != nil {
		t.Fatalf("Symlink watchdog plist: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("symlinked watchdog plist: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked watchdog plist must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Lstat(fx.watchdogPlist); err != nil {
		t.Fatalf("symlinked watchdog plist must remain untouched: %v", err)
	}
	if got, err := os.ReadFile(outsideTarget); err != nil || string(got) != "keep-secret" {
		t.Fatalf("outside target must remain untouched: got %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(foreignPlist); err != nil || string(got) != "keep-foreign" {
		t.Fatalf("foreign plist must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Lstat(fx.binLink); err != nil {
		t.Fatalf("CLI symlink must remain untouched: %v", err)
	}

	// 3. Symlinked LaunchAgentsDir WITH our plist -> refused BEFORE StopProxies/Bootout with
	//    the exact approved sentence substituting {path}, in both human stderr and --json output.
	_ = os.RemoveAll(fx.plistDir)
	targetAgentsDir := filepath.Join(fx.root, "target-launchagents")
	if err := os.MkdirAll(targetAgentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetWatchdog := filepath.Join(targetAgentsDir, install.WatchdogLaunchAgentLabel+".plist")
	if err := os.WriteFile(targetWatchdog, []byte("keep-target-watchdog"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetAgentsDir, fx.plistDir); err != nil {
		t.Fatalf("Symlink LaunchAgentsDir: %v", err)
	}
	wantPlistPath := filepath.Join(fx.plistDir, install.WatchdogLaunchAgentLabel+".plist")
	wantMsg := "Your LaunchAgents folder is a link, and a4sx's autostart file is in it, so a4sx didn't change anything. Remove " + wantPlistPath + " yourself, then run the uninstall again."

	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	// Human output must print the exact approved sentence with {path}.
	rc, _, errOut := runCapture([]string{"uninstall"})
	if rc != 1 {
		t.Fatalf("symlinked LaunchAgentsDir with plist (human): rc=%d err=%q", rc, errOut)
	}
	if !strings.Contains(errOut, wantMsg) {
		t.Fatalf("symlinked LaunchAgentsDir with plist (human): got stderr %q, want substring %q", errOut, wantMsg)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked LaunchAgentsDir with plist (human) must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}

	// JSON output must emit code linked_launchagents_dir and the exact approved sentence.
	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 {
		t.Fatalf("symlinked LaunchAgentsDir with plist (json): rc=%d out=%s", rc, out)
	}
	errObj := decodeJSONMap(t, out)["error"].(map[string]any)
	if errObj["code"] != "linked_launchagents_dir" || errObj["message"] != wantMsg {
		t.Fatalf("symlinked LaunchAgentsDir with plist (json): got %v, want code=linked_launchagents_dir message=%q", errObj, wantMsg)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked LaunchAgentsDir with plist must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if got, err := os.ReadFile(targetWatchdog); err != nil || string(got) != "keep-target-watchdog" {
		t.Fatalf("plist inside symlinked LaunchAgentsDir target must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.bundlePath); err != nil {
		t.Fatalf("bundle must remain untouched: %v", err)
	}
	if _, err := os.Lstat(fx.binLink); err != nil {
		t.Fatalf("CLI symlink must remain untouched: %v", err)
	}

	// 4. Non-ErrNotExist stat error (symlink loop in LaunchAgentsDir) refuses fail-closed BEFORE StopProxies/Bootout.
	if runtime.GOOS != "windows" {
		loopA := filepath.Join(fx.root, "loop-la-a")
		loopB := filepath.Join(fx.root, "loop-la-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatalf("Symlink loopA: %v", err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatalf("Symlink loopB: %v", err)
		}
		runner = &spyLaunchAgentRunner{}
		stopCalled = false
		uninstallHooks.macLaunchAgentsDir = loopA
		uninstallHooks.launchAgentRunner = runner

		rc, out, _ = runCapture([]string{"uninstall", "--json"})
		if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
			t.Fatalf("symlink loop LaunchAgentsDir: expected unsafe_path, rc=%d out=%s", rc, out)
		}
		if stopCalled || len(runner.bootedOut) != 0 {
			t.Fatalf("symlink loop LaunchAgentsDir must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
		}
		if _, err := os.Stat(fx.bundlePath); err != nil {
			t.Fatalf("bundle must remain untouched on symlink loop: %v", err)
		}
		uninstallHooks.macLaunchAgentsDir = fx.plistDir
	}
}

func TestDarwinUninstallRealLinkedAndMissingLaunchAgentsAllowUninstall(t *testing.T) {
	needsNormalAccount(t)
	haveSymlink := canCreateDarwinTestSymlink(t)

	// 1. Label loaded in launchd without a plist file on disk (normal LaunchAgents dir):
	//    Bootout is still called by label and uninstall succeeds cleanly.
	fx := buildDarwinUninstallFixture(t, haveSymlink)
	if err := os.Remove(fx.watchdogPlist); err != nil {
		t.Fatal(err)
	}
	runner := &spyLaunchAgentRunner{}
	stopCalls := 0
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx.appsDir,
		macCLISymlinkPath:  fx.binLink,
		macLaunchAgentsDir: fx.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalls++
			return nil
		},
	}
	rc, out, errOut := runCapture([]string{"uninstall", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("missing plist file uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["bundle_removed"] != true || doc["launch_agent_removed"] != false {
		t.Fatalf("unexpected JSON for missing plist file: %v", doc)
	}
	if stopCalls != 1 || len(runner.bootedOut) != 1 || runner.bootedOut[0] != install.WatchdogLaunchAgentLabel {
		t.Fatalf("missing plist file must still stop proxies and bootout by label: stop=%d bootedOut=%v", stopCalls, runner.bootedOut)
	}

	if !haveSymlink {
		return
	}

	// 2. Linked LaunchAgentsDir WITHOUT our plist: uninstall succeeds, removes .app & CLI symlink,
	//    leaves foreign plists in target dir untouched, leaves symlink untouched, and still calls Bootout by label.
	fx2 := buildDarwinUninstallFixture(t, haveSymlink)
	_ = os.RemoveAll(fx2.plistDir)
	linkedTargetDir := filepath.Join(fx2.root, "linked-agents-target")
	if err := os.MkdirAll(linkedTargetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignInTarget := filepath.Join(linkedTargetDir, "com.example.foreign.plist")
	if err := os.WriteFile(foreignInTarget, []byte("keep-foreign-in-linked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkedTargetDir, fx2.plistDir); err != nil {
		t.Fatalf("Symlink linked LaunchAgentsDir: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalls = 0
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx2.appsDir,
		macCLISymlinkPath:  fx2.binLink,
		macLaunchAgentsDir: fx2.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalls++
			return nil
		},
	}
	rc, out, errOut = runCapture([]string{"uninstall", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("linked LaunchAgentsDir without our plist failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["ok"] != true || doc["bundle_removed"] != true || doc["cli_symlink_removed"] != true || doc["launch_agent_removed"] != false {
		t.Fatalf("unexpected JSON for linked dir without plist: %v", doc)
	}
	if stopCalls != 1 || len(runner.bootedOut) != 1 || runner.bootedOut[0] != install.WatchdogLaunchAgentLabel {
		t.Fatalf("linked dir without plist must still stop proxies and bootout by label: stop=%d bootedOut=%v", stopCalls, runner.bootedOut)
	}
	if _, err := os.Lstat(fx2.bundlePath); !os.IsNotExist(err) {
		t.Fatalf("expected bundle removed, err=%v", err)
	}
	if _, err := os.Lstat(fx2.binLink); !os.IsNotExist(err) {
		t.Fatalf("expected CLI symlink removed, err=%v", err)
	}
	if got, err := os.ReadFile(foreignInTarget); err != nil || string(got) != "keep-foreign-in-linked" {
		t.Fatalf("foreign plist in linked dir must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Lstat(fx2.plistDir); err != nil {
		t.Fatalf("linked LaunchAgentsDir symlink itself must remain untouched: %v", err)
	}

	// 3. Dangling LaunchAgentsDir symlink (leading nowhere): counts as absent, uninstall succeeds
	//    without touching the dangling symlink, and still calls Bootout by label.
	fx3 := buildDarwinUninstallFixture(t, haveSymlink)
	_ = os.RemoveAll(fx3.plistDir)
	if err := os.Symlink(filepath.Join(fx3.root, "nowhere-agents-target"), fx3.plistDir); err != nil {
		t.Fatalf("Symlink dangling LaunchAgentsDir: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalls = 0
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx3.appsDir,
		macCLISymlinkPath:  fx3.binLink,
		macLaunchAgentsDir: fx3.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalls++
			return nil
		},
	}
	rc, out, errOut = runCapture([]string{"uninstall", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("dangling LaunchAgentsDir symlink failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["ok"] != true || doc["bundle_removed"] != true || doc["cli_symlink_removed"] != true || doc["launch_agent_removed"] != false {
		t.Fatalf("unexpected JSON for dangling LaunchAgentsDir symlink: %v", doc)
	}
	if stopCalls != 1 || len(runner.bootedOut) != 1 || runner.bootedOut[0] != install.WatchdogLaunchAgentLabel {
		t.Fatalf("dangling LaunchAgentsDir symlink must still stop proxies and bootout by label: stop=%d bootedOut=%v", stopCalls, runner.bootedOut)
	}
	if _, err := os.Lstat(fx3.plistDir); err != nil {
		t.Fatalf("dangling LaunchAgentsDir symlink must remain untouched: %v", err)
	}
	if _, err := os.Lstat(fx3.bundlePath); !os.IsNotExist(err) {
		t.Fatalf("expected bundle removed on dangling LaunchAgentsDir uninstall, err=%v", err)
	}
}

func TestDarwinUninstallRealRefusesUnsafeAppsDirAndBundle(t *testing.T) {
	needsNormalAccount(t)
	fx := buildDarwinUninstallFixture(t, false)

	// 1. Regular file at <appsDir>/a4sx Mesh.app -> refused with unsafe_path, zero side effects.
	_ = os.RemoveAll(fx.bundlePath)
	if err := os.WriteFile(fx.bundlePath, []byte("not-a-bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &spyLaunchAgentRunner{}
	stopCalled := false
	uninstallHooks = uninstallTestHooks{
		macAppsDir:         fx.appsDir,
		macCLISymlinkPath:  fx.binLink,
		macLaunchAgentsDir: fx.plistDir,
		launchAgentRunner:  runner,
		stopProxies: func() error {
			stopCalled = true
			return nil
		},
	}

	rc, out, _ := runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("regular-file .app bundle: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("regular-file .app bundle must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if got, err := os.ReadFile(fx.bundlePath); err != nil || string(got) != "not-a-bundle" {
		t.Fatalf("regular file at bundle path must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.watchdogPlist); err != nil {
		t.Fatalf("watchdog plist must remain untouched: %v", err)
	}

	if !canCreateDarwinTestSymlink(t) {
		return
	}

	// 2. Symlinked <appsDir>/a4sx Mesh.app -> refused with unsafe_path, zero side effects.
	_ = os.Remove(fx.bundlePath)
	outsideBundle := filepath.Join(fx.root, "outside-app-dir")
	if err := os.MkdirAll(outsideBundle, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideMarker := filepath.Join(outsideBundle, "keep.txt")
	if err := os.WriteFile(outsideMarker, []byte("keep-bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideBundle, fx.bundlePath); err != nil {
		t.Fatalf("Symlink .app bundle: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("symlinked .app bundle: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked .app bundle must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if _, err := os.Lstat(fx.bundlePath); err != nil {
		t.Fatalf("symlinked .app bundle must remain untouched: %v", err)
	}
	if got, err := os.ReadFile(outsideMarker); err != nil || string(got) != "keep-bundle" {
		t.Fatalf("outside bundle target must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.watchdogPlist); err != nil {
		t.Fatalf("watchdog plist must remain untouched: %v", err)
	}

	// 3. Symlinked appsDir -> refused with unsafe_path, zero side effects.
	_ = os.RemoveAll(fx.appsDir)
	realAppsTarget := filepath.Join(fx.root, "real-apps-target")
	targetAppMarker := filepath.Join(realAppsTarget, install.DefaultMacAppDirName, "keep.txt")
	if err := os.MkdirAll(filepath.Dir(targetAppMarker), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetAppMarker, []byte("keep-apps-target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realAppsTarget, fx.appsDir); err != nil {
		t.Fatalf("Symlink appsDir: %v", err)
	}
	runner = &spyLaunchAgentRunner{}
	stopCalled = false
	uninstallHooks.launchAgentRunner = runner

	rc, out, _ = runCapture([]string{"uninstall", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("symlinked appsDir: expected unsafe_path, rc=%d out=%s", rc, out)
	}
	if stopCalled || len(runner.bootedOut) != 0 {
		t.Fatalf("symlinked appsDir must not stop proxies or bootout: stop=%v bootedOut=%v", stopCalled, runner.bootedOut)
	}
	if got, err := os.ReadFile(targetAppMarker); err != nil || string(got) != "keep-apps-target" {
		t.Fatalf("target inside symlinked appsDir must remain untouched: got %q err=%v", string(got), err)
	}
	if _, err := os.Stat(fx.watchdogPlist); err != nil {
		t.Fatalf("watchdog plist must remain untouched: %v", err)
	}
}
