package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

func setupDarwinCLITest(t *testing.T) string {
	t.Helper()
	root := isolateW5Env(t)

	origTargetOS := targetOSFunc
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	origUpdateHooks := updateHooks
	origMacInstall := macInstallRunFunc
	origMacDisable := macDisableAutostartFunc
	origMacUninstall := macUninstallRunFunc
	origMacUpdate := macUpdateApplyFunc
	origMacRoot := macRefuseRootFunc
	origUpdateRun := updateRunFunc
	origTTY := stdinIsTTYFunc
	origReader := stdinReaderFunc
	origVer := cli.Version

	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
		updateHooks = origUpdateHooks
		macInstallRunFunc = origMacInstall
		macDisableAutostartFunc = origMacDisable
		macUninstallRunFunc = origMacUninstall
		macUpdateApplyFunc = origMacUpdate
		macRefuseRootFunc = origMacRoot
		updateRunFunc = origUpdateRun
		stdinIsTTYFunc = origTTY
		stdinReaderFunc = origReader
		cli.Version = origVer
	})

	targetOSFunc = func() string { return "darwin" }
	macRefuseRootFunc = func() error { return nil }
	cli.Version = "0.59.210"
	return root
}

// memLaunchctl stands in for launchctl: it notes the calls and whether autostart is loaded.
type memLaunchctl struct {
	calls  *[]string
	loaded *bool
}

func (r memLaunchctl) Bootstrap(_, label string) error {
	*r.calls, *r.loaded = append(*r.calls, "bootstrap "+label), true
	return nil
}

func (r memLaunchctl) Bootout(label, _ string) error {
	*r.calls, *r.loaded = append(*r.calls, "bootout "+label), false
	return nil
}

func (r memLaunchctl) Print(string) (string, error) { return "", nil }

func TestDarwinInstallCLIConsentFlows(t *testing.T) {
	root := setupDarwinCLITest(t)

	fakeSrc := filepath.Join(root, "a4sx")
	if err := os.WriteFile(fakeSrc, []byte("darwin-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	appsDir := filepath.Join(root, "Applications")
	binLink := filepath.Join(root, ".local", "bin", "a4sx")
	plistDir := filepath.Join(root, "Library", "LaunchAgents")

	installHooks = installTestHooks{
		sourceExe:          fakeSrc,
		macAppsDir:         appsDir,
		macCLISymlinkPath:  binLink,
		macLaunchAgentsDir: plistDir,
	}

	var gotOpts install.MacInstallOptions
	called := 0
	macInstallRunFunc = func(opts install.MacInstallOptions) (*install.MacInstallResult, error) {
		called++
		gotOpts = opts
		res := &install.MacInstallResult{
			BundlePath:     filepath.Join(opts.AppsDir, install.DefaultMacAppDirName),
			BinaryPath:     filepath.Join(opts.AppsDir, install.DefaultMacAppDirName, "Contents", "MacOS", "a4sx"),
			InfoPlistPath:  filepath.Join(opts.AppsDir, install.DefaultMacAppDirName, "Contents", "Info.plist"),
			CLISymlinkPath: opts.CLISymlinkPath,
		}
		if opts.InstallLaunchAgent {
			if !opts.LaunchAgentConsent {
				return nil, install.ErrLaunchAgentConsentRequired
			}
			res.LaunchAgentInstalled = true
			res.LaunchAgentLabel = install.WatchdogLaunchAgentLabel
			res.LaunchAgentPlistPath = filepath.Join(opts.LaunchAgentsDir, install.WatchdogLaunchAgentLabel+".plist")
		}
		return res, nil
	}

	// 1. Root refusal fails closed BEFORE prompt or install (and never doubles "a4sx: a4sx").
	macRefuseRootFunc = func() error { return install.ErrLaunchAgentRefusedAsRoot }
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("y\n") }
	rc, out, errOut := runCapture([]string{"install"})
	if rc != 1 || called != 0 {
		t.Fatalf("root refusal: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	wantRootInstall := cli.Format(cli.InstallTextMacRefusedAsRoot, "prog", cli.Prog)
	if !strings.Contains(errOut, wantRootInstall) || strings.Contains(errOut, "a4sx: a4sx ") {
		t.Fatalf("expected clean install root refusal without doubled prefix, got %q", errOut)
	}
	if strings.Contains(errOut, install.PromptLaunchAgentConsent) {
		t.Fatalf("root refusal must not emit consent prompt, got %q", errOut)
	}
	rc, out, _ = runCapture([]string{"install", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "refused_as_root" {
		t.Fatalf("root JSON refusal: rc=%d out=%s", rc, out)
	}
	macRefuseRootFunc = func() error { return nil }

	// 2. Interactive TTY consent GRANTED ("y") -> emits exact texts-3439-3 prompt and installs LaunchAgent.
	called = 0
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("y\n") }
	rc, out, errOut = runCapture([]string{"install"})
	if rc != 0 || called != 1 {
		t.Fatalf("TTY yes: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	if !strings.Contains(errOut, install.PromptLaunchAgentConsent) {
		t.Fatalf("expected verbatim texts-3439-3 prompt on stderr, got %q", errOut)
	}
	if !gotOpts.InstallLaunchAgent || !gotOpts.LaunchAgentConsent {
		t.Fatalf("expected LaunchAgent installed with consent, got %+v", gotOpts)
	}
	if !strings.Contains(out, install.WatchdogLaunchAgentLabel) {
		t.Fatalf("expected LaunchAgent confirmation in stdout, got %q", out)
	}

	// 3. Interactive TTY consent DECLINED ("n" and empty Enter) -> installs bundle only, no LaunchAgent.
	for _, input := range []string{"n\n", "\n"} {
		called = 0
		stdinIsTTYFunc = func() bool { return true }
		stdinReaderFunc = func() io.Reader { return strings.NewReader(input) }
		rc, out, errOut = runCapture([]string{"install"})
		if rc != 0 || called != 1 {
			t.Fatalf("TTY decline %q: rc=%d called=%d out=%q err=%q", input, rc, called, out, errOut)
		}
		if !strings.Contains(errOut, install.PromptLaunchAgentConsent) {
			t.Fatalf("expected prompt for %q, got %q", input, errOut)
		}
		if gotOpts.InstallLaunchAgent || gotOpts.LaunchAgentConsent {
			t.Fatalf("declined %q must not install LaunchAgent: %+v", input, gotOpts)
		}
	}

	// 4. Non-TTY stdin without --autostart -> does NOT prompt, installs bundle without LaunchAgent,
	// and prints the hint line on how to enable autostart later (DECISION #3486-Y (A)).
	called = 0
	stdinIsTTYFunc = func() bool { return false }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("y\n") }
	rc, out, errOut = runCapture([]string{"install"})
	if rc != 0 || called != 1 || errOut != "" {
		t.Fatalf("non-TTY human default: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	if gotOpts.InstallLaunchAgent || gotOpts.LaunchAgentConsent {
		t.Fatalf("non-TTY without --autostart must not install LaunchAgent: %+v", gotOpts)
	}
	if !strings.Contains(out, cli.Format(cli.InstallTextMacAutostartHint, "prog", cli.Prog)) {
		t.Fatalf("expected autostart hint line in non-TTY human output, got %q", out)
	}

	// 5. Plain --yes (non-TTY or TTY) covers installing the app ONLY and NEVER grants LaunchAgent consent (DECISION #3486-Y (A)).
	for _, tty := range []bool{false, true} {
		called = 0
		stdinIsTTYFunc = func() bool { return tty }
		stdinReaderFunc = func() io.Reader { return strings.NewReader("y\n") }
		rc, out, errOut = runCapture([]string{"install", "--yes", "--json"})
		if rc != 0 || called != 1 || errOut != "" {
			t.Fatalf("--yes (tty=%v): rc=%d called=%d out=%q err=%q", tty, rc, called, out, errOut)
		}
		doc := decodeJSONMap(t, out)
		if doc["ok"] != true || doc["launch_agent_installed"] != false {
			t.Fatalf("--yes must never enable LaunchAgent (tty=%v): %v", tty, doc)
		}
		if gotOpts.InstallLaunchAgent || gotOpts.LaunchAgentConsent {
			t.Fatalf("--yes must not grant LaunchAgent consent (tty=%v): %+v", tty, gotOpts)
		}
	}

	// 6. Explicit --autostart (even in non-TTY) installs bundle + LaunchAgent without prompting (DECISION #3486-Y (A)).
	called = 0
	stdinIsTTYFunc = func() bool { return false }
	rc, out, errOut = runCapture([]string{"install", "--autostart", "--json"})
	if rc != 0 || called != 1 || errOut != "" {
		t.Fatalf("non-TTY --autostart: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["launch_agent_installed"] != true || doc["launch_agent_label"] != install.WatchdogLaunchAgentLabel {
		t.Fatalf("unexpected --autostart JSON: %v", doc)
	}
	if !gotOpts.InstallLaunchAgent || !gotOpts.LaunchAgentConsent {
		t.Fatalf("--autostart must grant LaunchAgent consent: %+v", gotOpts)
	}

	// 7. --no-launch-agent overrides TTY and --autostart, never prompts, never installs LaunchAgent.
	called = 0
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("y\n") }
	rc, out, errOut = runCapture([]string{"install", "--autostart", "--no-launch-agent", "--json"})
	if rc != 0 || called != 1 || errOut != "" {
		t.Fatalf("--no-launch-agent: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["ok"] != true || doc["launch_agent_installed"] != false {
		t.Fatalf("unexpected --no-launch-agent JSON: %v", doc)
	}
	if gotOpts.InstallLaunchAgent {
		t.Fatalf("--no-launch-agent must skip LaunchAgent: %+v", gotOpts)
	}

	// 8. --no-autostart unloads/removes ONLY the LaunchAgent (never calls macInstallRunFunc),
	// refuses root fail-closed, and is idempotent when called twice.
	disableCalls := 0
	macDisableAutostartFunc = func(opts install.MacDisableAutostartOptions) (*install.MacDisableAutostartResult, error) {
		disableCalls++
		return &install.MacDisableAutostartResult{
			LaunchAgentLabel:     install.WatchdogLaunchAgentLabel,
			LaunchAgentPlistPath: filepath.Join(opts.LaunchAgentsDir, install.WatchdogLaunchAgentLabel+".plist"),
			LaunchAgentRemoved:   disableCalls == 1,
		}, nil
	}
	called = 0
	macRefuseRootFunc = func() error { return install.ErrLaunchAgentRefusedAsRoot }
	rc, out, _ = runCapture([]string{"install", "--no-autostart", "--json"})
	if rc != 1 || called != 0 || disableCalls != 0 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "refused_as_root" {
		t.Fatalf("root --no-autostart must fail closed: rc=%d called=%d disableCalls=%d out=%s", rc, called, disableCalls, out)
	}
	macRefuseRootFunc = func() error { return nil }

	rc, out, errOut = runCapture([]string{"install", "--no-autostart", "--json"})
	if rc != 0 || called != 0 || disableCalls != 1 || errOut != "" {
		t.Fatalf("--no-autostart first call: rc=%d called=%d disableCalls=%d out=%q err=%q", rc, called, disableCalls, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["ok"] != true || doc["launch_agent_installed"] != false || doc["launch_agent_removed"] != true {
		t.Fatalf("unexpected --no-autostart first JSON: %v", doc)
	}

	rc, out, errOut = runCapture([]string{"install", "--no-autostart", "--json"})
	if rc != 0 || called != 0 || disableCalls != 2 || errOut != "" {
		t.Fatalf("--no-autostart second call: rc=%d called=%d disableCalls=%d out=%q err=%q", rc, called, disableCalls, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["ok"] != true || doc["launch_agent_removed"] != false {
		t.Fatalf("unexpected --no-autostart second JSON: %v", doc)
	}
}

func TestDarwinUninstallCLIFlows(t *testing.T) {
	root := setupDarwinCLITest(t)

	appsDir := filepath.Join(root, "Applications")
	binLink := filepath.Join(root, ".local", "bin", "a4sx")
	plistDir := filepath.Join(root, "Library", "LaunchAgents")

	uninstallHooks = uninstallTestHooks{
		macAppsDir:         appsDir,
		macCLISymlinkPath:  binLink,
		macLaunchAgentsDir: plistDir,
	}

	called := 0
	var nextErr error
	var nextRes *install.MacUninstallResult
	macUninstallRunFunc = func(opts install.MacUninstallOptions) (*install.MacUninstallResult, error) {
		called++
		if nextErr != nil {
			return nil, nextErr
		}
		return nextRes, nil
	}

	// 1. Root refusal fails closed before calling UninstallMacOS (distinct text, no doubled prefix).
	macRefuseRootFunc = func() error { return install.ErrLaunchAgentRefusedAsRoot }
	rc, out, errOut := runCapture([]string{"uninstall", "--skip-stop-proxies"})
	if rc != 1 || called != 0 {
		t.Fatalf("root uninstall: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	wantRootUninstall := cli.Format(cli.UninstallTextMacRefusedAsRoot, "prog", cli.Prog)
	if !strings.Contains(errOut, wantRootUninstall) || strings.Contains(errOut, "a4sx: a4sx ") {
		t.Fatalf("expected clean uninstall root refusal without doubled prefix, got %q", errOut)
	}
	macRefuseRootFunc = func() error { return nil }

	// 2. Clean uninstall returns structured JSON.
	bundlePath := filepath.Join(appsDir, install.DefaultMacAppDirName)
	nextRes = &install.MacUninstallResult{
		BundlePath:         bundlePath,
		BundleRemoved:      true,
		CLISymlinkPath:     binLink,
		CLISymlinkRemoved:  true,
		LaunchAgentLabel:   install.WatchdogLaunchAgentLabel,
		LaunchAgentRemoved: true,
		RemovedFiles:       []string{filepath.Join(plistDir, install.WatchdogLaunchAgentLabel+".plist"), binLink, bundlePath},
	}
	rc, out, errOut = runCapture([]string{"uninstall", "--skip-stop-proxies", "--json"})
	if rc != 0 || called != 1 || errOut != "" {
		t.Fatalf("darwin uninstall: rc=%d called=%d out=%q err=%q", rc, called, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["bundle_removed"] != true || doc["cli_symlink_removed"] != true || doc["launch_agent_removed"] != true {
		t.Fatalf("unexpected darwin uninstall JSON: %v", doc)
	}

	// 3. Unrelated symlink refusal maps ErrUnsafePath -> unsafe_path.
	nextErr = install.ErrUnsafePath
	rc, out, _ = runCapture([]string{"uninstall", "--skip-stop-proxies", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "unsafe_path" {
		t.Fatalf("expected unsafe_path JSON refusal, rc=%d out=%s", rc, out)
	}
}

func TestDarwinUpdateCLIRestartHook(t *testing.T) {
	root := setupDarwinCLITest(t)

	appsDir := filepath.Join(root, "Applications")
	binLink := filepath.Join(root, ".local", "bin", "a4sx")
	plistDir := filepath.Join(root, "Library", "LaunchAgents")
	updatedBin := filepath.Join(root, "verified-a4sx")
	if err := os.WriteFile(updatedBin, []byte("verified-v2"), 0o755); err != nil {
		t.Fatal(err)
	}

	updateHooks = updateTestHooks{
		macAppsDir:         appsDir,
		macCLISymlinkPath:  binLink,
		macLaunchAgentsDir: plistDir,
	}

	// 0. Root refusal fails closed BEFORE updateRunFunc or macUpdateApplyFunc is ever invoked.
	updateCalled := 0
	macCalled := 0
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		updateCalled++
		return nil, release.ErrBadSignature
	}
	macUpdateApplyFunc = func(opts install.MacUpdateOptions) (*install.MacUpdateResult, error) {
		macCalled++
		return nil, nil
	}
	macRefuseRootFunc = func() error { return install.ErrLaunchAgentRefusedAsRoot }
	rc, out, errOut := runCapture([]string{"update"})
	if rc != 1 || updateCalled != 0 || macCalled != 0 {
		t.Fatalf("root update refusal: rc=%d updateCalled=%d macCalled=%d out=%q err=%q", rc, updateCalled, macCalled, out, errOut)
	}
	wantRootUpdate := cli.Format(cli.UpdateTextMacRefusedAsRoot, "prog", cli.Prog)
	if !strings.Contains(errOut, wantRootUpdate) || strings.Contains(errOut, "a4sx: a4sx ") {
		t.Fatalf("expected clean update root refusal without doubled prefix, got %q", errOut)
	}
	rc, out, _ = runCapture([]string{"update", "--json"})
	if rc != 1 || updateCalled != 0 || macCalled != 0 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "refused_as_root" {
		t.Fatalf("root update JSON refusal: rc=%d updateCalled=%d macCalled=%d out=%s", rc, updateCalled, macCalled, out)
	}
	macRefuseRootFunc = func() error { return nil }

	// 1. If RS256 signature verification fails in updateRunFunc, macUpdateApplyFunc MUST NOT run.
	rc, out, _ = runCapture([]string{"update", "--json"})
	if rc != 1 || macCalled != 0 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "bad_signature" {
		t.Fatalf("bad signature must skip mac bundle swap: rc=%d macCalled=%d out=%s", rc, macCalled, out)
	}

	// 2. After verified update succeeds, macUpdateApplyFunc runs with verified SourceExe + Version and restarts LaunchAgent.
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  "0.59.220",
			ExePath:  updatedBin,
			PrevPath: updatedBin + ".prev",
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("b", 64)},
			Manifest: &release.ReleaseManifest{Version: "0.59.220", KeyID: "a4sx-cli-release-2026-12"},
		}, nil
	}
	var gotMacOpts install.MacUpdateOptions
	macUpdateApplyFunc = func(opts install.MacUpdateOptions) (*install.MacUpdateResult, error) {
		macCalled++
		gotMacOpts = opts
		return &install.MacUpdateResult{
			BundlePath:           filepath.Join(opts.AppsDir, install.DefaultMacAppDirName),
			BinaryPath:           filepath.Join(opts.AppsDir, install.DefaultMacAppDirName, "Contents", "MacOS", "a4sx"),
			CLISymlinkPath:       opts.CLISymlinkPath,
			LaunchAgentRestarted: true,
			LaunchAgentPlistPath: filepath.Join(opts.LaunchAgentsDir, install.WatchdogLaunchAgentLabel+".plist"),
		}, nil
	}

	// Human output
	rc, out, errOut = runCapture([]string{"update"})
	if rc != 0 || macCalled != 1 || errOut != "" {
		t.Fatalf("darwin update human: rc=%d macCalled=%d out=%q err=%q", rc, macCalled, out, errOut)
	}
	if gotMacOpts.SourceExe != updatedBin || gotMacOpts.Version != "0.59.220" {
		t.Fatalf("unexpected MacUpdateOptions: %+v", gotMacOpts)
	}
	if !strings.Contains(out, install.WatchdogLaunchAgentLabel) {
		t.Fatalf("expected LaunchAgent restart note in human output, got %q", out)
	}

	// JSON output
	rc, out, errOut = runCapture([]string{"update", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("darwin update JSON: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["launch_agent_restarted"] != true || doc["bundle_path"] != filepath.Join(appsDir, install.DefaultMacAppDirName) {
		t.Fatalf("unexpected darwin update JSON: %v", doc)
	}

	// 3. When LaunchAgent is not installed, launch_agent_restarted is false.
	macUpdateApplyFunc = func(opts install.MacUpdateOptions) (*install.MacUpdateResult, error) {
		return &install.MacUpdateResult{
			BundlePath:           filepath.Join(opts.AppsDir, install.DefaultMacAppDirName),
			BinaryPath:           filepath.Join(opts.AppsDir, install.DefaultMacAppDirName, "Contents", "MacOS", "a4sx"),
			LaunchAgentRestarted: false,
		}, nil
	}
	rc, out, errOut = runCapture([]string{"update", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("darwin update without LA: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if decodeJSONMap(t, out)["launch_agent_restarted"] != false {
		t.Fatalf("expected launch_agent_restarted=false, got %s", out)
	}
}
