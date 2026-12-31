package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

type testMemReg struct {
	vals    map[string]string
	deleted []string
}

func newTestMemReg() *testMemReg {
	return &testMemReg{vals: map[string]string{}}
}

func (r *testMemReg) SetString(keyPath, name, value string) error {
	r.vals[keyPath+"\\"+name] = value
	return nil
}

func (r *testMemReg) DeleteValue(keyPath, name string) error {
	k := keyPath + "\\" + name
	delete(r.vals, k)
	r.deleted = append(r.deleted, k)
	return nil
}

func (r *testMemReg) GetString(keyPath, name string) (string, bool, error) {
	v, ok := r.vals[keyPath+"\\"+name]
	return v, ok, nil
}

type testMemTaskRunner struct {
	created map[string][]byte
	deleted []string
}

func newTestMemTaskRunner() *testMemTaskRunner {
	return &testMemTaskRunner{created: map[string][]byte{}}
}

func (r *testMemTaskRunner) CreateFromXML(taskName string, xmlUTF16LE []byte) error {
	cp := make([]byte, len(xmlUTF16LE))
	copy(cp, xmlUTF16LE)
	r.created[taskName] = cp
	return nil
}

func (r *testMemTaskRunner) Delete(taskName string) error {
	delete(r.created, taskName)
	r.deleted = append(r.deleted, taskName)
	return nil
}

func (r *testMemTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	x, ok := r.created[taskName]
	return x, ok, nil
}

func stubTestShortcut(shortcutPath, targetExe string) error {
	if err := os.MkdirAll(filepath.Dir(shortcutPath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(shortcutPath, []byte("TARGET="+targetExe+"\n"), 0o600)
}

func runCapture(argv []string) (int, string, string) {
	var out, errBuf bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errBuf}, argv)
	return rc, out.String(), errBuf.String()
}

func decodeJSONMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return m
}

func isolateW5Env(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA", "CLAUDE_CONFIG_DIR"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}
	for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE", "A4SX_SESSION", "AGENT_MDX_SESSION"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", "1")
	return root
}

// notTheMacWay lets a test of the Windows and Linux install (a folder with a manifest) run its own path on a Mac too,
// where the commands otherwise build an app bundle: macos_disk_test.go tests that one.
func notTheMacWay(t *testing.T) {
	t.Helper()
	if targetOSFunc() == "darwin" {
		orig := targetOSFunc
		targetOSFunc = func() string { return "linux" }
		t.Cleanup(func() { targetOSFunc = orig })
	}
}

func TestW5CommandsSkipLegacyConfigMigration(t *testing.T) {
	isolateW5Env(t)
	orig := uninstallHooks // on a Mac this uninstall goes on to the autostart entry
	uninstallHooks.launchAgentRunner = memLaunchctl{new([]string), new(bool)}
	t.Cleanup(func() { uninstallHooks = orig })
	lib := cli.LibFile()
	if err := os.MkdirAll(filepath.Dir(lib), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"base": "` + cli.LegacyPublicDomain + `"}`
	if err := os.WriteFile(lib, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify update, install (refused), and uninstall (missing manifest) all skip logincmd.Startup.
	for _, argv := range [][]string{
		{"update"},
		{"install", "--plugin", "antigravity"},
		{"uninstall", "--dir", filepath.Join(t.TempDir(), "missing"), "--skip-stop-proxies"},
	} {
		_, _, _ = runCapture(argv)
		got, err := os.ReadFile(lib)
		if err != nil {
			t.Fatalf("read %s after %v: %v", lib, argv, err)
		}
		if string(got) != legacy {
			t.Fatalf("command %v unexpectedly migrated amdx.json: got %q", argv, string(got))
		}
	}
}

func TestUpdateRefusesPlatformNotServedRealRun(t *testing.T) {
	isolateW5Env(t)
	origTargetOS := targetOSFunc
	origExe := executablePathFunc
	t.Cleanup(func() {
		targetOSFunc = origTargetOS
		executablePathFunc = origExe
	})

	// Non-Windows keeps the platform_not_served refusal (exit 1).
	targetOSFunc = func() string { return "linux" }
	rc, out, errOut := runCapture([]string{"update"})
	if rc != 1 {
		t.Fatalf("linux expected exit 1, got %d (out=%q err=%q)", rc, out, errOut)
	}
	if !strings.Contains(errOut, "Nothing was changed") {
		t.Fatalf("linux expected refusal text on stderr, got %q", errOut)
	}

	rc, out, errOut = runCapture([]string{"update", "--json"})
	if rc != 1 {
		t.Fatalf("linux json expected exit 1, got %d (out=%q err=%q)", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	errObj, ok := doc["error"].(map[string]any)
	if !ok || errObj["code"] != "platform_not_served" {
		t.Fatalf("linux expected platform_not_served JSON error, got %v", doc)
	}

	// Windows gives the desktop app guidance: nothing was updated, so exit 1 and "ok": false.
	const (
		appMsg      = "This a4sx came with the desktop app and is updated with it: open the app, Settings → Host & Updates → Check for updates."
		downloadMsg = appMsg + " Or download the current app from https://session-exchange.com."
	)
	targetOSFunc = func() string { return "windows" }
	for _, tc := range []struct {
		name      string
		setup     func(dir string)
		wantByApp bool
		wantMsg   string
	}{
		{
			name:      "standalone",
			setup:     func(_ string) {},
			wantByApp: false,
			wantMsg:   downloadMsg,
		},
		{
			// What `a4sx install` and install-native.ps1 write: a record without the desktop app.
			name: "manifest_of_a4sx_install",
			setup: func(dir string) {
				writeUpdateManifest(t, dir, filepath.Join(dir, "a4sx.exe"), filepath.Join(dir, "a4sx-watchdog.exe"))
			},
			wantByApp: false,
			wantMsg:   downloadMsg,
		},
		{
			name: "manifest_lists_desktop_exe",
			setup: func(dir string) {
				writeUpdateManifest(t, dir, filepath.Join(dir, "a4sx.exe"), `C:\Users\p\a4sx\A4SX-Mesh.exe`)
			},
			wantByApp: true,
			wantMsg:   appMsg,
		},
		{
			name: "manifest_lists_other_exe_with_that_ending",
			setup: func(dir string) {
				writeUpdateManifest(t, dir, filepath.Join(dir, "a4sx.exe"), `C:\x\not-a4sx-mesh.exe`)
			},
			wantByApp: false,
			wantMsg:   downloadMsg,
		},
		{
			name: "manifest_unreadable",
			setup: func(dir string) {
				if err := os.WriteFile(filepath.Join(dir, install.ManifestFileName), []byte(`{"files":["a4sx-mesh.exe"`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantByApp: false,
			wantMsg:   downloadMsg,
		},
		{
			name: "folder_named_like_the_app",
			setup: func(dir string) {
				if err := os.Mkdir(filepath.Join(dir, "a4sx-mesh.exe"), 0o700); err != nil {
					t.Fatal(err)
				}
			},
			wantByApp: false,
			wantMsg:   downloadMsg,
		},
		{
			name: "sibling_desktop_exe",
			setup: func(dir string) {
				if err := os.WriteFile(filepath.Join(dir, "a4sx-mesh.exe"), []byte("exe"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantByApp: true,
			wantMsg:   appMsg,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			executablePathFunc = func() (string, error) { return filepath.Join(dir, "a4sx.exe"), nil }

			rc, out, errOut := runCapture([]string{"update"})
			if rc != 1 || out != "" || strings.TrimSpace(errOut) != "a4sx: "+tc.wantMsg {
				t.Fatalf("%s human: rc=%d out=%q err=%q want=%q", tc.name, rc, out, errOut, tc.wantMsg)
			}
			rc, out, errOut = runCapture([]string{"update", "--json"})
			if rc != 1 || strings.TrimSpace(errOut) != "a4sx: "+tc.wantMsg {
				t.Fatalf("%s json: rc=%d out=%q err=%q", tc.name, rc, out, errOut)
			}
			doc := decodeJSONMap(t, out)
			errObj, _ := doc["error"].(map[string]any)
			if doc["ok"] != false || doc["managed_by"] != "desktop_app" || doc["installed_by_app"] != tc.wantByApp ||
				errObj["code"] != "platform_not_served" || errObj["message"] != tc.wantMsg {
				t.Fatalf("%s unexpected JSON doc: %v", tc.name, doc)
			}
		})
	}
}

func writeUpdateManifest(t *testing.T, dir string, files ...string) {
	t.Helper()
	raw, err := json.Marshal(install.Manifest{
		V: install.ManifestVersion, InstallDir: dir, ExePath: filepath.Join(dir, "a4sx.exe"), Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, install.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateWindowsVersionFlagKeepsExit1WithDesktopMessage(t *testing.T) {
	isolateW5Env(t)
	origVer := cli.Version
	origTargetOS := targetOSFunc
	origExe := executablePathFunc
	origRun := updateRunFunc
	t.Cleanup(func() {
		cli.Version = origVer
		targetOSFunc = origTargetOS
		executablePathFunc = origExe
		updateRunFunc = origRun
	})
	cli.Version = "0.59.191"
	targetOSFunc = func() string { return "windows" }
	dir := t.TempDir()
	executablePathFunc = func() (string, error) { return filepath.Join(dir, "a4sx.exe"), nil }
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return nil, update.ErrPlatformNotServed
	}

	rc, out, _ := runCapture([]string{"update", "--version", "0.59.200", "--json"})
	if rc != 1 {
		t.Fatalf("expected exit 1 with --version, got %d out=%q", rc, out)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != false || doc["installed_by_app"] != false {
		t.Fatalf("with --version, expected ok and installed_by_app false: %v", doc)
	}
	errObj := doc["error"].(map[string]any)
	want := "This a4sx came with the desktop app and is updated with it: open the app, Settings → Host & Updates → Check for updates. Or download the current app from https://session-exchange.com."
	if errObj["code"] != "platform_not_served" || errObj["message"] != want {
		t.Fatalf("unexpected error object: %v", errObj)
	}
}

func TestUpdateVersionAndDowngradePolicy(t *testing.T) {
	isolateW5Env(t)
	origVer := cli.Version
	origRun := updateRunFunc
	t.Cleanup(func() {
		cli.Version = origVer
		updateRunFunc = origRun
	})
	cli.Version = "0.59.191"

	called := false
	var gotOpts update.Options
	updateRunFunc = func(_ context.Context, opts update.Options) (*update.Result, error) {
		called = true
		gotOpts = opts
		return nil, update.ErrPlatformNotServed
	}

	// 1. Invalid version string -> refused before updateRunFunc
	rc, out, _ := runCapture([]string{"update", "--version", "not-a-semver", "--json"})
	if rc != 1 || called {
		t.Fatalf("bad version: rc=%d called=%v out=%q", rc, called, out)
	}
	if decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "invalid_version" {
		t.Fatalf("expected invalid_version, got %s", out)
	}

	// 2. Below ReleaseFloor -> refused even with --allow-downgrade
	rc, out, _ = runCapture([]string{"update", "--version", "0.59.100", "--allow-downgrade", "--json"})
	if rc != 1 || called {
		t.Fatalf("below floor: rc=%d called=%v out=%q", rc, called, out)
	}
	if decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "below_floor" {
		t.Fatalf("expected below_floor, got %s", out)
	}

	// 3. Downgrade without --allow-downgrade -> refused before updateRunFunc
	rc, out, _ = runCapture([]string{"update", "--version", "0.59.160", "--json"})
	if rc != 1 || called {
		t.Fatalf("downgrade: rc=%d called=%v out=%q", rc, called, out)
	}
	if decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "downgrade" {
		t.Fatalf("expected downgrade, got %s", out)
	}

	// 4. Downgrade WITH --allow-downgrade -> reaches updateRunFunc with pinned keys & runtime platform
	rc, out, _ = runCapture([]string{"update", "--version", "0.59.160", "--allow-downgrade", "--json"})
	if rc != 1 || !called {
		t.Fatalf("allow-downgrade: rc=%d called=%v out=%q", rc, called, out)
	}
	if !gotOpts.AllowDowngrade || gotOpts.TargetVersion != "0.59.160" || gotOpts.CurrentVersion != "0.59.191" {
		t.Fatalf("unexpected update opts: %+v", gotOpts)
	}
	if gotOpts.AllowInsecureHTTP || gotOpts.TrustKeys != nil || gotOpts.GOOS != "" || gotOpts.GOARCH != "" {
		t.Fatalf("security invariant violated in update opts: %+v", gotOpts)
	}
}

func TestUpdateBaseURLValidation(t *testing.T) {
	isolateW5Env(t)
	origRun := updateRunFunc
	t.Cleanup(func() { updateRunFunc = origRun })

	var capturedBase string
	updateRunFunc = func(_ context.Context, opts update.Options) (*update.Result, error) {
		capturedBase = opts.BaseURL
		return nil, update.ErrPlatformNotServed
	}

	// HTTP refused
	rc, out, _ := runCapture([]string{"update", "--base", "http://evil.example", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "insecure_url" {
		t.Fatalf("expected insecure_url, rc=%d out=%s", rc, out)
	}

	// Userinfo / malformed URL refused
	rc, out, _ = runCapture([]string{"update", "--base", "https://user:pass@evil.example", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "invalid_base_url" {
		t.Fatalf("expected invalid_base_url, rc=%d out=%s", rc, out)
	}

	// Empty base refused
	rc, out, _ = runCapture([]string{"update", "--base", "", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "invalid_base_url" {
		t.Fatalf("expected invalid_base_url for empty base, rc=%d out=%s", rc, out)
	}

	// Bare host normalized to https://
	_, _, _ = runCapture([]string{"update", "--base", "updates.example", "--json"})
	if capturedBase != "https://updates.example" {
		t.Fatalf("expected https://updates.example, got %q", capturedBase)
	}
}

// withWindowsTargetOSOnDarwin routes the 5 shared W5 CLI wiring tests below through the
// Windows/non-darwin branch when running on macOS hosts so they exercise shared manifest,
// key-deletion, and stop-proxy wiring. They do NOT test macOS-specific install/uninstall/update
// paths (LaunchAgent plist/bootout, ~/.local/bin/a4sx symlink ownership, or .app bundle
// handling); those are covered by the real darwin-branch tests in macos_uninstall_test.go
// and macos_lifecycle_test.go.
func withWindowsTargetOSOnDarwin(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	orig := targetOSFunc
	targetOSFunc = func() string { return "windows" }
	t.Cleanup(func() { targetOSFunc = orig })
}

func TestUpdateSuccessAndErrorMapping(t *testing.T) {
	notTheMacWay(t)
	isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	origVer := cli.Version
	origRun := updateRunFunc
	t.Cleanup(func() {
		cli.Version = origVer
		updateRunFunc = origRun
	})
	cli.Version = "0.59.191"

	updateRunFunc = func(_ context.Context, opts update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  "0.59.200",
			ExePath:  filepath.Join(t.TempDir(), install.ExeName()),
			PrevPath: filepath.Join(t.TempDir(), install.ExeName()+".prev"),
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("a", 64)},
			Manifest: &release.ReleaseManifest{Version: "0.59.200", KeyID: "a4sx-cli-release-2026-12"},
		}, nil
	}

	// Human output
	rc, out, errOut := runCapture([]string{"update"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
	}
	if !strings.Contains(out, "0.59.200") || !strings.Contains(out, "a4sx-cli-release-2026-12") || !strings.Contains(out, "until they restart") {
		t.Fatalf("unexpected human output: %q", out)
	}

	// JSON output
	rc, out, errOut = runCapture([]string{"update", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected JSON success, rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["version"] != "0.59.200" || doc["restart_required"] != true || doc["key_id"] != "a4sx-cli-release-2026-12" {
		t.Fatalf("unexpected JSON doc: %v", doc)
	}

	// Rollback restored
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return nil, &update.RollbackError{
			Cause:      update.ErrSelfCheckFailed,
			PrevPath:   "/tmp/a4sx.prev",
			FailedPath: "/tmp/a4sx.failed",
		}
	}
	rc, out, _ = runCapture([]string{"update", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "self_check_failed" {
		t.Fatalf("expected self_check_failed, rc=%d out=%s", rc, out)
	}

	// Rollback restore failed
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return nil, &update.RollbackError{
			Cause:      update.ErrSelfCheckFailed,
			PrevPath:   "/tmp/a4sx.prev",
			FailedPath: "/tmp/a4sx.failed",
			RestoreErr: errors.New("io"),
		}
	}
	rc, out, _ = runCapture([]string{"update", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "rollback_failed" {
		t.Fatalf("expected rollback_failed, rc=%d out=%s", rc, out)
	}

	// Other sentinel errors
	for _, tc := range []struct {
		err  error
		code string
	}{
		{release.ErrBadSignature, "bad_signature"},
		{release.ErrTestKeyRefused, "test_key_refused"},
		{update.ErrRedirectRefused, "redirect_refused"},
		{update.ErrUpdateLocked, "update_locked"},
		{update.ErrBinaryTooLarge, "binary_too_large"},
		{update.ErrInvalidArchive, "invalid_archive"},
	} {
		updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
			return nil, tc.err
		}
		rc, out, _ = runCapture([]string{"update", "--json"})
		if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != tc.code {
			t.Fatalf("for %v: expected code %q, got rc=%d out=%s", tc.err, tc.code, rc, out)
		}
	}
}

func TestInstallAndUninstallRoundTripIsolated(t *testing.T) {
	notTheMacWay(t)
	root := isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	origEndTask := endWatchdogTaskFunc
	t.Cleanup(func() {
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
		endWatchdogTaskFunc = origEndTask
	})
	endWatchdogTaskFunc = func(string) error { return nil }

	fakeSrc := filepath.Join(root, "src-"+install.ExeName())
	if err := os.WriteFile(fakeSrc, []byte("native-a4sx-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	startMenuDir := filepath.Join(root, "startmenu")
	reg := newTestMemReg()
	taskRunner := newTestMemTaskRunner()

	registered := false
	unregistered := false
	installHooks = installTestHooks{
		sourceExe:      fakeSrc,
		startMenuDir:   startMenuDir,
		reg:            reg,
		taskRunner:     taskRunner,
		taskUserID:     "S-1-5-21-1000-2000-3000-1001",
		createShortcut: stubTestShortcut,
		registerPlugin: func(_ context.Context, _ string, _ bool) (bool, string) {
			registered = true
			return true, ""
		},
	}
	uninstallHooks = uninstallTestHooks{
		startMenuDir: startMenuDir,
		reg:          reg,
		taskRunner:   taskRunner,
		unregisterPlugin: func(_ context.Context, _ string) (bool, error) {
			unregistered = true
			return true, nil
		},
	}

	// Create sibling Python launcher Programs\a4sx\a4sx.cmd to verify it is NEVER touched.
	programsA4sx := filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "a4sx")
	if err := os.MkdirAll(programsA4sx, 0o700); err != nil {
		t.Fatal(err)
	}
	pyCmd := filepath.Join(programsA4sx, "a4sx.cmd")
	if err := os.WriteFile(pyCmd, []byte("@echo python-launcher\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create fake keys and cells.json in isolated state dir to verify default uninstall keeps them.
	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(keysDir, "test.key")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	cellsFile := cli.CellsListPath()
	if err := os.WriteFile(cellsFile, []byte(`{"cells":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --plugin choice -> exit 2
	rc, _, errOut := runCapture([]string{"install", "--plugin", "bogus"})
	if rc != 2 || !strings.Contains(errOut, "invalid choice") {
		t.Fatalf("expected exit 2 invalid choice, got rc=%d err=%q", rc, errOut)
	}

	// 2. --plugin antigravity -> clean refusal, writes nothing
	rc, out, _ := runCapture([]string{"install", "--plugin", "antigravity", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "plugin_unsupported" {
		t.Fatalf("expected plugin_unsupported, rc=%d out=%s", rc, out)
	}

	// 3. Default install (autostart OFF, plugin OFF, default dir under Programs\a4sx\native on Windows)
	rc, out, errOut = runCapture([]string{"install", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("default install failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc := decodeJSONMap(t, out)
	if doc["ok"] != true || doc["autostart"] != false || doc["plugin"] != "none" || doc["path_modified"] != false {
		t.Fatalf("unexpected default install JSON: %v", doc)
	}
	if len(reg.vals) != 0 {
		t.Fatalf("autostart must be OFF by default, got reg=%v", reg.vals)
	}
	if len(taskRunner.created) != 0 {
		t.Fatalf("watchdog scheduled task must be OFF by default, got tasks=%v", taskRunner.created)
	}
	if registered {
		t.Fatal("plugin must be OFF by default")
	}

	// 3b. Plain --yes NEVER enables autostart or the watchdog scheduled task.
	rc, out, errOut = runCapture([]string{"install", "--yes", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("install --yes failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	docYes := decodeJSONMap(t, out)
	if docYes["ok"] != true || docYes["autostart"] != false {
		t.Fatalf("--yes must never enable autostart: %v", docYes)
	}
	if len(reg.vals) != 0 || len(taskRunner.created) != 0 {
		t.Fatalf("--yes must not write Run entry or watchdog task: reg=%v tasks=%v", reg.vals, taskRunner.created)
	}

	// 4. Reinstall into explicit --dir with --autostart and --plugin claude-code
	customDir := filepath.Join(programsA4sx, "native")
	rc, out, errOut = runCapture([]string{"install", "--dir", customDir, "--autostart", "--plugin", "claude-code", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("opt-in install failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	doc = decodeJSONMap(t, out)
	if doc["autostart"] != true || doc["plugin"] != "claude-code" || doc["plugin_registered"] != true {
		t.Fatalf("unexpected opt-in install JSON: %v", doc)
	}
	if !registered || len(reg.vals) != 1 {
		t.Fatalf("expected autostart + plugin registration, registered=%v reg=%v", registered, reg.vals)
	}
	wantTaskName, err := install.WatchdogTaskNameForUser("S-1-5-21-1000-2000-3000-1001")
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}
	if doc["scheduled_task"] != wantTaskName {
		t.Fatalf("expected scheduled_task=%q in install JSON, got %v", wantTaskName, doc)
	}
	if _, ok := taskRunner.created[wantTaskName]; !ok {
		t.Fatalf("expected watchdog task %q registered on --autostart, got %v", wantTaskName, taskRunner.created)
	}
	mktDir := doc["marketplace_dir"].(string)

	// 4b. --no-autostart removes BOTH HKCU\Run\a4sx AND \a4sx\host-watchdog-* while keeping binaries intact.
	rc, out, errOut = runCapture([]string{"install", "--dir", customDir, "--no-autostart", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("install --no-autostart failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	noAutoDoc := decodeJSONMap(t, out)
	if noAutoDoc["ok"] != true || noAutoDoc["autostart"] != false || noAutoDoc["registry_removed"] != true || noAutoDoc["scheduled_task_removed"] != true {
		t.Fatalf("unexpected --no-autostart JSON: %v", noAutoDoc)
	}
	if len(reg.vals) != 0 || len(taskRunner.created) != 0 {
		t.Fatalf("--no-autostart must remove both Run entry and watchdog task: reg=%v tasks=%v", reg.vals, taskRunner.created)
	}
	if _, err := os.Stat(filepath.Join(customDir, install.ExeName())); err != nil {
		t.Fatalf("--no-autostart must keep installed binary intact: %v", err)
	}

	// Re-enable --autostart before testing uninstall removal of the scheduled task.
	taskRunner.deleted = nil
	rc, out, errOut = runCapture([]string{"install", "--dir", customDir, "--autostart", "--plugin", "claude-code", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("re-enable autostart failed: rc=%d out=%q err=%q", rc, out, errOut)
	}

	// 5. Uninstall with --keep-plugin --skip-stop-proxies --json
	rc, out, errOut = runCapture([]string{"uninstall", "--dir", customDir, "--keep-plugin", "--skip-stop-proxies", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("uninstall --keep-plugin failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	udoc := decodeJSONMap(t, out)
	if udoc["ok"] != true || udoc["plugin_kept"] != true || udoc["plugin_unregistered"] != false || udoc["keys_deleted"] != false {
		t.Fatalf("unexpected uninstall JSON: %v", udoc)
	}
	if udoc["removed_task"] != wantTaskName {
		t.Fatalf("expected removed_task=%q in uninstall JSON, got %v", wantTaskName, udoc)
	}
	if len(taskRunner.created) != 0 || len(taskRunner.deleted) != 1 || taskRunner.deleted[0] != wantTaskName {
		t.Fatalf("expected watchdog task %q deleted on uninstall, created=%v deleted=%v", wantTaskName, taskRunner.created, taskRunner.deleted)
	}
	if unregistered {
		t.Fatal("--keep-plugin must not unregister plugin")
	}
	if _, err := os.Stat(mktDir); err != nil {
		t.Fatalf("--keep-plugin must keep plugin dir %s: %v", mktDir, err)
	}
	if _, err := os.Stat(pyCmd); err != nil {
		t.Fatalf("sibling Python a4sx.cmd must never be touched: %v", err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("cell keys must be preserved by default: %v", err)
	}
	if _, err := os.Stat(cellsFile); err != nil {
		t.Fatalf("cells.json must be preserved by default: %v", err)
	}

	// 6. Clean install with --plugin claude-code (after removing mktDir so it's not pre-existing), then full uninstall
	_ = os.RemoveAll(mktDir)
	rc, _, errOut = runCapture([]string{"install", "--dir", customDir, "--plugin", "claude-code"})
	if rc != 0 {
		t.Fatalf("reinstall failed: rc=%d err=%q", rc, errOut)
	}
	rc, out, errOut = runCapture([]string{"uninstall", "--dir", customDir, "--skip-stop-proxies", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("full uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	udoc = decodeJSONMap(t, out)
	if udoc["plugin_unregistered"] != true || udoc["plugin_kept"] != false {
		t.Fatalf("expected plugin unregistered and removed, got %v", udoc)
	}
	if !unregistered {
		t.Fatal("expected UnregisterPlugin callback")
	}
	if _, err := os.Stat(mktDir); !os.IsNotExist(err) {
		t.Fatalf("expected plugin dir removed, got err=%v", err)
	}
}

func TestUninstallDeleteKeysSafety(t *testing.T) {
	notTheMacWay(t)
	root := isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	origEndTask := endWatchdogTaskFunc
	origTTY := stdinIsTTYFunc
	origReader := stdinReaderFunc
	t.Cleanup(func() {
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
		endWatchdogTaskFunc = origEndTask
		stdinIsTTYFunc = origTTY
		stdinReaderFunc = origReader
	})
	endWatchdogTaskFunc = func(string) error { return nil }

	fakeSrc := filepath.Join(root, "src-"+install.ExeName())
	if err := os.WriteFile(fakeSrc, []byte("native-a4sx"), 0o755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(root, "native")
	startMenuDir := filepath.Join(root, "startmenu")
	reg := newTestMemReg()
	tasks := newTestMemTaskRunner()
	installHooks = installTestHooks{
		sourceExe:      fakeSrc,
		startMenuDir:   startMenuDir,
		reg:            reg,
		taskRunner:     tasks,
		createShortcut: stubTestShortcut,
	}
	uninstallHooks = uninstallTestHooks{
		startMenuDir: startMenuDir,
		reg:          reg,
		taskRunner:   tasks,
	}

	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(keysDir, "cell.key")
	if err := os.WriteFile(keyFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cellsFile := cli.CellsListPath()
	if err := os.WriteFile(cellsFile, []byte(`{"cells":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if rc, _, errOut := runCapture([]string{"install", "--dir", installDir}); rc != 0 {
		t.Fatalf("install failed: rc=%d err=%q", rc, errOut)
	}

	// 1. --delete-keys with --json -> ALWAYS refused even if TTY is true
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("delete\n") }
	rc, out, _ := runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--delete-keys", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "key_delete_denied" {
		t.Fatalf("--delete-keys --json must be refused, rc=%d out=%s", rc, out)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal("keys must survive --delete-keys --json refusal")
	}

	// 2. --delete-keys with non-TTY stdin -> ALWAYS refused
	stdinIsTTYFunc = func() bool { return false }
	rc, _, errOut := runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--delete-keys"})
	if rc != 1 || !strings.Contains(errOut, "Nothing was removed") {
		t.Fatalf("non-TTY --delete-keys must be refused, rc=%d err=%q", rc, errOut)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal("keys must survive non-TTY refusal")
	}

	// 3. --delete-keys with TTY stdin typing "yes" (not "delete") -> cancelled
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("yes\n") }
	rc, _, errOut = runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--delete-keys"})
	if rc != 1 || !strings.Contains(errOut, "not confirmed") {
		t.Fatalf("unconfirmed --delete-keys must cancel, rc=%d err=%q", rc, errOut)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal("keys must survive unconfirmed prompt")
	}

	// 4. --delete-keys with TTY stdin typing exact "delete" -> deletes keys & cells.json
	stdinIsTTYFunc = func() bool { return true }
	stdinReaderFunc = func() io.Reader { return strings.NewReader("delete\n") }
	rc, out, errOut = runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--delete-keys"})
	if rc != 0 {
		t.Fatalf("confirmed --delete-keys failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if !strings.Contains(out, "were deleted") {
		t.Fatalf("expected keys deleted message, got %q", out)
	}
	if _, err := os.Stat(keysDir); !os.IsNotExist(err) {
		t.Fatalf("expected keysDir deleted, got err=%v", err)
	}
	if _, err := os.Stat(cellsFile); !os.IsNotExist(err) {
		t.Fatalf("expected cells.json deleted, got err=%v", err)
	}
}

func TestUninstallTamperedManifestRefused(t *testing.T) {
	notTheMacWay(t)
	root := isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	installDir := filepath.Join(root, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(root, "important.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := &install.Manifest{
		V:           install.ManifestVersion,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		InstallDir:  installDir,
		ExePath:     filepath.Join(installDir, install.ExeName()),
		Files:       []string{outsideFile},
	}
	if err := install.WriteManifest(filepath.Join(installDir, install.ManifestFileName), tampered); err != nil {
		t.Fatal(err)
	}

	rc, out, _ := runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "manifest_invalid" {
		t.Fatalf("expected manifest_invalid, rc=%d out=%s", rc, out)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside file must never be deleted: %v", err)
	}
}

func TestUninstallStopProxiesPath(t *testing.T) {
	notTheMacWay(t)
	root := isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	origEndTask := endWatchdogTaskFunc
	origRunning := runningCellsFunc
	origProc := procLookupFunc
	origSig := signalVerifiedFunc
	origMark := attachStopMarkFunc
	origWait := stopProxyWaitDuration
	t.Cleanup(func() {
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
		endWatchdogTaskFunc = origEndTask
		runningCellsFunc = origRunning
		procLookupFunc = origProc
		signalVerifiedFunc = origSig
		attachStopMarkFunc = origMark
		stopProxyWaitDuration = origWait
	})
	endWatchdogTaskFunc = func(string) error { return nil }

	fakeSrc := filepath.Join(root, "src-"+install.ExeName())
	if err := os.WriteFile(fakeSrc, []byte("native-a4sx"), 0o755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(root, "native")
	startMenuDir := filepath.Join(root, "startmenu")
	reg := newTestMemReg()
	tasks := newTestMemTaskRunner()
	installHooks = installTestHooks{
		sourceExe:      fakeSrc,
		startMenuDir:   startMenuDir,
		reg:            reg,
		taskRunner:     tasks,
		createShortcut: stubTestShortcut,
	}
	uninstallHooks = uninstallTestHooks{
		startMenuDir: startMenuDir,
		reg:          reg,
		taskRunner:   tasks,
	}
	stopProxyWaitDuration = 200 * time.Millisecond

	reinstall := func() {
		t.Helper()
		if rc, _, errOut := runCapture([]string{"install", "--dir", installDir}); rc != 0 {
			t.Fatalf("install failed: rc=%d err=%q", rc, errOut)
		}
	}

	// 1. Launched cell running from installDir -> refuses cleanly without touching files
	reinstall()
	installedExe := filepath.Join(installDir, install.ExeName())
	runningCellsFunc = func() []cli.RunningCell {
		return []cli.RunningCell{{
			InstanceID: "ins_launched1",
			Name:       "worker1",
			ProxyPid:   4242,
			ProxyStart: "1000",
			Attached:   false,
		}}
	}
	procLookupFunc = func(pid int) *cli.ProcFacts {
		if pid == 4242 {
			return &cli.ProcFacts{Argv: []string{installedExe, "run"}, Start: "1000", Mine: true}
		}
		return nil
	}
	rc, out, _ := runCapture([]string{"uninstall", "--dir", installDir, "--json"})
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != "launched_proxy_running" {
		t.Fatalf("expected launched_proxy_running, rc=%d out=%s", rc, out)
	}
	if _, err := os.Stat(installedExe); err != nil {
		t.Fatal("exe must remain when launched proxy refusal triggers")
	}

	// 2. Attached cell stopped via verified PID + start time, plus side-by-side Python launched cell ignored
	alive := true
	var marked []string
	var signaledPid int
	attachStopMarkFunc = func(iid string, on bool) {
		if on {
			marked = append(marked, iid)
		}
	}
	signalVerifiedFunc = func(pid int, start string) string {
		signaledPid = pid
		if pid == 5151 && start == "2000" {
			alive = false
			return ""
		}
		return "unexpected"
	}
	runningCellsFunc = func() []cli.RunningCell {
		return []cli.RunningCell{
			{InstanceID: "ins_att1", Name: "desk1", ProxyPid: 5151, ProxyStart: "2000", Attached: true},
			{InstanceID: "ins_py1", Name: "pycell", ProxyPid: 6161, ProxyStart: "3000", Attached: false},
		}
	}
	procLookupFunc = func(pid int) *cli.ProcFacts {
		switch pid {
		case 5151:
			if alive {
				return &cli.ProcFacts{Argv: []string{installedExe, "run"}, Start: "2000", Mine: true}
			}
			return nil
		case 6161:
			return &cli.ProcFacts{Argv: []string{filepath.Join(root, "python", "python.exe"), "ipc_proxy.py"}, Start: "3000", Mine: true}
		}
		return nil
	}

	rc, out, errOut := runCapture([]string{"uninstall", "--dir", installDir, "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected uninstall after stopping attached proxy, rc=%d out=%q err=%q", rc, out, errOut)
	}
	if signaledPid != 5151 || len(marked) != 1 || marked[0] != "ins_att1" {
		t.Fatalf("expected verified stop of ins_att1 (5151), got pid=%d marked=%v", signaledPid, marked)
	}
	if decodeJSONMap(t, out)["proxies_stopped"] != true {
		t.Fatalf("expected proxies_stopped=true, got %s", out)
	}
}

func TestUninstallStopWatchdogWiredAndCalled(t *testing.T) {
	origTargetOS := targetOSFunc
	targetOSFunc = func() string { return "windows" }
	defer func() { targetOSFunc = origTargetOS }()

	root := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("USERPROFILE", root)
	t.Setenv("HOME", root)

	srcExe := filepath.Join(root, "src", install.ExeName())
	if err := os.MkdirAll(filepath.Dir(srcExe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcExe, []byte("fake-a4sx-exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(root, "Programs", "a4sx", "native")
	pidPath := filepath.Join(root, "state", "a4sx", "orchestrator", orchestrator.DefaultPIDName)

	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	origUninstallRun := uninstallRunFunc
	origProc := procLookupFunc
	origExe := procExeFunc
	origSignal := signalVerifiedFunc
	origEndTask := endWatchdogTaskFunc
	origPIDPath := watchdogPIDPathFunc
	origWait := stopProxyWaitDuration
	defer func() {
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
		uninstallRunFunc = origUninstallRun
		procLookupFunc = origProc
		procExeFunc = origExe
		signalVerifiedFunc = origSignal
		endWatchdogTaskFunc = origEndTask
		watchdogPIDPathFunc = origPIDPath
		stopProxyWaitDuration = origWait
	}()
	stopProxyWaitDuration = 200 * time.Millisecond

	reg := newTestMemReg()
	tasks := newTestMemTaskRunner()
	wantTaskName, err := install.WatchdogTaskNameForUser("S-1-5-21-9-8-7-1009")
	if err != nil {
		t.Fatal(err)
	}
	reinstall := func() {
		installHooks = installTestHooks{
			sourceExe:  srcExe,
			reg:        reg,
			taskRunner: tasks,
		}
		if _, err := install.Install(install.InstallOptions{
			InstallDir:         installDir,
			SourceExe:          srcExe,
			SkipStartMenu:      true,
			EnableWatchdogTask: true,
			TaskUserID:         "S-1-5-21-9-8-7-1009",
			Reg:                reg,
			TaskRunner:         tasks,
		}); err != nil {
			t.Fatalf("install.Install: %v", err)
		}
	}

	// 1. Verify UninstallOptions.StopWatchdog is wired non-nil, invoked during uninstall,
	//    stops the Scheduled Task, and terminates the running watchdog/orchestrator by
	//    verified PID + start time.
	reinstall()
	if err := orchestrator.WriteHostPIDRecord(pidPath, 7373, "990011"); err != nil {
		t.Fatalf("WriteHostPIDRecord: %v", err)
	}
	watchdogPIDPathFunc = func() string { return pidPath }

	var endedTask string
	endWatchdogTaskFunc = func(taskName string) error {
		endedTask = taskName
		return nil
	}
	wdAlive := true
	procExeFunc = func(int) (string, error) { return filepath.Join(installDir, install.ExeName()), nil }
	var signaledPID int
	var signaledStart string
	procLookupFunc = func(pid int) *cli.ProcFacts {
		if pid == 7373 && wdAlive {
			return &cli.ProcFacts{Start: "990011", Mine: true}
		}
		return nil
	}
	signalVerifiedFunc = func(pid int, start string) string {
		signaledPID = pid
		signaledStart = start
		if pid == 7373 && start == "990011" {
			wdAlive = false
			return ""
		}
		return "unexpected"
	}

	var stopWatchdogWired bool
	uninstallRunFunc = func(opts install.UninstallOptions) (*install.UninstallResult, error) {
		stopWatchdogWired = opts.StopWatchdog != nil
		return install.Uninstall(opts)
	}
	uninstallHooks = uninstallTestHooks{
		reg:        reg,
		taskRunner: tasks,
	}

	rc, out, errOut := runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if !stopWatchdogWired {
		t.Fatal("expected UninstallOptions.StopWatchdog to be wired non-nil")
	}
	if endedTask != wantTaskName {
		t.Fatalf("endWatchdogTaskFunc got %q, want %q", endedTask, wantTaskName)
	}
	if signaledPID != 7373 || signaledStart != "990011" {
		t.Fatalf("expected verified stop of watchdog pid=7373 start=990011, got pid=%d start=%q", signaledPID, signaledStart)
	}

	// 2. Mismatched process start time (PID reuse) must NOT signal the unrelated process.
	reinstall()
	if err := orchestrator.WriteHostPIDRecord(pidPath, 8484, "111111"); err != nil {
		t.Fatalf("WriteHostPIDRecord: %v", err)
	}
	signaledPID = 0
	signaledStart = ""
	procLookupFunc = func(pid int) *cli.ProcFacts {
		if pid == 8484 {
			return &cli.ProcFacts{Start: "222222", Mine: true}
		}
		return nil
	}
	rc, out, errOut = runCapture([]string{"uninstall", "--dir", installDir, "--skip-stop-proxies", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("uninstall with stale PID failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if signaledPID != 0 {
		t.Fatalf("expected mismatched start-time PID not to be signaled, got pid=%d", signaledPID)
	}
}

func TestHiddenWatchdogSHA256Subcommand(t *testing.T) {
	rc, out, errOut := runCapture([]string{"__watchdog-sha256"})
	if rc != 0 || errOut != "" {
		t.Fatalf("__watchdog-sha256 failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if got := strings.TrimSpace(out); got != install.ExpectedWatchdogSHA256() {
		t.Fatalf("__watchdog-sha256 = %q, want %q", got, install.ExpectedWatchdogSHA256())
	}
}
