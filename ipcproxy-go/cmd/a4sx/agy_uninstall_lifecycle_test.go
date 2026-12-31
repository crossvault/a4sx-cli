package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func setupCLIInstallWithAgyPlugin(t *testing.T) (instDir, exePath, pluginDir, hooksPath string) {
	t.Helper()
	root := isolateW5Env(t)
	srcDir := filepath.Join(root, "downloads")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcExe := filepath.Join(srcDir, install.ExeName())
	if err := os.WriteFile(srcExe, []byte("fake-cli-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	instDir = filepath.Join(root, "native-install")
	origOS := targetOSFunc
	origInstallHooks := installHooks
	origUninstallHooks := uninstallHooks
	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{
		sourceExe:     srcExe,
		skipStartMenu: true,
	}
	uninstallHooks = uninstallTestHooks{reg: newTestMemReg(), taskRunner: newTestMemTaskRunner()}
	t.Cleanup(func() {
		targetOSFunc = origOS
		installHooks = origInstallHooks
		uninstallHooks = origUninstallHooks
	})

	rc, out, errOut := runCapture([]string{"install", "--dir", instDir})
	if rc != 0 {
		t.Fatalf("a4sx install failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	exePath = filepath.Join(instDir, install.ExeName())

	res, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{ExePath: exePath})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	return instDir, exePath, res.PluginDir, filepath.Join(res.PluginDir, "hooks.json")
}

func TestCLIUninstallBlockedByAgyHooksPrintsApprovedText1AndRecovers(t *testing.T) {
	for _, tc := range []struct {
		name           string
		entryConfirmed bool
		invalidJSON    bool
		setup          func(t *testing.T, hooksPath string)
		fix            func(t *testing.T, hooksPath string)
	}{
		{
			name:           "oversized_over_32mib",
			entryConfirmed: false,
			setup: func(t *testing.T, hooksPath string) {
				big := append([]byte(`{"a4sx-mesh-guard":{},"pad":"`), bytes.Repeat([]byte("a"), agyplugin.MaxHooksLifecycleFileSize+64)...)
				big = append(big, []byte(`"}`)...)
				if err := os.WriteFile(hooksPath, big, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "read_only",
			entryConfirmed: true,
			setup: func(t *testing.T, hooksPath string) {
				if err := os.Chmod(hooksPath, 0o400); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.Chmod(hooksPath, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(hooksPath, []byte(`{"other-guard":{}}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "valid_non_empty_array_json",
			entryConfirmed: false,
			setup: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte(`[{"a":1}]`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:           "invalid_json",
			entryConfirmed: false,
			invalidJSON:    true,
			setup: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{not valid json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
			tc.setup(t, hooksPath)
			defer func() { _ = os.Chmod(hooksPath, 0o600) }()

			wantMsg := cli.Format(cli.UninstallTextAgyHookBlocked, "prog", cli.Prog, "file", hooksPath)
			if tc.invalidJSON {
				wantMsg = cli.Format(cli.UninstallTextAgyHookInvalidJSON, "prog", cli.Prog, "file", hooksPath)
			} else if !tc.entryConfirmed {
				wantMsg = cli.Format(cli.UninstallTextAgyHookBlockedUnconfirmed, "prog", cli.Prog, "file", hooksPath)
			}

			rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
			if rc == 0 {
				t.Fatalf("expected non-zero exit when hooks.json is blocked")
			}
			if strings.TrimSpace(errOut) != wantMsg {
				t.Fatalf("stderr = %q, want exact approved Text 1 %q", strings.TrimSpace(errOut), wantMsg)
			}
			if _, err := os.Stat(exePath); err != nil {
				t.Fatalf("a4sx binary was removed despite blocked hooks.json: %v", err)
			}

			rc, out, _ := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies", "--json"})
			if rc == 0 {
				t.Fatalf("expected non-zero exit in --json mode when hooks.json is blocked")
			}
			doc := decodeJSONMap(t, out)
			errObj, _ := doc["error"].(map[string]any)
			wantJSONMsg := strings.TrimPrefix(wantMsg, cli.Prog+": ")
			if errObj["code"] != "agy_hooks_update_blocked" || errObj["message"] != wantJSONMsg {
				t.Fatalf("unexpected JSON error: %+v (want message %q)", doc, wantJSONMsg)
			}

			tc.fix(t, hooksPath)
			rc, _, errOut = runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
			if rc != 0 {
				t.Fatalf("second uninstall after manual fix failed: rc=%d err=%q", rc, errOut)
			}
			if _, err := os.Stat(exePath); !os.IsNotExist(err) {
				t.Fatalf("expected binary removed after manual fix, err=%v", err)
			}
		})
	}
}

func TestCLIUninstallNormalPrintsApprovedText5WhenBothGuardAndPluginRemoved(t *testing.T) {
	instDir, exePath, pluginDir, hooksPath := setupCLIInstallWithAgyPlugin(t)

	rc, out, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc != 0 {
		t.Fatalf("uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	wantLine := cli.Format(cli.UninstallTextAgyHookAndPluginRemoved, "file", hooksPath)
	if !strings.Contains(out, wantLine) {
		t.Fatalf("stdout missing exact approved Text 5:\ngot:  %q\nwant: %q", out, wantLine)
	}
	if _, err := os.Stat(exePath); !os.IsNotExist(err) {
		t.Fatalf("expected binary removed, err=%v", err)
	}
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected plugin dir removed, err=%v", err)
	}
}

func TestCLIUninstallForeignGuardPrintsApprovedText4AndLeavesUntouched(t *testing.T) {
	instDir, _, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
	foreign := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"env A=1 /bin/a4sx agy-plugin hook pre-tool-guard\"}]}]}\n}\n"
	if err := os.WriteFile(hooksPath, []byte(foreign), 0o600); err != nil {
		t.Fatal(err)
	}

	rc, out, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc != 0 {
		t.Fatalf("uninstall with foreign guard failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	wantLine := cli.Format(cli.UninstallTextAgyHookForeignKept, "file", hooksPath)
	if !strings.Contains(errOut, wantLine) {
		t.Fatalf("stderr missing exact approved Text 4:\ngot:  %q\nwant: %q", errOut, wantLine)
	}
	got, _ := os.ReadFile(hooksPath)
	if string(got) != foreign {
		t.Fatalf("foreign a4sx-mesh-guard was modified!")
	}
}

func TestCLIUninstallRestoreFailedPrintsApprovedText3(t *testing.T) {
	instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)

	uninstallHooks.stopWatchdog = func() error {
		_ = os.WriteFile(hooksPath, []byte(`{"edited-by-other":true}`+"\n"), 0o600)
		return errors.New("watchdog_stop_failed")
	}

	rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit on stopWatchdog failure")
	}
	wantNotice := cli.Format(cli.UninstallTextAgyHookRestoreFailed, "file", hooksPath, "prog", cli.NativeCmd())
	if !strings.Contains(errOut, wantNotice) {
		t.Fatalf("stderr missing exact approved Text 3:\ngot:  %q\nwant: %q", errOut, wantNotice)
	}
	if _, err := os.Stat(exePath); err != nil {
		t.Fatalf("a4sx binary should still exist: %v", err)
	}
}

func TestCLIUninstallKeepPluginPrintsApprovedText2AndPreservesOtherFiles(t *testing.T) {
	instDir, exePath, pluginDir, hooksPath := setupCLIInstallWithAgyPlugin(t)

	origRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	foreignRaw := `{  "PreToolUse": [ {"matcher":"*","hooks":[{"type":"command","command":"echo custom"}]} ] }`
	trimmed := strings.TrimSpace(string(origRaw))
	withForeign := trimmed[:len(trimmed)-1] + ",\n  \"a4sx-mesh-guard-2\": " + foreignRaw + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(withForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	rc, out, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies", "--keep-plugin"})
	if rc != 0 {
		t.Fatalf("uninstall --keep-plugin failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	wantLine := cli.Format(cli.UninstallTextAgyHookKeptPlugin, "file", hooksPath)
	if !strings.Contains(out, wantLine) {
		t.Fatalf("stdout missing exact approved Text 2:\ngot:  %q\nwant: %q", out, wantLine)
	}
	dontWantLine := cli.Format(cli.UninstallTextAgyHookAndPluginRemoved, "file", hooksPath)
	if strings.Contains(out, dontWantLine) {
		t.Fatalf("stdout must NOT print Text 5 under --keep-plugin: %q", out)
	}
	if _, err := os.Stat(exePath); !os.IsNotExist(err) {
		t.Fatalf("expected binary removed, err=%v", err)
	}
	gotHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotHooks), `"a4sx-mesh-guard":`) {
		t.Fatalf("a4sx-mesh-guard not removed:\n%s", gotHooks)
	}
	if !strings.Contains(string(gotHooks), `"a4sx-mesh-guard-2": `+foreignRaw) {
		t.Fatalf("a4sx-mesh-guard-2 not preserved byte-for-byte:\n%s", gotHooks)
	}
	for _, rel := range []string{"plugin.json", "mcp_config.json", "rules/AGENTS.md", "skills/a4sx-mesh/SKILL.md"} {
		if _, err := os.Stat(filepath.Join(pluginDir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("kept plugin file %s missing: %v", rel, err)
		}
	}
}

func TestCLIInstallFromDownloadFolderRewritesAgyHook(t *testing.T) {
	root := isolateW5Env(t)
	dlDir := filepath.Join(root, "downloads")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dlExe := filepath.Join(dlDir, install.ExeName())
	if err := os.WriteFile(dlExe, []byte("fake-dl-bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{ExePath: dlExe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")

	instDir := filepath.Join(root, "installed")
	origOS := targetOSFunc
	origInstallHooks := installHooks
	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{
		sourceExe:     dlExe,
		skipStartMenu: true,
	}
	t.Cleanup(func() {
		targetOSFunc = origOS
		installHooks = origInstallHooks
	})

	rc, out, errOut := runCapture([]string{"install", "--dir", instDir})
	if rc != 0 {
		t.Fatalf("install failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	wantExe := filepath.Join(instDir, install.ExeName())
	if runtime.GOOS == "windows" {
		wantExe = strings.ReplaceAll(wantExe, "\\", "/")
	}
	gotHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeJSONMap(t, string(gotHooks))
	group, _ := doc["a4sx-mesh-guard"].(map[string]any)
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("hooks.json must not retain PreToolUse after install:\n%s", gotHooks)
	}
	ss, _ := group["SessionStart"].([]any)
	h, _ := ss[0].(map[string]any)
	if _, hasWrapper := h["hooks"]; hasWrapper {
		t.Fatalf("hooks.json SessionStart must be flat:\n%s", gotHooks)
	}
	cmdStr, _ := h["command"].(string)
	wantCmd := `"` + wantExe + `" agy-plugin hook session-start`
	if cmdStr != wantCmd {
		t.Fatalf("hooks.json SessionStart command = %q, want %q", cmdStr, wantCmd)
	}
}

func TestCLIUninstallBlockedByOtherNamedEntryPrintsApprovedE30113e5Text(t *testing.T) {
	instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
	normExe := strings.ReplaceAll(exePath, "\\", "/")
	raw := "{\n" +
		"  \"my-\u202ecustom-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n" +
		"}\n"
	if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when another entry still runs a4sx")
	}
	wantMsg := cli.Format(cli.UninstallTextAgyHookEntryStillRuns, "prog", cli.Prog, "name", "my-custom-guard", "file", hooksPath)
	if strings.TrimSpace(errOut) != wantMsg {
		t.Fatalf("stderr = %q, want exact approved e30113e5 text %q", strings.TrimSpace(errOut), wantMsg)
	}
	if _, err := os.Stat(exePath); err != nil {
		t.Fatalf("a4sx binary must not be removed: %v", err)
	}
}

func TestCLIUninstallOwnSymlinkHooksStopsThenProceedsAfterManualRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX own-symlink hooks.json test")
	}
	instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
	origBytes, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(t.TempDir(), "real-hooks.json")
	if err := os.WriteFile(realTarget, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(hooksPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, hooksPath); err != nil {
		t.Fatal(err)
	}

	// Step 1: symlink hooks.json is NEVER written to; uninstall stops with the exact text!
	rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit when symlink hooks.json still contains a4sx-mesh-guard")
	}
	wantMsg := cli.Format(cli.UninstallTextAgyHookJunctionBlocked, "prog", cli.Prog, "dir", hooksPath, "file", hooksPath)
	if strings.TrimSpace(errOut) != wantMsg {
		t.Fatalf("stderr = %q, want exact 891b33ad text %q", strings.TrimSpace(errOut), wantMsg)
	}
	if got, _ := os.ReadFile(realTarget); !bytes.Equal(got, origBytes) {
		t.Fatalf("symlink target hooks.json was modified!")
	}
	if _, err := os.Stat(exePath); err != nil {
		t.Fatalf("binary must remain intact on symlink block: %v", err)
	}

	// Step 2: user deletes a4sx-mesh-guard by hand -> Step 3: uninstall proceeds cleanly!
	if err := os.WriteFile(realTarget, []byte(`{"other-guard":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, out, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc != 0 {
		t.Fatalf("uninstall after manual removal behind symlink failed: rc=%d out=%q err=%q", rc, out, errOut)
	}
	if _, err := os.Stat(exePath); !os.IsNotExist(err) {
		t.Fatalf("expected binary removed after manual removal behind symlink, err=%v", err)
	}
}

func TestCLIUninstallConcurrentGuardRestoreSuppressesFalseNotice(t *testing.T) {
	instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
	origHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate someone putting our exact guard back concurrently before StopWatchdog fails!
	uninstallHooks.stopWatchdog = func() error {
		trimmed := strings.TrimSpace(string(origHooks))
		reAdded := trimmed[:len(trimmed)-1] + ",\n  \"added-concurrently\": {}\n}\n"
		_ = os.WriteFile(hooksPath, []byte(reAdded), 0o600)
		return errors.New("watchdog_stop_failed")
	}

	rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit on stopWatchdog failure")
	}
	dontWant := cli.Format(cli.UninstallTextAgyHookRestoreFailed, "file", hooksPath, "prog", cli.Prog)
	if strings.Contains(errOut, dontWant) {
		t.Fatalf("must NOT print false 'guard is off now' notice when guard is already back on disk: %q", errOut)
	}
	if _, err := os.Stat(exePath); err != nil {
		t.Fatalf("a4sx binary should still exist: %v", err)
	}
}

func TestCLIUninstallMapsHookJunctionBlockedToExactApproved891b33adText(t *testing.T) {
	isolateW5Env(t)
	origRun := uninstallRunFunc
	origOS := targetOSFunc
	targetOSFunc = func() string { return "linux" }
	fakeDir := filepath.Join(t.TempDir(), ".gemini", "config", "plugins", "a4sx-mesh")
	fakeFile := filepath.Join(fakeDir, "hooks.json")
	uninstallRunFunc = func(_ install.UninstallOptions) (*install.UninstallResult, error) {
		return nil, &agyplugin.HookJunctionBlockedError{Dir: fakeDir, File: fakeFile}
	}
	t.Cleanup(func() {
		uninstallRunFunc = origRun
		targetOSFunc = origOS
	})

	wantMsg := cli.Format(cli.UninstallTextAgyHookJunctionBlocked, "prog", cli.Prog, "dir", fakeDir, "file", fakeFile)

	// Human output
	rc, _, errOut := runCapture([]string{"uninstall", "--dir", t.TempDir(), "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit on HookJunctionBlockedError")
	}
	if strings.TrimSpace(errOut) != wantMsg {
		t.Fatalf("stderr = %q, want exact approved 891b33ad text %q", strings.TrimSpace(errOut), wantMsg)
	}

	// JSON output
	rc, out, _ := runCapture([]string{"uninstall", "--dir", t.TempDir(), "--skip-stop-proxies", "--json"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit in --json mode on HookJunctionBlockedError")
	}
	doc := decodeJSONMap(t, out)
	errObj, _ := doc["error"].(map[string]any)
	wantJSONMsg := strings.TrimPrefix(wantMsg, cli.Prog+": ")
	if errObj["code"] != "agy_hooks_junction_blocked" || errObj["message"] != wantJSONMsg {
		t.Fatalf("unexpected JSON error: %+v (want message %q)", doc, wantJSONMsg)
	}

	// Uncheckable link -> the exact text (human + JSON)
	uninstallRunFunc = func(_ install.UninstallOptions) (*install.UninstallResult, error) {
		return nil, &agyplugin.HookJunctionBlockedError{Dir: fakeDir, File: fakeFile, Uncheckable: true}
	}
	wantUncheck := cli.Format(cli.UninstallTextAgyHookLinkUncheckable, "prog", cli.Prog, "dir", fakeDir)
	rc, _, errOut = runCapture([]string{"uninstall", "--dir", t.TempDir(), "--skip-stop-proxies"})
	if rc == 0 || strings.TrimSpace(errOut) != wantUncheck {
		t.Fatalf("uncheckable human: rc=%d stderr=%q want=%q", rc, strings.TrimSpace(errOut), wantUncheck)
	}
	rc, out, _ = runCapture([]string{"uninstall", "--dir", t.TempDir(), "--skip-stop-proxies", "--json"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit in --json mode on uncheckable link")
	}
	doc = decodeJSONMap(t, out)
	errObj, _ = doc["error"].(map[string]any)
	wantUncheckJSON := strings.TrimPrefix(wantUncheck, cli.Prog+": ")
	if errObj["code"] != "agy_hooks_link_uncheckable" || errObj["message"] != wantUncheckJSON {
		t.Fatalf("unexpected uncheckable JSON error: %+v (want message %q)", doc, wantUncheckJSON)
	}
	if !strings.Contains(wantUncheck, "Replace the link with a normal folder or file.") {
		t.Fatalf("expected updated a5c52b05 text in UninstallTextAgyHookLinkUncheckable: %q", wantUncheck)
	}
}

func TestCLIQuietStartupCleanupAndInstallLinkReadOnlyNotices(t *testing.T) {
	// 1. `a4sx agy-plugin hook pre-tool-guard` never runs startup cleanup and exits 0 with 0 bytes;
	//    normal `a4sx --version` runs quiet once-on-startup cleanup removing legacy PreToolUse.
	t.Run("startup_cleanup_vs_pre_tool_guard", func(t *testing.T) {
		root := isolateW5Env(t)
		dlDir := filepath.Join(root, "dl")
		if err := os.MkdirAll(dlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(dlDir, install.ExeName())
		if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
		if err := os.MkdirAll(pluginDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(pluginDir, "hooks.json")
		normExe := strings.ReplaceAll(exe, "\\", "/")
		legacy := "{\n" +
			"  \"a4sx-mesh-guard\": {\n" +
			"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n" +
			"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n" +
			"  },\n" +
			"  \"foreign\": {\"keep\": true}\n" +
			"}\n"
		if err := os.WriteFile(hooksPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}

		// pre-tool-guard must exit 0, print 0 bytes, and NOT touch hooks.json!
		rc, out, errOut := runCapture([]string{"agy-plugin", "hook", "pre-tool-guard", "--protect-roots", "--unknown"})
		if rc != 0 || out != "" || errOut != "" {
			t.Fatalf("pre-tool-guard: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if got, _ := os.ReadFile(hooksPath); string(got) != legacy {
			t.Fatalf("pre-tool-guard mutated hooks.json!")
		}

		// Normal `--version` runs quiet startup cleanup silently!
		rc, _, errOut = runCapture([]string{"--version"})
		if rc != 0 || errOut != "" {
			t.Fatalf("--version: rc=%d err=%q", rc, errOut)
		}
		got, _ := os.ReadFile(hooksPath)
		if strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "session-start") || !strings.Contains(string(got), `"foreign": {"keep": true}`) {
			t.Fatalf("unexpected hooks.json after quiet startup cleanup:\n%s", got)
		}

		// So does a normal command, and it raises our old hook times: whoever has the plugin already gets today's so.
		if err := os.WriteFile(hooksPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		if rc, _, errOut = runCapture([]string{"mesh", "cells"}); rc != 0 {
			t.Fatalf("mesh cells: rc=%d err=%q", rc, errOut)
		}
		if got, _ = os.ReadFile(hooksPath); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), `"timeout": 20`) {
			t.Fatalf("hooks.json after a normal command:\n%s", got)
		}
	})

	// 2. `a4sx install` emits the exact behind-link & read-only notices and NO notice on broken hooks.json.
	t.Run("install_notices_behind_link_readonly_broken", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			kind     string
			wantTmpl string
		}{
			{"behind_link", "behind_link", cli.InstallTextAgyGuardBehindLinkNotice},
			{"read_only", "read_only", cli.InstallTextAgyGuardReadOnlyNotice},
			{"none", "", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := isolateW5Env(t)
				origRun := installRunFunc
				origOS := targetOSFunc
				origHooks := installHooks
				targetOSFunc = func() string { return "linux" }
				dlExe := filepath.Join(root, "a4sx")
				_ = os.WriteFile(dlExe, []byte("bin"), 0o700)
				installHooks = installTestHooks{sourceExe: dlExe, skipStartMenu: true}
				fakeHooks := filepath.Join(root, ".gemini", "config", "plugins", "a4sx-mesh", "hooks.json")
				installRunFunc = func(o install.InstallOptions) (*install.InstallResult, error) {
					return &install.InstallResult{
						InstallDir:         o.InstallDir,
						ExePath:            filepath.Join(o.InstallDir, "a4sx"),
						ManifestPath:       filepath.Join(o.InstallDir, install.ManifestFileName),
						AgyGuardNoticeFile: fakeHooks,
						AgyGuardNoticeKind: tc.kind,
					}, nil
				}
				t.Cleanup(func() {
					installRunFunc = origRun
					targetOSFunc = origOS
					installHooks = origHooks
				})

				rc, _, errOut := runCapture([]string{"install", "--dir", filepath.Join(root, "inst")})
				if rc != 0 {
					t.Fatalf("install failed: rc=%d err=%q", rc, errOut)
				}
				if tc.wantTmpl == "" {
					if strings.TrimSpace(errOut) != "" {
						t.Fatalf("expected no stderr notice, got %q", errOut)
					}
					return
				}
				want := cli.Format(tc.wantTmpl, "prog", cli.Prog, "path", fakeHooks)
				if strings.TrimSpace(errOut) != want {
					t.Fatalf("stderr = %q, want exact 90d755da notice %q", strings.TrimSpace(errOut), want)
				}
			})
		}
	})
}

func TestApprovedHookBlockedTextsAndFallback(t *testing.T) {
	fakeFile := "/home/alice/.gemini/config/plugins/a4sx-mesh/hooks.json"

	// EntryConfirmed == true -> exact UninstallTextAgyHookBlocked including ", and an entry in it still runs a4sx."
	errConfirmed := mapUninstallError(&agyplugin.HookUpdateBlockedError{File: fakeFile, EntryConfirmed: true}, "")
	var refConfirmed *cli.Refusal
	if !errors.As(errConfirmed, &refConfirmed) {
		t.Fatalf("expected *cli.Refusal, got %v", errConfirmed)
	}
	wantConfirmed := cli.Prog + ": uninstall stopped before removing a4sx because " + fakeFile +
		" couldn't be changed, and an entry in it still runs a4sx. " +
		"If a4sx were removed now, Antigravity could refuse every tool call. " +
		"Open " + fakeFile + ` and delete the "a4sx-mesh-guard" entry. ` +
		"If you added a hook of your own inside it, keep that one and delete only the part that runs a4sx. " +
		"Then run " + cli.Prog + " uninstall again."
	if refConfirmed.Message != wantConfirmed {
		t.Fatalf("EntryConfirmed=true message mismatch:\ngot:  %q\nwant: %q", refConfirmed.Message, wantConfirmed)
	}

	// EntryConfirmed == false -> dedicated approved UninstallTextAgyHookBlockedUnconfirmed.
	errUnconfirmed := mapUninstallError(&agyplugin.HookUpdateBlockedError{File: fakeFile, EntryConfirmed: false}, "")
	var refUnconfirmed *cli.Refusal
	if !errors.As(errUnconfirmed, &refUnconfirmed) {
		t.Fatalf("expected *cli.Refusal, got %v", errUnconfirmed)
	}
	wantUnconfirmed := cli.Prog + ": uninstall stopped before removing a4sx because " + fakeFile +
		" couldn't be changed. " +
		"If a4sx were removed now, Antigravity could refuse every tool call. " +
		"Open " + fakeFile + ` and delete the "a4sx-mesh-guard" entry. ` +
		"If you added a hook of your own inside it, keep that one and delete only the part that runs a4sx. " +
		"Then run " + cli.Prog + " uninstall again."
	if refUnconfirmed.Message != wantUnconfirmed {
		t.Fatalf("EntryConfirmed=false message mismatch:\ngot:  %q\nwant: %q", refUnconfirmed.Message, wantUnconfirmed)
	}
	if cli.Format(cli.UninstallTextAgyHookBlockedUnconfirmed, "prog", cli.Prog, "file", fakeFile) != wantUnconfirmed {
		t.Fatalf("UninstallTextAgyHookBlockedUnconfirmed mismatch:\ngot:  %q\nwant: %q", cli.UninstallTextAgyHookBlockedUnconfirmed, wantUnconfirmed)
	}
	if strings.Contains(refUnconfirmed.Message, "still runs a4sx") {
		t.Fatalf("EntryConfirmed=false must omit still-runs clause: %q", refUnconfirmed.Message)
	}

	// Syntax-invalid JSON maps to the exact UninstallTextAgyHookInvalidJSON.
	errInvalidJSON := mapUninstallError(&agyplugin.HookUpdateBlockedError{File: fakeFile, EntryConfirmed: false, Cause: agyplugin.ErrInvalidJSON}, "")
	var refInvalid *cli.Refusal
	if !errors.As(errInvalidJSON, &refInvalid) {
		t.Fatalf("expected *cli.Refusal, got %v", errInvalidJSON)
	}
	wantInvalid := cli.Prog + ": uninstall stopped before removing a4sx because " + fakeFile +
		" isn't valid JSON, so a4sx can't check or update it. " +
		"Repair " + fakeFile + " or move it away, then run " + cli.Prog + " uninstall again."
	if refInvalid.Message != wantInvalid {
		t.Fatalf("ErrInvalidJSON message mismatch:\ngot:  %q\nwant: %q", refInvalid.Message, wantInvalid)
	}
	if strings.Contains(refUnconfirmed.Message, "isn't valid JSON") {
		t.Fatalf("non-invalid-JSON HookUpdateBlockedError must not claim 'isn't valid JSON': %q", refUnconfirmed.Message)
	}

	// Verify the exact user-hook sentences in JunctionBlocked and LinkUncheckable.
	if !strings.Contains(cli.UninstallTextAgyHookJunctionBlocked, "If you added a hook of your own inside it, keep that one and delete only the part that runs a4sx.") {
		t.Fatalf("UninstallTextAgyHookJunctionBlocked missing 83cb3287 sentence: %q", cli.UninstallTextAgyHookJunctionBlocked)
	}
	if !strings.Contains(cli.UninstallTextAgyHookLinkUncheckable, "If you added a hook of your own inside it, copy that one too, but not the part that runs a4sx.") {
		t.Fatalf("UninstallTextAgyHookLinkUncheckable missing 83cb3287 sentence: %q", cli.UninstallTextAgyHookLinkUncheckable)
	}

	// Verify restore-failed fallback when File is empty uses "Antigravity's hooks.json".
	isolateW5Env(t)
	origRun := uninstallRunFunc
	origOS := targetOSFunc
	targetOSFunc = func() string { return "linux" }
	uninstallRunFunc = func(_ install.UninstallOptions) (*install.UninstallResult, error) {
		return nil, &install.AgyHookRestoreFailedError{Cause: errors.New("boom")}
	}
	t.Cleanup(func() {
		uninstallRunFunc = origRun
		targetOSFunc = origOS
	})
	rc, _, errOut := runCapture([]string{"uninstall", "--dir", t.TempDir(), "--skip-stop-proxies"})
	if rc == 0 {
		t.Fatalf("expected non-zero exit")
	}
	wantFallback := cli.ApplyNativeCmd("a4sx is still installed, but its entry in Antigravity's hooks.json is gone. To put it back, run a4sx plugin install antigravity.", cli.NativeCmd())
	if !strings.Contains(errOut, wantFallback) {
		t.Fatalf("restore-failed fallback mismatch:\ngot:  %q\nwant: %q", errOut, wantFallback)
	}
}

func TestCLIUninstallNonObjectHooksNoHooksProceedsAndNonEmptyArrayBlocks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"null", []byte("null")},
		{"bool_true", []byte("true")},
		{"bool_false", []byte("false")},
		{"number", []byte("1")},
		{"string", []byte(`"x"`)},
		{"empty_array", []byte("[]")},
	} {
		t.Run("proceeds_"+tc.name, func(t *testing.T) {
			instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			rc, out, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
			if rc != 0 {
				t.Fatalf("uninstall(%s) failed: rc=%d out=%q err=%q", tc.name, rc, out, errOut)
			}
			if _, err := os.Stat(exePath); !os.IsNotExist(err) {
				t.Fatalf("expected binary removed for %s, err=%v", tc.name, err)
			}
			got, err := os.ReadFile(hooksPath)
			if err != nil || !bytes.Equal(got, tc.content) {
				t.Fatalf("hooks.json altered for %s: err=%v got=%q want=%q", tc.name, err, got, tc.content)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"non_empty_array_scalar", []byte("[1]")},
		{"non_empty_array_object", []byte(`[{"a":1}]`)},
	} {
		t.Run("blocks_"+tc.name, func(t *testing.T) {
			instDir, exePath, _, hooksPath := setupCLIInstallWithAgyPlugin(t)
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			wantMsg := cli.Format(cli.UninstallTextAgyHookBlockedUnconfirmed, "prog", cli.Prog, "file", hooksPath)
			rc, _, errOut := runCapture([]string{"uninstall", "--dir", instDir, "--skip-stop-proxies"})
			if rc == 0 {
				t.Fatalf("expected non-zero exit for %s", tc.name)
			}
			if strings.TrimSpace(errOut) != wantMsg {
				t.Fatalf("stderr(%s) = %q, want %q", tc.name, strings.TrimSpace(errOut), wantMsg)
			}
			if _, err := os.Stat(exePath); err != nil {
				t.Fatalf("binary removed despite blocked %s: %v", tc.name, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("hooks.json altered for %s", tc.name)
			}
		})
	}
}
