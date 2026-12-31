package agyplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func extractGuardSessionStartCmd(t *testing.T, hooksPath string) string {
	t.Helper()
	raw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("read %s: %v", hooksPath, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", hooksPath, err)
	}
	group, _ := doc[agyHookGroupKey].(map[string]any)
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("unexpected PreToolUse in %s", hooksPath)
	}
	ss, _ := group["SessionStart"].([]any)
	if len(ss) == 0 {
		t.Fatalf("missing SessionStart in %s", hooksPath)
	}
	item, _ := ss[0].(map[string]any)
	if _, hasWrapper := item["hooks"]; hasWrapper {
		t.Fatalf("expected flat SessionStart (no hooks wrapper) in %s", hooksPath)
	}
	cmd, _ := item["command"].(string)
	return cmd
}

func makeOurGuardJSON(exe string) string {
	norm := strings.ReplaceAll(exe, "\\", "/")
	return "{\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + norm + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + norm + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
		"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + norm + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
		"  }"
}

func TestInstallPrefersCurrentSymlinkPath(t *testing.T) {
	tmp := t.TempDir()
	appDir := filepath.Join(tmp, "app")
	verDir := filepath.Join(appDir, "1.0.2-aaaa1111")
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, verDir)
	curLink := filepath.Join(appDir, "current")
	createDirLinkOrJunction(t, curLink, verDir)

	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}

	wantCurExe := filepath.Join(curLink, filepath.Base(exe))
	if runtime.GOOS == "windows" {
		wantCurExe = strings.ReplaceAll(wantCurExe, "\\", "/")
	}

	cmd := extractGuardSessionStartCmd(t, filepath.Join(res.PluginDir, "hooks.json"))
	if !strings.Contains(cmd, `"`+wantCurExe+`"`) {
		t.Fatalf("hooks.json command = %q, want stable current path %q", cmd, wantCurExe)
	}
	if strings.Contains(cmd, "1.0.2-aaaa1111") {
		t.Fatalf("hooks.json command leaked ephemeral version dir: %q", cmd)
	}

	mcpRaw, err := os.ReadFile(filepath.Join(res.PluginDir, "mcp_config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mcpRaw), wantCurExe) {
		t.Fatalf("mcp_config.json did not use current path %q:\n%s", wantCurExe, mcpRaw)
	}

	// Negative case: if current points to a DIFFERENT build dir, installing from old build dir must NOT rewrite to current.
	otherVerDir := filepath.Join(appDir, "1.0.3-bbbb2222")
	if err := os.MkdirAll(otherVerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	otherExe := makeFakeExe(t, otherVerDir)
	home2 := filepath.Join(tmp, "home2")
	if err := os.MkdirAll(home2, 0o700); err != nil {
		t.Fatal(err)
	}
	res2, err := InstallAntigravity(InstallOpts{HomeDir: home2, ExePath: otherExe})
	if err != nil {
		t.Fatalf("InstallAntigravity otherVer: %v", err)
	}
	cmd2 := extractGuardSessionStartCmd(t, filepath.Join(res2.PluginDir, "hooks.json"))
	if strings.Contains(cmd2, "/current/") {
		t.Fatalf("expected non-current build dir not to rewrite to current: %q", cmd2)
	}
}

func TestSimulatedTwoUpdatesKeepCurrentHookValidAndExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable current symlink swap test; Windows junction covered in TestInstallPrefersCurrentSymlinkPath")
	}
	tmp := t.TempDir()
	appDir := filepath.Join(tmp, "app")
	makeScript := func(ver string) string {
		d := filepath.Join(appDir, ver)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(d, "a4sx")
		body := "#!/bin/sh\necho " + ver + "\n"
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exe102 := makeScript("1.0.2-aaaa1111")
	_ = makeScript("1.0.3-bbbb2222")
	_ = makeScript("1.0.4-cccc3333")

	curLink := filepath.Join(appDir, "current")
	if err := os.Symlink("1.0.2-aaaa1111", curLink); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe102})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}

	swapCurrent := func(target string) {
		t.Helper()
		tmpLink := filepath.Join(appDir, ".current.tmp")
		_ = os.Remove(tmpLink)
		if err := os.Symlink(target, tmpLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmpLink, curLink); err != nil {
			t.Fatal(err)
		}
	}

	swapCurrent("1.0.3-bbbb2222")
	swapCurrent("1.0.4-cccc3333")
	if err := os.RemoveAll(filepath.Join(appDir, "1.0.2-aaaa1111")); err != nil {
		t.Fatal(err)
	}

	cmdStr := extractGuardSessionStartCmd(t, filepath.Join(res.PluginDir, "hooks.json"))
	hookExe, _, ok := splitExactAgyHookCommand(cmdStr, "session-start")
	if !ok {
		t.Fatalf("failed to parse hook command %q", cmdStr)
	}
	wantCurExe := filepath.Join(curLink, "a4sx")
	if hookExe != wantCurExe {
		t.Fatalf("hookExe = %q, want %q", hookExe, wantCurExe)
	}
	out, err := exec.Command(hookExe).Output()
	if err != nil {
		t.Fatalf("executing hook binary %q after two updates failed: %v", hookExe, err)
	}
	if strings.TrimSpace(string(out)) != "1.0.4-cccc3333" {
		t.Fatalf("hook binary output = %q, want 1.0.4-cccc3333", strings.TrimSpace(string(out)))
	}
}

func TestRemoveGuardHookSurgicalPreservesForeignHooksByteForByte(t *testing.T) {
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)
	pluginDir := filepath.Join(tmp, "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignCustom := "{\n    \"PreToolUse\": [  { \"matcher\": \"*\", \"hooks\": [{\"type\":\"command\",\"command\":\"echo keep-custom\",\"timeout\":42.0}] }  ]\n  }"
	foreignOther := "{   \"weird\" : [ 1,  2, 3.0 ], \"z\": true, \"a\": false }"
	rawHooks := "{\n" +
		"  \"a4sx-mesh-guard-2\": " + foreignCustom + ",\n" +
		"  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n" +
		"  \"a4sx-mesh-guard-custom\": " + foreignCustom + ",\n" +
		"  \"other-guard\": " + foreignOther + "\n" +
		"}\n"
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(rawHooks), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: pluginDir})
	if err != nil {
		t.Fatalf("RemoveGuardHook: %v", err)
	}
	if !res.Removed || res.RemainingEntries != 3 || res.ForeignGuardKept {
		t.Fatalf("unexpected result: %+v", res)
	}

	gotBytes, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	if strings.Contains(got, `"a4sx-mesh-guard":`) {
		t.Fatalf("a4sx-mesh-guard was not removed:\n%s", got)
	}
	if !strings.Contains(got, `"a4sx-mesh-guard-2": `+foreignCustom) {
		t.Fatalf("a4sx-mesh-guard-2 was not preserved byte-for-byte:\n%s", got)
	}
	if !strings.Contains(got, `"a4sx-mesh-guard-custom": `+foreignCustom) {
		t.Fatalf("a4sx-mesh-guard-custom was not preserved byte-for-byte:\n%s", got)
	}
	if !strings.Contains(got, `"other-guard": `+foreignOther) {
		t.Fatalf("other-guard was not preserved byte-for-byte:\n%s", got)
	}
}

func TestRemoveGuardHookForeignNamedEntryIsKeptAndReported(t *testing.T) {
	tmp := t.TempDir()
	pluginDir := filepath.Join(tmp, "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")

	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"env_wrapped", `env A=1 "/usr/local/bin/a4sx" agy-plugin hook pre-tool-guard`},
		{"wrapper_script", `"/usr/local/bin/my-wrapper.sh" agy-plugin hook pre-tool-guard`},
		{"extra_args", `"/usr/local/bin/a4sx" agy-plugin hook pre-tool-guard --verbose`},
		{"custom_echo", `echo custom-guard`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": " + mustJSONString(t, tc.cmd) + "}]}]}\n}\n"
			if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: pluginDir})
			if err != nil {
				t.Fatalf("RemoveGuardHook: %v", err)
			}
			if res.Removed || !res.ForeignGuardKept {
				t.Fatalf("expected Removed=false ForeignGuardKept=true, got %+v", res)
			}
			got, _ := os.ReadFile(hooksPath)
			if string(got) != raw {
				t.Fatalf("foreign a4sx-mesh-guard entry was modified!\ngot:  %q\nwant: %q", string(got), raw)
			}
		})
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := marshalJSONString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRemoveGuardHookLarge1_5MiBAndOver32MiBRecovery(t *testing.T) {
	// 1.5 MiB hooks.json (between 1 MiB and 32 MiB): read, remove our guard, and recover cleanly!
	t.Run("1_5_mib_handled_cleanly", func(t *testing.T) {
		tmp := t.TempDir()
		exe := makeFakeExe(t, tmp)
		dir := filepath.Join(tmp, "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		pad := strings.Repeat("p", 1500*1024)
		bigValid := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n  \"other-big\": \"" + pad + "\"\n}\n"
		if err := os.WriteFile(hooksPath, []byte(bigValid), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		if err != nil || !res.Removed || res.RemainingEntries != 1 {
			t.Fatalf("1.5 MiB hooks.json should be handled cleanly; got res=%+v err=%v", res, err)
		}
		// Second run after removal succeeds as no-op!
		res2, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		if err != nil || res2.Removed {
			t.Fatalf("second run on 1.5 MiB hooks.json without guard should succeed cleanly; got res=%+v err=%v", res2, err)
		}
	})

	// > 32 MiB hooks.json: blocked with HookUpdateBlockedError, recovers after manual removal!
	t.Run("over_32_mib_blocked_then_recovers", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		big := append([]byte(`{"a4sx-mesh-guard":{},"pad":"`), bytes.Repeat([]byte("a"), MaxHooksLifecycleFileSize+64)...)
		big = append(big, []byte(`"}`)...)
		if err := os.WriteFile(hooksPath, big, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || blocked.File != hooksPath {
			t.Fatalf("expected HookUpdateBlockedError(%s), got %v", hooksPath, err)
		}
		if err := os.WriteFile(hooksPath, []byte(`{"other-guard":{}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		if err != nil || res.Removed {
			t.Fatalf("recovery failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("invalid_json", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		if err := os.WriteFile(hooksPath, []byte(`{"a4sx-mesh-guard": broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || blocked.File != hooksPath {
			t.Fatalf("expected HookUpdateBlockedError(%s), got %v", hooksPath, err)
		}
		if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		if err != nil || res.Removed {
			t.Fatalf("recovery failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("read_only", func(t *testing.T) {
		tmp := t.TempDir()
		exe := makeFakeExe(t, tmp)
		dir := filepath.Join(tmp, "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		orig := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n  \"other-guard\": {\"x\": 1}\n}\n"
		if err := os.WriteFile(hooksPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(hooksPath, 0o400); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(hooksPath, 0o600) }()

		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || blocked.File != hooksPath {
			t.Fatalf("expected HookUpdateBlockedError(%s), got %v", hooksPath, err)
		}
		got, _ := os.ReadFile(hooksPath)
		if string(got) != orig {
			t.Fatalf("read-only hooks.json was modified!")
		}
		// Manual removal of a4sx-mesh-guard -> second call succeeds even if left read-only!
		if err := os.Chmod(hooksPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hooksPath, []byte(`{"other-guard":{"x":1}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(hooksPath, 0o400); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		if err != nil || res.Removed {
			t.Fatalf("recovery after manual removal failed: res=%+v err=%v", res, err)
		}
	})
}

func TestRefreshStrictRulesDuplicateEntriesMCPAndConcurrentEdit(t *testing.T) {
	tmp := t.TempDir()
	dlDir := filepath.Join(tmp, "downloads")
	otherLivingDir := filepath.Join(tmp, "other-living")
	instDir := filepath.Join(tmp, "installed")
	for _, d := range []string{dlDir, otherLivingDir, instDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dlExe := makeFakeExe(t, dlDir)
	otherExe := makeFakeExe(t, otherLivingDir)
	instExe := makeFakeExe(t, instDir)
	missingExe := filepath.Join(tmp, "gone-dir", filepath.Base(instExe))

	// 1. Another living a4sx binary MUST NOT be overwritten when installing from dlExe!
	t.Run("does_not_hijack_other_living_a4sx_or_wrappers", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: otherExe})
		if err != nil {
			t.Fatal(err)
		}
		refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
			HomeDir:      home,
			ExePath:      instExe,
			ReplacedExes: []string{dlExe},
		})
		if err != nil {
			t.Fatalf("RefreshGuardHookExePath: %v", err)
		}
		if refRes.Updated || refRes.MCPUpdated || !refRes.Skipped {
			t.Fatalf("should NOT hijack living otherExe; got %+v", refRes)
		}
		wantOther := resolveExePath(otherExe)
		if cmd := extractGuardSessionStartCmd(t, filepath.Join(res.PluginDir, "hooks.json")); !strings.Contains(cmd, wantOther) {
			t.Fatalf("living otherExe hook was altered: %q", cmd)
		}
		mcpRaw, _ := os.ReadFile(filepath.Join(res.PluginDir, "mcp_config.json"))
		if !strings.Contains(string(mcpRaw), wantOther) {
			t.Fatalf("living otherExe mcp_config.json was altered:\n%s", mcpRaw)
		}

		// Wrapper script / env A=1 MUST NOT be overwritten even if path is missing!
		hooksPath := filepath.Join(res.PluginDir, "hooks.json")
		wrapped := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"env A=1 \\\"" + strings.ReplaceAll(missingExe, "\\", "/") + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n}\n"
		if err := os.WriteFile(hooksPath, []byte(wrapped), 0o600); err != nil {
			t.Fatal(err)
		}
		refRes2, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: instExe})
		if err != nil {
			t.Fatalf("RefreshGuardHookExePath wrapper: %v", err)
		}
		if refRes2.Updated {
			t.Fatalf("env-wrapped hook must NOT be overwritten!")
		}
		gotW, _ := os.ReadFile(hooksPath)
		if string(gotW) != wrapped {
			t.Fatalf("env-wrapped hooks.json was modified!")
		}
	})

	// 2. Download source AND missing binary refresh BOTH hooks.json (including duplicate a4sx-mesh-guard entries!) AND mcp_config.json!
	t.Run("refreshes_duplicate_guard_entries_and_mcp_config", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: dlExe})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(res.PluginDir, "hooks.json")
		foreignRaw := `{   "PreToolUse" : [ {"matcher":"*","hooks":[{"type":"command","command":"echo untouched"}]} ] }`
		dupHooks := "{\n" +
			"  \"a4sx-mesh-guard\": " + makeOurGuardJSON(dlExe) + ",\n" +
			"  \"other-guard\": " + foreignRaw + ",\n" +
			"  \"a4sx-mesh-guard\": " + makeOurGuardJSON(missingExe) + "\n" +
			"}\n"
		if err := os.WriteFile(hooksPath, []byte(dupHooks), 0o600); err != nil {
			t.Fatal(err)
		}
		// Add an unrelated MCP server to mcp_config.json to verify byte-for-byte preservation.
		mcpPath := filepath.Join(res.PluginDir, "mcp_config.json")
		otherSrvRaw := `{  "command" : "/bin/other",  "args" : [ "--flag" ] }`
		customMCP := "{\n  \"extraKey\": 123,\n  \"mcpServers\": {\n    \"a4sx-mesh\": {\n      \"command\": " + mustJSONString(t, resolveExePath(dlExe)) + ",\n      \"args\": [\"agy-plugin\", \"mcp\"],\n      \"env\": {}\n    },\n    \"other-srv\": " + otherSrvRaw + "\n  }\n}\n"
		if err := os.WriteFile(mcpPath, []byte(customMCP), 0o600); err != nil {
			t.Fatal(err)
		}

		refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
			HomeDir:      home,
			ExePath:      instExe,
			ReplacedExes: []string{dlExe},
		})
		if err != nil {
			t.Fatalf("RefreshGuardHookExePath: %v", err)
		}
		if !refRes.Updated || !refRes.MCPUpdated {
			t.Fatalf("expected BOTH hooks.json and mcp_config.json updated; got %+v", refRes)
		}
		wantInst := resolveExePath(instExe)
		gotHooks, _ := os.ReadFile(hooksPath)
		if strings.Contains(string(gotHooks), "downloads") || strings.Contains(string(gotHooks), "gone-dir") {
			t.Fatalf("not all matching a4sx-mesh-guard entries were updated:\n%s", gotHooks)
		}
		if strings.Contains(string(gotHooks), "pre-tool-guard") {
			t.Fatalf("expected PreToolUse stripped from duplicate entries:\n%s", gotHooks)
		}
		if strings.Count(string(gotHooks), wantInst) < 4 {
			t.Fatalf("expected all 4 SessionStart/SessionEnd commands across both duplicate entries to point to %q:\n%s", wantInst, gotHooks)
		}
		if !strings.Contains(string(gotHooks), `"other-guard": `+foreignRaw) {
			t.Fatalf("other-guard not preserved byte-for-byte:\n%s", gotHooks)
		}

		gotMCP, _ := os.ReadFile(mcpPath)
		if !strings.Contains(string(gotMCP), wantInst) || strings.Contains(string(gotMCP), "downloads") {
			t.Fatalf("mcp_config.json was not refreshed to %q:\n%s", wantInst, gotMCP)
		}
		if !strings.Contains(string(gotMCP), `"other-srv": `+otherSrvRaw) {
			t.Fatalf("other-srv in mcp_config.json not preserved byte-for-byte:\n%s", gotMCP)
		}
	})

	// 3. Compare-before-replace aborts cleanly without clobbering concurrent edits!
	t.Run("concurrent_modification_detected_before_replace", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: dlExe})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(res.PluginDir, "hooks.json")
		concurrentPayload := `{"concurrent-edit": true}` + "\n"

		origHook := beforeReplaceHook
		beforeReplaceHook = func(p string) {
			if sameExeFileOrPath(p, hooksPath) {
				_ = os.WriteFile(p, []byte(concurrentPayload), 0o600)
			}
		}
		t.Cleanup(func() { beforeReplaceHook = origHook })

		_, err = RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home})
		if !errors.Is(err, ErrConcurrentModification) {
			t.Fatalf("expected ErrConcurrentModification, got %v", err)
		}
		got, _ := os.ReadFile(hooksPath)
		if string(got) != concurrentPayload {
			t.Fatalf("concurrent edit was clobbered! got=%q want=%q", string(got), concurrentPayload)
		}
	})
}

func TestRemoveGuardHookMultiCopyIsolation(t *testing.T) {
	tmp := t.TempDir()
	copyA := filepath.Join(tmp, "copy-a")
	copyB := filepath.Join(tmp, "copy-b")
	if err := os.MkdirAll(copyA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(copyB, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = makeFakeExe(t, copyA)
	exeB := makeFakeExe(t, copyB)

	home := filepath.Join(tmp, "home")
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exeB})
	if err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(res.PluginDir, "hooks.json")
	origHooks, _ := os.ReadFile(hooksPath)

	// Uninstalling Copy A must leave Copy B's guard hook untouched!
	rmA, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: copyA})
	if err != nil {
		t.Fatalf("RemoveGuardHook(copyA): %v", err)
	}
	if rmA.Removed || !rmA.OtherInstallKept {
		t.Fatalf("expected Removed=false OtherInstallKept=true for copyA, got %+v", rmA)
	}
	gotAfterA, _ := os.ReadFile(hooksPath)
	if !bytes.Equal(gotAfterA, origHooks) {
		t.Fatalf("uninstalling copyA modified copyB's hooks.json!")
	}

	// Uninstalling Copy B removes Copy B's guard hook cleanly!
	rmB, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: copyB})
	if err != nil {
		t.Fatalf("RemoveGuardHook(copyB): %v", err)
	}
	if !rmB.Removed || rmB.OtherInstallKept {
		t.Fatalf("expected Removed=true for copyB, got %+v", rmB)
	}
}

func TestQuietStartupCleanupAndRefreshStripsLegacyPreToolUseAndLinkNotices(t *testing.T) {
	// 1. Quiet startup cleanup strips legacy PreToolUse, preserves SessionStart/SessionEnd & foreign hooks byte-for-byte,
	//    syncs a4sx-install.json SHA-256, and second run is a no-op!
	t.Run("quiet_startup_cleanup_and_idempotent", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		exe := makeFakeExe(t, tmp)
		res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(res.PluginDir, "hooks.json")
		foreignRaw := `{  "PreToolUse": [ {"matcher":"*","hooks":[{"type":"command","command":"echo custom-keep"}]} ] }`
		normExe := resolveExePath(exe)
		legacy := "{\n" +
			"  \"a4sx-mesh-guard\": {\n" +
			"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n" +
			"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
			"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
			"  },\n" +
			"  \"other-person-hook\": " + foreignRaw + "\n" +
			"}\n"
		if err := os.WriteFile(hooksPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}

		CleanupLegacyPreToolGuardQuiet(home)

		got1, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got1), "pre-tool-guard") {
			t.Fatalf("legacy PreToolUse not stripped:\n%s", got1)
		}
		if !strings.Contains(string(got1), "session-start") || !strings.Contains(string(got1), "session-end") {
			t.Fatalf("SessionStart/SessionEnd must be kept:\n%s", got1)
		}
		if !strings.Contains(string(got1), `"other-person-hook": `+foreignRaw) {
			t.Fatalf("foreign hook was not preserved byte-for-byte:\n%s", got1)
		}

		// Second run is a clean no-op (exact same bytes).
		CleanupLegacyPreToolGuardQuiet(home)
		got2, _ := os.ReadFile(hooksPath)
		if !bytes.Equal(got1, got2) {
			t.Fatalf("second quiet startup cleanup altered hooks.json")
		}
	})

	// 2. Missing hooks.json -> quiet cleanup and refresh create NOTHING.
	t.Run("no_hooks_json_creates_nothing", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "empty-home")
		CleanupLegacyPreToolGuardQuiet(home)
		if _, err := os.Stat(filepath.Join(home, ".gemini")); !os.IsNotExist(err) {
			t.Fatalf("CleanupLegacyPreToolGuardQuiet created .gemini: err=%v", err)
		}
	})

	// 3. Behind a link: quiet cleanup NEVER writes; RefreshGuardHookExePath sets LegacyGuardBehindLink=true and NEVER writes!
	t.Run("behind_link_never_written_and_refresh_reports_notice", func(t *testing.T) {
		tmp := t.TempDir()
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, tmp)
		normExe := resolveExePath(exe)
		legacy := "{\n  \"a4sx-mesh-guard\": {\n    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n  }\n}\n"
		targetHooks := filepath.Join(outside, "hooks.json")
		if err := os.WriteFile(targetHooks, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		pluginsDir := filepath.Join(home, ".gemini", "config", "plugins")
		if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)

		CleanupLegacyPreToolGuardQuiet(home)
		if got, _ := os.ReadFile(targetHooks); string(got) != legacy {
			t.Fatalf("quiet startup cleanup wrote behind link!")
		}

		refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
		if err != nil {
			t.Fatalf("RefreshGuardHookExePath behind link returned error: %v", err)
		}
		if os.Geteuid() == 0 {
			// As root, linked plugin directories are refused outright without reading behind the link.
			if !refRes.Skipped || refRes.Updated || refRes.LegacyGuardBehindLink {
				t.Fatalf("as root expected Skipped=true without following link, got %+v", refRes)
			}
		} else if !refRes.LegacyGuardBehindLink || refRes.LegacyGuardReadOnly || refRes.Updated {
			t.Fatalf("expected LegacyGuardBehindLink=true, got %+v", refRes)
		}
		if got, _ := os.ReadFile(targetHooks); string(got) != legacy {
			t.Fatalf("RefreshGuardHookExePath wrote behind link!")
		}
	})

	// 4. Read-only hooks.json with old PreToolUse: quiet cleanup stays silent; Refresh sets LegacyGuardReadOnly=true!
	t.Run("readonly_with_legacy_guard_sets_readonly_notice", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
		if err := os.MkdirAll(pluginDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, tmp)
		normExe := resolveExePath(exe)
		legacy := "{\n  \"a4sx-mesh-guard\": {\n    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}]\n  }\n}\n"
		hooksPath := filepath.Join(pluginDir, "hooks.json")
		if err := os.WriteFile(hooksPath, []byte(legacy), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(hooksPath, 0o600) })

		CleanupLegacyPreToolGuardQuiet(home)
		refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
		if err != nil {
			t.Fatalf("RefreshGuardHookExePath on read-only file returned error: %v", err)
		}
		if !refRes.LegacyGuardReadOnly || refRes.LegacyGuardBehindLink {
			t.Fatalf("expected LegacyGuardReadOnly=true, got %+v", refRes)
		}
	})

	// 5. Broken hooks.json -> NO notice and no error on Refresh; quiet cleanup stays quiet!
	t.Run("broken_hooks_json_no_notice", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
		if err := os.MkdirAll(pluginDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, tmp)
		if err := os.WriteFile(filepath.Join(pluginDir, "hooks.json"), []byte(`{"a4sx-mesh-guard": broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		CleanupLegacyPreToolGuardQuiet(home)
		refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
		if err != nil || refRes.LegacyGuardBehindLink || refRes.LegacyGuardReadOnly || refRes.Updated {
			t.Fatalf("broken hooks.json must produce no notice and no error, got res=%+v err=%v", refRes, err)
		}
	})
}

func TestRemoveGuardHookFullScanBlocksModifiedGuardAndOtherNamedEntry(t *testing.T) {
	tmp := t.TempDir()
	instDir := filepath.Join(tmp, "installed")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, instDir)
	normExe := strings.ReplaceAll(exe, "\\", "/")

	// Case 1: Modified a4sx-mesh-guard (e.g. --verbose added) still runs our a4sx -> HookUpdateBlockedError(EntryConfirmed=true)
	t.Run("modified_a4sx_mesh_guard_blocks", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		raw := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard --verbose\"}]}]}\n}\n"
		if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir, UninstallDir: instDir})
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || !blocked.EntryConfirmed {
			t.Fatalf("expected HookUpdateBlockedError(EntryConfirmed=true), got %v", err)
		}
		got, _ := os.ReadFile(hooksPath)
		if string(got) != raw {
			t.Fatalf("hooks.json should not be mutated when blocked")
		}
	})

	// Case 2: Another entry name with control + BiDi runes + >64 runes still runs our a4sx -> HookEntryStillRunsError with sanitized name!
	t.Run("other_entry_name_sanitized_and_blocks", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		evilName := "my-\x1b[31m\u202e\u2066custom-" + strings.Repeat("x", 80)
		raw := "{\n" +
			"  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n" +
			"  " + mustJSONString(t, evilName) + ": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n" +
			"}\n"
		if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir, UninstallDir: instDir})
		var stillRuns *HookEntryStillRunsError
		if !errors.As(err, &stillRuns) {
			t.Fatalf("expected *HookEntryStillRunsError, got %v", err)
		}
		if len([]rune(stillRuns.EntryName)) != maxSanitizedEntryNameLen {
			t.Fatalf("expected EntryName capped at %d runes, got %d (%q)", maxSanitizedEntryNameLen, len([]rune(stillRuns.EntryName)), stillRuns.EntryName)
		}
		if strings.ContainsAny(stillRuns.EntryName, "\x1b\u202e\u2066") {
			t.Fatalf("EntryName still contains control/BiDi runes: %q", stillRuns.EntryName)
		}
		// Must stop BEFORE modifying hooks.json (our a4sx-mesh-guard still untouched!).
		got, _ := os.ReadFile(hooksPath)
		if string(got) != raw {
			t.Fatalf("hooks.json was modified before stopping on other entry still running a4sx!")
		}
	})

	// Case 3: Foreign entry NOT running our a4sx -> untouched, does NOT block!
	t.Run("foreign_entry_not_running_a4sx_allowed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		raw := "{\n" +
			"  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n" +
			"  \"other-tool\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo harmless\"}]}]}\n" +
			"}\n"
		if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir, UninstallDir: instDir})
		if err != nil || !res.Removed || res.RemainingEntries != 1 {
			t.Fatalf("expected clean removal leaving harmless foreign entry; got res=%+v err=%v", res, err)
		}
	})
}

func TestAmpersandInQuotedHomePathRDMax(t *testing.T) {
	tmp := t.TempDir()
	rdHome := filepath.Join(tmp, "R&D Max", "home")
	rdDownloads := filepath.Join(tmp, "R&D Max", "downloads")
	rdInstall := filepath.Join(tmp, "R&D Max", "installed")
	for _, d := range []string{rdHome, rdDownloads, rdInstall} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dlExe := makeFakeExe(t, rdDownloads)
	instExe := makeFakeExe(t, rdInstall)

	res, err := InstallAntigravity(InstallOpts{HomeDir: rdHome, ExePath: dlExe})
	if err != nil {
		t.Fatalf("InstallAntigravity in R&D Max: %v", err)
	}
	refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir:      rdHome,
		ExePath:      instExe,
		ReplacedExes: []string{dlExe},
	})
	if err != nil || !refRes.Updated || !refRes.MCPUpdated {
		t.Fatalf("RefreshGuardHookExePath in R&D Max: res=%+v err=%v", refRes, err)
	}
	rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: rdHome, UninstallDir: rdInstall})
	if err != nil || !rmRes.Removed || rmRes.ForeignGuardKept {
		t.Fatalf("RemoveGuardHook in R&D Max: res=%+v err=%v", rmRes, err)
	}
	// Verify a4sx-install.json was also refreshed so plugin cleanup removes the plugin cleanly!
	cleaned, err := CleanupPluginAfterGuardRemoval(UninstallOpts{HomeDir: rdHome}, rmRes.EmptyMatchedRecord, rdInstall, nil)
	if err != nil || !cleaned {
		t.Fatalf("CleanupPluginAfterGuardRemoval in R&D Max: cleaned=%v err=%v", cleaned, err)
	}
	if _, err := os.Stat(res.PluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected R&D Max plugin dir removed, err=%v", err)
	}

	// Negative checks: unquoted & or & in args MUST still be rejected!
	if _, _, ok := splitExactAgyHookCommand("C:/R&D/a4sx.exe agy-plugin hook pre-tool-guard", "pre-tool-guard"); ok {
		t.Fatalf("unquoted & in exe path must be rejected")
	}
	if _, _, ok := splitExactAgyHookCommand(`"C:/R&D Max/a4sx.exe" agy-plugin hook pre-tool-guard & calc`, "pre-tool-guard"); ok {
		t.Fatalf("& in args outside quotes must be rejected")
	}
}

func TestRollbackReChecksHooksJSONIfGuardRestoredConcurrently(t *testing.T) {
	tmp := t.TempDir()
	instDir := filepath.Join(tmp, "installed")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, instDir)
	home := filepath.Join(tmp, "home")
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
	if err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(res.PluginDir, "hooks.json")

	rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	if err != nil || !rmRes.Removed || rmRes.Rollback == nil {
		t.Fatalf("RemoveGuardHook: res=%+v err=%v", rmRes, err)
	}

	// Someone concurrently re-installs / puts our guard back into hooks.json PLUS a new hook!
	concurrentWithGuard := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n  \"added-concurrently\": {}\n}\n"
	if err := os.WriteFile(hooksPath, []byte(concurrentWithGuard), 0o600); err != nil {
		t.Fatal(err)
	}

	// Restore() sees the file changed concurrently, re-checks hooks.json, sees our guard IS back on -> returns nil!
	if err := rmRes.Rollback.Restore(); err != nil {
		t.Fatalf("expected Restore() to return nil when our guard is already back in hooks.json, got %v", err)
	}
	got, _ := os.ReadFile(hooksPath)
	if string(got) != concurrentWithGuard {
		t.Fatalf("Restore() clobbered concurrent edit!")
	}
}

func TestStandalonePathBoundaryMatching(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cmd            string
		uninstallDir   string
		uninstallPaths []string
		want           bool
	}{
		{"exact_path", `"/opt/a4sx/a4sx" agy-plugin hook pre-tool-guard`, `/opt/a4sx`, nil, true},
		{"nested_other_prefix_not_ours", `"/opt/other/opt/a4sx/a4sx" arg`, `/opt/a4sx`, nil, false},
		{"second_occurrence_matches", `"/opt/other/opt/a4sx/a4sx" && "/opt/a4sx/a4sx" arg`, `/opt/a4sx`, nil, true},
		{"nightly_suffix_not_ours", `/usr/local/bin/a4sx-nightly hook`, ``, []string{`/usr/local/bin/a4sx`}, false},
		{"bak_suffix_not_ours", `/usr/local/bin/a4sx.bak hook`, ``, []string{`/usr/local/bin/a4sx`}, false},
		{"sh_c_plain_quotes", `sh -c '"/opt/a4sx/a4sx" agy-plugin hook pre-tool-guard'`, `/opt/a4sx`, nil, true},
		{"sh_c_escaped_double_quotes", `sh -c "\"/opt/a4sx/a4sx\" agy-plugin hook pre-tool-guard"`, `/opt/a4sx`, nil, true},
		{"sh_c_escaped_single_quotes", `sh -c "\'/opt/a4sx/a4sx\' agy-plugin hook pre-tool-guard"`, `/opt/a4sx`, nil, true},
		{"exe_plain_and_escaped", `cmd /c "\"/opt/a4sx/a4sx.exe\" agy-plugin hook pre-tool-guard"`, `/opt/a4sx`, nil, true},
		{"exe_continuation_not_ours", `"/usr/local/bin/a4sx.exe-old" arg`, ``, []string{`/usr/local/bin/a4sx.exe`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := commandInvokesUninstallTarget(tc.cmd, tc.uninstallDir, tc.uninstallPaths); got != tc.want {
				t.Fatalf("commandInvokesUninstallTarget(%q, %q, %v) = %v, want %v", tc.cmd, tc.uninstallDir, tc.uninstallPaths, got, tc.want)
			}
		})
	}
}

func TestRemoveGuardHookPreservesUserHookInsideA4sxMeshGuard(t *testing.T) {
	tmp := t.TempDir()
	instDir := filepath.Join(tmp, "installed")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, instDir)
	normExe := resolveExePath(exe)

	for _, withOtherTop := range []bool{false, true} {
		topLabel := "no_other_top"
		if withOtherTop {
			topLabel = "with_other_top"
		}

		// Shape (a): ONLY user's own hook (`echo mine`) inside a4sx-mesh-guard -> uninstall proceeds cleanly and leaves it untouched.
		t.Run("foreign_only_"+topLabel, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
			if err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(res.PluginDir, "hooks.json")
			raw := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo mine\"}]}]}\n}\n"
			if withOtherTop {
				raw = "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo mine\"}]}]},\n  \"other-top\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo other\"}]}]}\n}\n"
			}
			if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
			if err != nil {
				t.Fatalf("RemoveGuardHook(foreign-only): %v", err)
			}
			if rmRes.Removed || !rmRes.ForeignGuardKept {
				t.Fatalf("expected Removed=false ForeignGuardKept=true, got %+v", rmRes)
			}
			got, _ := os.ReadFile(hooksPath)
			if string(got) != raw {
				t.Fatalf("foreign-only hooks.json was modified!\ngot:  %q\nwant: %q", string(got), raw)
			}
		})

		// Shape (b): User's own hook (`echo mine`) standing BESIDE a4sx's own PreToolUse/SessionStart/SessionEnd ->
		// RemoveGuardHook strips ONLY a4sx's parts, keeps `echo mine` (and other-top), and CleanupPluginAfterGuardRemoval
		// removes dead plugin files while preserving hooks.json with `echo mine`!
		t.Run("foreign_beside_a4sx_"+topLabel, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
			if err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(res.PluginDir, "hooks.json")
			guard := "{\n" +
				"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [\n" +
				"      {\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10},\n" +
				"      {\"type\": \"command\", \"command\": \"echo mine\"}\n" +
				"    ]}],\n" +
				"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
				"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
				"  }"
			otherRaw := `{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo other"}]}]}`
			raw := "{\n  \"a4sx-mesh-guard\": " + guard + "\n}\n"
			if withOtherTop {
				raw = "{\n  \"a4sx-mesh-guard\": " + guard + ",\n  \"other-top\": " + otherRaw + "\n}\n"
			}
			if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
			if err != nil {
				t.Fatalf("RemoveGuardHook(foreign-beside-a4sx): %v", err)
			}
			if !rmRes.Removed || rmRes.ForeignGuardKept || rmRes.EmptyMatchedRecord {
				t.Fatalf("expected Removed=true ForeignGuardKept=false EmptyMatchedRecord=false, got %+v", rmRes)
			}
			got, err := os.ReadFile(hooksPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), "agy-plugin") {
				t.Fatalf("a4sx hooks were not stripped:\n%s", got)
			}
			if !strings.Contains(string(got), "echo mine") {
				t.Fatalf("user hook inside a4sx-mesh-guard was lost:\n%s", got)
			}
			if withOtherTop && !strings.Contains(string(got), `"other-top": `+otherRaw) {
				t.Fatalf("other-top was not preserved byte-for-byte:\n%s", got)
			}

			cleaned, err := CleanupPluginAfterGuardRemoval(UninstallOpts{HomeDir: home}, rmRes.EmptyMatchedRecord, instDir, nil)
			if err != nil || !cleaned {
				t.Fatalf("CleanupPluginAfterGuardRemoval: cleaned=%v err=%v", cleaned, err)
			}
			if got2, err := os.ReadFile(hooksPath); err != nil || !strings.Contains(string(got2), "echo mine") {
				t.Fatalf("CleanupPluginAfterGuardRemoval damaged hooks.json with user hook: err=%v got=%q", err, string(got2))
			}
			if _, err := os.Lstat(filepath.Join(res.PluginDir, "mcp_config.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected dead mcp_config.json removed, err=%v", err)
			}
		})
	}

	// Safety check: foreign hook beside a4sx hooks that STILL invokes the uninstalling a4sx binary must block BEFORE mutating hooks.json!
	t.Run("foreign_beside_a4sx_still_running_a4sx_blocks", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		raw := "{\n  \"a4sx-mesh-guard\": {\n" +
			"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"env A=1 \\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}],\n" +
			"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n" +
			"  }\n}\n"
		if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir, UninstallDir: instDir})
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || !blocked.EntryConfirmed {
			t.Fatalf("expected HookUpdateBlockedError(EntryConfirmed=true), got %v", err)
		}
		if got, _ := os.ReadFile(hooksPath); string(got) != raw {
			t.Fatalf("hooks.json must not be mutated when blocked")
		}
	})
}

func TestHookExeBelongsToUninstallCaseInsensitiveDirMatch(t *testing.T) {
	tmp := t.TempDir()
	appsUpper := filepath.Join(tmp, "Applications")
	if err := os.MkdirAll(appsUpper, 0o700); err != nil {
		t.Fatal(err)
	}
	appsLower := filepath.Join(tmp, "applications")
	fiUpper, err1 := os.Stat(appsUpper)
	fiLower, err2 := os.Stat(appsLower)
	if err1 != nil || err2 != nil || !os.SameFile(fiUpper, fiLower) {
		t.Skip("temp filesystem is case-sensitive")
	}

	bundleUpper := filepath.Join(appsUpper, "a4sx Mesh.app")
	binDirUpper := filepath.Join(bundleUpper, "Contents", "MacOS")
	if err := os.MkdirAll(binDirUpper, 0o700); err != nil {
		t.Fatal(err)
	}
	exeUpper := makeFakeExe(t, binDirUpper)
	exeLower := filepath.Join(appsLower, "a4sx Mesh.app", "Contents", "MacOS", filepath.Base(exeUpper))
	missingCLILink := filepath.Join(tmp, ".local", "bin", "a4sx")

	if !pathUnderDirSameFile(exeLower, bundleUpper) {
		t.Fatalf("pathUnderDirSameFile(%q, %q) = false, want true", exeLower, bundleUpper)
	}
	if !hookExeBelongsToUninstall(exeLower, bundleUpper, []string{missingCLILink}) {
		t.Fatalf("hookExeBelongsToUninstall(%q, %q, [%q]) = false, want true", exeLower, bundleUpper, missingCLILink)
	}
	if !commandTargetMatchesUninstall(exeLower, bundleUpper, []string{missingCLILink}) {
		t.Fatalf("commandTargetMatchesUninstall(%q, %q, [%q]) = false, want true", exeLower, bundleUpper, missingCLILink)
	}

	// End-to-end RemoveGuardHook with mismatched-case exe path and missing CLI symlink removes our hook cleanly.
	home := filepath.Join(tmp, "home")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	raw := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exeLower) + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{
		HomeDir:        home,
		UninstallDir:   bundleUpper,
		UninstallPaths: []string{missingCLILink},
	})
	if err != nil || !rmRes.Removed || rmRes.OtherInstallKept {
		t.Fatalf("RemoveGuardHook mismatched-case dir: res=%+v err=%v", rmRes, err)
	}

	// Negative check: a separate living install in a different directory must NOT match.
	otherBundle := filepath.Join(tmp, "OtherApps", "a4sx Mesh.app")
	otherBinDir := filepath.Join(otherBundle, "Contents", "MacOS")
	if err := os.MkdirAll(otherBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	otherExe := makeFakeExe(t, otherBinDir)
	if hookExeBelongsToUninstall(otherExe, bundleUpper, []string{missingCLILink}) {
		t.Fatalf("unrelated living exe %q must not match %q", otherExe, bundleUpper)
	}
}

func TestLegacyPythonPreToolGuardCleanupAcrossAllPaths(t *testing.T) {
	// Exact shipped command from integrations/antigravity/a4sx-mesh/hooks.json (used identically on Windows & Linux)
	// plus python3 / python.exe variants.
	const shippedPyCmd = `python -I -c "import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`
	const linuxPy3Cmd = `python3 -I -c "import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`
	const winPyExeCmd = `python.exe -I -c "import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`

	for _, tc := range []struct {
		name string
		cmd  string
		want bool
	}{
		{"shipped_windows_and_linux", shippedPyCmd, true},
		{"linux_python3", linuxPy3Cmd, true},
		{"windows_python_exe", winPyExeCmd, true},
		{"custom_user_python_not_ours", `python -I -c "import sys; print('mine')"`, false},
		{"wrapped_legacy_python_not_ours", `env FOO=1 ` + shippedPyCmd, false},
	} {
		if got := isExactLegacyPythonPreToolGuardCommand(tc.cmd); got != tc.want {
			t.Fatalf("isExactLegacyPythonPreToolGuardCommand(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	makeLegacyHooksJSON := func(pyCmd string, withUserHook bool) string {
		hooksArr := `[{"type":"command","command":` + mustJSONString(t, pyCmd) + `,"timeout":10}]`
		if withUserHook {
			hooksArr = `[{"type":"command","command":` + mustJSONString(t, pyCmd) + `,"timeout":10},{"type":"command","command":"echo user-kept"}]`
		}
		return "{\n  \"a4sx-mesh-guard\": {\n    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": " + hooksArr + "}]\n  }\n}\n"
	}

	for _, variant := range []struct {
		name  string
		pyCmd string
	}{
		{"shipped_exact", shippedPyCmd},
		{"linux_python3", linuxPy3Cmd},
		{"windows_python_exe", winPyExeCmd},
	} {
		t.Run(variant.name, func(t *testing.T) {
			exe := makeFakeExe(t, t.TempDir())

			// 1. Quiet once-on-startup cleanup strips legacy Python PreToolUse and keeps user hook.
			home1 := filepath.Join(t.TempDir(), "home1")
			dir1 := filepath.Join(home1, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(dir1, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks1 := filepath.Join(dir1, "hooks.json")
			if err := os.WriteFile(hooks1, []byte(makeLegacyHooksJSON(variant.pyCmd, true)), 0o600); err != nil {
				t.Fatal(err)
			}
			CleanupLegacyPreToolGuardQuiet(home1)
			got1, _ := os.ReadFile(hooks1)
			if strings.Contains(string(got1), "pre_tool_guard.py") || !strings.Contains(string(got1), "echo user-kept") {
				t.Fatalf("quiet startup cleanup failed on legacy Python hook:\n%s", got1)
			}

			// 2. RefreshGuardHookExePath (install/update) strips legacy Python PreToolUse.
			home2 := filepath.Join(t.TempDir(), "home2")
			dir2 := filepath.Join(home2, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(dir2, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks2 := filepath.Join(dir2, "hooks.json")
			if err := os.WriteFile(hooks2, []byte(makeLegacyHooksJSON(variant.pyCmd, false)), 0o600); err != nil {
				t.Fatal(err)
			}
			refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home2, ExePath: exe})
			if err != nil || !refRes.Updated {
				t.Fatalf("RefreshGuardHookExePath on legacy Python hook: res=%+v err=%v", refRes, err)
			}
			got2, _ := os.ReadFile(hooks2)
			if strings.Contains(string(got2), "pre_tool_guard.py") || strings.Contains(string(got2), "a4sx-mesh-guard") {
				t.Fatalf("RefreshGuardHookExePath left legacy Python hook:\n%s", got2)
			}

			// 3. RefreshGuardHookExePath behind link reports LegacyGuardBehindLink=true without writing.
			tmpLink := t.TempDir()
			outside := filepath.Join(tmpLink, "outside")
			if err := os.MkdirAll(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			legacyRaw := makeLegacyHooksJSON(variant.pyCmd, false)
			if err := os.WriteFile(filepath.Join(outside, "hooks.json"), []byte(legacyRaw), 0o600); err != nil {
				t.Fatal(err)
			}
			homeLink := filepath.Join(tmpLink, "home")
			pluginsDir := filepath.Join(homeLink, ".gemini", "config", "plugins")
			if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)
			refLink, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: homeLink, ExePath: exe})
			if os.Geteuid() == 0 {
				// As root, linked plugin directories are refused outright without reading behind the link.
				if err != nil || !refLink.Skipped || refLink.Updated || refLink.LegacyGuardBehindLink {
					t.Fatalf("as root expected Skipped=true without following link, got res=%+v err=%v", refLink, err)
				}
			} else if err != nil || !refLink.LegacyGuardBehindLink || refLink.Updated {
				t.Fatalf("expected LegacyGuardBehindLink=true for legacy Python hook behind link, got res=%+v err=%v", refLink, err)
			}
			if gotOut, _ := os.ReadFile(filepath.Join(outside, "hooks.json")); string(gotOut) != legacyRaw {
				t.Fatalf("RefreshGuardHookExePath mutated legacy Python hook behind link")
			}

			// 4. InstallAntigravity (plugin install) strips legacy Python PreToolUse while preserving user hook.
			dir4 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := pf.MkdirPrivate(dir4); err != nil {
				t.Fatal(err)
			}
			hooks4 := filepath.Join(dir4, "hooks.json")
			if err := os.WriteFile(hooks4, []byte(makeLegacyHooksJSON(variant.pyCmd, true)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir4, ExePath: exe}); err != nil {
				t.Fatalf("InstallAntigravity over legacy Python hook: %v", err)
			}
			got4, _ := os.ReadFile(hooks4)
			if strings.Contains(string(got4), "pre_tool_guard.py") || !strings.Contains(string(got4), "echo user-kept") || !strings.Contains(string(got4), "session-start") {
				t.Fatalf("InstallAntigravity failed on legacy Python hook:\n%s", got4)
			}

			// 5. RemoveGuardHook (a4sx uninstall) strips legacy Python PreToolUse and preserves user hook.
			dir5 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := os.MkdirAll(dir5, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks5 := filepath.Join(dir5, "hooks.json")
			if err := os.WriteFile(hooks5, []byte(makeLegacyHooksJSON(variant.pyCmd, true)), 0o600); err != nil {
				t.Fatal(err)
			}
			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir5, UninstallDir: filepath.Dir(exe)})
			if err != nil || !rmRes.Removed || rmRes.ForeignGuardKept {
				t.Fatalf("RemoveGuardHook on legacy Python hook: res=%+v err=%v", rmRes, err)
			}
			got5, _ := os.ReadFile(hooks5)
			if strings.Contains(string(got5), "pre_tool_guard.py") || !strings.Contains(string(got5), "echo user-kept") {
				t.Fatalf("RemoveGuardHook failed on legacy Python hook:\n%s", got5)
			}

			// 6. RunPluginUninstall (plugin uninstall) strips legacy Python PreToolUse and keeps user hook without false warning.
			dir6 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir6, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			hooks6 := filepath.Join(dir6, "hooks.json")
			if err := os.WriteFile(hooks6, []byte(makeLegacyHooksJSON(variant.pyCmd, true)), 0o600); err != nil {
				t.Fatal(err)
			}
			var out6, err6 bytes.Buffer
			if rc := RunPluginUninstall([]string{"--plugin-root", dir6, "antigravity"}, &out6, &err6); rc != 0 {
				t.Fatalf("RunPluginUninstall on legacy Python hook rc=%d err=%s", rc, err6.String())
			}
			if strings.Contains(out6.String(), "still runs a4sx") {
				t.Fatalf("plugin uninstall printed false still-runs notice after stripping legacy Python hook: %q", out6.String())
			}
			got6, _ := os.ReadFile(hooks6)
			if strings.Contains(string(got6), "pre_tool_guard.py") || !strings.Contains(string(got6), "echo user-kept") {
				t.Fatalf("RunPluginUninstall failed on legacy Python hook:\n%s", got6)
			}
		})
	}
}

func TestAgyPluginMCPStartupCleansLegacyPreToolUse(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	attachDir := filepath.Join(tmp, "attach")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, tmp)
	normExe := resolveExePath(exe)
	legacy := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n" +
		"  }\n}\n"
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	// hook pre-tool-guard stays silent exit-0 and never modifies hooks.json.
	var hOut, hErr bytes.Buffer
	if rc := Run([]string{"hook", "pre-tool-guard"}, strings.NewReader(""), &hOut, &hErr); rc != 0 || hOut.Len() != 0 || hErr.Len() != 0 {
		t.Fatalf("hook pre-tool-guard: rc=%d out=%q err=%q", rc, hOut.String(), hErr.String())
	}
	if got, _ := os.ReadFile(hooksPath); string(got) != legacy {
		t.Fatalf("hook pre-tool-guard modified hooks.json")
	}

	// agy-plugin mcp runs quiet startup cleanup before serving MCP without writing anything to stdout/stderr.
	var mOut, mErr bytes.Buffer
	if rc := Run([]string{"mcp", "--attach-dir", attachDir}, strings.NewReader(""), &mOut, &mErr); rc != 0 {
		t.Fatalf("mcp: rc=%d out=%q err=%q", rc, mOut.String(), mErr.String())
	}
	if mOut.Len() != 0 || mErr.Len() != 0 {
		t.Fatalf("mcp startup cleanup wrote unexpected output: out=%q err=%q", mOut.String(), mErr.String())
	}
	got, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "session-start") {
		t.Fatalf("mcp startup cleanup did not strip PreToolUse while preserving SessionStart:\n%s", got)
	}
}

func TestMixedPreToolUseCleanupPreservesUserHook(t *testing.T) {
	const shippedPyCmd = `python -I -c "import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`
	exe := makeFakeExe(t, t.TempDir())
	normExe := resolveExePath(exe)
	goPreCmd := `"` + normExe + `" agy-plugin hook pre-tool-guard`

	for _, kind := range []struct {
		name   string
		ourCmd string
		marker string
	}{
		{"go_pre_tool_guard", goPreCmd, "pre-tool-guard"},
		{"legacy_python_pre_tool_guard", shippedPyCmd, "pre_tool_guard.py"},
	} {
		for _, layout := range []struct {
			name    string
			preJSON string
		}{
			{
				name: "same_hooks_array",
				preJSON: `[{"matcher":"*","hooks":[` +
					`{"type":"command","command":` + mustJSONString(t, kind.ourCmd) + `,"timeout":10},` +
					`{"type":"command","command":"echo user-pre-hook"}` +
					`]}]`,
			},
			{
				name: "separate_matcher_entries",
				preJSON: `[` +
					`{"matcher":"*","hooks":[{"type":"command","command":` + mustJSONString(t, kind.ourCmd) + `,"timeout":10}]},` +
					`{"matcher":"Bash","hooks":[{"type":"command","command":"echo user-pre-hook"}]}` +
					`]`,
			},
		} {
			t.Run(kind.name+"_"+layout.name, func(t *testing.T) {
				raw := "{\n  \"a4sx-mesh-guard\": {\n" +
					"    \"PreToolUse\": " + layout.preJSON + ",\n" +
					"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n" +
					"  }\n}\n"

				// 1. Quiet startup cleanup strips only our PreToolUse hook and keeps user's PreToolUse hook + SessionStart.
				home1 := filepath.Join(t.TempDir(), "home1")
				dir1 := filepath.Join(home1, ".gemini", "config", "plugins", agyPluginName)
				if err := os.MkdirAll(dir1, 0o700); err != nil {
					t.Fatal(err)
				}
				hooks1 := filepath.Join(dir1, "hooks.json")
				if err := os.WriteFile(hooks1, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
				CleanupLegacyPreToolGuardQuiet(home1)
				got1, err := os.ReadFile(hooks1)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(got1), kind.marker) {
					t.Fatalf("quiet startup cleanup left our hook behind:\n%s", got1)
				}
				if !strings.Contains(string(got1), "echo user-pre-hook") || !strings.Contains(string(got1), "session-start") {
					t.Fatalf("quiet startup cleanup lost user PreToolUse hook or SessionStart:\n%s", got1)
				}

				// 2. RefreshGuardHookExePath strips only our PreToolUse hook and keeps user's PreToolUse hook + SessionStart.
				home2 := filepath.Join(t.TempDir(), "home2")
				dir2 := filepath.Join(home2, ".gemini", "config", "plugins", agyPluginName)
				if err := os.MkdirAll(dir2, 0o700); err != nil {
					t.Fatal(err)
				}
				hooks2 := filepath.Join(dir2, "hooks.json")
				if err := os.WriteFile(hooks2, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
				refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home2, ExePath: exe})
				if err != nil || !refRes.Updated {
					t.Fatalf("RefreshGuardHookExePath: res=%+v err=%v", refRes, err)
				}
				got2, err := os.ReadFile(hooks2)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(got2), kind.marker) {
					t.Fatalf("RefreshGuardHookExePath left our hook behind:\n%s", got2)
				}
				if !strings.Contains(string(got2), "echo user-pre-hook") || !strings.Contains(string(got2), "session-start") {
					t.Fatalf("RefreshGuardHookExePath lost user PreToolUse hook or SessionStart:\n%s", got2)
				}
			})
		}
	}
}

func TestEmptyAndInvalidHooksJSONAcrossUninstallUpdateAndPluginCommands(t *testing.T) {
	exe := makeFakeExe(t, t.TempDir())

	// 1. Strict ASCII empty cases: treated as "no hooks" across uninstall, update, startup cleanup,
	//    plugin uninstall (file byte-for-byte unchanged, no HooksKeptNote), owned link/junction,
	//    and plugin install (treats as {} and writes our hooks cleanly).
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"empty_zero_bytes", []byte{}},
		{"ascii_whitespace_only", []byte(" \t\r\n  \n\t")},
		{"utf8_bom_only", []byte{0xef, 0xbb, 0xbf}},
		{"utf8_bom_and_ascii_whitespace", []byte("\xef\xbb\xbf \t\r\n")},
	} {
		t.Run("empty_"+tc.name, func(t *testing.T) {
			if !isEmptyHooksContent(tc.content) {
				t.Fatalf("isEmptyHooksContent(%q) = false, want true", tc.content)
			}

			// RemoveGuardHook (uninstall), RefreshGuardHookExePath (update), CleanupLegacyPreToolGuardQuiet:
			home := filepath.Join(t.TempDir(), "home")
			pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(pluginDir, 0o700); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(pluginDir, "hooks.json")
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}

			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: filepath.Dir(exe)})
			if err != nil || rmRes.Removed {
				t.Fatalf("RemoveGuardHook on empty hooks.json: res=%+v err=%v", rmRes, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RemoveGuardHook altered empty hooks.json: got=%x want=%x", got, tc.content)
			}

			refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
			if err != nil || refRes.Updated || !refRes.Skipped {
				t.Fatalf("RefreshGuardHookExePath on empty hooks.json: res=%+v err=%v", refRes, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RefreshGuardHookExePath altered empty hooks.json: got=%x want=%x", got, tc.content)
			}

			CleanupLegacyPreToolGuardQuiet(home)
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("CleanupLegacyPreToolGuardQuiet altered empty hooks.json: got=%x want=%x", got, tc.content)
			}

			// Owned directory link/junction pointing to empty regular hooks.json: read-only no-hooks pass.
			tmpLink := t.TempDir()
			outside := filepath.Join(tmpLink, "outside")
			if err := os.MkdirAll(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			outsideHooks := filepath.Join(outside, "hooks.json")
			if err := os.WriteFile(outsideHooks, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			homeLink := filepath.Join(tmpLink, "home")
			pluginsDir := filepath.Join(homeLink, ".gemini", "config", "plugins")
			if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)
			rmLink, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: homeLink, UninstallDir: filepath.Dir(exe)})
			if err != nil || !rmLink.BehindLink || rmLink.Removed {
				t.Fatalf("RemoveGuardHook behind link to empty hooks.json: res=%+v err=%v", rmLink, err)
			}
			if got, _ := os.ReadFile(outsideHooks); !bytes.Equal(got, tc.content) {
				t.Fatalf("RemoveGuardHook behind link altered empty hooks.json: got=%x want=%x", got, tc.content)
			}

			// plugin install treats empty regular hooks.json as {} and writes our hooks cleanly.
			dirInst := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := pf.MkdirPrivate(dirInst); err != nil {
				t.Fatal(err)
			}
			hooksInst := filepath.Join(dirInst, "hooks.json")
			if err := os.WriteFile(hooksInst, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dirInst, ExePath: exe}); err != nil {
				t.Fatalf("InstallAntigravity on empty hooks.json: %v", err)
			}
			if got, _ := os.ReadFile(hooksInst); !strings.Contains(string(got), "agy-plugin hook session-start") {
				t.Fatalf("InstallAntigravity did not write hooks over empty hooks.json:\n%s", got)
			}

			// plugin uninstall treats empty regular hooks.json as "no hooks", leaves it byte-for-byte unchanged,
			// and does NOT print TextAgyPluginUninstallHooksKeptNote.
			if err := os.WriteFile(hooksInst, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			if rc := RunPluginUninstall([]string{"--plugin-root", dirInst, "antigravity"}, &out, &errBuf); rc != 0 {
				t.Fatalf("RunPluginUninstall on empty hooks.json rc=%d err=%s", rc, errBuf.String())
			}
			if strings.Contains(out.String(), "still runs a4sx") {
				t.Fatalf("RunPluginUninstall on empty hooks.json must not print HooksKeptNote: %q", out.String())
			}
			if got, _ := os.ReadFile(hooksInst); !bytes.Equal(got, tc.content) {
				t.Fatalf("RunPluginUninstall altered empty hooks.json: got=%x want=%x", got, tc.content)
			}
		})
	}

	// 2. Syntax-invalid JSON and near-empty non-ASCII inputs MUST fail closed with ErrInvalidJSON,
	//    leaving hooks.json byte-for-byte unchanged across both uninstall and update!
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"trailing_comma", []byte(`{"a":1,}`)},
		{"truncated_object", []byte(`{"a":`)},
		{"nul_byte", []byte{0x00}},
		{"utf16_le_bom", []byte{0xff, 0xfe}},
		{"utf16_be_bom", []byte{0xfe, 0xff}},
		{"utf8_nbsp", []byte{0xc2, 0xa0}},
	} {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if isEmptyHooksContent(tc.content) {
				t.Fatalf("isEmptyHooksContent(%x) = true, want false", tc.content)
			}
			home := filepath.Join(t.TempDir(), "home")
			pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(pluginDir, 0o700); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(pluginDir, "hooks.json")
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: filepath.Dir(exe)})
			var blocked *HookUpdateBlockedError
			if !errors.As(err, &blocked) || blocked.EntryConfirmed || !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("RemoveGuardHook(%s): expected HookUpdateBlockedError(EntryConfirmed=false, ErrInvalidJSON), got %v", tc.name, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RemoveGuardHook(%s) altered hooks.json", tc.name)
			}

			refRes, refErr := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
			if refErr != nil || refRes.Updated || !refRes.Skipped {
				t.Fatalf("RefreshGuardHookExePath(%s): expected no-op skip, got res=%+v err=%v", tc.name, refRes, refErr)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RefreshGuardHookExePath(%s) altered hooks.json", tc.name)
			}

			// plugin install refuses syntax-invalid / near-empty hooks.json and preserves bytes.
			dirInst := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := pf.MkdirPrivate(dirInst); err != nil {
				t.Fatal(err)
			}
			hooksInst := filepath.Join(dirInst, "hooks.json")
			if err := os.WriteFile(hooksInst, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dirInst, ExePath: exe}); err == nil {
				t.Fatalf("InstallAntigravity(%s) should refuse invalid hooks.json", tc.name)
			}
			if got, _ := os.ReadFile(hooksInst); !bytes.Equal(got, tc.content) {
				t.Fatalf("InstallAntigravity(%s) altered hooks.json", tc.name)
			}
		})
	}

	// 3a. Valid non-object JSON with no hooks (null, scalars, empty array []) count as "no hooks"
	//     across RemoveGuardHook (incl. behind owned link), RefreshGuardHookExePath,
	//     CleanupLegacyPreToolGuardQuietOpts, and plugin uninstall — file stays byte-for-byte unchanged.
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"null", []byte("null")},
		{"bool_true", []byte("true")},
		{"bool_false", []byte("false")},
		{"number", []byte("1")},
		{"string", []byte(`"x"`)},
		{"string_with_guard_word", []byte(`"pre-tool-guard"`)},
		{"empty_array", []byte("[]")},
		{"empty_array_spaces", []byte("[ \t\r\n ]")},
	} {
		t.Run("no_hooks_non_object_"+tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(pluginDir, 0o700); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(pluginDir, "hooks.json")
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}

			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: filepath.Dir(exe)})
			if err != nil || rmRes.Removed {
				t.Fatalf("RemoveGuardHook(%s): expected no-op nil error, got res=%+v err=%v", tc.name, rmRes, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RemoveGuardHook(%s) altered hooks.json: got=%q want=%q", tc.name, got, tc.content)
			}

			refRes, refErr := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
			if refErr != nil || refRes.Updated || !refRes.Skipped {
				t.Fatalf("RefreshGuardHookExePath(%s): expected no-op skip, got res=%+v err=%v", tc.name, refRes, refErr)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RefreshGuardHookExePath(%s) altered hooks.json", tc.name)
			}

			CleanupLegacyPreToolGuardQuietOpts(home, "")
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("CleanupLegacyPreToolGuardQuietOpts(%s) altered hooks.json", tc.name)
			}

			// plugin install still refuses non-object hooks.json and leaves bytes unchanged.
			dirInst := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := pf.MkdirPrivate(dirInst); err != nil {
				t.Fatal(err)
			}
			hooksInst := filepath.Join(dirInst, "hooks.json")
			if err := os.WriteFile(hooksInst, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dirInst, ExePath: exe}); err == nil {
				t.Fatalf("InstallAntigravity(%s) should refuse non-object hooks.json", tc.name)
			}
			if got, _ := os.ReadFile(hooksInst); !bytes.Equal(got, tc.content) {
				t.Fatalf("InstallAntigravity(%s) altered hooks.json", tc.name)
			}

			// plugin uninstall treats valid no-hooks non-objects as "no hooks": byte-for-byte unchanged, no HooksKeptNote.
			dirUninst := filepath.Join(t.TempDir(), "a4sx-mesh-uninst")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dirUninst, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			hooksUninst := filepath.Join(dirUninst, "hooks.json")
			if err := os.WriteFile(hooksUninst, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			if rc := RunPluginUninstall([]string{"--plugin-root", dirUninst, "antigravity"}, &out, &errBuf); rc != 0 {
				t.Fatalf("RunPluginUninstall(%s) rc=%d err=%s", tc.name, rc, errBuf.String())
			}
			if strings.Contains(out.String(), "still runs a4sx") {
				t.Fatalf("RunPluginUninstall(%s) must not print HooksKeptNote: %q", tc.name, out.String())
			}
			if got, _ := os.ReadFile(hooksUninst); !bytes.Equal(got, tc.content) {
				t.Fatalf("RunPluginUninstall(%s) altered hooks.json: got=%q want=%q", tc.name, got, tc.content)
			}

			// Behind owned symlink on Unix: RemoveGuardHook also counts valid no-hooks non-objects as "no hooks".
			if runtime.GOOS != "windows" {
				linkHome := filepath.Join(t.TempDir(), "link-home")
				linkDir := filepath.Join(linkHome, ".gemini", "config", "plugins", agyPluginName)
				if err := os.MkdirAll(linkDir, 0o700); err != nil {
					t.Fatal(err)
				}
				targetHooks := filepath.Join(t.TempDir(), "real-hooks.json")
				if err := os.WriteFile(targetHooks, tc.content, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(targetHooks, filepath.Join(linkDir, "hooks.json")); err != nil {
					t.Fatal(err)
				}
				linkRes, linkErr := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: linkHome, UninstallDir: filepath.Dir(exe)})
				if linkErr != nil || !linkRes.BehindLink {
					t.Fatalf("RemoveGuardHook behind link (%s): res=%+v err=%v", tc.name, linkRes, linkErr)
				}
				if got, _ := os.ReadFile(targetHooks); !bytes.Equal(got, tc.content) {
					t.Fatalf("RemoveGuardHook behind link (%s) altered hooks.json", tc.name)
				}
			}
		})
	}

	// 3b. Valid non-empty arrays ([1], [{"a":1}]) MUST still stop uninstall with HookUpdateBlockedError
	//     wrapping errNotJSONObject (EntryConfirmed=false, NOT ErrInvalidJSON), leaving hooks.json unchanged.
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"non_empty_array_scalar", []byte("[1]")},
		{"non_empty_array_object", []byte(`[{"a":1}]`)},
	} {
		t.Run("valid_non_empty_array_"+tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(pluginDir, 0o700); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(pluginDir, "hooks.json")
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: filepath.Dir(exe)})
			var blocked *HookUpdateBlockedError
			if !errors.As(err, &blocked) || blocked.EntryConfirmed || errors.Is(err, ErrInvalidJSON) || !errors.Is(err, errNotJSONObject) {
				t.Fatalf("RemoveGuardHook(%s): expected HookUpdateBlockedError(EntryConfirmed=false, errNotJSONObject, !ErrInvalidJSON), got %v", tc.name, err)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RemoveGuardHook(%s) altered hooks.json", tc.name)
			}

			refRes, refErr := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home, ExePath: exe})
			if refErr != nil || refRes.Updated || !refRes.Skipped {
				t.Fatalf("RefreshGuardHookExePath(%s): expected no-op skip, got res=%+v err=%v", tc.name, refRes, refErr)
			}
			if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, tc.content) {
				t.Fatalf("RefreshGuardHookExePath(%s) altered hooks.json", tc.name)
			}
		})
	}
}

func TestPreToolGuardProtectRootsFlagRemovedAcrossAllPaths(t *testing.T) {
	// Parser unit checks: --protect-roots forms accepted ONLY for pre-tool-guard, never session-start/end or shell metachars.
	for _, tc := range []struct {
		name    string
		cmd     string
		wantSub string
		wantOK  bool
	}{
		{"bare_flag", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots`, "pre-tool-guard", true},
		{"eq_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots=/srv/a,/srv/b`, "pre-tool-guard", true},
		{"eq_quoted_space", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots="/srv/my dir"`, "pre-tool-guard", true},
		{"space_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots /srv/a`, "pre-tool-guard", true},
		{"space_quoted_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots "/srv/my dir"`, "pre-tool-guard", true},
		{"single_bare_flag", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots`, "pre-tool-guard", true},
		{"single_eq_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots=/srv/a,/srv/b`, "pre-tool-guard", true},
		{"single_eq_quoted_space", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots="/srv/my dir"`, "pre-tool-guard", true},
		{"single_space_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots /srv/a`, "pre-tool-guard", true},
		{"single_space_quoted_value", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots "/srv/my dir"`, "pre-tool-guard", true},
		{"session_start_rejected", `"/opt/gone/a4sx" agy-plugin hook session-start --protect-roots`, "session-start", false},
		{"session_end_rejected", `"/opt/gone/a4sx" agy-plugin hook session-end --protect-roots`, "session-end", false},
		{"single_session_start_rejected", `"/opt/gone/a4sx" agy-plugin hook session-start -protect-roots`, "session-start", false},
		{"single_session_end_rejected", `"/opt/gone/a4sx" agy-plugin hook session-end -protect-roots`, "session-end", false},
		{"extra_flag_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots --verbose`, "pre-tool-guard", false},
		{"single_extra_flag_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots -v`, "pre-tool-guard", false},
		{"shell_and_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots=/srv/a && id`, "pre-tool-guard", false},
		{"single_shell_and_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots=/srv/a && id`, "pre-tool-guard", false},
		{"cmd_subst_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots=$(id)`, "pre-tool-guard", false},
		{"empty_eq_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard --protect-roots=`, "pre-tool-guard", false},
		{"single_empty_eq_rejected", `"/opt/gone/a4sx" agy-plugin hook pre-tool-guard -protect-roots=`, "pre-tool-guard", false},
	} {
		if _, _, ok := splitExactAgyHookCommand(tc.cmd, tc.wantSub); ok != tc.wantOK {
			t.Fatalf("splitExactAgyHookCommand(%s) = %v, want %v", tc.name, ok, tc.wantOK)
		}
	}

	exe := makeFakeExe(t, t.TempDir())
	normExe := resolveExePath(exe)
	goneExe := "/opt/gone/a4sx"
	if runtime.GOOS == "windows" {
		goneExe = "C:/opt/gone/a4sx.exe"
	}

	for _, tc := range []struct {
		name   string
		preCmd string
	}{
		{"bare_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard --protect-roots`},
		{"eq_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard --protect-roots=/srv/a,/srv/b`},
		{"space_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard --protect-roots /srv/a`},
		{"single_bare_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard -protect-roots`},
		{"single_eq_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard -protect-roots=/srv/a,/srv/b`},
		{"single_space_protect_roots", `"` + goneExe + `" agy-plugin hook pre-tool-guard -protect-roots /srv/a`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			makeHooks := func() string {
				return "{\n  \"a4sx-mesh-guard\": {\n" +
					"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": " + mustJSONString(t, tc.preCmd) + ", \"timeout\": 10}, {\"type\": \"command\", \"command\": \"echo user-kept\"}]}],\n" +
					"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}]\n" +
					"  }\n}\n"
			}

			// 1. Quiet startup cleanup
			home1 := filepath.Join(t.TempDir(), "home1")
			dir1 := filepath.Join(home1, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(dir1, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks1 := filepath.Join(dir1, "hooks.json")
			if err := os.WriteFile(hooks1, []byte(makeHooks()), 0o600); err != nil {
				t.Fatal(err)
			}
			CleanupLegacyPreToolGuardQuiet(home1)
			if got, _ := os.ReadFile(hooks1); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "echo user-kept") || !strings.Contains(string(got), "session-start") {
				t.Fatalf("quiet startup cleanup did not strip %s:\n%s", tc.name, got)
			}

			// 2. RefreshGuardHookExePath (install / update)
			home2 := filepath.Join(t.TempDir(), "home2")
			dir2 := filepath.Join(home2, ".gemini", "config", "plugins", agyPluginName)
			if err := os.MkdirAll(dir2, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks2 := filepath.Join(dir2, "hooks.json")
			if err := os.WriteFile(hooks2, []byte(makeHooks()), 0o600); err != nil {
				t.Fatal(err)
			}
			refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{HomeDir: home2, ExePath: exe})
			if err != nil || !refRes.Updated {
				t.Fatalf("RefreshGuardHookExePath(%s): res=%+v err=%v", tc.name, refRes, err)
			}
			if got, _ := os.ReadFile(hooks2); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "echo user-kept") {
				t.Fatalf("RefreshGuardHookExePath did not strip %s:\n%s", tc.name, got)
			}

			// 3. plugin install (InstallAntigravity)
			dir3 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := pf.MkdirPrivate(dir3); err != nil {
				t.Fatal(err)
			}
			hooks3 := filepath.Join(dir3, "hooks.json")
			if err := os.WriteFile(hooks3, []byte(makeHooks()), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir3, ExePath: exe}); err != nil {
				t.Fatalf("InstallAntigravity(%s): %v", tc.name, err)
			}
			if got, _ := os.ReadFile(hooks3); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "echo user-kept") {
				t.Fatalf("InstallAntigravity did not strip %s:\n%s", tc.name, got)
			}

			// 4. plugin uninstall (RunPluginUninstall)
			dir4 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir4, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			hooks4 := filepath.Join(dir4, "hooks.json")
			if err := os.WriteFile(hooks4, []byte(makeHooks()), 0o600); err != nil {
				t.Fatal(err)
			}
			var out4, err4 bytes.Buffer
			if rc := RunPluginUninstall([]string{"--plugin-root", dir4, "antigravity"}, &out4, &err4); rc != 0 {
				t.Fatalf("RunPluginUninstall(%s) rc=%d err=%s", tc.name, rc, err4.String())
			}
			if strings.Contains(out4.String(), "still runs a4sx") {
				t.Fatalf("RunPluginUninstall(%s) printed false still-runs notice: %q", tc.name, out4.String())
			}
			if got, _ := os.ReadFile(hooks4); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "echo user-kept") {
				t.Fatalf("RunPluginUninstall did not strip %s:\n%s", tc.name, got)
			}

			// 5. a4sx uninstall (RemoveGuardHook)
			dir5 := filepath.Join(t.TempDir(), "a4sx-mesh")
			if err := os.MkdirAll(dir5, 0o700); err != nil {
				t.Fatal(err)
			}
			hooks5 := filepath.Join(dir5, "hooks.json")
			if err := os.WriteFile(hooks5, []byte(makeHooks()), 0o600); err != nil {
				t.Fatal(err)
			}
			rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir5, UninstallDir: filepath.Dir(exe)})
			if err != nil || !rmRes.Removed || rmRes.ForeignGuardKept {
				t.Fatalf("RemoveGuardHook(%s): res=%+v err=%v", tc.name, rmRes, err)
			}
			if got, _ := os.ReadFile(hooks5); strings.Contains(string(got), "pre-tool-guard") || !strings.Contains(string(got), "echo user-kept") {
				t.Fatalf("RemoveGuardHook did not strip %s:\n%s", tc.name, got)
			}
		})
	}
}

func TestNarrowBinaryMatchPreservesA4sxAuditAndMatchesRecordedExe(t *testing.T) {
	if isExactA4sxBinaryName("/usr/local/bin/a4sx-audit") {
		t.Fatalf("arbitrary a4sx-* binary name must not match isExactA4sxBinaryName")
	}
	if !isExactA4sxBinaryName("/usr/local/bin/a4sx") || !isExactA4sxBinaryName(`C:\bin\a4sx.exe`) {
		t.Fatalf("exact a4sx and a4sx.exe names must match isExactA4sxBinaryName")
	}

	exe := makeFakeExe(t, t.TempDir())
	auditPre := `"/usr/local/bin/a4sx-audit" agy-plugin hook pre-tool-guard`
	auditStart := `"/usr/local/bin/a4sx-audit" agy-plugin hook session-start`
	hooksContent := "{\n" +
		"  \"a4sx-mesh-guard\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": " + mustJSONString(t, auditPre) + ", \"timeout\": 10}]}],\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": " + mustJSONString(t, auditStart) + ", \"timeout\": 10}]}]\n" +
		"  }\n" +
		"}\n"

	// 1. Quiet startup cleanup must preserve /usr/local/bin/a4sx-audit byte-for-byte.
	home1 := filepath.Join(t.TempDir(), "home1")
	dir1 := filepath.Join(home1, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(dir1, 0o700); err != nil {
		t.Fatal(err)
	}
	hooks1 := filepath.Join(dir1, "hooks.json")
	if err := os.WriteFile(hooks1, []byte(hooksContent), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupLegacyPreToolGuardQuietOpts(home1, "")
	if got, _ := os.ReadFile(hooks1); string(got) != hooksContent {
		t.Fatalf("startup cleanup altered user a4sx-audit hook:\ngot:\n%s\nwant:\n%s", got, hooksContent)
	}

	// 2. plugin install must preserve BOTH PreToolUse and SessionStart /usr/local/bin/a4sx-audit hooks!
	dir2 := filepath.Join(t.TempDir(), "a4sx-mesh")
	if err := pf.MkdirPrivate(dir2); err != nil {
		t.Fatal(err)
	}
	hooks2 := filepath.Join(dir2, "hooks.json")
	if err := os.WriteFile(hooks2, []byte(hooksContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir2, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	got2, err := os.ReadFile(hooks2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got2), `/usr/local/bin/a4sx-audit\" agy-plugin hook pre-tool-guard`) {
		t.Fatalf("plugin install wiped user a4sx-audit PreToolUse hook:\n%s", got2)
	}
	if !strings.Contains(string(got2), `/usr/local/bin/a4sx-audit\" agy-plugin hook session-start`) {
		t.Fatalf("plugin install wiped user a4sx-audit SessionStart hook:\n%s", got2)
	}

	// 3. Exact executable recorded in a4sx-install.json IS accepted by startup cleanup.
	home3 := filepath.Join(t.TempDir(), "home3")
	dir3 := filepath.Join(home3, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(dir3, 0o700); err != nil {
		t.Fatal(err)
	}
	recExe := "/opt/custom/a4sx-1.0.2"
	if runtime.GOOS == "windows" {
		recExe = "C:/opt/custom/a4sx-1.0.2.exe"
	}
	recJSON := `{"v":1,"version":"1.0.2","exe":` + mustJSONString(t, recExe) + `,"sha256":{}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir3, agyInstallRecord), []byte(recJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	recPre := `"` + recExe + `" agy-plugin hook pre-tool-guard`
	hooks3 := filepath.Join(dir3, "hooks.json")
	raw3 := "{\n" +
		"  \"a4sx-mesh-guard\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": " + mustJSONString(t, recPre) + ", \"timeout\": 10}, {\"type\": \"command\", \"command\": " + mustJSONString(t, auditPre) + ", \"timeout\": 10}]}]\n" +
		"  }\n" +
		"}\n"
	if err := os.WriteFile(hooks3, []byte(raw3), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupLegacyPreToolGuardQuietOpts(home3, "")
	got3, _ := os.ReadFile(hooks3)
	if strings.Contains(string(got3), recExe) {
		t.Fatalf("startup cleanup did not strip recorded exe hook %q:\n%s", recExe, got3)
	}
	if !strings.Contains(string(got3), `/usr/local/bin/a4sx-audit`) {
		t.Fatalf("startup cleanup removed unrelated a4sx-audit hook beside recorded exe:\n%s", got3)
	}
}
