package agyplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }

func TestIsolatedFromTheRealSetup(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	testiso.Check(t, home, DefaultAttachDir(envMapFromOS()))
}

func makeFakeExe(t *testing.T, dir string) string {
	t.Helper()
	name := "a4sx"
	if runtime.GOOS == "windows" {
		name = "a4sx.exe"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("fake-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func createDirLinkOrJunction(t *testing.T, linkPath, targetPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s -> %s failed: %v (%s)", linkPath, targetPath, err, string(out))
		}
		return
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("symlink %s -> %s: %v", linkPath, targetPath, err)
	}
}

func TestInstallAntigravityFresh(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, tmp)

	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	wantDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	if res.PluginDir != wantDir {
		t.Fatalf("PluginDir = %q, want %q", res.PluginDir, wantDir)
	}
	if res.AlreadyInstalled || res.Reinstalled {
		t.Fatalf("fresh install flags: already=%v reinstalled=%v", res.AlreadyInstalled, res.Reinstalled)
	}
	if len(res.Files) != len(agyPluginFileOrder) || len(res.Digests) != len(agyPluginFileOrder) {
		t.Fatalf("unexpected file/digest count: %d / %d", len(res.Files), len(res.Digests))
	}

	// Verify plugin.json
	manifestRaw, err := os.ReadFile(filepath.Join(wantDir, "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("plugin.json invalid JSON: %v", err)
	}
	if manifest["name"] != "a4sx-mesh" || manifest["displayName"] != "a4sx Mesh" {
		t.Fatalf("unexpected manifest identity: %+v", manifest)
	}
	if manifest["description"] != PluginManifestDesc {
		t.Fatalf("manifest description mismatch")
	}

	// Verify mcp_config.json: native exe + zero python references
	mcpRaw, err := os.ReadFile(filepath.Join(wantDir, "mcp_config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(mcpRaw)), "python") {
		t.Fatalf("mcp_config.json must not reference python:\n%s", mcpRaw)
	}
	var mcpDoc map[string]any
	if err := json.Unmarshal(mcpRaw, &mcpDoc); err != nil {
		t.Fatalf("mcp_config.json invalid JSON: %v", err)
	}
	servers, _ := mcpDoc["mcpServers"].(map[string]any)
	srv, _ := servers["a4sx-mesh"].(map[string]any)
	wantExe := resolveExePath(exe)
	if srv["command"] != wantExe {
		t.Fatalf("mcp command = %v, want %q", srv["command"], wantExe)
	}
	args, _ := srv["args"].([]any)
	if len(args) != 2 || args[0] != "agy-plugin" || args[1] != "mcp" {
		t.Fatalf("mcp args = %v, want [agy-plugin mcp]", args)
	}

	// Verify hooks.json: flat SessionStart and PreInvocation ONLY (NO PreToolUse, NO SessionEnd!) + zero python references
	hooksRaw, err := os.ReadFile(filepath.Join(wantDir, "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(hooksRaw)), "python") {
		t.Fatalf("hooks.json must not reference python:\n%s", hooksRaw)
	}
	var hooksDoc map[string]any
	if err := json.Unmarshal(hooksRaw, &hooksDoc); err != nil {
		t.Fatalf("hooks.json invalid JSON: %v", err)
	}
	group, _ := hooksDoc["a4sx-mesh-guard"].(map[string]any)
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("hooks.json must NOT write PreToolUse:\n%s", hooksRaw)
	}
	if _, hasEnd := group["SessionEnd"]; hasEnd {
		t.Fatalf("hooks.json must NOT write SessionEnd:\n%s", hooksRaw)
	}
	for ev, wantSub := range map[string]string{
		"SessionStart":  "agy-plugin hook session-start",
		"PreInvocation": "agy-plugin hook pre-invocation",
	} {
		list, _ := group[ev].([]any)
		if len(list) != 1 {
			t.Fatalf("hooks.json %s len = %d, want 1", ev, len(list))
		}
		hobj, _ := list[0].(map[string]any)
		if _, hasWrapper := hobj["hooks"]; hasWrapper {
			t.Fatalf("hooks.json %s must be flat (no hooks wrapper):\n%s", ev, hooksRaw)
		}
		cmdStr, _ := hobj["command"].(string)
		if !strings.Contains(cmdStr, wantExe) || !strings.Contains(cmdStr, wantSub) {
			t.Fatalf("hooks.json %s command = %q, want exe %q and %q", ev, cmdStr, wantExe, wantSub)
		}
	}

	// Verify rules/AGENTS.md and skills/a4sx-mesh/SKILL.md verbatim
	rulesRaw, err := os.ReadFile(filepath.Join(wantDir, "rules", "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rulesRaw) != PluginRulesMD {
		t.Fatalf("rules/AGENTS.md drifted from PluginRulesMD")
	}
	skillRaw, err := os.ReadFile(filepath.Join(wantDir, "skills", "a4sx-mesh", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(skillRaw) != renderedPluginSkillMD(wantExe) {
		t.Fatalf("skills/a4sx-mesh/SKILL.md drifted from renderedPluginSkillMD(%q)", wantExe)
	}
	for _, forbidden := range []string{"python ", "bridge.py", "read_inbox", "ipc_proxy.py"} {
		if strings.Contains(string(skillRaw), forbidden) {
			t.Fatalf("installed native SKILL.md must not reference %q:\n%s", forbidden, skillRaw)
		}
	}

	// Verify 0700 permissions on Unix
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(wantDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("pluginDir perm = %o, want 0700", fi.Mode().Perm())
		}
	}
}

func TestInstallAntigravityBOMAndIdempotentReinstall(t *testing.T) {
	tmp := t.TempDir()
	pluginDir := filepath.Join(tmp, "a4sx-mesh")
	if err := pf.MkdirPrivate(pluginDir); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, tmp)

	// Pre-populate existing JSON files with UTF-8 BOM and unrelated entries.
	bomMCP := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"extraTop":"keep","mcpServers":{"other-srv":{"command":"/bin/other","args":[]}}}`)...)
	bomHooks := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"user-custom-hook":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo ok"}]}]}}`)...)
	bomManifest := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"customField":"preserve-me"}`)...)
	if err := os.WriteFile(filepath.Join(pluginDir, "mcp_config.json"), bomMCP, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "hooks.json"), bomHooks, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "plugin.json"), bomManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	// First install over BOM files
	res1, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe})
	if err != nil {
		t.Fatalf("first install over BOM files failed: %v", err)
	}
	if res1.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=false on first install")
	}

	// Verify BOM stripped and unrelated entries preserved
	mcpRaw, err := os.ReadFile(filepath.Join(pluginDir, "mcp_config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(mcpRaw, utf8BOM) {
		t.Fatalf("mcp_config.json still has UTF-8 BOM")
	}
	var mcpDoc map[string]any
	if err := json.Unmarshal(mcpRaw, &mcpDoc); err != nil {
		t.Fatal(err)
	}
	if mcpDoc["extraTop"] != "keep" {
		t.Fatalf("lost unrelated top-level key in mcp_config.json: %+v", mcpDoc)
	}
	servers, _ := mcpDoc["mcpServers"].(map[string]any)
	if _, ok := servers["other-srv"]; !ok {
		t.Fatalf("lost unrelated mcpServer entry: %+v", servers)
	}
	if _, ok := servers["a4sx-mesh"]; !ok {
		t.Fatalf("missing a4sx-mesh server: %+v", servers)
	}

	hooksRaw, err := os.ReadFile(filepath.Join(pluginDir, "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hooksDoc map[string]any
	if err := json.Unmarshal(hooksRaw, &hooksDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := hooksDoc["user-custom-hook"]; !ok {
		t.Fatalf("lost unrelated hook group: %+v", hooksDoc)
	}
	if _, ok := hooksDoc["a4sx-mesh-guard"]; !ok {
		t.Fatalf("missing a4sx-mesh-guard: %+v", hooksDoc)
	}

	manifestRaw, err := os.ReadFile(filepath.Join(pluginDir, "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifestDoc map[string]any
	if err := json.Unmarshal(manifestRaw, &manifestDoc); err != nil {
		t.Fatal(err)
	}
	if manifestDoc["customField"] != "preserve-me" {
		t.Fatalf("lost unrelated customField in plugin.json: %+v", manifestDoc)
	}

	// Second install: idempotent reinstall
	res2, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe})
	if err != nil {
		t.Fatalf("second install failed: %v", err)
	}
	if !res2.Reinstalled || !res2.AlreadyInstalled {
		t.Fatalf("expected Reinstalled=true, AlreadyInstalled=true; got %+v", res2)
	}

	// Third install with Force=true
	res3, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe, Force: true})
	if err != nil {
		t.Fatalf("forced reinstall failed: %v", err)
	}
	if !res3.Reinstalled || res3.AlreadyInstalled {
		t.Fatalf("expected Reinstalled=true, AlreadyInstalled=false with Force; got %+v", res3)
	}
}

func TestInstallAndUninstallRefuseSymlinkOrJunction(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	outside := filepath.Join(tmp, "outside-target")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("do-not-touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, tmp)

	// Case 1: intermediate directory (.gemini/config/plugins) is a symlink / NTFS junction
	pluginsLink := filepath.Join(home, ".gemini", "config", "plugins")
	createDirLinkOrJunction(t, pluginsLink, outside)

	if _, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe}); err == nil {
		t.Fatalf("InstallAntigravity should refuse symlink/junction at intermediate dir")
	}
	if _, err := os.Stat(filepath.Join(outside, "a4sx-mesh")); err == nil {
		t.Fatalf("InstallAntigravity wrote through symlink/junction into outside target!")
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home}); err == nil {
		t.Fatalf("UninstallAntigravity should refuse symlink/junction at intermediate dir")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "do-not-touch" {
		t.Fatalf("UninstallAntigravity touched outside target: err=%v got=%q", err, string(got))
	}

	// Case 2: leaf plugin directory (a4sx-mesh) itself is a symlink / NTFS junction
	home2 := filepath.Join(tmp, "home2")
	pluginsReal := filepath.Join(home2, ".gemini", "config", "plugins")
	if err := os.MkdirAll(pluginsReal, 0o700); err != nil {
		t.Fatal(err)
	}
	leafLink := filepath.Join(pluginsReal, "a4sx-mesh")
	createDirLinkOrJunction(t, leafLink, outside)

	if _, err := InstallAntigravity(InstallOpts{HomeDir: home2, ExePath: exe}); err == nil {
		t.Fatalf("InstallAntigravity should refuse symlink/junction at plugin dir")
	}
	if _, err := os.Stat(filepath.Join(outside, "plugin.json")); err == nil {
		t.Fatalf("InstallAntigravity wrote plugin.json through leaf symlink/junction!")
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home2}); err == nil {
		t.Fatalf("UninstallAntigravity should refuse symlink/junction at plugin dir")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "do-not-touch" {
		t.Fatalf("UninstallAntigravity touched sentinel through leaf symlink/junction")
	}

	// Case 3: nested `rules` subdir is a symlink / NTFS junction (S2)
	home3 := filepath.Join(tmp, "home3")
	dir3 := filepath.Join(home3, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := pf.MkdirAllPrivate(dir3); err != nil {
		t.Fatal(err)
	}
	outsideRules := filepath.Join(outside, "AGENTS.md")
	if err := os.WriteFile(outsideRules, []byte(PluginRulesMD), 0o600); err != nil {
		t.Fatal(err)
	}
	createDirLinkOrJunction(t, filepath.Join(dir3, "rules"), outside)
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home3, ExePath: exe}); err == nil {
		t.Fatalf("InstallAntigravity should refuse symlink/junction at rules subdir")
	}
	// Seed a valid install record with the REAL sha256 of outsideRules (S-t1) so hash mismatch cannot mask link bugs.
	rulesSum := sha256.Sum256([]byte(PluginRulesMD))
	if err := os.WriteFile(filepath.Join(dir3, agyInstallRecord), []byte(`{"v":1,"sha256":{"rules/AGENTS.md":"`+hex.EncodeToString(rulesSum[:])+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home3}); err == nil {
		t.Fatalf("UninstallAntigravity should refuse symlink/junction at rules subdir")
	}
	if _, err := os.Stat(outsideRules); err != nil {
		t.Fatalf("UninstallAntigravity deleted outside AGENTS.md through rules symlink/junction: %v", err)
	}

	// Case 4: nested `skills/a4sx-mesh` subdir is a symlink / NTFS junction (S2)
	home4 := filepath.Join(tmp, "home4")
	dir4 := filepath.Join(home4, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := pf.MkdirAllPrivate(filepath.Join(dir4, "skills")); err != nil {
		t.Fatal(err)
	}
	outsideSkill := filepath.Join(outside, "SKILL.md")
	if err := os.WriteFile(outsideSkill, []byte(PluginSkillMD), 0o600); err != nil {
		t.Fatal(err)
	}
	createDirLinkOrJunction(t, filepath.Join(dir4, "skills", "a4sx-mesh"), outside)
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home4, ExePath: exe}); err == nil {
		t.Fatalf("InstallAntigravity should refuse symlink/junction at skills/a4sx-mesh subdir")
	}
	skillSum := sha256.Sum256([]byte(PluginSkillMD))
	if err := os.WriteFile(filepath.Join(dir4, agyInstallRecord), []byte(`{"v":1,"sha256":{"skills/a4sx-mesh/SKILL.md":"`+hex.EncodeToString(skillSum[:])+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home4}); err == nil {
		t.Fatalf("UninstallAntigravity should refuse symlink/junction at skills/a4sx-mesh subdir")
	}
	if _, err := os.Stat(outsideSkill); err != nil {
		t.Fatalf("UninstallAntigravity deleted outside SKILL.md through skills/a4sx-mesh symlink/junction: %v", err)
	}
}

func TestSafeUnlinkRelRefusesSymlinkOrJunctionParent(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "root")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "AGENTS.md")
	if err := os.WriteFile(victim, []byte("victim-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	createDirLinkOrJunction(t, filepath.Join(root, "rules"), outside)

	if err := safeUnlinkRel(root, "rules/AGENTS.md"); err == nil {
		t.Fatalf("safeUnlinkRel should refuse unlinking through a symlink/junction parent")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "victim-content" {
		t.Fatalf("safeUnlinkRel deleted or altered victim file: err=%v got=%q", err, string(got))
	}
}

func TestInstallPreservesPreExistingParentModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode-bit check")
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	exe := makeFakeExe(t, tmp)

	// 1. Default path: pre-existing ~/.gemini, ~/.gemini/config, ~/.gemini/config/plugins at 0755 MUST stay 0755 (B1).
	parents := []string{
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".gemini", "config"),
		filepath.Join(home, ".gemini", "config", "plugins"),
	}
	for _, p := range parents {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	for _, p := range parents {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("B1 regression: pre-existing parent %s mode changed to %04o, want 0755", p, fi.Mode().Perm())
		}
	}
	if fi, err := os.Stat(res.PluginDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("pluginDir mode = %04o (err=%v), want 0700", fi.Mode().Perm(), err)
	}

	// 2. Explicit --plugin-root under pre-existing ~/Documents (0755): ~/Documents MUST stay 0755.
	docsDir := filepath.Join(home, "Documents")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customRoot := filepath.Join(docsDir, "sub", "a4sx-mesh")
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home, PluginRoot: customRoot, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity customRoot: %v", err)
	}
	fiDocs, err := os.Stat(docsDir)
	if err != nil {
		t.Fatal(err)
	}
	if fiDocs.Mode().Perm() != 0o755 {
		t.Fatalf("B1 regression: pre-existing ~/Documents mode changed to %04o, want 0755", fiDocs.Mode().Perm())
	}
	if fiSub, err := os.Stat(filepath.Join(docsDir, "sub")); err != nil || fiSub.Mode().Perm() != 0o700 {
		t.Fatalf("newly-created parent sub mode = %04o (err=%v), want 0700", fiSub.Mode().Perm(), err)
	}
}

func TestUninstallRefusesMissingRecordAndPreservesUserEdits(t *testing.T) {
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)

	// 1. Missing a4sx-install.json -> UninstallAntigravity MUST refuse and delete nothing (S1).
	noRecDir := filepath.Join(tmp, "no-rec")
	if err := os.MkdirAll(filepath.Join(noRecDir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	customPlugin := filepath.Join(noRecDir, "plugin.json")
	customRules := filepath.Join(noRecDir, "rules", "AGENTS.md")
	if err := os.WriteFile(customPlugin, []byte(`{"name":"custom"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customRules, []byte("my custom rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: noRecDir}); err == nil {
		t.Fatalf("expected error when a4sx-install.json is missing")
	}
	if _, err := os.Stat(customPlugin); err != nil {
		t.Fatalf("custom plugin.json was deleted despite missing record: %v", err)
	}
	if _, err := os.Stat(customRules); err != nil {
		t.Fatalf("custom AGENTS.md was deleted despite missing record: %v", err)
	}

	// 2. User-edited AGENTS.md and foreign key in plugin.json -> both preserved on uninstall (S1).
	dir := filepath.Join(tmp, "edited")
	if err := pf.MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(`{"customField":"keep-me"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "rules", "AGENTS.md")
	editedText := "# user edited rules\nkeep this\n"
	if err := os.WriteFile(rulesPath, []byte(editedText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: dir}); err != nil {
		t.Fatalf("UninstallAntigravity: %v", err)
	}
	// User-edited AGENTS.md must survive byte-for-byte.
	gotRules, err := os.ReadFile(rulesPath)
	if err != nil || string(gotRules) != editedText {
		t.Fatalf("user-edited AGENTS.md not preserved: err=%v got=%q", err, string(gotRules))
	}
	// Unmodified skill file must be removed.
	if _, err := os.Lstat(filepath.Join(dir, "skills", "a4sx-mesh", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unmodified SKILL.md should have been removed, err=%v", err)
	}
	// Foreign key in plugin.json must survive with our manifest keys removed.
	gotManifestRaw, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	if err != nil {
		t.Fatalf("plugin.json with foreign key should survive: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(gotManifestRaw, &m); err != nil {
		t.Fatal(err)
	}
	if m["customField"] != "keep-me" {
		t.Fatalf("foreign key lost from plugin.json: %+v", m)
	}
	if _, hasName := m["name"]; hasName {
		t.Fatalf("a4sx manifest key 'name' should have been stripped: %+v", m)
	}

	// 3. Unparseable JSON config is preserved even with --force.
	brokenDir := filepath.Join(tmp, "broken-json")
	if err := os.MkdirAll(brokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	brokenMCP := filepath.Join(brokenDir, "mcp_config.json")
	if err := os.WriteFile(brokenMCP, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: brokenDir, Force: true}); err != nil {
		t.Fatalf("force uninstall on broken json: %v", err)
	}
	if got, err := os.ReadFile(brokenMCP); err != nil || string(got) != "{not valid json" {
		t.Fatalf("broken mcp_config.json should be preserved under --force: err=%v got=%q", err, string(got))
	}
}

func TestUninstallForcePreservesUserEditedRulesAndSkill(t *testing.T) {
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)

	// Case 1: With install record + --force, user-edited rules/AGENTS.md and skills/a4sx-mesh/SKILL.md are preserved (N1).
	dir := filepath.Join(tmp, "with-rec")
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	editedRules := "# my edited rules\n"
	editedSkill := "# my edited skill\n"
	rulesPath := filepath.Join(dir, "rules", "AGENTS.md")
	skillPath := filepath.Join(dir, "skills", "a4sx-mesh", "SKILL.md")
	if err := os.WriteFile(rulesPath, []byte(editedRules), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte(editedSkill), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: dir, Force: true}); err != nil {
		t.Fatalf("UninstallAntigravity(Force=true): %v", err)
	}
	if got, err := os.ReadFile(rulesPath); err != nil || string(got) != editedRules {
		t.Fatalf("N1 regression: --force deleted user-edited rules/AGENTS.md: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(skillPath); err != nil || string(got) != editedSkill {
		t.Fatalf("N1 regression: --force deleted user-edited skills/a4sx-mesh/SKILL.md: err=%v got=%q", err, string(got))
	}

	// Case 2: Without install record + --force, user-edited AGENTS.md/SKILL.md are still preserved.
	dir2 := filepath.Join(tmp, "no-rec")
	if err := os.MkdirAll(filepath.Join(dir2, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir2, "skills", "a4sx-mesh"), 0o700); err != nil {
		t.Fatal(err)
	}
	r2 := filepath.Join(dir2, "rules", "AGENTS.md")
	s2 := filepath.Join(dir2, "skills", "a4sx-mesh", "SKILL.md")
	if err := os.WriteFile(r2, []byte(editedRules), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s2, []byte(editedSkill), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: dir2, Force: true}); err != nil {
		t.Fatalf("UninstallAntigravity(no-rec, Force=true): %v", err)
	}
	if got, err := os.ReadFile(r2); err != nil || string(got) != editedRules {
		t.Fatalf("N1 regression (no-rec): --force deleted user-edited rules/AGENTS.md: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(s2); err != nil || string(got) != editedSkill {
		t.Fatalf("N1 regression (no-rec): --force deleted user-edited skills/a4sx-mesh/SKILL.md: err=%v got=%q", err, string(got))
	}
}

func TestInstallKeepsSymlinkedExePathAsGiven(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX exe symlink check")
	}
	tmp := t.TempDir()
	realExe := makeFakeExe(t, tmp)
	linkExe := filepath.Join(tmp, "a4sx-current")
	if err := os.Symlink(realExe, linkExe); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "a4sx-mesh")
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: linkExe}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "mcp_config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), linkExe) {
		t.Fatalf("expected symlinked exe path %q preserved in mcp_config.json, got:\n%s", linkExe, raw)
	}
}

func TestInstallWritesPrivateFilesAtomically(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "a4sx-mesh")
	exe := makeFakeExe(t, tmp)

	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}

	// Verify 0600 file permissions on Unix (kills M4: non-private 0644 write).
	allFiles := append(append([]string(nil), agyPluginFileOrder...), agyInstallRecord)
	if runtime.GOOS != "windows" {
		for _, rel := range allFiles {
			fi, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("Lstat(%s): %v", rel, err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("file %s mode = %04o, want 0600", rel, fi.Mode().Perm())
			}
		}
	}

	// Verify rename-replace atomicity: a hardlink to the prior file must NOT be mutated in place.
	mcpPath := filepath.Join(dir, "mcp_config.json")
	origBytes, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(tmp, "mcp-before.json")
	if err := os.Link(mcpPath, hardlink); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	bin2 := filepath.Join(tmp, "bin2")
	if err := os.MkdirAll(bin2, 0o700); err != nil {
		t.Fatal(err)
	}
	exe2 := makeFakeExe(t, bin2)
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe2, Force: true}); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	linkBytes, err := os.ReadFile(hardlink)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(linkBytes, origBytes) {
		t.Fatalf("install mutated existing file in place instead of atomic rename-replace")
	}

	// Verify no .tmp leftovers anywhere under dir.
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasSuffix(d.Name(), ".tmp") {
			t.Errorf("leftover temp file: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInstallRefusesAndPreservesUnparseableJSON(t *testing.T) {
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)
	broken := []byte("{not valid json")

	for _, name := range []string{"mcp_config.json", "hooks.json", "plugin.json"} {
		for _, force := range []bool{false, true} {
			dir := filepath.Join(tmp, name, "f-"+map[bool]string{false: "0", true: "1"}[force])
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, name)
			if err := os.WriteFile(target, broken, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe, Force: force}); err == nil {
				t.Fatalf("InstallAntigravity(%s, force=%v) should fail on unparseable JSON", name, force)
			}
			got, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(got, broken) {
				t.Fatalf("unparseable %s was altered (force=%v): err=%v got=%q", name, force, err, string(got))
			}
		}
	}
}

func TestInstallRefusesUnsafeExePath(t *testing.T) {
	tmp := t.TempDir()
	_, err := InstallAntigravity(InstallOpts{
		PluginRoot: filepath.Join(tmp, "a4sx-mesh"),
		ExePath:    filepath.Join(tmp, `bad$path`, "a4sx"),
	})
	var pre *PathRefusedError
	if !errors.As(err, &pre) {
		t.Fatalf("expected *PathRefusedError, got %v", err)
	}
}

func TestUninstallAntigravityCleanAndPreservesUnrelated(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	exe := makeFakeExe(t, tmp)

	// Create sibling plugin and cell keys that MUST survive uninstall.
	siblingFile := filepath.Join(home, ".gemini", "config", "plugins", "other-plugin", "plugin.json")
	if err := os.MkdirAll(filepath.Dir(siblingFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingFile, []byte(`{"name":"other-plugin"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "state", "a4sx", "keys", "cell01.key")
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("secret-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Install then cleanly uninstall
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home}); err != nil {
		t.Fatalf("UninstallAntigravity: %v", err)
	}
	if _, err := os.Lstat(res.PluginDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pluginDir to be removed when empty, lstat err=%v", err)
	}
	// Sibling plugin and cell keys must remain intact
	if _, err := os.Stat(siblingFile); err != nil {
		t.Fatalf("sibling plugin was damaged: %v", err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("cell key was damaged: %v", err)
	}
	// Idempotent second uninstall
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home}); err != nil {
		t.Fatalf("second UninstallAntigravity should be no-op, got: %v", err)
	}

	// Install with unrelated MCP server & hook group, then uninstall -> unrelated entries preserved
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(res.PluginDir, "mcp_config.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"a4sx-mesh":{"command":"x"},"keep-me":{"command":"y"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: home}); err != nil {
		t.Fatalf("UninstallAntigravity with unrelated mcp server: %v", err)
	}
	raw, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatalf("mcp_config.json with unrelated server should be preserved: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	srvs, _ := doc["mcpServers"].(map[string]any)
	if _, hasOurs := srvs["a4sx-mesh"]; hasOurs {
		t.Fatalf("a4sx-mesh should have been removed from mcp_config.json: %+v", srvs)
	}
	if _, hasOther := srvs["keep-me"]; !hasOther {
		t.Fatalf("unrelated keep-me server was lost: %+v", srvs)
	}
}

func TestCLIPluginInstallAndUninstall(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "custom-agy-plugin")

	for _, alias := range []string{"antigravity", "agy"} {
		var out, errBuf bytes.Buffer
		rc := RunPluginInstall([]string{"--plugin-root", root, alias}, &out, &errBuf)
		if rc != 0 {
			t.Fatalf("RunPluginInstall(%s) rc=%d stderr=%s", alias, rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "Installed the a4sx plugin for Antigravity") {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
		if _, err := os.Stat(filepath.Join(root, "mcp_config.json")); err != nil {
			t.Fatalf("missing mcp_config.json after %s install: %v", alias, err)
		}

		out.Reset()
		errBuf.Reset()
		rc = RunPluginUninstall([]string{"--plugin-root", root, alias}, &out, &errBuf)
		if rc != 0 {
			t.Fatalf("RunPluginUninstall(%s) rc=%d stderr=%s", alias, rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "Removed the a4sx plugin for Antigravity") {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed after uninstall, err=%v", root, err)
		}
	}

	// Uninstall with a user-edited file reports kept files using TextAgyPluginUninstalledKept.
	var out2, errBuf2 bytes.Buffer
	if rc := RunPluginInstall([]string{"--plugin-root", root, "agy"}, &out2, &errBuf2); rc != 0 {
		t.Fatalf("install for kept-file check failed: rc=%d err=%s", rc, errBuf2.String())
	}
	if err := os.WriteFile(filepath.Join(root, "rules", "AGENTS.md"), []byte("custom\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out2.Reset()
	errBuf2.Reset()
	if rc := RunPluginUninstall([]string{"--plugin-root", root, "agy"}, &out2, &errBuf2); rc != 0 {
		t.Fatalf("uninstall for kept-file check failed: rc=%d err=%s", rc, errBuf2.String())
	}
	if !strings.Contains(out2.String(), "kept user-modified files: rules/AGENTS.md") {
		t.Fatalf("expected kept-files notice in stdout, got %q", out2.String())
	}

	var out, errBuf bytes.Buffer
	if rc := RunPluginInstall([]string{"--source", "https://evil.example", "antigravity"}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected rc=2 for --source flag, got %d", rc)
	}
}

func TestUninstallJSONConfigPropagatesSymlinkError(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "a4sx-mesh")
	outside := filepath.Join(tmp, "outside")
	if err := pf.MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := pf.MkdirPrivate(outside); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "mcp_config.json")
	createDirLinkOrJunction(t, linkPath, outside)

	kept, err := uninstallJSONConfig(dir, "mcp_config.json", map[string]string{"mcp_config.json": "abc"}, true, func(map[string]any) {})
	if err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("uninstallJSONConfig MUST propagate symlink_refused error instead of nil, got kept=%v err=%v", kept, err)
	}
}

func TestFileSHA256NoFollowRejectsOversizedFile(t *testing.T) {
	tmp := t.TempDir()
	big := filepath.Join(tmp, "oversized.dat")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), MaxAttachFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if sum, exists, err := fileSHA256NoFollow(big); err == nil || !strings.Contains(err.Error(), "file_too_large") {
		t.Fatalf("fileSHA256NoFollow MUST reject >MaxAttachFileSize file, got sum=%q exists=%v err=%v", sum, exists, err)
	}
}

func TestUninstallPreCheckAbortsBeforeMutating(t *testing.T) {
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)
	dir := filepath.Join(tmp, "a4sx-mesh")
	outside := filepath.Join(tmp, "outside")
	if err := pf.MkdirPrivate(outside); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(dir, "mcp_config.json")
	mcpBefore, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	// Replace a later-processed target (plugin.json) with a symlink/junction.
	pluginJSON := filepath.Join(dir, "plugin.json")
	if err := os.Remove(pluginJSON); err != nil {
		t.Fatal(err)
	}
	createDirLinkOrJunction(t, pluginJSON, outside)

	if err := UninstallAntigravity(UninstallOpts{PluginRoot: dir}); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("UninstallAntigravity should refuse symlinked plugin.json, got %v", err)
	}
	mcpAfter, err := os.ReadFile(mcpPath)
	if err != nil || !bytes.Equal(mcpAfter, mcpBefore) {
		t.Fatalf("pre-check failed to abort before mutating mcp_config.json: err=%v", err)
	}
}

func TestUninstallKeepsOversizedAndNonRegularFiles(t *testing.T) {
	exe := makeFakeExe(t, t.TempDir())
	bigJSON := append([]byte(`{"pad":"`), append(bytes.Repeat([]byte("x"), MaxAttachFileSize+64), []byte(`"}`)...)...)
	bigMD := bytes.Repeat([]byte("# line\n"), (MaxAttachFileSize/7)+64)

	for _, force := range []bool{false, true} {
		label := "noforce"
		if force {
			label = "force"
		}
		t.Run("hooks_oversized_"+label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(dir, "hooks.json")
			if err := os.WriteFile(hooksPath, bigJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir, Force: force})
			if err != nil {
				t.Fatalf("uninstall failed on >1 MiB hooks.json: %v", err)
			}
			if !strings.Contains(strings.Join(kept, ","), "hooks.json") {
				t.Fatalf("expected hooks.json in kept, got %v", kept)
			}
			if _, err := os.Stat(hooksPath); err != nil {
				t.Fatalf("oversized hooks.json was not preserved: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "mcp_config.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unmodified mcp_config.json should have been removed, err=%v", err)
			}
		})

		t.Run("hooks_directory_"+label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			hooksPath := filepath.Join(dir, "hooks.json")
			if err := os.Remove(hooksPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(hooksPath, 0o700); err != nil {
				t.Fatal(err)
			}
			kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir, Force: force})
			if err != nil {
				t.Fatalf("uninstall failed on directory hooks.json: %v", err)
			}
			if !strings.Contains(strings.Join(kept, ","), "hooks.json") {
				t.Fatalf("expected hooks.json dir in kept, got %v", kept)
			}
			if fi, err := os.Lstat(hooksPath); err != nil || !fi.IsDir() {
				t.Fatalf("directory hooks.json was not preserved: fi=%v err=%v", fi, err)
			}
		})

		t.Run("mcp_config_oversized_"+label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			mcpPath := filepath.Join(dir, "mcp_config.json")
			if err := os.WriteFile(mcpPath, bigJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir, Force: force})
			if err != nil {
				t.Fatalf("uninstall failed on >1 MiB mcp_config.json: %v", err)
			}
			if !strings.Contains(strings.Join(kept, ","), "mcp_config.json") {
				t.Fatalf("expected mcp_config.json in kept, got %v", kept)
			}
			if _, err := os.Stat(mcpPath); err != nil {
				t.Fatalf("oversized mcp_config.json was not preserved: %v", err)
			}
		})

		t.Run("agents_md_oversized_"+label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
				t.Fatal(err)
			}
			agentsPath := filepath.Join(dir, "rules", "AGENTS.md")
			if err := os.WriteFile(agentsPath, bigMD, 0o600); err != nil {
				t.Fatal(err)
			}
			kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir, Force: force})
			if err != nil {
				t.Fatalf("uninstall failed on >1 MiB rules/AGENTS.md: %v", err)
			}
			if !strings.Contains(strings.Join(kept, ","), "rules/AGENTS.md") {
				t.Fatalf("expected rules/AGENTS.md in kept, got %v", kept)
			}
			if _, err := os.Stat(agentsPath); err != nil {
				t.Fatalf("oversized rules/AGENTS.md was not preserved: %v", err)
			}
		})
	}
}

func TestSafeUnlinkRelRefusesNonRegularAndAbsolutePaths(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "root")
	subDir := filepath.Join(root, "sub")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	absTarget := filepath.Join(tmp, "abs.txt")
	if err := os.WriteFile(absTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safeUnlinkRel(root, absTarget); err == nil {
		t.Fatalf("safeUnlinkRel must refuse absolute path %q", absTarget)
	}
	if _, err := os.Stat(absTarget); err != nil {
		t.Fatalf("safeUnlinkRel touched absolute target: %v", err)
	}
	if err := safeUnlinkRel(root, "sub"); err == nil {
		t.Fatalf("safeUnlinkRel must refuse directory target")
	}
	linkTarget := filepath.Join(root, "link")
	createDirLinkOrJunction(t, linkTarget, outside)
	if err := safeUnlinkRel(root, "link"); err == nil {
		t.Fatalf("safeUnlinkRel must refuse symlink/junction target")
	}
}

func TestReadHelpersRefuseLinks(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(tmp, "link.json")
	createDirLinkOrJunction(t, linkPath, outside)

	if _, _, err := readExistingJSONStripBOM(linkPath); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("readExistingJSONStripBOM should refuse link, got %v", err)
	}
	if _, _, err := fileSHA256NoFollow(linkPath); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("fileSHA256NoFollow should refuse link, got %v", err)
	}
	if m := readAttachJSON(linkPath); m != nil {
		t.Fatalf("readAttachJSON should return nil for link, got %v", m)
	}
}

func TestCLIUninstallHooksKeptNoticeDoesNotClaimRemoved(t *testing.T) {
	bigJSON := append([]byte(`{"pad":"`), append(bytes.Repeat([]byte("x"), MaxAttachFileSize+64), []byte(`"}`)...)...)

	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{name: "oversized_hooks", content: bigJSON},
		{name: "invalid_json_hooks", content: []byte("{not-json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "a4sx-mesh")
			var out, errBuf bytes.Buffer
			if rc := RunPluginInstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
				t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
			}
			hooksPath := filepath.Join(root, "hooks.json")
			if err := os.WriteFile(hooksPath, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errBuf.Reset()
			if rc := RunPluginUninstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
				t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
			}
			got := out.String()
			shownHooks := hooksPath
			if runtime.GOOS == "windows" {
				shownHooks = strings.ReplaceAll(shownHooks, "\\", "/")
			}
			wantNote := "a4sx: " + strings.ReplaceAll(TextAgyPluginUninstallHooksKeptNote, "{file}", shownHooks)
			if strings.TrimSpace(got) != wantNote {
				t.Fatalf("expected exact live-hook notice %q, got %q", wantNote, got)
			}
			if strings.Contains(got, "Removed the a4sx plugin") {
				t.Fatalf("output must not claim plugin removed while hooks.json was unchanged: %q", got)
			}
		})
	}

	// Contrast: when hooks.json is valid JSON with an unrelated user hook group, a4sx-mesh-guard IS removed
	// cleanly, so uninstall reports Removed + kept user-modified files (not the still-on notice).
	t.Run("user_hook_preserved_after_stripping_a4sx_guard", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "a4sx-mesh")
		var out, errBuf bytes.Buffer
		if rc := RunPluginInstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
		}
		hooksPath := filepath.Join(root, "hooks.json")
		if err := os.WriteFile(hooksPath, []byte(`{"a4sx-mesh-guard":{},"user-hook":{"PreToolUse":[]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if rc := RunPluginUninstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "Removed the a4sx plugin for Antigravity") || !strings.Contains(got, "hooks.json") {
			t.Fatalf("expected Removed + kept hooks.json after stripping a4sx-mesh-guard, got %q", got)
		}
		if strings.Contains(got, "may still run a4sx") {
			t.Fatalf("must not emit still-on notice when a4sx-mesh-guard was stripped: %q", got)
		}
	})

	// Directory hooks.json cannot hold an active guard, so omit the live-hook notice while still reporting hooks.json kept.
	t.Run("directory_hooks_omits_still_on_notice", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "a4sx-mesh")
		var out, errBuf bytes.Buffer
		if rc := RunPluginInstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
		}
		hooksPath := filepath.Join(root, "hooks.json")
		if err := os.Remove(hooksPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(hooksPath, 0o700); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if rc := RunPluginUninstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
		}
		got := out.String()
		if strings.Contains(got, "may still run a4sx") {
			t.Fatalf("directory hooks.json must not emit live-hook notice: %q", got)
		}
		if !strings.Contains(got, "hooks.json") {
			t.Fatalf("expected hooks.json listed as kept, got %q", got)
		}
	})

	// Oversized hooks.json alongside a user-modified rules/AGENTS.md names BOTH in output.
	t.Run("oversized_hooks_and_modified_agents_md_both_named", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "a4sx-mesh")
		var out, errBuf bytes.Buffer
		if rc := RunPluginInstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
		}
		hooksPath := filepath.Join(root, "hooks.json")
		if err := os.WriteFile(hooksPath, bigJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "rules", "AGENTS.md"), []byte("# custom user rules\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if rc := RunPluginUninstall([]string{"--plugin-root", root, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
		}
		got := out.String()
		shownHooks := hooksPath
		if runtime.GOOS == "windows" {
			shownHooks = strings.ReplaceAll(shownHooks, "\\", "/")
		}
		wantNote := "a4sx: " + strings.ReplaceAll(TextAgyPluginUninstallHooksKeptNote, "{file}", shownHooks)
		if !strings.Contains(got, wantNote) {
			t.Fatalf("expected exact live-hook notice %q in output, got %q", wantNote, got)
		}
		if !strings.Contains(got, "rules/AGENTS.md") {
			t.Fatalf("expected user-modified rules/AGENTS.md named alongside live-hook notice, got %q", got)
		}
		if strings.Contains(got, "Removed the a4sx plugin") {
			t.Fatalf("output must not claim plugin removed while hooks.json was unchanged: %q", got)
		}
	})
}

func TestUserHookInsideA4sxMeshGuardPreservedAcrossInstallAndUninstall(t *testing.T) {
	exe := makeFakeExe(t, t.TempDir())
	normExe := resolveExePath(exe)
	userHookCmd := "echo mine"

	for _, withOtherTopLevel := range []bool{false, true} {
		topLabel := "no_other_top"
		if withOtherTopLevel {
			topLabel = "with_other_top"
		}
		for _, tc := range []struct {
			name      string
			makeHooks func() string
		}{
			{
				name: "foreign_only_inside_guard",
				makeHooks: func() string {
					if withOtherTopLevel {
						return "{\n" +
							"  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"" + userHookCmd + "\"}]}]},\n" +
							"  \"other-top\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo other-top\"}]}]}\n" +
							"}\n"
					}
					return "{\n" +
						"  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"" + userHookCmd + "\"}]}]}\n" +
						"}\n"
				},
			},
			{
				name: "foreign_beside_a4sx_parts_inside_guard",
				makeHooks: func() string {
					guard := "{\n" +
						"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [\n" +
						"      {\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10},\n" +
						"      {\"type\": \"command\", \"command\": \"" + userHookCmd + "\"}\n" +
						"    ]}],\n" +
						"    \"SessionStart\": [{\"hooks\": [\n" +
						"      {\"type\": \"command\", \"command\": \"echo user-start\"},\n" +
						"      {\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}\n" +
						"    ]}],\n" +
						"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
						"  }"
					if withOtherTopLevel {
						return "{\n  \"a4sx-mesh-guard\": " + guard + ",\n  \"other-top\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo other-top\"}]}]}\n}\n"
					}
					return "{\n  \"a4sx-mesh-guard\": " + guard + "\n}\n"
				},
			},
		} {
			t.Run(tc.name+"_"+topLabel, func(t *testing.T) {
				// 1. plugin install preserves user hook inside a4sx-mesh-guard, strips a4sx PreToolUse,
				//    adds/updates a4sx SessionStart/SessionEnd, and is idempotent on second install.
				dir := filepath.Join(t.TempDir(), "a4sx-mesh")
				if err := pf.MkdirPrivate(dir); err != nil {
					t.Fatal(err)
				}
				hooksPath := filepath.Join(dir, "hooks.json")
				if err := os.WriteFile(hooksPath, []byte(tc.makeHooks()), 0o600); err != nil {
					t.Fatal(err)
				}
				res1, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe})
				if err != nil {
					t.Fatalf("InstallAntigravity 1: %v", err)
				}
				if res1.AlreadyInstalled {
					t.Fatalf("expected AlreadyInstalled=false on first install")
				}
				gotAfterInstall, err := os.ReadFile(hooksPath)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(gotAfterInstall), userHookCmd) {
					t.Fatalf("plugin install wiped user hook inside a4sx-mesh-guard:\n%s", gotAfterInstall)
				}
				if strings.Contains(string(gotAfterInstall), "pre-tool-guard") {
					t.Fatalf("plugin install did not strip old a4sx pre-tool-guard:\n%s", gotAfterInstall)
				}
				if !strings.Contains(string(gotAfterInstall), "agy-plugin hook session-start") || !strings.Contains(string(gotAfterInstall), "agy-plugin hook pre-invocation") {
					t.Fatalf("plugin install missing SessionStart/PreInvocation:\n%s", gotAfterInstall)
				}
				if strings.Contains(string(gotAfterInstall), "agy-plugin hook session-end") {
					t.Fatalf("plugin install must not emit SessionEnd:\n%s", gotAfterInstall)
				}
				if withOtherTopLevel && !strings.Contains(string(gotAfterInstall), "echo other-top") {
					t.Fatalf("plugin install lost other-top:\n%s", gotAfterInstall)
				}
				res2, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe})
				if err != nil || !res2.AlreadyInstalled {
					t.Fatalf("second InstallAntigravity should be idempotent, got res=%+v err=%v", res2, err)
				}

				// 2. plugin uninstall strips ONLY a4sx's parts, keeps user hook, and does NOT emit
				//    TextAgyPluginUninstallHooksKeptNote ("may still run a4sx").
				var out, errBuf bytes.Buffer
				if rc := RunPluginUninstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
					t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
				}
				if strings.Contains(out.String(), "may still run a4sx") {
					t.Fatalf("must NOT print TextAgyPluginUninstallHooksKeptNote when zero a4sx commands remain: %q", out.String())
				}
				if !strings.Contains(out.String(), "Removed the a4sx plugin for Antigravity") || !strings.Contains(out.String(), "hooks.json") {
					t.Fatalf("expected Removed + kept hooks.json, got %q", out.String())
				}
				gotAfterUninstall, err := os.ReadFile(hooksPath)
				if err != nil {
					t.Fatalf("hooks.json should survive with user hook: %v", err)
				}
				if !strings.Contains(string(gotAfterUninstall), userHookCmd) {
					t.Fatalf("plugin uninstall wiped user hook inside a4sx-mesh-guard:\n%s", gotAfterUninstall)
				}
				if strings.Contains(string(gotAfterUninstall), "agy-plugin") {
					t.Fatalf("plugin uninstall left a4sx hooks behind:\n%s", gotAfterUninstall)
				}
				if withOtherTopLevel && !strings.Contains(string(gotAfterUninstall), "echo other-top") {
					t.Fatalf("plugin uninstall lost other-top:\n%s", gotAfterUninstall)
				}
				if tc.name == "foreign_beside_a4sx_parts_inside_guard" && !strings.Contains(string(gotAfterUninstall), "echo user-start") {
					t.Fatalf("plugin uninstall lost user-start SessionStart hook:\n%s", gotAfterUninstall)
				}

				// 3. Direct plugin uninstall when hooks.json ALREADY has ONLY user's hook (zero a4sx commands):
				//    must NOT emit TextAgyPluginUninstallHooksKeptNote!
				dir3 := filepath.Join(t.TempDir(), "a4sx-mesh-only")
				if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir3, ExePath: exe}); err != nil {
					t.Fatal(err)
				}
				hooksPath3 := filepath.Join(dir3, "hooks.json")
				onlyUser := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"" + userHookCmd + "\"}]}]}\n}\n"
				if err := os.WriteFile(hooksPath3, []byte(onlyUser), 0o600); err != nil {
					t.Fatal(err)
				}
				out.Reset()
				errBuf.Reset()
				if rc := RunPluginUninstall([]string{"--plugin-root", dir3, "antigravity"}, &out, &errBuf); rc != 0 {
					t.Fatalf("RunPluginUninstall (foreign-only) rc=%d err=%s", rc, errBuf.String())
				}
				if strings.Contains(out.String(), "may still run a4sx") {
					t.Fatalf("foreign-only hooks.json must NOT print TextAgyPluginUninstallHooksKeptNote: %q", out.String())
				}
				if got3, _ := os.ReadFile(hooksPath3); string(got3) != onlyUser {
					t.Fatalf("foreign-only hooks.json should remain untouched:\ngot:  %q\nwant: %q", string(got3), onlyUser)
				}
			})
		}
	}

	// Contrast: modified hook inside a4sx-mesh-guard that STILL invokes a4sx MUST emit TextAgyPluginUninstallHooksKeptNote.
	t.Run("modified_hook_still_running_a4sx_emits_kept_note", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(dir, "hooks.json")
		wrapped := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"env A=1 \\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n}\n"
		if err := os.WriteFile(hooksPath, []byte(wrapped), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if rc := RunPluginUninstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
		}
		if !strings.Contains(out.String(), "may still run a4sx") {
			t.Fatalf("expected TextAgyPluginUninstallHooksKeptNote when custom hook still runs a4sx, got %q", out.String())
		}
	})
}

func TestPluginInstallFailClosedOnUnexpectedGuardShapes(t *testing.T) {
	exe := makeFakeExe(t, t.TempDir())
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{
			name: "guard_group_is_list",
			raw:  "{\n  \"a4sx-mesh-guard\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"echo keep\"}]}]\n}\n",
		},
		{
			name: "session_start_is_object",
			raw:  "{\n  \"a4sx-mesh-guard\": {\n    \"SessionStart\": {\"hooks\": [{\"type\": \"command\", \"command\": \"echo keep\"}]}\n  }\n}\n",
		},
		{
			name: "session_end_is_object",
			raw:  "{\n  \"a4sx-mesh-guard\": {\n    \"SessionEnd\": {\"hooks\": [{\"type\": \"command\", \"command\": \"echo keep\"}]}\n  }\n}\n",
		},
		{
			name: "pre_tool_use_is_object",
			raw:  "{\n  \"a4sx-mesh-guard\": {\n    \"PreToolUse\": {\"hooks\": [{\"type\": \"command\", \"command\": \"echo keep\"}]}\n  }\n}\n",
		},
	} {
		for _, force := range []bool{false, true} {
			t.Run(tc.name+"_force_"+map[bool]string{false: "0", true: "1"}[force], func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "a4sx-mesh")
				if err := pf.MkdirPrivate(dir); err != nil {
					t.Fatal(err)
				}
				hooksPath := filepath.Join(dir, "hooks.json")
				if err := os.WriteFile(hooksPath, []byte(tc.raw), 0o600); err != nil {
					t.Fatal(err)
				}

				_, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe, Force: force})
				var blocked *HookUpdateBlockedError
				if !errors.As(err, &blocked) || blocked.EntryConfirmed || !errors.Is(err, errUnexpectedHooksShape) {
					t.Fatalf("InstallAntigravity(%s): expected *HookUpdateBlockedError(EntryConfirmed=false, errUnexpectedHooksShape), got %v", tc.name, err)
				}
				if got, _ := os.ReadFile(hooksPath); string(got) != tc.raw {
					t.Fatalf("InstallAntigravity(%s) modified hooks.json:\ngot:\n%s\nwant:\n%s", tc.name, got, tc.raw)
				}

				args := []string{"--plugin-root", dir, "antigravity"}
				if force {
					args = append([]string{"--force"}, args...)
				}
				var out, errBuf bytes.Buffer
				if rc := RunPluginInstall(args, &out, &errBuf); rc == 0 {
					t.Fatalf("RunPluginInstall(%s) returned rc=0, want non-zero; out=%q err=%q", tc.name, out.String(), errBuf.String())
				}
				if strings.TrimSpace(errBuf.String()) == "" {
					t.Fatalf("RunPluginInstall(%s) wrote empty stderr on refusal", tc.name)
				}
				if got, _ := os.ReadFile(hooksPath); string(got) != tc.raw {
					t.Fatalf("RunPluginInstall(%s) modified hooks.json:\ngot:\n%s\nwant:\n%s", tc.name, got, tc.raw)
				}
			})
		}
	}
}

func TestPluginUninstallSiblingBinaryInSameDirNoFalseStillRunsNote(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, binDir)
	mylint := filepath.Join(binDir, "mylint")
	if err := os.WriteFile(mylint, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mylintNorm := strings.ReplaceAll(mylint, "\\", "/")
	exeNorm := resolveExePath(exe)

	dir := filepath.Join(tmp, "a4sx-mesh")
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath := filepath.Join(dir, "hooks.json")
	withSibling := "{\n" +
		"  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exeNorm + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + mylintNorm + "\\\" --check\"}]}]\n" +
		"  },\n" +
		"  \"user-linter\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + mylintNorm + "\\\" --fast\"}]}]\n" +
		"  }\n" +
		"}\n"
	if err := os.WriteFile(hooksPath, []byte(withSibling), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := RunPluginUninstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
		t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
	}
	if strings.Contains(out.String(), "may still run a4sx") {
		t.Fatalf("sibling binary %q in same dir as a4sx triggered false HooksKeptNote: %q", mylintNorm, out.String())
	}
	got, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("hooks.json should survive with user mylint hooks: %v", err)
	}
	if !strings.Contains(string(got), mylintNorm) || strings.Contains(string(got), "agy-plugin") {
		t.Fatalf("unexpected hooks.json after uninstall:\n%s", got)
	}

	// Contrast: a user hook running the actual a4sx binary in ~/.local/bin MUST still trigger HooksKeptNote.
	dir2 := filepath.Join(tmp, "a4sx-mesh-contrast")
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir2, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath2 := filepath.Join(dir2, "hooks.json")
	withActualA4sx := "{\n" +
		"  \"user-wrapper\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exeNorm + "\\\" version\"}]}]\n" +
		"  }\n" +
		"}\n"
	if err := os.WriteFile(hooksPath2, []byte(withActualA4sx), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunPluginUninstall([]string{"--plugin-root", dir2, "antigravity"}, &out, &errBuf); rc != 0 {
		t.Fatalf("RunPluginUninstall (contrast) rc=%d err=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "may still run a4sx") {
		t.Fatalf("expected HooksKeptNote when user hook invokes actual a4sx binary, got %q", out.String())
	}
}

func TestForceUninstallWithoutRecordAcceptsBothLegacyAndRenderedSkillMD(t *testing.T) {
	for _, tc := range []struct {
		name     string
		override string
		wantKept bool
	}{
		{"rendered_full_path_skill_removed", "", false},
		{"legacy_bare_skill_removed", PluginSkillMD, false},
		{"user_edited_skill_kept", "# custom user edits\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pluginDir := filepath.Join(t.TempDir(), "a4sx-mesh")
			if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir}); err != nil {
				t.Fatalf("InstallAntigravity: %v", err)
			}
			skillPath := filepath.Join(pluginDir, "skills", "a4sx-mesh", "SKILL.md")
			if tc.override != "" {
				if err := os.WriteFile(skillPath, []byte(tc.override), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// Simulate missing install record.
			if err := os.Remove(filepath.Join(pluginDir, agyInstallRecord)); err != nil {
				t.Fatal(err)
			}
			err := UninstallAntigravity(UninstallOpts{PluginRoot: pluginDir, Force: true})
			if err != nil {
				t.Fatalf("UninstallAntigravity(Force): %v", err)
			}
			_, statErr := os.Stat(skillPath)
			if tc.wantKept {
				if statErr != nil {
					t.Fatalf("expected user-edited SKILL.md to be kept, statErr=%v", statErr)
				}
			} else {
				if !os.IsNotExist(statErr) {
					t.Fatalf("expected SKILL.md to be removed without record under --force, statErr=%v", statErr)
				}
			}
		})
	}
}

func TestInstallAntigravityCreatesBackupOnExistingJSONChange(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))

	t.Run("fresh_install_no_backups", func(t *testing.T) {
		pluginDir := filepath.Join(t.TempDir(), "a4sx-mesh")
		res, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir})
		if err != nil {
			t.Fatalf("InstallAntigravity: %v", err)
		}
		if len(res.Backups) != 0 {
			t.Fatalf("expected no backups on fresh install, got %v", res.Backups)
		}
		matches, err := filepath.Glob(filepath.Join(pluginDir, "*.bak.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) != 0 {
			t.Fatalf("expected zero .bak files on fresh install, got %v", matches)
		}
	})

	t.Run("existing_json_backed_up_and_idempotent_rerun_creates_none", func(t *testing.T) {
		pluginDir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if err := os.MkdirAll(pluginDir, 0o700); err != nil {
			t.Fatal(err)
		}
		seeds := map[string][]byte{
			"plugin.json":     []byte(`{"name":"a4sx-mesh","custom":"keep-manifest"}` + "\n"),
			"mcp_config.json": []byte(`{"mcpServers":{"other":{"command":"other-bin"}}}` + "\n"),
			"hooks.json":      []byte(`{"other-hook":{"SessionStart":[]}}` + "\n"),
		}
		for name, data := range seeds {
			if err := os.WriteFile(filepath.Join(pluginDir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		res, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir})
		if err != nil {
			t.Fatalf("InstallAntigravity over existing JSON: %v", err)
		}
		if len(res.Backups) != 3 {
			t.Fatalf("expected 3 backup paths, got %v", res.Backups)
		}
		for name, want := range seeds {
			matches, err := filepath.Glob(filepath.Join(pluginDir, name+".bak.*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 1 {
				t.Fatalf("expected 1 backup for %s, got %v", name, matches)
			}
			got, err := os.ReadFile(matches[0])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("backup %s bytes mismatch:\ngot:  %q\nwant: %q", matches[0], got, want)
			}
		}

		// Idempotent re-run must not create any additional backup files.
		res2, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir})
		if err != nil {
			t.Fatalf("second InstallAntigravity: %v", err)
		}
		if !res2.AlreadyInstalled {
			t.Fatalf("expected AlreadyInstalled=true on idempotent re-run")
		}
		if len(res2.Backups) != 0 {
			t.Fatalf("expected no backups on idempotent re-run, got %v", res2.Backups)
		}
		allBaks, err := filepath.Glob(filepath.Join(pluginDir, "*.bak.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(allBaks) != 3 {
			t.Fatalf("expected still 3 backup files after idempotent re-run, got %v", allBaks)
		}
	})
}

func TestInstallAntigravityOpLockRejectsConcurrent(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	pluginDir := filepath.Join(t.TempDir(), "a4sx-mesh")

	unlock, err := acquireAgyOpLock(pluginDir)
	if err != nil {
		t.Fatalf("acquireAgyOpLock: %v", err)
	}
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir}); err == nil || !strings.Contains(err.Error(), "lock_held") {
		unlock()
		t.Fatalf("expected lock_held from InstallAntigravity, got %v", err)
	}
	if _, statErr := os.Lstat(pluginDir); !os.IsNotExist(statErr) {
		unlock()
		t.Fatalf("expected pluginDir not created while locked, statErr=%v", statErr)
	}
	unlock()

	if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir}); err != nil {
		t.Fatalf("InstallAntigravity after unlock: %v", err)
	}

	unlock, err = acquireAgyOpLock(pluginDir)
	if err != nil {
		t.Fatalf("re-acquireAgyOpLock: %v", err)
	}
	if _, err := uninstallAntigravityDetailed(UninstallOpts{PluginRoot: pluginDir}); err == nil || !strings.Contains(err.Error(), "lock_held") {
		unlock()
		t.Fatalf("expected lock_held from uninstallAntigravityDetailed, got %v", err)
	}
	if _, statErr := os.Lstat(pluginDir); statErr != nil {
		unlock()
		t.Fatalf("expected pluginDir preserved while locked, statErr=%v", statErr)
	}
	unlock()
}

func TestUninstallAntigravityLeavesNoLockFileInPluginDir(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	pluginDir := filepath.Join(t.TempDir(), "a4sx-mesh")

	if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: pluginDir}); err != nil {
		t.Fatalf("UninstallAntigravity: %v", err)
	}
	if _, err := os.Lstat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected pluginDir completely removed, err=%v", err)
	}
	_, lockPath, _ := agyOpLockPath(pluginDir)
	if lockPath == "" {
		t.Fatal("expected non-empty lockPath")
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected lock file under state dir (%s): %v", lockPath, err)
	}
}
