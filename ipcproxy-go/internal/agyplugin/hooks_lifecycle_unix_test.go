//go:build !windows

package agyplugin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRemoveGuardHookFIFODoesNotHang(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a4sx-mesh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "hooks.json")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := RemoveGuardHook(RemoveGuardHookOpts{PluginRoot: dir})
		done <- err
	}()

	select {
	case err := <-done:
		var blocked *HookUpdateBlockedError
		if !errors.As(err, &blocked) || blocked.File != fifoPath {
			t.Fatalf("expected HookUpdateBlockedError(%s) for FIFO, got %v", fifoPath, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("RemoveGuardHook hung on FIFO at %s!", fifoPath)
	}
}

func TestOwnSymlinkChainAndForeignSymlinkRefusalUnix(t *testing.T) {
	tmp := t.TempDir()

	// Case 1: Person never used Antigravity, ~/.gemini is an own-owned symlink to dotfiles/gemini (no hooks.json) -> NO block!
	dotfiles := filepath.Join(tmp, "dotfiles-gemini")
	if err := os.MkdirAll(dotfiles, 0o700); err != nil {
		t.Fatal(err)
	}
	home1 := filepath.Join(tmp, "home1")
	if err := os.MkdirAll(home1, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dotfiles, filepath.Join(home1, ".gemini")); err != nil {
		t.Fatal(err)
	}
	res1, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home1})
	if err != nil || res1.Removed {
		t.Fatalf("expected clean no-op when symlinked ~/.gemini has no hooks.json; got res=%+v err=%v", res1, err)
	}

	// Case 2: Own-owned symlink at hooks.json -> NEVER writes behind link; stops with HookJunctionBlockedError
	// while our entry is present, then proceeds cleanly once user removes it (symlink & target preserved)!
	exe := makeFakeExe(t, tmp)
	targetDir := filepath.Join(tmp, "target-hooks")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realHooks := filepath.Join(targetDir, "hooks.json")
	rawHooks := "{\n" +
		"  \"a4sx-mesh-guard\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exe + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}]\n" +
		"  },\n" +
		"  \"other-guard\": {\"keep\": true}\n" +
		"}\n"
	if err := os.WriteFile(realHooks, []byte(rawHooks), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realHooks, 0o640); err != nil {
		t.Fatal(err)
	}
	home2 := filepath.Join(tmp, "home2")
	pluginDir2 := filepath.Join(home2, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksLink := filepath.Join(pluginDir2, "hooks.json")
	if err := os.Symlink(realHooks, hooksLink); err != nil {
		t.Fatal(err)
	}

	_, err = RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home2, UninstallDir: tmp})
	var jb *HookJunctionBlockedError
	if !errors.As(err, &jb) || jb.Uncheckable || jb.Dir != hooksLink {
		t.Fatalf("expected HookJunctionBlockedError(Uncheckable=false, %s), got %v", hooksLink, err)
	}
	// Symlink and target file must be completely untouched!
	if lfi, lerr := os.Lstat(hooksLink); lerr != nil || lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected hooks.json symlink preserved, lstat err=%v", lerr)
	}
	if gotTarget, _ := os.ReadFile(realHooks); string(gotTarget) != rawHooks {
		t.Fatalf("target hooks.json was modified behind symlink!")
	}
	// After user deletes a4sx-mesh-guard by hand -> RemoveGuardHook proceeds cleanly with BehindLink=true!
	afterManual := "{\n  \"other-guard\": {\"keep\": true}\n}\n"
	if err := os.WriteFile(realHooks, []byte(afterManual), 0o640); err != nil {
		t.Fatal(err)
	}
	res2, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home2, UninstallDir: tmp})
	if err != nil || !res2.BehindLink || res2.Removed {
		t.Fatalf("expected clean proceed behind symlink after manual removal, got res=%+v err=%v", res2, err)
	}

	// Case 3: Foreign-owned symlink at hooks.json -> REFUSED with HookJunctionBlockedError(Uncheckable=true) wrapping errForeignSymlink!
	origHookCheck := symlinkOwnerCheckFunc
	symlinkOwnerCheckFunc = func(p string, _ uint32, _ map[uint32]bool) bool {
		return p != hooksLink
	}
	t.Cleanup(func() { symlinkOwnerCheckFunc = origHookCheck })

	_, err = RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home2, UninstallDir: tmp})
	if !errors.As(err, &jb) || !jb.Uncheckable || !errors.Is(err, errForeignSymlink) {
		t.Fatalf("expected uncheckable HookJunctionBlockedError wrapping errForeignSymlink, got %v", err)
	}
}

func TestPreserveOwnerUIDGIDAndModeAsRootForHooksAndMCP(t *testing.T) {
	tmp := t.TempDir()
	dlDir := filepath.Join(tmp, "downloads")
	instDir := filepath.Join(tmp, "installed")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dlExe := makeFakeExe(t, dlDir)
	instExe := makeFakeExe(t, instDir)

	home := filepath.Join(tmp, "home")
	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: dlExe})
	if err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(res.PluginDir, "hooks.json")
	mcpPath := filepath.Join(res.PluginDir, "mcp_config.json")

	// Add a foreign MCP server so mcp_config.json is rewritten (not deleted) on plugin cleanup too.
	mcpWithOther := "{\n  \"mcpServers\": {\n    \"a4sx-mesh\": {\n      \"command\": " + mustJSONString(t, resolveExePath(dlExe)) + ",\n      \"args\": [\"agy-plugin\", \"mcp\"],\n      \"env\": {}\n    },\n    \"other-srv\": {\"command\": \"/bin/other\", \"args\": []}\n  }\n}\n"
	if err := os.WriteFile(mcpPath, []byte(mcpWithOther), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hooksPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mcpPath, 0o640); err != nil {
		t.Fatal(err)
	}

	var stH unix.Stat_t
	if err := unix.Stat(hooksPath, &stH); err != nil {
		t.Fatal(err)
	}
	wantUID, wantGID := int(stH.Uid), int(stH.Gid)

	// Simulate running as root (euid == 0) and record every fchown call!
	origEuid := geteuidFunc
	origFchown := fchownFunc
	type chownCall struct{ uid, gid int }
	var chowns []chownCall
	geteuidFunc = func() int { return 0 }
	fchownFunc = func(_ int, uid, gid int) error {
		chowns = append(chowns, chownCall{uid, gid})
		return nil
	}
	t.Cleanup(func() {
		geteuidFunc = origEuid
		fchownFunc = origFchown
	})

	// 1. Refresh both hooks.json AND mcp_config.json as simulated root.
	refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir:      home,
		ExePath:      instExe,
		ReplacedExes: []string{dlExe},
	})
	if err != nil || !refRes.Updated || !refRes.MCPUpdated {
		t.Fatalf("RefreshGuardHookExePath as root: res=%+v err=%v", refRes, err)
	}
	if len(chowns) < 2 {
		t.Fatalf("expected fchown called for hooks.json and mcp_config.json, got %+v", chowns)
	}
	for _, c := range chowns {
		if c.uid != wantUID || c.gid != wantGID {
			t.Fatalf("fchown got (%d,%d), want (%d,%d)", c.uid, c.gid, wantUID, wantGID)
		}
	}
	if fi, _ := os.Stat(hooksPath); fi.Mode().Perm() != 0o640 {
		t.Fatalf("hooks.json mode = %04o, want 0640", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(mcpPath); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mcp_config.json mode = %04o, want 0640", fi.Mode().Perm())
	}

	// 2. RemoveGuardHook + CleanupPluginAfterGuardRemoval rewriting mcp_config.json as simulated root.
	chowns = nil
	rmRes, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	if err != nil || !rmRes.Removed {
		t.Fatalf("RemoveGuardHook as root: res=%+v err=%v", rmRes, err)
	}
	if len(chowns) != 1 || chowns[0].uid != wantUID || chowns[0].gid != wantGID {
		t.Fatalf("expected 1 fchown(%d,%d) for hooks.json remove, got %+v", wantUID, wantGID, chowns)
	}

	chowns = nil
	if _, err := CleanupPluginAfterGuardRemoval(UninstallOpts{HomeDir: home}, rmRes.EmptyMatchedRecord, instDir, nil); err != nil {
		t.Fatalf("CleanupPluginAfterGuardRemoval as root: %v", err)
	}
	if len(chowns) != 1 || chowns[0].uid != wantUID || chowns[0].gid != wantGID {
		t.Fatalf("expected 1 fchown(%d,%d) for mcp_config.json rewrite on uninstall, got %+v", wantUID, wantGID, chowns)
	}
	if fi, _ := os.Stat(mcpPath); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mcp_config.json mode after uninstall rewrite = %04o, want 0640", fi.Mode().Perm())
	}
}

func TestDanglingAndLoopSymlinkUncheckableUnix(t *testing.T) {
	// Dangling symlink at ~/.gemini -> STOP with HookJunctionBlockedError(Uncheckable=true)!
	t.Run("dangling", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(home, ".gemini")
		if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), linkDir); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable || jb.Dir != linkDir {
			t.Fatalf("expected uncheckable HookJunctionBlockedError(%s), got %v", linkDir, err)
		}
	})

	// Symlink loop -> STOP with HookJunctionBlockedError(Uncheckable=true)!
	t.Run("loop", func(t *testing.T) {
		tmp := t.TempDir()
		loopA := filepath.Join(tmp, "loopA")
		loopB := filepath.Join(tmp, "loopB")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(home, ".gemini")
		if err := os.Symlink(loopA, linkDir); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable || jb.Dir != linkDir {
			t.Fatalf("expected uncheckable HookJunctionBlockedError(%s) on loop, got %v", linkDir, err)
		}
	})
}

func TestQuietStartupCleanupRootOwnershipCheck(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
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

	origEuid := euidFn
	origUID := fileUIDFunc
	euidFn = func() int { return 0 }
	fileUIDFunc = func(_ os.FileInfo) (uint32, bool) { return 1000, true }
	t.Cleanup(func() {
		euidFn = origEuid
		fileUIDFunc = origUID
	})

	// Running as root against a non-root-owned home/plugin dir skips hooks.json without touching it.
	CleanupLegacyPreToolGuardQuiet(home)
	got, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != legacy {
		t.Fatalf("expected non-root hooks.json to remain untouched when running as root:\ngot:  %s\nwant: %s", got, legacy)
	}

	// Running as root against a root-owned home/plugin dir proceeds with cleanup.
	fileUIDFunc = func(_ os.FileInfo) (uint32, bool) { return 0, true }
	CleanupLegacyPreToolGuardQuiet(home)
	gotAfter, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotAfter), "pre-tool-guard") || !strings.Contains(string(gotAfter), "session-start") {
		t.Fatalf("expected root-owned hooks.json cleanup to remove PreToolUse and keep SessionStart:\n%s", gotAfter)
	}
}

func TestRefreshGuardAndMCPRootOwnershipCheck(t *testing.T) {
	tmp := t.TempDir()
	dlDir := filepath.Join(tmp, "dl")
	instDir := filepath.Join(tmp, "inst")
	home := filepath.Join(tmp, "home")
	for _, d := range []string{dlDir, instDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dlExe := makeFakeExe(t, dlDir)
	instExe := makeFakeExe(t, instDir)

	res, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: dlExe})
	if err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(res.PluginDir, "hooks.json")
	mcpPath := filepath.Join(res.PluginDir, "mcp_config.json")
	legacyHooks := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(dlExe) + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(legacyHooks), 0o600); err != nil {
		t.Fatal(err)
	}
	origMCP, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}

	origEuid := euidFn
	origUID := fileUIDFunc
	euidFn = func() int { return 0 }
	fileUIDFunc = func(_ os.FileInfo) (uint32, bool) { return 1000, true }
	t.Cleanup(func() {
		euidFn = origEuid
		fileUIDFunc = origUID
	})

	// Running as root against a non-root-owned plugin dir skips both hooks.json and mcp_config.json.
	refRes, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir:      home,
		ExePath:      instExe,
		ReplacedExes: []string{dlExe},
	})
	if err != nil || !refRes.Skipped || refRes.Updated || refRes.MCPUpdated {
		t.Fatalf("expected skipped refresh for non-root dir when root, got res=%+v err=%v", refRes, err)
	}
	if gotHooks, _ := os.ReadFile(hooksPath); string(gotHooks) != legacyHooks {
		t.Fatalf("hooks.json was modified for non-root dir when running as root")
	}
	if gotMCP, _ := os.ReadFile(mcpPath); !bytes.Equal(gotMCP, origMCP) {
		t.Fatalf("mcp_config.json was modified for non-root dir when running as root")
	}

	// Direct refreshMCPConfigFile also skips non-root-owned plugin dir when running as root.
	mcpUpdated, mcpErr := refreshMCPConfigFile(res.PluginDir, home, resolveExePath(instExe), []string{dlExe})
	if mcpErr != nil || mcpUpdated {
		t.Fatalf("expected refreshMCPConfigFile skip for non-root dir, got updated=%v err=%v", mcpUpdated, mcpErr)
	}
	if gotMCP, _ := os.ReadFile(mcpPath); !bytes.Equal(gotMCP, origMCP) {
		t.Fatalf("refreshMCPConfigFile modified non-root mcp_config.json")
	}

	// When the plugin dir is root-owned, RefreshGuardHookExePath updates both files normally.
	fileUIDFunc = func(_ os.FileInfo) (uint32, bool) { return 0, true }
	refRoot, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir:      home,
		ExePath:      instExe,
		ReplacedExes: []string{dlExe},
	})
	if err != nil || !refRoot.Updated || !refRoot.MCPUpdated {
		t.Fatalf("expected root-owned refresh to update hooks and mcp_config, got res=%+v err=%v", refRoot, err)
	}
	if gotHooks, _ := os.ReadFile(hooksPath); strings.Contains(string(gotHooks), "pre-tool-guard") || !strings.Contains(string(gotHooks), resolveExePath(instExe)) {
		t.Fatalf("unexpected hooks.json after root-owned refresh:\n%s", gotHooks)
	}
	if gotMCP, _ := os.ReadFile(mcpPath); !strings.Contains(string(gotMCP), resolveExePath(instExe)) {
		t.Fatalf("unexpected mcp_config.json after root-owned refresh:\n%s", gotMCP)
	}
}

func TestUnixResolveHooksFileSkipsDarwinRootAlias(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "private-tmp")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(tmp, "alias-tmp")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(aliasDir, "hooks.json")
	if err := os.WriteFile(filepath.Join(realDir, "hooks.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without darwin root alias match, aliasDir is classified as BehindLink.
	info, err := resolveHooksFileForUninstall(hooksPath, aliasDir)
	if err != nil {
		t.Fatalf("resolveHooksFileForUninstall err = %v", err)
	}
	if !info.BehindLink {
		t.Fatalf("expected BehindLink=true for ordinary symlink stopAt, got %+v", info)
	}

	orig := darwinRootAliasCheckFn
	darwinRootAliasCheckFn = func(cur string, fi os.FileInfo) bool {
		return cur == filepath.Clean(aliasDir) && fi != nil && fi.Mode()&os.ModeSymlink != 0
	}
	t.Cleanup(func() { darwinRootAliasCheckFn = orig })

	// With verified darwin root alias match, aliasDir is NOT classified as BehindLink.
	info2, err := resolveHooksFileForUninstall(hooksPath, aliasDir)
	if err != nil {
		t.Fatalf("resolveHooksFileForUninstall with darwin alias err = %v", err)
	}
	if !info2.Exists || info2.BehindLink {
		t.Fatalf("expected Exists=true, BehindLink=false for darwin root alias, got %+v", info2)
	}
}
