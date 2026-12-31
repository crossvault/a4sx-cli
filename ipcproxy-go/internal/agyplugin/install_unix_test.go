//go:build !windows

package agyplugin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func countOpenFDsLinux(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd: %v", err)
	}
	return len(ents)
}

func TestSafeUnlinkRelMultiSegmentNoFDLeakOrDoubleClose(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "a4sx-mesh")
	if err := os.MkdirAll(filepath.Join(root, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "skills", "a4sx-mesh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(root, "skills", "a4sx-mesh", "keep.txt")
	if err := os.WriteFile(keepFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Hold an open sentinel file descriptor across repeated multi-segment unlinks
	// to prove no double-close corrupts another live FD.
	sentinelPath := filepath.Join(tmp, "sentinel.txt")
	if err := os.WriteFile(sentinelPath, []byte("sentinel-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	sentinel, err := os.Open(sentinelPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sentinel.Close()

	// Warm up once before measuring /proc/self/fd baseline.
	rulesFile := filepath.Join(root, "rules", "AGENTS.md")
	skillFile := filepath.Join(root, "skills", "a4sx-mesh", "SKILL.md")
	if err := os.WriteFile(rulesFile, []byte("r"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safeUnlinkRel(root, "rules/AGENTS.md"); err != nil {
		t.Fatalf("warmup safeUnlinkRel: %v", err)
	}

	var beforeFDs int
	if runtime.GOOS == "linux" {
		beforeFDs = countOpenFDsLinux(t)
	}

	for i := 0; i < 20; i++ {
		if err := os.WriteFile(rulesFile, []byte("rules"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(skillFile, []byte("skill"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := safeUnlinkRel(root, "rules/AGENTS.md"); err != nil {
			t.Fatalf("iter %d safeUnlinkRel(rules/AGENTS.md): %v", i, err)
		}
		if err := safeUnlinkRel(root, "skills/a4sx-mesh/SKILL.md"); err != nil {
			t.Fatalf("iter %d safeUnlinkRel(skills/a4sx-mesh/SKILL.md): %v", i, err)
		}
		if _, err := os.Lstat(rulesFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("iter %d rules/AGENTS.md still exists: %v", i, err)
		}
		if _, err := os.Lstat(skillFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("iter %d skills/a4sx-mesh/SKILL.md still exists: %v", i, err)
		}
	}

	if runtime.GOOS == "linux" {
		afterFDs := countOpenFDsLinux(t)
		if afterFDs > beforeFDs {
			t.Fatalf("safeUnlinkRel leaked FDs: before=%d after=%d (delta=%d)", beforeFDs, afterFDs, afterFDs-beforeFDs)
		}
	}

	buf := make([]byte, 32)
	n, err := sentinel.ReadAt(buf, 0)
	if err != nil && n == 0 {
		t.Fatalf("sentinel FD corrupted after safeUnlinkRel loop: %v", err)
	}
	if string(buf[:n]) != "sentinel-ok" {
		t.Fatalf("sentinel FD read %q, want sentinel-ok", string(buf[:n]))
	}
	if got, err := os.ReadFile(keepFile); err != nil || string(got) != "keep" {
		t.Fatalf("sibling file damaged: err=%v got=%q", err, string(got))
	}

	// Reject absolute and traversal paths, and refuse non-regular targets (directory and symlink).
	for _, bad := range []string{"/etc/passwd", "../escape", "."} {
		if err := safeUnlinkRel(root, bad); err == nil {
			t.Fatalf("safeUnlinkRel(%q) should fail", bad)
		}
	}
	if err := safeUnlinkRel(root, "rules"); err == nil {
		t.Fatalf("safeUnlinkRel on directory target should fail")
	}
	linkLeaf := filepath.Join(root, "rules", "link.md")
	if err := os.Symlink(sentinelPath, linkLeaf); err != nil {
		t.Fatal(err)
	}
	if err := safeUnlinkRel(root, "rules/link.md"); err == nil {
		t.Fatalf("safeUnlinkRel on symlink leaf should fail")
	}
	if _, err := os.Lstat(linkLeaf); err != nil {
		t.Fatalf("safeUnlinkRel removed symlink leaf: %v", err)
	}
	if err := safeUnlinkRel(root, "nonexistent/sub/file.txt"); err != nil {
		t.Fatalf("safeUnlinkRel on missing intermediate dir should return nil, got %v", err)
	}
}

func TestUnixReadHelpersRefuseFileSymlinks(t *testing.T) {
	tmp := t.TempDir()
	realJSON := filepath.Join(tmp, "real.json")
	if err := os.WriteFile(realJSON, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link.json")
	if err := os.Symlink(realJSON, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readExistingJSONStripBOM(link); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("readExistingJSONStripBOM should refuse file symlink, got %v", err)
	}
	if _, _, err := fileSHA256NoFollow(link); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("fileSHA256NoFollow should refuse file symlink, got %v", err)
	}
	if m := readAttachJSON(link); m != nil {
		t.Fatalf("readAttachJSON should return nil for file symlink, got %v", m)
	}
}

func TestUnixFIFONonBlockingRefusal(t *testing.T) {
	tmp := t.TempDir()
	pluginDir := filepath.Join(tmp, "a4sx-mesh")
	if err := os.MkdirAll(filepath.Join(pluginDir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}

	fifoPlugin := filepath.Join(pluginDir, "plugin.json")
	if err := unix.Mkfifo(fifoPlugin, 0o600); err != nil {
		t.Fatalf("mkfifo plugin.json: %v", err)
	}
	fifoRules := filepath.Join(pluginDir, "rules", "AGENTS.md")
	if err := unix.Mkfifo(fifoRules, 0o600); err != nil {
		t.Fatalf("mkfifo AGENTS.md: %v", err)
	}
	fifoAttach := filepath.Join(tmp, "sessions.json")
	if err := unix.Mkfifo(fifoAttach, 0o600); err != nil {
		t.Fatalf("mkfifo sessions.json: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		if _, _, err := readExistingJSONStripBOM(fifoPlugin); err == nil || !strings.Contains(err.Error(), "not_regular_file") {
			done <- errors.New("readExistingJSONStripBOM did not reject FIFO with not_regular_file")
			return
		}
		if _, _, err := fileSHA256NoFollow(fifoRules); err == nil || !strings.Contains(err.Error(), "not_regular_file") {
			done <- errors.New("fileSHA256NoFollow did not reject FIFO with not_regular_file")
			return
		}
		if m := readAttachJSON(fifoAttach); m != nil {
			done <- errors.New("readAttachJSON did not return nil for FIFO")
			return
		}
		exe := filepath.Join(tmp, "a4sx")
		if err := os.WriteFile(exe, []byte("fake"), 0o700); err != nil {
			done <- err
			return
		}
		if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe}); err == nil {
			done <- errors.New("InstallAntigravity should reject FIFO plugin.json")
			return
		}
		kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: pluginDir, Force: true})
		if err != nil {
			done <- errors.New("uninstallAntigravityReport should keep non-regular FIFO without failing: " + err.Error())
			return
		}
		joined := strings.Join(kept, ",")
		if !strings.Contains(joined, "plugin.json") || !strings.Contains(joined, "rules/AGENTS.md") {
			done <- errors.New("uninstallAntigravityReport did not report FIFO files as kept: " + joined)
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO open hung instead of failing non-blocking")
	}
}

func TestUnixRootRefusalInstallAndUninstall(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires non-root UID so t.TempDir() is non-root-owned")
	}
	tmp := t.TempDir()
	exe := makeFakeExe(t, tmp)
	pluginDir := filepath.Join(tmp, "a4sx-mesh")

	origEuid := euidFn
	t.Cleanup(func() { euidFn = origEuid })

	// 1. Simulated root attempting InstallAntigravity into user-owned dir MUST fail with ErrRootRefused and write nothing.
	euidFn = func() int { return 0 }
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe}); !errors.Is(err, ErrRootRefused) {
		t.Fatalf("root InstallAntigravity expected ErrRootRefused, got %v", err)
	}
	if _, err := os.Lstat(pluginDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root InstallAntigravity created pluginDir despite refusal: err=%v", err)
	}

	// 2. Normal user install succeeds, then simulated root UninstallAntigravity MUST fail with ErrRootRefused and delete nothing.
	euidFn = origEuid
	if _, err := InstallAntigravity(InstallOpts{PluginRoot: pluginDir, ExePath: exe}); err != nil {
		t.Fatalf("non-root InstallAntigravity: %v", err)
	}
	euidFn = func() int { return 0 }
	if err := UninstallAntigravity(UninstallOpts{PluginRoot: pluginDir, Force: true}); !errors.Is(err, ErrRootRefused) {
		t.Fatalf("root UninstallAntigravity expected ErrRootRefused, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "plugin.json")); err != nil {
		t.Fatalf("root UninstallAntigravity deleted plugin.json despite refusal: %v", err)
	}
}

func TestUnixUninstallReadOnlyRulesAndSkillsDirs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0500 directory permissions")
	}
	exe := makeFakeExe(t, t.TempDir())

	t.Run("readonly_rules_dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
			t.Fatal(err)
		}
		rulesDir := filepath.Join(dir, "rules")
		if err := os.Chmod(rulesDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rulesDir, 0o700) })

		kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir})
		if err != nil {
			t.Fatalf("uninstall should continue past read-only rules dir, got %v", err)
		}
		if !strings.Contains(strings.Join(kept, ","), "rules/AGENTS.md") {
			t.Fatalf("expected rules/AGENTS.md reported as kept, got %v", kept)
		}
		for _, gone := range []string{"mcp_config.json", "hooks.json", "plugin.json", "skills/a4sx-mesh/SKILL.md", agyInstallRecord} {
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(gone))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s removed despite read-only rules dir, err=%v", gone, err)
			}
		}
	})

	t.Run("readonly_skills_dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		if _, err := InstallAntigravity(InstallOpts{PluginRoot: dir, ExePath: exe}); err != nil {
			t.Fatal(err)
		}
		skillsSub := filepath.Join(dir, "skills", "a4sx-mesh")
		if err := os.Chmod(skillsSub, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(skillsSub, 0o700) })

		kept, err := uninstallAntigravityReport(UninstallOpts{PluginRoot: dir})
		if err != nil {
			t.Fatalf("uninstall should continue past read-only skills dir, got %v", err)
		}
		if !strings.Contains(strings.Join(kept, ","), "skills/a4sx-mesh/SKILL.md") {
			t.Fatalf("expected skills/a4sx-mesh/SKILL.md reported as kept, got %v", kept)
		}
		for _, gone := range []string{"mcp_config.json", "hooks.json", "plugin.json", "rules/AGENTS.md", agyInstallRecord} {
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(gone))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s removed despite read-only skills dir, err=%v", gone, err)
			}
		}
	})

	t.Run("cli_readonly_rules_dir_uses_permission_notice", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "a4sx-mesh")
		var out, errBuf bytes.Buffer
		if rc := RunPluginInstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
		}
		rulesDir := filepath.Join(dir, "rules")
		if err := os.Chmod(rulesDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rulesDir, 0o700) })

		out.Reset()
		errBuf.Reset()
		if rc := RunPluginUninstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
			t.Fatalf("RunPluginUninstall rc=%d err=%s", rc, errBuf.String())
		}
		got := out.String()
		wantPerm := "a4sx: " + strings.ReplaceAll(TextAgyPluginUninstallPermFailed, "{files}", "rules/AGENTS.md")
		if !strings.Contains(got, wantPerm) {
			t.Fatalf("expected exact permission notice %q, got %q", wantPerm, got)
		}
		if strings.Contains(got, "user-modified") {
			t.Fatalf("unremovable file in read-only folder must not be called user-modified: %q", got)
		}
	})
}

func TestUnixCLIUninstallFIFOHooksOmitsStillOnNotice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a4sx-mesh")
	var out, errBuf bytes.Buffer
	if rc := RunPluginInstall([]string{"--plugin-root", dir, "antigravity"}, &out, &errBuf); rc != 0 {
		t.Fatalf("RunPluginInstall rc=%d err=%s", rc, errBuf.String())
	}
	hooksPath := filepath.Join(dir, "hooks.json")
	if err := os.Remove(hooksPath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(hooksPath, 0o600); err != nil {
		t.Fatalf("mkfifo hooks.json: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		var uOut, uErr bytes.Buffer
		rc := RunPluginUninstall([]string{"--plugin-root", dir, "antigravity"}, &uOut, &uErr)
		if rc != 0 {
			done <- errors.New("RunPluginUninstall failed on FIFO hooks.json: " + uErr.String())
			return
		}
		got := uOut.String()
		if strings.Contains(got, "still runs a4sx") {
			done <- errors.New("FIFO hooks.json must not emit live-hook notice: " + got)
			return
		}
		if !strings.Contains(got, "hooks.json") {
			done <- errors.New("expected FIFO hooks.json reported as kept: " + got)
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunPluginUninstall hung on FIFO hooks.json")
	}
}

func TestUnixCheckNotSymlinkOrJunctionAllowsDarwinRootAliasOnly(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "private-tmp")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(tmp, "alias-tmp")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	userLink := filepath.Join(tmp, "user-link")
	if err := os.Symlink(realDir, userLink); err != nil {
		t.Fatal(err)
	}

	// Without darwin root alias match, symlinks are refused.
	if err := checkNotSymlinkOrJunction(aliasDir); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("expected symlink_refused without darwin alias match, got %v", err)
	}

	orig := darwinRootAliasCheckFn
	darwinRootAliasCheckFn = func(cur string, fi os.FileInfo) bool {
		return cur == filepath.Clean(aliasDir) && fi != nil && fi.Mode()&os.ModeSymlink != 0
	}
	t.Cleanup(func() { darwinRootAliasCheckFn = orig })

	// Verified macOS system root alias passes checkNotSymlinkOrJunction and checkNoSymlinkChain.
	if err := checkNotSymlinkOrJunction(aliasDir); err != nil {
		t.Fatalf("expected verified darwin root alias to pass, got %v", err)
	}
	pluginDir := filepath.Join(aliasDir, "a4sx-mesh")
	if err := checkNoSymlinkChain(pluginDir, aliasDir); err != nil {
		t.Fatalf("checkNoSymlinkChain below darwin root alias failed: %v", err)
	}
	// Ordinary user symlink is still refused.
	if err := checkNotSymlinkOrJunction(userLink); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("expected user symlink refused, got %v", err)
	}
}

func TestSafeUnlinkRelRefusesSymlinkRootDir(t *testing.T) {
	tmp := t.TempDir()
	realRoot := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realRoot, "plugin.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(tmp, "link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	err := safeUnlinkRel(linkRoot, "plugin.json")
	if err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("safeUnlinkRel on symlink rootDir = %v, want symlink_refused", err)
	}
	if _, statErr := os.Stat(target); statErr != nil {
		t.Fatalf("target file should not have been unlinked: %v", statErr)
	}
}
