package ccplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestB4UninstallClaudeCodeRefusesSymlinkStateDir(t *testing.T) {
	orig := findClaudeCLIFunc
	t.Cleanup(func() { findClaudeCLIFunc = orig })
	findClaudeCLIFunc = func() string { return "" }
	tmp := t.TempDir()
	realState := filepath.Join(tmp, "real-state")
	mktDir := filepath.Join(realState, "a4sx", pluginDirName)
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(mktDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkState := filepath.Join(tmp, "link-state")
	if err := os.Symlink(realState, linkState); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	_, err := UninstallClaudeCode(UninstallOptions{StateDir: linkState})
	if err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("expected symlink_refused for symlink StateDir, got err=%v", err)
	}
	if _, statErr := os.Stat(sentinel); statErr != nil {
		t.Fatalf("symlink target was modified/deleted: %v", statErr)
	}
}

func TestB4UninstallClaudeCodeRefusesNonDirA4sx(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "a4sx"), []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := UninstallClaudeCode(UninstallOptions{StateDir: tmp})
	if err == nil || !strings.Contains(err.Error(), "not_a_directory") {
		t.Fatalf("expected not_a_directory when a4sx is a regular file, got err=%v", err)
	}
}
