package update

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSameBaseNameCasePolicy(t *testing.T) {
	if !sameBaseName("current", "current") {
		t.Fatal("exact match must return true")
	}
	gotMixed := sameBaseName("Current", "current")
	if runtime.GOOS == "windows" && !gotMixed {
		t.Fatal("expected case-insensitive match on Windows")
	}
	if runtime.GOOS != "windows" && gotMixed {
		t.Fatal("expected case-sensitive mismatch on non-Windows")
	}
	if sameBaseName("other", "current") {
		t.Fatal("different names must return false")
	}
}

func TestResolveInstallLayoutRefusesCurrentEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink escape test")
	}
	appDir := t.TempDir()
	outside := t.TempDir()
	outsideExe := filepath.Join(outside, "a4sx")
	if err := os.WriteFile(outsideExe, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	curLink := filepath.Join(appDir, "current")
	if err := os.Symlink(outside, curLink); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := resolveInstallLayout(filepath.Join(curLink, "a4sx")); err == nil {
		t.Fatal("expected ErrUnsafePath for current symlink escaping appDir")
	}
}
