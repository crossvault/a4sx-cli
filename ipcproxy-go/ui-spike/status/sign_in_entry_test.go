package status

import (
	"os"
	"path/filepath"
	"testing"
)

// A program that is a link into the installed a4sx's folder is the installed a4sx.
func TestInFolderOfFollowsAFileLink(t *testing.T) {
	dir := t.TempDir()
	installed, link := filepath.Join(dir, "installed", "a4sx"), filepath.Join(dir, "elsewhere", "a4sx")
	for _, p := range []string{installed, link} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(installed, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if inFolderOf(link, installed) {
		t.Error("a program that isn't there is ours")
	}
	if err := os.Symlink(installed, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if !inFolderOf(link, installed) {
		t.Error("the link isn't followed")
	}
}
