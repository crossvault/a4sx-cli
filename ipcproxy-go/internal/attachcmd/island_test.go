package attachcmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3349 S4: the first island write makes only the missing folders (private, as _a4sx_makedirs): an existing
// ~/.config is left as it is, never chmod'ed (POSIX) or refused (Windows).
func TestIslandLeavesAnExistingConfigDirAlone(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "XDG_STATE_HOME", "LOCALAPPDATA"} {
		t.Setenv(k, home)
	}
	cfg := filepath.Join(home, ".config")
	if err := os.Mkdir(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(cfg, 0o755)
	isl, err := island(nil)
	if err != nil || isl == "" {
		t.Fatalf("island %q err %v", isl, err)
	}
	if _, err := os.Stat(filepath.Join(cli.CfgDir(), "mesh", "default-island")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(cfg); fi.Mode().Perm() != 0o755 {
			t.Fatalf("~/.config is %o now", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(filepath.Join(cli.CfgDir(), "mesh")); fi.Mode().Perm() != 0o700 {
			t.Fatalf("the new mesh dir is %o", fi.Mode().Perm())
		}
	}
}
