package launch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// PROGRA~1: the same folder under its short name.
func TestOwnFoldersAtShortName(t *testing.T) {
	home := filepath.Join(personHome(t), "a person with a long name")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	personAt(t, home)
	short := func(p string) string {
		u, err := windows.UTF16PtrFromString(p)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]uint16, 1024)
		n, err := windows.GetShortPathName(u, &buf[0], uint32(len(buf)))
		if err != nil || int(n) >= len(buf) {
			t.Fatalf("%d %v", n, err)
		}
		return windows.UTF16ToString(buf[:n])
	}
	sh := short(home)
	if strings.EqualFold(filepath.Base(sh), filepath.Base(home)) {
		t.Skip("this disk makes no short names")
	}
	if in, all := ownFoldersAt(sh); in.any() || all != (whose{a4sx: true, claude: true}) {
		t.Errorf("%s: %+v %+v", sh, in, all)
	}
	if in, _ := ownFoldersAt(filepath.Join(sh, ".claude", "projects")); in != (whose{claude: true}) {
		t.Errorf("inside: %+v", in)
	}
	// and the other way round: Claude Code's folder is configured under its short name
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(sh, ".claude"))
	if in, _ := ownFoldersAt(filepath.Join(home, ".claude")); in != (whose{claude: true}) {
		t.Errorf("configured short: %+v", in)
	}
}
