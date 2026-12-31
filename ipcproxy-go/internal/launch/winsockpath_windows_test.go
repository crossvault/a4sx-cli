//go:build windows

package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// A profile path the ipc-proxy's socket doesn't fit under: refused with the sentence before anything is made or
// started, the list of cells too; one byte less goes on (here to the cell that isn't stored there).
func TestLaunchRefusesALongProfilePathFirst(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	writeStoredCellFixture(t, "msh_long1", "longcell", "ins_long01", "127.0.0.1:19999", "a4sx_cellkey_long_1234567890")
	t.Setenv("XDG_STATE_HOME", "") // the cell list would be made below the profile, too
	root := t.TempDir()
	run := func(size int) (string, string) {
		h := filepath.Join(root, strings.Repeat("u", size-len(root)-1))
		t.Setenv("USERPROFILE", h)
		t.Setenv("LOCALAPPDATA", h+`\AppData\Local`)
		var out, errb bytes.Buffer
		if rc := RunWithDeps([]string{"--cell", "longcell", "--local-login"}, cli.Streams{Out: &out, Err: &errb}, Deps{
			ClaudeBin: filepath.Join(root, "no-claude.exe"), ExePath: filepath.Join(root, "a4sx.exe"), Cwd: root,
			Env: []string{"PATH=" + root}}); rc == 0 {
			t.Fatalf("started: %q", errb.String())
		}
		return h, errb.String()
	}
	isl := "isl-000000" // the length of the one a first launch makes
	most := 107 - len(`\AppData\Local\a4sx-run\a4sx-mesh\`+isl+`\p-0123456789.sock`)
	if len(root)+2 > most {
		most = len(root) + 2 // the temp folder is too long to be at the limit: only the refusal below is shown
	} else if _, said := run(most); strings.Contains(said, "profile folder") {
		t.Fatalf("refused at the limit: %q", said)
	}
	h, said := run(most + 1)
	if !strings.HasPrefix(said, "a4sx: The path of your profile folder is too long for a4sx on Windows: it has ") {
		t.Fatalf("said %q", said)
	}
	if _, err := os.Lstat(h); !os.IsNotExist(err) {
		t.Fatalf("%s was made: %v", h, err)
	}
}

// The longest path follows the island this launch will use: none made yet, the stored one, --config's.
func TestTheLongestPathFollowsTheLaunchsIsland(t *testing.T) {
	root := t.TempDir()
	t.Setenv("USERPROFILE", root) // the config folder is made here; LOCALAPPDATA below is never touched
	file := filepath.Join(cli.CfgDir(), "mesh", "default-island")
	if !strings.HasPrefix(file, root) {
		t.Fatalf("the config folder isn't the test's: %s", file)
	}
	conf := filepath.Join(root, "c.json")
	put := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name, config string, most int) {
		t.Helper()
		for over := 0; over < 2; over++ {
			t.Setenv("LOCALAPPDATA", `C:\`+strings.Repeat("u", most+over-len(`C:\`))+`\AppData\Local`)
			if err := sockPathRefusal(config, []string{}); (err != nil) != (over == 1) {
				t.Errorf("%s, %d bytes: %v", name, most+over, err)
			}
		}
	}
	check("none yet", "", 45)
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("the check made %s: %v", file, err)
	}
	put(file, "default\n")
	check("stored", "", 48)
	put(conf, `{"ipc":{"island":"x"}}`)
	check("--config", conf, 54)
	put(conf, `{}`)
	check("--config without one", conf, 48)
}
