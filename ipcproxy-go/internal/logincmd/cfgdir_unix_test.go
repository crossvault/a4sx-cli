//go:build linux || darwin

package logincmd

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func cfgHome(t *testing.T) (home, cfg string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	return home, filepath.Join(home, ".config", "a4sx")
}

func permOf(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func runStartup(t *testing.T) string {
	t.Helper()
	var out, errb bytes.Buffer
	if err := Startup(cli.Streams{Out: &out, Err: &errb}); err != nil {
		t.Fatal(err)
	}
	return out.String() + errb.String()
}

// A config dir made here is private with every umask; its parent keeps the person's own.
func TestCfgDirMadePrivate(t *testing.T) {
	for _, um := range []int{0, 0o002, 0o022, 0o077} {
		home, cfg := cfgHome(t)
		old := syscall.Umask(um)
		err := makeCfgDir()
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		if got := permOf(t, cfg); got != 0o700 {
			t.Errorf("umask %03o: config dir %03o, want 700", um, got)
		}
		if got, want := permOf(t, filepath.Join(home, ".config")), fs.FileMode(0o777&^um); got != want {
			t.Errorf("umask %03o: parent %03o, want %03o", um, got, want)
		}
	}
}

// A dir an older version made is private after the first start, without a sign-in, a word or a change elsewhere.
func TestStartupMakesCfgDirPrivate(t *testing.T) {
	defer pf.SetForceHumanTTYForTest(true)()
	for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
		t.Setenv(k, "")
	}
	for _, m := range []fs.FileMode{0o777, 0o775, 0o755, 0o750, 0o711, 0o700} {
		home, cfg := cfgHome(t)
		parent, f := filepath.Join(home, ".config"), filepath.Join(cfg, "cache", "s.jsonl")
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		for p, mode := range map[string]fs.FileMode{parent: 0o755, cfg: m, filepath.Dir(f): 0o755, f: 0o644} {
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
		}
		said := runStartup(t)
		switch m {
		case 0o700:
			if said != "" {
				t.Errorf("%03o: expected silent, said %q", m, said)
			}
		case 0o777:
			if !strings.Contains(said, "closed permissions on "+cfg+" to 0700") || !strings.Contains(said, "could change files") {
				t.Errorf("%03o: expected writable notice, got %q", m, said)
			}
		case 0o755, 0o711:
			if !strings.Contains(said, "closed permissions on "+cfg+" to 0700") || !strings.Contains(said, "could read it") {
				t.Errorf("%03o: expected readable notice, got %q", m, said)
			}
		}
		if got := permOf(t, cfg); got != 0o700 {
			t.Errorf("%03o: config dir %03o after the start, want 700", m, got)
		}
		if a, b, c := permOf(t, parent), permOf(t, filepath.Dir(f)), permOf(t, f); a != 0o755 || b != 0o755 || c != 0o644 {
			t.Errorf("%03o: parent %03o, cache %03o, file %03o changed", m, a, b, c)
		}
		// Second start on now-private dir is silent.
		if said2 := runStartup(t); said2 != "" {
			t.Errorf("%03o: second start said %q", m, said2)
		}
	}
	home, _ := cfgHome(t) // the old dir too, and nothing in it
	old := filepath.Join(home, ".config", "agent-mdx")
	if err := os.MkdirAll(filepath.Join(old, "cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{old, filepath.Join(old, "cache")} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runStartup(t)
	if a, b := permOf(t, old), permOf(t, filepath.Join(old, "cache")); a != 0o700 || b != 0o755 {
		t.Errorf("old dir %03o, want 700; its cache %03o, want 755", a, b)
	}
	_, cfg := cfgHome(t) // no config dir: none is made by a start
	runStartup(t)
	if _, err := os.Lstat(cfg); !os.IsNotExist(err) {
		t.Errorf("a start made %s: %v", cfg, err)
	}
}

// A link (a dotfiles setup) and what it points to stay as they are.
func TestStartupLeavesLinkedCfgDir(t *testing.T) {
	home, cfg := cfgHome(t)
	real := filepath.Join(home, "dotfiles")
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, cfg); err != nil {
		t.Fatal(err)
	}
	runStartup(t)
	if got := permOf(t, real); got != 0o755 {
		t.Errorf("the link's target became %03o", got)
	}
}

// A dir of another account, and one whose mode can't be changed: the start goes on. /proc/self/task is a dir that
// chmod refuses; / belongs to root.
func TestCfgDirPrivateGoesOn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns / and may change it")
	}
	before := permOf(t, "/")
	cfgDirPrivate("/")
	cfgDirPrivate("/proc/self/task")
	cfgDirPrivate(filepath.Join(t.TempDir(), "missing"))
	if got := permOf(t, "/"); got != before {
		t.Errorf("/ became %03o", got)
	}
}
