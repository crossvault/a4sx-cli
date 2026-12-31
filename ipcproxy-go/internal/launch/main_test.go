package launch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func mkShortRuntimeDir() (string, error) {
	dir, err := os.MkdirTemp("", "rt") // testiso's root: short enough for sockets
	if err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}

func TestMain(m *testing.M) {
	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	// B3: testiso replaces the runner's real /run/user/<uid>; use a short temp runtime dir so
	// unix socket sun_path (103 macOS / 107 Linux) always fits.
	shortRun, err := mkShortRuntimeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "short runtime dir:", err)
		done()
		os.Exit(1)
	}
	_ = os.Setenv("XDG_RUNTIME_DIR", shortRun)

	// S6: also redirect XDG_DATA_HOME, XDG_CACHE_HOME, XDG_CONFIG_HOME, XDG_STATE_HOME.
	r := testiso.Root()
	for k, sub := range map[string]string{
		"XDG_DATA_HOME":   "xdg-data",
		"XDG_CACHE_HOME":  "xdg-cache",
		"XDG_CONFIG_HOME": "xdg-config",
		"XDG_STATE_HOME":  "xdg-state",
	} {
		d := filepath.Join(r, sub)
		_ = os.MkdirAll(d, 0o700)
		_ = os.Setenv(k, d)
	}
	if cli.Win() { // the ipc-proxy's socket lies below it: short, as the runtime dir above
		d := filepath.Join(r, "l")
		_ = os.MkdirAll(d, 0o700)
		_ = os.Setenv("LOCALAPPDATA", d)
	}
	rc := watch.Verify(m.Run())
	_ = os.RemoveAll(shortRun)
	done()
	os.Exit(rc)
}

func TestIsolation(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CfgDir(), UserClaudeDir(), suRoot())
	if !cli.Win() {
		rb, err := runtimeBase()
		if err != nil || strings.HasPrefix(rb, "/run/user") {
			t.Fatalf("runtimeBase() must not use real /run/user in tests: got %q err=%v", rb, err)
		}
	}
}
