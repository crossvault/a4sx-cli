//go:build !windows

package launch

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// R3: Non-blocking config open (O_NONBLOCK) refuses a FIFO / symlink-to-FIFO cleanly without hanging.
func TestResolveConfigIslandFIFOFailsClosedWithoutHanging(t *testing.T) {
	testiso.Check(t, cli.CfgDir())
	setupIsolatedLaunchHome(t)

	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "config.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	symCfg := filepath.Join(dir, "sym-config.json")
	if err := os.Symlink(fifoPath, symCfg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"direct_fifo", fifoPath},
		{"symlink_to_fifo", symCfg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := resolveIslandForLaunch(tc.path, os.Environ(), true)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatalf("expected FIFO config %s to be refused", tc.path)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("FIFO config open hung for %v", elapsed)
			}
		})
	}
}

// R3: Ancestor symlink policy on Unix refuses foreign-UID ancestor symlinks and any ancestor symlink
// when running as root (euid == 0) for both ResolveDefaultIsland and SetupOverlayForCell.
func TestAncestorDirSymlinkPolicyUnix(t *testing.T) {
	testiso.Check(t, cli.CfgDir(), cli.StateA4sx())
	_, _, cwd := setupIsolatedLaunchHome(t)

	realCfg := filepath.Join(t.TempDir(), "real-cfg")
	realState := filepath.Join(t.TempDir(), "real-state")
	for _, d := range []string{realCfg, realState} {
		if err := pf.MkdirAllPrivate(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realCfg, cli.CfgDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realState, cli.StateA4sx()); err != nil {
		t.Fatal(err)
	}

	origEuid := ancestorEuidFn
	origLinkUid := ancestorLinkUidFn
	t.Cleanup(func() {
		ancestorEuidFn = origEuid
		ancestorLinkUidFn = origLinkUid
	})

	// 1. Foreign-UID symlink owner -> refused for both default-island and overlay.
	ancestorEuidFn = func() int { return 1000 }
	ancestorLinkUidFn = func(os.FileInfo) int { return 1001 }
	if _, err := ResolveDefaultIsland(""); err == nil {
		t.Fatalf("expected foreign-UID ancestor symlink to be refused by ResolveDefaultIsland")
	}
	if _, err := SetupOverlayForCell("forgn", "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abcd1234", cwd, ""); err == nil {
		t.Fatalf("expected foreign-UID ancestor symlink to be refused by SetupOverlayForCell")
	}

	// 2. Root (euid == 0) -> any ancestor symlink is refused for both default-island and overlay.
	ancestorEuidFn = func() int { return 0 }
	ancestorLinkUidFn = func(os.FileInfo) int { return 0 }
	if _, err := ResolveDefaultIsland(""); err == nil {
		t.Fatalf("expected euid==0 ancestor symlink to be refused by ResolveDefaultIsland")
	}
	if _, err := SetupOverlayForCell("rootl", "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abcd1234", cwd, ""); err == nil {
		t.Fatalf("expected euid==0 ancestor symlink to be refused by SetupOverlayForCell")
	}
}
