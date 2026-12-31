package attachcmd

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3349 N2: _ipc_identity's timeout is 30 s, no longer (a proxy that hangs there holds start.lock and every hook's
// start).
func TestIdentityTimeoutIsThirtySeconds(t *testing.T) {
	if identityTimeout != 30*time.Second {
		t.Fatalf("identityTimeout %v, want 30s", identityTimeout)
	}
}

// A hanging proxy is given up on at the timeout, even when its own child still holds its output (cmd.WaitDelay).
func TestIdentityGivesUpOnAHangingProxyAndItsGrandchild(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_IDENTITY", "hang")
	old := identityTimeout
	identityTimeout = time.Second
	defer func() { identityTimeout = old }()
	t.Cleanup(func() {
		if b, err := os.ReadFile(filepath.Join(f.out, "grandchild.pid")); err == nil {
			if pid, err := strconv.Atoi(string(b)); err == nil {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
					_, _ = p.Wait()
				}
			}
		}
	})
	exe, _ := os.Executable()
	t0 := time.Now()
	_, err := identity(exe, "bob", "default")
	took := time.Since(t0)
	if err == nil {
		t.Fatal("a hanging identity answered")
	}
	if took > identityTimeout+identityWaitDelay+5*time.Second {
		t.Fatalf("identity took %v with a 1 s timeout", took)
	}
	if _, err := os.Stat(filepath.Join(f.out, "grandchild.pid")); err != nil {
		t.Fatalf("the fake proxy started no grandchild: %v", err)
	}
}

// #3349 N3: the restart from outside a session reads the cells list unlocked and read-only (_mesh_cells_list
// (write=False)), so a held cells lock never makes it wait.
func TestRestartReadsTheCellsListUnlocked(t *testing.T) {
	newStartFix(t, "{}")
	l, err := cli.CellsLock()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Unlock()
	done := make(chan struct{})
	go func() {
		c := &ctx{s: cli.Streams{Out: io.Discard, Err: io.Discard}}
		_, _, _ = c.restart("nobody", nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("restart waited for the cells lock")
	}
}
