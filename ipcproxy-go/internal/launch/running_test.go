package launch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestRunning(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	want := func(step string, running, known bool) {
		t.Helper()
		if r, k := Running("alpha"); r != running || k != known {
			t.Fatalf("%s: running %v, known %v; want %v, %v", step, r, k, running, known)
		}
	}
	want("never started", false, true)
	lock, err := AcquireLaunchLock("alpha", "isle-one", &cli.Cell{})
	if err != nil {
		t.Fatal(err)
	}
	want("running", true, true)
	lock.Release()
	want("ended", false, true)
	if again, err := AcquireLaunchLock("alpha", "isle-one", &cli.Cell{}); err != nil {
		t.Fatalf("looking kept the lock: %v", err)
	} else {
		again.Release()
	}
	if err := os.Symlink("/dev/null", filepath.Join(AgentStateDir("alpha"), "launch-x.lock")); err != nil {
		t.Skip("no links here")
	}
	want("a lock that can't be looked at", false, false)
	if _, known := Running("../alpha"); known {
		t.Fatal("a bad name was looked up")
	}
}
