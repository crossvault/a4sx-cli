package launch

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// A launcher that was killed hard leaves its lock free, while its a4sx still sends the last messages and holds the cell's
// name. A start in that time waits for it, or Claude Code would run without a4sx.
func TestAStartWaitsForTheA4sxOfAKilledLauncher(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now()
	waitForOldProxy(dir, "alpha")
	path := filepath.Join(dir, "name-alpha.lock")
	if _, err := os.Stat(path); err == nil {
		t.Error("the look made the file")
	}
	old, err := pf.OpenNoFollow(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	waitForOldProxy(dir, "alpha") // the file stays after an a4sx that has ended
	if d := time.Since(t0); d > time.Second {
		t.Errorf("waited %v for nobody", d)
	}
	if err := pf.LockNB(old.Fd()); err != nil {
		t.Fatal(err)
	}
	const held = 1500 * time.Millisecond
	go func() { time.Sleep(held); old.Close() }()
	t0 = time.Now()
	waitForOldProxy(dir, "alpha")
	if d := time.Since(t0); d < held-100*time.Millisecond || d > held+3*time.Second {
		t.Errorf("waited %v, the old a4sx held the name for %v", d, held)
	}
	mine, err := pf.OpenNoFollow(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	if err := pf.LockNB(mine.Fd()); err != nil {
		t.Errorf("the name isn't free for the new a4sx: %v", err)
	}
}
