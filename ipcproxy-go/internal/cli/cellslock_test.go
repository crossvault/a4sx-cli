package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func cellsEnv(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_STATE_HOME", "LOCALAPPDATA", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, d)
	}
}

// #3347 M6: CellsList holds cells.json.lock across its read-modify-write: while another opener holds it, the read
// waits; it returns once the lock is released.
func TestCellsListWaitsForTheCellsLock(t *testing.T) {
	cellsEnv(t)
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		t.Fatal(err)
	}
	held, err := TryLock(CellsListPath() + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := CellsList(Streams{Out: io.Discard, Err: io.Discard})
		done <- err
	}()
	select {
	case err := <-done:
		held.Unlock()
		t.Fatalf("CellsList returned while the lock was held elsewhere (err %v)", err)
	case <-time.After(400 * time.Millisecond):
	}
	held.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CellsList never took the released lock")
	}
}

// #3347 M6: the lock is still held inside the read-modify-write (not only taken and dropped before it).
func TestCellsListHoldsTheLockThroughTheRead(t *testing.T) {
	cellsEnv(t)
	tried := false
	var tryErr error
	testCellsRead = func() {
		tried = true
		l, err := TryLock(CellsListPath() + ".lock")
		if err == nil {
			l.Unlock()
		}
		tryErr = err
	}
	defer func() { testCellsRead = nil }()
	if _, err := CellsList(Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if !tried || !errors.Is(tryErr, pf.ErrLocked) {
		t.Fatalf("inside the read the cells lock was free (tried %v, %v)", tried, tryErr)
	}
}

// #3347 S2: a state dir that isn't a real directory is refused, never read through.
func TestCellsListRefusesALinkedStateDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a symlink needs a right Windows test runs don't have")
	}
	cellsEnv(t)
	real := filepath.Join(t.TempDir(), "real")
	_ = os.Mkdir(real, 0o700)
	_ = os.MkdirAll(StateHome(), 0o700)
	if err := os.Symlink(real, StateA4sx()); err != nil {
		t.Fatal(err)
	}
	if _, err := CellsList(Streams{Out: io.Discard, Err: io.Discard}); err == nil {
		t.Fatal("CellsList read through a linked state dir")
	}
}

// #3347 M7: ReadSmall is bounded: a file over MESH_FLOWS_MAX_BYTES is refused, and reading it never takes much
// more memory than a few times the bound (-race inflates allocations; without the LimitReader a 256 MiB file costs
// over 500 MiB).
func TestReadSmallIsBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.json")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(256 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	_, err = ReadSmall(p)
	runtime.ReadMemStats(&b)
	if err == nil {
		t.Fatal("a 256 MiB file was read")
	}
	if got := b.TotalAlloc - a.TotalAlloc; got > 8*meshFlowsMaxLen {
		t.Fatalf("ReadSmall allocated %d MiB for a file over the bound", got>>20)
	}
	ok := filepath.Join(t.TempDir(), "ok.json")
	_ = os.WriteFile(ok, []byte(`{"a": 1}`), 0o600)
	if s, err := ReadSmall(ok); err != nil || s != `{"a": 1}` {
		t.Fatalf("%q %v", s, err)
	}
}
