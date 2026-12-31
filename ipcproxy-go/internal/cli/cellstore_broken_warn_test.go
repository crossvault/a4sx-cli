package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCellsListBrokenWarningPrintedOncePerRun(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "local"))
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	ResetCellsListBrokenWarned()
	t.Cleanup(ResetCellsListBrokenWarned)

	p := CellsListPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{not-valid-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Discarded streams must not suppress the first real stderr warning.
	_ = CellsListRW(Streams{Out: io.Discard, Err: io.Discard}, false)

	var errBuf bytes.Buffer
	s := Streams{Out: io.Discard, Err: &errBuf}
	for i := 0; i < 9; i++ {
		lst := CellsListRW(s, false)
		if !lst.Broken {
			t.Fatalf("call %d: expected Broken=true", i)
		}
	}
	want := "could not be read; it was rebuilt from the cell keys stored here"
	if got := strings.Count(errBuf.String(), want); got != 1 {
		t.Fatalf("expected broken cells.json warning exactly once, got %d:\n%s", got, errBuf.String())
	}

	// Once repaired and later broken again, the warning should be emitted once more.
	if err := os.WriteFile(p, []byte(`{"v":1,"cells":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if lst := CellsListRW(s, false); lst.Broken {
		t.Fatalf("expected Broken=false after repair")
	}
	if err := os.WriteFile(p, []byte("{corrupt-again"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = CellsListRW(s, false)
	if got := strings.Count(errBuf.String(), want); got != 2 {
		t.Fatalf("expected broken cells.json warning once more after re-corruption, got %d:\n%s", got, errBuf.String())
	}
}
