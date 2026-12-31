package pf

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStatSettled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mt := fi.ModTime()
	for _, c := range []struct {
		age  time.Duration
		want bool
	}{{0, false}, {StatSettle - time.Nanosecond, false}, {StatSettle, true}, {time.Hour, true},
		{-time.Nanosecond, false}, {-time.Hour, false}} {
		if got := StatSettled(fi, mt.Add(c.age)); got != c.want {
			t.Errorf("an mtime %v before now: settled %v, want %v", c.age, got, c.want)
		}
	}
}
