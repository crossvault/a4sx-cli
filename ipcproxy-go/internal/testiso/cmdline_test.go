package testiso

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func atomicWriteCmdline(f, s string) error {
	if err := os.WriteFile(f+".new", []byte(s), 0o600); err != nil {
		return err
	}
	return os.Rename(f+".new", f)
}

// The file is empty first and names another program next, as a child's /proc entry does around its exec.
func TestWaitCmdlineWaitsForTheRightProgram(t *testing.T) {
	f := filepath.Join(t.TempDir(), "cmdline")
	if err := atomicWriteCmdline(f, ""); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	done := make(chan error, 1)
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("writer goroutine: %v", err)
		}
	})
	go func() {
		time.Sleep(60 * time.Millisecond)
		if err := atomicWriteCmdline(f, "/bin/sh\x00-c\x00x\x00"); err != nil {
			done <- err
			return
		}
		time.Sleep(60 * time.Millisecond)
		done <- atomicWriteCmdline(f, "/x/sleep\x0030\x00")
	}()
	waitCmdline(t, f, "", "", 10*time.Second)
	if d := time.Since(start); d < 60*time.Millisecond {
		t.Fatalf("an empty command line was taken after %s", d)
	}
	waitCmdline(t, f, "/x/sleep", "", 10*time.Second)
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Fatalf("another program's command line was taken after %s", d)
	}
}

func TestWaitCmdlineWaitsForTheChildsOwn(t *testing.T) {
	const own = "/x/a.test\x00-test.v\x00"
	f := filepath.Join(t.TempDir(), "cmdline")
	if err := atomicWriteCmdline(f, own); err != nil { // the child still shows the test's own command line
		t.Fatal(err)
	}
	start := time.Now()
	done := make(chan error, 1)
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("writer goroutine: %v", err)
		}
	})
	go func() {
		time.Sleep(60 * time.Millisecond)
		if err := atomicWriteCmdline(f, ""); err != nil {
			done <- err
			return
		}
		time.Sleep(60 * time.Millisecond)
		done <- atomicWriteCmdline(f, "/x/a.test\x00--mesh-cell\x00")
	}()
	waitCmdline(t, f, "", own, 10*time.Second)
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Fatalf("the test's own command line was taken after %s", d)
	}
}
