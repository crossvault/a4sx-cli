package launch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// logDir: a cell's state dir below the test's own state home (ensurePrivateStateDir refuses anything else).
func logDir(t *testing.T, tag string) string {
	testiso.Check(t, cli.StateA4sx())
	d := AgentStateDir("rot3258" + tag)
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(d)) })
	if err := ensurePrivateStateDir(d); err != nil {
		t.Fatal(err)
	}
	return d
}

// #3258: proxy.stderr.log grew without bound across launches. At launch a log of ProxyStderrLogMax bytes or more
// becomes proxy.stderr.log.1 (the one old copy), and the new launch's proxy writes to a fresh file.
func TestProxyStderrLogRotatesAtLaunchWhenOverCap3258(t *testing.T) {
	dir := logDir(t, "a")
	path := filepath.Join(dir, ProxyStderrLogFile)
	old := bytes.Repeat([]byte("x"), ProxyStderrLogMax)
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".1", []byte("older\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openProxyLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("new launch\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if got, _ := os.ReadFile(path); string(got) != "new launch\n" {
		t.Fatalf("the new log holds %d bytes, want only the new launch's line", len(got))
	}
	if rot, _ := os.ReadFile(path + ".1"); !bytes.Equal(rot, old) {
		t.Fatalf("%s.1 holds %d bytes, want the old log's %d", ProxyStderrLogFile, len(rot), len(old))
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("the new log: %v %v, want mode 0600", fi, err)
		}
	}
}

func TestProxyStderrLogUnderCapIsAppendedTo3258(t *testing.T) {
	dir := logDir(t, "b")
	path := filepath.Join(dir, ProxyStderrLogFile)
	old := bytes.Repeat([]byte("x"), ProxyStderrLogMax-1)
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openProxyLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("y"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if got, _ := os.ReadFile(path); len(got) != ProxyStderrLogMax || got[len(got)-1] != 'y' {
		t.Fatalf("a log under the cap: %d bytes, want it appended to", len(got))
	}
	if _, err := os.Lstat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("a log under the cap was rotated: %v", err)
	}
}

// Windows refuses to rename a file another process (an old proxy) still holds open: the launch goes on and its proxy
// appends to the old log.
func TestProxyStderrLogRenameFailureKeepsAppending3258(t *testing.T) {
	old := renameLog
	renameLog = func(string, string) error { return errors.New("the file is in use") }
	t.Cleanup(func() { renameLog = old })
	dir := logDir(t, "c")
	path := filepath.Join(dir, ProxyStderrLogFile)
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), ProxyStderrLogMax), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openProxyLog(path)
	if err != nil {
		t.Fatalf("a failed rotation stopped the log from opening: %v", err)
	}
	if _, err := f.WriteString("y"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if got, _ := os.ReadFile(path); len(got) != ProxyStderrLogMax+1 || got[len(got)-1] != 'y' {
		t.Fatalf("after a failed rotation: %d bytes, want the old log appended to", len(got))
	}
	if _, err := os.Lstat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("%s.1 appeared: %v", ProxyStderrLogFile, err)
	}
}

// A planted link is never renamed (only a regular file rotates); opening it is refused as before.
func TestProxyStderrLogLinkIsNotRotated3258(t *testing.T) {
	dir := logDir(t, "d")
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, bytes.Repeat([]byte("x"), ProxyStderrLogMax), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ProxyStderrLogFile)
	if err := os.Symlink(target, path); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if f, err := openProxyLog(path); err == nil {
		_ = f.Close()
		t.Fatal("a link was opened")
	}
	if _, err := os.Lstat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("a link was rotated: %v", err)
	}
}
