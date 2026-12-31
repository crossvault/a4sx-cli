package launch

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestResolveProxyBinFollowsExecutableSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink layout test (install.sh ~/.local/bin/a4sx -> app/current/a4sx)")
	}
	tmp := t.TempDir()
	appBuild := filepath.Join(tmp, "app", "1.0.3-abcdef01")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(appBuild, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realCLI := filepath.Join(appBuild, "a4sx")
	realProxy := filepath.Join(appBuild, "a4sx-ipc-proxy")
	if err := os.WriteFile(realCLI, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(realProxy, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(tmp, "app", "current")
	if err := os.Symlink("1.0.3-abcdef01", currentLink); err != nil {
		t.Fatal(err)
	}
	binLink := filepath.Join(binDir, "a4sx")
	if err := os.Symlink(filepath.Join(currentLink, "a4sx"), binLink); err != nil {
		t.Fatal(err)
	}

	probe := func(p string) (cli.Obj, error) {
		return cli.Obj{
			{K: "impl", V: "go"},
			{K: "cell", V: true},
		}, nil
	}
	got, err := resolveProxyBin("", binLink, []string{"PATH=/usr/bin:/bin"}, &Options{}, false, probe)
	if err != nil {
		t.Fatalf("resolveProxyBin failed for symlinked a4sx: %v", err)
	}
	wantReal, _ := filepath.EvalSymlinks(realProxy)
	gotReal, _ := filepath.EvalSymlinks(got)
	if gotReal != wantReal {
		t.Fatalf("got %q (real %q), want %q", got, gotReal, wantReal)
	}
}
