//go:build windows

package install

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The shortcut must hold the exact path, also with letters outside the ANSI code page. It is read back by the shell.
func TestWriteShellLinkKeepsEveryLetter(t *testing.T) {
	for _, name := range []string{"plain name", "J\u00f6rg", "\u0141ukasz", "\u0418\u0432\u0430\u043d", "\u592a\u90ce"} {
		dir := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(filepath.Join(dir, "menu"), 0o700); err != nil {
			t.Fatal(err)
		}
		exe, lnk := filepath.Join(dir, "a4sx-mesh.exe"), filepath.Join(dir, "menu", "a4sx.lnk")
		if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 { // new, and over an existing one
			if err := writeShellLink(lnk, exe); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		script := `[Console]::OutputEncoding=[Text.Encoding]::UTF8;$f=(New-Object -Com Shell.Application).NameSpace([IO.Path]::GetDirectoryName($env:T_LNK)).ParseName('a4sx.lnk').GetLink;[Console]::Write($f.Path+'|'+$f.WorkingDirectory)`
		cmd := exec.Command(windowsPowerShellExe(), "-NoProfile", "-NonInteractive", "-Command", script)
		cmd.Env = append(os.Environ(), "T_LNK="+lnk)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: read back: %v", name, err)
		}
		if got, want := strings.TrimPrefix(string(out), "\ufeff"), exe+"|"+dir; got != want {
			t.Errorf("%s: shortcut = %q, want %q", name, got, want)
		}
	}
}

// New goroutines start with a small stack that grows, and so moves, inside the calls: no address passed to Windows may
// point into it.
func TestWriteShellLinkFromSmallStacks(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "a4sx-mesh.exe")
	errs := make(chan error)
	for i := range 200 {
		go func() { errs <- writeShellLink(filepath.Join(dir, fmt.Sprintf("%d.lnk", i)), exe) }()
	}
	for range 200 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	links, err := filepath.Glob(filepath.Join(dir, "*.lnk"))
	if err != nil || len(links) != 200 {
		t.Fatalf("%d shortcuts written (err %v), want 200", len(links), err)
	}
}
