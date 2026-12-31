package status

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// Which entry is the installed a4sx's own, and which one lacks the flag. The entries are made-up ones in memory.
func TestWindowsSignInEntry(t *testing.T) {
	dir := t.TempDir()
	put := func(folder, name string) string {
		p := filepath.Join(dir, folder, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cli, tray, copied := put("here it is", "a4sx.exe"), put("here it is", "a4sx-mesh.exe"), put("copy", "a4sx-mesh.exe")
	gone := filepath.Join(dir, "gone", "a4sx-mesh.exe")
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, filepath.Dir(cli)).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	const a, m = install.RunValueName, DesktopAutostartID
	off := map[string][]byte{a: {3, 0, 0, 0}}
	run := func(exe, args string) string { return `"` + exe + `" ` + args }
	for _, c := range []struct {
		name      string
		vals      map[string]string
		approved  map[string][]byte
		installed string
		want      SignInEntry
	}{
		{"none", nil, nil, cli, SignInFine},
		{"ours with the flag", map[string]string{a: run(tray, "--hidden --signin")}, nil, cli, SignInFine},
		{"another copy with the flag", map[string]string{a: run(copied, "--hidden --signin")}, nil, cli, SignInFine},
		{"another copy with the flag, nothing installed", map[string]string{m: run(copied, "--signin")}, nil, "", SignInFine},
		{"switched off in Task Manager", map[string]string{a: run(tray, "--hidden")}, off, cli, SignInFine},
		{"program gone", map[string]string{a: run(gone, "--hidden")}, nil, cli, SignInFine},
		{"ours", map[string]string{a: run(tray, "--hidden")}, nil, cli, SignInOurs},
		{"ours, other letters", map[string]string{a: run(strings.ToUpper(tray), "--hidden")}, nil, cli, SignInOurs},
		{"ours, through a link", map[string]string{a: run(filepath.Join(link, "a4sx-mesh.exe"), "--hidden")}, nil, cli, SignInOurs},
		{"ours, without the app", map[string]string{a: run(cli, "orchestrate")}, nil, cli, SignInOurs},
		{"ours under the app's old name", map[string]string{m: run(tray, "--hidden")}, nil, cli, SignInOurs},
		{"only looks like the flag", map[string]string{a: run(tray, "--hidden --signin-not")}, nil, cli, SignInOurs},
		{"another copy", map[string]string{a: run(copied, "--hidden")}, nil, cli, SignInOther},
		{"another copy, nothing installed", map[string]string{a: run(copied, "--hidden")}, nil, "", SignInAlone},
		{"ours has it, another copy doesn't", map[string]string{a: run(tray, "--hidden --signin"), m: run(copied, "--hidden")}, nil, cli, SignInOther},
		{"another copy has it, ours doesn't", map[string]string{a: run(tray, "--hidden"), m: run(copied, "--hidden --signin")}, nil, cli, SignInOther},
		{"another program", map[string]string{a: run(filepath.Join(dir, "x.exe"), "")}, nil, cli, SignInFine},
	} {
		got, err := windowsSignInEntry(&memWinRunStore{runVals: c.vals, approvedVals: c.approved}, []string{a, m}, os.Stat, c.installed)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	if got, err := windowsSignInEntry(&memWinRunStore{readErr: errors.New("refused")}, []string{a, m}, os.Stat, cli); err == nil || got != SignInFine {
		t.Errorf("unreadable: %q, %v", got, err)
	}
	// A program whose place can't be found out isn't ours.
	if inFolderOf(gone, gone) || inFolderOf(tray, "") {
		t.Error("ours without knowing")
	}
}
