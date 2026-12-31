//go:build windows

package attachcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// The ipc-proxy's socket doesn't fit below this profile: `cell attach` says so with the profile's sentence, not with the
// state folder's, before it makes anything; a start by the hook starts nothing.
func TestAttachRefusesALongProfilePathFirst(t *testing.T) {
	f := newStartFix(t, `{"ipc":{"impl":"go","island":"isl-abc123"}}`)
	setSockPathMax(t, pf.SockPathMax)
	long := filepath.Join(f.base, strings.Repeat("u", 80))
	t.Setenv("USERPROFILE", long)
	t.Setenv("LOCALAPPDATA", long)
	t.Setenv("XDG_STATE_HOME", filepath.Join(f.base, "st"))
	want := "The path of your profile folder is too long for a4sx on Windows: it has "
	for _, argv := range [][]string{
		{"--harness", cli.ClaudeDesktopHarness, "--as", "bob"},
		{"--harness", cli.ClaudeDesktopHarness, "--mesh", "msh_" + strings.Repeat("1", 32)},
		{"--harness", cli.AgyAttachHarness, "--as", "bob"},
	} {
		var out, errb bytes.Buffer
		if rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, argv); rc != 1 || err != nil ||
			!strings.HasPrefix(errb.String(), "a4sx: "+want) || strings.Contains(errb.String(), "XDG_STATE_HOME") {
			t.Fatalf("%v: rc %d err %v said %q", argv, rc, err, errb.String())
		}
	}
	for _, p := range []string{long, filepath.Join(f.base, "st")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s was made: %v", p, err)
		}
	}
	if _, ok, busy := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell); ok || busy ||
		!strings.HasPrefix(last.Why, want) {
		t.Fatalf("ok %v busy %v why %q", ok, busy, last.Why)
	}
	if e, _ := os.ReadDir(f.out); len(e) != 0 {
		t.Fatalf("a proxy ran: %v", e)
	}
}

// No socket lies below the state folder on Windows, so its length refuses nothing.
func TestAttachTakesALongStateFolder(t *testing.T) {
	f := newStartFix(t, `{"ipc":{"impl":"go","island":"isl-abc123"}}`)
	setSockPathMax(t, pf.SockPathMax)
	t.Setenv("USERPROFILE", `C:\Users\u`)
	t.Setenv("LOCALAPPDATA", `C:\Users\u\AppData\Local`)
	t.Setenv("XDG_STATE_HOME", filepath.Join(f.base, strings.Repeat("s", 80)))
	d := ccattach.ProxyDirOf(ccattach.Root(), f.cell.InstanceID)
	if proxyDirTooLong(d) == 0 {
		t.Fatalf("not long enough: %s", d)
	}
	for _, h := range []string{cli.CellAttachHarness, cli.MCPAttachHarness, cli.AgyAttachHarness} {
		if long := tooLong(h); long != "" {
			t.Errorf("%s: %q", h, long)
		}
	}
	if err := prepare(d, "bob", "/nowhere/proxy", cli.CellAttachHarness, nil); err != nil && strings.Contains(err.Error(), "too long") {
		t.Error(err)
	}
}
