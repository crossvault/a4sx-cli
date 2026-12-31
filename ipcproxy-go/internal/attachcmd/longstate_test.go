package attachcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func setSockPathMax(t *testing.T, n int) {
	old := sockPathMax
	sockPathMax = n
	t.Cleanup(func() { sockPathMax = old })
}

// The early check and the one at the proxy's start agree, at the limit and one byte over it. macOS and Linux count the
// state folder, Windows the ipc-proxy's own socket below LOCALAPPDATA (the state folder's length doesn't matter there:
// TestAttachTakesALongStateFolder). Both paths are made up with a known length, whatever temp folder the tests have.
func TestLongStateFolderSameLimitEarlyAndAtTheStart(t *testing.T) {
	const winSock = `\a4sx-run\a4sx-mesh\isl-000000\p-0000000000.sock`
	for _, c := range []struct{ limit, home int }{{103, 33}, {107, 37}} {
		setSockPathMax(t, c.limit)
		for over := 0; over < 2; over++ {
			d := t.TempDir()
			size := c.home + over
			if cli.Win() {
				size = c.limit - len(winSock) + over
				t.Setenv("LOCALAPPDATA", `C:\`+strings.Repeat("h", size-len(`C:\`)))
			} else {
				t.Setenv("XDG_STATE_HOME", "/"+strings.Repeat("h", size-1)+"/.local/state")
				d = ccattach.ProxyDirOf(ccattach.Root(), "ins_"+strings.Repeat("a", 32))
				if got := proxyDirTooLong(d); got != over {
					t.Errorf("limit %d, home %d: over by %d", c.limit, size, got)
				}
			}
			if text := tooLong(cli.CellAttachHarness); (text != "") != (over == 1) {
				t.Errorf("limit %d, home %d: %q", c.limit, size, text)
			}
			err := prepare(d, "bob", "/nowhere/proxy", cli.CellAttachHarness, nil)
			if over == 1 && (err == nil || err.Error() != tooLong(cli.CellAttachHarness)) {
				t.Errorf("limit %d, at the start: %v", c.limit, err)
			}
			if over == 0 && err != nil && strings.Contains(err.Error(), "too long") {
				t.Errorf("limit %d, refused at the limit: %v", c.limit, err)
			}
		}
	}
}

// A short link to a long folder doesn't fit: the proxy resolves it.
func TestLongStateFolderBehindALink(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("x", 60))
	link := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(long, link); err != nil {
		t.Skip(err)
	}
	t.Setenv("XDG_STATE_HOME", link)
	setSockPathMax(t, len(link)+70)
	if text := tooLong(cli.CellAttachHarness); !strings.Contains(text, strings.Repeat("x", 60)) {
		t.Fatalf("%q", text)
	}
}

// Every way into a new cell or a stored one says it first: nothing is written, and no server is asked.
func TestLongStateFolderIsRefusedBeforeAnything(t *testing.T) {
	mesh := "msh_" + strings.Repeat("1", 32)
	for _, argv := range [][]string{
		{"--harness", cli.ClaudeDesktopHarness, "--mesh", mesh},
		{"--harness", cli.ClaudeDesktopHarness, "--join", "-"},
		{"--harness", cli.ClaudeDesktopHarness, "--as", "bob"},
		{"--harness", cli.AgyAttachHarness, "--mesh", mesh, "--as", "bob"},
		{"--harness", cli.AgyAttachHarness, "--as", "bob"},
	} {
		state := filepath.Join(t.TempDir(), "state")
		t.Setenv("XDG_STATE_HOME", state)
		t.Setenv("A4SX_BASE", "127.0.0.1:9")
		setSockPathMax(t, 60)
		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, argv)
		if err != nil || rc != 1 || strings.TrimSpace(errOut.String()) != cli.Prog+": "+tooLong(cli.MCPAttachHarness) ||
			!strings.Contains(errOut.String(), "too long") || strings.Contains(errOut.String(), "XDG_STATE_HOME") {
			t.Errorf("%v: rc %d, %v, %q", argv, rc, err, errOut.String())
		}
		if _, err := os.Stat(state); err == nil {
			t.Errorf("%v wrote below the state folder", argv)
		}
	}
}

func TestLongStateFolderForATargetSession(t *testing.T) {
	env := newTargetTestEnv(t)
	t.Setenv("A4SX_BASE", "127.0.0.1:9") // nothing answers there: asking it would give another text
	setSockPathMax(t, 60)
	rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", "msh_"+strings.Repeat("1", 32), "--json")
	if rc != 1 || sayList(t, doc)[0] != tooLong(cli.CellAttachHarness) || len(env.spawned) != 0 {
		t.Fatalf("rc %d, %v", rc, doc)
	}
}

// A bound cell whose proxy is down, started again from a terminal.
func TestLongStateFolderAtARestart(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)
	if _, err := ccattach.Bind("cc-session-1", ccattach.Entry{Name: f.cell.Name, InstanceID: f.cell.InstanceID,
		MeshID: f.cell.MeshID}, t.TempDir(), nil, nil); err != nil {
		t.Fatal(err)
	}
	setSockPathMax(t, 60)
	var out, errOut bytes.Buffer
	c := &ctx{s: cli.Streams{Out: &out, Err: &errOut}}
	rc, done, err := c.restart(f.cell.Name, nil)
	if err != nil || !done || rc != 1 || strings.TrimSpace(errOut.String()) != cli.Prog+": "+tooLong(cli.CellAttachHarness) {
		t.Fatalf("rc %d, done %v, %v, %q", rc, done, err, errOut.String())
	}
}
