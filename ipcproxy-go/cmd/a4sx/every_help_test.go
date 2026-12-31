package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Every command with --help behind any argument: exit 0, a help, and nothing runs; inside a session, too.
func TestEveryCommandShowsItsHelp(t *testing.T) {
	home := isolateMain(t)
	old := map[string]Handler{}
	for w, h := range commands {
		old[w] = h
	}
	t.Cleanup(func() { commands = old })
	commands = map[string]Handler{}
	for w, h := range old {
		if w != "plugin" { // `plugin install` prints its own help
			h = func(cli.Streams, []string) (int, error) { t.Errorf("%s ran", w); return 0, nil }
		}
		commands[w] = h
	}
	forms := [][]string{{"--help"}, {"-h"}, {"x", "--help"}, {"x", "y", "-h"}, {"--json", "--help"}, {"--name", "x", "--help"}, {"--help", "x"}}
	for _, sub := range []string{"install", "uninstall", "hook", "mcp", "attach"} {
		for _, arg := range []string{"", "claude-code", "claude", "antigravity", "agy", "claude-desktop", "no-such-harness", "--plugin-root", "--source", "--yes"} {
			forms = append(forms, append(strings.Fields(sub+" "+arg), "--help"))
		}
	}
	for _, session := range []string{"", "1"} {
		t.Setenv("A4SX_MESH_SESSION", session)
		for w := range old {
			if switchedOff(w) { // TestChatBackupCommandsAreOffWithoutTheSwitch
				continue
			}
			for _, form := range forms {
				argv := append(strings.Fields(w), form...)
				var out, errb bytes.Buffer
				if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc != 0 || errb.Len() != 0 || !strings.HasPrefix(out.String(), "usage: ") {
					t.Errorf("session %q, %q: rc %d, out %.80q, err %q", session, argv, rc, out.String(), errb.String())
				}
			}
		}
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("a help wrote %v, %v", left, err)
	}
}
