package main

import (
	"bytes"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// hiddenTopLevelVerbs are intentionally omitted from user-facing `a4sx --help`:
// hook/MCP stdio helpers invoked by harnesses and internal build/version probes.
var hiddenTopLevelVerbs = map[string]bool{
	"cc-plugin":         true,
	"agy-plugin":        true,
	"cd-plugin":         true,
	"mcp-plugin":        true,
	"launch-hook":       true,
	"__version-plain":   true,
	"__watchdog-sha256": true,
}

func TestTopLevelHelpListsPublicVerbsAndPluginHarnesses(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"--help"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("a4sx --help: rc=%d err=%q", rc, errb.String())
	}
	help := out.String()

	// Collect unique top-level verbs from registered commands.
	verbs := map[string]bool{}
	for w := range commands {
		first := strings.Fields(w)[0]
		if hiddenTopLevelVerbs[first] || switchedOff(first) {
			continue
		}
		verbs[first] = true
	}
	var sortedVerbs []string
	for v := range verbs {
		sortedVerbs = append(sortedVerbs, v)
	}
	sort.Strings(sortedVerbs)

	for _, v := range sortedVerbs {
		re := regexp.MustCompile(`(?m)^    ` + regexp.QuoteMeta(v) + `\s{2,}`)
		if !re.MatchString(help) {
			t.Errorf("registered public top-level verb %q is missing from `a4sx --help`", v)
		}
	}

	// Every canonical harness reported by `plugin status --all` must appear in `a4sx --help`.
	for _, row := range collectAllPluginStatuses() {
		if !strings.Contains(help, row.Harness) {
			t.Errorf("plugin harness %q is missing from `a4sx --help`", row.Harness)
		}
	}

	// On Windows, `update` must not advertise legacy server self-update.
	if strings.Contains(help, "self-update: re-pull the a4sx CLI from the server") {
		t.Errorf("`a4sx --help` still advertises legacy Python server self-update for `update`")
	}
	if runtime.GOOS == "windows" && !strings.Contains(help, "desktop app") {
		t.Errorf("Windows `a4sx --help` should note that updates come through the desktop app")
	}
}
