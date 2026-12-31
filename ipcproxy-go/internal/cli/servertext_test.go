package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerText(t *testing.T) {
	for _, n := range []int{64, 160, 200, 300, 400} {
		redacttest.Sweep(t, n, func(s string) string { return ServerText(s, n) })
	}
	redacttest.Sweep(t, 300, ScrubServerText)
	for _, p := range redacttest.Prefixes { // with an escape sequence
		for at := 1; at < len(p)+30; at++ {
			token := p + strings.Repeat("k", 30)
			if got := ServerText("bad "+token[:at]+"\x1b[31m"+token[at:], 300); strings.Contains(got, "kk") {
				t.Errorf("%q at %d: %q", p, at, got)
			}
		}
	}
}

// Texts of our own.
func TestScrubSecretsExamples(t *testing.T) {
	for in, want := range map[string]string{
		"slow down ge_sess_a":              "slow down <redacted>",
		"slow down (ge_read_abc…).":        "slow down (<redacted>…).",
		"key=ge_emit_abc\n":                "key=<redacted>\n",
		"ge_tok_abc":                       "<redacted>",
		"the scope merge_read_ok":          "the scope merge_read_ok",
		"flag my_ge_read_ok":               "flag my_ge_read_ok",
		"slow down ge_sess_abc and so on":  "slow down ge_sess_abc and so on",
		"the mode storage_read_only is on": "the mode storage_read_only is on",
	} {
		if got := ScrubSecrets(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// These places can't be called alone; each uses one of the two functions.
func TestPlacesThatShowAServersText(t *testing.T) {
	for file, lines := range map[string][]string{
		"../meshcmd/cell_rename.go": {"cli.ServerText(detail, 160)", "cli.ServerText(got, 64)"},
		"../attachcmd/claim.go":     {"cli.ServerText(msg, 400)", "cli.ServerText(m, 400)"},
		"../attachcmd/proxy.go":     {"cli.ServerText(exitText(err), 300)", "cli.ServerText(lastLine, 300)", "cli.ServerText(strings.TrimPrefix(exitText(err), "},
		"../launch/supervisor.go":   {"cli.ServerText(t, 300)"},
		"../cellcmd/diagnose.go":    {"cli.ScrubServerText(noticeClean(said))", "cli.ScrubServerText(noticeClean(m))", "cli.ScrubServerText(noticeClean(lines[i]))", "cli.ScrubServerText(noticeClean(t[len("},
		"../meshcmd/acl_helpers.go": {"cli.ScrubServerText(cli.Show(cli.ServerText(msg, 300), 300))"},
		"../meshcmd/call.go":        {"cli.ServerText(detail, 300)", "cli.ServerText(smsg, 200)"},
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range lines {
			if !strings.Contains(string(src), want) {
				t.Errorf("%s: %s is gone", file, want)
			}
		}
	}
}
