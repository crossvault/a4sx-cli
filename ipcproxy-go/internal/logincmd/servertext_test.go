package logincmd

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextInLoginErrors(t *testing.T) {
	redacttest.Sweep(t, 300, func(m string) string {
		return die(500, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "x"}, {K: "message", V: m}}}}, "sign-in").Error()
	})
	redacttest.Sweep(t, 300-len(`{"oops": "`), func(m string) string { return die(500, cli.Obj{{K: "oops", V: m}}, "sign-in").Error() })
}
