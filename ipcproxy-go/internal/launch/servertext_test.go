package launch

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextInLaunchErrors(t *testing.T) {
	redacttest.Sweep(t, 300, func(m string) string {
		_, msg := serverError(cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "x"}, {K: "message", V: m}}}}, 402)
		return msg
	})
}
