package meshcmd

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func serverSays(msg string) cli.Obj {
	return cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "rate_limited"}, {K: "message", V: msg}}}}
}

func TestServerTextInMeshErrors(t *testing.T) {
	redacttest.Sweep(t, 200, func(m string) string { return jsonServerRefusal("read", testAdminBase, 429, serverSays(m)).Message })
	redacttest.Sweep(t, 300, func(m string) string { return aclFail("read", 429, serverSays(m), testAdminBase, "") })
	redacttest.Sweep(t, 300-len("rate_limited: "), func(m string) string {
		var out, err strings.Builder
		meshErr(cli.Streams{Out: &out, Err: &err}, 429, serverSays(m), "read", "")
		return out.String() + err.String()
	})
}
