package ccattach

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextInWhyTheMeshStopped(t *testing.T) {
	redacttest.Sweep(t, 500, func(m string) string {
		return MeshWhy(cli.Obj{{K: "mesh", V: "stopped"}, {K: "mesh_why", V: m}})
	})
}
