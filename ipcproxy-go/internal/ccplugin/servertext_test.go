package ccplugin

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextInWhyTheMeshStopped(t *testing.T) {
	redacttest.Sweep(t, 500, func(m string) string { return meshWhy(map[string]any{"mesh": "stopped", "mesh_why": m}) })
}
