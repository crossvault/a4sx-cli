package localapi

import (
	"encoding/json"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextFromTheRouter(t *testing.T) {
	redacttest.Sweep(t, 200, func(m string) string {
		raw, _ := json.Marshal(map[string]any{"error": map[string]any{"message": m}})
		return UpstreamSaid(503, raw)
	})
}
