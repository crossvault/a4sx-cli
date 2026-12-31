package mesh

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextInRegistryErrors(t *testing.T) {
	redacttest.Sweep(t, 200, func(m string) string {
		return regErrFrom(RequestResult{Status: 429, JSON: map[string]any{"error": map[string]any{"code": "rate_limited", "message": m}}}).Msg
	})
}
