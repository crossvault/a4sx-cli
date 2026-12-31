package supportbundle

import (
	"context"
	"errors"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDefaultProbeUsesSystemProxy(t *testing.T) {
	restore := cli.OverrideProxySourcesForTest(
		func() (cli.SystemProxyConfig, error) {
			return cli.SystemProxyConfig{}, errors.New("registry denied")
		},
		func(string) string { return "" },
		nil,
	)
	t.Cleanup(restore)

	res := DefaultProbe(context.Background())
	if !errors.Is(res.Err, cli.ErrSystemProxyUnreadable) {
		t.Fatalf("DefaultProbe() err = %v, want errors.Is(_, cli.ErrSystemProxyUnreadable)", res.Err)
	}
}
