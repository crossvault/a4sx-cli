package status

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func TestWatchdogStatusSaysWhenAMacHasNoCLI(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "never-installed")
	damaged := t.TempDir()
	if err := os.WriteFile(filepath.Join(damaged, install.ManifestFileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		goos, dir string
		st        WatchdogStatus
		want      bool
	}{
		"Mac, nothing installed":         {"darwin", missing, WatchdogStatus{Supported: true}, true},
		"Mac, on all the same":           {"darwin", missing, WatchdogStatus{Supported: true, Enabled: true}, false},
		"Mac, the setting can't be read": {"darwin", missing, WatchdogStatus{Supported: true, Error: "x"}, false},
		"Mac, a damaged installation":    {"darwin", damaged, WatchdogStatus{Supported: true}, false},
		"Windows, nothing installed":     {"windows", missing, WatchdogStatus{Supported: true}, false},
		"Linux, nothing installed":       {"linux", missing, WatchdogStatus{Supported: true}, false},
	} {
		m := &WatchdogManager{GOOS: c.goos, ManifestDir: c.dir, QueryFn: func(context.Context) WatchdogStatus { return c.st }}
		if got := m.Status(context.Background()); got.NoCLI != c.want {
			t.Errorf("%s: %+v, want NoCLI %v", name, got, c.want)
		}
	}
}
