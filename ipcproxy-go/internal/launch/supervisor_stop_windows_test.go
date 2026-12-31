//go:build windows

package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// A chat that ends right after its start: the proxy is a few milliseconds old and Windows is still loading it. It has to
// get the request to stop all the same, and end by itself.
func TestSuperviseStopsAProxyThatHasJustStarted(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	bin := buildFakeHelper(t)
	for range 3 {
		stopped := filepath.Join(t.TempDir(), "stopped")
		t0 := time.Now()
		rc, err := Supervise(SuperviseConfig{
			HarnessArgv: []string{bin},
			HarnessEnv:  append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=1", "FAKE_EXIT=0"),
			ProxyArgv:   []string{bin, "run"},
			ProxyEnv:    append(os.Environ(), "FAKE_MODE=proxy", "FAKE_STOP_MARKER="+stopped),
			// the chat is over before the proxy starts
			OnHarnessStart: func(int) { time.Sleep(400 * time.Millisecond) },
			Streams:        cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
		})
		if err != nil || rc != 0 {
			t.Fatalf("Supervise: rc=%d err=%v", rc, err)
		}
		if _, err := os.Stat(stopped); err != nil {
			t.Errorf("the proxy didn't end by itself: %v", err)
		}
		if d := time.Since(t0); d > DefaultGraceTimeout/2 {
			t.Errorf("the end took %s", d)
		}
	}
}
