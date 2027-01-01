package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// logKinds are the events in proxy.log; half a line counts as "?".
func logKinds(t *testing.T, p *Proxy) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ln := range strings.Split(string(b), "\n") {
		if ln == "" {
			continue
		}
		var m struct{ Ev string }
		if json.Unmarshal([]byte(ln), &m) != nil {
			m.Ev = "?"
		}
		out = append(out, m.Ev)
	}
	return strings.Join(out, " ")
}

// A handle that refuses writes is replaced and costs no line: before, the log stayed silent until the proxy's end.
func TestEventHandleThatRefusesWrites(t *testing.T) {
	p := bareProxy(t)
	p.Event("one")
	ro, err := os.Open(filepath.Join(p.State, "proxy.log")) // read only: every write fails
	if err != nil {
		t.Fatal(err)
	}
	p.logMu.Lock()
	_ = p.logFh.Close()
	p.logFh = ro
	p.logMu.Unlock()
	p.Event("two")
	p.Event("three")
	if got := logKinds(t, p); got != "one two three" {
		t.Fatalf("proxy.log has %q", got)
	}
}

// Half a line from before never swallows the next one.
func TestEventAfterHalfALine(t *testing.T) {
	p := bareProxy(t)
	p.Event("one")
	p.logMu.Lock()
	_, _ = p.logFh.WriteString(`{"t": 1, "pro`)
	p.logTorn = true
	p.logMu.Unlock()
	p.Event("two")
	if got := logKinds(t, p); got != "one ? two" {
		t.Fatalf("proxy.log has %q", got)
	}
}

// A full disk (/dev/full): tried every few seconds, not at every event, and the log goes on by itself.
func TestEventFullDisk(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/full is Linux only")
	}
	p := bareProxy(t)
	tries := 0
	t.Cleanup(func() { logOpenFile = pf.OpenNoFollow })
	logOpenFile = func(string, int, os.FileMode) (*os.File, error) {
		tries++
		return os.OpenFile("/dev/full", os.O_WRONLY, 0)
	}
	p.Event("lost")
	p.Event("lost")
	was := tries
	for i := 0; i < 50; i++ {
		p.Event("lost")
	}
	if tries != was || p.logFh != nil {
		t.Fatalf("opened %d more times within a moment", tries-was)
	}
	p.logOpenAt = mono() - 1
	p.Event("lost")
	if tries == was {
		t.Fatal("never tried again")
	}
	logOpenFile = pf.OpenNoFollow
	p.Event("still waiting")
	p.logOpenAt = mono() - 1
	p.Event("back")
	p.Event("and_on")
	if got := logKinds(t, p); got != "back and_on" || p.logBad != 0 {
		t.Fatalf("proxy.log has %q, failures in a row %d", got, p.logBad)
	}
}
