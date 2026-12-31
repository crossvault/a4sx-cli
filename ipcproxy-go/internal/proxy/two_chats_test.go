package proxy

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// The chat found by the cell's name stays the cell's while it runs, also when a second one takes the name, whichever
// way its record names the start (Claude Code on Windows: only procStartFt). Once it has ended, the other one is taken.
func TestTheFirstOfTwoChatsWithTheNameIsKept(t *testing.T) {
	keys := []string{"procStart"}
	if runtime.GOOS == "windows" {
		keys = append(keys, "procStartFt")
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			p := bareProxy(t)
			p.Agent = "cella"
			record := func(pid int) {
				st, err := pf.ProcStart(pid)
				if err != nil {
					t.Fatal(err)
				}
				writeJSON(t, filepath.Join(p.sessions, strconv.Itoa(pid)+".json"),
					map[string]any{"pid": pid, "name": "cella", "cwd": "x", key: st})
			}
			first, end := endingChild(t)
			record(first)
			if h := p.Harness(); h == nil || pidOf(h) != first {
				t.Fatalf("the only chat: %v", h)
			}
			record(os.Getpid())
			for range 3 {
				if h := p.Harness(); h == nil || pidOf(h) != first {
					t.Fatalf("a second chat came: %v, want the first", h)
				}
			}
			end()
			if h := p.Harness(); h == nil || pidOf(h) != os.Getpid() {
				t.Fatalf("the first has ended: %v, want the second", h)
			}
		})
	}
}
