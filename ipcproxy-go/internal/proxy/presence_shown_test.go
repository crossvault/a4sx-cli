package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// The Go half of tests/test_ipc_proxy_presence_shown.py: the same cases from the same file.

func presenceCases(t *testing.T, kind string) map[string][][2]string {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/presence_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	var out map[string][][2]string
	if json.Unmarshal(raw, &all) != nil || json.Unmarshal(all[kind], &out) != nil || len(out) < 5 {
		t.Fatalf("%d cases", len(out))
	}
	return out
}

// later lets the time of a step "wait N" pass.
func later(p *Proxy, step string) {
	if s, ok := strings.CutPrefix(step, "wait "); ok {
		n, _ := strconv.Atoi(s)
		p.unseenAt -= float64(n)
	}
}

func TestPresenceShownOfALaunchedCell(t *testing.T) {
	for name, steps := range presenceCases(t, "launched") {
		t.Run(name, func(t *testing.T) {
			p := bareProxy(t)
			p.Agent = "cella"
			record := func(pid int, there bool) {
				path := filepath.Join(p.sessions, strconv.Itoa(pid)+".json")
				if !there {
					_ = os.Remove(path)
					return
				}
				st, err := pf.ProcStart(pid)
				if err != nil {
					t.Fatal(err)
				}
				writeJSON(t, path, map[string]any{"pid": pid, "name": "cella", "cwd": "x", "procStart": st, "procStartFt": st})
			}
			for _, s := range steps {
				switch s[0] {
				case "chat", "no chat", "two chats", "one closed":
					record(os.Getpid(), s[0] != "no chat")
					record(os.Getppid(), s[0] == "two chats")
				}
				later(p, s[0])
				p.presenceTick(p.Harness())
				if got := p.MeshPresence(); got != s[1] {
					t.Fatalf("%s: %s, want %s", s[0], got, s[1])
				}
			}
		})
	}
}

func TestPresenceShownOfAnAttachedCell(t *testing.T) {
	for name, steps := range presenceCases(t, "attached") {
		t.Run(name, func(t *testing.T) {
			f := newAttachFixture(t)
			var watch net.Conn
			regs, _ := os.ReadFile(filepath.Join(f.dir, "sessions.json"))
			found := func(want bool) {
				t.Helper()
				for end := time.Now().Add(15 * time.Second); (f.p.Harness() != nil) != want; time.Sleep(20 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("the chat listens: %v", !want)
					}
				}
			}
			for i, s := range steps {
				switch s[0] {
				case "bound":
					_ = os.WriteFile(filepath.Join(f.dir, "sessions.json"), regs, 0o600)
					bindTo(t, f.dir, "s1", attachTestIID, 2+i)
				case "listens":
					watch, _ = f.openWatch(t)
					found(true)
				case "stops listening":
					watch.Close()
					found(false)
				case "other cell":
					bindTo(t, f.dir, "s1", "ins_"+strings.Repeat("0", 32), 2+i)
				case "ended": // the process a4sx saw has another start: it is gone
					f.p.sessionLast = &pinnedHarness{f.p.sessionLast.pid, "1"}
					writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 9, "regs": []any{}})
				}
				later(f.p, s[0])
				f.p.presenceTick(f.p.Harness())
				if got := f.p.MeshPresence(); got != s[1] {
					t.Fatalf("%s: %s, want %s", s[0], got, s[1])
				}
			}
		})
	}
}

// mcp-attach says "online", as before (agy-attach is checked in presence_test.go); every other kind says what presenceStep found.
func TestPresenceShownOfTheOtherKinds(t *testing.T) {
	for kind, want := range map[any]string{MCPAttachHarness: "online", AttachHarness: "away",
		"grok": "away", "codex": "away", "agy": "away", "claude-stream": "away", "opencode": "away", nil: "away"} {
		p := bareProxy(t)
		p.conf["harness"] = kind
		if got := p.MeshPresence(); got != want {
			t.Errorf("%v: %s, want %s", fmt.Sprint(kind), got, want)
		}
		p.harnessOn.Store(true)
		if got := p.MeshPresence(); got != "online" {
			t.Errorf("%v with a session: %s", fmt.Sprint(kind), got)
		}
	}
}
