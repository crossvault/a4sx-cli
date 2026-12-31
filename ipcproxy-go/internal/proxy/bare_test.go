package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// bareProxy is a Proxy as New makes it, without the isolation guard (no overlay dirs): agent "bob", a static flow
// alice <-> bob, alice homed on link p-x, and a live harness record of this very test process.
func bareProxy(t *testing.T) *Proxy {
	t.Helper()
	dir := shortSockDir(t)
	p := &Proxy{conf: map[string]any{}, links: map[string]*Link{}, dialing: map[string]bool{},
		routes: map[string]*Route{}, byName: map[string]string{}, seenAnn: NewOMap[string, bool](),
		outbox: NewOMap[string, outboxEnt](), mirrors: map[string]*Mirror{}, windows: map[winKey]*window{},
		flowsPolld: -1e18, wildNotice: map[wildKey]bool{}, recCache: map[string]recCached{},
		mirrorFail: map[string][2]float64{}, syncWanted: make(chan struct{}, 1), meshNotice: map[string]float64{},
		meshAids: map[string]bool{}, meshLinks: map[*mesh.MeshLink]*Link{}, cells: map[string]*cellMem{},
		queues:   map[string][]*queueItem{},
		draining: map[string]bool{}, drainPace: map[string]*Bucket{}, drainWaits: map[string]*drainSlot{}, sentCopy: NewOMap[string, *sentCopyEnt](),
		grantsPlans: NewOMap[string, *grantsPlan](),
		dstate:      NewOMap[string, *dstate](), unconfGone: NewOMap[string, float64](),
		nativeIn: NewOMap[string, *rcptEnt](), mdeliv: map[int64]*mdeliv{}, rcptKept: map[string]bool{},
		nativeOut: NewOMap[string, string](), senderPend: NewOMap[string, senderPending](),
		swept: NewOMap[string, sweptEnt](), seqHi: -1}
	p.away.Store(&awayTime{off: true, since: mono()})
	p.rate = RateConf(nil)
	p.inbound = NewBucket(p.rate["total_burst"], p.rate["total_per_min"])
	p.Agent, p.Aid, p.ID = "bob", "I"+strings.Repeat("B", 43), "p-bob"
	p.State, p.cfg = filepath.Join(dir, "state"), filepath.Join(dir, "cfg")
	p.sessions = filepath.Join(p.cfg, "sessions")
	for _, d := range []string{p.State, p.sessions} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p.dedup = NewDedup(p.State)
	aidA := "I" + strings.Repeat("A", 43)
	p.byName["alice"] = aidA
	p.routes[aidA] = &Route{Name: "alice", Origin: "p-x", Slots: map[string]Slot{"s1": {Launch: "L1"}}}
	p.homes = map[string]string{"alice": "p-x"}
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from_aid": aidA, "to_aid": p.Aid, "direction": "both"}})
	st, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Skipf("no process start time here: %v", err)
	}
	rec, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "procStart": st, "name": "bob", "cwd": dir,
		"messagingSocketPath": filepath.Join(dir, "inbox.sock")})
	if err := os.WriteFile(filepath.Join(p.sessions, strconv.Itoa(os.Getpid())+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// shortSockDir returns a short temporary directory on macOS so Unix socket paths stay within the 104-byte sun_path cap.
func shortSockDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return t.TempDir()
	}
	d, err := os.MkdirTemp("/tmp", "px-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}
