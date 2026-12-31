package proxy

import (
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

func TestWatchSleepAdaptive(t *testing.T) {
	origSkew := DeliverySkewS
	defer func() { DeliverySkewS = origSkew }()
	DeliverySkewS = 60.0

	// Idle mcp-attach proxy under production timings -> 5s
	p := &Proxy{
		conf:  map[string]any{"harness": MCPAttachHarness},
		dedup: &Dedup{},
	}
	if got := p.watchSleep(); got != 5*time.Second {
		t.Fatalf("idle mcp-attach: got %v, want 5s", got)
	}

	// Busy with unsynced dedup -> 300ms
	p.dedup.unsynced = 1
	if got := p.watchSleep(); got != 300*time.Millisecond {
		t.Fatalf("unsynced dedup: got %v, want 300ms", got)
	}
	p.dedup.unsynced = 0

	// A message waits for a cell, or an announcement is owed -> 300ms
	p.queues = map[string][]*queueItem{"bob": {{}}}
	if got := p.watchSleep(); got != 300*time.Millisecond {
		t.Fatalf("a queued message: got %v, want 300ms", got)
	}
	p.queues = nil
	p.ways.again = map[*Link][]float64{{}: {1}}
	if got := p.watchSleep(); got != 300*time.Millisecond {
		t.Fatalf("an owed announcement: got %v, want 300ms", got)
	}
	p.ways.again = nil

	// Non-attach harness -> 300ms
	p.conf["harness"] = "claude"
	if got := p.watchSleep(); got != 300*time.Millisecond {
		t.Fatalf("claude harness: got %v, want 300ms", got)
	}

	// Shortened test_timing -> 300ms
	p.conf["harness"] = MCPAttachHarness
	DeliverySkewS = 5.0
	if got := p.watchSleep(); got != 300*time.Millisecond {
		t.Fatalf("shortened test_timing: got %v, want 300ms", got)
	}
}

func TestRegScanCadenceAdaptive(t *testing.T) {
	origSkew := DeliverySkewS
	defer func() { DeliverySkewS = origSkew }()
	DeliverySkewS = 60.0

	p := &Proxy{
		conf: map[string]any{"harness": MCPAttachHarness},
		mesh: &mesh.Mode{},
	}
	sleep, full := p.regScanCadence()
	if sleep != 5*time.Second || full != 30.0 {
		t.Fatalf("idle mesh attach: got (%v, %v), want (5s, 30)", sleep, full)
	}

	p.linksDirty.Store(true)
	sleep, full = p.regScanCadence()
	if sleep != time.Second || full != RegFullScanS {
		t.Fatalf("dirty links: got (%v, %v), want (1s, %v)", sleep, full, RegFullScanS)
	}
	p.linksDirty.Store(false)

	p.links = map[string]*Link{"peer": {}}
	sleep, full = p.regScanCadence()
	if sleep != time.Second || full != RegFullScanS {
		t.Fatalf("active local link: got (%v, %v), want (1s, %v)", sleep, full, RegFullScanS)
	}
	p.links = nil

	DeliverySkewS = 5.0
	sleep, full = p.regScanCadence()
	if sleep != time.Second || full != RegFullScanS {
		t.Fatalf("shortened test_timing: got (%v, %v), want (1s, %v)", sleep, full, RegFullScanS)
	}
}
