package status

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

func makeW4PairProxy(peerName, peerID string, msgsIn, msgsOut int64) ProxyStatus {
	return ProxyStatus{
		Reachable: true,
		HasLinks:  true,
		Counters: &ProxyCounters{
			FramesIn:  msgsIn,
			FramesOut: msgsOut,
			MsgsIn:    msgsIn,
			MsgsOut:   msgsOut,
		},
		Rates: &ProxyRates{
			FramesInPerMin:  0,
			FramesOutPerMin: 0,
			MsgsInPerMin:    0,
			MsgsOutPerMin:   0,
		},
		Links: []ProxyLink{
			{
				Peer:      peerID,
				Name:      peerName,
				State:     "up",
				Transport: "direct",
				MsgsIn:    int64Ptr(msgsIn),
				MsgsOut:   int64Ptr(msgsOut),
				FramesIn:  int64Ptr(msgsIn),
				FramesOut: int64Ptr(msgsOut),
			},
		},
	}
}

func TestTrafficPairs_DirectionalSeparation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	// Seed baseline.
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 10, 20),
	})
	if got := f.View().Pairs; len(got) != 0 {
		t.Fatalf("expected no pairs on initial baseline seed, got %+v", got)
	}

	// Outbound 5 (a -> b) and inbound 2 (b -> a).
	now = now.Add(5 * time.Second)
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 12, 25),
	})

	want := []PairRate{
		{From: "a", To: "b", Sent: 5},
		{From: "b", To: "a", Sent: 2},
	}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("pairs mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestTrafficPairs_WindowExpiry(t *testing.T) {
	now := time.Unix(1_700_000_100, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 0, 0),
	})
	// First burst at t=0: a -> b (+3).
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 0, 3),
	})
	// Second burst at t=30s: a -> b (+4).
	now = now.Add(30 * time.Second)
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 0, 7),
	})
	// At t=59s both bursts are still inside the 60s window.
	now = now.Add(29 * time.Second)
	want := []PairRate{{From: "a", To: "b", Sent: 7}}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("at t=59s got %+v, want %+v", got, want)
	}

	// At t=60s the t=0 burst expires; only the t=30s burst (+4) remains.
	now = now.Add(1 * time.Second)
	want = []PairRate{{From: "a", To: "b", Sent: 4}}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("at t=60s got %+v, want %+v", got, want)
	}

	// At t=90s the second burst also expires; Pairs is empty and pruned.
	now = now.Add(30 * time.Second)
	if got := f.View().Pairs; len(got) != 0 {
		t.Fatalf("at t=90s expected empty pairs, got %+v", got)
	}
	f.mu.Lock()
	remaining := len(f.pairs)
	f.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected expired pairs to be evicted from map, got %d", remaining)
	}
}

func TestTrafficPairs_CounterResetNoSpike(t *testing.T) {
	now := time.Unix(1_700_000_200, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	// Baseline with high counters.
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 100, 200),
	})
	// Proxy restart / counter regression: values drop sharply.
	now = now.Add(1 * time.Second)
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 15, 25),
	})
	if got := f.View().Pairs; len(got) != 0 {
		t.Fatalf("expected zero pair traffic on counter reset/decrease, got %+v", got)
	}

	// Subsequent normal increment counts only the new delta (+2 in, +3 out).
	now = now.Add(1 * time.Second)
	f.ingestProxies(map[string]ProxyStatus{
		"a": makeW4PairProxy("b", "b-id", 17, 28),
	})
	want := []PairRate{
		{From: "a", To: "b", Sent: 3},
		{From: "b", To: "a", Sent: 2},
	}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("post-reset pairs mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestTrafficPairs_DeterministicSort(t *testing.T) {
	now := time.Unix(1_700_000_300, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	sec := now.Unix()
	f.mu.Lock()
	f.recordPairLocked("", "c", "a", 5, sec)
	f.recordPairLocked("", "a", "z", 5, sec)
	f.recordPairLocked("", "a", "b", 5, sec)
	f.recordPairLocked("", "b", "a", 9, sec)
	f.recordPairLocked("", "d", "e", 0, sec) // zero must not appear
	f.mu.Unlock()

	want := []PairRate{
		{From: "b", To: "a", Sent: 9},
		{From: "a", To: "b", Sent: 5},
		{From: "a", To: "z", Sent: 5},
		{From: "c", To: "a", Sent: 5},
	}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("sort mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestTrafficPairs_BoundedCapEvictsOldest(t *testing.T) {
	base := time.Unix(1_700_000_400, 0)
	now := base
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	f.mu.Lock()
	// Insert maxPairEntries + 20 pairs spread within the 60s window.
	for i := 0; i < maxPairEntries+20; i++ {
		sec := base.Unix() + int64(i%50)
		// Ensure the first 20 inserted entries have the strictly oldest timestamp.
		if i < 20 {
			sec = base.Unix() - 10
		} else {
			sec = base.Unix()
		}
		f.recordPairLocked("", fmt.Sprintf("from-%04d", i), "dst", 1, sec)
	}
	size := len(f.pairs)
	f.mu.Unlock()

	if size > maxPairEntries {
		t.Fatalf("expected pair map bounded to <= %d, got %d", maxPairEntries, size)
	}

	got := f.View().Pairs
	if len(got) != maxPairEntries {
		t.Fatalf("expected %d pairs after cap eviction, got %d", maxPairEntries, len(got))
	}
	for _, p := range got {
		if p.From < "from-0020" {
			t.Fatalf("expected oldest pair %+v to have been evicted", p)
		}
	}
}

func TestTrafficPairs_LocalToLocalBothReportingNoDoubleCount(t *testing.T) {
	now := time.Unix(1_700_000_500, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	aBase := makeW4PairProxy("b", "b-id", 0, 0)
	aBase.MeshID = "mesh-1"
	aBase.InstanceID = "a-id"
	bBase := makeW4PairProxy("a", "a-id", 0, 0)
	bBase.MeshID = "mesh-1"
	bBase.InstanceID = "b-id"

	f.ingestProxies(map[string]ProxyStatus{
		"a": aBase,
		"b": bBase,
	})

	// 5 messages sent from local a to local b; both report link counters.
	now = now.Add(2 * time.Second)
	aNext := makeW4PairProxy("b", "b-id", 0, 5)
	aNext.MeshID = "mesh-1"
	aNext.InstanceID = "a-id"
	bNext := makeW4PairProxy("a", "a-id", 5, 0)
	bNext.MeshID = "mesh-1"
	bNext.InstanceID = "b-id"

	f.ingestProxies(map[string]ProxyStatus{
		"a": aNext,
		"b": bNext,
	})

	want := []PairRate{
		{MeshID: "mesh-1", From: "a", To: "b", Sent: 5},
	}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("local-to-local double-count mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestTrafficPairs_SameNameDifferentMeshes(t *testing.T) {
	now := time.Unix(1_700_000_600, 0)
	f := NewFeedPaused(t.TempDir(), nil)
	f.pairNowFn = func() time.Time { return now }

	aliceX0 := makeW4PairProxy("bob", "bob-x-id", 0, 0)
	aliceX0.MeshID = "mesh-x"
	aliceY0 := makeW4PairProxy("bob", "bob-y-id", 0, 0)
	aliceY0.MeshID = "mesh-y"

	f.ingestProxies(map[string]ProxyStatus{
		"alice-x": aliceX0,
		"alice-y": aliceY0,
	})

	now = now.Add(3 * time.Second)
	aliceX1 := makeW4PairProxy("bob", "bob-x-id", 0, 4)
	aliceX1.MeshID = "mesh-x"
	aliceY1 := makeW4PairProxy("bob", "bob-y-id", 0, 4)
	aliceY1.MeshID = "mesh-y"

	f.ingestProxies(map[string]ProxyStatus{
		"alice-x": aliceX1,
		"alice-y": aliceY1,
	})

	want := []PairRate{
		{MeshID: "mesh-x", From: "alice-x", To: "bob", Sent: 4},
		{MeshID: "mesh-y", From: "alice-y", To: "bob", Sent: 4},
	}
	if got := f.View().Pairs; !reflect.DeepEqual(got, want) {
		t.Fatalf("same-name different-mesh pairs mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}
