package main

import (
	"strconv"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestSnapshotAt(t *testing.T) {
	var nilUI *UI
	if got := nilUI.SnapshotAt(); got != "" {
		t.Fatalf("nil UI SnapshotAt() = %q, want empty string", got)
	}

	u := &UI{}
	if got := u.SnapshotAt(); got != "" {
		t.Fatalf("empty UI SnapshotAt() = %q, want empty string", got)
	}

	wantAt := int64(1735296000123)
	u.snap = &status.Snapshot{At: wantAt}
	snap := u.Snapshot()
	if snap == nil {
		t.Fatal("Snapshot() = nil, want non-nil")
	}
	want := strconv.FormatInt(snap.At, 10)
	if got := u.SnapshotAt(); got != want {
		t.Fatalf("SnapshotAt() = %q, want %q (Snapshot().At=%d)", got, want, snap.At)
	}
}
