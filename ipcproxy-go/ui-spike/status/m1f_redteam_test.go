package status

import (
	"testing"
)

func TestBuildConversationPreservesMultipleTimestampedRecentEvents(t *testing.T) {
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha"},
				map[string]any{"name": "beta"},
			},
		},
	}
	live := Live{
		Recent: []Event{
			{T: 100, Cell: "beta", Kind: "delivered", Peer: "alpha", Op: "ask"},
			{T: 100, Cell: "beta", Kind: "delivered", Peer: "alpha", Op: "ask"}, // exact duplicate at same timestamp
			{T: 200, Cell: "alpha", Kind: "sent", Peer: "beta", Op: "reply"},
			{T: 300, Cell: "beta", Kind: "delivered", Peer: "alpha", Op: "ask"},
			{T: 400, Cell: "alpha", Kind: "sent", Peer: "beta", Op: "reply"},
			{T: 500, Cell: "beta", Kind: "delivered", Peer: "alpha", Op: "ask"},
		},
	}

	v := BuildConversation(snap, live, "alpha", "beta")
	if v.Error != "" {
		t.Fatalf("unexpected error: %q", v.Error)
	}
	if len(v.Entries) != 5 {
		t.Fatalf("expected 5 distinct timestamped entries (3 delivered + 2 sent, 1 exact dup dropped), got %d: %+v", len(v.Entries), v.Entries)
	}
	wantTimes := []float64{100, 200, 300, 400, 500}
	for i, want := range wantTimes {
		if v.Entries[i].UnixT != want {
			t.Fatalf("entry[%d].UnixT = %v, want %v (entries=%+v)", i, v.Entries[i].UnixT, want, v.Entries)
		}
	}
}

func TestPathWithinDirWindowsCaseInsensitive(t *testing.T) {
	if !pathWithinDirOS("windows", `C:\Users\Alice\AppData\Local\a4sx`, `c:\users\alice\appdata\local\a4sx\a4sx.exe`) {
		t.Fatal("expected Windows case-variant child path to be within rootDir")
	}
	if pathWithinDirOS("windows", `C:\Users\Alice\AppData\Local\a4sx`, `c:\users\alice\appdata\local\a4sx2\a4sx.exe`) {
		t.Fatal("expected sibling prefix directory to be rejected")
	}
	if pathWithinDirOS("linux", "/opt/a4sx", "/opt/A4SX/a4sx") {
		t.Fatal("expected POSIX pathWithinDirOS to remain case-sensitive")
	}
}
