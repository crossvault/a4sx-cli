package main

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func TestAgainTargetsStoppedUnheldDoesNotClearWantedHeld(t *testing.T) {
	canOpen := func(kind string) bool { return kind == "claude-desktop" }

	cases := []struct {
		name        string
		cells       []againCell
		wantStopped bool
		wantHeld    string
	}{
		{
			name: "stopped unheld before wanted held",
			cells: []againCell{
				{ID: "ins_1", Program: "claude-desktop", Stopped: true, Held: ""},
				{ID: "ins_2", Program: "claude-desktop", Stopped: false, Held: openagain.HeldOff},
			},
			wantStopped: false,
			wantHeld:    openagain.HeldOff,
		},
		{
			name: "wanted held before stopped unheld",
			cells: []againCell{
				{ID: "ins_1", Program: "claude-desktop", Stopped: false, Held: openagain.HeldOff},
				{ID: "ins_2", Program: "claude-desktop", Stopped: true, Held: ""},
			},
			wantStopped: false,
			wantHeld:    openagain.HeldOff,
		},
		{
			name: "wanted unheld clears wanted held",
			cells: []againCell{
				{ID: "ins_1", Program: "claude-desktop", Stopped: false, Held: openagain.HeldOff},
				{ID: "ins_2", Program: "claude-desktop", Stopped: false, Held: ""},
			},
			wantStopped: false,
			wantHeld:    "",
		},
		{
			name: "all stopped keeps stopped true",
			cells: []againCell{
				{ID: "ins_1", Program: "claude-desktop", Stopped: true, Held: openagain.HeldOff},
				{ID: "ins_2", Program: "claude-desktop", Stopped: true, Held: ""},
			},
			wantStopped: true,
			wantHeld:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := againTargets(tc.cells, canOpen)
			if len(ts) != 1 {
				t.Fatalf("got %d targets, want 1: %+v", len(ts), ts)
			}
			if ts[0].Stopped != tc.wantStopped || ts[0].Held != tc.wantHeld {
				t.Fatalf("got Stopped=%v Held=%q, want Stopped=%v Held=%q",
					ts[0].Stopped, ts[0].Held, tc.wantStopped, tc.wantHeld)
			}
		})
	}
}
