package main

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUICellConversationReadOnly(t *testing.T) {
	u := &UI{
		snap: &status.Snapshot{
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "alpha"},
					map[string]any{"name": "beta"},
				},
			},
			Proxies: map[string]status.ProxyStatus{
				"alpha": {
					Cell: "alpha",
					LastAutoSent: &status.AutoSentSummary{
						MsgID:       "m1",
						Peer:        "beta",
						TextVisible: "Hello from alpha",
						OK:          true,
					},
				},
			},
		},
	}

	view := u.CellConversation("alpha", "beta")
	if !view.ReadOnly {
		t.Fatal("expected ReadOnly=true")
	}
	if view.Error != "" {
		t.Fatalf("unexpected error: %q", view.Error)
	}
	if len(view.Entries) != 1 || view.Entries[0].Summary != "Hello from alpha" {
		t.Fatalf("unexpected entries: %+v", view.Entries)
	}

	// Peer-only cell must be refused.
	blocked := u.CellConversation("alpha", "peer-only")
	if blocked.Error == "" || len(blocked.Entries) != 0 {
		t.Fatalf("expected peer-only cell to be refused, got %+v", blocked)
	}

	// Nil UI must not panic and must stay read-only.
	var nilUI *UI
	nilView := nilUI.CellConversation("alpha", "beta")
	if !nilView.ReadOnly || nilView.Error != status.TextConversationOwnOnly || len(nilView.Entries) != 0 {
		t.Fatalf("unexpected nil UI view: %+v", nilView)
	}
}
