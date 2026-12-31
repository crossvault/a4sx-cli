package main

import (
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// CellConversation returns a strictly read-only, own-cells-only conversation view
// assembled from already-loaded Snapshot and Feed state. No new storage is used.
func (u *UI) CellConversation(cellA, cellB string) status.ConversationView {
	if u == nil {
		return status.BuildConversation(nil, status.Live{}, cellA, cellB)
	}
	var live status.Live
	if u.feed != nil {
		live = u.feed.View()
	}
	return status.BuildConversation(u.Snapshot(), live, cellA, cellB)
}
