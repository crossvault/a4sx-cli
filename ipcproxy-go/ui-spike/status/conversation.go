package status

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// TextConversationOwnOnly is returned when either selected cell is not owned by the person.
	TextConversationOwnOnly = "Conversation view is only available for your own cells."
	// TextConversationEmpty is the honest empty state when no in-memory exchange records exist yet.
	TextConversationEmpty = "No message exchanges between these cells are available yet. Only messages already in memory from your local cells are shown (read-only, nothing new is stored)."
)

// ConversationEntry is one read-only exchange item between two of the person's own cells.
// It is assembled strictly from existing in-memory/already-polled sources (ProxyStatus and Live.Recent)
// without introducing any new persistent storage or network writes.
type ConversationEntry struct {
	ID        string  `json:"id"`
	Timestamp string  `json:"timestamp,omitempty"`
	UnixT     float64 `json:"unix_t,omitempty"`
	From      string  `json:"from"`
	To        string  `json:"to"`
	Direction string  `json:"direction"` // "asked" | "replied" | "waiting" | "event"
	Kind      string  `json:"kind"`      // "draft" | "auto_sent" | "delivered" | "sent" | "drop" | "waiting_reply"
	Summary   string  `json:"summary"`
	HasHidden bool    `json:"has_hidden,omitempty"`
	Truncated bool    `json:"truncated,omitempty"`
	Status    string  `json:"status,omitempty"`
	Source    string  `json:"source"` // "v1/status" | "proxy.log"
	MsgID     string  `json:"msg_id,omitempty"`
	InReplyTo string  `json:"in_reply_to,omitempty"`
}

// ConversationView is the read-only payload rendered by the cell-to-cell conversation modal.
type ConversationView struct {
	CellA       string              `json:"cell_a"`
	CellB       string              `json:"cell_b,omitempty"`
	OwnCells    []string            `json:"own_cells"`
	Entries     []ConversationEntry `json:"entries"`
	ReadOnly    bool                `json:"read_only"`
	EmptyReason string              `json:"empty_reason,omitempty"`
	Error       string              `json:"error,omitempty"`
}

// ownCellNames returns the sorted list and lookup set of the person's own cells
// from Snapshot.Cells and local proxy entries (never from peer-only mesh lists).
func ownCellNames(snap *Snapshot, live Live) ([]string, map[string]bool) {
	ownSet := map[string]bool{}
	if snap != nil {
		if root, ok := snap.Cells.(map[string]any); ok && root != nil {
			if rows, ok := root["cells"].([]any); ok {
				for _, item := range rows {
					if m, ok := item.(map[string]any); ok && m != nil {
						if name := cleanConvPeerName(stringField(m, "name")); name != "" {
							ownSet[name] = true
						}
					}
				}
			}
		}
		for cell := range snap.Proxies {
			if name := cleanConvPeerName(cell); name != "" {
				ownSet[name] = true
			}
		}
	}
	for cell := range live.Proxies {
		if name := cleanConvPeerName(cell); name != "" {
			ownSet[name] = true
		}
	}
	names := make([]string, 0, len(ownSet))
	for name := range ownSet {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, ownSet
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func cleanConvPeerName(raw string) string {
	s := strings.TrimSpace(plainChars(raw))
	if s == "" {
		return ""
	}
	// Strip optional " (mesh_id)" or " (ins_...)" suffix used in proxy.log from_name.
	if i := strings.Index(s, " ("); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

func pairMatches(from, to, cellA, cellB string, ownSet map[string]bool) bool {
	if from == "" || !ownSet[from] {
		return false
	}
	if to != "" && !ownSet[to] {
		return false
	}
	if cellB == "" {
		return from == cellA || to == cellA
	}
	return (from == cellA && to == cellB) || (from == cellB && to == cellA)
}

func mergedProxies(snap *Snapshot, live Live) map[string]ProxyStatus {
	out := map[string]ProxyStatus{}
	if snap != nil {
		for k, v := range snap.Proxies {
			out[k] = v
		}
	}
	for k, v := range live.Proxies {
		out[k] = v
	}
	return out
}

// BuildConversation assembles a strictly read-only, own-cells-only conversation view
// between cellA and cellB (or between cellA and any other own cell when cellB is empty).
// Peer-only or unowned cells are refused and never included in entries.
func BuildConversation(snap *Snapshot, live Live, cellA, cellB string) ConversationView {
	ownCells, ownSet := ownCellNames(snap, live)
	a := cleanConvPeerName(cellA)
	b := cleanConvPeerName(cellB)

	view := ConversationView{
		CellA:    a,
		CellB:    b,
		OwnCells: ownCells,
		Entries:  []ConversationEntry{},
		ReadOnly: true,
	}

	if a == "" {
		view.EmptyReason = TextConversationEmpty
		return view
	}
	if !ownSet[a] {
		view.Error = TextConversationOwnOnly
		return view
	}
	if b != "" && !ownSet[b] {
		view.Error = TextConversationOwnOnly
		return view
	}

	seen := map[string]bool{}
	addEntry := func(e ConversationEntry) {
		if !pairMatches(e.From, e.To, a, b, ownSet) {
			return
		}
		e.Summary = clip(SanitizeOutput(e.Summary), 2000)
		e.Status = clip(SanitizeOutput(e.Status), 120)
		e.MsgID = cleanConvPeerName(e.MsgID)
		e.InReplyTo = cleanConvPeerName(e.InReplyTo)
		dedupKey := e.Kind + "|" + e.MsgID + "|" + e.InReplyTo + "|" + e.From + "|" + e.To + "|" + e.Summary
		if e.MsgID == "" && e.InReplyTo == "" && e.UnixT > 0 {
			dedupKey += fmt.Sprintf("|%.6f", e.UnixT)
		}
		if seen[dedupKey] {
			return
		}
		seen[dedupKey] = true
		view.Entries = append(view.Entries, e)
	}

	proxies := mergedProxies(snap, live)
	proxyCells := make([]string, 0, len(proxies))
	for cell := range proxies {
		proxyCells = append(proxyCells, cell)
	}
	sort.Strings(proxyCells)

	for _, rawCell := range proxyCells {
		cell := cleanConvPeerName(rawCell)
		if !ownSet[cell] {
			continue
		}
		ps := proxies[rawCell]

		// Pending drafts awaiting approval (from cell -> peer).
		if len(ps.PendingSends) > 0 {
			for idx, d := range ps.PendingSends {
				peer := cleanConvPeerName(d.Peer)
				if peer == "" {
					continue
				}
				vis := d.DraftVisible
				hasHidden := d.HasHidden
				if vis == "" && d.Draft != "" {
					vis, hasHidden = FormatVisibleDraft(d.Draft)
				}
				st := strings.TrimSpace(d.State)
				if st == "" {
					st = "awaiting approval"
				}
				if d.Error != "" {
					st = d.Error
				}
				id := d.DraftID
				if id == "" {
					id = fmt.Sprintf("draft:%s:%d", cell, idx)
				}
				addEntry(ConversationEntry{
					ID:        id,
					From:      cell,
					To:        peer,
					Direction: "waiting",
					Kind:      "draft",
					Summary:   clip(vis, 2000),
					HasHidden: hasHidden,
					Truncated: d.Truncated,
					Status:    clip(st, 120),
					Source:    "v1/status",
					MsgID:     d.OutMsgID,
					InReplyTo: d.WakingMsgID,
				})
			}
		} else if ps.PendingSendApproval && ps.PendingSendPeer != "" {
			peer := cleanConvPeerName(ps.PendingSendPeer)
			vis := ps.PendingSendDraftVisible
			hasHidden := ps.PendingSendHasHidden
			if vis == "" && ps.PendingSendDraft != "" {
				vis, hasHidden = FormatVisibleDraft(ps.PendingSendDraft)
			}
			st := strings.TrimSpace(ps.PendingSendState)
			if st == "" {
				st = "awaiting approval"
			}
			if ps.PendingSendError != "" {
				st = ps.PendingSendError
			}
			id := ps.PendingSendDraftID
			if id == "" {
				id = "draft:" + cell
			}
			addEntry(ConversationEntry{
				ID:        id,
				From:      cell,
				To:        peer,
				Direction: "waiting",
				Kind:      "draft",
				Summary:   clip(vis, 2000),
				HasHidden: hasHidden,
				Truncated: ps.PendingSendDraftTrunc,
				Status:    clip(st, 120),
				Source:    "v1/status",
				MsgID:     ps.PendingSendOutMsgID,
				InReplyTo: ps.PendingSendMsgID,
			})
		}

		// Most recent auto-sent reply (from cell -> peer).
		if ps.LastAutoSent != nil && ps.LastAutoSent.Peer != "" {
			ls := ps.LastAutoSent
			peer := cleanConvPeerName(ls.Peer)
			vis := ls.TextVisible
			hasHidden := ls.HasHidden
			if vis == "" && ls.Text != "" {
				vis, hasHidden = FormatVisibleDraft(ls.Text)
			}
			st := "sent"
			if !ls.OK {
				st = "failed"
				if ls.Error != "" {
					st = ls.Error
				}
			}
			id := ls.MsgID
			if id == "" {
				id = "auto_sent:" + cell + ":" + peer
			}
			addEntry(ConversationEntry{
				ID:        id,
				Timestamp: ls.SentAt,
				UnixT:     parseRFC3339Unix(ls.SentAt),
				From:      cell,
				To:        peer,
				Direction: "replied",
				Kind:      "auto_sent",
				Summary:   clip(vis, 2000),
				HasHidden: hasHidden,
				Status:    clip(st, 120),
				Source:    "v1/status",
				MsgID:     ls.MsgID,
				InReplyTo: ls.WakingMsgID,
			})
		}

		// Waiting-for-reply indicator (from cell -> waiting peer).
		if ps.WaitingReplyCount > 0 && ps.WaitingReplyPeer != "" {
			peer := cleanConvPeerName(ps.WaitingReplyPeer)
			summary := fmt.Sprintf("Waiting for %d reply", ps.WaitingReplyCount)
			if ps.WaitingReplyCount != 1 {
				summary = fmt.Sprintf("Waiting for %d replies", ps.WaitingReplyCount)
			}
			addEntry(ConversationEntry{
				ID:        "waiting:" + cell + ":" + peer,
				From:      cell,
				To:        peer,
				Direction: "waiting",
				Kind:      "waiting_reply",
				Summary:   summary,
				Status:    "waiting for reply",
				Source:    "v1/status",
			})
		}
	}

	// Recent in-memory events from Feed (delivered / sent / drop only, own cells only).
	for idx, ev := range live.Recent {
		cell := cleanConvPeerName(ev.Cell)
		peer := cleanConvPeerName(ev.Peer)
		switch ev.Kind {
		case "delivered":
			if peer == "" {
				continue
			}
			summary := "Message delivered"
			if ev.Op != "" {
				summary = "Message delivered (" + ev.Op + ")"
			}
			addEntry(ConversationEntry{
				ID:        fmt.Sprintf("ev:del:%s:%d", cell, idx),
				UnixT:     ev.T,
				From:      peer,
				To:        cell,
				Direction: "asked",
				Kind:      "delivered",
				Summary:   clip(summary, 200),
				Status:    "delivered",
				Source:    "proxy.log",
			})
		case "sent":
			if peer == "" {
				continue
			}
			summary := "Message sent"
			if ev.Op != "" {
				summary = "Message sent (" + ev.Op + ")"
			}
			addEntry(ConversationEntry{
				ID:        fmt.Sprintf("ev:sent:%s:%d", cell, idx),
				UnixT:     ev.T,
				From:      cell,
				To:        peer,
				Direction: "replied",
				Kind:      "sent",
				Summary:   clip(summary, 200),
				Status:    "sent",
				Source:    "proxy.log",
			})
		case "drop":
			summary := "Message dropped"
			if ev.Why != "" {
				summary = "Message dropped: " + ev.Why
			}
			addEntry(ConversationEntry{
				ID:        fmt.Sprintf("ev:drop:%s:%d", cell, idx),
				UnixT:     ev.T,
				From:      cell,
				To:        peer,
				Direction: "event",
				Kind:      "drop",
				Summary:   clip(summary, 200),
				Status:    "dropped",
				Source:    "proxy.log",
			})
		}
	}

	sort.SliceStable(view.Entries, func(i, j int) bool {
		ti, tj := view.Entries[i].UnixT, view.Entries[j].UnixT
		if ti == 0 && tj > 0 {
			return false
		}
		if ti > 0 && tj == 0 {
			return true
		}
		if ti != tj {
			return ti < tj
		}
		return view.Entries[i].ID < view.Entries[j].ID
	})

	if len(view.Entries) == 0 {
		view.EmptyReason = TextConversationEmpty
	}
	return view
}
