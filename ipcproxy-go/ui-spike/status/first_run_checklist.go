package status

import "strings"

// Step IDs for the first-run onboarding checklist.
const (
	FirstRunStepSignedIn           = "signed_in"
	FirstRunStepMeshCreated        = "mesh_created"
	FirstRunStepTwoCellsConnected  = "two_cells_connected"
	FirstRunStepFirstReplyReceived = "first_reply_received"
)

// FirstRunStep is one step in the first-run checklist.
type FirstRunStep struct {
	ID   string `json:"id"`
	Done bool   `json:"done"`
}

// FirstRunChecklist tracks onboarding progress derived purely from existing snapshot and live state.
type FirstRunChecklist struct {
	Steps       []FirstRunStep `json:"steps"`
	DoneCount   int            `json:"done_count"`
	Total       int            `json:"total"`
	NextStep    string         `json:"next_step,omitempty"`
	Complete    bool           `json:"complete"`
	Dismissed   bool           `json:"dismissed"`
	Dismissible bool           `json:"dismissible"`
	Visible     bool           `json:"visible"`
}

// ComputeFirstRunChecklist derives the 4-step first-run checklist state purely from existing Snapshot + Live data.
func ComputeFirstRunChecklist(s Snapshot, live *Live, dismissed bool) FirstRunChecklist {
	signedIn := IsSignedIn(s.Me)
	meshCreated := signedIn && snapshotHasMesh(s)
	twoCells := meshCreated && snapshotConnectedCellCount(s) >= 2
	firstSent := twoCells && snapshotHasFirstSent(s, live)
	firstReply := firstSent && snapshotHasFirstReply(s, live)

	steps := []FirstRunStep{
		{ID: FirstRunStepSignedIn, Done: signedIn},
		{ID: FirstRunStepMeshCreated, Done: meshCreated},
		{ID: FirstRunStepTwoCellsConnected, Done: firstSent},
		{ID: FirstRunStepFirstReplyReceived, Done: firstReply},
	}

	doneCount := 0
	nextStep := ""
	for _, st := range steps {
		if st.Done {
			doneCount++
		} else if nextStep == "" {
			nextStep = st.ID
		}
	}

	complete := doneCount == len(steps)
	effectiveDismissed := complete && dismissed

	return FirstRunChecklist{
		Steps:       steps,
		DoneCount:   doneCount,
		Total:       len(steps),
		NextStep:    nextStep,
		Complete:    complete,
		Dismissed:   effectiveDismissed,
		Dismissible: complete,
		Visible:     !effectiveDismissed,
	}
}

func snapshotHasMesh(s Snapshot) bool {
	if m, ok := s.Meshes.(map[string]any); ok {
		if list, ok := m["meshes"].([]any); ok && len(list) > 0 {
			return true
		}
	}
	if len(s.MeshPeers) > 0 {
		return true
	}
	for _, raw := range snapshotCellEntries(s.Cells, "cells") {
		if mid := checklistStringField(raw, "mesh_id"); mid != "" && mid != "standalone" {
			return true
		}
	}
	for _, raw := range snapshotCellEntries(s.Me, "cells") {
		if mid := checklistStringField(raw, "mesh_id"); mid != "" && mid != "standalone" {
			return true
		}
	}
	return false
}

func snapshotConnectedCellCount(s Snapshot) int {
	seen := map[string]struct{}{}
	addCell := func(raw map[string]any, fallbackMesh string) {
		name := strings.TrimSpace(checklistStringField(raw, "name"))
		iid := strings.TrimSpace(checklistStringField(raw, "instance_id"))
		if name == "" && iid == "" {
			return
		}
		mid := strings.TrimSpace(checklistStringField(raw, "mesh_id"))
		if mid == "" {
			mid = fallbackMesh
		}
		key := mid + ":" + name
		if name == "" {
			key = mid + ":" + iid
		}
		seen[key] = struct{}{}
	}
	for _, raw := range snapshotCellEntries(s.Cells, "cells") {
		addCell(raw, "")
	}
	for _, raw := range snapshotCellEntries(s.Me, "cells") {
		addCell(raw, "")
	}
	for mid, peersObj := range s.MeshPeers {
		for _, raw := range snapshotCellEntries(peersObj, "peers") {
			addCell(raw, mid)
		}
		for _, raw := range snapshotCellEntries(peersObj, "cells") {
			addCell(raw, mid)
		}
	}
	return len(seen)
}

func snapshotHasFirstSent(s Snapshot, live *Live) bool {
	if snapshotHasFirstReply(s, live) {
		return true
	}
	if live != nil {
		if live.Hour["sent"] > 0 || live.Hour["out"] > 0 {
			return true
		}
		for _, ev := range live.Recent {
			if ev.Kind == "sent" || ev.Kind == "out" {
				return true
			}
		}
		for _, ps := range live.Proxies {
			if ps.Counters != nil && ps.Counters.MsgsOut > 0 {
				return true
			}
		}
		for _, ch := range live.CellHour {
			if checklistIntField(ch, "sent") > 0 || checklistIntField(ch, "out") > 0 {
				return true
			}
		}
	}
	for _, ps := range s.Proxies {
		if ps.Counters != nil && ps.Counters.MsgsOut > 0 {
			return true
		}
	}
	return false
}

func snapshotHasFirstReply(s Snapshot, live *Live) bool {
	if live != nil {
		if live.Hour["delivered"] > 0 || live.Hour["in"] > 0 {
			return true
		}
		for _, ev := range live.Recent {
			if ev.Kind == "delivered" || ev.Kind == "in" {
				return true
			}
		}
		for _, ps := range live.Proxies {
			if ps.Counters != nil && ps.Counters.MsgsIn > 0 {
				return true
			}
		}
		for _, ch := range live.CellHour {
			if checklistIntField(ch, "delivered") > 0 || checklistIntField(ch, "in") > 0 {
				return true
			}
		}
	}
	for _, ps := range s.Proxies {
		if ps.Counters != nil && ps.Counters.MsgsIn > 0 {
			return true
		}
	}
	return false
}

func snapshotCellEntries(v any, key string) []map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	rawList, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(rawList))
	for _, item := range rawList {
		if obj, ok := item.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

func checklistStringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func checklistIntField(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}
