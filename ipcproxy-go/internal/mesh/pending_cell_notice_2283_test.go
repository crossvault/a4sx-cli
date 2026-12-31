package mesh

import (
	"testing"
)

type pendingNoticeHost struct {
	stubHost
	notes []struct {
		key   string
		text  string
		quiet bool
	}
}

func (h *pendingNoticeHost) OnMeshLocalNotice(key, text string, quiet bool) {
	h.notes = append(h.notes, struct {
		key   string
		text  string
		quiet bool
	}{key: key, text: text, quiet: quiet})
}

func TestHandlePendingCellsAnnouncesOncePerCell_2283(t *testing.T) {
	host := &pendingNoticeHost{}
	m := &Mode{
		MeshID: "msh_11111111111111111111111111111111",
		Host:   host,
	}
	payload := []any{
		map[string]any{
			"instance_id": "ins_pend1",
			"name":        "laptop-1\nignored",
			"mesh_name":   "lab",
			"cells_url":   "https://app.example/meshes/msh_1?tab=cells",
		},
	}

	m.handlePendingCells(payload)
	if len(host.notes) != 1 {
		t.Fatalf("expected 1 notice, got %d", len(host.notes))
	}
	got := host.notes[0]
	want := "«laptop-1ignored» waits for your approval in «lab»; let it in or turn it away: https://app.example/meshes/msh_1?tab=cells"
	if got.key != "pending_cell:ins_pend1" || got.text != want || !got.quiet {
		t.Fatalf("unexpected notice: %+v (want text %q)", got, want)
	}

	// Second poll with same pending cell must NOT repeat the notice
	m.handlePendingCells(payload)
	if len(host.notes) != 1 {
		t.Fatalf("expected deduplicated 1 notice, got %d", len(host.notes))
	}

	// A second distinct pending cell IS announced once
	m.handlePendingCells([]any{
		payload[0],
		map[string]any{
			"instance_id": "ins_pend2",
			"name":        "box-2",
			"mesh_name":   "lab",
			"cells_url":   "https://app.example/meshes/msh_1?tab=cells",
		},
	})
	if len(host.notes) != 2 {
		t.Fatalf("expected 2 notices total, got %d", len(host.notes))
	}
	if host.notes[1].key != "pending_cell:ins_pend2" {
		t.Fatalf("unexpected second key: %q", host.notes[1].key)
	}
}
