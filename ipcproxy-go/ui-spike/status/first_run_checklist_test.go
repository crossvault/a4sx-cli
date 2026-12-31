package status

import "testing"

func TestComputeFirstRunChecklistTransitions(t *testing.T) {
	// 0/4: Signed out — even if dismissed=true, checklist stays visible and not dismissible.
	t.Run("0_of_4_signed_out", func(t *testing.T) {
		got := ComputeFirstRunChecklist(Snapshot{}, nil, true)
		if got.DoneCount != 0 || got.Total != 4 {
			t.Fatalf("got %d/%d, want 0/4", got.DoneCount, got.Total)
		}
		if got.NextStep != FirstRunStepSignedIn {
			t.Fatalf("NextStep = %q, want %q", got.NextStep, FirstRunStepSignedIn)
		}
		if got.Complete || got.Dismissible || got.Dismissed || !got.Visible {
			t.Fatalf("unexpected flags: %+v", got)
		}
		if len(got.Steps) != 4 || got.Steps[0].ID != FirstRunStepSignedIn || got.Steps[0].Done {
			t.Fatalf("unexpected steps: %+v", got.Steps)
		}
	})

	// 0/4: Signed out with stale meshes/cells/live data must NOT mark later steps done.
	t.Run("0_of_4_monotonic_gate_when_signed_out", func(t *testing.T) {
		snap := Snapshot{
			Me: map[string]any{"signed_in": false},
			Meshes: map[string]any{
				"meshes": []any{map[string]any{"id": "m1", "name": "Team"}},
			},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "alpha", "mesh_id": "m1"},
					map[string]any{"name": "beta", "mesh_id": "m1"},
				},
			},
		}
		live := &Live{Hour: map[string]int{"delivered": 3}}
		got := ComputeFirstRunChecklist(snap, live, false)
		if got.DoneCount != 0 || got.NextStep != FirstRunStepSignedIn {
			t.Fatalf("got %d/4 next=%q, want 0/4 next=%q", got.DoneCount, got.NextStep, FirstRunStepSignedIn)
		}
	})

	// 1/4: Signed in, no mesh created yet.
	t.Run("1_of_4_signed_in", func(t *testing.T) {
		snap := Snapshot{
			Me:     map[string]any{"signed_in": true, "email": "ada@example.com"},
			Meshes: map[string]any{"meshes": []any{}},
			Cells:  map[string]any{"cells": []any{}},
		}
		got := ComputeFirstRunChecklist(snap, nil, false)
		if got.DoneCount != 1 || got.Total != 4 {
			t.Fatalf("got %d/%d, want 1/4", got.DoneCount, got.Total)
		}
		if got.NextStep != FirstRunStepMeshCreated {
			t.Fatalf("NextStep = %q, want %q", got.NextStep, FirstRunStepMeshCreated)
		}
		if !got.Steps[0].Done || got.Steps[1].Done || got.Complete || got.Dismissible || !got.Visible {
			t.Fatalf("unexpected state: %+v", got)
		}
	})

	// 2/4: Signed in + mesh created, only 1 cell connected.
	t.Run("2_of_4_mesh_created_one_cell", func(t *testing.T) {
		snap := Snapshot{
			Me: map[string]any{"signed_in": true},
			Meshes: map[string]any{
				"meshes": []any{map[string]any{"id": "m1", "name": "Home"}},
			},
			Cells: map[string]any{
				"cells": []any{map[string]any{"name": "alpha", "mesh_id": "m1"}},
			},
		}
		got := ComputeFirstRunChecklist(snap, nil, false)
		if got.DoneCount != 2 || got.Total != 4 {
			t.Fatalf("got %d/%d, want 2/4", got.DoneCount, got.Total)
		}
		if got.NextStep != FirstRunStepTwoCellsConnected {
			t.Fatalf("NextStep = %q, want %q", got.NextStep, FirstRunStepTwoCellsConnected)
		}
		if !got.Steps[0].Done || !got.Steps[1].Done || got.Steps[2].Done || got.Complete || got.Dismissible || !got.Visible {
			t.Fatalf("unexpected state: %+v", got)
		}
	})

	// 3/4: Two local cells connected, waiting for first reply.
	t.Run("3_of_4_two_local_cells", func(t *testing.T) {
		snap := Snapshot{
			Me: map[string]any{"signed_in": true},
			Meshes: map[string]any{
				"meshes": []any{map[string]any{"id": "m1", "name": "Home"}},
			},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "alpha", "mesh_id": "m1"},
					map[string]any{"name": "beta", "mesh_id": "m1"},
				},
			},
		}
		got := ComputeFirstRunChecklist(snap, &Live{Hour: map[string]int{"sent": 1}}, false)
		if got.DoneCount != 3 || got.Total != 4 {
			t.Fatalf("got %d/%d, want 3/4", got.DoneCount, got.Total)
		}
		if got.NextStep != FirstRunStepFirstReplyReceived {
			t.Fatalf("NextStep = %q, want %q", got.NextStep, FirstRunStepFirstReplyReceived)
		}
		if !got.Steps[2].Done || got.Steps[3].Done || got.Complete || got.Dismissible || !got.Visible {
			t.Fatalf("unexpected state: %+v", got)
		}
	})

	// 3/4: One local cell + one teammate peer in MeshPeers also satisfies two_cells_connected.
	t.Run("3_of_4_one_local_plus_one_peer", func(t *testing.T) {
		snap := Snapshot{
			Me: map[string]any{"signed_in": true},
			Meshes: map[string]any{
				"meshes": []any{map[string]any{"id": "m1", "name": "Team"}},
			},
			Cells: map[string]any{
				"cells": []any{map[string]any{"name": "alpha", "mesh_id": "m1"}},
			},
			MeshPeers: map[string]any{
				"m1": map[string]any{
					"peers": []any{
						map[string]any{"name": "alpha", "mesh_id": "m1"},
						map[string]any{"name": "teammate-chat", "mesh_id": "m1"},
					},
				},
			},
		}
		got := ComputeFirstRunChecklist(snap, &Live{Hour: map[string]int{"sent": 1}}, false)
		if got.DoneCount != 3 || got.NextStep != FirstRunStepFirstReplyReceived {
			t.Fatalf("got %d/4 next=%q, want 3/4 next=%q", got.DoneCount, got.NextStep, FirstRunStepFirstReplyReceived)
		}
	})

	// 4/4 complete (not dismissed): first reply via live.Hour, live.Recent, live.Proxies, or snap.Proxies.
	replyCases := []struct {
		name string
		snap Snapshot
		live *Live
	}{
		{
			name: "live_hour_delivered",
			live: &Live{Hour: map[string]int{"delivered": 1}},
		},
		{
			name: "live_hour_in",
			live: &Live{Hour: map[string]int{"in": 1}},
		},
		{
			name: "live_recent_delivered",
			live: &Live{Recent: []Event{{Cell: "alpha", Kind: "delivered", Peer: "beta"}}},
		},
		{
			name: "live_proxy_msgs_in",
			live: &Live{Proxies: map[string]ProxyStatus{
				"alpha": {Counters: &ProxyCounters{MsgsIn: 1}},
			}},
		},
		{
			name: "snap_proxy_msgs_in",
			snap: Snapshot{Proxies: map[string]ProxyStatus{
				"alpha": {Counters: &ProxyCounters{MsgsIn: 2}},
			}},
		},
	}
	for _, tc := range replyCases {
		t.Run("4_of_4_complete_"+tc.name, func(t *testing.T) {
			s := tc.snap
			s.Me = map[string]any{"signed_in": true}
			s.Meshes = map[string]any{"meshes": []any{map[string]any{"id": "m1", "name": "Home"}}}
			s.Cells = map[string]any{"cells": []any{
				map[string]any{"name": "alpha", "mesh_id": "m1"},
				map[string]any{"name": "beta", "mesh_id": "m1"},
			}}
			got := ComputeFirstRunChecklist(s, tc.live, false)
			if got.DoneCount != 4 || got.Total != 4 {
				t.Fatalf("got %d/%d, want 4/4", got.DoneCount, got.Total)
			}
			if got.NextStep != "" {
				t.Fatalf("NextStep = %q, want empty", got.NextStep)
			}
			if !got.Complete || !got.Dismissible || got.Dismissed || !got.Visible {
				t.Fatalf("unexpected flags: %+v", got)
			}
		})
	}

	// 4/4 complete & dismissed: hides checklist cleanly.
	t.Run("4_of_4_complete_and_dismissed", func(t *testing.T) {
		snap := Snapshot{
			Me:     map[string]any{"signed_in": true},
			Meshes: map[string]any{"meshes": []any{map[string]any{"id": "m1", "name": "Home"}}},
			Cells: map[string]any{"cells": []any{
				map[string]any{"name": "alpha", "mesh_id": "m1"},
				map[string]any{"name": "beta", "mesh_id": "m1"},
			}},
			Proxies: map[string]ProxyStatus{
				"alpha": {Counters: &ProxyCounters{MsgsIn: 1}},
			},
		}
		got := ComputeFirstRunChecklist(snap, nil, true)
		if got.DoneCount != 4 || !got.Complete || !got.Dismissible || !got.Dismissed || got.Visible {
			t.Fatalf("unexpected dismissed state: %+v", got)
		}
	})
}
