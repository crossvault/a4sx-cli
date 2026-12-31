package status

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeProxyStatusAttentionCountsSecretFree(t *testing.T) {
	raw := []byte(`{
		"cell": "c1",
		"mesh": "up",
		"inbox": true,
		"inbox_count": 5,
		"unread_count": 2,
		"waiting_reply_count": 1,
		"waiting_reply_peer": "polaris\n\u001b[31m",
		"draft_body": "SUPER-SECRET-DRAFT-TEXT",
		"message_body": "SUPER-SECRET-MSG-BODY"
	}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if ps.InboxCount != 5 || ps.UnreadCount != 2 || ps.WaitingReplyCount != 1 {
		t.Fatalf("got counts (%d, %d, %d), want (5, 2, 1)", ps.InboxCount, ps.UnreadCount, ps.WaitingReplyCount)
	}
	if ps.WaitingReplyPeer != "" {
		t.Fatalf("expected dirty WaitingReplyPeer to be dropped, got %q", ps.WaitingReplyPeer)
	}
	cleanPS, err := DecodeProxyStatus([]byte(`{"cell":"c1","waiting_reply_count":1,"waiting_reply_peer":"polaris"}`))
	if err != nil {
		t.Fatalf("DecodeProxyStatus clean peer: %v", err)
	}
	if cleanPS.WaitingReplyPeer != "polaris" {
		t.Fatalf("WaitingReplyPeer = %q, want %q", cleanPS.WaitingReplyPeer, "polaris")
	}
	enc, _ := json.Marshal(ps)
	if strings.Contains(string(enc), "SUPER-SECRET") {
		t.Fatalf("secret leaked into ProxyStatus JSON: %s", enc)
	}

	// Negative counts clamp cleanly to 0.
	neg, err := DecodeProxyStatus([]byte(`{"cell":"c2","inbox_count":-3,"unread_count":-1,"waiting_reply_count":-2}`))
	if err != nil {
		t.Fatal(err)
	}
	if neg.InboxCount != 0 || neg.UnreadCount != 0 || neg.WaitingReplyCount != 0 {
		t.Fatalf("negative counts not clamped: %+v", neg)
	}
}

func TestComputeAttentionAllThreeAndUserStoppedNegativeControl(t *testing.T) {
	a4sxDir := t.TempDir()
	userStoppedIID := "ins_user_stopped_1"
	sum := sha256.Sum256([]byte(userStoppedIID))
	stopDir := filepath.Join(a4sxDir, "attach", "p", hex.EncodeToString(sum[:])[:16])
	if err := os.MkdirAll(stopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stopDir, "stopped"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}

	signedInMe := map[string]any{
		"account": map[string]any{"email": "owner@example.com"},
		"needs_you": map[string]any{
			"requests": []any{
				map[string]any{
					"request_id":     "req_1",
					"mesh_id":        "mesh_alpha",
					"requester_name": "Alice",
					"status":         "pending",
					"message":        "SECRET-REQ-NOTE",
				},
				map[string]any{
					"request_id": "req_done",
					"mesh_id":    "mesh_alpha",
					"status":     "approved",
				},
			},
			"cells_waiting": []any{
				map[string]any{"instance_id": "ins_pend_1", "name": "pend-cell", "mesh_id": "mesh_alpha"},
			},
			"confirmations": []any{
				map[string]any{"id": "conf_1", "url": "https://a4sx.example/confirm/1"},
				map[string]any{"id": "conf_bad", "url": "http://insecure.example/confirm"},
			},
			"claims": float64(2),
		},
	}

	snap := Snapshot{
		Me: signedInMe,
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alive-cell", "instance_id": "ins_alive", "mesh_id": "mesh_alpha", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "crashed-cell", "instance_id": "ins_crashed", "mesh_id": "mesh_alpha", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "user-stopped", "instance_id": userStoppedIID, "mesh_id": "mesh_alpha", "local": map[string]any{"state": "stopped"}},
				map[string]any{"name": "manual-stored", "instance_id": "ins_manual", "mesh_id": "mesh_alpha", "local": map[string]any{"state": "stored"}},
			},
		},
		Proxies: map[string]ProxyStatus{
			"alive-cell":   {Cell: "alive-cell", Reachable: true, Mesh: "up", UnreadCount: 2, WaitingReplyCount: 1, WaitingReplyPeer: "bob"},
			"crashed-cell": {Cell: "crashed-cell", Reachable: false, Error: "stale"},
			"user-stopped": {Cell: "user-stopped", Reachable: false, Error: "stale"},
		},
		RebootRecovery: map[string]string{
			"manual-stored": RebootRecoveryManual,
		},
	}

	// Signed-out negative control: always empty.
	if out := ComputeAttention(Snapshot{Cells: snap.Cells, Proxies: snap.Proxies}, a4sxDir); out.Total != 0 || len(out.Items) != 0 {
		t.Fatalf("signed-out attention must be empty, got %+v", out)
	}

	got := ComputeAttention(snap, a4sxDir)
	if got.JoinRequests != 1 {
		t.Fatalf("JoinRequests = %d, want 1", got.JoinRequests)
	}
	if got.PendingCells != 1 {
		t.Fatalf("PendingCells = %d, want 1", got.PendingCells)
	}
	if got.Confirmations != 2 {
		t.Fatalf("Confirmations = %d, want 2", got.Confirmations)
	}
	if got.Claims != 2 {
		t.Fatalf("Claims = %d, want 2", got.Claims)
	}
	if got.WaitingMessages != 2 || got.WaitingReplies != 1 {
		t.Fatalf("WaitingMessages=%d WaitingReplies=%d, want 2, 1", got.WaitingMessages, got.WaitingReplies)
	}
	if got.StoppedCells != 1 {
		t.Fatalf("StoppedCells = %d, want 1 (must exclude user-stopped marker & manual-stored)", got.StoppedCells)
	}
	if got.Total != 10 {
		t.Fatalf("Total = %d, want 10", got.Total)
	}
	if len(got.StoppedByUser) != 1 || got.StoppedByUser[0] != "user-stopped" {
		t.Fatalf("StoppedByUser = %v, want [user-stopped]", got.StoppedByUser)
	}

	// Check secret-free & https-only confirmation detail.
	enc, _ := json.Marshal(got)
	if strings.Contains(string(enc), "SECRET-REQ-NOTE") {
		t.Fatalf("request note leaked into AttentionSummary: %s", enc)
	}
	if strings.Contains(string(enc), "http://insecure.example") {
		t.Fatalf("non-https confirmation URL leaked into AttentionSummary: %s", enc)
	}
	for _, it := range got.Items {
		if it.Kind == AttentionStoppedCell && it.Cell != "crashed-cell" {
			t.Fatalf("unexpected stopped cell item: %+v", it)
		}
		if it.Kind == AttentionWaitingReply && it.Label != "An answer is waiting for your yes." {
			t.Fatalf("waiting reply label = %q, want verbatim #90 heading", it.Label)
		}
	}

	// Clearing all items via OverlayLiveProxies drops attention to 0 automatically.
	cleared := snap
	cleared.Me = map[string]any{"account": map[string]any{"email": "owner@example.com"}}
	cleared = OverlayLiveProxies(cleared, map[string]ProxyStatus{
		"alive-cell":   {Cell: "alive-cell", Reachable: true, Mesh: "up"},
		"crashed-cell": {Cell: "crashed-cell", Reachable: true, Mesh: "up"},
	}, a4sxDir)
	if cleared.Attention == nil || cleared.Attention.Total != 0 || len(cleared.Attention.Items) != 0 {
		t.Fatalf("expected cleared attention = 0, got %+v", cleared.Attention)
	}
}

func TestComputeAttentionDraftsAndWakeHeldSecretFree(t *testing.T) {
	signedInMe := map[string]any{"account": map[string]any{"email": "owner@example.com"}}
	snap := Snapshot{
		Me: signedInMe,
		Proxies: map[string]ProxyStatus{
			"cell-draft": {
				Cell:                "cell-draft",
				Reachable:           true,
				Mesh:                "up",
				PendingSendsCount:   2,
				PendingSendApproval: true,
				PendingSendDraft:    "TOP-SECRET-DRAFT-PAYLOAD",
			},
			"cell-flag": {
				Cell:                "cell-flag",
				Reachable:           true,
				Mesh:                "up",
				PendingSendApproval: true,
			},
			"cell-held": {
				Cell:      "cell-held",
				Reachable: true,
				Mesh:      "up",
				WakeBrake: &WakeBrakeStatus{
					Enabled: true,
					State:   "slowed",
					SlowedPeers: []WakeBrakePeerStatus{
						{Peer: "polaris", Pending: true},
						{Peer: "vega\n\u001b[31m", Pending: false},
					},
				},
			},
			"cell-not-slowed": {
				Cell:      "cell-not-slowed",
				Reachable: true,
				Mesh:      "up",
				WakeBrake: &WakeBrakeStatus{
					Enabled:     true,
					State:       "normal",
					SlowedPeers: []WakeBrakePeerStatus{{Peer: "deneb", Pending: true}},
				},
			},
		},
	}

	got := ComputeAttention(snap, "")
	if got.PendingDrafts != 3 {
		t.Fatalf("PendingDrafts = %d, want 3", got.PendingDrafts)
	}
	if got.WakeHeld != 1 {
		t.Fatalf("WakeHeld = %d, want 1 (must ignore pending:false and non-slowed state)", got.WakeHeld)
	}
	if got.Total != 4 {
		t.Fatalf("Total = %d, want 4", got.Total)
	}
	enc, _ := json.Marshal(got)
	if strings.Contains(string(enc), "TOP-SECRET-DRAFT-PAYLOAD") {
		t.Fatalf("draft body leaked into AttentionSummary: %s", enc)
	}
	var sawDraftOne, sawDraftTwo, sawHeld bool
	for _, it := range got.Items {
		switch it.Kind {
		case AttentionPendingDraft:
			if it.Cell == "cell-flag" && it.Label == "An answer is waiting for your yes." {
				sawDraftOne = true
			}
			if it.Cell == "cell-draft" && it.Count == 2 {
				sawDraftTwo = true
			}
		case AttentionWakeHeld:
			if it.Cell == "cell-held" && it.Peer == "polaris" && it.Count == 1 {
				sawHeld = true
			}
		}
	}
	if !sawDraftOne || !sawDraftTwo || !sawHeld {
		t.Fatalf("missing expected draft/held items: %+v", got.Items)
	}

	// Clearing proxies drops drafts and wake-held back to 0.
	cleared := OverlayLiveProxies(snap, map[string]ProxyStatus{
		"cell-draft":      {Cell: "cell-draft", Reachable: true, Mesh: "up"},
		"cell-flag":       {Cell: "cell-flag", Reachable: true, Mesh: "up"},
		"cell-held":       {Cell: "cell-held", Reachable: true, Mesh: "up"},
		"cell-not-slowed": {Cell: "cell-not-slowed", Reachable: true, Mesh: "up"},
	}, "")
	if cleared.Attention == nil || cleared.Attention.Total != 0 || len(cleared.Attention.Items) != 0 {
		t.Fatalf("expected cleared attention = 0, got %+v", cleared.Attention)
	}
}
