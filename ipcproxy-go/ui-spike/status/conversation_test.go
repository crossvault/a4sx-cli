package status

import (
	"testing"
)

func TestBuildConversationOwnOnlyEnforcement(t *testing.T) {
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha"},
				map[string]any{"name": "beta"},
			},
		},
		MeshPeers: map[string]any{
			"msh_1": []any{
				map[string]any{"name": "outsider"},
			},
		},
	}
	live := Live{
		Recent: []Event{
			{T: 100, Cell: "alpha", Kind: "delivered", Peer: "outsider", Op: "ask"},
			{T: 101, Cell: "alpha", Kind: "delivered", Peer: "beta", Op: "ask"},
		},
	}

	// Refuses unowned cellA.
	v := BuildConversation(snap, live, "outsider", "alpha")
	if v.Error != TextConversationOwnOnly {
		t.Fatalf("expected own-only error for unowned cellA, got %q", v.Error)
	}
	if len(v.Entries) != 0 {
		t.Fatalf("expected 0 entries for unowned cellA, got %d", len(v.Entries))
	}

	// Refuses unowned cellB.
	v = BuildConversation(snap, live, "alpha", "outsider")
	if v.Error != TextConversationOwnOnly {
		t.Fatalf("expected own-only error for unowned cellB, got %q", v.Error)
	}
	if len(v.Entries) != 0 {
		t.Fatalf("expected 0 entries for unowned cellB, got %d", len(v.Entries))
	}

	// When cellB is empty, peer-only events involving outsider must still be filtered out.
	v = BuildConversation(snap, live, "alpha", "")
	if v.Error != "" {
		t.Fatalf("unexpected error: %q", v.Error)
	}
	if len(v.Entries) != 1 || v.Entries[0].From != "beta" || v.Entries[0].To != "alpha" {
		t.Fatalf("expected only beta->alpha entry, got %+v", v.Entries)
	}
}

func TestBuildConversationCombinesSourcesAndDedupes(t *testing.T) {
	psAlpha := ProxyStatus{
		Cell: "alpha",
		PendingSends: []PendingSendSummary{
			{
				DraftID:      "drf_1",
				WakingMsgID:  "msg_in_1",
				OutMsgID:     "msg_out_1",
				Peer:         "beta",
				DraftVisible: "Yes, PR looks good.",
				State:        "awaiting approval",
			},
		},
		WaitingReplyCount: 1,
		WaitingReplyPeer:  "beta",
	}
	psBeta := ProxyStatus{
		Cell: "beta",
		LastAutoSent: &AutoSentSummary{
			MsgID:       "msg_reply_1",
			WakingMsgID: "msg_ask_1",
			Peer:        "alpha",
			TextVisible: "Done running checks.",
			SentAt:      "2026-12-25T12:00:00Z",
			OK:          true,
		},
	}
	snap := &Snapshot{
		Proxies: map[string]ProxyStatus{
			"alpha": psAlpha,
			"beta":  psBeta,
		},
	}
	live := Live{
		Proxies: map[string]ProxyStatus{
			"alpha": psAlpha, // duplicate should be deduped
		},
		Recent: []Event{
			{T: parseRFC3339Unix("2026-12-25T11:59:00Z"), Cell: "beta", Kind: "delivered", Peer: "alpha (msh_1)", Op: "ask"},
			{T: parseRFC3339Unix("2026-12-25T12:01:00Z"), Cell: "alpha", Kind: "sent", Peer: "beta", Op: "reply"},
			{T: parseRFC3339Unix("2026-12-25T12:02:00Z"), Cell: "gamma", Kind: "sent", Peer: "beta", Op: "reply"},
		},
	}

	v := BuildConversation(snap, live, "alpha", "beta")
	if !v.ReadOnly {
		t.Fatal("expected ReadOnly=true")
	}
	if v.Error != "" {
		t.Fatalf("unexpected error: %q", v.Error)
	}
	if len(v.Entries) != 5 {
		t.Fatalf("expected 5 entries (delivered, auto_sent, sent, draft, waiting_reply), got %d: %+v", len(v.Entries), v.Entries)
	}
	if v.Entries[0].Kind != "delivered" || v.Entries[0].From != "alpha" || v.Entries[0].To != "beta" {
		t.Fatalf("unexpected first entry: %+v", v.Entries[0])
	}
	if v.Entries[1].Kind != "auto_sent" || v.Entries[1].Summary != "Done running checks." {
		t.Fatalf("unexpected second entry: %+v", v.Entries[1])
	}
	if v.Entries[2].Kind != "sent" {
		t.Fatalf("unexpected third entry: %+v", v.Entries[2])
	}
}

func TestBuildConversationEmptyState(t *testing.T) {
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha"},
				map[string]any{"name": "beta"},
			},
		},
	}
	v := BuildConversation(snap, Live{}, "alpha", "beta")
	if v.Error != "" {
		t.Fatalf("unexpected error: %q", v.Error)
	}
	if len(v.Entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(v.Entries))
	}
	if v.EmptyReason != TextConversationEmpty {
		t.Fatalf("expected honest empty reason, got %q", v.EmptyReason)
	}
}

func TestBuildConversationScrubsSecretsAndHandlesEdgeCases(t *testing.T) {
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha"},
				map[string]any{"name": "beta"},
			},
		},
		Proxies: map[string]ProxyStatus{
			"alpha": {
				Cell:                  "alpha",
				PendingSendApproval:   true,
				PendingSendPeer:       "beta",
				PendingSendDraftID:    "drf_legacy",
				PendingSendDraft:      "Use Bearer sk-secretvalue1234567890 and a4sx_minv_abcdef1234",
				PendingSendDraftTrunc: true,
				PendingSendState:      "failed",
				PendingSendError:      "auth failed: token=a4sx_tok_xyz12345",
			},
			"beta": {
				Cell: "beta",
				LastAutoSent: &AutoSentSummary{
					MsgID: "msg_fail_1",
					Peer:  "alpha",
					Text:  "See https://example.com/hook?token=supersecret#frag",
					OK:    false,
					Error: "failed with a4sx_key_secret999",
				},
			},
		},
	}
	live := Live{
		Recent: []Event{
			{T: 200, Cell: "alpha", Kind: "drop", Peer: "outsider", Why: "blocked"},
			{T: 201, Cell: "alpha", Kind: "drop", Peer: "", Why: "bad Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		},
	}

	v := BuildConversation(snap, live, "alpha", "beta")
	if v.Error != "" {
		t.Fatalf("unexpected error: %q", v.Error)
	}
	if len(v.Entries) != 2 {
		t.Fatalf("expected 2 entries for alpha<->beta, got %d: %+v", len(v.Entries), v.Entries)
	}
	for _, e := range v.Entries {
		for _, secret := range []string{"sk-secretvalue1234567890", "a4sx_minv_abcdef1234", "a4sx_tok_xyz12345", "a4sx_key_secret999", "supersecret", "#frag"} {
			if containsSubstr(e.Summary, secret) || containsSubstr(e.Status, secret) {
				t.Fatalf("secret %q leaked in entry %+v", secret, e)
			}
		}
	}
	var sawLegacyDraft, sawFailedAuto bool
	for _, e := range v.Entries {
		if e.ID == "drf_legacy" {
			sawLegacyDraft = true
			if !e.Truncated {
				t.Fatalf("expected Truncated=true on legacy draft %+v", e)
			}
		}
		if e.ID == "msg_fail_1" {
			sawFailedAuto = true
			if e.Direction != "replied" {
				t.Fatalf("expected Direction=replied on failed auto_sent %+v", e)
			}
		}
	}
	if !sawLegacyDraft || !sawFailedAuto {
		t.Fatalf("missing expected entries: draft=%v auto=%v entries=%+v", sawLegacyDraft, sawFailedAuto, v.Entries)
	}

	// Single-cell view includes own-cell drop with empty peer, still excludes outsider peer.
	vAll := BuildConversation(snap, live, "alpha", "")
	foundDrop := false
	for _, e := range vAll.Entries {
		if e.To == "outsider" || e.From == "outsider" {
			t.Fatalf("outsider event leaked into single-cell view: %+v", e)
		}
		if e.Kind == "drop" {
			foundDrop = true
			if containsSubstr(e.Summary, "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U") {
				t.Fatalf("JWT leaked in drop event summary: %q", e.Summary)
			}
		}
	}
	if !foundDrop {
		t.Fatalf("expected own-cell drop event in single-cell view, got %+v", vAll.Entries)
	}

	// Nil snapshot returns honest empty/refused state without panicking.
	vNil := BuildConversation(nil, Live{}, "alpha", "beta")
	if !vNil.ReadOnly || vNil.Error != TextConversationOwnOnly || len(vNil.Entries) != 0 {
		t.Fatalf("unexpected nil snapshot result: %+v", vNil)
	}
}

func containsSubstr(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(s) < len(sub) {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
