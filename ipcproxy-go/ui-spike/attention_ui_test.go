package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestTrayStateAttentionAmberEvenWithRunningCell(t *testing.T) {
	signedInMe := map[string]any{"account": map[string]any{"email": "owner@example.com"}}
	twoRunningCells := map[string]any{
		"cells": []any{
			map[string]any{"name": "cell-a", "instance_id": "ins_a", "mesh_id": "m1", "local": map[string]any{"state": "running"}},
			map[string]any{"name": "cell-b", "instance_id": "ins_b", "mesh_id": "m1", "local": map[string]any{"state": "running"}},
		},
	}

	// Case 1: pending join request while 2 cells run -> amber, tooltip mentions join request.
	sJoin := status.Snapshot{
		Me: map[string]any{
			"account": map[string]any{"email": "owner@example.com"},
			"needs_you": map[string]any{
				"requests": []any{map[string]any{"request_id": "req_1", "mesh_id": "m1", "requester_name": "Bob"}},
			},
		},
		Cells: twoRunningCells,
	}
	st, tip := trayState(sJoin)
	if st != "warn" || !strings.Contains(tip, "1 join request") {
		t.Fatalf("join request: got (%q, %q), want warn + '1 join request'", st, tip)
	}

	// Case 2: waiting message + waiting reply + pending draft + wake-held -> amber, tooltip has counts only (zero body/draft text).
	sMsg := status.Snapshot{
		Me:    signedInMe,
		Cells: twoRunningCells,
		Proxies: map[string]status.ProxyStatus{
			"cell-a": {
				Cell:                "cell-a",
				Reachable:           true,
				Mesh:                "up",
				UnreadCount:         2,
				WaitingReplyCount:   1,
				WaitingReplyPeer:    "polaris",
				PendingSendsCount:   1,
				PendingSendApproval: true,
				PendingSendDraft:    "SECRET-DRAFT-MUST-NOT-APPEAR",
			},
			"cell-b": {
				Cell:      "cell-b",
				Reachable: true,
				Mesh:      "up",
				WakeBrake: &status.WakeBrakeStatus{
					Enabled:     true,
					State:       "slowed",
					SlowedPeers: []status.WakeBrakePeerStatus{{Peer: "vega", Pending: true}},
				},
			},
		},
	}
	st, tip = trayState(sMsg)
	if st != "warn" || !strings.Contains(tip, "2 waiting messages") || !strings.Contains(tip, "1 waiting reply") || !strings.Contains(tip, "1 waiting draft") || !strings.Contains(tip, "1 held message") {
		t.Fatalf("waiting msg: got (%q, %q), want warn + counts", st, tip)
	}
	if strings.Contains(tip, "SECRET-DRAFT") {
		t.Fatalf("draft text leaked into tray tooltip: %q", tip)
	}

	// Case 3: 1 of 2 cells crashes -> amber (NOT green!).
	sCrash := status.Snapshot{
		Me:    signedInMe,
		Cells: twoRunningCells,
		Proxies: map[string]status.ProxyStatus{
			"cell-a": {Cell: "cell-a", Reachable: true, Mesh: "up"},
			"cell-b": {Cell: "cell-b", Reachable: false, Error: "stale"},
		},
	}
	st, tip = trayState(sCrash)
	if st != "warn" || !strings.Contains(tip, "1 stopped cell") {
		t.Fatalf("1-of-2 crash: got (%q, %q), want warn + '1 stopped cell'", st, tip)
	}

	// Negative control: user-stopped cell alongside 1 running cell -> stays green!
	sUserStop := status.Snapshot{
		Me: signedInMe,
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "cell-a", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "cell-b", "local": map[string]any{"state": "stopped"}},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"cell-a": {Cell: "cell-a", Reachable: true, Mesh: "up"},
			"cell-b": {Cell: "cell-b", Reachable: false, Error: "stale"},
		},
		RebootRecovery: map[string]string{
			"cell-b": status.RebootRecoveryStoppedByUser,
		},
	}
	st, tip = trayState(sUserStop)
	if st != "ok" || tip != "a4sx Mesh: 1 cell running here" {
		t.Fatalf("user-stopped negative control: got (%q, %q), want (ok, 'a4sx Mesh: 1 cell running here')", st, tip)
	}
}

func TestTrayTooltipUTF16Cap(t *testing.T) {
	long := strings.Repeat("🚀x", 100)
	got := truncateUTF16(long, maxTrayTooltipUTF16)
	units := utf16.Encode([]rune(got))
	if len(units) > maxTrayTooltipUTF16 {
		t.Fatalf("truncateUTF16 produced %d UTF-16 units (> %d)", len(units), maxTrayTooltipUTF16)
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("truncated tooltip missing ellipsis: %q", got)
	}
	attn := status.AttentionSummary{
		JoinRequests: 99, PendingCells: 88, Confirmations: 77, Claims: 66,
		WaitingMessages: 55, WaitingReplies: 44, StoppedCells: 33, Total: 462,
	}
	tip := formatTrayTooltip(2, attn)
	if n := len(utf16.Encode([]rune(tip))); n > maxTrayTooltipUTF16 {
		t.Fatalf("formatTrayTooltip exceeded %d UTF-16 units (%d): %q", maxTrayTooltipUTF16, n, tip)
	}
}

func TestTrayAttentionRowsAndSig(t *testing.T) {
	if rows := trayAttentionRows(status.AttentionSummary{}); len(rows) != 0 {
		t.Fatalf("expected 0 rows when clear, got %d", len(rows))
	}
	if sig := trayAttentionSig(status.AttentionSummary{}); sig != "" {
		t.Fatalf("expected empty sig when clear, got %q", sig)
	}
	attn := status.AttentionSummary{
		JoinRequests:    1,
		WaitingMessages: 2,
		StoppedCells:    1,
		Total:           4,
		Items: []status.AttentionItem{
			{Kind: status.AttentionJoinRequest, ID: "req_1", MeshID: "m1", Label: "Join request from Alice"},
			{Kind: status.AttentionWaitingMessage, ID: "cell-a", Cell: "cell-a", Count: 2, Label: "2 waiting messages in cell-a"},
			{Kind: status.AttentionStoppedCell, ID: "cell-b", MeshID: "m1", Cell: "cell-b", Count: 1, Label: "cell-b stopped"},
		},
	}
	rows := trayAttentionRows(attn)
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(rows))
	}
	if rows[0].Nav.Kind != status.AttentionJoinRequest || rows[0].Nav.ID != "req_1" || rows[0].Nav.MeshID != "m1" {
		t.Fatalf("unexpected row[0] nav: %+v", rows[0].Nav)
	}
	if rows[1].Nav.Kind != status.AttentionWaitingMessage || rows[1].Nav.Cell != "cell-a" {
		t.Fatalf("unexpected row[1] nav: %+v", rows[1].Nav)
	}
	if rows[2].Nav.Kind != status.AttentionStoppedCell || rows[2].Nav.Cell != "cell-b" {
		t.Fatalf("unexpected row[2] nav: %+v", rows[2].Nav)
	}
	if sig := trayAttentionSig(attn); sig == "" {
		t.Fatal("expected non-empty sig")
	}

	// Fallback row when >3 items exist and only claims remain in summary mode.
	claimsAttn := status.AttentionSummary{
		Claims: 2,
		Total:  2,
		Items: []status.AttentionItem{
			{Kind: status.AttentionClaim, ID: "claim-1", Label: "Claim 1"},
			{Kind: status.AttentionClaim, ID: "claim-2", Label: "Claim 2"},
			{Kind: status.AttentionClaim, ID: "claim-3", Label: "Claim 3"},
			{Kind: status.AttentionClaim, ID: "claim-4", Label: "Claim 4"},
		},
	}
	claimRows := trayAttentionRows(claimsAttn)
	if len(claimRows) != 1 || claimRows[0].Nav.Kind != status.AttentionClaim || claimRows[0].Label != "2 pending claims" {
		t.Fatalf("unexpected claim fallback rows: %+v", claimRows)
	}

	// Summary mode (>3 items) routes pending_draft / wake_held clicks to the right cell.
	draftAttn := status.AttentionSummary{
		PendingDrafts: 1,
		WakeHeld:      2,
		Total:         3,
		Items: []status.AttentionItem{
			{Kind: status.AttentionPendingDraft, ID: "cell-a", Cell: "cell-a", Label: "An answer is waiting for your yes."},
			{Kind: status.AttentionWakeHeld, ID: "cell-b", Cell: "cell-b", Label: "1 message held in cell-b"},
			{Kind: status.AttentionWakeHeld, ID: "cell-c", Cell: "cell-c", Label: "1 message held in cell-c"},
			{Kind: status.AttentionStoppedCell, ID: "cell-d", Cell: "cell-d", Label: "cell-d stopped"},
		},
	}
	draftRows := trayAttentionRows(draftAttn)
	if len(draftRows) != 1 || draftRows[0].Nav.Kind != status.AttentionPendingDraft || draftRows[0].Nav.Cell != "cell-a" {
		t.Fatalf("unexpected draft summary rows: %+v", draftRows)
	}
}

func TestUIPendingNavRoundTrip(t *testing.T) {
	ui := newUI(status.Amdx{}, status.NewFeedPaused(t.TempDir(), nil), false)
	if ui.PopPendingNav() != nil {
		t.Fatal("expected nil initially")
	}
	if l := ui.Live(); l.HasPendingNav {
		t.Fatal("expected HasPendingNav=false initially")
	}
	want := status.AttentionNav{Kind: status.AttentionJoinRequest, ID: "req_9", MeshID: "mesh_1"}
	ui.SetPendingNav(want)
	if l := ui.Live(); !l.HasPendingNav {
		t.Fatal("expected HasPendingNav=true after SetPendingNav")
	}
	got := ui.PopPendingNav()
	if got == nil || *got != want {
		t.Fatalf("PopPendingNav() = %+v, want %+v", got, want)
	}
	if ui.PopPendingNav() != nil {
		t.Fatal("PopPendingNav() must clear after read")
	}
	if l := ui.Live(); l.HasPendingNav {
		t.Fatal("expected HasPendingNav=false after pop")
	}
}

func TestH5QuietNoPopupsAndProblemsErrorOnly(t *testing.T) {
	// Zero OS notification/balloon APIs in ui-spike/*.go.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"Shell_NotifyIcon", "NIF_INFO", "UNUserNotification", "NSUserNotification", "notify-send"}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(ent.Name())
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, tok := range banned {
			if strings.Contains(src, tok) {
				t.Fatalf("%s contains banned OS popup API %q", ent.Name(), tok)
			}
		}
	}

	// Verify poll/attention functions in assets/app.js never call showToast.
	appJSBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	appJS := string(appJSBytes)
	for _, fn := range []string{"async function loadSnap()", "async function loadLive()", "function renderAttentionUI()", "async function checkPendingNav()"} {
		idx := strings.Index(appJS, fn)
		if idx < 0 {
			t.Fatalf("assets/app.js missing %s", fn)
		}
		end := idx + 1500
		if end > len(appJS) {
			end = len(appJS)
		}
		chunk := appJS[idx:end]
		if stop := strings.Index(chunk, "\n}\n"); stop > 0 {
			chunk = chunk[:stop]
		}
		if strings.Contains(chunk, "showToast(") {
			t.Fatalf("%s must stay quiet and never call showToast()", fn)
		}
	}
}
