package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPInboxNeverDropsUnread65thRefused(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPNoDrop64")
	if err != nil {
		t.Fatal(err)
	}
	// 4 senders x 16 unread = 64 unread total.
	for s := 0; s < 4; s++ {
		for i := 0; i < 16; i++ {
			if err := store.Append(MCPInboxMessage{
				MsgID: fmt.Sprintf("s%d-m%02d", s, i),
				From:  fmt.Sprintf("peer-%d", s),
				Mesh:  "mesh-1",
				Body:  "unread payload",
			}); err != nil {
				t.Fatalf("Append s%d-m%02d: %v", s, i, err)
			}
		}
	}
	// 65th unread message from a 5th sender MUST be refused (unread never dropped).
	err = store.Append(MCPInboxMessage{
		MsgID: "s4-m00",
		From:  "peer-4",
		Mesh:  "mesh-1",
		Body:  "65th unread",
	})
	if !errors.Is(err, ErrMCPInboxFull) {
		t.Fatalf("65th unread Append = %v, want ErrMCPInboxFull", err)
	}
	total, unread, err := store.Stats()
	if err != nil || total != 64 || unread != 64 {
		t.Fatalf("Stats = (%d, %d, %v), want (64, 64, nil)", total, unread, err)
	}
	// Mark 2 messages read; oldest read messages make room for 2 new unread messages.
	if _, err := store.Read("s0-m00"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read("s0-m01"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("s4-new-%02d", i),
			From:  "peer-4",
			Mesh:  "mesh-1",
			Body:  "fits after read",
		}); err != nil {
			t.Fatalf("Append after read %d: %v", i, err)
		}
	}
	// Now 64 unread again; read messages s0-m00 and s0-m01 were evicted, s0-m02..s3-m15 all preserved.
	if _, err := store.Read("s0-m00"); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("evicted read s0-m00 Read = %v, want ErrMCPInboxNotFound", err)
	}
	if _, err := store.Read("s0-m01"); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("evicted read s0-m01 Read = %v, want ErrMCPInboxNotFound", err)
	}
	// 65th unread again refused.
	if err := store.Append(MCPInboxMessage{
		MsgID: "s4-new-02",
		From:  "peer-4",
		Mesh:  "mesh-1",
		Body:  "refused again",
	}); !errors.Is(err, ErrMCPInboxFull) {
		t.Fatalf("second 65th unread Append = %v, want ErrMCPInboxFull", err)
	}
}

func TestMCPInboxPerSenderCap17thRefusedOthersAccepted(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPQuota16")
	if err != nil {
		t.Fatal(err)
	}
	// Alice sends 16 unread messages -> all accepted.
	for i := 0; i < MCPInboxMaxPerSender; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("alice-%02d", i),
			From:  "alice",
			Mesh:  "mesh-1",
			Body:  "hi",
		}); err != nil {
			t.Fatalf("alice %d: %v", i, err)
		}
	}
	// 17th from alice (even with different case) -> refused with ErrMCPInboxSenderQuotaFull.
	if err := store.Append(MCPInboxMessage{
		MsgID: "alice-16",
		From:  "Alice",
		Mesh:  "mesh-1",
		Body:  "too many",
	}); !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
		t.Fatalf("17th from alice = %v, want ErrMCPInboxSenderQuotaFull", err)
	}
	// Other senders still accepted up to total cap 64!
	for _, sender := range []string{"bob", "carol", "dave"} {
		for i := 0; i < MCPInboxMaxPerSender; i++ {
			if err := store.Append(MCPInboxMessage{
				MsgID: fmt.Sprintf("%s-%02d", sender, i),
				From:  sender,
				Mesh:  "mesh-1",
				Body:  "hi",
			}); err != nil {
				t.Fatalf("%s %d: %v", sender, i, err)
			}
		}
	}
	total, unread, err := store.Stats()
	if err != nil || total != 64 || unread != 64 {
		t.Fatalf("Stats = (%d, %d, %v), want (64, 64, nil)", total, unread, err)
	}
	// Reading 1 of alice's messages drops her unread count to 15 and makes 1 read slot reclaimable.
	if _, err := store.Read("alice-00"); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{
		MsgID: "alice-16",
		From:  "alice",
		Mesh:  "mesh-1",
		Body:  "now fits",
	}); err != nil {
		t.Fatalf("alice-16 after reading alice-00: %v", err)
	}
	if _, err := store.Read("alice-00"); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("alice-00 should have been evicted as oldest read, got %v", err)
	}
}

func TestMCPInboxByteLimitsPerSenderAndTotal(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPBytes01")
	if err != nil {
		t.Fatal(err)
	}
	chunk := strings.Repeat("B", 30*1024)
	// s1 sends 2 x 30 KiB (~60 KiB <= 64 KiB).
	for i := 0; i < 2; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("s1-%02d", i),
			From:  "s1",
			Mesh:  "mesh-1",
			Body:  chunk,
		}); err != nil {
			t.Fatalf("s1 %d: %v", i, err)
		}
	}
	// 3rd 30 KiB from s1 exceeds 64 KiB per-sender cap -> ErrMCPInboxSenderQuotaFull.
	if err := store.Append(MCPInboxMessage{
		MsgID: "s1-02",
		From:  "s1",
		Mesh:  "mesh-1",
		Body:  chunk,
	}); !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
		t.Fatalf("3rd 30KiB from s1 = %v, want ErrMCPInboxSenderQuotaFull", err)
	}
	// Other senders fill total up to 256 KiB (8 total x 30 KiB = ~242 KiB fits; 9th exceeds 256 KiB).
	refusedTotal := false
	for s := 2; s <= 6; s++ {
		for i := 0; i < 2; i++ {
			err := store.Append(MCPInboxMessage{
				MsgID: fmt.Sprintf("s%d-%02d", s, i),
				From:  fmt.Sprintf("s%d", s),
				Mesh:  "mesh-1",
				Body:  chunk,
			})
			if errors.Is(err, ErrMCPInboxFull) {
				refusedTotal = true
				break
			}
			if err != nil {
				t.Fatalf("s%d-%02d unexpected err: %v", s, i, err)
			}
		}
		if refusedTotal {
			break
		}
	}
	if !refusedTotal {
		t.Fatal("expected ErrMCPInboxFull when total 256 KiB byte cap reached")
	}
	// Verify s1-00 and s1-01 were never dropped.
	sums, _, err := store.List(true, 0)
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, s := range sums {
		present[s.MsgID] = true
	}
	if !present["s1-00"] || !present["s1-01"] {
		t.Fatalf("unread messages from s1 were dropped: %v", present)
	}
	// Reading s1-00 frees byte room for another 30 KiB message from s1.
	if _, err := store.Read("s1-00"); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{
		MsgID: "s1-02",
		From:  "s1",
		Mesh:  "mesh-1",
		Body:  chunk,
	}); err != nil {
		t.Fatalf("s1-02 after reading s1-00: %v", err)
	}
}

func TestMCPInboxBackwardCompatOlderFullerFile(t *testing.T) {
	t.Run("over_per_sender_limit", func(t *testing.T) {
		inboxDir := filepath.Join(t.TempDir(), "inbox")
		if err := os.MkdirAll(inboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := NewMCPInbox(inboxDir, "ins_MCPLegacy1")
		if err != nil {
			t.Fatal(err)
		}
		// Pre-existing v1 file written by an older version with 30 unread messages from one sender.
		var msgs []MCPInboxMessage
		for i := 0; i < 30; i++ {
			msgs = append(msgs, MCPInboxMessage{
				MsgID:      fmt.Sprintf("old-alice-%02d", i),
				From:       "alice",
				Mesh:       "mesh-1",
				ReceivedAt: "2026-12-01T00:00:00Z",
				Body:       fmt.Sprintf("legacy body %d", i),
				Read:       false,
			})
		}
		raw, err := json.Marshal(mcpInboxDoc{V: 1, Messages: msgs})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(store.Path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		// All 30 remain readable, nothing deleted.
		total, unread, err := store.Stats()
		if err != nil || total != 30 || unread != 30 {
			t.Fatalf("Stats = (%d, %d, %v), want (30, 30, nil)", total, unread, err)
		}
		// Alice's 31st is refused without deleting any of her 30 messages.
		if err := store.Append(MCPInboxMessage{
			MsgID: "new-alice-30", From: "alice", Mesh: "mesh-1", Body: "blocked",
		}); !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
			t.Fatalf("alice 31st = %v, want ErrMCPInboxSenderQuotaFull", err)
		}
		// Another sender (bob) can still append, and all 30 of alice's messages stay intact!
		if err := store.Append(MCPInboxMessage{
			MsgID: "bob-00", From: "bob", Mesh: "mesh-1", Body: "hello",
		}); err != nil {
			t.Fatalf("bob append on legacy file: %v", err)
		}
		total, unread, err = store.Stats()
		if err != nil || total != 31 || unread != 31 {
			t.Fatalf("Stats after bob = (%d, %d, %v), want (31, 31, nil)", total, unread, err)
		}
		got, err := store.Read("old-alice-29")
		if err != nil || got.Body != "legacy body 29" {
			t.Fatalf("Read(old-alice-29) = (%+v, %v)", got, err)
		}
	})

	t.Run("over_total_limit", func(t *testing.T) {
		inboxDir := filepath.Join(t.TempDir(), "inbox")
		if err := os.MkdirAll(inboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := NewMCPInbox(inboxDir, "ins_MCPLegacy2")
		if err != nil {
			t.Fatal(err)
		}
		// Pre-existing file with 70 unread messages (>64 total).
		var msgs []MCPInboxMessage
		for i := 0; i < 70; i++ {
			msgs = append(msgs, MCPInboxMessage{
				MsgID:      fmt.Sprintf("legacy-%03d", i),
				From:       fmt.Sprintf("peer-%02d", i%5),
				Mesh:       "mesh-1",
				ReceivedAt: "2026-12-01T00:00:00Z",
				Body:       fmt.Sprintf("body %d", i),
				Read:       false,
			})
		}
		raw, err := json.Marshal(mcpInboxDoc{V: 1, Messages: msgs})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(store.Path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		// New message is refused, and all 70 messages stay readable with nothing deleted.
		if err := store.Append(MCPInboxMessage{
			MsgID: "new-msg", From: "fresh-peer", Mesh: "mesh-1", Body: "hi",
		}); !errors.Is(err, ErrMCPInboxFull) {
			t.Fatalf("Append on 70-msg legacy file = %v, want ErrMCPInboxFull", err)
		}
		total, unread, err := store.Stats()
		if err != nil || total != 70 || unread != 70 {
			t.Fatalf("Stats = (%d, %d, %v), want (70, 70, nil)", total, unread, err)
		}
		got, err := store.Read("legacy-069")
		if err != nil || got.Body != "body 69" {
			t.Fatalf("Read(legacy-069) = (%+v, %v)", got, err)
		}
	})
}

func TestMCPAttachWireRefusalDroppedQueueFullAndNackRateLimited(t *testing.T) {
	flowsPath := filepath.Join(t.TempDir(), "flows.json")
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
	}, nil)
	f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
	p := f.p
	p.rate = map[string]int{"burst": 200, "per_min": 2000, "total_burst": 200, "total_per_min": 2000}
	p.inbound = NewBucket(200, 2000)
	bobLink := attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)

	// Send 16 unread messages from bob -> all accepted with rcpt inbox.
	for i := 0; i < MCPInboxMaxPerSender; i++ {
		fr := map[string]any{
			"v": V, "op": "msg", "msg_id": fmt.Sprintf("01BOB%04d.L1", i), "origin_proxy": "p-bob", "rcpt": true,
			"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
			"from": map[string]any{"aid": nmBobAid, "name": "bob"},
			"to":   map[string]any{"aid": nmSelfAid},
			"body": fmt.Sprintf("msg %d", i),
		}
		p.onMsg(bobLink, fr, &msgMarks{})
		frames := drainWireFrames(bobLink)
		if len(frames) != 1 || frames[0]["op"] != "rcpt" || frames[0]["status"] != "inbox" {
			t.Fatalf("msg %d wire frames = %v, want rcpt inbox", i, frames)
		}
	}

	// 17th message from bob WITH rcpt: true -> rcpt dropped / queue_full!
	fr17 := map[string]any{
		"v": V, "op": "msg", "msg_id": "01BOB0016.L1", "origin_proxy": "p-bob", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "17th with rcpt",
	}
	p.onMsg(bobLink, fr17, &msgMarks{})
	frames := drainWireFrames(bobLink)
	if len(frames) != 1 || frames[0]["op"] != "rcpt" || frames[0]["status"] != "dropped" || frames[0]["detail"] != "queue_full" {
		t.Fatalf("17th (rcpt=true) wire frames = %v, want rcpt dropped queue_full", frames)
	}

	// 18th message from bob WITHOUT rcpt -> nack rate_limited!
	fr18 := map[string]any{
		"v": V, "op": "msg", "msg_id": "01BOB0017.L1", "origin_proxy": "p-bob",
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "18th without rcpt",
	}
	p.onMsg(bobLink, fr18, &msgMarks{})
	frames = drainWireFrames(bobLink)
	if len(frames) != 1 || frames[0]["op"] != "nack" || frames[0]["reason"] != "rate_limited" {
		t.Fatalf("18th (no rcpt) wire frames = %v, want nack rate_limited", frames)
	}

	// Verify all 16 original unread messages are still intact.
	total, unread, err := f.ep.inbox.Stats()
	if err != nil || total != 16 || unread != 16 {
		t.Fatalf("inbox Stats = (%d, %d, %v), want (16, 16, nil)", total, unread, err)
	}
}

func TestMCPInboxHTMLEscapingDoesNotOvercountPerSenderCap(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPHtml01")
	if err != nil {
		t.Fatal(err)
	}
	// ~33 KiB HTML payload where <, >, & would expand to 6 bytes each under json.Marshal,
	// exceeding 64 KiB if encoded bytes were counted instead of len(Body).
	unit := "<a&b>"
	htmlBody := strings.Repeat(unit, (33*1024)/len(unit))
	if len(htmlBody) <= 32*1024 || len(htmlBody) >= MCPInboxMaxBytesPerSender {
		t.Fatalf("unexpected htmlBody length: %d", len(htmlBody))
	}
	if err := store.Append(MCPInboxMessage{
		MsgID: "html-1",
		From:  "alice",
		Mesh:  "mesh-1",
		Body:  htmlBody,
	}); err != nil {
		t.Fatalf("33 KiB HTML message should fit empty inbox, got: %v", err)
	}
	// Ensure exact body round-trips.
	got, err := store.Read("html-1")
	if err != nil || got.Body != htmlBody {
		t.Fatalf("Read(html-1) mismatch: err=%v len=%d want=%d", err, len(got.Body), len(htmlBody))
	}

	// Sender quota still blocks flooding unread body bytes > 64 KiB (2 x 33 KiB = 66 KiB > 64 KiB).
	store2, err := NewMCPInbox(inboxDir, "ins_MCPHtml02")
	if err != nil {
		t.Fatal(err)
	}
	if err := store2.Append(MCPInboxMessage{
		MsgID: "html-flood-0",
		From:  "bob",
		Mesh:  "mesh-1",
		Body:  htmlBody,
	}); err != nil {
		t.Fatalf("first 33 KiB HTML message should fit: %v", err)
	}
	if err := store2.Append(MCPInboxMessage{
		MsgID: "html-flood-1",
		From:  "bob",
		Mesh:  "mesh-1",
		Body:  htmlBody,
	}); !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
		t.Fatalf("2nd 33 KiB HTML message = %v, want ErrMCPInboxSenderQuotaFull", err)
	}
	// A 45 KiB all-'<' HTML message into an empty inbox MUST be accepted with exact round-trip
	// (SetEscapeHTML(false) prevents 6x expansion from tripping the 256 KiB total file limit).
	store3, err := NewMCPInbox(inboxDir, "ins_MCPHtml03")
	if err != nil {
		t.Fatal(err)
	}
	html45k := strings.Repeat("<", 45*1024)
	if err := store3.Append(MCPInboxMessage{
		MsgID: "html-45k",
		From:  "carol",
		Mesh:  "mesh-1",
		Body:  html45k,
	}); err != nil {
		t.Fatalf("45 KiB all-'<' HTML message into empty inbox should be accepted, got: %v", err)
	}
	raw45k, err := os.ReadFile(store3.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw45k), `\u003c`) {
		t.Fatalf("expected persisted inbox JSON not to HTML-escape '<'")
	}
	if len(raw45k) >= MCPInboxMaxBytes || len(raw45k) > 46*1024 {
		t.Fatalf("unexpected persisted size for 45 KiB all-'<' message: %d bytes", len(raw45k))
	}
	got45k, err := store3.Read("html-45k")
	if err != nil || got45k.Body != html45k {
		t.Fatalf("Read(html-45k) mismatch: err=%v len=%d want=%d", err, len(got45k.Body), len(html45k))
	}
	// A 45 KiB message containing <, >, and & also fits without HTML escaping.
	store4, err := NewMCPInbox(inboxDir, "ins_MCPHtml04")
	if err != nil {
		t.Fatal(err)
	}
	html45kMix := strings.Repeat("<>&", (45*1024)/3)
	if err := store4.Append(MCPInboxMessage{
		MsgID: "html-45k-mix",
		From:  "dave",
		Mesh:  "mesh-1",
		Body:  html45kMix,
	}); err != nil {
		t.Fatalf("45 KiB '<>&' HTML message into empty inbox should be accepted, got: %v", err)
	}
	raw45kMix, err := os.ReadFile(store4.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw45kMix), `\u003c`) || strings.Contains(string(raw45kMix), `\u003e`) || strings.Contains(string(raw45kMix), `\u0026`) {
		t.Fatalf("expected persisted inbox JSON not to HTML-escape '<', '>', or '&'")
	}
	got45kMix, err := store4.Read("html-45k-mix")
	if err != nil || got45kMix.Body != html45kMix {
		t.Fatalf("Read(html-45k-mix) mismatch: err=%v len=%d want=%d", err, len(got45kMix.Body), len(html45kMix))
	}
	// A single unread message > 64 KiB per-sender cap is still rejected.
	if err := store2.Append(MCPInboxMessage{
		MsgID: "html-over-sender",
		From:  "carol",
		Mesh:  "mesh-1",
		Body:  strings.Repeat("<", MCPInboxMaxBytesPerSender+1),
	}); !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
		t.Fatalf("65 KiB all-'<' unread HTML message = %v, want ErrMCPInboxSenderQuotaFull", err)
	}
	// A single message exceeding MCPInboxMaxBytes on disk is still rejected as ErrMCPInboxTooLarge.
	if err := store2.Append(MCPInboxMessage{
		MsgID: "html-huge",
		From:  "eve",
		Mesh:  "mesh-1",
		Body:  strings.Repeat("<", MCPInboxMaxBytes+1),
	}); !errors.Is(err, ErrMCPInboxTooLarge) {
		t.Fatalf("257 KiB all-'<' HTML message = %v, want ErrMCPInboxTooLarge", err)
	}
}
