package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func newInMemoryFuzzProxy(tb testing.TB, baseDir string) (*Proxy, *Link) {
	tb.Helper()
	stateDir := filepath.Join(baseDir, "state")
	cfgDir := filepath.Join(baseDir, "cfg")
	rtDir := filepath.Join(baseDir, "rt")
	for _, d := range []string{stateDir, cfgDir, rtDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			tb.Fatalf("mkdir %s: %v", d, err)
		}
	}
	identPath := filepath.Join(stateDir, "identity.json")
	ident := EnsureIdentity(identPath, "fuzz-self", "")
	aid, _ := ident["aid"].(string)
	if err := os.WriteFile(filepath.Join(cfgDir, OverlayMarker), []byte(aid+"\n"), 0o600); err != nil {
		tb.Fatalf("write overlay marker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, HrunMarker), []byte("1\n"), 0o600); err != nil {
		tb.Fatalf("write hrun marker: %v", err)
	}
	p := New(map[string]any{
		"agent":               "fuzz-self",
		"proxy_id":            "px_fuzz_self_01",
		"state_dir":           stateDir,
		"config_dir":          cfgDir,
		"runtime_dir":         rtDir,
		"link_queue":          64,
		"link_send_timeout_s": 0.1,
	})
	l := newLink(p, "fuzz-peer", nil, nil)
	return p, l
}

// FuzzProxyInboundFrame fuzzes inbound JSON link frames (msg, rcpt, nack, announce, withdraw,
// reserved ops, malformed JSON, nested/oversized payloads, control characters).
// Invariant: oneFrame must never panic uncaught regardless of untrusted wire bytes.
func FuzzProxyInboundFrame(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"v":1,"op":"msg","msg_id":"m1","from":"peer","to":"fuzz-self","body":"hello"}`),
		[]byte(`{"v":1,"op":"rcpt","msg_id":"m1","status":"delivered","detail":"ok"}`),
		[]byte(`{"v":1,"op":"rcpt","msg_id":"m1","status":"held","detail":"busy"}`),
		[]byte(`{"v":1,"op":"rcpt","msg_id":"m1","status":"dropped","detail":"full"}`),
		[]byte(`{"v":1,"op":"nack","msg_id":"m1","reason":"bad_frame","detail":"oops"}`),
		[]byte(`{"v":1,"op":"nack","msg_id":"m1","reason":"unsupported","ref_op":"future_op"}`),
		[]byte(`{"v":1,"op":"announce","aid":"a1","name":"peer","slot":"s1","launch":"l1","seq":1,"epoch":1}`),
		[]byte(`{"v":1,"op":"withdraw","aid":"a1","slot":"s1","launch":"l1","seq":2,"epoch":1}`),
		[]byte(`{"v":1,"op":"msg","msg_id":12345,"from":null,"body":["not","a","string"]}`),
		[]byte(`{"v":999,"op":"msg","msg_id":"m1"}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{"v":1,"op":"msg","msg_id":"\u0000\r\n\u001b[31m","body":"\u202e\u200b"}`),
		[]byte(`{broken json`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	baseDir := f.TempDir()
	p, l := newInMemoryFuzzProxy(f, baseDir)

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256*1024 {
			raw = raw[:256*1024]
		}
		// Drain link send queue in non-blocking fashion so repeated frames never block.
		p.oneFrame(l, raw)
		for {
			select {
			case <-l.q:
			default:
				return
			}
		}
	})
}

func hasRawASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// FuzzProxyNoticeSanitization fuzzes sender-notice sanitization, printable filtering,
// grapheme splitting, and blocksJSON/identityAid/certAid parsers.
// Invariants:
//   - never panics
//   - printable(s) never emits ASCII control chars (<0x20, 0x7f) or C1 control chars (0x80..0x9f)
//   - shortNotice/deliveryShort/rcptShort never emit raw ASCII control chars and stay < noticeShortLineMax
//   - joinParts(nameParts(s)) == s for valid UTF-8 strings
func FuzzProxyNoticeSanitization(f *testing.F) {
	f.Add("peer-alpha", "2026-12-25 14:05", "delivered", "ok", 300)
	f.Add("evil\r\n\x00\x1b[31mpeer\u202e\u200b«»", "14:05", "held", "busy\n\t\x07", 0)
	f.Add(strings.Repeat("a", 300), "2026-01-02 03:04", "dropped", strings.Repeat("x", 200), -5)
	f.Add("🇩🇪👨\u200d👩\u200d👧\u200d👦e\u0301", "2026-13-99 99:99", "unknown", "", 86400)
	f.Add("", "", "", "", 1)

	forms := make([]string, 0, len(ShortNotices))
	for k := range ShortNotices {
		forms = append(forms, k)
	}

	f.Fuzz(func(t *testing.T, peer, until, status, detail string, ttlS int) {
		if len(peer) > 4096 {
			peer = peer[:4096]
		}
		if len(until) > 256 {
			until = until[:256]
		}
		if len(detail) > 1024 {
			detail = detail[:1024]
		}

		// 1. printable must never contain ASCII or C1 control characters.
		pr := printable(peer)
		for _, r := range pr {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Fatalf("printable(%q) leaked control rune U+%04X", peer, r)
			}
		}

		// 2. nameParts round-trip on valid UTF-8.
		if utf8.ValidString(peer) {
			parts := nameParts(peer)
			if got := joinParts(parts); got != peer {
				t.Fatalf("joinParts(nameParts(%q)) = %q, want original", peer, got)
			}
		}

		// 3. shortNotice / deliveryShort / rcptShort invariants.
		// Untrusted peer names must never leak raw ASCII control chars into notices,
		// and arbitrary until strings must never panic shortNotice.
		const validUntil = "2026-12-25 14:05"
		for _, form := range forms {
			_ = shortNotice(form, peer, until, ttlS) // panic-freedom on arbitrary until
			sn := shortNotice(form, peer, validUntil, ttlS)
			if sn != "" {
				if hasRawASCIIControl(sn) {
					t.Fatalf("shortNotice(%q, %q) leaked raw ASCII control char: %q", form, peer, sn)
				}
				if len(sn) >= noticeShortLineMax {
					t.Fatalf("shortNotice(%q, %q) len=%d >= %d", form, peer, len(sn), noticeShortLineMax)
				}
			}
		}
		if ds := deliveryShort(status, peer, validUntil, ttlS); ds != "" && hasRawASCIIControl(ds) {
			t.Fatalf("deliveryShort leaked raw ASCII control char: %q", ds)
		}
		if rs := rcptShort(peer, status, detail); rs != "" && hasRawASCIIControl(rs) {
			t.Fatalf("rcptShort leaked raw ASCII control char: %q", rs)
		}

		// 4. blocksJSON, identityAid, certAid must never panic on arbitrary bytes.
		_, _ = blocksJSON([]byte(peer))
		_, _ = identityAid([]byte(peer))
		_, _ = certAid([]byte(detail))
	})
}

// FuzzMCPInboxJSONL fuzzes pull-inbox loading (arbitrary JSON/JSONL bytes), message lookup,
// and bounded append/list/read operations.
// Invariants:
//   - never panics
//   - resolveMCPMessageIdx never returns out-of-bounds index
//   - Append enforces MCPInboxMaxMessages (64) and MCPInboxMaxBytes (256 KiB)
func FuzzMCPInboxJSONL(f *testing.F) {
	f.Add([]byte(`{"messages":[{"msg_id":"m1","ref":"abcd1234","from":"peer1","body":"hi","received_at":"2026-12-25T00:00:00Z"}]}`), "abcd1234", "peer1", "hello")
	f.Add([]byte(`{"messages":[]}`), "m1", "peer2", strings.Repeat("x", 1024))
	f.Add([]byte("not json at all\n{broken"), "", "", "")
	f.Add([]byte("\x00\xff\xfe"), "1234567890abcdef", "p\r\n", "\x00\x1b[31m")

	f.Fuzz(func(t *testing.T, raw []byte, query, from, body string) {
		if len(raw) > 512*1024 {
			raw = raw[:512*1024]
		}
		if len(body) > 128*1024 {
			body = body[:128*1024]
		}
		dir := t.TempDir()
		inboxDir := filepath.Join(dir, "inbox")
		if err := os.MkdirAll(inboxDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		s, err := NewMCPInbox(inboxDir, "ins_0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatalf("NewMCPInbox: %v", err)
		}
		if err := os.WriteFile(s.Path(), raw, 0o600); err != nil {
			t.Fatalf("write raw: %v", err)
		}
		msgs, err := s.loadLocked()
		if err == nil {
			idx, rerr := resolveMCPMessageIdx(msgs, query)
			if rerr == nil && (idx < 0 || idx >= len(msgs)) {
				t.Fatalf("resolveMCPMessageIdx out of bounds: %d (len=%d)", idx, len(msgs))
			}
		}

		// Also exercise Append/List/Read on a clean inbox with fuzzed fields.
		s2, err := NewMCPInbox(inboxDir, "ins_fedcba9876543210fedcba9876543210")
		if err != nil {
			t.Fatalf("NewMCPInbox 2: %v", err)
		}
		_ = s2.Append(MCPInboxMessage{
			MsgID:      "msg_fuzz_1",
			From:       from,
			Body:       body,
			ReceivedAt: "2026-12-25T00:00:00Z",
		})
		summaries, _, _ := s2.List(false, 100)
		if len(summaries) > MCPInboxMaxMessages {
			t.Fatalf("List exceeded MCPInboxMaxMessages: %d > %d", len(summaries), MCPInboxMaxMessages)
		}
		if fi, statErr := os.Stat(s2.Path()); statErr == nil && fi.Size() > MCPInboxMaxBytes {
			t.Fatalf("inbox file exceeded MCPInboxMaxBytes: %d > %d", fi.Size(), MCPInboxMaxBytes)
		}
		_, _ = s2.Read(query)
	})
}

func TestPropertyProxyNoticeInvariants(t *testing.T) {
	adversarialNames := []string{
		"normal-peer",
		"peer\r\nFAKE: header",
		"peer\x00null\x1b[31mred\x1b[0m",
		"«spoofed»\t\nline2",
		"\u202e\u200b\ufeffhidden",
		strings.Repeat("x", 500),
		strings.Repeat("🇩🇪", 60),
	}
	for _, name := range adversarialNames {
		pr := printable(name)
		for _, r := range pr {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Fatalf("printable(%q) leaked control rune U+%04X", name, r)
			}
		}
		if got := joinParts(nameParts(name)); got != name {
			t.Fatalf("nameParts round-trip failed for %q", name)
		}
		for form := range ShortNotices {
			sn := shortNotice(form, name, "2026-12-25 14:05", 3600)
			if sn != "" && hasRawASCIIControl(sn) {
				t.Fatalf("shortNotice(%q, %q) leaked control char: %q", form, name, sn)
			}
		}
	}
}

func TestPropertyMCPInboxBoundsAndNoSymlink(t *testing.T) {
	dir := t.TempDir()
	inboxDir := filepath.Join(dir, "inbox")
	if err := os.MkdirAll(inboxDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	s, err := NewMCPInbox(inboxDir, "ins_0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}

	// Per-sender unread cap (16) must refuse the 17th unread message without evicting earlier unreads.
	for i := 0; i < MCPInboxMaxPerSender; i++ {
		if err := s.Append(MCPInboxMessage{
			MsgID:      fmt.Sprintf("m-%02d", i),
			From:       "sender-a",
			Body:       "hello",
			ReceivedAt: "2026-12-25T00:00:00Z",
		}); err != nil {
			t.Fatalf("Append %d failed unexpectedly: %v", i, err)
		}
	}
	if err := s.Append(MCPInboxMessage{
		MsgID:      "m-overflow",
		From:       "sender-a",
		Body:       "overflow",
		ReceivedAt: "2026-12-25T00:00:00Z",
	}); err == nil {
		t.Fatal("expected sender quota error on 17th unread message")
	}
	summaries, unread, err := s.List(false, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(summaries) != MCPInboxMaxPerSender || unread != MCPInboxMaxPerSender {
		t.Fatalf("unread messages evicted or miscounted: len=%d unread=%d", len(summaries), unread)
	}

	// Symlinked inbox file must be refused.
	outside := filepath.Join(dir, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"messages":[]}`), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	sSym, err := NewMCPInbox(inboxDir, "ins_fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatalf("NewMCPInbox sym: %v", err)
	}
	if err := os.Symlink(outside, sSym.Path()); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := sSym.loadLocked(); err == nil {
		t.Fatal("expected symlinked inbox file to be refused")
	}
	// Verify outside file was not mutated by Append attempt.
	_ = sSym.Append(MCPInboxMessage{MsgID: "m-sym", From: "x", Body: "y", ReceivedAt: "2026-12-25T00:00:00Z"})
	gotOutside, err := os.ReadFile(outside)
	if err != nil || !bytes.Equal(gotOutside, []byte(`{"messages":[]}`)) {
		t.Fatalf("symlink target was modified: %q err=%v", string(gotOutside), err)
	}
	var chk map[string]any
	if err := json.Unmarshal(gotOutside, &chk); err != nil {
		t.Fatalf("outside json invalid: %v", err)
	}
}
