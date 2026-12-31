package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDedupHasExpiresStaleEntries(t *testing.T) {
	dir := t.TempDir()
	d := NewDedup(dir)
	defer d.dropFH()

	const mid = "msg-expired-1"
	if !d.Add(mid) {
		t.Fatalf("expected Add(%q) to succeed", mid)
	}
	if !d.Has(mid) {
		t.Fatalf("expected Has(%q) true immediately after Add", mid)
	}

	// Age the entry past DedupWindowS without calling Add().
	old := nowF() - DedupWindowS - 10
	d.mu.Lock()
	d.seen.Set(mid, old)
	d.mu.Unlock()

	if d.Has(mid) {
		t.Fatalf("expected Has(%q) false after DedupWindowS expired", mid)
	}
}

func TestMCPInboxMarkAnsweredDoesNotEscapeHTML(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inbox")
	cellID := "ins_0123456789abcdef0123456789abcdef"
	inbox, err := NewMCPInbox(dir, cellID)
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}

	body := "check a < b && c > d?x=1&y=2"
	const msgID = "msg-html-1"
	if err := inbox.Append(MCPInboxMessage{
		MsgID: msgID,
		From:  "bob",
		Body:  body,
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if _, err := inbox.Read(msgID); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := inbox.MarkAnswered(msgID); err != nil {
		t.Fatalf("MarkAnswered: %v", err)
	}

	raw, err := os.ReadFile(inbox.Path())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	got := string(raw)
	for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`} {
		if strings.Contains(got, esc) {
			t.Fatalf("expected raw JSON without HTML escape %q, got %s", esc, got)
		}
	}
	if !strings.Contains(got, body) {
		t.Fatalf("expected unescaped body %q in %s", body, got)
	}
}

func TestMeshParseListenStrictBrackets(t *testing.T) {
	good := []struct {
		in   string
		host string
		base int
		end  int
	}{
		{"127.0.0.1:4000", "127.0.0.1", 4000, 4000},
		{"127.0.0.1:4000-4010", "127.0.0.1", 4000, 4010},
		{"[::1]:4000", "::1", 4000, 4000},
		{"[::1]:4000-4005", "::1", 4000, 4005},
		{"[2001:db8::1]:5000", "2001:db8::1", 5000, 5000},
	}
	for _, tc := range good {
		host, base, end, ok := meshParseListen(tc.in)
		if !ok || host != tc.host || base != tc.base || end != tc.end {
			t.Errorf("meshParseListen(%q) = (%q, %d, %d, %v); want (%q, %d, %d, true)",
				tc.in, host, base, end, ok, tc.host, tc.base, tc.end)
		}
	}

	bad := []string{
		"[[::1]]:4000",
		"[::1:4000",
		"::1]:4000",
		"::1:4000",
		"[127.0.0.1]:4000",
		"[]:4000",
		"127.0.0.1:80",
	}
	for _, in := range bad {
		if host, base, end, ok := meshParseListen(in); ok {
			t.Errorf("meshParseListen(%q) unexpectedly accepted (%q, %d, %d)", in, host, base, end)
		}
	}
}
