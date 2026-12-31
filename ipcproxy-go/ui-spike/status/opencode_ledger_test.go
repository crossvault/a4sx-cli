package status

import "testing"

func TestDecodeProxyStatusOpenCodeLedgerFailed(t *testing.T) {
	const wantText = "Too many temporary OpenCode chats couldn't be cleaned up, so new messages wait here. Delete old temporary chats in OpenCode to resume."
	raw := []byte(`{"cell":"oc1","opencode_ledger_failed":true,"opencode_ledger_failed_text":"` + wantText + `"}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if !ps.OpenCodeLedgerFailed {
		t.Fatal("expected OpenCodeLedgerFailed=true")
	}
	if ps.OpenCodeLedgerFailedText != wantText {
		t.Fatalf("OpenCodeLedgerFailedText=%q, want %q", ps.OpenCodeLedgerFailedText, wantText)
	}
}
