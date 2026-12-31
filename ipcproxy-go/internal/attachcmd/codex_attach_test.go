package attachcmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCellAttachCodexConversationKeyedBinding(t *testing.T) {
	for _, h := range []string{cli.CodexHarness, cli.CodexDesktopHarness, cli.ChatGPTHarness} {
		t.Run(h, func(t *testing.T) {
			f := newStartFix(t, "{}")
			seedStoredCell(t, f)

			convID := "0195a8f2-3c4d-7e12-89ab-cdef01234567"
			var out, errOut bytes.Buffer
			rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
				"--harness", h,
				"--as", f.cell.Name,
				"--conversation", convID,
				"--json",
			})
			if err != nil || rc != 0 {
				t.Fatalf("Cmd(--harness %s --conversation %s) rc=%d err=%v out=%s errOut=%s", h, convID, rc, err, out.String(), errOut.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("decode JSON: %v (raw=%s)", err, out.String())
			}
			if resp["state"] != "attached" || resp["session_id"] != convID {
				t.Fatalf("resp = %v, want state=attached session_id=%q", resp, convID)
			}
			b := ccattach.ReadBindings(ccattach.Root())
			entry := b.Get(convID)
			if entry == nil {
				t.Fatalf("bindings.json missing conversation key %q; bindings=%v", convID, b)
			}
			if cli.GetStr(entry, "instance_id") != f.cell.InstanceID {
				t.Errorf("binding instance_id = %q, want %q", cli.GetStr(entry, "instance_id"), f.cell.InstanceID)
			}
			if cli.GetStr(entry, "harness") != h {
				t.Errorf("binding harness = %q, want %q", cli.GetStr(entry, "harness"), h)
			}
			if cli.GetStr(entry, "proxy_kind") != cli.MCPAttachHarness {
				t.Errorf("binding proxy_kind = %q, want %q", cli.GetStr(entry, "proxy_kind"), cli.MCPAttachHarness)
			}
		})
	}
}

func TestCellAttachCodexRejectsBadConversationAndClaudeDesktopRejectsConversation(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	for _, bad := range []string{"", "../evil", "-flag", "has space"} {
		var out, errOut bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
			"--harness", cli.CodexHarness,
			"--as", f.cell.Name,
			"--conversation", bad,
			"--json",
		})
		if err == nil && rc == 0 {
			t.Fatalf("expected error for bad --conversation %q, got rc=0 out=%s", bad, out.String())
		}
	}

	var out, errOut bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, []string{
		"--harness", cli.ClaudeDesktopHarness,
		"--as", f.cell.Name,
		"--conversation", "thr_1234",
		"--json",
	})
	if err == nil && rc == 0 {
		t.Fatalf("claude-desktop must reject --conversation, got rc=0 out=%s", out.String())
	}
}

func TestParseJobAcceptsConversationID(t *testing.T) {
	raw := `{"session_id":"mcp-claim-codex-thr1","claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdefghijkl","ttl":300,"base":"example.test","harness":"codex","proxy_kind":"mcp-attach","conversation_id":"thr_0195_valid"}`
	j, ok := parseJob([]byte(raw))
	if !ok {
		t.Fatalf("parseJob rejected valid job with conversation_id")
	}
	if j.convID != "thr_0195_valid" {
		t.Fatalf("j.convID = %q, want thr_0195_valid", j.convID)
	}
	bad := `{"session_id":"mcp-claim-codex-thr1","claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdefghijkl","ttl":300,"base":"example.test","harness":"codex","proxy_kind":"mcp-attach","conversation_id":"../evil"}`
	if _, ok := parseJob([]byte(bad)); ok {
		t.Fatalf("parseJob accepted invalid conversation_id")
	}
}
