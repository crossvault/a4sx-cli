package attachcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestB4MCPAttachRejectsSyntheticConversationID(t *testing.T) {
	var out, errBuf bytes.Buffer
	c := &ctx{s: cli.Streams{Out: &out, Err: &errBuf}}
	conv := "codex-ins_abc123"
	rc, err := c.runMCPAttach(cli.CodexHarness, nil, nil, &conv, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rc == 0 {
		t.Fatalf("expected non-zero exit code for synthetic --conversation %q, got rc=0", conv)
	}
	if !strings.Contains(errBuf.String(), agyplugin.TextAgyBadConversation) {
		t.Fatalf("expected %q in stderr, got: %q", agyplugin.TextAgyBadConversation, errBuf.String())
	}
}

func TestB4ParseJobRejectsSyntheticConversationID(t *testing.T) {
	goodRaw := []byte(`{"session_id":"mcp-claim-codex-conv-x","claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdef012345","ttl":300,"base":"example.com","cwd":"/tmp","harness":"codex","proxy_kind":"mcp-attach","conversation_id":"thread-1234"}`)
	if _, ok := parseJob(goodRaw); !ok {
		t.Fatalf("parseJob rejected valid conversation_id thread-1234")
	}
	badRaw := []byte(`{"session_id":"mcp-claim-codex-conv-x","claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdef012345","ttl":300,"base":"example.com","cwd":"/tmp","harness":"codex","proxy_kind":"mcp-attach","conversation_id":"codex-ins_abc123"}`)
	if _, ok := parseJob(badRaw); ok {
		t.Fatalf("parseJob accepted synthetic conversation_id codex-ins_abc123")
	}
}
