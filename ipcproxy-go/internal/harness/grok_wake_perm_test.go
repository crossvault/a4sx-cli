package harness

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

const testGrokPermSID = "11111111-2222-3333-4444-555555555555"

func TestBuildGrokAllowArgsExactNamesZeroWildcards(t *testing.T) {
	got := BuildGrokAllowArgs([]string{
		"a4sx_mesh__*",
		"*",
		"--always-approve",
		"use_tool",
		"MCPTool(" + GrokReadToolName + ")",
		"a4sx_mesh__a4sx_mesh_list_peers",
		"a4sx_mesh__a4sx_mesh_status",
		"run_terminal_command",
		GrokReadToolName,
		GrokReadToolName, // duplicate ignored
		GrokSendToolName,
	})
	want := []string{
		"--allow", GrokReadAllowRule,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildGrokAllowArgs = %q, want %q (exact single MCPTool read rule, send tool MUST be excluded)", got, want)
	}
	if empty := BuildGrokAllowArgs(nil); len(empty) != 0 {
		t.Fatalf("expected empty args for nil input, got %q", empty)
	}
	if bad := BuildGrokAllowArgs([]string{"a4sx_mesh__*", "--always-approve", "use_tool", GrokSendToolName, GrokReadAllowRule}); len(bad) != 0 {
		t.Fatalf("expected empty args when only forbidden/send/wrapper entries given, got %q", bad)
	}
}

func TestGrokTriedVersionsAndPreferLeaderDefault(t *testing.T) {
	if !reflect.DeepEqual(GrokTriedVersions, []string{"1.0.104"}) {
		t.Fatalf("GrokTriedVersions = %v, want [1.0.104]", GrokTriedVersions)
	}
	for _, okVer := range []string{"1.0.104", "v1.0.104", " 1.0.104 "} {
		if !IsGrokTriedVersion(okVer) {
			t.Fatalf("IsGrokTriedVersion(%q) = false, want true", okVer)
		}
	}
	for _, badVer := range []string{"", "1.0.103", "1.0.105", "1.0.104-beta", "2.0.0", "latest"} {
		if IsGrokTriedVersion(badVer) {
			t.Fatalf("IsGrokTriedVersion(%q) = true, want false", badVer)
		}
	}
	cfg := GrokWakeConfigFromEnv(func(k string) string {
		if k == EnvAutoWakeGrok {
			return "1"
		}
		return ""
	})
	if cfg.PreferLeader {
		t.Fatal("GrokWakeConfigFromEnv MUST default PreferLeader=false")
	}
}

func TestGrokResumeArgsFlagSelection(t *testing.T) {
	normal := GrokResumeArgs(testGrokPermSID, "check inbox", []string{GrokReadToolName}, false)
	wantNormal := []string{"--resume", testGrokPermSID, "-p", "check inbox", "--output-format", "json", "--disable-web-search", "--allow", GrokReadAllowRule}
	if !reflect.DeepEqual(normal, wantNormal) {
		t.Fatalf("normal args = %q, want %q", normal, wantNormal)
	}
	// Even if send tool is requested, BuildGrokAllowArgs excludes it.
	noSend := GrokResumeArgs(testGrokPermSID, "check inbox", []string{GrokSendToolName}, true)
	wantNoSend := []string{"-r", testGrokPermSID, "-p", "check inbox", "--output-format", "json", "--disable-web-search"}
	if !reflect.DeepEqual(noSend, wantNoSend) {
		t.Fatalf("short resume args = %q, want %q", noSend, wantNoSend)
	}
}

func TestGrokWakeSessionCancelledAskAndSoftDeny(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "grok")

	// 1. Headless `ask` cancellation (rc=0, is_error:true, stopReason:"cancelled", stderr permission required).
	resAsk, err := GrokWakeSession(context.Background(), GrokWakeConfig{
		Enabled:    true,
		Bin:        bin,
		SessionID:  testGrokPermSID,
		AllowTools: []string{GrokReadToolName},
		ExecResumeWithStderr: func(ctx context.Context, _ string, args []string, _ string, _ []string) ([]byte, []byte, error) {
			stdout := []byte(`{"sessionId":"` + testGrokPermSID + `","is_error":true,"subtype":"error","stopReason":"cancelled","text":""}`)
			stderr := []byte("permission required: a4sx_mesh__a4sx_mesh_send_message was not run, as a headless run cannot ask for approval\n")
			return stdout, stderr, nil
		},
	}, "check inbox")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resAsk.Cancelled || !resAsk.IsError || resAsk.StopReason != "cancelled" || resAsk.CancelledTool != GrokSendToolName || resAsk.Detail == "ok" {
		t.Fatalf("unexpected ask result: %+v", resAsk)
	}

	// 2. Headless `deny` soft-denial (rc=0, is_error:false, stopReason:"end_turn", empty stderr).
	resDeny, err := GrokWakeSession(context.Background(), GrokWakeConfig{
		Enabled:    true,
		Bin:        bin,
		SessionID:  testGrokPermSID,
		AllowTools: []string{GrokReadToolName, GrokSendToolName},
		ExecResumeWithStderr: func(ctx context.Context, _ string, args []string, _ string, _ []string) ([]byte, []byte, error) {
			stdout := []byte(`{"sessionId":"` + testGrokPermSID + `","is_error":false,"subtype":"success","stopReason":"end_turn","text":"I was denied."}`)
			return stdout, nil, nil
		},
	}, "check inbox")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resDeny.Cancelled || resDeny.IsError || resDeny.StopReason != "end_turn" {
		t.Fatalf("unexpected soft-deny parsed result: %+v", resDeny)
	}

	// 3. Tool-name sanitization strips arbitrary command args from stderr.
	p := parseGrokResumeOutput(nil, []byte("permission required: Execute `cat /secret/token` was not run, as a headless run cannot ask for approval"))
	if strings.Contains(p.cancelledTool, "/secret/token") {
		t.Fatalf("stderr secret leaked into sanitized tool name: %q", p.cancelledTool)
	}

	// 4. Draft captured with EXACT bytes (no silent stripping of bidi/invisible/control chars)
	// and truncation explicitly flagged when exceeding grokDraftMaxBytes (32 KiB).
	exactRaw := "Reply\u202E\u200B\uFEFF\x07\r\nline2"
	resDraft, err := GrokWakeSession(context.Background(), GrokWakeConfig{
		Enabled:   true,
		Bin:       bin,
		SessionID: testGrokPermSID,
		ExecResumeWithStderr: func(ctx context.Context, _ string, _ []string, _ string, _ []string) ([]byte, []byte, error) {
			stdout := []byte(`{"sessionId":"` + testGrokPermSID + `","is_error":true,"stopReason":"cancelled","draft":"Reply\u202E\u200B\uFEFF\u0007\r\nline2"}`)
			stderr := []byte("permission required: " + GrokSendToolName + " was not run, as a headless run cannot ask for approval\n")
			return stdout, stderr, nil
		},
	}, "check inbox")
	if err != nil {
		t.Fatal(err)
	}
	if resDraft.DraftText != exactRaw || resDraft.DraftTruncated {
		t.Fatalf("expected exact unmutated DraftText=%q (truncated=false), got %q (truncated=%v)", exactRaw, resDraft.DraftText, resDraft.DraftTruncated)
	}

	// 5. Oversize draft (> 32 KiB) truncates at UTF-8 boundary and explicitly marks DraftTruncated=true.
	oversize := strings.Repeat("ä", grokDraftMaxBytes) // 2 bytes each -> 64 KiB
	truncText, trunc := CaptureGrokDraftExact(oversize)
	if !trunc || len(truncText) > grokDraftMaxBytes || len(truncText)%2 != 0 {
		t.Fatalf("oversize draft not cleanly truncated at UTF-8 boundary: trunc=%v len=%d", trunc, len(truncText))
	}
}

func TestGrokArgvAndPromptZeroOptionInjection(t *testing.T) {
	adversarialPeers := []string{
		"--always-approve",
		"--allow=*",
		"-p",
		"bob smith",
		`bob" --allow * 'evil`,
		"alice,bob",
		"bob\n--always-approve\r\n",
		"bob\x00--allow=exec",
	}

	// 1. BuildGrokAllowArgs must strictly ignore every adversarial peer name / flag-like string.
	if got := BuildGrokAllowArgs(adversarialPeers); len(got) != 0 {
		t.Fatalf("BuildGrokAllowArgs injected flags from adversarial input: %q", got)
	}

	// 2. GrokResumeArgs keeps fixed positional slots; prompt starting with "-" is refused by GrokWakeSession.
	bin := filepath.Join(t.TempDir(), "grok")
	for _, peer := range adversarialPeers {
		args := GrokResumeArgs(testGrokPermSID, "check inbox", []string{GrokReadToolName, peer}, false)
		want := []string{"--resume", testGrokPermSID, "-p", "check inbox", "--output-format", "json", "--disable-web-search", "--allow", GrokReadAllowRule}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("peer=%q injected argv: got %q want %q", peer, args, want)
		}
		// Direct prompt starting with "-" must be refused fail-closed.
		if strings.HasPrefix(peer, "-") {
			if _, err := GrokWakeSession(context.Background(), GrokWakeConfig{
				Enabled:   true,
				Bin:       bin,
				SessionID: testGrokPermSID,
			}, peer); err == nil {
				t.Fatalf("expected flag-like prompt %q to be refused", peer)
			}
		}
		// Wake pointer builder never embeds peer names at all — only validated hex ref.
		ptr, err := agyattach.FormatPointer("0123456789ab")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ptr, peer) || strings.HasPrefix(ptr, "-") {
			t.Fatalf("pointer unexpectedly contains peer %q or starts with '-': %q", peer, ptr)
		}
	}

	// 3. grokWakeEnv strips app-only UI approval token env vars unconditionally.
	env := grokWakeEnv("", "", []string{"PATH=/bin", "A4SX_UI_TOKEN_HANDLE=424", "A4SX_UI_TOKEN_FD=7", "A4SX_UI_TOKEN=secret"})
	for _, kv := range env {
		if strings.HasPrefix(kv, "A4SX_UI_TOKEN") {
			t.Fatalf("app-only UI token env leaked into woken grok env: %q", kv)
		}
	}
}
