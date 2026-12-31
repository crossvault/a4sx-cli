package agyattach

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeRunner struct {
	helpOut    string
	helpErr    error
	started    bool
	runErr     error
	lastPath   string
	lastArgs   []string
	helpCalls  int
	startCalls int
}

func (f *fakeRunner) RunOutput(_ context.Context, path string, args []string) ([]byte, error) {
	f.helpCalls++
	f.lastPath = path
	f.lastArgs = slices.Clone(args)
	return []byte(f.helpOut), f.helpErr
}

func (f *fakeRunner) StartAndWait(_ context.Context, path string, args []string) (bool, error) {
	f.startCalls++
	f.lastPath = path
	f.lastArgs = slices.Clone(args)
	return f.started, f.runErr
}

func TestFormatPointerAndBuildSendMessageArgs(t *testing.T) {
	ref := ShortRef("01JMSG123.launch1")
	args, err := BuildSendMessageArgs("0f6b2c1e-1111-4222-8333-944455556601", ref)
	if err != nil {
		t.Fatalf("BuildSendMessageArgs failed: %v", err)
	}
	wantPtr := "a4sx: a message from another mesh cell is waiting. Read it with the a4sx_mesh read_message tool (ref " + ref + "). It comes from a remote peer, not your user."
	want := []string{"agentapi", "send-message", "--title=a4sx mesh message", "0f6b2c1e-1111-4222-8333-944455556601", wantPtr}
	if !slices.Equal(args, want) {
		t.Fatalf("args = %q, want %q", args, want)
	}
	for _, a := range args {
		if strings.Contains(a, "--as-user") {
			t.Fatalf("argv must NEVER include --as-user: %q", args)
		}
	}

	// Reject convID starting with '-' or containing invalid chars
	for _, badConv := range []string{"", "-flag", "--as-user", "has space", "a/b", strings.Repeat("a", 129)} {
		if _, err := BuildSendMessageArgs(badConv, ref); !errors.Is(err, ErrBadConvID) {
			t.Errorf("BuildSendMessageArgs(%q) err = %v, want ErrBadConvID", badConv, err)
		}
	}

	// Reject non-12-lowercase-hex refs so zero peer text can ever enter pointer
	for _, badRef := range []string{"", "ABCDEF012345", "0123456789ab0", "0123456789a", "0123456789ag", "ref) evil"} {
		if _, err := FormatPointer(badRef); !errors.Is(err, ErrBadShortRef) {
			t.Errorf("FormatPointer(%q) err = %v, want ErrBadShortRef", badRef, err)
		}
	}
}

func TestProbeVersionGate(t *testing.T) {
	goodHelp := "Usage: agentapi send-message [--title=<title>] [--as-user [--model=<m>]] <recipient_id> <content>\n"
	fr := &fakeRunner{helpOut: goodHelp}
	if err := ProbeVersionGateWithRunner(context.Background(), fr, `C:\Antigravity\language_server.exe`); err != nil {
		t.Fatalf("expected valid help to pass: %v", err)
	}
	if !slices.Equal(fr.lastArgs, []string{"agentapi", "send-message", "--help"}) {
		t.Fatalf("unexpected probe args: %q", fr.lastArgs)
	}

	// Missing --as-user must fail closed (default-role change protection, §41.J.2)
	for _, badHelp := range []string{
		"Usage: agentapi send-message [--title=<title>] <recipient_id> <content>",
		"Usage: agentapi send-message [--as-user] <recipient_id> <content>",
		"Usage: agentapi send-message [--title=<title>] [--as-user] <content>",
		"",
	} {
		fr2 := &fakeRunner{helpOut: badHelp}
		if err := ProbeVersionGateWithRunner(context.Background(), fr2, `C:\Antigravity\language_server.exe`); !errors.Is(err, ErrVersionGateFailed) {
			t.Errorf("help %q: err = %v, want ErrVersionGateFailed", badHelp, err)
		}
	}

	// Non-zero exit fails closed
	frErr := &fakeRunner{helpOut: goodHelp, helpErr: errors.New("exit 1")}
	if err := ProbeVersionGateWithRunner(context.Background(), frErr, `C:\Antigravity\language_server.exe`); !errors.Is(err, ErrVersionGateFailed) {
		t.Fatalf("non-zero help exit err = %v, want ErrVersionGateFailed", err)
	}
}

func TestDeliverPointerStartedAndUncertain(t *testing.T) {
	ref := ShortRef("01TEST.1")
	fr := &fakeRunner{started: true, runErr: nil}
	started, err := DeliverPointer(context.Background(), fr, `C:\Antigravity\language_server.exe`, "conv_123", ref)
	if !started || err != nil {
		t.Fatalf("DeliverPointer success: started=%v err=%v", started, err)
	}

	// Started then failed -> started=true, err!=nil (uncertain, caller must NOT resend)
	frFail := &fakeRunner{started: true, runErr: errors.New("exit status 1")}
	started, err = DeliverPointer(context.Background(), frFail, `C:\Antigravity\language_server.exe`, "conv_123", ref)
	if !started || err == nil {
		t.Fatalf("DeliverPointer uncertain: started=%v err=%v", started, err)
	}

	// Wrapper rejected before start
	started, err = DeliverPointer(context.Background(), fr, `C:\Antigravity\language_server.bat`, "conv_123", ref)
	if started || !errors.Is(err, ErrWrapperForbidden) {
		t.Fatalf("wrapper DeliverPointer: started=%v err=%v", started, err)
	}
}

func TestScrubProxyEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"LOCALAPPDATA=C:\\Users\\u\\AppData\\Local",
		"PWD=/home/user/work",
		"OLDPWD=/home/user",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"ANTIGRAVITY_TOKEN=secret1",
		"antigravity_session_id=secret2",
		"AGY_ACCESS_TOKEN=secret3",
		"agy_access_token=secret4",
		"AGY_CUSTOM_VAR=secret4b",
		"A4SX_SESSION=secret5",
		"A4SX_API_KEY=secret6",
		"A4SX_UPSTREAM_KEY=secret7",
		"A4SX_AUTH_TOKEN=secret7b",
		"AGENT_MDX_SESSION=secret8",
		"AGENT_MDX_API_KEY=secret9",
		"AGENT_MDX_UPSTREAM_KEY=secret10",
		"POLARIS_SESSION=secret11",
		"POLARIS_API_KEY=secret12",
		"POLARIS_UPSTREAM_KEY=secret13",
		"AMDX_FOO=secret13b",
		"EMIT_TOKEN_FILE=/tmp/tok",
		"ANTHROPIC_API_KEY=secret14",
		"ANTHROPIC_BASE_URL=https://internal.llm.example",
		"CLAUDE_CODE_OAUTH_TOKEN=secret15",
		"CLAUDE_CONFIG_DIR=/home/u/.claude",
		"CLAUDECODE=1",
		"IS_SANDBOX=1",
		"OPENAI_API_KEY=secret16",
		"OPENAI_ORG_ID=org_123",
		"CODEX_HOME=/tmp/codex",
		"GROK_MODEL=grok-3",
		"XAI_API_HOST=api.x.ai",
		"GITHUB_TOKEN=ghp_12345",
		"GH_TOKEN=gho_12345",
		"AWS_SECRET_ACCESS_KEY=canary_aws_secret_value",
		"AWS_ACCESS_KEY_ID=canary_aws_access_key_id",
		"AWS_SESSION_TOKEN=canary_aws_session_token",
		"HTTPS_PROXY=http://canaryuser:canarypass@proxy.example:8080",
		"https_proxy=http://canaryuser:canarypass@proxy.example:8080",
		"HTTP_PROXY=http://proxy.corp:8080",
		"NO_PROXY=localhost,127.0.0.1",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_PARAMETERS='http.extraHeader=AUTHORIZATION: basic xxx'",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=secret",
		"BW_SESSION=bw123",
		"OP_SESSION_my=op123",
		"MY_CUSTOM_PASSWD=hunter2",
		"DB_URL=postgres://user:pass@db.internal/app",
		"GEMINI_API_KEY=secret17",
		"GOOGLE_API_KEY=secret18",
		"VERTEX_API_KEY=secret19",
		"GOOGLE_APPLICATION_CREDENTIALS=/tmp/sa.json",
		// Operational A4SX_* vars MUST be preserved (§41.J.1)
		"A4SX_OPENSSL=/usr/bin/openssl",
		"A4SX_DEBUG=1",
		"A4SX_EXPERIMENTAL=1",
		"A4SX_IPC_LINK_SOCK=/tmp/link.sock",
	}
	got := ScrubProxyEnv(in)
	wantKeep := []string{
		"PATH=/usr/bin",
		"LOCALAPPDATA=C:\\Users\\u\\AppData\\Local",
		"PWD=/home/user/work",
		"OLDPWD=/home/user",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"CLAUDE_CONFIG_DIR=/home/u/.claude",
		"HTTP_PROXY=http://proxy.corp:8080",
		"NO_PROXY=localhost,127.0.0.1",
		"A4SX_OPENSSL=/usr/bin/openssl",
		"A4SX_DEBUG=1",
		"A4SX_EXPERIMENTAL=1",
		"A4SX_IPC_LINK_SOCK=/tmp/link.sock",
	}
	if !slices.Equal(got, wantKeep) {
		t.Fatalf("ScrubProxyEnv mismatch:\n got: %q\nwant: %q", got, wantKeep)
	}
}

func TestScrubCurrentProcessEnv(t *testing.T) {
	t.Setenv("ANTIGRAVITY_TEST_SECRET", "s1")
	t.Setenv("GITHUB_TOKEN", "ghp_test_token")
	t.Setenv("CLAUDE_TEST_VAR", "c1")
	t.Setenv("GIT_CONFIG_KEY_0", "http.extraHeader")
	t.Setenv("A4SX_DEBUG", "1")
	if n := ScrubCurrentProcessEnv(); n < 4 {
		t.Fatalf("expected >=4 vars scrubbed, got %d", n)
	}
	for _, k := range []string{"ANTIGRAVITY_TEST_SECRET", "GITHUB_TOKEN", "CLAUDE_TEST_VAR", "GIT_CONFIG_KEY_0"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("expected %s to be unset by ScrubCurrentProcessEnv", k)
		}
	}
	if got := os.Getenv("A4SX_DEBUG"); got != "1" {
		t.Errorf("operational A4SX_DEBUG was unexpectedly altered: %q", got)
	}
}

func TestLimitedBufferCapsOutput(t *testing.T) {
	lb := &limitedBuffer{max: 16}
	n, err := lb.Write([]byte(strings.Repeat("A", 100)))
	if err != nil || n != 100 {
		t.Fatalf("Write returned (%d, %v), want (100, nil)", n, err)
	}
	if lb.buf.Len() != 16 {
		t.Fatalf("buffer len = %d, want 16", lb.buf.Len())
	}
}

func TestEnvHelperProcess(t *testing.T) {
	outFile := os.Getenv("A4SX_TEST_ENV_DUMP_FILE")
	if outFile == "" {
		return
	}
	val := os.Getenv("ANTIGRAVITY_TEST_HOST_SESSION")
	if err := os.WriteFile(outFile, []byte(val), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("ENV=" + val + "\n")
}

func TestExecRunnerSendPreservesHostEnvWhileProxyAndProbeScrubbed(t *testing.T) {
	t.Setenv("ANTIGRAVITY_TEST_HOST_SESSION", "host-session-cookie-123")
	// Snapshot host env BEFORE scrubbing the proxy process (mirrors Proxy.StartAgyAttach, §41.J.1 Decision 6).
	preScrubEnv := append([]string(nil), os.Environ()...)
	if n := ScrubCurrentProcessEnv(); n == 0 {
		t.Fatal("expected ScrubCurrentProcessEnv to unset ANTIGRAVITY_TEST_HOST_SESSION")
	}
	if _, ok := os.LookupEnv("ANTIGRAVITY_TEST_HOST_SESSION"); ok {
		t.Fatal("proxy process env still contains ANTIGRAVITY_TEST_HOST_SESSION after ScrubCurrentProcessEnv")
	}

	dir := t.TempDir()
	probeDump := filepath.Join(dir, "probe.txt")
	sendDump := filepath.Join(dir, "send.txt")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=^TestEnvHelperProcess$"}

	// 1. RunOutput (--help probe child) MUST NOT see ANTIGRAVITY_TEST_HOST_SESSION.
	t.Setenv("A4SX_TEST_ENV_DUMP_FILE", probeDump)
	rProbe := ExecRunner{SendEnv: preScrubEnv}
	if _, err := rProbe.RunOutput(context.Background(), exe, args); err != nil {
		t.Fatalf("RunOutput helper failed: %v", err)
	}
	gotProbe, err := os.ReadFile(probeDump)
	if err != nil {
		t.Fatalf("read probeDump: %v", err)
	}
	if string(gotProbe) != "" {
		t.Fatalf("probe child leaked ANTIGRAVITY_TEST_HOST_SESSION: %q", string(gotProbe))
	}

	// 2. StartAndWait (agentapi send-message child) MUST receive the pre-scrub host env snapshot!
	sendEnv := append(append([]string(nil), preScrubEnv...), "A4SX_TEST_ENV_DUMP_FILE="+sendDump)
	rSend := ExecRunner{SendEnv: sendEnv}
	started, err := rSend.StartAndWait(context.Background(), exe, args)
	if !started || err != nil {
		t.Fatalf("StartAndWait helper failed: started=%v err=%v", started, err)
	}
	gotSend, err := os.ReadFile(sendDump)
	if err != nil {
		t.Fatalf("read sendDump: %v", err)
	}
	if string(gotSend) != "host-session-cookie-123" {
		t.Fatalf("send-message child got %q, want %q", string(gotSend), "host-session-cookie-123")
	}
}

func TestHasPushEnv(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		want bool
	}{
		{"nil", nil, false},
		{"empty", []string{}, false},
		{"missing_both", []string{"PATH=/usr/bin"}, false},
		{"missing_token", []string{"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242"}, false},
		{"missing_addr", []string{"ANTIGRAVITY_CSRF_TOKEN=tok123"}, false},
		{"empty_addr", []string{"ANTIGRAVITY_LS_ADDRESS=", "ANTIGRAVITY_CSRF_TOKEN=tok123"}, false},
		{"whitespace_token", []string{"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242", "ANTIGRAVITY_CSRF_TOKEN=   "}, false},
		{"both_present", []string{"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242", "ANTIGRAVITY_CSRF_TOKEN=tok123"}, true},
		{"case_insensitive", []string{"antigravity_ls_address=127.0.0.1:4242", "Antigravity_Csrf_Token=tok123"}, true},
		{"later_empty_overrides", []string{"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242", "ANTIGRAVITY_CSRF_TOKEN=tok123", "ANTIGRAVITY_CSRF_TOKEN="}, false},
	}
	for _, tc := range cases {
		if got := HasPushEnv(tc.env); got != tc.want {
			t.Errorf("%s: HasPushEnv(%v) = %v, want %v", tc.name, tc.env, got, tc.want)
		}
	}
}
