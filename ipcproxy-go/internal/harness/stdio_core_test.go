package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStdioCoreScrubSecretsAndWriter(t *testing.T) {
	in := "Bearer abcdefgh12345678 sk-proj1234567890 OPENCODE_SERVER_PASSWORD=supersecret GROK_API_KEY=gkey123 XAI_API_KEY=xkey456 {\"api_key\":\"mysecret\"}"
	got := ScrubSecrets(in)
	for _, leak := range []string{"abcdefgh12345678", "sk-proj1234567890", "supersecret", "gkey123", "xkey456", "mysecret"} {
		if strings.Contains(got, leak) {
			t.Fatalf("ScrubSecrets leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in %q", got)
	}
	var buf bytes.Buffer
	sw := NewScrubbingWriter(&buf)
	if _, err := io.WriteString(sw, in); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if strings.Contains(buf.String(), "supersecret") || strings.Contains(buf.String(), "gkey123") || !strings.Contains(buf.String(), "[REDACTED]") {
		t.Fatalf("ScrubbingWriter leaked secret or lost redaction: %q", buf.String())
	}
}

func TestStdioCoreScrubbingWriterBuffersPartialLines(t *testing.T) {
	var buf bytes.Buffer
	sw := NewScrubbingWriter(&buf)
	// Secret split across two Write calls before newline.
	if _, err := io.WriteString(sw, "OPENAI_API_KEY=sk-split"); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if _, err := io.WriteString(sw, "Secret123456\nnext line"); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	if got := buf.String(); strings.Contains(got, "sk-split") || strings.Contains(got, "Secret123456") {
		t.Fatalf("ScrubbingWriter leaked split secret after newline: %q", got)
	}
	// Trailing partial line with a split secret must be scrubbed on Close.
	if _, err := io.WriteString(sw, " Bearer abcdef"); err != nil {
		t.Fatalf("Write 3: %v", err)
	}
	if _, err := io.WriteString(sw, "gh123456789"); err != nil {
		t.Fatalf("Write 4: %v", err)
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := buf.String()
	for _, leak := range []string{"sk-split", "Secret123456", "abcdefgh123456789"} {
		if strings.Contains(got, leak) {
			t.Fatalf("ScrubbingWriter leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "next line") {
		t.Fatalf("expected non-secret remainder flushed on Close, got %q", got)
	}
}

func TestW13ScrubbingWriterMultiLinePEMAnd64KBBoundary(t *testing.T) {
	// 1. Multi-line BEGIN ... PRIVATE KEY block must be hidden cleanly across lines.
	var pemBuf bytes.Buffer
	sw := NewScrubbingWriter(&pemBuf)
	pemLines := []string{
		"before key\n",
		"-----BEGIN RSA PRIVATE KEY-----\n",
		"MIIEowIBAAKCAQEAsecretBodyLineOne123456\n",
		"secretBodyLineTwo987654==\n",
		"-----END RSA PRIVATE KEY-----\n",
		"after key\n",
	}
	for _, ln := range pemLines {
		if _, err := io.WriteString(sw, ln); err != nil {
			t.Fatalf("Write PEM line: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close PEM: %v", err)
	}
	gotPEM := pemBuf.String()
	for _, leak := range []string{"MIIEowIBAAKCAQEA", "secretBodyLineOne123456", "secretBodyLineTwo987654"} {
		if strings.Contains(gotPEM, leak) {
			t.Fatalf("ScrubbingWriter leaked PEM body %q in %q", leak, gotPEM)
		}
	}
	if !strings.Contains(gotPEM, "before key") || !strings.Contains(gotPEM, "after key") {
		t.Fatalf("expected surrounding non-secret lines preserved, got %q", gotPEM)
	}
	if !strings.Contains(gotPEM, "[REDACTED") {
		t.Fatalf("expected [REDACTED] marker for PEM block, got %q", gotPEM)
	}

	// 2. Line exceeding 64 KB writes placeholder and drops everything up to the next newline,
	// so a secret crossing the 64 KB boundary cannot leak.
	var bigBuf bytes.Buffer
	sw2 := NewScrubbingWriter(&bigBuf)
	padLen := scrubbingWriterMaxBuf - 10
	chunk1 := strings.Repeat("a", padLen) + "OPENAI_API_KEY=sk-split"
	chunk2 := "Across64KBBoundary9999 trailing-dropped\nafter big line\n"
	if _, err := io.WriteString(sw2, chunk1); err != nil {
		t.Fatalf("Write chunk1: %v", err)
	}
	if _, err := io.WriteString(sw2, chunk2); err != nil {
		t.Fatalf("Write chunk2: %v", err)
	}
	if err := sw2.Close(); err != nil {
		t.Fatalf("Close big: %v", err)
	}
	gotBig := bigBuf.String()
	for _, leak := range []string{"sk-split", "Across64KBBoundary9999", "trailing-dropped"} {
		if strings.Contains(gotBig, leak) {
			t.Fatalf("ScrubbingWriter leaked dropped over-64KB content %q in %q", leak, gotBig)
		}
	}
	if !strings.Contains(gotBig, "[line over 64 KB left out]\n") {
		t.Fatalf("expected [line over 64 KB left out] placeholder, got %q", gotBig)
	}
	if !strings.Contains(gotBig, "after big line\n") {
		t.Fatalf("expected line after oversized line to be preserved, got %q", gotBig)
	}

	// 3. An over-64 KB line inside an open BEGIN ... PRIVATE KEY block must keep the block open.
	var pemBigBuf bytes.Buffer
	sw3 := NewScrubbingWriter(&pemBigBuf)
	for _, chunk := range []string{
		"-----BEGIN EC PRIVATE KEY-----\n",
		strings.Repeat("B", scrubbingWriterMaxBuf+128) + "\n",
		"stillInsidePEMSecretLine999\n",
		"-----END EC PRIVATE KEY-----\n",
		"after pem big\n",
	} {
		if _, err := io.WriteString(sw3, chunk); err != nil {
			t.Fatalf("Write pem big chunk: %v", err)
		}
	}
	if err := sw3.Close(); err != nil {
		t.Fatalf("Close pem big: %v", err)
	}
	gotPEMBig := pemBigBuf.String()
	if strings.Contains(gotPEMBig, "stillInsidePEMSecretLine999") {
		t.Fatalf("PEM block closed prematurely after over-64KB line: %q", gotPEMBig)
	}
	if !strings.Contains(gotPEMBig, "after pem big\n") {
		t.Fatalf("expected text after END PRIVATE KEY to be preserved, got %q", gotPEMBig)
	}
}

func runStdioCoreLargeOutHelper() {
	const outSize = 200 * 1024
	payload := bytes.Repeat([]byte("X"), outSize)
	_, _ = os.Stdout.Write(payload)
	_, _ = os.Stderr.WriteString("final stderr without newline")
	os.Exit(0)
}

func TestStdioCoreLargeStdoutAndTrailingStderr(t *testing.T) {
	if os.Getenv("STDIO_HELPER_MODE") == "large_out_trailing_err" {
		runStdioCoreLargeOutHelper()
	}

	rawErr := &bytes.Buffer{}
	scrubbed := NewScrubbingWriter(rawErr)
	doneErr := make(chan struct{})
	wrappedErr := &closingWrapper{w: scrubbed, onClose: func() { close(doneErr) }}

	env := append(os.Environ(), "STDIO_HELPER_MODE=large_out_trailing_err")
	_, proc, stdin, stdout, waitFn, err := stdioStartProc(os.Args[0], []string{"-test.run=^TestStdioCoreLargeStdoutAndTrailingStderr$"}, "", env, wrappedErr)
	if err != nil {
		t.Fatalf("stdioStartProc: %v", err)
	}
	defer proc.release()
	_ = stdin.Close()

	// Drain stdout completely.
	gotOut, err := io.ReadAll(stdout)
	_ = stdout.Close()
	if err != nil {
		t.Fatalf("ReadAll stdout: %v", err)
	}
	waitFn()

	select {
	case <-doneErr:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stderr writer to be closed at EOF")
	}

	const wantOut = 200 * 1024
	if len(gotOut) != wantOut {
		t.Fatalf("stdout len = %d, want %d", len(gotOut), wantOut)
	}
	if !strings.Contains(rawErr.String(), "final stderr without newline") {
		t.Fatalf("stderr missing trailing line without newline: %q", rawErr.String())
	}
}

type closingWrapper struct {
	w       io.WriteCloser
	onClose func()
}

func (c *closingWrapper) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *closingWrapper) Close() error {
	err := c.w.Close()
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

type captureWriteCloser struct {
	bytes.Buffer
}

func (c *captureWriteCloser) Close() error { return nil }

func TestStdioCoreWriteJSONIsBOMFreeUTF8(t *testing.T) {
	var cw captureWriteCloser
	c := &StdioCore{label: "test", stdin: &cw}
	if err := c.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	raw := cw.Bytes()
	if bytes.HasPrefix(raw, utf8BOM) {
		t.Fatalf("WriteJSON emitted UTF-8 BOM: %x", raw)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("WriteJSON did not end with newline: %q", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &parsed); err != nil {
		t.Fatalf("WriteJSON invalid JSON: %v", err)
	}
}

func TestStdioCoreHandleServerRequestFailClosed(t *testing.T) {
	var cw captureWriteCloser
	c := &StdioCore{label: "test", stdin: &cw}
	if err := c.HandleServerRequest(float64(7), "session/request_permission", map[string]any{"tool": "bash"}); err != nil {
		t.Fatalf("HandleServerRequest: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(cw.Bytes()), &resp); err != nil {
		t.Fatalf("invalid response JSON: %v", err)
	}
	errObj, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object when OnApproval is nil, got: %#v", resp)
	}
	if code, _ := errObj["code"].(float64); code != -32601 {
		t.Fatalf("expected -32601 error code, got: %#v", errObj)
	}

	cw.Reset()
	c.onApproval = func(method string, params map[string]any) (any, map[string]any) {
		return map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}, nil
	}
	if err := c.HandleServerRequest(float64(8), "session/request_permission", map[string]any{"tool": "bash"}); err != nil {
		t.Fatalf("HandleServerRequest with callback: %v", err)
	}
	var resp2 map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(cw.Bytes()), &resp2); err != nil {
		t.Fatalf("invalid callback response JSON: %v", err)
	}
	if _, hasErr := resp2["error"]; hasErr {
		t.Fatalf("expected result, got error: %#v", resp2)
	}
}

func TestStdioCoreIsolatedEnvCreatesDirs(t *testing.T) {
	t.Setenv("NO_PROXY", "")
	home := t.TempDir()
	env := StdioIsolatedEnv(home, []string{"CUSTOM_KEY=val1"})
	kv := map[string]string{}
	for _, entry := range env {
		i := strings.IndexByte(entry, '=')
		if i > 0 {
			kv[strings.ToUpper(entry[:i])] = entry[i+1:]
		}
	}
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "TEMP", "TMP"} {
		v := kv[k]
		if v == "" || !strings.HasPrefix(strings.ToLower(v), strings.ToLower(home)) {
			t.Fatalf("%s=%q not isolated under %q", k, v, home)
		}
		if fi, err := os.Stat(v); err != nil || !fi.IsDir() {
			t.Fatalf("%s=%q directory not created: %v", k, v, err)
		}
	}
	if kv["NO_PROXY"] != "127.0.0.1,localhost" {
		t.Fatalf("NO_PROXY=%q, want 127.0.0.1,localhost", kv["NO_PROXY"])
	}
	if kv["CUSTOM_KEY"] != "val1" {
		t.Fatalf("CUSTOM_KEY=%q, want val1", kv["CUSTOM_KEY"])
	}
}

func TestStdioCoreIsolatedEnvAllowlistAndNoProxyAppend(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-should-not-leak")
	t.Setenv("ANTHROPIC_API_KEY", "ant-should-not-leak")
	t.Setenv("A4SX_SECRET_TOKEN", "a4sx-should-not-leak")
	t.Setenv("RANDOM_APP_SECRET", "rand-should-not-leak")
	t.Setenv("NO_PROXY", "corp.local, 10.0.0.0/8,localhost")
	home := t.TempDir()
	env := StdioIsolatedEnv(home, []string{"CUSTOM_KEY=val1"})
	kv := map[string]string{}
	for _, entry := range env {
		i := strings.IndexByte(entry, '=')
		if i > 0 {
			kv[strings.ToUpper(entry[:i])] = entry[i+1:]
		}
	}
	for _, banned := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "A4SX_SECRET_TOKEN", "RANDOM_APP_SECRET"} {
		if v, ok := kv[banned]; ok {
			t.Fatalf("StdioIsolatedEnv leaked %s=%q", banned, v)
		}
	}
	if got := kv["NO_PROXY"]; got != "corp.local, 10.0.0.0/8,localhost,127.0.0.1" {
		t.Fatalf("NO_PROXY=%q, want corp.local, 10.0.0.0/8,localhost,127.0.0.1", got)
	}
	if kv["CUSTOM_KEY"] != "val1" {
		t.Fatalf("CUSTOM_KEY=%q, want val1", kv["CUSTOM_KEY"])
	}
}

func TestStdioCoreIsolatedEnvDuplicateKeyLastWins(t *testing.T) {
	home := t.TempDir()
	defaultGrok := filepath.Join(home, ".grok")
	customGrok := filepath.Join(home, "custom-grok")
	defaultCodex := filepath.Join(home, ".codex")
	customCodex := filepath.Join(home, "custom-codex")
	env := StdioIsolatedEnv(home, []string{
		"GROK_HOME=" + defaultGrok,
		"grok_home=" + customGrok,
		"CODEX_HOME=" + defaultCodex,
		"CODEX_HOME=" + customCodex,
	})
	counts := map[string]int{}
	vals := map[string]string{}
	for _, entry := range env {
		i := strings.IndexByte(entry, '=')
		if i <= 0 {
			continue
		}
		uk := strings.ToUpper(entry[:i])
		counts[uk]++
		vals[uk] = entry[i+1:]
	}
	if counts["GROK_HOME"] != 1 || vals["GROK_HOME"] != customGrok {
		t.Fatalf("GROK_HOME count=%d val=%q, want count=1 val=%q", counts["GROK_HOME"], vals["GROK_HOME"], customGrok)
	}
	if counts["CODEX_HOME"] != 1 || vals["CODEX_HOME"] != customCodex {
		t.Fatalf("CODEX_HOME count=%d val=%q, want count=1 val=%q", counts["CODEX_HOME"], vals["CODEX_HOME"], customCodex)
	}
}

func TestStdioCoreCloseDoesNotDeadlockOnFullReadCh(t *testing.T) {
	c := &StdioCore{
		label:       "test",
		stopTimeout: 500 * time.Millisecond,
		stdin:       nopWriteCloser{},
		readCh:      make(chan StdioLine, 1),
		readDone:    make(chan struct{}),
		stopReadCh:  make(chan struct{}),
		exitCh:      make(chan struct{}),
	}
	close(c.exitCh)
	// Fill readCh so sendReadLine would block without stopReadCh.
	c.readCh <- StdioLine{Raw: "full"}
	go func() {
		defer close(c.readDone)
		c.sendReadLine(StdioLine{Raw: "overflow"})
	}()
	time.Sleep(20 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		_ = c.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() deadlocked when readCh was full")
	}
}

func TestStdioCoreCallIgnoresNullError(t *testing.T) {
	c := &StdioCore{
		label:  "test",
		stdin:  nopWriteCloser{},
		readCh: make(chan StdioLine, 2),
	}
	c.readCh <- StdioLine{Msg: map[string]any{"id": float64(1), "error": nil, "result": map[string]any{"ok": true}}}
	res, _, err := c.Call(context.Background(), time.Second, "ping", nil)
	if err != nil {
		t.Fatalf("Call treated null error as refusal: %v", err)
	}
	if res["ok"] != true {
		t.Fatalf("unexpected result: %#v", res)
	}
}

func TestW15ScrubSecretsURLUserInfoInErrorText(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if !stdioEnvAllowlist[k] {
			t.Fatalf("expected %s to remain in stdioEnvAllowlist", k)
		}
	}
	errText := strings.Join([]string{
		"proxy dial failed: HTTP_PROXY=http://proxyalice:my%40secret%3Apw@proxy.example:8080/path",
		"HTTPS_PROXY=https://bobuser:bobpass99@secproxy.local:8443",
		"ALL_PROXY=socks5://user%20name:p%2Fss@127.0.0.1:1080",
		"db=postgres://dbadmin@db.internal:5432/app",
		"custom=my+v1.2://onlyuser@host.local:9000",
		"ok=https://example.com/path?email=alice@example.com",
	}, "; ")
	got := ScrubSecrets(errText)
	for _, leak := range []string{
		"proxyalice", "my%40secret%3Apw",
		"bobuser", "bobpass99",
		"user%20name", "p%2Fss",
		"dbadmin",
		"onlyuser",
	} {
		if strings.Contains(got, leak) {
			t.Fatalf("ScrubSecrets leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "http://[REDACTED]@proxy.example:8080/path") {
		t.Fatalf("expected redacted http proxy URL, got %q", got)
	}
	if !strings.Contains(got, "https://[REDACTED]@secproxy.local:8443") {
		t.Fatalf("expected redacted https proxy URL, got %q", got)
	}
	if !strings.Contains(got, "socks5://[REDACTED]@127.0.0.1:1080") {
		t.Fatalf("expected redacted socks5 proxy URL, got %q", got)
	}
	if !strings.Contains(got, "postgres://[REDACTED]@db.internal:5432/app") {
		t.Fatalf("expected redacted name-only postgres URL, got %q", got)
	}
	if !strings.Contains(got, "my+v1.2://[REDACTED]@host.local:9000") {
		t.Fatalf("expected redacted custom-scheme URL, got %q", got)
	}
	if !strings.Contains(got, "https://example.com/path?email=alice@example.com") {
		t.Fatalf("unexpectedly scrubbed query email URL in %q", got)
	}
}

func TestW15ScrubbingWriterURLUserInfoInLog(t *testing.T) {
	var buf bytes.Buffer
	sw := NewScrubbingWriter(&buf)
	lines := []string{
		"connecting via ALL_PROXY=socks5h://loguser:log%21pass@proxy.local:1080\n",
		"fallback url: ftp://soleuser@files.local:21/pub\n",
		"split http://splituser:split",
		"%40pass@edge.local:8080/ok\n",
	}
	for _, ln := range lines {
		if _, err := io.WriteString(sw, ln); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := buf.String()
	for _, leak := range []string{"loguser", "log%21pass", "soleuser", "splituser", "split%40pass"} {
		if strings.Contains(got, leak) {
			t.Fatalf("NewScrubbingWriter leaked %q in %q", leak, got)
		}
	}
	for _, want := range []string{
		"socks5h://[REDACTED]@proxy.local:1080",
		"ftp://[REDACTED]@files.local:21/pub",
		"http://[REDACTED]@edge.local:8080/ok",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in log output %q", want, got)
		}
	}
}

func TestW16ScrubURLUserInfoEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		leak []string
	}{
		{
			name: "at_in_password",
			in:   "dial failed: https://user:p@ss@h/x",
			want: "dial failed: https://[REDACTED]@h/x",
			leak: []string{"user:", "p@ss"},
		},
		{
			name: "slash_query_hash_in_password",
			in:   "dial failed: https://user:p/a?s#s@h/x",
			want: "dial failed: https://[REDACTED]@h/x",
			leak: []string{"user:", "p/a?s#s"},
		},
		{
			name: "query_hash_in_password",
			in:   "dial failed: https://user:p?q#f@h/x",
			want: "dial failed: https://[REDACTED]@h/x",
			leak: []string{"user:", "p?q#f"},
		},
		{
			name: "query_email_unchanged",
			in:   "ok: https://example.com/path?email=alice@example.com",
			want: "ok: https://example.com/path?email=alice@example.com",
		},
		{
			name: "host_port_query_email_unchanged",
			in:   "ok: https://example.com:8443/path?email=alice@example.com",
			want: "ok: https://example.com:8443/path?email=alice@example.com",
		},
	}

	for _, tc := range cases {
		t.Run("ScrubSecrets/"+tc.name, func(t *testing.T) {
			got := ScrubSecrets(tc.in)
			if got != tc.want {
				t.Fatalf("ScrubSecrets(%q) = %q, want %q", tc.in, got, tc.want)
			}
			for _, l := range tc.leak {
				if strings.Contains(got, l) {
					t.Fatalf("ScrubSecrets leaked %q in %q", l, got)
				}
			}
		})

		t.Run("scrubbingWriter/"+tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			sw := NewScrubbingWriter(&buf)
			if _, err := io.WriteString(sw, tc.in+"\n"); err != nil {
				t.Fatalf("WriteString: %v", err)
			}
			if err := sw.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			got := strings.TrimSuffix(buf.String(), "\n")
			if got != tc.want {
				t.Fatalf("scrubbingWriter(%q) = %q, want %q", tc.in, got, tc.want)
			}
			for _, l := range tc.leak {
				if strings.Contains(got, l) {
					t.Fatalf("scrubbingWriter leaked %q in %q", l, got)
				}
			}
		})
	}
}

func TestW15ScrubbingWriterOver64KBPEMBeginBefore64KB(t *testing.T) {
	var buf bytes.Buffer
	sw := NewScrubbingWriter(&buf)
	chunks := []string{
		"prefix -----BEGIN RSA PRIVATE KEY----- " + strings.Repeat("A", scrubbingWriterMaxBuf+128) + " tailSecretBefore64\n",
		"pemBodyAfterOversizeLine111\n",
		"-----END RSA PRIVATE KEY-----\n",
		"safeAfterEnd1\n",
	}
	for _, ch := range chunks {
		if _, err := io.WriteString(sw, ch); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := buf.String()
	for _, leak := range []string{"tailSecretBefore64", "pemBodyAfterOversizeLine111"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "[line over 64 KB left out]\n") {
		t.Fatalf("expected over-64KB placeholder in %q", got)
	}
	if !strings.Contains(got, "safeAfterEnd1\n") {
		t.Fatalf("expected trailing non-secret line preserved in %q", got)
	}
}

func TestW15ScrubbingWriterOver64KBPEMBeginAfter64KB(t *testing.T) {
	var buf bytes.Buffer
	sw := NewScrubbingWriter(&buf)
	// First chunk overflows 64 KB, putting writer in dropping mode; second chunk has BEGIN after 64 KB.
	chunks := []string{
		strings.Repeat("X", scrubbingWriterMaxBuf+64),
		" -----BEGIN EC PRIVATE KEY----- after64TailSecret\n",
		"pemBodyAfter64KBBegin222\n",
		"-----END EC PRIVATE KEY-----\n",
		"safeAfterEnd2\n",
	}
	for _, ch := range chunks {
		if _, err := io.WriteString(sw, ch); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := buf.String()
	for _, leak := range []string{"after64TailSecret", "pemBodyAfter64KBBegin222"} {
		if strings.Contains(got, leak) {
			t.Fatalf("leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "[line over 64 KB left out]\n") {
		t.Fatalf("expected over-64KB placeholder in %q", got)
	}
	if !strings.Contains(got, "safeAfterEnd2\n") {
		t.Fatalf("expected trailing non-secret line preserved in %q", got)
	}
}

func TestW15ScrubbingWriterOver64KBPEMBeginSplitAcrossWrites(t *testing.T) {
	// Case A: BEGIN marker split right across the 64 KB overflow boundary between two Write calls.
	var bufA bytes.Buffer
	swA := NewScrubbingWriter(&bufA)
	firstA := strings.Repeat("Z", scrubbingWriterMaxBuf-12) + "-----BEGIN RSA "
	if _, err := io.WriteString(swA, firstA); err != nil {
		t.Fatalf("Write firstA: %v", err)
	}
	if _, err := io.WriteString(swA, "PRIVATE KEY----- hiddenAfterSplitA\n"); err != nil {
		t.Fatalf("Write secondA: %v", err)
	}
	if _, err := io.WriteString(swA, "pemBodySplitA333\n"); err != nil {
		t.Fatalf("Write bodyA: %v", err)
	}
	if _, err := io.WriteString(swA, "-----END RSA PRIVATE KEY-----\n"); err != nil {
		t.Fatalf("Write endA: %v", err)
	}
	if _, err := io.WriteString(swA, "safeAfterSplitA\n"); err != nil {
		t.Fatalf("Write safeA: %v", err)
	}
	if err := swA.Close(); err != nil {
		t.Fatalf("Close A: %v", err)
	}
	gotA := bufA.String()
	for _, leak := range []string{"hiddenAfterSplitA", "pemBodySplitA333"} {
		if strings.Contains(gotA, leak) {
			t.Fatalf("Case A leaked %q in %q", leak, gotA)
		}
	}
	if !strings.Contains(gotA, "safeAfterSplitA\n") {
		t.Fatalf("Case A lost trailing safe line: %q", gotA)
	}

	// Case B: BEGIN marker split across two Write calls while already dropping (>64 KB).
	var bufB bytes.Buffer
	swB := NewScrubbingWriter(&bufB)
	for _, ch := range []string{
		strings.Repeat("Q", scrubbingWriterMaxBuf+100) + "-----BEGIN EC ",
		"PRIVATE KEY----- hiddenAfterSplitB\n",
		"pemBodySplitB444\n",
		"trailingWithoutEndSecret555",
	} {
		if _, err := io.WriteString(swB, ch); err != nil {
			t.Fatalf("Write B: %v", err)
		}
	}
	if err := swB.Close(); err != nil {
		t.Fatalf("Close B: %v", err)
	}
	gotB := bufB.String()
	for _, leak := range []string{"hiddenAfterSplitB", "pemBodySplitB444", "trailingWithoutEndSecret555"} {
		if strings.Contains(gotB, leak) {
			t.Fatalf("Case B leaked %q in %q", leak, gotB)
		}
	}
}

type slowTempDirWriter struct {
	dir     string
	written int
	buf     bytes.Buffer
}

func (w *slowTempDirWriter) Write(p []byte) (int, error) {
	// Simulate slow stderr flush under load so Close() would return early if it did not wait.
	time.Sleep(40 * time.Millisecond)
	w.written++
	_, _ = w.buf.Write(p)
	_ = os.WriteFile(filepath.Join(w.dir, "stderr-flush.log"), w.buf.Bytes(), 0o600)
	return len(p), nil
}

func TestStdioCoreCloseWaitsForStderrGoroutine(t *testing.T) {
	dir := t.TempDir()
	w := &slowTempDirWriter{dir: dir}

	core, err := StartStdioCore(StdioCoreConfig{
		Label:       "test-stderr-wait",
		Binary:      os.Args[0],
		Args:        []string{"-test.run=^TestStdioCoreLargeStdoutAndTrailingStderr$"},
		Env:         append(os.Environ(), "STDIO_HELPER_MODE=large_out_trailing_err"),
		StopTimeout: 2 * time.Second,
		Stderr:      w,
	})
	if err != nil {
		t.Fatalf("StartStdioCore: %v", err)
	}
	if err := core.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Reading w.written and w.buf without locks right after Close() must be race-free
	// and complete before t.TempDir() RemoveAll cleanup runs.
	if w.written == 0 {
		t.Fatalf("Close() returned before stderr copy goroutine finished writing")
	}
	if !strings.Contains(w.buf.String(), "final stderr without newline") {
		t.Fatalf("stderr missing trailing line after Close(): %q", w.buf.String())
	}
}

func runStdioCoreSetsidStderrParentHelper() {
	_, _ = os.Stderr.WriteString("before-orphan-exit\n")
	cmd := exec.Command(os.Args[0], "-test.run=^TestStdioCoreCloseDoesNotHangOnSetsidGrandchildStderr$")
	cmd.Env = append(os.Environ(), "STDIO_HELPER_MODE=setsid_stderr_sleeper")
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = stdioHelperSetsidAttr()
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "spawn grandchild failed: %v\n", err)
		os.Exit(2)
	}
	_, _ = fmt.Fprintf(os.Stdout, "{\"grandchild_pid\":%d}\n", cmd.Process.Pid)
	syscall.Exit(0)
}

func runStdioCoreSetsidStderrSleeperHelper() {
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

func TestStdioCoreCloseDoesNotHangOnSetsidGrandchildStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setsid orphan stderr inheritance test is Unix-specific")
	}
	switch os.Getenv("STDIO_HELPER_MODE") {
	case "setsid_stderr_parent":
		runStdioCoreSetsidStderrParentHelper()
		return
	case "setsid_stderr_sleeper":
		runStdioCoreSetsidStderrSleeperHelper()
		return
	}

	var stderrBuf bytes.Buffer
	core, err := StartStdioCore(StdioCoreConfig{
		Label:       "test-setsid-stderr",
		Binary:      os.Args[0],
		Args:        []string{"-test.run=^TestStdioCoreCloseDoesNotHangOnSetsidGrandchildStderr$"},
		Env:         append(os.Environ(), "STDIO_HELPER_MODE=setsid_stderr_parent"),
		StopTimeout: 2 * time.Second,
		Stderr:      &stderrBuf,
	})
	if err != nil {
		t.Fatalf("StartStdioCore: %v", err)
	}

	var grandchildPID int
	select {
	case ln, ok := <-core.ReadCh():
		if !ok || ln.Err != nil {
			_ = core.Close()
			t.Fatalf("unexpected stdout read: ok=%v err=%v", ok, ln.Err)
		}
		if pidFloat, ok := ln.Msg["grandchild_pid"].(float64); ok {
			grandchildPID = int(pidFloat)
		}
	case <-time.After(2 * time.Second):
		_ = core.Close()
		t.Fatal("timed out waiting for grandchild_pid from helper")
	}
	if grandchildPID <= 0 {
		_ = core.Close()
		t.Fatalf("invalid grandchild_pid: %d", grandchildPID)
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(grandchildPID); err == nil {
			_ = p.Kill()
		}
	})

	start := time.Now()
	select {
	case <-core.exitCh:
	case <-time.After(2 * time.Second):
		t.Errorf("exitCh did not close within 2s (elapsed=%v) while setsid grandchild held stderr open", time.Since(start))
	}

	closeStart := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- core.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Close() did not return within 3s (elapsed=%v) while setsid grandchild held stderr open", time.Since(closeStart))
	}

	if !strings.Contains(stderrBuf.String(), "before-orphan-exit") {
		t.Fatalf("expected stderr written before child exit to arrive, got %q", stderrBuf.String())
	}
}
