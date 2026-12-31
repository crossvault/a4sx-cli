package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestGrokUITokenRealStartPipeEndToEnd verifies the real OS pipe path without calling setUIToken
// from the parent:
//   - Windows: inherited HANDLE + A4SX_UI_TOKEN_HANDLE (NOT fd 3)
//   - Unix: ExtraFiles fd 3 + A4SX_UI_TOKEN_FD
//   - Env vars are scrubbed inside the child immediately after reading.
//   - approve-send succeeds past auth with uiTok, and fails with 401/403 on wrong/missing/cell token,
//     bad Host, or Origin header.
//   - deliver-now and reset-read-block work with the normal cell token (ep.token).
type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestGrokUITokenRealStartPipeEndToEnd(t *testing.T) {
	if os.Getenv("A4SX_TEST_REALSTART_HELPER") == "1" {
		// Child process: execute the exact startup sequence used by StartMCPAttach.
		uiTok := readUITokenFromPipeEnv()
		// Assert ALL A4SX_UI_TOKEN* env vars were scrubbed immediately.
		for _, k := range []string{cli.EnvUITokenHandle, cli.EnvUITokenFD, cli.EnvUITokenLegacy} {
			if os.Getenv(k) != "" {
				fmt.Fprintf(os.Stderr, "env var %s was not scrubbed\n", k)
				os.Exit(2)
			}
		}
		tmp := os.Getenv("A4SX_TEST_REALSTART_DIR")
		p := &Proxy{
			Agent: "grok-rs",
			conf: map[string]any{
				"harness":         MCPAttachHarness,
				"harness_display": "grok",
				"attach_dir":      filepath.Join(tmp, "attach"),
			},
			byName: map[string]string{},
			launch: "1111111111111111",
		}
		ep, err := newMCPAttachEndpoint(p, filepath.Join(tmp, "attach"), filepath.Join(tmp, "inbox"), "ins_RealStartPipe01", "grok")
		if err != nil {
			fmt.Fprintf(os.Stderr, "newMCPAttachEndpoint: %v\n", err)
			os.Exit(3)
		}
		if uiTok != "" {
			ep.setUIToken(uiTok)
		}
		if err := ep.start(); err != nil {
			fmt.Fprintf(os.Stderr, "ep.start: %v\n", err)
			os.Exit(4)
		}
		defer ep.stop()
		ready, _ := json.Marshal(map[string]any{
			"port":      ep.port,
			"token":     ep.token,
			"has_uitok": ep.hasUIToken(),
		})
		fmt.Println(string(ready))
		// Wait until parent closes stdin.
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		return
	}

	tmp := t.TempDir()
	uiTok := cli.NewUIToken()
	cmd := exec.Command(os.Args[0], "-test.run=^TestGrokUITokenRealStartPipeEndToEnd$")
	cmd.Env = append(cli.ScrubUITokenEnv(os.Environ()),
		"A4SX_TEST_REALSTART_HELPER=1",
		"A4SX_TEST_REALSTART_DIR="+tmp,
	)
	stdinW, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr syncBuf
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cleanup, err := cli.AttachUITokenPipe(cmd, uiTok)
	if err != nil {
		t.Fatalf("AttachUITokenPipe: %v", err)
	}
	if runtime.GOOS == "windows" {
		hasHandle := false
		for _, kv := range cmd.Env {
			if strings.HasPrefix(kv, cli.EnvUITokenHandle+"=") {
				hasHandle = true
			}
			if strings.HasPrefix(kv, cli.EnvUITokenFD+"=") {
				t.Fatalf("Windows MUST use %s, not %s: %q", cli.EnvUITokenHandle, cli.EnvUITokenFD, kv)
			}
		}
		if !hasHandle {
			t.Fatalf("Windows child env missing %s", cli.EnvUITokenHandle)
		}
	}
	if err := cmd.Start(); err != nil {
		cleanup()
		t.Fatalf("start helper: %v", err)
	}
	cleanup()
	defer func() {
		_ = stdinW.Close()
		_ = cmd.Wait()
	}()

	// Wait for helper ready JSON line.
	deadline := time.Now().Add(5 * time.Second)
	var readyLine string
	for time.Now().Before(deadline) {
		s := stdout.String()
		if idx := strings.IndexByte(s, '\n'); idx >= 0 {
			readyLine = strings.TrimSpace(s[:idx])
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if readyLine == "" {
		t.Fatalf("helper did not emit ready JSON (stderr=%q)", stderr.String())
	}
	var ready struct {
		Port     int    `json:"port"`
		Token    string `json:"token"`
		HasUITok bool   `json:"has_uitok"`
	}
	if err := json.Unmarshal([]byte(readyLine), &ready); err != nil {
		t.Fatalf("bad ready JSON %q: %v", readyLine, err)
	}
	if !ready.HasUITok {
		t.Fatalf("real-started proxy did not receive uiToken over OS pipe (stderr=%q)", stderr.String())
	}

	post := func(path, tok, origin, host, body string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", ready.Port, path), strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if host != "" {
			req.Host = host
		}
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("POST %s: %v", path, rerr)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// approve-send with real pipe uiToken passes auth (reaches 409 no_pending_send).
	if c, m := post("/v1/wake/approve-send", uiTok, "", "", `{"draft_id":"gdr_1","sha256":"`+strings.Repeat("a", 64)+`"}`); c != 409 || m["error"] != "no_pending_send" {
		t.Fatalf("approve-send with real pipe uiToken = (%d, %+v), want (409, no_pending_send)", c, m)
	}
	// approve-send with wrong token, missing token, or normal cell token -> 401 unauthorized.
	for _, badTok := range []string{"", "wrong-token", ready.Token} {
		if c, m := post("/v1/wake/approve-send", badTok, "", "", `{}`); c != 401 || m["error"] != "unauthorized" {
			t.Fatalf("approve-send with tok=%q = (%d, %+v), want (401, unauthorized)", badTok, c, m)
		}
	}
	// Host & Origin checks on all three routes.
	for _, route := range []string{"/v1/wake/approve-send", "/v1/wake/deliver-now", "/v1/wake/reset-read-block"} {
		if c, m := post(route, ready.Token, "", "evil.example:1234", `{}`); c != 403 || m["error"] != "host" {
			t.Fatalf("%s bad Host = (%d, %+v), want (403, host)", route, c, m)
		}
		if c, m := post(route, ready.Token, "https://evil.example", "", `{}`); c != 403 || m["error"] != "origin" {
			t.Fatalf("%s Origin = (%d, %+v), want (403, origin)", route, c, m)
		}
	}
	// deliver-now and reset-read-block work with normal cell token.
	if c, m := post("/v1/wake/deliver-now", ready.Token, "", "", `{}`); c != 200 || m["ok"] != true {
		t.Fatalf("deliver-now with normal cell token = (%d, %+v), want (200, ok=true)", c, m)
	}
	if c, m := post("/v1/wake/reset-read-block", ready.Token, "", "", `{}`); c != 200 || m["ok"] != true {
		t.Fatalf("reset-read-block with normal cell token = (%d, %+v), want (200, ok=true)", c, m)
	}
}
