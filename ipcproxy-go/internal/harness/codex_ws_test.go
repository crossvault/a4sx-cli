package harness

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

type capturedWSReq struct {
	mu      sync.Mutex
	reqLine string
	host    string
	auth    string
}

func (c *capturedWSReq) set(reqLine, host, auth string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqLine = reqLine
	c.host = host
	c.auth = auth
}

func (c *capturedWSReq) get() (string, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reqLine, c.host, c.auth
}

func startMockCodexWSServer(t *testing.T, network, addr, wantToken string) (string, *capturedWSReq) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		if network == "tcp6" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	capReq := &capturedWSReq{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				key, host, auth := "", "", ""
				for {
					lnStr, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if lnStr == "\r\n" {
						break
					}
					k, v, ok := strings.Cut(lnStr, ":")
					if !ok {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(k)) {
					case "sec-websocket-key":
						key = strings.TrimSpace(v)
					case "host":
						host = strings.TrimSpace(v)
					case "authorization":
						auth = strings.TrimSpace(v)
					}
				}
				capReq.set(strings.TrimSpace(reqLine), host, auth)
				if auth != "Bearer "+wantToken {
					_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				sum := sha1.Sum([]byte(key + wsGUID))
				acc := base64.StdEncoding.EncodeToString(sum[:])
				_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n"))
				for {
					op, data, err := readServerWSFrame(br)
					if err != nil || op == 8 {
						return
					}
					if op != 1 {
						continue
					}
					var req map[string]any
					if json.Unmarshal(data, &req) != nil || req["id"] == nil {
						continue
					}
					var res any = map[string]any{"ok": true}
					if req["method"] == "thread/loaded/list" {
						res = map[string]any{"data": []string{"thr_ws_0001"}}
					}
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": res})
					_ = writeServerWSFrame(conn, 1, b)
				}
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String() + "/rpc", capReq
}

func writePrivateTokenFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	_ = os.Remove(p)
	f, err := pf.OpenNoFollow(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestDialCodexWSURLValidation(t *testing.T) {
	dir := t.TempDir()
	tok := writePrivateTokenFile(t, dir, "tok", []byte("valid_token_abc123\n"))

	badURLs := []string{
		"",
		"wss://127.0.0.1:8080/",
		"http://127.0.0.1:8080/",
		"https://127.0.0.1:8080/",
		"WS://127.0.0.1:8080/",
		"ws://localhost:8080/",
		"ws://example.com:8080/",
		"ws://192.168.1.10:8080/",
		"ws://127.0.0.2:8080/",
		"ws://0.0.0.0:8080/",
		"ws://[::]:8080/",
		"ws://[0:0:0:0:0:0:0:1]:8080/",
		"ws://[::ffff:127.0.0.1]:8080/",
		"ws://user:pass@127.0.0.1:8080/",
		"ws://user@127.0.0.1:8080/",
		"ws://@127.0.0.1:8080/",
		"ws://127.0.0.1/",
		"ws://127.0.0.1:0/",
		"ws://127.0.0.1:65536/",
		"ws://127.0.0.1:08080/",
		"ws://127.0.0.1:abc/",
		"ws://[::1]/",
		"ws://127.0.0.1:8080/#frag",
		"ws://127.0.0.1:8080/a\r\nX-Injected: 1",
		"ws://127.0.0.1:8080/has space",
	}
	ctx := context.Background()
	for _, raw := range badURLs {
		if _, err := parseCodexWSURL(raw); !errors.Is(err, errCodexWSURL) {
			t.Errorf("parseCodexWSURL(%q): got %v, want errCodexWSURL", raw, err)
		}
		if _, err := DialCodexWS(ctx, raw, tok); !errors.Is(err, errCodexWSURL) {
			t.Errorf("DialCodexWS(%q): got %v, want errCodexWSURL", raw, err)
		}
	}

	goodCases := []struct {
		raw     string
		network string
		addr    string
		reqURI  string
	}{
		{"ws://127.0.0.1:8080", "tcp4", "127.0.0.1:8080", "/"},
		{"ws://127.0.0.1:8080/rpc?v=1", "tcp4", "127.0.0.1:8080", "/rpc?v=1"},
		{"ws://[::1]:9001/", "tcp6", "[::1]:9001", "/"},
	}
	for _, tc := range goodCases {
		ep, err := parseCodexWSURL(tc.raw)
		if err != nil {
			t.Errorf("parseCodexWSURL(%q) unexpected err: %v", tc.raw, err)
			continue
		}
		if ep.network != tc.network || ep.addr != tc.addr || ep.reqURI != tc.reqURI || ep.hostHeader != tc.addr {
			t.Errorf("parseCodexWSURL(%q) = %+v, want network=%q addr=%q reqURI=%q", tc.raw, ep, tc.network, tc.addr, tc.reqURI)
		}
	}
}

func TestDialCodexWSTokenFileNegative(t *testing.T) {
	dir := t.TempDir()
	wsURL, _ := startMockCodexWSServer(t, "tcp4", "127.0.0.1:0", "unused_expected_tok")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Missing / empty / directory.
	for _, p := range []string{"", filepath.Join(dir, "missing.tok"), dir} {
		if _, err := DialCodexWS(ctx, wsURL, p); !errors.Is(err, errCodexWSToken) {
			t.Errorf("DialCodexWS tokenFile=%q: got %v, want errCodexWSToken", p, err)
		}
	}

	// Bad content cases (all must fail and leak zero token bytes).
	badContents := []struct {
		name string
		data []byte
		leak string
	}{
		{"empty", []byte(""), ""},
		{"whitespace_only", []byte("   \t \r\n"), ""},
		{"multiline_lf", []byte("secret_line_1\nsecret_line_2\n"), "secret_line_1"},
		{"multiline_crlf", []byte("secret_line_a\r\nsecret_line_b\r\n"), "secret_line_a"},
		{"leading_newline", []byte("\nsecret_after_nl\n"), "secret_after_nl"},
		{"embedded_space", []byte("secret token with space\n"), "secret"},
		{"embedded_tab", []byte("secret\ttoken\n"), "secret"},
		{"control_char", []byte("secret\x1btok\n"), "secret"},
		{"nul_byte", []byte("secret\x00tok\n"), "secret"},
		{"non_ascii", []byte("secret_tok_\xc3\xa9\n"), "secret_tok_"},
		{"utf8_bom", []byte("\xef\xbb\xbfsecret_bom_tok\n"), "secret_bom_tok"},
		{"oversized_4097", []byte(strings.Repeat("x", codexTokenFileMax+1)), "xxxxxxxx"},
		{"oversized_with_nl", []byte(strings.Repeat("y", codexTokenFileMax) + "\n"), "yyyyyyyy"},
	}
	for _, tc := range badContents {
		p := writePrivateTokenFile(t, dir, tc.name+".tok", tc.data)
		_, err := DialCodexWS(ctx, wsURL, p)
		if !errors.Is(err, errCodexWSToken) {
			t.Errorf("%s: got %v, want errCodexWSToken", tc.name, err)
		}
		if tc.leak != "" && err != nil && strings.Contains(err.Error(), tc.leak) {
			t.Errorf("%s: error leaked token bytes: %v", tc.name, err)
		}
	}

	// Boundary: exactly 4096 bytes of valid ASCII token is accepted by readCodexTokenFile.
	exactMax := strings.Repeat("z", codexTokenFileMax)
	pMax := writePrivateTokenFile(t, dir, "exact4096.tok", []byte(exactMax))
	got, err := readCodexTokenFile(pMax)
	if err != nil || got != exactMax {
		t.Fatalf("readCodexTokenFile(4096B): err=%v len=%d", err, len(got))
	}

	// Symlink to a valid private token file must be refused.
	good := writePrivateTokenFile(t, dir, "real.tok", []byte("real_secret_tok_999\n"))
	sym := filepath.Join(dir, "link.tok")
	if err := os.Symlink(good, sym); err == nil {
		_, err := DialCodexWS(ctx, wsURL, sym)
		if !errors.Is(err, errCodexWSToken) {
			t.Errorf("symlink token file: got %v, want errCodexWSToken", err)
		}
		if err != nil && strings.Contains(err.Error(), "real_secret_tok_999") {
			t.Errorf("symlink error leaked token bytes: %v", err)
		}
	}

	// Non-private POSIX mode bits (0640 / 0644) must be refused on Unix.
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0o640, 0o644, 0o660} {
			if err := os.Chmod(good, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := DialCodexWS(ctx, wsURL, good); !errors.Is(err, errCodexWSToken) {
				t.Errorf("mode %#o token file: got %v, want errCodexWSToken", mode, err)
			}
		}
		_ = os.Chmod(good, 0o600)
	}

	// pfUid failure must fail closed.
	oldUid := pfUid
	pfUid = func() (int, error) { return 0, errors.New("no uid") }
	t.Cleanup(func() { pfUid = oldUid })
	if _, err := readCodexTokenFile(good); !errors.Is(err, errCodexWSToken) {
		t.Errorf("pfUid error: got %v, want errCodexWSToken", err)
	}
}

func TestDialCodexWSBearerAuth101vs401(t *testing.T) {
	dir := t.TempDir()
	const wantTok = "cap_tok_9f8e7d6c5b4a3210_secret"
	const wrongTok = "wrong_cap_tok_00000000_secret"

	goodFile := writePrivateTokenFile(t, dir, "good.tok", []byte("  "+wantTok+" \r\n"))
	wrongFile := writePrivateTokenFile(t, dir, "wrong.tok", []byte(wrongTok+"\n"))

	runCheck := func(t *testing.T, network, bindAddr string) {
		wsURL, capReq := startMockCodexWSServer(t, network, bindAddr, wantTok)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		// 401 when bearer token does not match.
		_, err := DialCodexWS(ctx, wsURL, wrongFile)
		if !errors.Is(err, errCodexWSAuth) {
			t.Fatalf("wrong bearer token: got %v, want errCodexWSAuth", err)
		}
		if strings.Contains(err.Error(), wrongTok) || strings.Contains(err.Error(), wantTok) {
			t.Fatalf("401 error leaked token bytes: %v", err)
		}

		// 101 when bearer token matches, followed by JSON-RPC over WS.
		cl, err := DialCodexWS(ctx, wsURL, goodFile)
		if err != nil {
			t.Fatalf("valid bearer token: %v", err)
		}
		defer cl.Close()
		reqLine, _, auth := capReq.get()
		if reqLine != "GET /rpc HTTP/1.1" {
			t.Errorf("request line = %q, want GET /rpc HTTP/1.1", reqLine)
		}
		if auth != "Bearer "+wantTok {
			t.Errorf("Authorization header mismatch")
		}
		res, err := cl.Call("thread/loaded/list", nil)
		if err != nil {
			t.Fatalf("Call(thread/loaded/list): %v", err)
		}
		if data, _ := res["data"].([]any); len(data) != 1 || data[0] != "thr_ws_0001" {
			t.Fatalf("unexpected result: %+v", res)
		}
	}

	t.Run("ipv4_loopback", func(t *testing.T) {
		runCheck(t, "tcp4", "127.0.0.1:0")
	})
	t.Run("ipv6_loopback", func(t *testing.T) {
		runCheck(t, "tcp6", "[::1]:0")
	})

	// Pre-cancelled context must fail immediately.
	wsURL, _ := startMockCodexWSServer(t, "tcp4", "127.0.0.1:0", wantTok)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DialCodexWS(cctx, wsURL, goodFile); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx: got %v, want context.Canceled", err)
	}
}

func TestDialCodexWSTCPListenerOwnerCheck(t *testing.T) {
	// 1. Real in-process IPv4 and IPv6 loopback listeners owned by current user must PASS.
	for _, tc := range []struct {
		name    string
		network string
		bind    string
	}{
		{"ipv4_loopback", "tcp4", "127.0.0.1:0"},
		{"ipv6_loopback", "tcp6", "[::1]:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.bind)
			if err != nil {
				if tc.network == "tcp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			ta := ln.Addr().(*net.TCPAddr)
			if !peerTCPListenerOwnedByUs(ta.IP, uint16(ta.Port)) {
				_ = ln.Close()
				t.Fatalf("peerTCPListenerOwnedByUs(%s, %d) = false, want true for our own listener", ta.IP, ta.Port)
			}
			_ = ln.Close()
			// After listener closes, owner check must fail closed.
			if peerTCPListenerOwnedByUs(ta.IP, uint16(ta.Port)) {
				t.Fatalf("peerTCPListenerOwnedByUs(%s, %d) = true after listener closed, want false", ta.IP, ta.Port)
			}
		})
	}

	// Non-loopback and zero-port inputs must fail closed.
	if peerTCPListenerOwnedByUs(net.IPv4(127, 0, 0, 1), 0) {
		t.Error("peerTCPListenerOwnedByUs accepted port 0")
	}
	if peerTCPListenerOwnedByUs(net.IPv4(192, 0, 2, 1), 8080) {
		t.Error("peerTCPListenerOwnedByUs accepted non-loopback IPv4")
	}
	if peerTCPListenerOwnedByUs(nil, 8080) {
		t.Error("peerTCPListenerOwnedByUs accepted nil IP")
	}

	// 2. Injectable foreign-owner refusal must fail closed with errCodexPeer and write ZERO bytes
	// to the socket (bearer token MUST NEVER be sent to an unverified listener).
	dir := t.TempDir()
	const secretTok = "never_send_this_bearer_tok_123456"
	tokFile := writePrivateTokenFile(t, dir, "secret.tok", []byte(secretTok+"\n"))

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotBytes := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			gotBytes <- nil
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		gotBytes <- buf[:n]
	}()

	oldOwner := codexTCPListenerOwnedByUs
	codexTCPListenerOwnedByUs = func(net.IP, uint16) bool { return false }
	t.Cleanup(func() { codexTCPListenerOwnedByUs = oldOwner })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = DialCodexWS(ctx, "ws://"+ln.Addr().String()+"/rpc", tokFile)
	if !errors.Is(err, errCodexPeer) {
		t.Fatalf("DialCodexWS with foreign owner: got %v, want errCodexPeer", err)
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("foreign owner error leaked token bytes: %v", err)
	}
	if received := <-gotBytes; len(received) != 0 {
		t.Fatalf("bytes written to unverified listener despite owner refusal: %d bytes (%q)", len(received), received)
	}
}
