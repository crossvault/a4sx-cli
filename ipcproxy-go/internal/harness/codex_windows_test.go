//go:build windows

package harness

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func winShortBase(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "cx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func winSetEveryoneACL(t *testing.T, path string, isDir bool, perms string) {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	inh := ""
	if isDir {
		inh = "OICI"
	}
	sddl := "D:P(A;" + inh + ";FA;;;" + me + ")(A;" + inh + ";FA;;;SY)(A;" + inh + ";" + perms + ";;;WD)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatal(err)
	}
}

func startWinMockCodexUnix(t *testing.T, sock string, scenario *atomic.Value) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Windows AF_UNIX unavailable: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				key := ""
				for {
					lnStr, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if lnStr == "\r\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(lnStr), "sec-websocket-key:") {
						key = strings.TrimSpace(strings.SplitN(lnStr, ":", 2)[1])
					}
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
					if json.Unmarshal(data, &req) != nil {
						continue
					}
					id, hasID := req["id"]
					if !hasID {
						continue
					}
					reply := func(res any) {
						b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": res})
						_ = writeServerWSFrame(conn, 1, b)
					}
					replyErr := func(msg string) {
						b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": msg}})
						_ = writeServerWSFrame(conn, 1, b)
					}
					sc, _ := scenario.Load().(string)
					switch req["method"] {
					case "initialize":
						reply(map[string]any{"ok": true})
					case "thread/loaded/list":
						reply(map[string]any{"data": []string{"thr_win001"}})
					case "thread/read":
						switch sc {
						case "blank":
							reply(map[string]any{"thread": map[string]any{"id": "thr_win001", "status": map[string]any{"type": "idle"}}})
						case "busy":
							reply(map[string]any{"thread": map[string]any{"id": "thr_win001", "status": map[string]any{"type": "active"}, "turns": []map[string]any{{"id": "t_live", "status": "inProgress"}}}})
						default:
							reply(map[string]any{"thread": map[string]any{"id": "thr_win001"}})
						}
					case "thread/resume":
						switch sc {
						case "blank":
							replyErr("no rollout found")
						case "steer", "busy":
							reply(map[string]any{"thread": map[string]any{"id": "thr_win001", "status": map[string]any{"type": "active"}, "turns": []map[string]any{{"id": "t_live", "status": "inProgress"}}}})
						default:
							reply(map[string]any{"thread": map[string]any{"id": "thr_win001", "turns": []any{}}})
						}
					case "turn/start":
						reply(map[string]any{"turn": map[string]any{"id": "t_new"}})
					case "turn/steer":
						if sc == "busy" {
							replyErr("cannot steer compact turn")
						} else {
							reply(map[string]any{"turn": map[string]any{"id": "t_live"}})
						}
					}
				}
			}(c)
		}
	}()
	return ln
}

func TestWinCodexAFUnixEndToEnd(t *testing.T) {
	base := winShortBase(t)
	priv := filepath.Join(base, "p")
	if err := pf.SecureDir(priv, base); err != nil {
		t.Fatalf("pf.SecureDir: %v", err)
	}
	sock := filepath.Join(priv, "c.sock")
	if len(sock) > pf.SockPathMax {
		t.Fatalf("test socket path too long (%d > %d): %s", len(sock), pf.SockPathMax, sock)
	}

	var scenario atomic.Value
	scenario.Store("idle")
	startWinMockCodexUnix(t, sock, &scenario)

	resolved, ok := SocketPath(sock)
	if !ok || resolved != sock {
		t.Fatalf("SocketPath(%q) = %q, %v; want %q, true", sock, resolved, ok, sock)
	}
	if r2, ok2 := CodexSocketPath(sock); !ok2 || r2 != sock {
		t.Fatalf("CodexSocketPath(%q) = %q, %v", sock, r2, ok2)
	}

	// Verify peerOK on a real Windows AF_UNIX connection.
	rawConn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial unix: %v", err)
	}
	if !peerOK(rawConn) {
		rawConn.Close()
		t.Fatal("peerOK refused our own process on Windows AF_UNIX")
	}
	rawConn.Close()

	// Verify DialCodex + Call.
	cl, err := DialCodex(sock, 3*time.Second)
	if err != nil {
		t.Fatalf("DialCodex: %v", err)
	}
	res, err := cl.Call("thread/loaded/list", nil)
	cl.Close()
	if err != nil {
		t.Fatalf("Call(thread/loaded/list): %v", err)
	}
	if data, _ := res["data"].([]any); len(data) != 1 || data[0] != "thr_win001" {
		t.Fatalf("unexpected thread list: %+v", res)
	}

	// Verify CodexCurrentThread and CodexInject modes.
	if tid := CodexCurrentThread(sock, 3*time.Second); tid != "thr_win001" {
		t.Fatalf("CodexCurrentThread = %q, want thr_win001", tid)
	}
	how, tid, err := CodexInject(sock, "thr_win001", "hello", 3*time.Second)
	if err != nil || how != "started" || tid != "t_new" {
		t.Fatalf("CodexInject idle: how=%q tid=%q err=%v", how, tid, err)
	}
	scenario.Store("steer")
	how, tid, err = CodexInject(sock, "thr_win001", "hello", 3*time.Second)
	if err != nil || how != "steered" || tid != "t_live" {
		t.Fatalf("CodexInject steer: how=%q tid=%q err=%v", how, tid, err)
	}
	scenario.Store("blank")
	how, tid, err = CodexInject(sock, "thr_win001", "hello", 3*time.Second)
	if err != nil || how != "first" || tid != "t_new" {
		t.Fatalf("CodexInject blank: how=%q tid=%q err=%v", how, tid, err)
	}
	scenario.Store("busy")
	_, _, err = CodexInject(sock, "thr_win001", "hello", 3*time.Second)
	var be *BusyErr
	if !errors.As(err, &be) {
		t.Fatalf("CodexInject busy: got %v, want BusyErr", err)
	}

	// Verify DialCodex refuses with errCodexPeer and writes zero bytes when peer check fails.
	sockPeer := filepath.Join(priv, "peer.sock")
	peerLn, err := net.Listen("unix", sockPeer)
	if err != nil {
		t.Fatal(err)
	}
	defer peerLn.Close()
	gotBytes := make(chan []byte, 1)
	go func() {
		c, err := peerLn.Accept()
		if err != nil {
			gotBytes <- nil
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		gotBytes <- buf[:n]
	}()
	oldPeer := peerUidOf
	peerUidOf = func(*net.UnixConn) (int, error) { return 0, errors.New("no cred") }
	t.Cleanup(func() { peerUidOf = oldPeer })
	if _, err := DialCodex(sockPeer, 2*time.Second); !errors.Is(err, errCodexPeer) {
		t.Fatalf("DialCodex with peer check error: got %v, want errCodexPeer", err)
	}
	if b := <-gotBytes; len(b) != 0 {
		t.Fatalf("bytes written despite peerOK refusal: %q", b)
	}
}

func TestWinSocketPathNegative(t *testing.T) {
	base := winShortBase(t)
	priv := filepath.Join(base, "p")
	if err := pf.SecureDir(priv, base); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(priv, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Windows AF_UNIX unavailable: %v", err)
	}
	defer ln.Close()

	// Sanity: valid socket passes.
	if _, ok := SocketPath(sock); !ok {
		t.Fatalf("sanity: valid socket %q refused", sock)
	}

	// 1. >107B path must be refused.
	padLen := pf.SockPathMax + 1 - len(priv) - 1
	if padLen < 1 {
		padLen = 1
	}
	longPath := filepath.Join(priv, strings.Repeat("a", padLen))
	if len(longPath) <= pf.SockPathMax {
		t.Fatalf("expected longPath > %d bytes, got %d", pf.SockPathMax, len(longPath))
	}
	if _, ok := SocketPath(longPath); ok {
		t.Errorf("SocketPath accepted >%dB path (%d bytes)", pf.SockPathMax, len(longPath))
	}

	// 2. Regular file must be refused.
	regFile := filepath.Join(priv, "reg.sock")
	f, err := pf.CreatePrivate(regFile)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, ok := SocketPath(regFile); ok {
		t.Error("SocketPath accepted a regular file")
	}

	// 3. Directory, empty, drive root, UNC, NUL byte must be refused.
	for _, bad := range []string{
		priv,
		"",
		filepath.Join(priv, "missing.sock"),
		`C:\codex.sock`,
		`\\localhost\c$\codex.sock`,
		sock + "\x00",
	} {
		if _, ok := SocketPath(bad); ok {
			t.Errorf("SocketPath accepted %q", bad)
		}
	}

	// 4. Junction parent (reparse point, works unprivileged on Windows) must be refused.
	junc := filepath.Join(base, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junc, priv).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })
	juncSock := filepath.Join(junc, "c.sock")
	if _, ok := SocketPath(juncSock); ok {
		t.Errorf("SocketPath accepted socket under directory junction %q", juncSock)
	}

	// 5. Symlink parent & symlink endpoint (if OS permits unprivileged symlinks, e.g. Developer Mode).
	symDir := filepath.Join(base, "sd")
	if err := os.Symlink(priv, symDir); err == nil {
		t.Cleanup(func() { _ = os.Remove(symDir) })
		if _, ok := SocketPath(filepath.Join(symDir, "c.sock")); ok {
			t.Error("SocketPath accepted socket under symlink parent dir")
		}
	}
	symSock := filepath.Join(priv, "sym.sock")
	if err := os.Symlink(sock, symSock); err == nil {
		t.Cleanup(func() { _ = os.Remove(symSock) })
		if _, ok := SocketPath(symSock); ok {
			t.Error("SocketPath accepted symlink to socket")
		}
	}

	// 6. Non-private immediate parent directory (Everyone read) must be refused.
	openDir := filepath.Join(base, "o")
	if err := os.Mkdir(openDir, 0o700); err != nil {
		t.Fatal(err)
	}
	winSetEveryoneACL(t, openDir, true, "FR")
	openSock := filepath.Join(openDir, "c.sock")
	if oln, err := net.Listen("unix", openSock); err == nil {
		defer oln.Close()
		if _, ok := SocketPath(openSock); ok {
			t.Error("SocketPath accepted socket in Everyone-readable parent directory")
		}
	}

	// 7. World-writable ancestor directory above a private child directory must be refused.
	wideAnc := filepath.Join(base, "w")
	if err := os.Mkdir(wideAnc, 0o700); err != nil {
		t.Fatal(err)
	}
	winSetEveryoneACL(t, wideAnc, true, "FA")
	childPriv := filepath.Join(wideAnc, "p")
	if err := pf.SecureDir(childPriv, wideAnc); err != nil {
		t.Fatal(err)
	}
	childSock := filepath.Join(childPriv, "c.sock")
	if cln, err := net.Listen("unix", childSock); err == nil {
		defer cln.Close()
		if _, ok := SocketPath(childSock); ok {
			t.Error("SocketPath accepted socket beneath world-writable ancestor directory")
		}
	}

	// 8. Identity failure (pfUid error) must fail closed.
	oldUid := pfUid
	pfUid = func() (int, error) { return 0, errors.New("no sid") }
	t.Cleanup(func() { pfUid = oldUid })
	if _, ok := SocketPath(sock); ok {
		t.Error("SocketPath succeeded when pfUid failed")
	}
}

func TestWinDialCodexWSTokenDACLAndReparse(t *testing.T) {
	base := winShortBase(t)
	priv := filepath.Join(base, "p")
	if err := pf.SecureDir(priv, base); err != nil {
		t.Fatal(err)
	}
	const secret = "win_cap_tok_778899aabbcc"
	wsURL, _ := startMockCodexWSServer(t, "tcp4", "127.0.0.1:0", secret)

	// Token file readable by Everyone must be refused.
	wideTok := filepath.Join(priv, "wide.tok")
	if err := os.WriteFile(wideTok, []byte(secret+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	winSetEveryoneACL(t, wideTok, false, "FR")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := DialCodexWS(ctx, wsURL, wideTok); !errors.Is(err, errCodexWSToken) {
		t.Fatalf("Everyone-readable token file: got %v, want errCodexWSToken", err)
	}

	// Directory junction passed as token file must be refused.
	junc := filepath.Join(base, "jtok")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junc, priv).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })
	if _, err := DialCodexWS(ctx, wsURL, junc); !errors.Is(err, errCodexWSToken) {
		t.Fatalf("junction as token file: got %v, want errCodexWSToken", err)
	}

	// Private token file created with pf.CreatePrivate succeeds.
	goodTok := filepath.Join(priv, "good.tok")
	f, err := pf.CreatePrivate(goodTok)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(secret + "\r\n")
	f.Close()

	cl, err := DialCodexWS(ctx, wsURL, goodTok)
	if err != nil {
		t.Fatalf("DialCodexWS with private Windows token file: %v", err)
	}
	cl.Close()
}

func TestWinParseTCPListenersTable(t *testing.T) {
	makeV4Row := func(state uint32, ip [4]byte, port uint16, pid uint32) []byte {
		row := make([]byte, mibTCP4RowSize)
		binary.LittleEndian.PutUint32(row[0:4], state)
		copy(row[4:8], ip[:])
		row[8] = byte(port >> 8)
		row[9] = byte(port & 0xff)
		binary.LittleEndian.PutUint32(row[20:24], pid)
		return row
	}
	makeTable := func(rows ...[]byte) []byte {
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, uint32(len(rows)))
		for _, r := range rows {
			out = append(out, r...)
		}
		return out
	}

	// Single loopback listener returns its PID.
	t1 := makeTable(makeV4Row(mibTCPStateListen, [4]byte{127, 0, 0, 1}, 8080, 4242))
	pids, ok := parseWinTCP4Listeners(t1, 8080)
	if !ok || len(pids) != 1 || pids[0] != 4242 {
		t.Fatalf("single v4 listener: pids=%v ok=%v, want [4242] true", pids, ok)
	}

	// Multiple distinct PIDs listening on the same port (e.g. exact + wildcard) return >1 PID (caller fails closed).
	tMulti := makeTable(
		makeV4Row(mibTCPStateListen, [4]byte{127, 0, 0, 1}, 8080, 4242),
		makeV4Row(mibTCPStateListen, [4]byte{0, 0, 0, 0}, 8080, 9999),
	)
	pids, ok = parseWinTCP4Listeners(tMulti, 8080)
	if !ok || len(pids) != 2 {
		t.Fatalf("multi-PID v4 listener: pids=%v ok=%v, want 2 pids", pids, ok)
	}

	// PID 0 fails closed.
	tZero := makeTable(makeV4Row(mibTCPStateListen, [4]byte{127, 0, 0, 1}, 8080, 0))
	if _, ok := parseWinTCP4Listeners(tZero, 8080); ok {
		t.Fatal("PID 0 listener must fail closed")
	}

	// Truncated buffer fails closed.
	if _, ok := parseWinTCP4Listeners(t1[:len(t1)-1], 8080); ok {
		t.Fatal("truncated v4 table must fail closed")
	}

	// IPv6 table: exact ::1 and dual-stack :: / ::ffff:127.0.0.1.
	makeV6Row := func(state uint32, ip net.IP, port uint16, pid uint32) []byte {
		row := make([]byte, mibTCP6RowSize)
		copy(row[0:16], ip.To16())
		row[20] = byte(port >> 8)
		row[21] = byte(port & 0xff)
		binary.LittleEndian.PutUint32(row[48:52], state)
		binary.LittleEndian.PutUint32(row[52:56], pid)
		return row
	}
	t6 := makeTable(makeV6Row(mibTCPStateListen, net.IPv6loopback, 9001, 5151))
	pids6, ok := parseWinTCP6Listeners(t6, 9001, false)
	if !ok || len(pids6) != 1 || pids6[0] != 5151 {
		t.Fatalf("single v6 listener: pids=%v ok=%v, want [5151] true", pids6, ok)
	}
	t6Dual := makeTable(makeV6Row(mibTCPStateListen, net.IPv6unspecified, 8080, 6161))
	pids6, ok = parseWinTCP6Listeners(t6Dual, 8080, true)
	if !ok || len(pids6) != 1 || pids6[0] != 6161 {
		t.Fatalf("dual-stack v6 listener: pids=%v ok=%v, want [6161] true", pids6, ok)
	}
	if _, ok := parseWinTCP6Listeners(t6[:len(t6)-1], 9001, false); ok {
		t.Fatal("truncated v6 table must fail closed")
	}
}
