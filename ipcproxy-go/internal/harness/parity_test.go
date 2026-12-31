//go:build !windows

package harness

// #3037 round 6b: the Codex, ACP and Grok adapters against cli/ipc_proxy.py's rules (codex_current_thread,
// codex_socket_path / _cx_safe_dirs, codex_peer_ok, CodexRpcError.kind, acp_read_key, Proxy._grok_record /
// _grok_live, grok_had_turn, the limits and the "cancelled" stop reason).

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func privDir(t *testing.T) string {
	t.Helper()
	var base string
	if runtime.GOOS == "darwin" {
		raw, err := os.MkdirTemp("/tmp", "h-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(raw) })
		base, err = filepath.EvalSymlinks(raw)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		base = t.TempDir()
	}
	d := filepath.Join(base, "d")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func listenPriv(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func withUid(t *testing.T, f func() (int, error)) {
	old := pfUid
	pfUid = f
	t.Cleanup(func() { pfUid = old })
}

// codex_socket_path / _cx_safe_dirs: a private socket of ours in a private folder; a link followed only from a
// folder no one else can swap; group/other bits, a writable non-sticky folder on the path, too many links, a
// user that can't be told: refused.
func TestSocketPathRules(t *testing.T) {
	d := privDir(t)
	sock := filepath.Join(d, "s.sock")
	listenPriv(t, sock)
	if r, ok := SocketPath(sock); !ok || r != sock {
		t.Fatalf("private socket refused: %q %v", r, ok)
	}
	_ = os.Chmod(sock, 0o660)
	if _, ok := SocketPath(sock); ok {
		t.Error("a 0660 socket taken")
	}
	_ = os.Chmod(sock, 0o600)
	link := filepath.Join(d, "l")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	if r, ok := SocketPath(link); !ok || r != sock {
		t.Errorf("a link from a private folder not followed: %q %v", r, ok)
	}
	prev := sock
	for i := 0; i < CodexLinkHops+1; i++ { // a chain of 9 links: one too many
		l := filepath.Join(d, "c"+strconv.Itoa(i))
		if err := os.Symlink(prev, l); err != nil {
			t.Fatal(err)
		}
		prev = l
	}
	if _, ok := SocketPath(prev); ok {
		t.Error("a chain of more than CodexLinkHops links taken")
	}
	if _, ok := SocketPath(filepath.Join(d, "c7")); !ok {
		t.Error("a chain of 8 links refused")
	}
	// the socket's own folder group-writable; then a folder above it others may write, without the sticky bit
	_ = os.Chmod(d, 0o720)
	if _, ok := SocketPath(sock); ok {
		t.Error("a socket in a group-writable folder taken")
	}
	_ = os.Chmod(d, 0o700)
	up := filepath.Dir(d)
	_ = os.Chmod(up, 0o777)
	if _, ok := SocketPath(sock); ok {
		t.Error("a folder others may write (no sticky bit) on the path was taken")
	}
	_ = os.Chmod(up, 0o777|os.ModeSticky)
	if _, ok := SocketPath(sock); !ok {
		t.Error("a sticky world-writable folder on the path refused (it is /tmp's case)")
	}
	_ = os.Chmod(up, 0o700)
	// acp_endpoint_ok is codex_socket_path: the same rules (a socket's mode, its folder chain)
	if !AcpEndpointOK(sock) {
		t.Error("AcpEndpointOK refused a private socket")
	}
	_ = os.Chmod(sock, 0o660)
	if AcpEndpointOK(sock) {
		t.Error("AcpEndpointOK took a 0660 socket")
	}
	_ = os.Chmod(sock, 0o600)
	_ = os.Chmod(d, 0o720)
	if AcpEndpointOK(sock) {
		t.Error("AcpEndpointOK took a socket in a group-writable folder")
	}
	_ = os.Chmod(d, 0o700)
	withUid(t, func() (int, error) { return os.Getuid(), errors.New("no uid") })
	if _, ok := SocketPath(sock); ok {
		t.Error("taken although the user can't be told")
	}
}

// codex_peer_ok: our own process passes; a socket answered by another user's process is refused by DialCodex
// (not a byte sent, not even a close frame) and by the ACP call (nothing sent).
func TestCodexAndAcpPeerCheck(t *testing.T) {
	d := privDir(t)
	sock := filepath.Join(d, "c.sock")
	ln := listenPriv(t, sock)
	got := make(chan []byte, 4)
	serve := func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- b[:n]
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go serve()
	if !peerOK(c) {
		t.Fatal("our own process refused as a peer")
	}
	c.Close()
	<-got
	old := peerUidOf
	t.Cleanup(func() { peerUidOf = old })
	peerUidOf = func(*net.UnixConn) (int, error) { return os.Getuid() + 1, nil }
	go serve()
	if _, err := DialCodex(sock, 2*time.Second); !errors.Is(err, errCodexPeer) {
		t.Fatalf("DialCodex to another user's process: %v", err)
	}
	if b := <-got; len(b) != 0 {
		t.Errorf("bytes went to another user's process: %q", b)
	}
	go serve()
	sent := false
	if _, err := AcpCall(sock, "a4sx/status", nil, 2*time.Second, "", &sent); err == nil || sent {
		t.Fatalf("AcpCall to another user's process: err=%v sent=%v", err, sent)
	}
	if b := <-got; len(b) != 0 {
		t.Errorf("bytes went to another user's process: %q", b)
	}
	peerUidOf = func(*net.UnixConn) (int, error) { return 0, errors.New("no cred") }
	c2, _ := net.Dial("unix", sock)
	go serve()
	if peerOK(c2) {
		t.Error("a peer whose credentials can't be read taken")
	}
	c2.Close()
	<-got
}

// CodexRpcError.kind: "no_rollout" when the message says so (any case, within its first 300 characters), else
// "refused".
func TestCodexKind(t *testing.T) {
	for msg, want := range map[any]string{
		"no rollout found for thread": "no_rollout", "No Rollout": "no_rollout", "thread not loaded": "refused",
		"not found": "refused", nil: "refused", 7.0: "refused",
		strings.Repeat("x", 300) + "no rollout": "refused",
	} {
		if got := CodexKind(msg); got != want {
			t.Errorf("CodexKind(%v) = %q, want %q", msg, got, want)
		}
	}
	if CodexRecvMax != 8<<20 || CodexThreadsMax != 32 {
		t.Fatalf("limits: %d %d", CodexRecvMax, CodexThreadsMax)
	}
}

// fakeCodex serves the WebSocket upgrade and answers each call with answer(method, params).
func fakeCodex(t *testing.T, answer func(method string, params map[string]any) (any, string)) string {
	t.Helper()
	d := privDir(t)
	sock := filepath.Join(d, "app.sock")
	ln := listenPriv(t, sock)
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
					l, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if l == "\r\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(l), "sec-websocket-key:") {
						key = strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
					}
				}
				sum := sha1.Sum([]byte(key + wsGUID))
				_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
					base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"))
				for {
					op, data, err := readServerWSFrame(br)
					if err != nil || op == 8 {
						return
					}
					var req map[string]any
					if json.Unmarshal(data, &req) != nil || req["id"] == nil {
						continue
					}
					params, _ := req["params"].(map[string]any)
					res, emsg := answer(req["method"].(string), params)
					var b []byte
					if emsg != "" {
						b, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "error": map[string]any{"code": -1, "message": emsg}})
					} else {
						b, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": res})
					}
					_ = writeServerWSFrameBig(conn, 1, b)
				}
			}(c)
		}
	}()
	return sock
}

func writeServerWSFrameBig(c net.Conn, op byte, p []byte) error {
	hdr := []byte{0x80 | op}
	switch {
	case len(p) < 126:
		hdr = append(hdr, byte(len(p)))
	case len(p) < 65536:
		hdr = append(hdr, 126, byte(len(p)>>8), byte(len(p)))
	default:
		hdr = append(hdr, 127, 0, 0, 0, 0, byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p)))
	}
	_, err := c.Write(append(hdr, p...))
	return err
}

// codex_current_thread: exactly one top-level, non-ephemeral, well-formed loaded thread; anything else is none.
func TestCodexCurrentThreadIsTheOnlyOne(t *testing.T) {
	cases := []struct {
		name    string
		ids     []any
		threads map[string]map[string]any
		want    string
	}{
		{"one", []any{"thr_aaaaaaaa"}, nil, "thr_aaaaaaaa"},
		{"two top-level", []any{"thr_aaaaaaaa", "thr_bbbbbbbb"}, nil, ""},
		{"a subagent and an ephemeral one beside it", []any{"thr_aaaaaaaa", "thr_bbbbbbbb", "thr_cccccccc"},
			map[string]map[string]any{"thr_bbbbbbbb": {"parentThreadId": "thr_aaaaaaaa"}, "thr_cccccccc": {"ephemeral": true}},
			"thr_aaaaaaaa"},
		{"malformed ids skipped", []any{"short", 7, "thr_aaaaaaaa", "bad id with spaces"}, nil, "thr_aaaaaaaa"},
		{"ephemeral false stays", []any{"thr_aaaaaaaa"}, map[string]map[string]any{"thr_aaaaaaaa": {"ephemeral": false, "parentThreadId": ""}}, "thr_aaaaaaaa"},
		{"none", []any{}, nil, ""},
	}
	// 33 loaded, one top-level and 32 subagents: over the cap, so none (without the cap it would be the one)
	many := []any{"thr_top00000"}
	subs := map[string]map[string]any{}
	for i := 0; i < CodexThreadsMax; i++ {
		id := "thr_sub" + strconv.Itoa(10000+i)
		many = append(many, id)
		subs[id] = map[string]any{"parentThreadId": "thr_top00000"}
	}
	cases = append(cases, struct {
		name    string
		ids     []any
		threads map[string]map[string]any
		want    string
	}{"more than CodexThreadsMax", many, subs, ""})
	for _, c := range cases {
		sock := fakeCodex(t, func(m string, p map[string]any) (any, string) {
			switch m {
			case "thread/loaded/list":
				return map[string]any{"data": c.ids}, ""
			case "thread/read":
				th := map[string]any{"id": p["threadId"]}
				for k, v := range c.threads[p["threadId"].(string)] {
					th[k] = v
				}
				return map[string]any{"thread": th}, ""
			}
			return map[string]any{}, ""
		})
		if got := CodexCurrentThread(sock, 3*time.Second); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// one thread/read fails, the other answers: any failure is no thread at all (never the other one)
	sock := fakeCodex(t, func(m string, p map[string]any) (any, string) {
		if m == "thread/read" {
			if p["threadId"] == "thr_bbbbbbbb" {
				return nil, "boom"
			}
			return map[string]any{"thread": map[string]any{"id": p["threadId"]}}, ""
		}
		return map[string]any{"data": []any{"thr_aaaaaaaa", "thr_bbbbbbbb"}}, ""
	})
	if got := CodexCurrentThread(sock, 3*time.Second); got != "" {
		t.Errorf("a thread/read failure gave %q", got)
	}
}

// An app-server answer up to CODEX_RECV_MAX (8 MiB) is taken; the error kinds are Python's.
func TestCodexBigAnswerAndKinds(t *testing.T) {
	big := strings.Repeat("h", 3<<20)
	sock := fakeCodex(t, func(m string, p map[string]any) (any, string) {
		switch m {
		case "thread/resume":
			return map[string]any{"thread": map[string]any{"status": map[string]any{"type": "idle"}, "history": big}}, ""
		case "turn/start":
			return nil, "thread not loaded"
		}
		return map[string]any{}, ""
	})
	_, _, err := CodexInject(sock, "thr_aaaaaaaa", "x", 5*time.Second)
	var re *RefusedErr
	if !errors.As(err, &re) || re.Kind != "refused" {
		t.Fatalf("a 3 MiB answer, then an error answer: %v", err)
	}
}

// acp_read_key: a 64-hex key from a private regular file of ours, checked and read on one handle; a link, a
// shared mode, a FIFO, a malformed key, a user that can't be told: none.
func TestAcpReadKeyRules(t *testing.T) {
	d := privDir(t)
	key := strings.Repeat("ab", 32)
	p := filepath.Join(d, "k")
	if err := os.WriteFile(p, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := AcpReadKey(p); got != key {
		t.Fatalf("good key: %q", got)
	}
	l := filepath.Join(d, "l")
	_ = os.Symlink(p, l)
	if AcpReadKey(l) != "" {
		t.Error("read through a link")
	}
	_ = os.Chmod(p, 0o640)
	if AcpReadKey(p) != "" {
		t.Error("a 0640 key file read")
	}
	_ = os.Chmod(p, 0o600)
	for _, bad := range []string{"secret-runner-key", strings.Repeat("AB", 32), strings.Repeat("ab", 31)} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if AcpReadKey(p) != "" {
			t.Errorf("malformed key %q taken", bad)
		}
	}
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if AcpReadKey(fifo) != "" {
		t.Error("a FIFO read")
	}
	w, err := os.OpenFile(fifo, os.O_RDWR, 0) // a FIFO with a writer holding a well-formed key: still not a key file
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	_, _ = w.WriteString(key + "\n")
	if AcpReadKey(fifo) != "" {
		t.Error("a key read from a FIFO")
	}
	_ = os.WriteFile(p, []byte(key), 0o600)
	withUid(t, func() (int, error) { return os.Getuid(), errors.New("no uid") })
	if AcpReadKey(p) != "" {
		t.Error("read although the user can't be told")
	}
}

// Proxy._grok_record: the owner on the OPENED file, pid_start equal to the process's, cwd without control
// characters; GROK_SESSIONS_MAX 64 KiB.
func TestReadGrokSessionRules(t *testing.T) {
	home := privDir(t)
	sid := "11111111-2222-3333-4444-555555555555"
	write := func(v any) {
		b, _ := json.Marshal(v)
		_ = os.Remove(filepath.Join(home, "active_sessions.json"))
		if err := os.WriteFile(filepath.Join(home, "active_sessions.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	me, start := os.Getpid(), ownStart(t)
	write([]any{map[string]any{"session_id": sid, "pid": me, "pid_start": start, "cwd": home}})
	if e, ok := ReadGrokSession(home, me); !ok || e.Cwd != home {
		t.Fatalf("good entry: %+v %v", e, ok)
	}
	write([]any{map[string]any{"session_id": sid, "pid": " " + strconv.Itoa(me) + " ", "pid_start": start}})
	if _, ok := ReadGrokSession(home, me); !ok {
		t.Error("a pid given as a string refused (Python's int() takes it)")
	}
	write([]any{map[string]any{"session_id": sid, "pid": me, "pid_start": start + 1}})
	if _, ok := ReadGrokSession(home, me); ok {
		t.Error("a pid_start of another process taken (a reused pid)")
	}
	write([]any{map[string]any{"session_id": sid, "pid": me}})
	if _, ok := ReadGrokSession(home, me); ok {
		t.Error("an entry without pid_start taken on Linux")
	}
	write([]any{map[string]any{"session_id": sid, "pid": true, "pid_start": start}})
	if _, ok := ReadGrokSession(home, 0); ok {
		t.Error("a bool pid taken")
	}
	for _, cwd := range []string{home + "\x1b[2J", "rel/dir", "/" + strings.Repeat("a", 4096), home + "\x7f"} {
		write([]any{map[string]any{"session_id": sid, "pid": me, "pid_start": start, "cwd": cwd}})
		if e, ok := ReadGrokSession(home, me); !ok || e.Cwd != "" {
			t.Errorf("cwd %q: %+v %v", cwd, e, ok)
		}
	}
	write([]any{map[string]any{"session_id": sid, "pid": me, "pid_start": start}})
	withUid(t, func() (int, error) { return os.Getuid() + 1, nil })
	if _, ok := ReadGrokSession(home, me); ok {
		t.Error("a sessions file of another uid taken")
	}
	withUid(t, func() (int, error) { return os.Getuid(), errors.New("no uid") })
	if _, ok := ReadGrokSession(home, me); ok {
		t.Error("taken although the user can't be told")
	}
	withUid(t, func() (int, error) { return os.Getuid(), nil })
	real := filepath.Join(home, "real.json")
	_ = os.Rename(filepath.Join(home, "active_sessions.json"), real)
	_ = os.Symlink(real, filepath.Join(home, "active_sessions.json"))
	if _, ok := ReadGrokSession(home, me); ok {
		t.Error("read through a link")
	}
	if GrokSessionsMax != 64<<10 {
		t.Errorf("GrokSessionsMax %d", GrokSessionsMax)
	}
}

// grok_had_turn: a non-empty chat_history.jsonl of the session; a dot folder is not looked in (glob's `*`).
func TestGrokHadTurn(t *testing.T) {
	home := privDir(t)
	sid := "11111111-2222-3333-4444-555555555555"
	mk := func(sub string, body string) {
		d := filepath.Join(home, "sessions", sub, sid)
		_ = os.MkdirAll(d, 0o700)
		_ = os.WriteFile(filepath.Join(d, "chat_history.jsonl"), []byte(body), 0o600)
	}
	if GrokHadTurn(home, sid) {
		t.Fatal("no sessions folder: a turn")
	}
	mk("p1", "")
	if GrokHadTurn(home, sid) {
		t.Error("an empty history counted")
	}
	mk(".hidden", "x\n")
	if GrokHadTurn(home, sid) {
		t.Error("a dot folder looked in")
	}
	mk("p2", "x\n")
	if !GrokHadTurn(home, sid) {
		t.Error("a non-empty history missed")
	}
}

// The Grok limits are Python's; a "cancelled" stop is reported as answered_cancelled; an echo counts only when
// its first GROK_ECHO_N characters equal ours.
func TestGrokLimitsAndCancelled(t *testing.T) {
	if GrokEchoN != 1000 || GrokRPCS != 15*time.Second || GrokTurnMax != 1800*time.Second || GrokLineMax != 8<<20 {
		t.Fatalf("limits: %d %v %v %d", GrokEchoN, GrokRPCS, GrokTurnMax, GrokLineMax)
	}
	home := privDir(t)
	killStrays(t, home)
	listenPriv(t, filepath.Join(home, GrokLeaderSock))
	sid := "11111111-2222-3333-4444-555555555555"
	bin := filepath.Join(home, "g.sh")
	script := `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}' ;;
    *'"method":"session/load"'*) echo '{"jsonrpc":"2.0","id":2,"result":{}}' ;;
    *'"method":"session/prompt"'*)
      echo '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"` + sid + `","update":{"sessionUpdate":"user_message_chunk","content":{"text":"` + "ECHO" + `"}}}}'
      echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"` + "REASON" + `"}}' ;;
  esac
done
`
	run := func(echo, reason, text string) (string, error) {
		s := strings.Replace(strings.Replace(script, "ECHO", echo, 1), "REASON", reason, 1)
		if err := os.WriteFile(bin, []byte(s), 0o700); err != nil {
			t.Fatal(err)
		}
		return GrokInject(bin, home, sid, home, text, "", 3*time.Second)
	}
	_, err := run("zz-other", "cancelled", "hello")
	var ue *UncertainErr
	if !errors.As(err, &ue) || ue.Kind != "answered_cancelled" {
		t.Fatalf("cancelled: %v", err)
	}
	_, err = run("zz-other", "weird", "hello")
	if !errors.As(err, &ue) || ue.Kind != "answered_other" {
		t.Fatalf("an unknown stop reason: %v", err)
	}
	// our text is "hello": an echo "hello world" is NOT ours (Python: its first 1000 characters must equal ours)
	how, err := run("hello world", "end_turn", "hello")
	if err != nil || how != "answered:end_turn" {
		t.Fatalf("a longer echo counted as ours: how=%q err=%v", how, err)
	}
	how, err = run("hello", "end_turn", "hello")
	if err != nil || how != "echoed" {
		t.Fatalf("our own echo: how=%q err=%v", how, err)
	}
}

// grok_bridge_env: a name given twice keeps its FIRST value (os.environ).
func TestGrokBridgeEnvFirstValueWins(t *testing.T) {
	got := GrokBridgeEnv("/gh", "", []string{"LANG=C", "PATH=/a", "LANG=de", "PATH=/b"})
	want := "LANG=C\nPATH=/a\nGROK_HOME=/gh"
	if !strings.HasPrefix(strings.Join(got, "\n"), want) || strings.Contains(strings.Join(got, "\n"), "LANG=de") {
		t.Fatalf("got %q", got)
	}
}

// #3037 N1: a socket, or a link on the way to it, owned by another user is refused (codex_socket_path's _cx_ours on
// the final socket and on each link hop), with the folder chain still ours, so only that owner check can refuse.
// Root only: os.Lchown to another uid needs it (withUid can't model it: the folder chain would fail first).
func TestSocketPathOtherOwnerRootOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (os.Lchown to another user)")
	}
	const nobody = 65534
	d := privDir(t)
	sock := filepath.Join(d, "s.sock")
	listenPriv(t, sock)
	link := filepath.Join(d, "l")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	if r, ok := SocketPath(link); !ok || r != sock {
		t.Fatalf("our own link to our own socket refused: %q %v", r, ok)
	}
	if err := os.Lchown(link, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	if r, ok := SocketPath(link); ok {
		t.Errorf("a link hop owned by uid %d was followed: %q", nobody, r)
	}
	if !AcpEndpointOK(sock) {
		t.Fatal("our socket refused before its owner changed")
	}
	if err := os.Lchown(sock, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	if r, ok := SocketPath(sock); ok {
		t.Errorf("a socket owned by uid %d was taken: %q", nobody, r)
	}
	if AcpEndpointOK(sock) {
		t.Errorf("AcpEndpointOK took a socket owned by uid %d", nobody)
	}
}

// #3037 N4: a relative link target with `..` after a link (b/../next) is resolved as the kernel does, through b's
// target (os.path.realpath(os.path.dirname(cur))), not as text: the next hop's folder, and so the socket reached,
// is the one the kernel would use, never a decoy beside the text-cleaned path.
func TestSocketPathDotDotThroughLink(t *testing.T) {
	d := privDir(t)
	real := filepath.Join(d, "real")
	sub := filepath.Join(real, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(real, "s.sock")
	listenPriv(t, sock)
	listenPriv(t, filepath.Join(d, "s.sock")) // the decoy where text cleaning of d/b/../l2 + s.sock would land
	if err := os.Symlink("real/sub", filepath.Join(d, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("s.sock", filepath.Join(real, "l2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b/../l2", filepath.Join(d, "l")); err != nil {
		t.Fatal(err)
	}
	// the kernel's own answer: d/l -> d/b/../l2 = real/sub/.. /l2 = real/l2 -> real/s.sock
	want, err := filepath.EvalSymlinks(filepath.Join(d, "l"))
	if err != nil || want != sock {
		t.Fatalf("kernel resolution: %q %v (want %q)", want, err, sock)
	}
	if r, ok := SocketPath(filepath.Join(d, "l")); !ok || r != sock {
		t.Errorf("SocketPath(d/l) = %q %v, want %q (the kernel's resolution)", r, ok, sock)
	}
	for in, want := range map[string]string{"/a/b/../s": "/a/b/..", "/a//b//": "/a//b", "/s": "/", "//s": "//",
		"s": "", "/a/": "/a"} {
		if got := pyDirname(in); got != want {
			t.Errorf("pyDirname(%q) = %q, want %q (posixpath.dirname)", in, got, want)
		}
	}
}

// #3037 N5: where Python's parsing is lenient and that is safe, Go reads the same: the key file's str.strip()
// (\x1c-\x1f too), a 36-digit JSON integer as a session id (str(int)), NaN / Infinity in active_sessions.json
// (json.loads takes them; such a value is never a pid, a pid_start or a session id), a JSON true answering
// request 1 (True == 1).
func TestPythonLeniencyAligned(t *testing.T) {
	d := privDir(t)
	key := strings.Repeat("ab", 32)
	p := filepath.Join(d, "k")
	if err := os.WriteFile(p, []byte("\x1c\x1f "+key+"\x1e\x1d\v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := AcpReadKey(p); got != key {
		t.Errorf("a key around \\x1c-\\x1f (str.strip()) refused: %q", got)
	}
	_ = os.WriteFile(p, []byte(key+"\u00a0"), 0o600) // decoded "replace": U+FFFD U+FFFD, never whitespace
	if AcpReadKey(p) != "" {
		t.Error("a key with non-ASCII bytes after it taken")
	}

	home := privDir(t)
	me, start := os.Getpid(), ownStart(t)
	put := func(s string) {
		_ = os.Remove(filepath.Join(home, "active_sessions.json"))
		if err := os.WriteFile(filepath.Join(home, "active_sessions.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digits := strings.Repeat("1234", 9) // 36 digits: str(int) matches [0-9a-fA-F-]{36}
	put(fmt.Sprintf(`[{"session_id": %s, "pid": %d, "pid_start": %d}]`, digits, me, start))
	if e, ok := ReadGrokSession(home, me); !ok || e.SessionID != digits {
		t.Errorf("a 36-digit integer session id refused (Python's str() takes it): %+v %v", e, ok)
	}
	put(fmt.Sprintf(`[{"session_id": -%s, "pid": %d, "pid_start": %d}]`, digits[:35], me, start))
	if e, ok := ReadGrokSession(home, me); !ok || e.SessionID != "-"+digits[:35] {
		t.Errorf("a negative 35-digit integer session id refused: %+v %v", e, ok)
	}
	for _, f := range []string{"1" + strings.Repeat("0", 35) + ".0", "1e35", "1E+35"} { // floats: str() has . or e
		put(fmt.Sprintf(`[{"session_id": %s, "pid": %d, "pid_start": %d}]`, f, me, start))
		if _, ok := ReadGrokSession(home, me); ok {
			t.Errorf("a float session id %s taken", f)
		}
	}
	sid := "11111111-2222-3333-4444-555555555555"
	put(fmt.Sprintf(`[{"session_id": "%s", "pid": NaN, "pid_start": 1}, {"opened_at": Infinity, "x": -Infinity,
		"session_id": "%s", "pid": %d, "pid_start": %d, "note": "NaN in a string \" NaN"}]`, sid, sid, me, start))
	if e, ok := ReadGrokSession(home, me); !ok || e.SessionID != sid {
		t.Errorf("a sessions file with NaN / Infinity refused (json.loads takes it): %+v %v", e, ok)
	}
	for _, bad := range []string{
		fmt.Sprintf(`[{"session_id": "%s", "pid": %d, "pid_start": NaN}]`, sid, me), // int(nan) raises: skipped
		fmt.Sprintf(`[{"session_id": NaN, "pid": %d, "pid_start": %d}]`, me, start), // str(nan) is "nan"
		fmt.Sprintf(`[{"session_id": "%s", "pid": Infinity, "pid_start": %d}]`, sid, start),
		fmt.Sprintf(`[{NaN: 1, "session_id": "%s", "pid": %d, "pid_start": %d}]`, sid, me, start), // not JSON
		fmt.Sprintf(`[{"session_id": "%s", "pid": %d, "pid_start": %d}] NaNx`, sid, me, start),
	} {
		put(bad)
		if _, ok := ReadGrokSession(home, me); ok {
			t.Errorf("taken: %s", bad)
		}
	}
	if !sameID(true, 1) || sameID(true, 2) || !sameID(false, 0) || !sameID(1.0, 1) || sameID("1", 1) || sameID(nil, 1) {
		t.Error("sameID is not Python's ==")
	}
}
