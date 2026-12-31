package harness

// The Codex app-server adapter, ported from cli/ipc_proxy.py: CodexAppClient, codex_current_thread, _cx_live_turn
// and codex_inject.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	CodexRPCTimeout   = 10 * time.Second // CODEX_RPC_TIMEOUT: the WHOLE exchange
	CodexRecvMax      = 8 << 20          // CODEX_RECV_MAX: the largest app-server message taken
	CodexThreadsMax   = 32               // CODEX_THREADS_MAX: loaded threads looked at per lookup
	codexErrMsgMax    = 300              // CodexRpcError keeps str(message)[:300]
	codexTokenFileMax = 4 << 10          // max capability-token file size (4 KiB)
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var cxThreadIDRe = regexp.MustCompile(`^[0-9A-Za-z_-]{8,64}$`)

// errCodexPeer: the socket is answered by another user's process (codex_peer_ok); the connection is closed
// without a close frame. An error value (deliver logs only its PyErrName).
var (
	errCodexPeer    = errors.New("codex app server: the socket is answered by another user's process")
	errCodexWSURL   = errors.New("codex_ws: bad_url")
	errCodexWSToken = errors.New("codex_ws: bad_token")
	errCodexWSAuth  = errors.New("codex_ws: unauthorized")

	// codexTCPListenerOwnedByUs verifies that the remote loopback TCP listener on ip:port belongs
	// to the current user; a var so tests can inject a foreign-owner refusal.
	codexTCPListenerOwnedByUs = peerTCPListenerOwnedByUs
)

// CodexSocketPath is codex_socket_path (SocketPath).
func CodexSocketPath(path string) (string, bool) { return SocketPath(path) }

// CodexKind is CodexRpcError.kind: "no_rollout" when the server's message says so, else "refused".
func CodexKind(message any) string {
	if strings.Contains(strings.ToLower(cutRunes(pyStr(message), codexErrMsgMax)), "no rollout") {
		return "no_rollout"
	}
	return "refused"
}

// pyStr is str(message or "") for a JSON value: a string as it is, nothing as "", anything else its JSON text
// (only ever searched for "no rollout").
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if !x {
			return ""
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// CodexClient is CodexAppClient: one RFC 6455 JSON-RPC connection to a Codex app server's socket, ONE deadline for
// the whole connection. Every failure is an error (a RefusedErr for a JSON-RPC error answer).
type CodexClient struct {
	conn            net.Conn
	deadline        time.Time
	reader          *mesh.WSReader
	nextID          int64
	msgs            []map[string]any
	silent          bool
	onServerRequest func(method string, params map[string]any) (result any, rpcErr map[string]any)
}

type codexWSEndpoint struct {
	network    string // "tcp4" or "tcp6"
	addr       string // literal "127.0.0.1:<port>" or "[::1]:<port>"
	hostHeader string
	reqURI     string
}

// parseCodexWSURL enforces strict loopback-only WebSocket URLs: scheme "ws", literal loopback host ("127.0.0.1"
// or "[::1]", zero DNS, no userinfo), numeric port 1..65535, no fragment, and visible ASCII bytes only.
func parseCodexWSURL(rawURL string) (codexWSEndpoint, error) {
	if !strings.HasPrefix(rawURL, "ws://") || strings.ContainsRune(rawURL, '#') {
		return codexWSEndpoint{}, errCodexWSURL
	}
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] < 0x21 || rawURL[i] >= 0x7f {
			return codexWSEndpoint{}, errCodexWSURL
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ws" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return codexWSEndpoint{}, errCodexWSURL
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || portStr == "" {
		return codexWSEndpoint{}, errCodexWSURL
	}
	if len(portStr) > 1 && portStr[0] == '0' {
		return codexWSEndpoint{}, errCodexWSURL
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return codexWSEndpoint{}, errCodexWSURL
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return codexWSEndpoint{}, errCodexWSURL
	}
	var network, addr string
	switch host {
	case "127.0.0.1":
		if u.Host != "127.0.0.1:"+portStr {
			return codexWSEndpoint{}, errCodexWSURL
		}
		network = "tcp4"
		addr = u.Host
	case "::1":
		if u.Host != "[::1]:"+portStr {
			return codexWSEndpoint{}, errCodexWSURL
		}
		network = "tcp6"
		addr = u.Host
	default:
		return codexWSEndpoint{}, errCodexWSURL
	}
	reqURI := u.RequestURI()
	if !strings.HasPrefix(reqURI, "/") {
		return codexWSEndpoint{}, errCodexWSURL
	}
	for i := 0; i < len(reqURI); i++ {
		if reqURI[i] < 0x21 || reqURI[i] >= 0x7f {
			return codexWSEndpoint{}, errCodexWSURL
		}
	}
	return codexWSEndpoint{
		network:    network,
		addr:       addr,
		hostHeader: addr,
		reqURI:     reqURI,
	}, nil
}

// readCodexTokenFile reads a capability bearer token from a private regular file (fd-based symlink/reparse
// refusal via pf.OpenRegularRead, owner-private mode/DACL check via pf.OwnedPrivateFile on the same open handle,
// max 4 KiB, single non-empty trimmed visible-ASCII line). Returned errors never include token bytes.
func readCodexTokenFile(tokenFile string) (string, error) {
	if tokenFile == "" {
		return "", errCodexWSToken
	}
	me, err := pfUid()
	if err != nil {
		return "", errCodexWSToken
	}
	f, err := pf.OpenRegularRead(tokenFile)
	if err != nil {
		return "", errCodexWSToken
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !pf.OwnedPrivateFile(f, fi, me, 0o077) {
		return "", errCodexWSToken
	}
	if fi.Size() > codexTokenFileMax {
		return "", errCodexWSToken
	}
	raw, err := io.ReadAll(io.LimitReader(f, codexTokenFileMax+1))
	defer clear(raw)
	if err != nil || len(raw) > codexTokenFileMax {
		return "", errCodexWSToken
	}
	for _, b := range raw {
		if b == 0 || b >= 0x80 {
			return "", errCodexWSToken
		}
	}
	s := string(raw)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	s = strings.Trim(s, " \t")
	if s == "" {
		return "", errCodexWSToken
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", errCodexWSToken
		}
	}
	return s, nil
}

// codexHandshake performs the RFC 6455 client upgrade (with optional Bearer auth) and JSON-RPC initialize /
// initialized sequence on an established connection. Closes conn on any failure.
func codexHandshake(conn net.Conn, deadline time.Time, hostHeader, reqURI, bearerToken string) (*CodexClient, error) {
	c := &CodexClient{conn: conn, deadline: deadline, reader: mesh.NewWSReader(CodexRecvMax), silent: true}
	_ = conn.SetDeadline(deadline)
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		c.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	var req string
	if bearerToken == "" && hostHeader == "localhost" && reqURI == "/" {
		req = fmt.Sprintf("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", key)
	} else {
		var sb strings.Builder
		sb.WriteString("GET ")
		sb.WriteString(reqURI)
		sb.WriteString(" HTTP/1.1\r\n")
		sb.WriteString("Host: ")
		sb.WriteString(hostHeader)
		sb.WriteString("\r\nUpgrade: websocket\r\n")
		sb.WriteString("Connection: Upgrade\r\n")
		sb.WriteString("Sec-WebSocket-Key: ")
		sb.WriteString(key)
		sb.WriteString("\r\nSec-WebSocket-Version: 13\r\n")
		if bearerToken != "" {
			sb.WriteString("Authorization: Bearer ")
			sb.WriteString(bearerToken)
			sb.WriteString("\r\n")
		}
		sb.WriteString("\r\n")
		req = sb.String()
	}
	if _, err := conn.Write([]byte(req)); err != nil {
		c.Close()
		return nil, err
	}
	var head []byte
	tmp := make([]byte, 4096)
	for !bytes.Contains(head, []byte("\r\n\r\n")) {
		if len(head) > 16384 {
			c.Close()
			return nil, errors.New("codex app server: oversized websocket header")
		}
		n, err := conn.Read(tmp)
		head = append(head, tmp[:n]...)
		if n == 0 && err != nil {
			c.Close()
			return nil, err
		}
	}
	idx := bytes.Index(head, []byte("\r\n\r\n"))
	rest := head[idx+4:]
	lines := strings.Split(string(head[:idx]), "\r\n")
	hdrs := map[string]string{}
	for _, ln := range lines[1:] {
		k, v, _ := strings.Cut(ln, ":")
		hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	statusParts := strings.SplitN(lines[0], " ", 3)
	statusCode := ""
	if len(statusParts) >= 2 && strings.HasPrefix(statusParts[0], "HTTP/1.") {
		statusCode = statusParts[1]
	}
	if statusCode == "401" {
		c.Close()
		return nil, errCodexWSAuth
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if statusCode != "101" || strings.ToLower(hdrs["upgrade"]) != "websocket" ||
		!strings.Contains(strings.ToLower(hdrs["connection"]), "upgrade") ||
		subtle.ConstantTimeCompare([]byte(hdrs["sec-websocket-accept"]), []byte(wantAccept)) != 1 {
		c.Close()
		return nil, errors.New("codex app server: websocket upgrade refused")
	}
	c.silent = false
	if len(rest) > 0 {
		c.reader.Feed(rest)
	}
	if _, err := c.Call("initialize", map[string]any{
		"clientInfo": map[string]any{"name": "a4sx-ipc-proxy", "version": mesh.Proto},
	}); err != nil {
		c.Close()
		return nil, err
	}
	if err := c.Notify("initialized", nil); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// DialCodex is CodexAppClient.open: the checked socket (CodexSocketPath, then peerOK), the WebSocket upgrade,
// `initialize` and `initialized`.
func DialCodex(path string, timeout time.Duration) (*CodexClient, error) {
	if timeout <= 0 {
		timeout = CodexRPCTimeout
	}
	resolved, ok := CodexSocketPath(path)
	if !ok {
		return nil, errors.New("codex app server socket is not this user's private socket")
	}
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", resolved, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(deadline)
	if !peerOK(conn) {
		_ = conn.Close() // not even a close frame
		return nil, errCodexPeer
	}
	return codexHandshake(conn, deadline, "localhost", "/", "")
}

// DialCodexWS connects to a loopback Codex app-server WebSocket endpoint authenticating with a capability bearer
// token read strictly from tokenFile (never argv). Rejects non-ws schemes, non-loopback or DNS hosts, userinfo,
// invalid ports, and non-private/symlink/oversized/malformed token files.
func DialCodexWS(ctx context.Context, wsURL, tokenFile string) (*CodexClient, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ep, err := parseCodexWSURL(wsURL)
	if err != nil {
		return nil, err
	}
	token, err := readCodexTokenFile(tokenFile)
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(CodexRPCTimeout)
	}
	dialer := &net.Dialer{
		Deadline: deadline,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errCodexWSURL
			},
		},
	}
	conn, err := dialer.DialContext(ctx, ep.network, ep.addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || ta == nil || ta.Port < 1 || ta.Port > 65535 ||
		!(ta.IP.Equal(net.IPv4(127, 0, 0, 1)) || ta.IP.Equal(net.IPv6loopback)) ||
		!codexTCPListenerOwnedByUs(ta.IP, uint16(ta.Port)) {
		_ = conn.Close()
		return nil, errCodexPeer
	}
	c, err := codexHandshake(conn, deadline, ep.hostHeader, ep.reqURI, token)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return c, nil
}

func (c *CodexClient) Close() {
	if c.conn == nil {
		return
	}
	if !c.silent {
		if fr, err := mesh.EncodeWSClientFrame(mesh.WSOpClose, mesh.EncodeWSClosePayload(1000, "")); err == nil {
			_ = c.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = c.conn.Write(fr)
		}
	}
	_ = c.conn.Close()
	c.conn = nil
}

func (c *CodexClient) sendJSON(obj map[string]any) error {
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	fr, err := mesh.EncodeWSClientFrame(mesh.WSOpText, b)
	if err != nil {
		return err
	}
	_ = c.conn.SetWriteDeadline(c.deadline)
	_, err = c.conn.Write(fr)
	return err
}

// Notify is CodexAppClient.notify: params only when given.
func (c *CodexClient) Notify(method string, params any) error {
	obj := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		obj["params"] = params
	}
	return c.sendJSON(obj)
}

// drain is CodexAppClient._drain: whole frames to messages; a text frame that isn't a JSON object, a bad frame or
// a close is an error; a ping is answered.
func (c *CodexClient) drain() error {
	frames, err := c.reader.Messages()
	if err != nil {
		return err
	}
	for _, m := range frames {
		switch m.Opcode {
		case mesh.WSOpText:
			var doc map[string]any
			if json.Unmarshal(m.Payload, &doc) != nil || doc == nil {
				return errors.New("codex app server: a message that isn't a JSON object")
			}
			c.msgs = append(c.msgs, doc)
		case mesh.WSOpClose:
			return errors.New("codex app server closed the connection")
		case mesh.WSOpPing:
			fr, err := mesh.EncodeWSClientFrame(mesh.WSOpPong, m.Payload)
			if err != nil {
				return err
			}
			if _, err := c.conn.Write(fr); err != nil {
				return err
			}
		}
	}
	return nil
}

// next is CodexAppClient._next.
func (c *CodexClient) next() (map[string]any, error) {
	if err := c.drain(); err != nil {
		return nil, err
	}
	tmp := make([]byte, 65536)
	for len(c.msgs) == 0 {
		if !time.Now().Before(c.deadline) {
			return nil, &timeoutErr{}
		}
		_ = c.conn.SetReadDeadline(c.deadline)
		n, err := c.conn.Read(tmp)
		if n > 0 {
			c.reader.Feed(tmp[:n])
		} else if err != nil {
			return nil, err
		}
		if err := c.drain(); err != nil {
			return nil, err
		}
	}
	m := c.msgs[0]
	c.msgs = c.msgs[1:]
	return m, nil
}

// timeoutErr is socket.timeout (a net.Error timeout, so its PyErrName is TimeoutError).
type timeoutErr struct{}

func (*timeoutErr) Error() string   { return "codex app server: no answer in time" }
func (*timeoutErr) Timeout() bool   { return true }
func (*timeoutErr) Temporary() bool { return true }

// sameID is Python's m.get("id") == rid for a JSON id: a number equal to it, or a JSON true / false, which
// Python's == takes as 1 / 0.
func sameID(v any, rid int64) bool {
	switch x := v.(type) {
	case float64:
		return x == float64(rid)
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == float64(rid)
	case bool:
		return (x && rid == 1) || (!x && rid == 0)
	}
	return false
}

// Call is CodexAppClient.call: params always sent ({} when none); the answer's result (a non-object result is
// {}), a RefusedErr{CodexKind} for an error answer; a server request is refused, a notification passed over.
func (c *CodexClient) Call(method string, params any) (map[string]any, error) {
	c.nextID++
	rid := c.nextID
	if params == nil {
		params = map[string]any{}
	}
	if err := c.sendJSON(map[string]any{"jsonrpc": "2.0", "id": rid, "method": method, "params": params}); err != nil {
		return nil, err
	}
	for {
		m, err := c.next()
		if err != nil {
			return nil, err
		}
		_, hasMethod := m["method"]
		id, hasID := m["id"]
		if sameID(id, rid) && !hasMethod {
			if ev, ok := m["error"]; ok {
				e := cxMap(ev)
				return nil, &RefusedErr{Kind: CodexKind(e["message"])}
			}
			return cxMap(m["result"]), nil
		}
		if hasMethod && hasID {
			if c.onServerRequest != nil {
				mName, _ := m["method"].(string)
				res, rpcErr := c.onServerRequest(mName, cxMap(m["params"]))
				var reply map[string]any
				if rpcErr != nil {
					reply = map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcErr}
				} else {
					reply = map[string]any{"jsonrpc": "2.0", "id": id, "result": res}
				}
				if err := c.sendJSON(reply); err != nil {
					return nil, err
				}
				continue
			}
			if err := c.sendJSON(map[string]any{"jsonrpc": "2.0", "id": id,
				"error": map[string]any{"code": -32601, "message": "not served by this client"}}); err != nil {
				return nil, err
			}
		}
	}
}

// cxMap is _cx_obj: a JSON object, or an empty one.
func cxMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// pyTruthy is Python's truth value of a JSON value.
func pyTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// cxLiveTurn is _cx_live_turn: the id of the thread's running turn (status.type "active", its last turn
// "inProgress"), or "".
func cxLiveTurn(thread any) string {
	th := cxMap(thread)
	if cxMap(th["status"])["type"] != "active" {
		return ""
	}
	turns, _ := th["turns"].([]any)
	var live []any
	for _, t := range turns {
		if cxMap(t)["status"] == "inProgress" {
			live = append(live, t)
		}
	}
	if len(live) == 0 {
		return ""
	}
	tid, _ := cxMap(live[len(live)-1])["id"].(string)
	return tid
}

// CodexCurrentThread is codex_current_thread: the ONE loaded thread (thread/loaded/list) that is top-level (no
// parentThreadId) and not ephemeral, else "": two or more, more than CodexThreadsMax loaded, or any failure.
func CodexCurrentThread(path string, timeout time.Duration) string {
	if _, ok := CodexSocketPath(path); !ok {
		return ""
	}
	c, err := DialCodex(path, timeout)
	if err != nil {
		return ""
	}
	defer c.Close()
	res, err := c.Call("thread/loaded/list", map[string]any{})
	if err != nil {
		return ""
	}
	ids, ok := res["data"].([]any)
	if !ok || len(ids) > CodexThreadsMax {
		return ""
	}
	var found []string
	for _, x := range ids {
		tid, ok := x.(string)
		if !ok || !cxThreadIDRe.MatchString(tid) {
			continue
		}
		r, err := c.Call("thread/read", map[string]any{"threadId": tid, "includeTurns": false})
		if err != nil {
			return "" // Python: any failure, no record
		}
		th := cxMap(r["thread"])
		if pyTruthy(th["parentThreadId"]) || th["ephemeral"] == true {
			continue
		}
		found = append(found, tid)
	}
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

// CodexInject is codex_inject: turn/start when the thread is idle, turn/steer into the running turn, a blank
// session's first turn. ("started" | "steered" | "first", turn id), or a BusyErr / RefusedErr / UncertainErr (a
// turn request was out with no answer: it may have been taken) / error (nothing was sent).
func CodexInject(path, threadID, text string, timeout time.Duration) (string, string, error) {
	c, err := DialCodex(path, timeout)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	return codexInjectClient(c, threadID, text)
}

func codexInjectClient(c *CodexClient, threadID, text string) (string, string, error) {
	items := []map[string]any{{"type": "text", "text": text}}
	send := func(method string, params map[string]any) (map[string]any, error) {
		r, err := c.Call(method, params)
		if err != nil {
			var re *RefusedErr
			if errors.As(err, &re) {
				return nil, re // answered with an error: definitely not taken
			}
			return nil, &UncertainErr{Kind: "no_answer", Err: err}
		}
		return r, nil
	}
	turnID := func(r map[string]any) string { s, _ := cxMap(r["turn"])["id"].(string); return s }

	res, err := c.Call("thread/resume", map[string]any{"threadId": threadID})
	var th map[string]any
	if err != nil {
		var re *RefusedErr
		if !errors.As(err, &re) || re.Kind != "no_rollout" {
			return "", "", err
		}
		r2, err2 := c.Call("thread/read", map[string]any{"threadId": threadID, "includeTurns": false})
		if err2 != nil {
			if errors.As(err2, new(*RefusedErr)) {
				return "", "", re
			}
			return "", "", err2
		}
		th = cxMap(r2["thread"])
		switch cxMap(th["status"])["type"] {
		case "active":
			r3, err3 := c.Call("thread/resume", map[string]any{"threadId": threadID})
			if err3 != nil {
				return "", "", err3
			}
			th = cxMap(r3["thread"])
		case "idle":
			r, err := send("turn/start", map[string]any{"threadId": threadID, "input": items})
			if err != nil {
				return "", "", err
			}
			return "first", turnID(r), nil
		default:
			return "", "", re
		}
	} else {
		th = cxMap(res["thread"])
	}
	if live := cxLiveTurn(th); live != "" {
		r, err := send("turn/steer", map[string]any{"threadId": threadID, "expectedTurnId": live, "input": items})
		if err == nil {
			tid := turnID(r)
			if tid == "" {
				tid = live
			}
			return "steered", tid, nil
		}
		if !errors.As(err, new(*RefusedErr)) {
			return "", "", err
		}
		rCheck, errCheck := c.Call("thread/read", map[string]any{"threadId": threadID, "includeTurns": true})
		if errCheck != nil {
			return "", "", errCheck
		}
		if cxLiveTurn(rCheck["thread"]) != "" {
			return "", "", &BusyErr{Msg: "a running turn can't take the message"}
		}
	}
	r, err := send("turn/start", map[string]any{"threadId": threadID, "input": items})
	if err != nil {
		return "", "", err
	}
	return "started", turnID(r), nil
}
