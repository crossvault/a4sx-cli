package harness

// The ACP cell adapter (agy, claude-stream, opencode), ported from cli/ipc_proxy.py: acp_endpoint_ok,
// acp_read_key, _acp_open, acp_cell_call, acp_cell_session and acp_cell_inject. Windows runner pipes are not
// ported: there every endpoint is refused.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	AcpRPCTimeout    = 20 * time.Second // ACP_RPC_TIMEOUT: the whole exchange with the runner
	AcpStatusTimeout = 3 * time.Second  // ACP_STATUS_TIMEOUT
	AcpRecvMax       = 1 << 16          // ACP_RECV_MAX: the runner's answers are small
	acpKeyReadMax    = 256              // acp_read_key reads at most this much
)

var (
	acpSessionRe = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
	acpKeyRe     = regexp.MustCompile(`^[0-9a-f]{64}$`) // ACP_KEY_RX
	acpKinds     = map[string]bool{                     // ACP_KINDS
		"no_session": true, "refused": true, "uncertain": true, "too_large": true, "stopping": true,
		"bad_request": true,
	}
)

// AcpReadKey is acp_read_key: the runner's per-start key (64 hex) from its file, or "": never through a link,
// a regular file only (opened O_NOFOLLOW|O_NONBLOCK), ours with no group or other bits as fstat says on that same
// handle, read from it.
func AcpReadKey(path string) string {
	if path == "" {
		return ""
	}
	if lst, err := os.Lstat(path); err != nil || lst.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	f, err := openRegular(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !isPrivateEntry(fi) {
		return ""
	}
	buf := make([]byte, acpKeyReadMax)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return ""
	}
	// str.strip(): on this ASCII-or-U+FFFD text, the whitespace Python's str.isspace() knows there, \x1c-\x1f
	// included (strings.TrimSpace leaves those)
	raw := strings.Trim(asciiReplace(buf[:n]), " \t\n\v\f\r\x1c\x1d\x1e\x1f")
	if !acpKeyRe.MatchString(raw) {
		return ""
	}
	return raw
}

// asciiReplace is bytes.decode("ascii", "replace").
func asciiReplace(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c < 0x80 {
			sb.WriteByte(c)
		} else {
			sb.WriteRune('\ufffd')
		}
	}
	return sb.String()
}

// AcpEndpointOK is acp_endpoint_ok: a private unix socket of ours (SocketPath).
func AcpEndpointOK(path string) bool {
	_, ok := SocketPath(path)
	return ok
}

// acpOpen is _acp_open: the checked socket (SocketPath), answered by our own user (peerOK).
func acpOpen(path string, timeout time.Duration) (net.Conn, error) {
	real, ok := SocketPath(path)
	if !ok {
		return nil, errors.New("the cell's runner socket is not this user's private socket")
	}
	c, err := net.DialTimeout("unix", real, timeout)
	if err != nil {
		return nil, err
	}
	if !peerOK(c) {
		_ = c.Close()
		return nil, errors.New("the cell's runner socket is answered by another user's process")
	}
	return c, nil
}

// AcpCall is acp_cell_call: one request to an ACP cell's runner. If sentOut != nil, *sentOut is set true right
// before the first byte is written (#2177: a failure from then on may have delivered it).
func AcpCall(path, method string, params map[string]any, timeout time.Duration, key string, sentOut *bool) (map[string]any, error) {
	if timeout <= 0 {
		timeout = AcpRPCTimeout
	}
	deadline := time.Now().Add(timeout)
	conn, err := acpOpen(path, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	var payload []byte
	if key != "" {
		authLine, err := json.Marshal(map[string]any{"type": "auth", "token": key})
		if err != nil {
			return nil, err
		}
		payload = append(append(payload, authLine...), '\n')
	}
	if params == nil {
		params = map[string]any{}
	}
	reqLine, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	payload = append(append(payload, reqLine...), '\n')
	if sentOut != nil {
		*sentOut = true
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for !bytes.Contains(buf, []byte("\n")) {
		if !time.Now().Before(deadline) {
			return nil, &timeoutErr{}
		}
		n, err := conn.Read(tmp)
		if n == 0 {
			if err == nil || errors.Is(err, io.EOF) {
				return nil, errors.New("the cell's runner closed the connection")
			}
			return nil, err
		}
		buf = append(buf, tmp[:n]...)
		if len(buf) > AcpRecvMax {
			return nil, errors.New("the cell's runner: an oversized answer")
		}
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	var msg map[string]any
	if json.Unmarshal(line, &msg) != nil || msg == nil {
		return nil, errors.New("the cell's runner: an answer that isn't JSON")
	}
	if !sameID(msg["id"], 1) {
		return nil, errors.New("the cell's runner: not an answer to the request")
	}
	if em, ok := msg["error"].(map[string]any); ok {
		kind := "refused"
		if dm, ok := em["data"].(map[string]any); ok {
			if k, ok := dm["kind"].(string); ok && acpKinds[k] {
				kind = k
			}
		}
		return nil, &RefusedErr{Kind: kind}
	}
	res, ok := msg["result"].(map[string]any)
	if !ok {
		return nil, errors.New("the cell's runner: an answer without a result")
	}
	return res, nil
}

// AcpSession is acp_cell_session: the runner's session id, or "".
func AcpSession(path string, timeout time.Duration, key string) string {
	if timeout <= 0 {
		timeout = AcpStatusTimeout
	}
	res, err := AcpCall(path, "a4sx/status", nil, timeout, key, nil)
	if err != nil {
		return ""
	}
	sid, _ := res["sessionId"].(string)
	if !acpSessionRe.MatchString(sid) {
		return ""
	}
	return sid
}

// AcpInject is acp_cell_inject: "turn" or "steer"; a RefusedErr (not taken) or an UncertainErr (maybe taken).
func AcpInject(path, text string, timeout time.Duration, key string) (string, error) {
	if timeout <= 0 {
		timeout = AcpRPCTimeout
	}
	sent := false
	res, err := AcpCall(path, "a4sx/turn", map[string]any{"text": text}, timeout, key, &sent)
	if err != nil {
		var re *RefusedErr
		if errors.As(err, &re) {
			if re.Kind == "uncertain" {
				return "", &UncertainErr{Kind: "runner"}
			}
			return "", re
		}
		if sent {
			return "", &UncertainErr{Kind: "no_answer", Err: err}
		}
		return "", &RefusedErr{Kind: "unreachable", Msg: err.Error()}
	}
	how, _ := res["how"].(string)
	if how != "turn" && how != "steer" {
		return "", &UncertainErr{Kind: "bad_answer"}
	}
	return how, nil
}
