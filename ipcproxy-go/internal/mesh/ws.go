package mesh

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	WSOpCont   byte = 0x0
	WSOpText   byte = 0x1
	WSOpBinary byte = 0x2
	WSOpClose  byte = 0x8
	WSOpPing   byte = 0x9
	WSOpPong   byte = 0xA

	RelayChunkMax = 16384            // MESH_RELAY_CHUNK: bytes per binary frame we send (§24.6: the relay's frame cap is never below)
	RelayRecvMax  = 1 << 20          // MESH_RELAY_RECV_MAX: the largest frame (or message) we take from the relay
	RelayHeadMax  = 16384            // MESH_RELAY_HEAD_MAX: the HTTP answer head of the upgrade
	RelayPing     = 25 * time.Second // MESH_TIMING relay_ping_s: we ping the relay this often
	RelayDead     = 80 * time.Second // MESH_TIMING relay_dead_s: a relay silent this long is given up
	wsGUID        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var relayCloseBy = time.Second // MeshRelayConn._io close_by: the close frame gets this long, then the socket shuts

// EncodeWSClientFrame builds one RFC 6455 client frame (FIN=1, masked with a fresh 4-byte key).
func EncodeWSClientFrame(opcode byte, payload []byte) ([]byte, error) {
	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|(opcode&0x0F))
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 1<<16:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		var b8 [8]byte
		binary.BigEndian.PutUint64(b8[:], uint64(n))
		hdr = append(hdr, b8[:]...)
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return nil, err
	}
	hdr = append(hdr, mask[:]...)
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	for i := 0; i < n; i++ {
		out[len(hdr)+i] = payload[i] ^ mask[i&3]
	}
	return out, nil
}

// EncodeWSClosePayload encodes an RFC 6455 close frame body (2-byte big-endian code + UTF-8 reason <= 120B, cut on a
// rune boundary so the reason stays valid UTF-8 as RFC 6455 §5.5.1 requires).
func EncodeWSClosePayload(code uint16, reason string) []byte {
	r := []byte(reason)
	if len(r) > 120 {
		n := 120
		for n > 0 && !utf8.RuneStart(r[n]) {
			n--
		}
		r = r[:n]
	}
	out := make([]byte, 2+len(r))
	binary.BigEndian.PutUint16(out[:2], code)
	copy(out[2:], r)
	return out
}

// WSMessage is one reassembled WebSocket message or control frame from a server.
type WSMessage struct {
	Opcode  byte
	Payload []byte
}

// WSReader parses unmasked server RFC 6455 frames into whole messages, matching cli/ipc_proxy.py MeshWsReader.
type WSReader struct {
	Limit   int
	buf     []byte
	hasFrag bool
	fragOp  byte
	fragBuf []byte
}

// NewWSReader constructs a WSReader with a maximum message size (default RelayRecvMax).
func NewWSReader(limit int) *WSReader {
	if limit <= 0 {
		limit = RelayRecvMax
	}
	return &WSReader{Limit: limit}
}

// Feed appends raw bytes read from the server connection.
func (r *WSReader) Feed(data []byte) {
	r.buf = append(r.buf, data...)
}

// Messages extracts all complete messages/control frames currently buffered.
func (r *WSReader) Messages() ([]WSMessage, error) {
	var out []WSMessage
	for {
		if len(r.buf) < 2 {
			return out, nil
		}
		b0, b1 := r.buf[0], r.buf[1]
		fin := (b0 & 0x80) != 0
		op := b0 & 0x0F
		n := int(b1 & 0x7F)
		i := 2
		if (b0&0x70) != 0 || (b1&0x80) != 0 || (op >= 3 && op <= 7) || op > 10 {
			return nil, &VerifyError{Code: "protocol_error"}
		}
		switch n {
		case 126:
			if len(r.buf) < 4 {
				return out, nil
			}
			n = int(binary.BigEndian.Uint16(r.buf[2:4]))
			i = 4
		case 127:
			if len(r.buf) < 10 {
				return out, nil
			}
			n64 := binary.BigEndian.Uint64(r.buf[2:10])
			if n64 > uint64(r.Limit) {
				return nil, &VerifyError{Code: "frame_too_large"}
			}
			n = int(n64)
			i = 10
		}
		if op >= 8 && (!fin || n > 125) {
			return nil, &VerifyError{Code: "protocol_error"}
		}
		if n > r.Limit || (r.hasFrag && op == WSOpCont && len(r.fragBuf)+n > r.Limit) {
			return nil, &VerifyError{Code: "frame_too_large"}
		}
		if len(r.buf) < i+n {
			return out, nil
		}
		payload := make([]byte, n)
		copy(payload, r.buf[i:i+n])
		r.buf = append(r.buf[:0], r.buf[i+n:]...)
		if len(r.buf) == 0 && cap(r.buf) > 4096 {
			r.buf = nil
		}

		switch {
		case op >= 8:
			out = append(out, WSMessage{Opcode: op, Payload: payload})
		case op == WSOpCont:
			if !r.hasFrag {
				return nil, &VerifyError{Code: "protocol_error"}
			}
			r.fragBuf = append(r.fragBuf, payload...)
			if fin {
				joined := make([]byte, len(r.fragBuf))
				copy(joined, r.fragBuf)
				out = append(out, WSMessage{Opcode: r.fragOp, Payload: joined})
				r.hasFrag = false
				if cap(r.fragBuf) > 4096 {
					r.fragBuf = nil
				} else {
					r.fragBuf = r.fragBuf[:0]
				}
			}
		case r.hasFrag:
			return nil, &VerifyError{Code: "protocol_error"}
		case fin:
			out = append(out, WSMessage{Opcode: op, Payload: payload})
		default:
			r.hasFrag = true
			r.fragOp = op
			r.fragBuf = append(r.fragBuf[:0], payload...)
		}
	}
}

// WSConn is a lightweight RFC 6455 client connection over net.Conn (stdlib only).
//
// Every write has a deadline (DeadAfter), reads time out after DeadAfter of silence, and Close never waits on a
// stalled write for more than relayCloseBy: it sets that deadline on the socket, and a timer shuts the socket when it
// passes, which ends any write still blocked (MeshRelayConn._io's close_by). SplicePipe also pings every PingEvery.
type WSConn struct {
	conn    net.Conn
	raw     net.Conn // the TCP socket under conn (conn itself without TLS)
	br      *bufio.Reader
	reader  *WSReader
	pending []WSMessage // messages parsed from an earlier read and not returned yet (ReadMessage hands out one)
	wmu     sync.Mutex
	closed  atomic.Bool
	once    sync.Once
	done    chan struct{} // closed by Close: the keepalive stops

	PingEvery time.Duration // 0: RelayPing
	DeadAfter time.Duration // 0: RelayDead
}

func (w *WSConn) pingEvery() time.Duration {
	if w.PingEvery > 0 {
		return w.PingEvery
	}
	return RelayPing
}

func (w *WSConn) deadAfter() time.Duration {
	if w.DeadAfter > 0 {
		return w.DeadAfter
	}
	return RelayDead
}

// RelayError is the relay's refusal of the upgrade, as mesh_ws_connect raises it: Code is the registry's §6.1 error
// code (else http_<status>), or "unreachable" with Status 0 when the relay can't be reached. Details is the answer's
// error.details; RetryAfter (0: none) is the wait a 502/503/504 asks for (its Retry-After header, else
// details.retry_after_s); Envelope says the answer carried a §6.1 error code.
type RelayError struct {
	Code       string
	Status     int
	Details    map[string]any
	RetryAfter time.Duration
	Envelope   bool
	ServerDate time.Time // the answer's Date header (UTC; zero without a valid one): #3041's clock-skew check
}

func (e *RelayError) Error() string { return e.Code }

var (
	retryNumRe     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)
	retrySciRe     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?[eE][+-]?[0-9]+$`)
	retryNegZeroRe = regexp.MustCompile(`^-0+(?:\.0+)?(?:[eE][+-]?[0-9]+)?$`)
)

// parsePositiveRetryNum parses a non-negative decimal or scientific string, capping >6 integer digits or float
// overflow to 300 s (underflow to 0 clamps to 1 s).
func parsePositiveRetryNum(t string) (float64, bool) {
	if retryNumRe.MatchString(t) {
		intPart, _, _ := strings.Cut(t, ".")
		if len(strings.TrimLeft(intPart, "0")) > 6 {
			return 300, true
		}
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				if math.IsInf(f, 1) {
					return 300, true
				}
				return 1, true
			}
			return 0, false
		}
		if f < 0 || math.IsNaN(f) {
			return 0, false
		}
		return math.Min(300, math.Max(1, f)), true
	}
	if retrySciRe.MatchString(t) {
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				if math.IsInf(f, 1) {
					return 300, true
				}
				return 1, true
			}
			return 0, false
		}
		if f < 0 || math.IsNaN(f) {
			return 0, false
		}
		return math.Min(300, math.Max(1, f)), true
	}
	return 0, false
}

// parseIMFFixdate parses a strict RFC 9110 §5.6.7 IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT")
// and rejects mismatched weekday names, non-canonical case, or extra characters.
func parseIMFFixdate(t string) (time.Time, bool) {
	if len(t) != len(http.TimeFormat) {
		return time.Time{}, false
	}
	d, err := time.Parse(http.TimeFormat, t)
	if err != nil {
		return time.Time{}, false
	}
	if d.UTC().Format(http.TimeFormat) != t {
		return time.Time{}, false
	}
	return d, true
}

// RetryAfterSeconds is mesh_retry_after: a Retry-After value (delay-seconds or strict IMF-fixdate; a number from
// details.retry_after_s too) as seconds clamped to 1..300, or false. Huge positive values (>6 digits, overflow,
// "1e309", "Inf", +Inf) cap to 300; garbage/non-numbers/leading '+'/non-GMT HTTP dates/C0 controls return false;
// JSON -0/-0.0 clamps to 1.
func RetryAfterSeconds(v any, now time.Time) (float64, bool) {
	var s float64
	switch x := v.(type) {
	case json.Number:
		t := strings.TrimSpace(x.String())
		if retryNegZeroRe.MatchString(t) {
			return 1, true
		}
		if t == "" || strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+") {
			return 0, false
		}
		if f, ok := parsePositiveRetryNum(t); ok {
			return f, true
		}
		return 0, false
	case float64:
		if math.IsNaN(x) || x < 0 {
			return 0, false
		}
		s = x
	case int64:
		if x < 0 {
			return 0, false
		}
		s = float64(x)
	case int:
		if x < 0 {
			return 0, false
		}
		s = float64(x)
	case int32:
		if x < 0 {
			return 0, false
		}
		s = float64(x)
	case string:
		for i := 0; i < len(x); i++ {
			if (x[i] < 0x20 && x[i] != '\t') || x[i] == 0x7f {
				return 0, false
			}
		}
		t := strings.Trim(x, " \t")
		if t == "" || strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+") {
			return 0, false
		}
		if strings.EqualFold(t, "inf") || strings.EqualFold(t, "infinity") {
			return 300, true
		}
		if f, ok := parsePositiveRetryNum(t); ok {
			return f, true
		}
		if len(x) <= 64 {
			if d, ok := parseIMFFixdate(t); ok {
				s = math.Max(0, d.Sub(now).Seconds())
				break
			}
		}
		return 0, false
	default:
		return 0, false
	}
	return math.Min(300, math.Max(1, s)), true
}

// readRefusalBody reads a non-101 upgrade answer's body (capped at RespMax): Content-Length when present,
// Transfer-Encoding: chunked when advertised, or until EOF otherwise so §6.1 error envelopes are not dropped.
func readRefusalBody(conn net.Conn, hdrs map[string]string, rest []byte) []byte {
	clRaw := strings.TrimSpace(hdrs["content-length"])
	if clRaw != "" {
		n, err := strconv.Atoi(clRaw)
		if err != nil || n < 0 {
			n = 0
		}
		if n > RespMax {
			n = RespMax
		}
		body := rest
		for len(body) < n {
			chunk := make([]byte, min(65536, n-len(body)))
			k, err := conn.Read(chunk)
			body = append(body, chunk[:k]...)
			if err != nil {
				break
			}
		}
		if len(body) > n {
			body = body[:n]
		}
		return body
	}
	if strings.Contains(strings.ToLower(hdrs["transfer-encoding"]), "chunked") {
		mr := io.LimitReader(io.MultiReader(bytes.NewReader(rest), conn), int64(RespMax)+4096)
		br := bufio.NewReader(mr)
		var out []byte
		for len(out) < RespMax {
			sizeLine, err := br.ReadString('\n')
			if err != nil && len(sizeLine) == 0 {
				break
			}
			sizeLine = strings.TrimSpace(strings.SplitN(sizeLine, ";", 2)[0])
			sz, err := strconv.ParseInt(sizeLine, 16, 64)
			if err != nil || sz <= 0 {
				break
			}
			if sz > int64(RespMax-len(out)) {
				sz = int64(RespMax - len(out))
			}
			chunk := make([]byte, sz)
			k, err := io.ReadFull(br, chunk)
			out = append(out, chunk[:k]...)
			if err != nil {
				break
			}
			if _, err := br.ReadString('\n'); err != nil {
				break
			}
		}
		return out
	}
	body := rest
	if len(body) > RespMax {
		return body[:RespMax]
	}
	for len(body) < RespMax {
		chunk := make([]byte, min(65536, RespMax-len(body)))
		k, err := conn.Read(chunk)
		body = append(body, chunk[:k]...)
		if err != nil {
			break
		}
	}
	return body
}

// relayRefusal reads a non-101 answer's body (capped at RespMax, until the deadline) and builds the
// RelayError mesh_ws_connect raises for it.
func relayRefusal(conn net.Conn, status int, hdrs map[string]string, rest []byte) *RelayError {
	body := readRefusalBody(conn, hdrs, rest)
	var r map[string]any
	if strings.Contains(strings.ToLower(hdrs["content-type"]), "json") {
		r, _ = jsonObj(body)
	}
	e := &RelayError{Code: fmt.Sprintf("http_%d", status), Status: status, Details: map[string]any{},
		ServerDate: HTTPDate(hdrs["date"])}
	errObj, _ := r["error"].(map[string]any)
	if c, ok := errObj["code"].(string); ok && meshErrCodeRe.MatchString(c) {
		e.Code, e.Envelope = c, true
	}
	if det, ok := errObj["details"].(map[string]any); ok {
		e.Details = det
	}
	if status == 502 || status == 503 || status == 504 {
		ra, ok := RetryAfterSeconds(hdrs["retry-after"], time.Now())
		if !ok {
			ra, ok = RetryAfterSeconds(e.Details["retry_after_s"], time.Now())
		}
		if ok {
			e.RetryAfter = time.Duration(ra * float64(time.Second))
			if _, has := e.Details["retry_after_s"]; !has {
				e.Details["retry_after_s"] = int64(math.Ceil(ra))
			}
		}
	} else if status == 429 {
		if ra, ok := RetryAfterSeconds(hdrs["retry-after"], time.Now()); ok {
			e.RetryAfter = time.Duration(ra * float64(time.Second))
			if _, has := e.Details["retry_after_s"]; !has {
				e.Details["retry_after_s"] = int64(math.Ceil(ra))
			}
		}
	}
	return e
}

// meshErrCodeRe is mesh_error_code's check of a §6.1 error code.
var meshErrCodeRe = regexp.MustCompile(`^[a-z_]{1,48}$`)

// headerSafe reports whether s may go into the upgrade request: no CR, LF or NUL (no header or request splitting).
func headerSafe(s string) bool {
	return !strings.ContainsAny(s, "\r\n\x00")
}

// wsHostHeader is mesh_ws_connect's Host: an IPv6 address in brackets, the port only when it is not the scheme's.
func wsHostHeader(host, port string, https bool) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (https && port == "443") || (!https && port == "80") {
		return host
	}
	return host + ":" + port
}

var wsStatusRe = regexp.MustCompile(`^HTTP/1\.[01] (\d{3})(?: .*)?$`)

// readUpgradeHead reads the upgrade answer's head (up to the blank line) as mesh_ws_connect does: a head larger than
// RelayHeadMax is refused (bad_answer). It returns the status, the headers (names lower-cased; a later one wins)
// and the bytes already read past the head.
func readUpgradeHead(r io.Reader) (int, map[string]string, []byte, error) {
	var buf []byte
	chunk := make([]byte, 4096)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		if len(buf) > RelayHeadMax {
			return 0, nil, nil, &VerifyError{Code: "bad_answer"}
		}
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil && !bytes.Contains(buf, []byte("\r\n\r\n")) {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, nil, err
		}
	}
	i := bytes.Index(buf, []byte("\r\n\r\n"))
	head, rest := buf[:i], append([]byte(nil), buf[i+4:]...)
	lines := strings.Split(latin1(head), "\r\n")
	m := wsStatusRe.FindStringSubmatch(lines[0])
	if m == nil {
		return 0, nil, nil, &VerifyError{Code: "bad_answer"}
	}
	status, _ := strconv.Atoi(m[1])
	hdrs := map[string]string{}
	for _, ln := range lines[1:] {
		k, v, _ := strings.Cut(ln, ":")
		hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return status, hdrs, rest, nil
}

// latin1 decodes b as ISO-8859-1 (Python's head.decode("latin-1")).
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// DialWS performs an HTTP/1.1 WebSocket upgrade against origin+path (https->tls, http->loopback tcp).
func DialWS(origin, path string, headers map[string]string, timeout time.Duration) (*WSConn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme == "http" && !isLoopbackHost(u.Hostname())) {
		return nil, errors.New("invalid relay origin")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: timeout}
	var raw net.Conn
	tcp, err := dialer.Dial("tcp", addr)
	if err == nil && u.Scheme == "https" {
		_ = tcp.SetDeadline(time.Now().Add(timeout))
		tc := tls.Client(tcp, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err = tc.Handshake(); err != nil {
			tcp.Close()
		}
		raw = tc
	} else {
		raw = tcp
	}
	if err != nil {
		return nil, &RelayError{Code: "unreachable"}
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	ok := headerSafe(path) && strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.ContainsAny(path, " \t")
	for k, v := range headers {
		ok = ok && headerSafe(k) && headerSafe(v) && k != "" && !strings.ContainsAny(k, ": ")
	}
	if !ok {
		raw.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		raw.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&req, "Host: %s\r\n", wsHostHeader(u.Hostname(), port, u.Scheme == "https"))
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\n", wsKey)
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&req, "User-Agent: a4sx-ipc-proxy/%s\r\n", Proto)
	for k, v := range headers {
		fmt.Fprintf(&req, "%s: %s\r\n", k, v)
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(raw, req.String()); err != nil {
		raw.Close()
		return nil, &RelayError{Code: "unreachable"}
	}
	status, hdrs, rest, err := readUpgradeHead(raw)
	if err != nil {
		raw.Close()
		var ve *VerifyError
		if errors.As(err, &ve) {
			return nil, err
		}
		return nil, &RelayError{Code: "unreachable"} // an OSError mid-upgrade: mesh_ws_connect's "unreachable"
	}
	if status != http.StatusSwitchingProtocols {
		e := relayRefusal(raw, status, hdrs, rest)
		raw.Close()
		return nil, e
	}
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if strings.ToLower(hdrs["upgrade"]) != "websocket" || !strings.Contains(strings.ToLower(hdrs["connection"]), "upgrade") ||
		subtle.ConstantTimeCompare([]byte(hdrs["sec-websocket-accept"]), []byte(wantAccept)) != 1 {
		raw.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	_ = raw.SetDeadline(time.Time{})
	reader := NewWSReader(RelayRecvMax)
	reader.Feed(rest)
	return &WSConn{conn: raw, raw: tcp, br: bufio.NewReaderSize(raw, 8*1024), reader: reader, done: make(chan struct{})}, nil
}

// WriteFrame sends one masked client WebSocket frame safely across goroutines, within DeadAfter.
func (w *WSConn) WriteFrame(opcode byte, payload []byte) error {
	frame, err := EncodeWSClientFrame(opcode, payload)
	if err != nil {
		return err
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed.Load() {
		return net.ErrClosed
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(w.deadAfter()))
	_, err = w.conn.Write(frame)
	return err
}

// read reads more bytes from the relay into the reader; silence for DeadAfter is an error (relay_dead_s).
func (w *WSConn) read(buf []byte) error {
	_ = w.conn.SetReadDeadline(time.Now().Add(w.deadAfter()))
	n, err := w.br.Read(buf)
	if n > 0 {
		w.reader.Feed(buf[:n])
	}
	return err
}

// ReadMessage reads the next complete non-ping/pong message, automatically answering pings with pongs.
func (w *WSConn) ReadMessage() (WSMessage, error) {
	buf := make([]byte, 4*1024)
	for {
		if len(w.pending) == 0 {
			msgs, err := w.reader.Messages()
			if err != nil {
				return WSMessage{}, err
			}
			w.pending = msgs
		}
		for len(w.pending) > 0 {
			m := w.pending[0]
			w.pending[0] = WSMessage{}
			w.pending = w.pending[1:]
			if m.Opcode == WSOpPing {
				_ = w.WriteFrame(WSOpPong, m.Payload)
				continue
			}
			if m.Opcode == WSOpPong {
				continue
			}
			return m, nil // the rest stay in w.pending for the next call (or SplicePipe)
		}
		if err := w.read(buf); err != nil {
			return WSMessage{}, err
		}
	}
}

// StartKeepalive pings the relay every PingEvery until Close (MeshRelayConn._io's next_ping). SplicePipe starts it;
// a caller reading with ReadMessage starts it itself.
func (w *WSConn) StartKeepalive() {
	go func() {
		t := time.NewTicker(w.pingEvery())
		defer t.Stop()
		for {
			select {
			case <-w.done:
				return
			case <-t.C:
				if w.WriteFrame(WSOpPing, nil) != nil {
					return
				}
			}
		}
	}()
}

// Close sends a close frame and closes the socket, in at most relayCloseBy even when the relay has stopped reading
// and a write is blocked: the deadline ends a blocked write, and a timer shuts the TCP socket as a backstop.
func (w *WSConn) Close(code uint16, reason string) error {
	var err error
	w.once.Do(func() {
		w.closed.Store(true)
		close(w.done)
		by := time.Now().Add(relayCloseBy)
		_ = w.conn.SetWriteDeadline(by)
		backstop := time.AfterFunc(relayCloseBy, func() { _ = w.raw.Close() })
		frame, _ := EncodeWSClientFrame(WSOpClose, EncodeWSClosePayload(code, reason))
		w.wmu.Lock()
		_ = w.conn.SetWriteDeadline(by)
		_, _ = w.conn.Write(frame)
		w.wmu.Unlock()
		backstop.Stop()
		err = w.conn.Close()
		_ = w.raw.Close()
	})
	return err
}

// splicedConn is SplicePipe's end: closing it ends the relay connection at once (not only when one of the copy
// loops next notices).
type splicedConn struct {
	net.Conn
	shutdown func()
}

func (c *splicedConn) Close() error {
	err := c.Conn.Close()
	c.shutdown()
	return err
}

// SplicePipe bridges a binary WebSocket relay connection onto an in-memory net.Conn (net.Pipe)
// so the unchanged TLS 1.3 MeshLink runs end-to-end through the relay (§24.3). As MeshRelayConn in link mode it takes
// binary, ping, pong and close frames only: anything else (a text frame) is protocol_error and ends the connection.
// The relay is pinged every PingEvery and given up after DeadAfter of silence.
func (w *WSConn) SplicePipe() net.Conn {
	clientSide, relaySide := net.Pipe()
	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			_ = relaySide.Close()
			_ = w.Close(1000, "leaving")
		})
	}
	pending := w.pending // what an earlier ReadMessage parsed but did not return goes first (taken now, not later)
	w.pending = nil
	w.StartKeepalive()
	// Relay -> TLS (binary WS frames -> relaySide)
	go func() {
		defer func() { _ = recover() }() // one connection's unexpected error ends that connection only (shutdown)
		defer shutdown()
		buf := make([]byte, 8*1024)
		msgs := pending
		for {
			more, err := w.reader.Messages()
			if err != nil {
				return
			}
			msgs = append(msgs, more...)
			for _, m := range msgs {
				switch m.Opcode {
				case WSOpBinary:
					if _, err := relaySide.Write(m.Payload); err != nil {
						return
					}
				case WSOpPing:
					_ = w.WriteFrame(WSOpPong, m.Payload)
				case WSOpPong:
				default: // WSOpClose ends it; a text frame is "a frame this connection doesn't take" (protocol_error)
					return
				}
			}
			msgs = nil
			if err := w.read(buf); err != nil {
				return
			}
		}
	}()
	// TLS -> Relay (relaySide -> binary WS frames capped at RelayChunkMax)
	go func() {
		defer func() { _ = recover() }() // one connection's unexpected error ends that connection only (shutdown)
		defer shutdown()
		buf := make([]byte, RelayChunkMax)
		for {
			n, err := relaySide.Read(buf)
			if n > 0 {
				if werr := w.WriteFrame(WSOpBinary, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return &splicedConn{Conn: clientSide, shutdown: shutdown}
}
