package mesh

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzWSReaderFrames fuzzes RFC 6455 unmasked server WebSocket frame decoding and close payload encoding.
// Invariants:
//   - never panics on arbitrary or chunked byte streams
//   - emitted messages always have valid opcodes and payload length <= Limit
//   - control frames never exceed 125 bytes
//   - EncodeWSClosePayload always produces <= 122 bytes with big-endian code and valid UTF-8 reason
func FuzzWSReaderFrames(f *testing.F) {
	// Valid single text frame "hi"
	f.Add([]byte{0x81, 0x02, 'h', 'i'}, uint16(1000), "normal closure")
	// Valid fragmented binary frame
	f.Add([]byte{0x02, 0x02, 'a', 'b', 0x80, 0x02, 'c', 'd'}, uint16(1001), "going away")
	// Interleaved ping inside fragmented frame
	f.Add([]byte{0x02, 0x01, 'x', 0x89, 0x01, 'p', 0x80, 0x01, 'y'}, uint16(1002), strings.Repeat("é", 80))
	// Extended 16-bit and 64-bit length frames
	f.Add([]byte{0x82, 126, 0x00, 0x04, 1, 2, 3, 4}, uint16(1008), "policy violation")
	f.Add([]byte{0x82, 127, 0, 0, 0, 0, 0, 0, 0, 2, 0xaa, 0xbb}, uint16(1011), "")
	// Masked frame (must be rejected by server reader)
	f.Add([]byte{0x81, 0x82, 1, 2, 3, 4, 'a', 'b'}, uint16(1000), "\xff\xfe")
	// RSV bits set / invalid opcode / oversized control frame
	f.Add([]byte{0xc1, 0x00}, uint16(0), "rsv")
	f.Add([]byte{0x83, 0x00}, uint16(65535), "badop")
	f.Add([]byte{0x88, 126, 0x00, 0x80}, uint16(1000), "ctrl-too-big")

	const testLimit = 4096

	f.Fuzz(func(t *testing.T, data []byte, code uint16, reason string) {
		if len(data) > 16384 {
			data = data[:16384]
		}
		if len(reason) > 512 {
			reason = reason[:512]
		}

		// Single-shot feed
		r1 := NewWSReader(testLimit)
		r1.Feed(data)
		msgs1, err1 := r1.Messages()
		if err1 == nil {
			for _, m := range msgs1 {
				switch m.Opcode {
				case WSOpText, WSOpBinary, WSOpClose, WSOpPing, WSOpPong:
				default:
					t.Fatalf("WSReader emitted invalid opcode 0x%x", m.Opcode)
				}
				if len(m.Payload) > testLimit {
					t.Fatalf("WSReader emitted payload len %d > limit %d", len(m.Payload), testLimit)
				}
				if m.Opcode >= 8 && len(m.Payload) > 125 {
					t.Fatalf("WSReader emitted control frame len %d > 125", len(m.Payload))
				}
			}
		}

		// Chunked feed (3-byte chunks) must produce identical validity and messages.
		r2 := NewWSReader(testLimit)
		var msgs2 []WSMessage
		var err2 error
		for i := 0; i < len(data); i += 3 {
			end := i + 3
			if end > len(data) {
				end = len(data)
			}
			r2.Feed(data[i:end])
			ms, err := r2.Messages()
			if err != nil {
				err2 = err
				break
			}
			msgs2 = append(msgs2, ms...)
		}
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("single-shot err=%v vs chunked err=%v", err1, err2)
		}
		if err1 == nil {
			if len(msgs1) != len(msgs2) {
				t.Fatalf("single-shot msgs=%d vs chunked msgs=%d", len(msgs1), len(msgs2))
			}
			for i := range msgs1 {
				if msgs1[i].Opcode != msgs2[i].Opcode || !bytes.Equal(msgs1[i].Payload, msgs2[i].Payload) {
					t.Fatalf("message[%d] mismatch between single-shot and chunked feed", i)
				}
			}
		}

		// EncodeWSClosePayload invariants
		closeBody := EncodeWSClosePayload(code, reason)
		if len(closeBody) < 2 || len(closeBody) > 122 {
			t.Fatalf("EncodeWSClosePayload len=%d outside [2, 122]", len(closeBody))
		}
		if got := binary.BigEndian.Uint16(closeBody[:2]); got != code {
			t.Fatalf("EncodeWSClosePayload code=%d, want %d", got, code)
		}
		if utf8.ValidString(reason) && !utf8.Valid(closeBody[2:]) {
			t.Fatalf("EncodeWSClosePayload broke valid UTF-8 reason %q -> %x", reason, closeBody[2:])
		}
	})
}

type fakeConn struct {
	net.Conn
	r *bytes.Reader
}

func (c *fakeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *fakeConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *fakeConn) Close() error                { return nil }

// FuzzRelayUpgradeAndRetryAfter fuzzes HTTP WebSocket upgrade header parsing,
// refusal body parsing (Content-Length / chunked / EOF), and Retry-After / IMF-fixdate parsing.
// Invariants:
//   - never panics
//   - RetryAfterSeconds when ok==true always returns finite value in [1, 300]
//   - parseIMFFixdate round-trips exact http.TimeFormat when ok==true
//   - relayRefusal always returns non-nil *RelayError with non-empty Code
func FuzzRelayUpgradeAndRetryAfter(f *testing.F) {
	f.Add([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nrest"), "30", 503, `{"error":{"code":"relay_busy","details":{"retry_after_s":15}}}`)
	f.Add([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 120\r\n\r\n"), "Sun, 06 Nov 1994 08:49:37 GMT", 429, `{"error":{"code":"rate_limited"}}`)
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "1e309", 502, `{"error":{"code":"bad_token"}}`)
	f.Add([]byte("GARBAGE\r\n\r\n"), "-0.0", 500, "not-json")
	f.Add([]byte(""), "Inf", 504, "")

	refNow := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, rawHead []byte, retryVal string, status int, body string) {
		if len(rawHead) > RelayHeadMax+1024 {
			rawHead = rawHead[:RelayHeadMax+1024]
		}
		if len(retryVal) > 256 {
			retryVal = retryVal[:256]
		}
		if len(body) > 8192 {
			body = body[:8192]
		}

		// Upgrade head parsing
		_, hdrs, rest, err := readUpgradeHead(bytes.NewReader(rawHead))
		if err == nil && hdrs == nil {
			t.Fatal("readUpgradeHead returned nil headers with nil error")
		}
		_ = rest

		// RetryAfterSeconds invariants for string and json.Number
		if sec, ok := RetryAfterSeconds(retryVal, refNow); ok {
			if math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 1 || sec > 300 {
				t.Fatalf("RetryAfterSeconds(%q) = %v, out of [1, 300]", retryVal, sec)
			}
		}
		if sec, ok := RetryAfterSeconds(json.Number(retryVal), refNow); ok {
			if math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 1 || sec > 300 {
				t.Fatalf("RetryAfterSeconds(json.Number(%q)) = %v, out of [1, 300]", retryVal, sec)
			}
		}

		// parseIMFFixdate round-trip invariant
		if ts, ok := parseIMFFixdate(retryVal); ok {
			if ts.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") != retryVal {
				t.Fatalf("parseIMFFixdate(%q) did not round-trip canonical format", retryVal)
			}
		}

		// relayRefusal with chunked and content-length headers
		for _, hdr := range []map[string]string{
			{"content-type": "application/json", "retry-after": retryVal, "content-length": "64"},
			{"content-type": "application/json", "retry-after": retryVal, "transfer-encoding": "chunked"},
			{"content-type": "text/plain", "date": retryVal},
		} {
			fc := &fakeConn{r: bytes.NewReader([]byte(body))}
			re := relayRefusal(fc, status, hdr, nil)
			if re == nil || re.Code == "" {
				t.Fatalf("relayRefusal returned nil or empty code for status=%d", status)
			}
			if re.Envelope && !meshErrCodeRe.MatchString(re.Code) {
				t.Fatalf("relayRefusal marked Envelope=true for invalid code %q", re.Code)
			}
		}

		// readUpgradeHead with EOF never panics
		_, _, _, _ = readUpgradeHead(io.LimitReader(bytes.NewReader(rawHead), int64(len(rawHead)/2)))
	})
}
