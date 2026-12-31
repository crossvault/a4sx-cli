package supportbundle

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const startMark = "a4sx-proxy-start"

// ScanProxyLogs aggregates proxy.log events from at most MaxLogFiles paths using
// bounded MaxTailBytes (256 KiB) reads without following symlinks or reparse points.
// Raw lines, peers, names, msg_ids, and per-line timestamps are never retained.
func ScanProxyLogs(paths []string, now time.Time) ProxyLogHistogram {
	h := ProxyLogHistogram{
		Events:            map[string]EventBucket{},
		HTTPStatusBuckets: map[string]int{},
		ErrorReasonCodes:  map[ErrorClass]int{},
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	eventAges := map[string]time.Duration{}
	seenCount := 0
	for _, path := range paths {
		if seenCount >= MaxLogFiles {
			break
		}
		if strings.TrimSpace(path) == "" {
			continue
		}
		seenCount++

		data, truncated, err := readTailNoFollow(path, MaxTailBytes)
		if err != nil {
			h.FilesUnreadable++
			continue
		}
		h.FilesScanned++
		if len(data) == 0 {
			continue
		}

		lines := bytes.Split(data, []byte("\n"))
		if truncated && len(lines) > 0 {
			lines = lines[1:] // drop partial leading line
		}

		for _, raw := range lines {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 {
				continue
			}
			// Handle plain-text attached start mark lines (e.g. "2026-12-25T10:00:00Z a4sx-proxy-start").
			if bytes.HasSuffix(trimmed, []byte(" "+startMark)) || bytes.Equal(trimmed, []byte(startMark)) {
				h.LinesParsed++
				var age time.Duration = -1
				if sp := bytes.IndexByte(trimmed, ' '); sp > 0 {
					if ts, err := time.Parse("2006-01-02T15:04:05Z", string(trimmed[:sp])); err == nil {
						age = now.Sub(ts)
						if age < 0 {
							age = 0
						}
					}
				}
				recordEvent(&h, eventAges, startMark, age)
				continue
			}

			if trimmed[0] != '{' {
				h.LinesSkipped++
				continue
			}

			var rec map[string]any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&rec); err != nil {
				h.LinesSkipped++
				continue
			}
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				h.LinesSkipped++
				continue
			}

			ev, ok := rec["ev"].(string)
			if !ok || strings.TrimSpace(ev) == "" {
				h.LinesSkipped++
				continue
			}
			h.LinesParsed++

			age := parseEventAge(rec["t"], now)
			if EventAllowlist[ev] {
				recordEvent(&h, eventAges, ev, age)
			} else {
				h.OtherUnknownCount++
			}

			// Aggregate HTTP status codes into safe buckets.
			if code, ok := parseHTTPStatus(rec["http"]); ok {
				h.HTTPStatusBuckets[httpStatusBucket(code)]++
			} else if code, ok := parseHTTPStatus(rec["status"]); ok {
				h.HTTPStatusBuckets[httpStatusBucket(code)]++
			}

			// Classify error/reason fields strictly via MapErrorClass; discard raw text immediately.
			for _, field := range []string{"reason", "error", "code", "why"} {
				if s, ok := rec[field].(string); ok && strings.TrimSpace(s) != "" {
					cls := MapErrorClass(s)
					if cls != ErrNone && cls != ErrOK && cls != ErrUnknown {
						h.ErrorReasonCodes[cls]++
					}
				}
			}
		}
	}

	return h
}

func recordEvent(h *ProxyLogHistogram, eventAges map[string]time.Duration, ev string, age time.Duration) {
	b := h.Events[ev]
	b.Count++
	if prev, ok := eventAges[ev]; !ok {
		if age >= 0 {
			eventAges[ev] = age
			b.LastSeenBucket = BucketLastSeen(age)
		} else {
			b.LastSeenBucket = ">=24h"
		}
	} else if age >= 0 && age < prev {
		eventAges[ev] = age
		b.LastSeenBucket = BucketLastSeen(age)
	}
	h.Events[ev] = b
}

func parseEventAge(v any, now time.Time) time.Duration {
	if v == nil {
		return -1
	}
	var sec float64
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return -1
		}
		sec = f
	case float64:
		sec = x
	case string:
		if ts, err := time.Parse(time.RFC3339, x); err == nil {
			d := now.Sub(ts)
			if d < 0 {
				return 0
			}
			return d
		}
		return -1
	default:
		return -1
	}
	if sec <= 0 || sec > 1e12 {
		return -1
	}
	ts := time.Unix(int64(sec), 0).UTC()
	d := now.Sub(ts)
	if d < 0 {
		return 0
	}
	return d
}

func parseHTTPStatus(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	var n int64
	switch x := v.(type) {
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			return 0, false
		}
		n = i
	case float64:
		n = int64(x)
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, false
		}
		n = i
	default:
		return 0, false
	}
	if n < 100 || n > 599 {
		return 0, false
	}
	return int(n), true
}

func httpStatusBucket(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code == 401, code == 403, code == 407, code == 429:
		return strconv.Itoa(code)
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500 && code < 600:
		return "5xx"
	default:
		return "other"
	}
}

func readTailNoFollow(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false, io.ErrUnexpectedEOF
	}
	size := fi.Size()
	truncated := false
	if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, io.SeekStart); err != nil {
			return nil, false, err
		}
		truncated = true
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return data, truncated, nil
}
