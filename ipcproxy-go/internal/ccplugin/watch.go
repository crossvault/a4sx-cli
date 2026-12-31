package ccplugin

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	watchPollInterval    = 2 * time.Second
	watchRestartInterval = 30 * time.Second
	watchReconnectGap    = 200 * time.Millisecond
	watchReadTimeout     = 5 * time.Second
	watchLaunchInterval  = 5 * time.Second // a connected watch looks this often whether its session is a launched cell
	watchLineMax         = 150
	watchReadMax         = 1 << 20
	watchPreviewChars    = 80
)

var (
	watchTypeRe = regexp.MustCompile(`\A[A-Za-z0-9._-]{1,40}\z`)
)

// RunWatch implements `cc-plugin watch`, streaming ASCII JSON lines to stdout until
// replaced, stdout closes, or the host/parent process exits.
func RunWatch(stdout io.Writer) int {
	host, ok := FindClaudeHost()
	if !ok {
		return 0
	}
	parentGone, closeParent := parentGoneFunc()
	defer closeParent()

	gone := func() bool {
		return !ProcLive(host.PID, host.Start) || parentGone()
	}

	said := map[string]string{}
	tried := map[string]time.Time{}
	keptOut := map[string]bool{} // instance ids whose "it isn't used in this session" was said
	for {
		if gone() {
			return 0
		}
		_, b, bound := resolveBinding(host)
		if !bound || b == nil {
			if sid := resolveSessionID(host); sid != "" {
				if notice, ok := ccattach.ConsumeForgottenNotice(AttachRoot(), sid); ok {
					if err := emitWatchLine(stdout, makeStatusLine(notice, TextDetails)); err != nil {
						return 0
					}
				}
			}
			if sleepOrGone(watchPollInterval, gone) {
				return 0
			}
			continue
		}
		iid := strField(b, "instance_id")
		cell := meshClean(b["cell"], 64)
		st, ok := loadProxyState(iid)
		if !ok {
			if StartProxyFunc != nil {
				now := time.Now()
				if last, exists := tried[iid]; !exists || now.Sub(last) >= watchRestartInterval {
					tried[iid] = now
					StartProxyFunc(iid)
					if StartProxyFailed() && said[iid] != "not started" {
						said[iid] = "not started" // once: without it the chat waits for a cell that can't come
						if err := emitWatchLine(stdout, makeStatusLine(fmtText(TextWNotStarted, "cell", cell, "prog", earlyProg()), TextDetails)); err != nil {
							return 0
						}
					}
				}
			}
			if sleepOrGone(watchPollInterval, gone) {
				return 0
			}
			continue
		}
		code, conn, br, err := openWatchStream(st, host)
		if err != nil {
			if sleepOrGone(watchPollInterval, gone) {
				return 0
			}
			continue
		}
		if code != 200 {
			_ = conn.Close()
			if sleepOrGone(watchPollInterval, gone) {
				return 0
			}
			continue
		}
		if said[iid] != "connected" && said[iid] != "removed" {
			r0 := queryStatus(st, host, 2*time.Second)
			if removed := removedCellText(b, r0, cellRemovedCheckS); removed != "" {
				said[iid] = "removed"
				if err := emitWatchLine(stdout, makeStatusLine(removed, TextDetails)); err != nil {
					_ = conn.Close()
					return 0
				}
			} else {
				why := meshWhy(r0)
				said[iid] = "connected"
				if err := emitWatchLine(stdout, makeStatusLine(fmtText(TextWConnected, "cell", cell), TextDetails)); err != nil {
					_ = conn.Close()
					return 0
				}
				if why != "" {
					if err := emitWatchLine(stdout, makeStatusLine(fmtText(TextMeshStopped, "cell", cell, "why", why), TextDetails)); err != nil {
						_ = conn.Close()
						return 0
					}
				}
			}
		}

		kept := ""
		ended := pumpWatchStream(conn, br, stdout, gone, func() bool {
			if launch := findLaunchCell(host); launch != nil {
				if own, other, differs := otherCell(launch, b); differs {
					kept = fmtText(TextWKeptOut, "own", own, "other", other)
				}
			}
			return kept != ""
		})
		_ = conn.Close()

		switch ended {
		case "exit":
			return 0
		case "replaced":
			return 0
		case "rebound":
			said[iid] = "rebound"
			if err := emitWatchLine(stdout, makeStatusLine(fmtText(TextWRebound, "cell", cell), TextDetails)); err != nil {
				return 0
			}
		case "stopped":
			if said[iid] == "connected" {
				said[iid] = "stopped"
				if err := emitWatchLine(stdout, makeStatusLine(fmtText(TextWStopped, "cell", cell, "prog", earlyProg()), TextDetails)); err != nil {
					return 0
				}
			}
		case "unbound":
			// transient miss: reconnect quietly without repeating connected
		case "launched": // from here on resolveBinding finds no cell for this session
			if !keptOut[iid] {
				keptOut[iid] = true
				if err := emitWatchLine(stdout, makeStatusLine(kept, TextDetails)); err != nil {
					return 0
				}
			}
		}
		if sleepOrGone(watchReconnectGap, gone) {
			return 0
		}
	}
}

func sleepOrGone(d time.Duration, gone func() bool) bool {
	deadline := time.Now().Add(d)
	for {
		if gone() {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		step := 100 * time.Millisecond
		if rem < step {
			step = rem
		}
		time.Sleep(step)
	}
}

func openWatchStream(st *proxyState, host HostIdentity) (int, net.Conn, *bufio.Reader, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", st.Port)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return 0, nil, nil, err
	}
	origin := "manual"
	if os.Getenv("CLAUDE_PLUGIN_ROOT") != "" {
		origin = "plugin"
	}
	var req strings.Builder
	req.WriteString("GET /v1/watch HTTP/1.1\r\n")
	req.WriteString("Host: " + addr + "\r\n")
	req.WriteString("Authorization: Bearer " + st.Token + "\r\n")
	if host.Valid() {
		req.WriteString("X-A4sx-Host: " + host.Header() + "\r\n")
	}
	req.WriteString("X-A4sx-Watch-Origin: " + origin + "\r\n")
	req.WriteString("Connection: close\r\n\r\n")

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return 0, nil, nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return 0, nil, nil, err
	}
	parts := strings.Fields(statusLine)
	code := 0
	if len(parts) >= 2 {
		code, _ = strconv.Atoi(parts[1])
	}
	headerBytes := len(statusLine)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return 0, nil, nil, err
		}
		headerBytes += len(line)
		if headerBytes > 16384 {
			_ = conn.Close()
			return 0, nil, nil, errors.New("header_too_large")
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return code, conn, br, nil
}

// pumpWatchStream prints the proxy's lines until the stream ends, and says why it did. launched: whether the session is
// certainly another, launched cell now; the proxy is then told to stop, and what it sent before is still read.
func pumpWatchStream(conn net.Conn, br *bufio.Reader, stdout io.Writer, gone, launched func() bool) string {
	var buf []byte
	leaving, look := false, time.Now().Add(watchLaunchInterval)
	for {
		if !time.Now().Before(look) {
			if leaving {
				return "launched" // the proxy didn't close its end in time
			}
			look = time.Now().Add(watchLaunchInterval)
			if leaving = launched(); leaving {
				if c, ok := conn.(interface{ CloseWrite() error }); !ok || c.CloseWrite() != nil {
					return "launched"
				}
			}
		}
		_ = conn.SetReadDeadline(time.Now().Add(min(watchReadTimeout, time.Until(look))))
		frag, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(buf)+len(frag) <= watchReadMax {
				buf = append(buf, frag...)
			} else {
				buf = buf[:0]
			}
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if len(frag) > 0 && len(buf)+len(frag) <= watchReadMax {
					buf = append(buf, frag...)
				}
				if gone() {
					return "exit"
				}
				continue
			}
			if len(frag) > 0 {
				buf = append(buf, frag...)
				if ended, done := processWatchLine(buf, stdout); done {
					return endedOr(ended, leaving)
				}
			}
			return endedOr("stopped", leaving)
		}
		buf = append(buf, frag...)
		line := buf
		buf = buf[:0]
		if ended, done := processWatchLine(line, stdout); done {
			return endedOr(ended, leaving)
		}
	}
}

// endedOr is why the stream ended, or "launched" when this watch is leaving; a newer watch or a closed stdout still wins.
func endedOr(ended string, leaving bool) string {
	if leaving && ended != "exit" && ended != "replaced" {
		return "launched"
	}
	return ended
}

func objStr(o pyjson.Obj, k string) string {
	v, ok := o.Get(k)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func processWatchLine(line []byte, stdout io.Writer) (string, bool) {
	v, err := pyjson.LoadsOrdered(line)
	if err != nil {
		return "", false
	}
	o, ok := v.(pyjson.Obj)
	if !ok {
		return "", false
	}
	if objStr(o, "type") == "a4sx.ctl" {
		code := objStr(o, "code")
		switch code {
		case "rebound", "unbound", "replaced":
			return code, true
		default:
			return "stopped", true
		}
	}
	out := formatNoticeLineObj(formatWatchLineObj(o))
	if err := emitWatchLine(stdout, out); err != nil {
		return "exit", true
	}
	return "", false
}

func emitWatchLine(w io.Writer, obj any) error {
	_, err := io.WriteString(w, pyjson.Compact(obj)+"\n")
	return err
}

func watchLineLen(obj any) int {
	return len(pyjson.Compact(obj))
}

func makeStatusLine(text, pointer string) pyjson.Obj {
	line := pyjson.Obj{
		{K: "type", V: "a4sx.status"},
		{K: "authority", V: "a4sx"},
		{K: "text", V: text},
	}
	if watchLineLen(line) < watchLineMax {
		return line
	}
	return pyjson.Obj{
		{K: "type", V: "a4sx.status"},
		{K: "authority", V: "a4sx"},
		{K: "text", V: pointer},
	}
}

func msgRef(msgID string) string {
	sum := sha256.Sum256([]byte(msgID))
	return hex.EncodeToString(sum[:])[:12]
}

func fromShort(name string) string {
	sum := sha256.Sum256([]byte(name))
	runes := []rune(name)
	prefix := name
	if len(runes) > 34 {
		prefix = string(runes[:34])
	}
	return prefix + "…" + hex.EncodeToString(sum[:])[:6]
}

func previewBody(body string, n int) string {
	runes := []rune(body)
	if len(runes) <= n {
		return body
	}
	cut := string(runes[:n])
	if amp := strings.LastIndex(cut, "&"); amp != -1 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	for {
		idx := strings.LastIndex(cut, "\n")
		if idx < 0 {
			break
		}
		tail := strings.TrimRightFunc(cut[idx+1:], unicode.IsSpace)
		if tail != "" && tail != ">" {
			break
		}
		cut = cut[:idx]
	}
	return strings.TrimRightFunc(cut, unicode.IsSpace) + "…"
}

// appendPreview puts the preview into base, before what only a machine reads (note, msg_id).
func appendPreview(base pyjson.Obj, preview string) pyjson.Obj {
	out := make(pyjson.Obj, 0, len(base)+1)
	at := len(base)
	for i, kv := range base {
		if kv.K == "note" || kv.K == "msg_id" {
			at = i
			break
		}
	}
	out = append(append(out, base[:at]...), pyjson.KV{K: "preview", V: preview})
	return append(out, base[at:]...)
}

// formatWatchLineObj preserves exact Python key order (S5) for all 3 tiers and passthrough lines.
func formatWatchLineObj(m pyjson.Obj) pyjson.Obj {
	rawBody, okB := m.Get("body")
	body, hasBody := rawBody.(string)
	if objStr(m, "type") != "a4sx.peer_message" || !okB || !hasBody {
		return m
	}
	if watchLineLen(m) < watchLineMax {
		return m
	}
	mid := objStr(m, "msg_id")
	stored := idRe.MatchString(mid)
	sender, _ := m.Get("from")
	typ, _ := m.Get("type")

	fit := func(base pyjson.Obj) (pyjson.Obj, bool) {
		if watchLineLen(appendPreview(base, "")) >= watchLineMax {
			if watchLineLen(base) < watchLineMax {
				return base, true
			}
			return nil, false
		}
		for n := watchPreviewChars; n > 0; n-- {
			pv := previewBody(body, n)
			cand := appendPreview(base, pv)
			if watchLineLen(cand) < watchLineMax {
				return cand, true
			}
		}
		return base, true
	}

	froms := []any{sender}
	if s, ok := sender.(string); ok {
		sh := fromShort(s)
		if watchLineLen(pyjson.Obj{{K: "f", V: sh}}) < watchLineLen(pyjson.Obj{{K: "f", V: s}}) {
			froms = append(froms, sh)
		}
	}

	// Tier 2: compact form — exact Python key order: from, type, authority, body, [msg_id]
	for _, frm := range froms {
		compact := pyjson.Obj{
			{K: "from", V: frm},
			{K: "type", V: typ},
			{K: "authority", V: "none"},
			{K: "body", V: body},
		}
		if stored {
			compact = append(compact, pyjson.KV{K: "msg_id", V: msgRef(mid)})
		}
		if watchLineLen(compact) < watchLineMax {
			return compact
		}
	}

	// Tier 3: short form — exact Python key order: from, type, [preview], note, msg_id
	for _, frm := range froms {
		if !stored {
			if got, ok := fit(pyjson.Obj{{K: "from", V: frm}, {K: "type", V: typ}}); ok {
				return got
			}
			continue
		}
		for _, note := range []string{TextLongNote, TextLongNoteShort} {
			base := pyjson.Obj{
				{K: "from", V: frm},
				{K: "type", V: typ},
				{K: "note", V: note},
				{K: "msg_id", V: msgRef(mid)},
			}
			got, ok := fit(base)
			if ok && (note == TextLongNoteShort || objStr(got, "preview") != "") {
				return got
			}
		}
	}
	return pyjson.Obj{
		{K: "from", V: froms[len(froms)-1]},
		{K: "type", V: typ},
		{K: "text", V: TextDetailsDiag},
	}
}

// formatNoticeLineObj is amdx's _cca_notice_line: a notice whose line would be too long says its short form (made by
// the proxy, never shown beside the full text), or without one only TextDetailsDiag; its full text is kept.
func formatNoticeLineObj(m pyjson.Obj) pyjson.Obj {
	notice, short := objStr(m, "type") == "a4sx.notice", ""
	if _, ok := m.Get("short"); notice && ok {
		short = objStr(m, "short")
		rest := make(pyjson.Obj, 0, len(m))
		for _, kv := range m {
			if kv.K != "short" {
				rest = append(rest, kv)
			}
		}
		m = rest
	}
	if watchLineLen(m) < watchLineMax {
		return m
	}
	if notice {
		keepNotice(objStr(m, "text"), objStr(m, "to"))
		if short != "" && !strings.Contains(short, "\n") {
			line := pyjson.Obj{{K: "text", V: short}, {K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}}
			if watchLineLen(line) < watchLineMax {
				return line
			}
		}
		return pyjson.Obj{
			{K: "text", V: TextDetailsDiag},
			{K: "type", V: "a4sx.notice"},
			{K: "authority", V: "a4sx"},
		}
	}
	t := objStr(m, "type")
	if !watchTypeRe.MatchString(t) {
		t = "a4sx.notice"
	}
	return pyjson.Obj{
		{K: "type", V: t},
		{K: "authority", V: "a4sx"},
		{K: "text", V: TextDetailsDiag},
	}
}

func keepNotice(text, cell string) {
	d, err := EnsureAttachDir()
	if err != nil {
		return
	}
	p := filepath.Join(d, noticesFileName)
	_ = withAttachLock(d, endLockWait*10, func() error {
		doc := readAttachJSON(p)
		rawRows, _ := doc["notices"].([]any)
		var rows []map[string]any
		for _, x := range rawRows {
			if r, ok := x.(map[string]any); ok {
				if _, okT := r["text"].(string); okT {
					rows = append(rows, r)
				}
			}
		}
		if len(text) > 4096 {
			cut := 4096
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			text = text[:cut]
		}
		var cellVal any
		if cell != "" {
			cellVal = cell
		}
		rows = append(rows, map[string]any{"at": nowISO(), "cell": cellVal, "text": text})
		counts := map[string]int{}
		keepRev := make([]map[string]any, 0, len(rows))
		for i := len(rows) - 1; i >= 0; i-- {
			c := strField(rows[i], "cell")
			if counts[c] < noticesKeep {
				counts[c]++
				keepRev = append(keepRev, rows[i])
			}
		}
		kept := make([]any, 0, len(keepRev))
		for i := len(keepRev) - 1; i >= 0; i-- {
			kept = append(kept, keepRev[i])
		}
		if len(kept) > noticesKeep*16 {
			kept = kept[len(kept)-noticesKeep*16:]
		}
		return writeAttachJSON(p, pyjson.Obj{
			{K: "v", V: 1},
			{K: "notices", V: kept},
		})
	})
}
