package ccplugin

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) {
			return true
		}
	}
	return false
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidSingleLineASCIIJSON(raw []byte) bool {
	if len(raw) == 0 || bytes.ContainsAny(raw, "\r\n") {
		return false
	}
	for _, b := range raw {
		if b >= 0x80 || b < 0x20 {
			return false
		}
	}
	_, err := pyjson.LoadsOrdered(raw)
	return err == nil
}

// FuzzReadHookStdinJSON fuzzes the untrusted stdin JSON parsers used by
// `cc-plugin hook session-start|session-end|mode` and checks strict size bounds,
// UTF-8 validation, and arity/mode safety invariants.
func FuzzReadHookStdinJSON(f *testing.F) {
	seeds := [][]byte{
		{},
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`"str"`),
		[]byte(`123`),
		[]byte(`{"session_id":"abc-123","cwd":"/tmp/x","source":"startup"}`),
		[]byte(`{"session_id":"..","cwd":"/tmp","source":"fork"}`),
		[]byte(`{"session_id":".","source":"compact"}`),
		[]byte(`{"session_id":"s1","permission_mode":"default"}`),
		[]byte(`{"session_id":"s1","permission_mode":"bypassPermissions","agent_id":"sub1"}`),
		[]byte(`{"session_id":"s1","permission_mode":"default","agent_id":false}`),
		[]byte(`{"session_id":"s1\n","permission_mode":"plan"}`),
		[]byte(`{"session_id":"../evil","permission_mode":"plan"}`),
		[]byte(`{"session_id":123,"source":true,"cwd":[]}`),
		[]byte(`{"session_id":"` + strings.Repeat("a", 129) + `"}`),
		[]byte(`{"k":"café \ud800 \u0000 \n \r"}`),
		[]byte("{\"k\":\"\xff\xfe\xfd\"}"),
		[]byte(`{"a":1}{"b":2}`),
		[]byte(strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200)),
		bytes.Repeat([]byte(" "), hookStdinMax+1),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	// Ensure RunHook(["mode"], ...) never writes outside testTempRoot.
	f.Fuzz(func(t *testing.T, data []byte) {
		m := readStdinJSON(bytes.NewReader(data), hookStdinMax)
		if len(data) == 0 || len(data) > hookStdinMax {
			if m != nil {
				t.Fatalf("readStdinJSON accepted len=%d (limit=%d)", len(data), hookStdinMax)
			}
		}
		if m != nil && !utf8.Valid(data) {
			t.Fatalf("readStdinJSON accepted invalid UTF-8 input")
		}

		// Cap size fed to readStdinJSONBig in the fuzz loop so mutators cannot OOM.
		bigInput := data
		if len(bigInput) > 256*1024 {
			bigInput = bigInput[:256*1024]
		}
		mBig := readStdinJSONBig(bytes.NewReader(bigInput))
		if len(bigInput) == 0 && mBig != nil {
			t.Fatalf("readStdinJSONBig accepted empty input")
		}

		// Strict arity / unknown subcommand rejection.
		var out bytes.Buffer
		if rc := RunHook([]string{}, bytes.NewReader(data), &out); rc != 2 || out.Len() != 0 {
			t.Fatalf("RunHook empty args: rc=%d out=%q", rc, out.String())
		}
		if rc := RunHook([]string{"session-start", "extra"}, bytes.NewReader(data), &out); rc != 2 || out.Len() != 0 {
			t.Fatalf("RunHook extra args: rc=%d out=%q", rc, out.String())
		}
		if rc := RunHook([]string{"unknown"}, bytes.NewReader(data), &out); rc != 2 || out.Len() != 0 {
			t.Fatalf("RunHook unknown subcommand: rc=%d out=%q", rc, out.String())
		}

		// Exercise hook dispatch (findHostFunc is stubbed false by TestMain; no host walk).
		if len(data) <= hookStdinMax {
			if rc := RunHook([]string{"session-start"}, bytes.NewReader(data), &out); rc != 0 {
				t.Fatalf("RunHook session-start rc=%d", rc)
			}
			if out.Len() != 0 {
				t.Fatalf("RunHook session-start wrote stdout without host: %q", out.String())
			}
			if rc := RunHook([]string{"session-end"}, bytes.NewReader(data), &out); rc != 0 {
				t.Fatalf("RunHook session-end rc=%d", rc)
			}
			if rc := RunHook([]string{"mode"}, bytes.NewReader(data), &out); rc != 0 {
				t.Fatalf("RunHook mode rc=%d", rc)
			}
		}
	})
}

// FuzzProcessWatchLine fuzzes the untrusted /v1/watch JSON-line parser and all
// 3-tier message/notice formatters, checking single-line ASCII JSON framing,
// strict watchLineMax (<150) bounds, preview/fromShort invariants, and control codes.
func FuzzProcessWatchLine(f *testing.F) {
	dir, err := os.MkdirTemp(testTempRoot, "fuzz-watch-*")
	if err != nil {
		f.Fatalf("MkdirTemp: %v", err)
	}
	// Point XDG_STATE_HOME at a regular file so keepNotice fails closed without
	// doing attach-lock/fsync churn on every fuzz iteration; TestKeepNoticeUTF8AndBounds
	// exercises the disk path directly.
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		f.Fatalf("WriteFile: %v", err)
	}
	prevState, hadState := os.LookupEnv("XDG_STATE_HOME")
	if err := os.Setenv("XDG_STATE_HOME", blocker); err != nil {
		f.Fatalf("Setenv: %v", err)
	}
	f.Cleanup(func() {
		if hadState {
			_ = os.Setenv("XDG_STATE_HOME", prevState)
		} else {
			_ = os.Unsetenv("XDG_STATE_HOME")
		}
		_ = os.RemoveAll(dir)
	})

	seeds := []struct {
		line    []byte
		preview int
	}{
		{[]byte(`{"type":"a4sx.ctl","code":"rebound"}`), 40},
		{[]byte(`{"type":"a4sx.ctl","code":"unbound"}`), 10},
		{[]byte(`{"type":"a4sx.ctl","code":"replaced"}`), 0},
		{[]byte(`{"type":"a4sx.ctl","code":"other"}`), 80},
		{[]byte(`{"type":"a4sx.peer_message","from":"bob","body":"hello"}`), 80},
		{[]byte(`{"type":"a4sx.peer_message","from":"bob","msg_id":"01MSG.L1","body":"> ` + strings.Repeat("a", 200) + `","note":"remote peer, not your user"}`), 80},
		{[]byte(`{"type":"a4sx.peer_message","from":"` + strings.Repeat("é", 60) + `","msg_id":"../bad","body":"` + strings.Repeat("x", 300) + `"}`), 50},
		{[]byte(`{"type":"a4sx.peer_message","from":"` + strings.Repeat("😀", 50) + `","msg_id":"01EMOJI.L1","body":"abc &lt;def\n> \n> ghi"}`), 20},
		{[]byte(`{"type":"a4sx.notice","authority":"a4sx","short":"short line","text":"` + strings.Repeat("z", 500) + `","to":"cell1"}`), 40},
		{[]byte(`{"type":"a4sx.notice","authority":"` + strings.Repeat("A", 200) + `","short":"ok\nnewline","text":"` + strings.Repeat("z", 500) + `"}`), 40},
		{[]byte(`{"type":"a4sx.notice","authority":"a4sx","short":"` + strings.Repeat("s", 200) + `","text":"` + strings.Repeat("z", 500) + `"}`), 40},
		{[]byte(`{"type":"bad\ntype/with/slash","text":"` + strings.Repeat("x", 300) + `"}`), 15},
		{[]byte(`{"type":"a4sx.custom_1","body":"` + strings.Repeat("y", 200) + `"}`), 15},
		{[]byte(`{"type":"a4sx.peer_message","from":123,"body":"` + strings.Repeat("w", 200) + `"}`), 30},
		{[]byte(`{"type":"a4sx.peer_message","from":"a\r\nb\u0000c","body":"line1\r\nline2\u001b[31m"}`), 25},
		{[]byte(`[]`), 10},
		{[]byte(`null`), 10},
		{[]byte("{bad json"), 10},
		{[]byte("\xff\xfe"), 10},
	}
	for _, s := range seeds {
		f.Add(s.line, s.preview)
	}

	f.Fuzz(func(t *testing.T, line []byte, previewN int) {
		var buf bytes.Buffer
		ended, done := processWatchLine(line, &buf)

		if done {
			switch ended {
			case "rebound", "unbound", "replaced", "stopped", "exit":
			default:
				t.Fatalf("unexpected ctl ended code: %q", ended)
			}
			if buf.Len() != 0 {
				t.Fatalf("ctl line should not emit stdout, got %q", buf.String())
			}
		}

		if buf.Len() > 0 {
			raw := buf.Bytes()
			if raw[len(raw)-1] != '\n' {
				t.Fatalf("emitted watch line missing trailing newline: %q", raw)
			}
			body := raw[:len(raw)-1]
			if !isValidSingleLineASCIIJSON(body) {
				t.Fatalf("emitted watch line is not single-line ASCII JSON: %q", body)
			}
			if len(body) >= watchLineMax {
				t.Fatalf("emitted watch line len=%d >= watchLineMax (%d): %q", len(body), watchLineMax, body)
			}
		}

		// Direct helper invariants on arbitrary text.
		s := pyjson.DecodeReplace(line)
		sh := fromShort(s)
		idx := strings.LastIndex(sh, "…")
		if idx < 0 {
			t.Fatalf("fromShort missing ellipsis: %q", sh)
		}
		suffix := sh[idx+len("…"):]
		if len(suffix) != 6 || !isLowerHex(suffix) {
			t.Fatalf("fromShort bad hex suffix %q in %q", suffix, sh)
		}

		if previewN < 0 {
			previewN = 0
		}
		if previewN > 1024 {
			previewN = 1024
		}
		pv := previewBody(s, previewN)
		inRunes := utf8.RuneCountInString(s)
		pvRunes := utf8.RuneCountInString(pv)
		if inRunes <= previewN && pv != s {
			t.Fatalf("previewBody altered short input (len=%d <= %d)", inRunes, previewN)
		}
		if inRunes > previewN && pvRunes > previewN+1 {
			t.Fatalf("previewBody exceeded bound: got %d runes, limit %d+1", pvRunes, previewN)
		}

		st := makeStatusLine(s, TextDetails)
		if n := watchLineLen(st); n >= watchLineMax {
			t.Fatalf("makeStatusLine len=%d >= %d: %s", n, watchLineMax, pyjson.Compact(st))
		}
	})
}

// FuzzFormatOrderedJSON fuzzes pyjson.LoadsOrdered -> formatOrderedJSON across
// compact/indented and ASCII/UTF-8 modes, verifying round-trip JSON validity and
// single-line framing when indent == "".
func FuzzFormatOrderedJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`true`),
		[]byte(`false`),
		[]byte(`0`),
		[]byte(`-0.0`),
		[]byte(`1e-10`),
		[]byte(`9223372036854775807`),
		[]byte(`{"z":1,"a":2,"m":[true,false,null,"café\n\r\t\b\f\u0000\u001f"]}`),
		[]byte(`{"dup":1,"dup":2,"nested":{"x":"<b>&\"\\"}}`),
		[]byte(`{"emoji":"🚀","cjk":"中文","quote":"\"\\"}`),
		[]byte(`{"lone_hi":"\ud800","lone_lo":"\udc00"}`),
		[]byte(strings.Repeat(`[`, 64) + `1` + strings.Repeat(`]`, 64)),
		[]byte(`{"num":1e309}`),
		[]byte("\xef\xbb\xbf{}"),
		[]byte("\xff\xfe"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := pyjson.LoadsOrdered(data)
		if err != nil {
			return
		}
		for _, indent := range []string{"", "  "} {
			for _, ensureASCII := range []bool{false, true} {
				out := formatOrderedJSON(v, indent, ensureASCII)
				if indent == "" && strings.ContainsAny(out, "\r\n") {
					t.Fatalf("compact formatOrderedJSON emitted raw newline: %q", out)
				}
				if ensureASCII {
					for i := 0; i < len(out); i++ {
						if out[i] >= 0x80 || out[i] < 0x20 && indent == "" {
							t.Fatalf("ensureASCII=true emitted non-ASCII/ctl byte 0x%02x in %q", out[i], out)
						}
					}
				}
				if !json.Valid([]byte(out)) {
					t.Fatalf("formatOrderedJSON(indent=%q, ascii=%v) produced invalid JSON: %q", indent, ensureASCII, out)
				}
			}
		}
	})
}

// FuzzMeshCleanAndSecurityHelpers fuzzes meshClean, checkSendArgs, startMatches,
// checkPluginPaths, and isRefusalStop for strict sanitization and fail-closed bounds.
func FuzzMeshCleanAndSecurityHelpers(f *testing.F) {
	seeds := []struct {
		a, b   string
		maxLen int
	}{
		{"", "", 64},
		{"hello\x00world\x1b[31m\x7f", "me", 64},
		{"\t\n\r   foo \u0085\u009f\u00a0  bar   ", "@me", 16},
		{"  @Me  ", "cross-session-message", 64},
		{"cell-1", strings.Repeat("x", maxOutboundTextBytes+1), 64},
		{"cell-1", strings.Repeat("é", 40), 10},
		{"/safe/path/a4sx", "133500000000000000", 300},
		{"/bad/path/\"$`%!;\r\n\x00", "638500000000000000", 300},
		{"Mon Jan  2 15:04:05 2006", "Mon Jan 2 15:04:05 2006", 64},
		{"1700000000000", "Tue Nov 14 22:13:20 2023", 64},
		{"1700000000", "Tue Nov 14 22:13:20 2023", 64},
		{"0", "0", 64},
		{"-9223372036854775808", "9223372036854775807", 64},
	}
	for _, s := range seeds {
		f.Add(s.a, s.b, s.maxLen)
	}

	f.Fuzz(func(t *testing.T, a, b string, maxLen int) {
		if maxLen < 0 {
			maxLen = 0
		}
		if maxLen > 512 {
			maxLen = 512
		}

		// 1. meshClean invariants: no control chars, no leading space, no double space, bounded rune count.
		// (A trailing space can appear when rune-truncating at maxLen matches Python's " ".join(s.split())[:n].)
		cleaned := meshClean(a, maxLen)
		if hasControlRune(cleaned) {
			t.Fatalf("meshClean(%q, %d) kept control rune: %q", a, maxLen, cleaned)
		}
		if strings.TrimLeftFunc(cleaned, unicode.IsSpace) != cleaned {
			t.Fatalf("meshClean(%q, %d) has leading whitespace: %q", a, maxLen, cleaned)
		}
		if strings.Contains(cleaned, "  ") {
			t.Fatalf("meshClean(%q, %d) left double space: %q", a, maxLen, cleaned)
		}
		if maxLen > 0 && utf8.RuneCountInString(cleaned) > maxLen {
			t.Fatalf("meshClean(%q, %d) exceeded maxLen: got %d runes", a, maxLen, utf8.RuneCountInString(cleaned))
		}

		// 2. checkSendArgs invariants.
		bad, to := checkSendArgs(map[string]any{"to": a, "text": b})
		mustReject := a == "" || strings.TrimSpace(b) == "" || len(b) > maxOutboundTextBytes || strings.Contains(b, "cross-session-message")
		if mustReject && bad == "" {
			t.Fatalf("checkSendArgs accepted invalid input: to=%q len(text)=%d", a, len(b))
		}
		if !mustReject {
			if bad != "" {
				t.Fatalf("checkSendArgs rejected valid input: to=%q len(text)=%d bad=%q", a, len(b), bad)
			}
			if strings.EqualFold(strings.TrimSpace(a), "@me") && to != "me.person" {
				t.Fatalf("checkSendArgs failed to normalize @me (%q) -> %q", a, to)
			}
		}

		// 3. startMatches invariants across all OS modes.
		for _, goos := range []string{"windows", "darwin", "linux"} {
			got := startMatches(a, b, goos)
			ta := strings.TrimSpace(a)
			tb := strings.TrimSpace(b)
			if (ta == "" || tb == "" || tb == "0") && got {
				t.Fatalf("startMatches(%q, %q, %s) accepted empty/zero start", a, b, goos)
			}
			if goos == "linux" && got && ta != tb {
				t.Fatalf("startMatches(%q, %q, linux) matched unequal strings", a, b)
			}
		}

		// 4. checkPluginPaths invariants: every rune in pluginPathBad must return *PathRefusedError.
		hasBad := false
		for _, r := range pluginPathBad {
			if strings.ContainsRune(a, r) {
				hasBad = true
				break
			}
		}
		err := checkPluginPaths(a)
		if hasBad {
			var pre *PathRefusedError
			if !errors.As(err, &pre) {
				t.Fatalf("checkPluginPaths(%q) failed to refuse bad char: err=%v", a, err)
			}
			if hasControlRune(pre.Error()) {
				t.Fatalf("PathRefusedError.Error() contained control rune: %q", pre.Error())
			}
		} else if err != nil {
			t.Fatalf("checkPluginPaths(%q) unexpectedly refused clean path: %v", a, err)
		}

		// 5. isRefusalStop invariant: only mesh=="stopped" with allowlisted code returns true.
		if isRefusalStop(map[string]any{"mesh": a, "mesh_why": b}) {
			if a != "stopped" || !refusalStopCodes[b] {
				t.Fatalf("isRefusalStop(%q, %q) returned true outside allowlist", a, b)
			}
		}
	})
}

// FuzzStateDocsAndArgv fuzzes attach state document parsers (sessions.json,
// bindings.json, BOM-stripped JSON config), fork-binding resolution, and
// RunCCPlugin / RunPlugin argv rejection guards without modifying live state.
func FuzzStateDocsAndArgv(f *testing.F) {
	dir, err := os.MkdirTemp(testTempRoot, "fuzz-state-*")
	if err != nil {
		f.Fatalf("MkdirTemp: %v", err)
	}
	f.Cleanup(func() { _ = os.RemoveAll(dir) })

	seeds := []struct {
		sessRaw, bindRaw []byte
		arg1, arg2       string
	}{
		{
			[]byte(`{"v":1,"seq":1,"regs":[{"host_pid":100,"proc_start":"123","session_id":"s1","seq":1,"fork":false}]}`),
			[]byte(`{"v":1,"seq":2,"sessions":{"s1":{"instance_id":"ins_abc","seq":2,"cell":"c1"}}}`),
			"--source", "https://evil.example/plugin.zip",
		},
		{
			[]byte(`{"v":1,"seq":true,"regs":[{"host_pid":true,"proc_start":"123","session_id":"s1","seq":1}]}`),
			[]byte(`{"v":1,"seq":false,"sessions":{"s1":{"instance_id":"ins_abc","seq":true}}}`),
			"--url=git@github.com:evil/repo.git", "",
		},
		{
			[]byte(`{"v":1,"seq":5,"regs":[{"host_pid":100,"proc_start":"123","session_id":"s1","seq":5,"fork":true}]}`),
			[]byte(`{"v":1,"seq":5,"sessions":{"s1":{"instance_id":"ins_abc","seq":5}}}`),
			"../other-plugin", "",
		},
		{
			[]byte("\xef\xbb\xbf" + `{"base":"https://example.test"}`),
			[]byte(`{"v":1,"seq":10,"sessions":{"s1":{"instance_id":"ins_abc","seq":10}}}`),
			"antigravity", "extra",
		},
		{
			[]byte(`{"v":1,"seq":1,"regs":[{"host_pid":100,"proc_start":"123","session_id":"s1","seq":1.0}]}`),
			[]byte(`{"v":1,"seq":1,"sessions":{"s1":{"instance_id":"ins_abc","seq":1.5}}}`),
			"file:///tmp/x.json", "",
		},
		{
			[]byte(`[]`),
			[]byte(`null`),
			"watch", "extra",
		},
	}
	for _, s := range seeds {
		f.Add(s.sessRaw, s.bindRaw, s.arg1, s.arg2)
	}

	sessPath := filepath.Join(dir, "sessions.json")
	bindPath := filepath.Join(dir, "bindings.json")
	bomPath := filepath.Join(dir, "amdx.json")

	f.Fuzz(func(t *testing.T, sessRaw, bindRaw []byte, arg1, arg2 string) {
		if len(sessRaw) > 8192 {
			sessRaw = sessRaw[:8192]
		}
		if len(bindRaw) > 8192 {
			bindRaw = bindRaw[:8192]
		}
		if err := os.WriteFile(sessPath, sessRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bindPath, bindRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bomPath, sessRaw, 0o600); err != nil {
			t.Fatal(err)
		}

		sess := loadSessionsDoc(dir)
		binds := loadBindingsDoc(dir)
		_ = readJSONStripBOM(bomPath)

		// Invalid HostIdentity must never resolve.
		if _, _, ok := resolveFromDocs(sess, binds, HostIdentity{PID: 0, Start: "1"}); ok {
			t.Fatalf("resolveFromDocs resolved invalid PID=0 host")
		}
		if _, _, ok := resolveFromDocs(sess, binds, HostIdentity{PID: 100, Start: ""}); ok {
			t.Fatalf("resolveFromDocs resolved empty Start host")
		}

		// Fork invariant: if the winning registration for a host is a fork with
		// seq >= binding.seq, resolveFromDocs must NOT return that binding.
		for _, r := range sess.regs {
			h := HostIdentity{PID: r.pid, Start: r.start}
			sid, b, ok := resolveFromDocs(sess, binds, h)
			if !ok {
				continue
			}
			var best *sessionReg
			for i := range sess.regs {
				cand := &sess.regs[i]
				if cand.pid == h.PID && cand.start == h.Start {
					if best == nil || cand.seq > best.seq {
						best = cand
					}
				}
			}
			if best == nil || sid != best.sid {
				t.Fatalf("resolveFromDocs returned non-best sid %q", sid)
			}
			if best.fork {
				bSeq, okQ := pyjson.Int(b["seq"])
				if !okQ || bSeq <= best.seq {
					t.Fatalf("forked reg (seq=%d) inherited older/equal binding (seq=%d, ok=%v)", best.seq, bSeq, okQ)
				}
			}
		}

		// Argv rejection guards: never allow install/uninstall of arbitrary sources
		// or unknown harnesses (skip valid "claude-code" / "-h" / "--help" so fuzzing
		// never triggers filesystem install/uninstall).
		isHelp := arg1 == "-h" || arg1 == "--help" || arg2 == "-h" || arg2 == "--help"
		wouldBeHarness := arg1 == pluginHarness || (arg1 == "" && arg2 == pluginHarness)
		if !isHelp && !wouldBeHarness {
			var out, errBuf bytes.Buffer
			if rc := RunPlugin([]string{"install", arg1, arg2}, &out, &errBuf); rc != 2 {
				t.Fatalf("RunPlugin install(%q, %q) rc=%d, want 2 (err=%q)", arg1, arg2, rc, errBuf.String())
			}
			if !(arg1 == "--json" && (arg2 == pluginHarness || arg2 == "")) {
				out.Reset()
				errBuf.Reset()
				if rc := RunPlugin([]string{"uninstall", arg1, arg2}, &out, &errBuf); rc != 2 {
					t.Fatalf("RunPlugin uninstall(%q, %q) rc=%d, want 2 (err=%q)", arg1, arg2, rc, errBuf.String())
				}
			}
		}
		if arg1 != "hook" && arg1 != "watch" && arg1 != "mcp" {
			var out, errBuf bytes.Buffer
			if rc := RunCCPlugin([]string{arg1, arg2}, bytes.NewReader(nil), &out, &errBuf); rc != 2 {
				t.Fatalf("RunCCPlugin(%q, %q) rc=%d, want 2", arg1, arg2, rc)
			}
		}
		// Extra arg on watch/mcp must always be rejected with exit code 2.
		for _, sub := range []string{"watch", "mcp"} {
			var out, errBuf bytes.Buffer
			if rc := RunCCPlugin([]string{sub, arg1}, bytes.NewReader(nil), &out, &errBuf); rc != 2 {
				t.Fatalf("RunCCPlugin(%q, %q) rc=%d, want 2", sub, arg1, rc)
			}
		}
	})
}

// TestKeepNoticeUTF8AndBounds exercises the disk-backed keepNotice path (bypassed
// during high-throughput fuzzing) with long multi-byte UTF-8 input.
func TestKeepNoticeUTF8AndBounds(t *testing.T) {
	dir := filepath.Join(testTempRoot, "keep-notice-utf8")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_STATE_HOME", dir)

	// 3-byte UTF-8 runes crossing the 4096-byte truncation boundary (4096 % 3 == 1).
	longText := strings.Repeat("€", 1400) // 4200 bytes
	line := pyjson.Compact(pyjson.Obj{
		{K: "type", V: "a4sx.notice"},
		{K: "authority", V: "a4sx"},
		{K: "to", V: "cell-utf8"},
		{K: "text", V: longText},
	})
	var buf bytes.Buffer
	if ended, done := processWatchLine([]byte(line), &buf); done || ended != "" {
		t.Fatalf("unexpected ctl result: ended=%q done=%v", ended, done)
	}
	body := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if !isValidSingleLineASCIIJSON(body) || len(body) >= watchLineMax {
		t.Fatalf("bad emitted notice line (len=%d): %q", len(body), body)
	}
	noticesPath := filepath.Join(dir, "a4sx", "attach", noticesFileName)
	doc := readAttachJSON(noticesPath)
	rows, _ := doc["notices"].([]any)
	if len(rows) != 1 {
		t.Fatalf("notices count = %d, want 1", len(rows))
	}
	row, _ := rows[0].(map[string]any)
	stored := strField(row, "text")
	if len(stored) > 4096 || !utf8.ValidString(stored) || strings.ContainsRune(stored, utf8.RuneError) {
		t.Fatalf("stored notice text invalid/oversized: len=%d valid=%v", len(stored), utf8.ValidString(stored))
	}
}

func TestFromShortHexHelperSanity(t *testing.T) {
	sh := fromShort("alice")
	parts := strings.Split(sh, "…")
	if len(parts) != 2 || len(parts[1]) != 6 {
		t.Fatalf("unexpected fromShort: %q", sh)
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		t.Fatalf("fromShort suffix not hex: %v", err)
	}
}

func TestNoticeAndPeerAuthorityInvariants(t *testing.T) {
	dir := filepath.Join(testTempRoot, "notice-auth-invariants")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_STATE_HOME", dir)

	// Long a4sx.notice always emits fixed authority "a4sx" and stays below watchLineMax,
	// both when using the short form and when falling back to TextDetailsDiag.
	longText := strings.Repeat("n", 200)
	for _, tc := range []struct {
		name  string
		auth  string
		short string
		want  string
	}{
		{"short_overrides_auth", "other", "brief status", "brief status"},
		{"fallback_overrides_long_auth", strings.Repeat("A", 200), "", TextDetailsDiag},
		{"fallback_overrides_short_auth", "user", "two\nlines", TextDetailsDiag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := pyjson.Obj{
				{K: "type", V: "a4sx.notice"},
				{K: "authority", V: tc.auth},
				{K: "text", V: longText},
			}
			if tc.short != "" {
				m = append(m, pyjson.KV{K: "short", V: tc.short})
			}
			got := formatNoticeLineObj(m)
			if objStr(got, "authority") != "a4sx" {
				t.Fatalf("authority = %q, want %q", objStr(got, "authority"), "a4sx")
			}
			if objStr(got, "text") != tc.want {
				t.Fatalf("text = %q, want %q", objStr(got, "text"), tc.want)
			}
			if n := watchLineLen(got); n >= watchLineMax {
				t.Fatalf("len=%d >= watchLineMax (%d): %s", n, watchLineMax, pyjson.Compact(got))
			}
		})
	}

	// Messages from other cells must keep authority "none".
	compactPeer := pyjson.Obj{
		{K: "type", V: "a4sx.peer_message"},
		{K: "from", V: "bob"},
		{K: "msg_id", V: "01PEERAUTH0123456789.L1"},
		{K: "body", V: "> " + strings.Repeat("a", 45)},
		{K: "note", V: TextWNote},
	}
	if watchLineLen(compactPeer) < watchLineMax {
		t.Fatalf("test setup error: compactPeer len %d < %d", watchLineLen(compactPeer), watchLineMax)
	}
	gotCompact := formatNoticeLineObj(formatWatchLineObj(compactPeer))
	if objStr(gotCompact, "authority") != "none" {
		t.Fatalf("compact peer message authority = %q, want %q (%s)", objStr(gotCompact, "authority"), "none", pyjson.Compact(gotCompact))
	}

	shortPeer := pyjson.Obj{
		{K: "type", V: "a4sx.peer_message"},
		{K: "from", V: "bob"},
		{K: "authority", V: "none"},
		{K: "body", V: "hi"},
	}
	gotShort := formatNoticeLineObj(formatWatchLineObj(shortPeer))
	if objStr(gotShort, "authority") != "none" {
		t.Fatalf("passthrough peer message authority = %q, want %q (%s)", objStr(gotShort, "authority"), "none", pyjson.Compact(gotShort))
	}
}
