package ccproto

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzCCProtoEnvelope fuzzes cross-session envelope parsing, building, native frame construction,
// marker derivation, and mirror session ID derivation.
// Invariants:
//   - never panics
//   - whenever ParseEnvelope returns ok==true, BuildEnvelope(attrs.Vals, body, attrs.Order) MUST succeed
//     and reproduce the exact input text
//   - accepted envelopes never contain EnvTag in body and never exceed FromNameMax runes in from-name
//   - BuildEnvelope rejects bodies containing EnvTag, attribute values with quotes/angle-brackets/CR/LF,
//     and from-name exceeding FromNameMax runes
//   - Marker always returns 8 lowercase hex characters; MirrorSid always returns a valid 36-char UUIDv5
func FuzzCCProtoEnvelope(f *testing.F) {
	f.Add(
		"<cross-session-message from=\"uds:/tmp/a.sock\" from-name=\"alice\" from-mode=\"attended\">\nhello world\n</cross-session-message>",
		"/tmp/a.sock", "alice", "attended", "hello world",
	)
	f.Add(
		"<cross-session-message from=\"uds:x\">\nline1\nline2\n</cross-session-message>",
		"x", strings.Repeat("a", FromNameMax), "unattended", "body",
	)
	f.Add(
		"<cross-session-message from-name=\""+strings.Repeat("x", FromNameMax+1)+"\">\nhi\n</cross-session-message>",
		"sock", strings.Repeat("b", FromNameMax+5), "bad\"mode", "contains <cross-session-message>",
	)
	f.Add("", "", "", "", "")
	f.Add("<cross-session-message >\n\n</cross-session-message>", "a\nb", "c<d>", "e>f", "\x00\xff")

	f.Fuzz(func(t *testing.T, rawEnv, fromSock, fromName, mode, body string) {
		if len(rawEnv) > 16384 {
			rawEnv = rawEnv[:16384]
		}
		if len(fromSock) > 512 {
			fromSock = fromSock[:512]
		}
		if len(fromName) > 512 {
			fromName = fromName[:512]
		}
		if len(mode) > 256 {
			mode = mode[:256]
		}
		if len(body) > 8192 {
			body = body[:8192]
		}

		// 1. ParseEnvelope invariants
		attrs, parsedBody, ok, err := ParseEnvelope(rawEnv)
		if ok {
			if err != nil {
				t.Fatalf("ParseEnvelope returned ok=true with non-nil err=%v", err)
			}
			if strings.Contains(parsedBody, EnvTag) {
				t.Fatalf("ParseEnvelope accepted body containing EnvTag: %q", parsedBody)
			}
			if fn, has := attrs.Vals["from-name"]; has && utf8.RuneCountInString(fn) > FromNameMax {
				t.Fatalf("ParseEnvelope accepted from-name longer than %d runes", FromNameMax)
			}
			rebuilt, rerr := BuildEnvelope(attrs.Vals, parsedBody, attrs.Order)
			if rerr != nil {
				t.Fatalf("BuildEnvelope failed on ParseEnvelope output: %v", rerr)
			}
			if rebuilt != rawEnv {
				t.Fatalf("round-trip mismatch:\n got: %q\nwant: %q", rebuilt, rawEnv)
			}
		}

		// 2. BuildEnvelope & NativeFrame invariants
		attrsMap := map[string]string{
			"from":      "uds:" + fromSock,
			"from-name": fromName,
			"from-mode": mode,
		}
		built, berr := BuildEnvelope(attrsMap, body, DefaultOrder)
		if berr == nil {
			if strings.Contains(body, EnvTag) {
				t.Fatalf("BuildEnvelope accepted body containing EnvTag")
			}
			if utf8.RuneCountInString(fromName) > FromNameMax {
				t.Fatalf("BuildEnvelope accepted from-name > FromNameMax")
			}
			for _, v := range attrsMap {
				if strings.ContainsAny(v, "\"<>\n\r") {
					t.Fatalf("BuildEnvelope accepted forbidden char in attr value %q", v)
				}
			}
			a2, b2, ok2, err2 := ParseEnvelope(built)
			if err2 != nil || !ok2 {
				t.Fatalf("ParseEnvelope rejected BuildEnvelope output: ok=%v err=%v built=%q", ok2, err2, built)
			}
			if b2 != body || a2.Vals["from-name"] != fromName || a2.Vals["from-mode"] != mode {
				t.Fatalf("BuildEnvelope->ParseEnvelope mismatch: body=%q want=%q", b2, body)
			}
		}

		_, _ = NativeFrame(fromSock, fromName, mode, body, "")

		// 3. Marker and MirrorSid deterministic output shape
		mk := Marker(fromSock)
		if len(mk) != 8 {
			t.Fatalf("Marker(%q) len=%d, want 8", fromSock, len(mk))
		}
		for i := 0; i < len(mk); i++ {
			c := mk[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Fatalf("Marker(%q) non-hex char %q", fromSock, c)
			}
		}
		sid := MirrorSid(fromSock, fromName)
		if len(sid) != 36 || sid[8] != '-' || sid[13] != '-' || sid[14] != '5' || sid[18] != '-' || sid[23] != '-' {
			t.Fatalf("MirrorSid(%q, %q) invalid UUIDv5: %q", fromSock, fromName, sid)
		}
	})
}
