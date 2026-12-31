package meshmcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func FuzzServeStdioFraming(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"k":"v"},"_meta":{"threadId":"t1"}}}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":"not-an-object","_meta":"bad-meta"}}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":null,"_meta":[1,2,3]}}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"panic_tool","arguments":{}}}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":8,"method":"unknown/\x1b[31m\u202ebad\x00method"}` + "\n"),
		[]byte("Content-Length: 42\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"),
		[]byte("Content-Length: 999999999999\r\n\r\n{}\n"),
		[]byte("Content-Length: -1\r\n\r\n"),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"} trailing` + "\n"),
		[]byte(strings.Repeat("[", 512) + strings.Repeat("]", 512) + "\n"),
		[]byte(strings.Repeat(`{"a":`, 256) + "1" + strings.Repeat("}", 256) + "\n"),
		[]byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"pad":"` + strings.Repeat("A", 5000) + `"}}}` + "\n"),
		[]byte("\x00\xff\xfe\r\n\n   \t\n"),
		[]byte(`[]` + "\n" + `null` + "\n" + `"str"` + "\n" + `123` + "\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	const maxLine = 4096

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		cfg := ServerConfig{
			ServerName:       "fuzz-mesh",
			Version:          "0.0.0-fuzz",
			MaxLineBytes:     maxLine,
			UnknownMethodFmt: "Unknown method: %s",
			Tools: []ToolDef{
				{Name: "echo", Description: "echo", InputSchema: map[string]any{"type": "object"}},
			},
			CallToolWithMeta: func(name string, args map[string]any, meta map[string]any) (string, bool) {
				if args == nil {
					t.Errorf("CallToolWithMeta received nil args for tool %q", name)
				}
				if name == "panic_tool" {
					panic("intentional fuzz panic")
				}
				if name != "echo" {
					return "unknown_tool", true
				}
				return "ok", false
			},
			OnPanic: func(any) string { return "recovered_panic" },
		}

		err := ServeStdio(bytes.NewReader(data), &out, cfg)
		if err != nil {
			t.Fatalf("ServeStdio returned unexpected error on bytes.Reader: %v", err)
		}

		// Bound check: output must never explode disproportionately to input.
		if maxOut := len(data)*64 + 16384; out.Len() > maxOut {
			t.Fatalf("output size %d exceeded bound %d for input size %d", out.Len(), maxOut, len(data))
		}

		for _, line := range bytes.Split(out.Bytes(), []byte{'\n'}) {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			var resp map[string]any
			if err := json.Unmarshal(trimmed, &resp); err != nil {
				t.Fatalf("ServeStdio emitted invalid JSON line %q: %v", trimmed, err)
			}
			if resp["jsonrpc"] != "2.0" {
				t.Fatalf("missing jsonrpc 2.0 in response: %v", resp)
			}
			_, hasResult := resp["result"]
			rawErr, hasErr := resp["error"]
			if hasResult == hasErr {
				t.Fatalf("response must have exactly one of result or error: %v", resp)
			}
			if hasErr {
				errObj, ok := rawErr.(map[string]any)
				if !ok {
					t.Fatalf("error field is not object: %v", resp)
				}
				if msg, ok := errObj["message"].(string); ok {
					for _, r := range msg {
						if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
							t.Fatalf("unsanitized control/format rune U+%04X in error message %q", r, msg)
						}
					}
				}
			}
		}
	})
}

func FuzzHandleRPCBytes(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`),
		[]byte(`{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"panic","arguments":{}}}`),
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ok","arguments":123}}`),
		[]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ok","arguments":[],"_meta":{"threadId":42}}}`),
		[]byte(`{"jsonrpc":"2.0","id":4,"method":"\u0000\u001b[2J\u202e` + strings.Repeat("x", 300) + `"}`),
		[]byte(`{`),
		[]byte(`null`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg := ServerConfig{
			ServerName:       "fuzz-rpc",
			Version:          "1.0",
			UnknownMethodFmt: "Unknown method: %s",
			CallToolWithMeta: func(name string, args map[string]any, meta map[string]any) (string, bool) {
				if args == nil {
					t.Errorf("nil args passed to CallToolWithMeta")
				}
				if name == "panic" {
					panic("boom")
				}
				return "done", false
			},
		}

		resp := handleRPCBytes(bytes.TrimSpace(data), cfg)
		if resp == nil {
			return
		}
		if _, err := json.Marshal(resp); err != nil {
			t.Fatalf("response failed to marshal: %v", err)
		}

		// Verify sanitizeMethodName invariant directly on arbitrary strings.
		sanitized := sanitizeMethodName(string(data))
		if len([]rune(sanitized)) > 128 {
			t.Fatalf("sanitizeMethodName exceeded 128 runes: %d", len([]rune(sanitized)))
		}
		for _, r := range sanitized {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
				t.Fatalf("sanitizeMethodName leaked disallowed rune U+%04X", r)
			}
		}
	})
}

func FuzzValidateMsgID(f *testing.F) {
	seeds := []string{
		"",
		".",
		"..",
		"../etc/passwd",
		"msg_0123456789abcdef",
		"a/b",
		`a\b`,
		"a?b=1",
		"a#frag",
		"a b",
		"a\tb",
		"a\r\nb",
		"valid-msg-id_1.2",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, msgID string) {
		err := validateMsgID(msgID)
		mustReject := msgID == "" || msgID == "." || msgID == ".." || strings.ContainsAny(msgID, "/\\?# \t\r\n")
		if mustReject && err == nil {
			t.Fatalf("validateMsgID(%q) accepted forbidden ID", msgID)
		}
		if !mustReject && err != nil {
			t.Fatalf("validateMsgID(%q) unexpectedly rejected valid ID: %v", msgID, err)
		}
	})
}

func TestPropertyServeStdioOversizedAndNestedBounded(t *testing.T) {
	const maxLine = 1024

	// 1. Oversized line > maxLine must be dropped cleanly, and a subsequent valid frame must still succeed.
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"blob":"`)
	in.WriteString(strings.Repeat("X", maxLine*4))
	in.WriteString(`"}}}` + "\n")
	// 2. Content-Length framed prefix with huge declared length must fail closed without allocating.
	in.WriteString("Content-Length: 999999999999\r\n\r\n")
	// 3. Deeply nested JSON (exceeds encoding/json maxNestingDepth=10000) must fail closed without panic.
	in.WriteString(strings.Repeat("[", 10050) + strings.Repeat("]", 10050) + "\n")
	// 4. Non-object arguments must return -32602.
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":["bad"]}}` + "\n")
	// 5. Valid ping at the end must still be answered.
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n")

	var out bytes.Buffer
	err := ServeStdio(&in, &out, ServerConfig{
		MaxLineBytes: maxLine,
		CallToolWithMeta: func(name string, args map[string]any, meta map[string]any) (string, bool) {
			return "ok", false
		},
	})
	if err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d responses, want 2 (id=2 error and id=3 ping): %q", len(lines), out.String())
	}

	var r1, r2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatalf("unmarshal r1: %v", err)
	}
	errObj, _ := r1["error"].(map[string]any)
	if errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("expected -32602 for non-object arguments, got %v", r1)
	}

	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil {
		t.Fatalf("unmarshal r2: %v", err)
	}
	if r2["id"] != float64(3) || r2["result"] == nil {
		t.Fatalf("expected ping result for id=3, got %v", r2)
	}
}
