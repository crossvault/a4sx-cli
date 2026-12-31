package agyplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const fuzzSecretToken = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"

func FuzzHookStdinPayloads(f *testing.F) {
	dir := f.TempDir()
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		f.Fatalf("ProcStart(self): %v", err)
	}
	host := HostIdentity{PID: pid, Start: start}

	// Plant a cell state with a secret bearer token so we can assert zero token leakage.
	cellsDir := filepath.Join(dir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		f.Fatalf("mkdir cells: %v", err)
	}
	cellDoc := map[string]any{
		"v":           1,
		"pid":         pid,
		"proc_start":  start,
		"port":        65530,
		"token":       fuzzSecretToken,
		"cell":        "fuzzcell",
		"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
		"instance_id": "ins_fuzz000000000001",
		"agy_attach":  true,
		"harness":     "antigravity",
	}
	rawCell, _ := json.Marshal(cellDoc)
	if err := os.WriteFile(filepath.Join(cellsDir, "ins_fuzz000000000001.json"), rawCell, 0o600); err != nil {
		f.Fatalf("write cell state: %v", err)
	}

	origStartProxy := StartProxyFunc
	StartProxyFunc = nil
	defer func() { StartProxyFunc = origStartProxy }()

	seeds := [][]byte{
		[]byte(`{"conversation_id":"0f6b2c1e-1111-4222-8333-944455556601","cwd":"/tmp/work","source":"startup"}`),
		[]byte(`{"session_id":"conv-1234","fork":true,"source":"fork","antigravity_version":"1.22.2"}`),
		[]byte(`{"conversationId":"sub-1","rootConversationId":"root-1"}`),
		[]byte(`{"conversation_id":"../escape","cwd":"/tmp"}`),
		[]byte(`{"conversation_id":"bad id with spaces"}`),
		[]byte(`{"conversation_id":"","sessionId":12345}`),
		[]byte(`{"antigravity_version":"0.1.0","conversation_id":"0f6b2c1e-1111-4222-8333-944455556601"}`),
		[]byte(`{"token":"` + fuzzSecretToken + `","conversation_id":"conv-tok"}`),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`not-json`),
		[]byte(strings.Repeat("A", MaxHookStdinBytes+16)),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		// 1. ReadHookPayload must never panic and must reject payloads > MaxHookStdinBytes.
		payload := ReadHookPayload(bytes.NewReader(raw))
		if len(raw) > MaxHookStdinBytes && payload != nil {
			t.Fatalf("ReadHookPayload accepted oversized payload (%d > %d)", len(raw), MaxHookStdinBytes)
		}

		// 2. extractSessionID must only ever return "" or a valid ConvIDRe match.
		sid := extractSessionID(payload)
		if sid != "" && !agyattach.ConvIDRe.MatchString(sid) {
			t.Fatalf("extractSessionID returned invalid conversation ID %q", sid)
		}
		_ = isSubagentPayload(payload, sid)

		// 3. Exercise SessionStart, PreInvocation, SessionEnd, plus PostInvocation and Stop pass-through hooks.
		var stdout, stderr bytes.Buffer
		if rc := RunSessionStartWithOutput(dir, host, bytes.NewReader(raw), &stdout); rc != 0 {
			t.Fatalf("RunSessionStartWithOutput returned %d, want 0", rc)
		}
		if rc := RunPreInvocation(dir, host, bytes.NewReader(raw)); rc != 0 {
			t.Fatalf("RunPreInvocation returned %d, want 0", rc)
		}
		if rc := RunSessionEnd(dir, host, bytes.NewReader(raw)); rc != 0 {
			t.Fatalf("RunSessionEnd returned %d, want 0", rc)
		}
		if rc := Run([]string{"hook", "post-invocation", "--attach-dir", dir}, bytes.NewReader(raw), &stdout, &stderr); rc != 0 {
			t.Fatalf("Run(hook post-invocation) returned %d, want 0", rc)
		}
		if rc := Run([]string{"hook", "stop", "--attach-dir", dir}, bytes.NewReader(raw), &stdout, &stderr); rc != 0 {
			t.Fatalf("Run(hook stop) returned %d, want 0", rc)
		}

		// 4. Token non-leakage invariant.
		if strings.Contains(stdout.String(), fuzzSecretToken) || strings.Contains(stderr.String(), fuzzSecretToken) {
			t.Fatalf("hook output leaked secret token")
		}
	})
}

func FuzzPluginManifestAndConfigParsing(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"name":"other","customKey":{"nested":[1,2,3]},"version":"0.1.0"}`),
		[]byte(`{"mcpServers":{"foreign":{"command":"/usr/bin/foo","args":["--bar"]}},"extra":true}`),
		[]byte(`{"hooks":{"SessionStart":[{"type":"command","command":"echo hi","timeout":5}],"PreInvocation":[]},"foreignTop":"keep"}`),
		[]byte(`{"hooks":"invalid-shape"}`),
		[]byte(`{"hooks":{"SessionStart":"not-an-array"}}`),
		[]byte(`{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"\"/usr/local/bin/a4sx\" agy-plugin hook pre-tool-guard --protect-roots /tmp"}]}]}}`),
		[]byte(`[]`),
		[]byte(`{bad`),
	}
	for _, s := range seeds {
		f.Add(s, "/usr/local/bin/a4sx", "1.22.2")
	}

	f.Fuzz(func(t *testing.T, raw []byte, exe, ver string) {
		// 1. VersionMeetsMin must never panic.
		_ = VersionMeetsMin(ver, MinHookAgyVersion)

		// 2. Shell command parsing helpers must never panic.
		_, _, _ = splitExactAgyHookCommand(string(raw), "session-start")
		_ = tokenizeShellCommand(string(raw))

		// 3. Ordered JSON object parser + marshaler round-trip.
		if entries, err := parseOrderedJSONObject(raw); err == nil {
			out, err := marshalOrderedJSONObject(entries)
			if err != nil {
				t.Fatalf("marshalOrderedJSONObject failed on valid parsed entries: %v", err)
			}
			entries2, err := parseOrderedJSONObject(out)
			if err != nil {
				t.Fatalf("re-parse of marshalOrderedJSONObject output failed: %v", err)
			}
			if len(entries2) != len(entries) {
				t.Fatalf("ordered JSON round-trip entry count mismatch: got %d want %d", len(entries2), len(entries))
			}
			for i := range entries {
				if entries2[i].Key != entries[i].Key {
					t.Fatalf("ordered JSON round-trip key[%d] mismatch: got %q want %q", i, entries2[i].Key, entries[i].Key)
				}
			}
		}

		// 4. Manifest, MCP config, and hooks builders + strippers.
		var existing map[string]any
		if err := json.Unmarshal(raw, &existing); err != nil || existing == nil {
			return
		}

		if mb, err := buildManifestJSON(existing, ver); err == nil {
			var doc map[string]any
			if err := json.Unmarshal(mb, &doc); err != nil {
				t.Fatalf("buildManifestJSON produced invalid JSON: %v", err)
			}
			stripManifestConfigKeys(doc)
		}

		if cb, err := buildMCPConfigJSON(existing, exe); err == nil {
			var doc map[string]any
			if err := json.Unmarshal(cb, &doc); err != nil {
				t.Fatalf("buildMCPConfigJSON produced invalid JSON: %v", err)
			}
			stripMCPConfigKeys(doc)
		}

		if hb, err := buildHooksJSON(existing, exe); err == nil {
			var doc map[string]any
			if err := json.Unmarshal(hb, &doc); err != nil {
				t.Fatalf("buildHooksJSON produced invalid JSON: %v", err)
			}
			_ = stripHooksConfigKeysChanged(doc, exe)
		}
	})
}

func FuzzCheckNoSymlinkChain(f *testing.F) {
	if runtime.GOOS == "windows" {
		f.Skip("POSIX symlink fuzz target runs on Unix/WSL")
	}
	root := f.TempDir()
	outside := f.TempDir()
	realSub := filepath.Join(root, "real")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		f.Fatalf("mkdir real: %v", err)
	}
	linkSub := filepath.Join(root, "link")
	if err := os.Symlink(outside, linkSub); err != nil {
		f.Fatalf("symlink: %v", err)
	}

	seeds := []string{
		"sub",
		"a/b/c",
		"../outside",
		"../../etc/passwd",
		".",
		"",
		"plugin.json",
		"hooks/hooks.json",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, rel string) {
		// Any path passing through the symlink component MUST be rejected.
		if !strings.ContainsRune(rel, 0) {
			throughLink := filepath.Join(linkSub, rel)
			// Only assert rejection when filepath.Join didn't clean away the "link" component via "..".
			if relFromLink, err := filepath.Rel(linkSub, throughLink); err == nil && relFromLink != ".." && !strings.HasPrefix(relFromLink, ".."+string(filepath.Separator)) {
				if err := checkNoSymlinkChain(throughLink, root); err == nil {
					t.Fatalf("checkNoSymlinkChain allowed symlink traversal for %q (rel=%q)", throughLink, rel)
				}
			}

			// Any path escaping root MUST be rejected.
			candidate := filepath.Join(root, rel)
			if relFromRoot, err := filepath.Rel(root, candidate); err == nil && (relFromRoot == ".." || strings.HasPrefix(relFromRoot, ".."+string(filepath.Separator))) {
				if err := checkNoSymlinkChain(candidate, root); err == nil {
					t.Fatalf("checkNoSymlinkChain allowed root escape for %q (rel=%q)", candidate, rel)
				}
			}
		}
	})
}

func TestPropertyHooksNeverFollowSymlinksOrLeakTokens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink property test runs on Unix/WSL")
	}
	attachDir := t.TempDir()
	outsideDir := t.TempDir()
	canaryPath := filepath.Join(outsideDir, "canary.json")
	canaryContent := `{"canary":"untouched","token":"` + fuzzSecretToken + `"}`
	if err := os.WriteFile(canaryPath, []byte(canaryContent), 0o600); err != nil {
		t.Fatalf("write canary: %v", err)
	}

	// Replace sessions.json, bindings.json, and forgotten.json with symlinks to canary.
	for _, name := range []string{"sessions.json", "bindings.json", "forgotten.json"} {
		if err := os.Symlink(canaryPath, filepath.Join(attachDir, name)); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
	}

	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart(self): %v", err)
	}
	host := HostIdentity{PID: pid, Start: start}

	origStartProxy := StartProxyFunc
	StartProxyFunc = nil
	defer func() { StartProxyFunc = origStartProxy }()

	payload := `{"conversation_id":"0f6b2c1e-1111-4222-8333-944455556601","cwd":"/tmp/work"}`
	var stdout, stderr bytes.Buffer
	_ = RunSessionStartWithOutput(attachDir, host, strings.NewReader(payload), &stdout)
	_ = RunPreInvocation(attachDir, host, strings.NewReader(payload))
	_ = Run([]string{"hook", "post-invocation", "--attach-dir", attachDir}, strings.NewReader(payload), &stdout, &stderr)
	_ = Run([]string{"hook", "stop", "--attach-dir", attachDir}, strings.NewReader(payload), &stdout, &stderr)
	_ = RunSessionEnd(attachDir, host, strings.NewReader(payload))

	// Canary file outside attachDir MUST be completely untouched.
	gotCanary, err := os.ReadFile(canaryPath)
	if err != nil {
		t.Fatalf("read canary: %v", err)
	}
	if string(gotCanary) != canaryContent {
		t.Fatalf("symlink target was modified! got %q want %q", string(gotCanary), canaryContent)
	}

	// Token MUST NOT leak to stdout or stderr.
	if strings.Contains(stdout.String(), fuzzSecretToken) || strings.Contains(stderr.String(), fuzzSecretToken) {
		t.Fatalf("token leaked into hook output")
	}

	// readExistingJSONFile and fileSHA256NoFollow MUST refuse symlinks.
	linkFile := filepath.Join(attachDir, "plugin.json")
	if err := os.Symlink(canaryPath, linkFile); err != nil {
		t.Fatalf("symlink plugin.json: %v", err)
	}
	if _, _, err := readExistingJSONFile(linkFile, false); err == nil {
		t.Fatalf("readExistingJSONFile followed symlink")
	}
	if _, _, err := fileSHA256NoFollow(linkFile); err == nil {
		t.Fatalf("fileSHA256NoFollow followed symlink")
	}
}

func TestPropertyConversationIDValidation(t *testing.T) {
	invalid := []string{
		"",
		".",
		"..",
		"../etc/passwd",
		"conv/sub",
		`conv\sub`,
		"conv with space",
		"conv\nnewline",
		"conv\x00null",
		strings.Repeat("a", 256),
	}
	for _, bad := range invalid {
		if got := extractSessionID(map[string]any{"conversation_id": bad}); got != "" {
			t.Fatalf("extractSessionID accepted invalid ID %q -> %q", bad, got)
		}
	}
	valid := []string{
		"0f6b2c1e-1111-4222-8333-944455556601",
		"conv_0123456789",
		"session-abc-123",
	}
	for _, okID := range valid {
		if got := extractSessionID(map[string]any{"conversation_id": okID}); got != okID {
			t.Fatalf("extractSessionID rejected valid ID %q -> %q", okID, got)
		}
	}
}
