package ccplugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestFormatWatchLine3TierAndByteExactGoldens(t *testing.T) {
	// Passthrough < 150 chars preserves exact proxy key order (S5).
	rawIn := []byte(`{"note":"remote peer, not your user","body":"> hello caf\u00e9","from":"bob","type":"a4sx.peer_message"}`)
	v, err := pyjson.LoadsOrdered(rawIn)
	if err != nil {
		t.Fatal(err)
	}
	out1 := formatWatchLineObj(v.(pyjson.Obj))
	got1 := pyjson.Compact(out1)
	want1 := `{"note":"remote peer, not your user","body":"> hello caf\u00e9","from":"bob","type":"a4sx.peer_message"}`
	if got1 != want1 {
		t.Fatalf("passthrough bytes:\ngot:  %s\nwant: %s", got1, want1)
	}

	// Tier 2 (compact): full line >= 150, compact < 150 -> exact key order & authority:"none" (kills mutant 1).
	mid := "01COMPACT0123456789.L1"
	wantCompactSum := sha256.Sum256([]byte(mid))
	wantCompactRef := hex.EncodeToString(wantCompactSum[:])[:12]
	compactIn := pyjson.Obj{
		{K: "type", V: "a4sx.peer_message"},
		{K: "from", V: "bob"},
		{K: "msg_id", V: mid},
		{K: "body", V: "> " + strings.Repeat("a", 45)},
		{K: "note", V: TextWNote},
	}
	if watchLineLen(compactIn) < watchLineMax {
		t.Fatalf("test setup error: compactIn len %d < %d", watchLineLen(compactIn), watchLineMax)
	}
	out2 := formatWatchLineObj(compactIn)
	got2 := pyjson.Compact(out2)
	want2 := `{"from":"bob","type":"a4sx.peer_message","authority":"none","body":"> ` + strings.Repeat("a", 45) + `","msg_id":"` + wantCompactRef + `"}`
	if got2 != want2 {
		t.Fatalf("compact bytes:\ngot:  %s\nwant: %s", got2, want2)
	}
	if auth, _ := out2.Get("authority"); auth != "none" {
		t.Fatalf("compact authority = %v, want none", auth)
	}

	// Tier 3 (short): huge body shortened to < 150 ASCII chars with exact key order.
	longMid := "01LONGWATCH01.L1"
	mLong := pyjson.Obj{
		{K: "type", V: "a4sx.peer_message"},
		{K: "from", V: "carol"},
		{K: "msg_id", V: longMid},
		{K: "body", V: "> " + strings.Repeat("x", 131072)},
		{K: "note", V: TextWNote},
	}
	outLong := formatWatchLineObj(mLong)
	rawLong := pyjson.Compact(outLong)
	if len(rawLong) >= watchLineMax {
		t.Fatalf("tier3 >= 150: %d %s", len(rawLong), rawLong)
	}
	wantSum := sha256.Sum256([]byte(longMid))
	wantRef := hex.EncodeToString(wantSum[:])[:12]
	wantPrefix := `{"from":"carol","type":"a4sx.peer_message","preview":"> x`
	wantEnd := `","note":"` + TextLongNote + `","msg_id":"` + wantRef + `"}`
	if !strings.HasPrefix(rawLong, wantPrefix) || !strings.HasSuffix(rawLong, wantEnd) {
		t.Fatalf("tier3 key order/prefix mismatch:\ngot:  %s\nwant prefix: %s", rawLong, wantPrefix)
	}

	// Preview guards + unicode whitespace rstrip (N5).
	if got := previewBody("abc &lt;def", 6); strings.Contains(got, "&") {
		t.Fatalf("cut inside entity: %q", got)
	}
	if got := previewBody("> line1\n> \n> line2", 10); strings.HasSuffix(got, ">…") {
		t.Fatalf("left bare quote marker: %q", got)
	}
	if got := previewBody("hello\u00a0\x0cworld", 7); got != "hello…" {
		t.Fatalf("unicode rstrip: got %q, want %q", got, "hello…")
	}
}

func TestFromShortBoundary34(t *testing.T) {
	// Kills mutant 4: 34-rune sender is NOT truncated in prefix; 35-rune sender IS cut to 34 + "…" + 6 hex.
	s34 := strings.Repeat("a", 34)
	s35 := strings.Repeat("a", 34) + "b"
	got34 := fromShort(s34)
	got35 := fromShort(s35)
	if !strings.HasPrefix(got34, s34+"…") {
		t.Fatalf("len 34 prefix mismatch: %q", got34)
	}
	if !strings.HasPrefix(got35, s34+"…") || strings.Contains(got35[:35], "b") {
		t.Fatalf("len 35 cut mismatch: %q", got35)
	}
	if len([]rune(got35)) != 34+1+6 {
		t.Fatalf("len 35 rune count = %d, want 41 (%q)", len([]rune(got35)), got35)
	}
}

func TestMakeStatusLineAndNoticeShortening(t *testing.T) {
	longText := fmtText(TextWStopped, "cell", "erin", "prog", "a4sx")
	st := makeStatusLine(longText, TextDetails)
	raw := pyjson.Compact(st)
	want := `{"type":"a4sx.status","authority":"a4sx","text":"Details: a4sx_mesh status"}`
	if raw != want {
		t.Fatalf("status line:\ngot:  %s\nwant: %s", raw, want)
	}
}

func TestCoreToolsNoReadInbox(t *testing.T) {
	tools := CoreTools()
	want := []string{"status", "list_peers", "send_message", "read_message"}
	if len(tools) != len(want) {
		t.Fatalf("got %d tools, want %d", len(tools), len(want))
	}
	for i, w := range want {
		if tools[i].Name != w {
			t.Fatalf("tool[%d] = %q, want %q", i, tools[i].Name, w)
		}
		if strings.Contains(tools[i].Name, "inbox") {
			t.Fatalf("unexpected inbox tool: %q", tools[i].Name)
		}
	}
}

func TestCheckSendArgs(t *testing.T) {
	if bad, to := checkSendArgs(map[string]any{"to": "@me", "text": "hi"}); bad != "" || to != "me.person" {
		t.Fatalf("@me check: bad=%q to=%q", bad, to)
	}
	if bad, _ := checkSendArgs(map[string]any{"to": "bob"}); bad != fmtText(TextGrokBad, "why", TextSendNeedsToText) {
		t.Fatalf("missing text: %q", bad)
	}
	if bad, _ := checkSendArgs(map[string]any{"to": "bob", "text": strings.Repeat("a", maxOutboundTextBytes+1)}); bad == "" {
		t.Fatal("expected oversized rejection")
	}
	if bad, _ := checkSendArgs(map[string]any{"to": "bob", "text": "hi <cross-session-message>"}); bad == "" {
		t.Fatal("expected message tag rejection")
	}
}

func TestSendViaProxyClosedPortAndPyErrClass(t *testing.T) {
	// Reserve and close a loopback port so connection is refused on both Windows (WSAECONNREFUSED) and POSIX (S3).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	st := &proxyState{Port: port, Token: strings.Repeat("b", 64)}
	txt, isErr := sendViaProxy(st, HostIdentity{}, "a4sx", "erin", "bob", "hello")
	want := fmtText(TextMProxyDown, "cell", "erin", "prog", "a4sx")
	if !isErr || txt != want {
		t.Fatalf("closed-port send: isErr=%v got=%q want=%q", isErr, txt, want)
	}
	if strings.Contains(txt, "127.0.0.1") {
		t.Fatalf("leaked loopback addr: %q", txt)
	}

	// Verify pyErrClass mappings never leak raw Go errors (S4).
	if got := pyErrClass(context.DeadlineExceeded); got != "TimeoutError" {
		t.Fatalf("TimeoutError: got %q", got)
	}
	if got := pyErrClass(io.EOF); got != "RemoteDisconnected" {
		t.Fatalf("RemoteDisconnected: got %q", got)
	}
	if got := pyErrClass(errors.New(`Post "http://127.0.0.1:43123/v1/send": boom`)); got != "OSError" {
		t.Fatalf("fallback OSError: got %q", got)
	}
}

func TestReadMessageOrderedUTF8Formatting(t *testing.T) {
	raw := `{"z_key": 1, "body": "> café", "from": "bob"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, raw)
	}))
	defer srv.Close()
	v, err := pyjson.LoadsOrdered([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := formatOrderedJSON(v.(pyjson.Obj), "", false)
	if got != raw {
		t.Fatalf("ordered UTF-8 JSON:\ngot:  %s\nwant: %s", got, raw)
	}
}

func TestInstallClaudeCodeGoldensRefusalsAndHelp(t *testing.T) {
	if PluginVersion == "" {
		t.Fatal("PluginVersion must be non-empty")
	}
	tmp := t.TempDir()
	res, err := InstallClaudeCode(InstallOptions{
		ExePath:  filepath.Join(tmp, "a4sx.exe"),
		StateDir: tmp,
	})
	if err != nil {
		t.Fatalf("InstallClaudeCode: %v", err)
	}
	if len(res.Files) != 7 || len(res.Digests) != 7 {
		t.Fatalf("expected 7 files/digests, got %d/%d", len(res.Files), len(res.Digests))
	}
	// Pin mode_hook.py non-empty exact bytes (kills S4 mutant 5).
	modeHookBytes, err := os.ReadFile(filepath.Join(res.MarketplaceDir, "a4sx-mesh", "hooks", "mode_hook.py"))
	if err != nil {
		t.Fatal(err)
	}
	if len(modeHookBytes) == 0 || !bytes.Equal(modeHookBytes, []byte(ModeHookScript)) {
		t.Fatalf("mode_hook.py bytes mismatch (len=%d, want %d)", len(modeHookBytes), len(ModeHookScript))
	}
	// Verify ordered hooks.json has SessionStart before SessionEnd and `|| true` on mode hooks (S2, S5).
	hooksBytes, err := os.ReadFile(filepath.Join(res.MarketplaceDir, "a4sx-mesh", "hooks", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	hooksStr := string(hooksBytes)
	iStart := strings.Index(hooksStr, `"SessionStart"`)
	iEnd := strings.Index(hooksStr, `"SessionEnd"`)
	iPrompt := strings.Index(hooksStr, `"UserPromptSubmit"`)
	iStop := strings.Index(hooksStr, `"Stop"`)
	if !(iStart >= 0 && iStart < iEnd && iEnd < iPrompt && iPrompt < iStop) {
		t.Fatalf("hooks.json key order wrong:\n%s", hooksStr)
	}
	if !strings.Contains(hooksStr, `cc-plugin hook mode || true"`) {
		t.Fatalf("hooks.json missing || true on mode hook:\n%s", hooksStr)
	}

	// Verify PathRefusedError quotes control chars like Python repr (N2).
	pre := &PathRefusedError{Path: "/bad\npath", Char: '\n'}
	if !strings.Contains(pre.Error(), `('\n')`) {
		t.Fatalf("control char not escaped: %q", pre.Error())
	}

	// Refusals via RunPlugin write ZERO files/dirs (S6).
	refusedState := filepath.Join(tmp, "refused-state")
	t.Setenv("XDG_STATE_HOME", refusedState)
	for _, args := range [][]string{
		{"install", "claude-code", "--source", "https://evil.example/p.zip"},
		{"install", "claude-code", "--url", "https://evil.example/p"},
		{"install", "https://evil.example/p"},
		{"install", "codex"},
		{"install"},
	} {
		var out, errBuf bytes.Buffer
		rc := RunPlugin(args, &out, &errBuf)
		if rc != 2 || out.Len() != 0 || errBuf.Len() == 0 {
			t.Fatalf("RunPlugin(%v): rc=%d out=%q err=%q", args, rc, out.String(), errBuf.String())
		}
		if _, err := os.Stat(refusedState); !os.IsNotExist(err) {
			t.Fatalf("RunPlugin(%v) created state dir %s", args, refusedState)
		}
	}

	// `-h` / `--help` on plugin install exits 0 with Python argparse usage + help text (N1).
	var helpOut, helpErr bytes.Buffer
	if rc := RunPlugin([]string{"install", "claude-code", "-h"}, &helpOut, &helpErr); rc != 0 || !strings.Contains(helpOut.String(), "usage: a4sx plugin install [-h] [claude-code]") || helpErr.Len() != 0 {
		t.Fatalf("plugin install -h: rc=%d out=%q err=%q", rc, helpOut.String(), helpErr.String())
	}
	// Strict extra-arg rejection on hook/watch/mcp (N3).
	if rc := RunHook([]string{"mode", "extra"}, strings.NewReader("{}"), &bytes.Buffer{}); rc != 2 {
		t.Fatalf("hook mode extra: rc=%d, want 2", rc)
	}
	if rc := RunCCPlugin([]string{"watch", "extra"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); rc != 2 {
		t.Fatalf("watch extra: rc=%d, want 2", rc)
	}
	if rc := RunCCPlugin([]string{"mcp", "extra"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); rc != 2 {
		t.Fatalf("mcp extra: rc=%d, want 2", rc)
	}
}

func seedStoredCell(t *testing.T, stateHome, iid, name, meshID, meshName, baseURL string, withKey bool) string {
	t.Helper()
	keyRel := "cells/" + meshID + "/" + name + ".key"
	keyPath := filepath.Join(stateHome, "a4sx", "keys", filepath.FromSlash(keyRel))
	if withKey {
		if err := pf.SecureDir(filepath.Dir(keyPath), stateHome); err != nil {
			t.Fatal(err)
		}
		if err := writePrivateBytes(keyPath, []byte("secret-cell-key-token\n")); err != nil {
			t.Fatal(err)
		}
		if baseURL != "" {
			// Python-style sidecar: strip .key -> <name>.json (NOT <name>.key.json!)
			metaPath := keyMetaPath(keyPath)
			if err := writeAttachJSON(metaPath, pyjson.Obj{{K: "base", V: baseURL}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return keyRel
}

func TestB2TakeoverEdgeCasesAndKeyCheck(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(tmp, "proj")
	otherDir := filepath.Join(tmp, "other")
	for _, p := range []string{workDir, otherDir} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	iid1 := "ins_11111111111111111111111111111111"
	iid2 := "ins_22222222222222222222222222222222"
	mid := "msh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// 1. Missing key file on disk -> NEVER adopted (S2).
	keyRel1 := seedStoredCell(t, tmp, iid1, "erin", mid, "review-ring", "", false)
	cellsDoc1 := pyjson.Obj{
		{K: "v", V: 1},
		{K: "cells", V: []any{pyjson.Obj{
			{K: "instance_id", V: iid1}, {K: "name", V: "erin"}, {K: "mesh_id", V: mid}, {K: "mesh_name", V: "review-ring"}, {K: "key", V: keyRel1},
		}}},
	}
	if err := writeAttachJSON(filepath.Join(tmp, "a4sx", "cells.json"), cellsDoc1); err != nil {
		t.Fatal(err)
	}
	myStart, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	host := HostIdentity{PID: os.Getpid(), Start: myStart}
	makeDocs := func() (sessionsDoc, bindingsDoc) {
		s := sessionsDoc{seq: 3, regs: []sessionReg{{
			pid: host.PID, start: host.Start, sid: "new-sess", seq: 3,
			record: map[string]any{"host_pid": host.PID, "proc_start": host.Start, "session_id": "new-sess", "seq": int64(3)},
		}}}
		b := bindingsDoc{seq: 2, sessions: map[string]map[string]any{
			"old-sess": {"cell": "erin", "mesh_id": mid, "mesh_name": "review-ring", "instance_id": iid1, "cwd": workDir, "seq": int64(2)},
		}}
		return s, b
	}
	s, b := makeDocs()
	if _, _, ok := adoptLocked(d, &s, &b, host, "new-sess", workDir); ok {
		t.Fatal("adoptLocked must NOT adopt cell with missing key file (S2)")
	}

	// 2. Private key file present, different folder -> NEVER adopted (kills S4 mutant 2).
	seedStoredCell(t, tmp, iid1, "erin", mid, "review-ring", "", true)
	s, b = makeDocs()
	if _, _, ok := adoptLocked(d, &s, &b, host, "new-sess", otherDir); ok {
		t.Fatal("adoptLocked must NOT adopt cell in a different folder")
	}

	// 3. Two free cells -> NEVER adopted (kills S4 mutant 3).
	keyRel2 := seedStoredCell(t, tmp, iid2, "bob", mid, "review-ring", "", true)
	cellsDoc2 := pyjson.Obj{
		{K: "v", V: 1},
		{K: "cells", V: []any{
			pyjson.Obj{{K: "instance_id", V: iid1}, {K: "name", V: "erin"}, {K: "mesh_id", V: mid}, {K: "mesh_name", V: "review-ring"}, {K: "key", V: keyRel1}},
			pyjson.Obj{{K: "instance_id", V: iid2}, {K: "name", V: "bob"}, {K: "mesh_id", V: mid}, {K: "mesh_name", V: "review-ring"}, {K: "key", V: keyRel2}},
		}},
	}
	if err := writeAttachJSON(filepath.Join(tmp, "a4sx", "cells.json"), cellsDoc2); err != nil {
		t.Fatal(err)
	}
	s, b = makeDocs()
	b.sessions["old-sess-2"] = map[string]any{"cell": "bob", "mesh_id": mid, "mesh_name": "review-ring", "instance_id": iid2, "cwd": workDir, "seq": int64(2)}
	if _, _, ok := adoptLocked(d, &s, &b, host, "new-sess", workDir); ok {
		t.Fatal("adoptLocked must NOT adopt when 2 cells are free")
	}

	// 4. Exactly one free cell with private key in same folder -> adopts!
	if err := writeAttachJSON(filepath.Join(tmp, "a4sx", "cells.json"), cellsDoc1); err != nil {
		t.Fatal(err)
	}
	s, b = makeDocs()
	sid, bound, ok := adoptLocked(d, &s, &b, host, "new-sess", workDir)
	if !ok || sid != "new-sess" || strField(bound, "cell") != "erin" {
		t.Fatalf("adoptLocked failed: ok=%v sid=%q b=%v", ok, sid, bound)
	}
}

func TestB1StartProxyHookNoOpAndSeam(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatal(err)
	}
	iid := "ins_33333333333333333333333333333333"
	mid := "msh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Trap listener: default StartProxyFunc must be a clean no-op making zero requests.
	trapHits := 0
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits++
		w.WriteHeader(500)
	}))
	defer trap.Close()
	t.Setenv("HTTPS_PROXY", trap.URL)
	t.Setenv("HTTP_PROXY", trap.URL)
	StartProxyFunc(iid)
	if trapHits != 0 {
		t.Fatalf("default StartProxyFunc made %d unexpected requests", trapHits)
	}

	// Hook session-start invokes StartProxyFunc when bound & proxy is down (kills S4 mutant 4).
	myStart, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	origHost := findHostFunc
	origStart := StartProxyFunc
	t.Cleanup(func() {
		findHostFunc = origHost
		StartProxyFunc = origStart
	})
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{PID: os.Getpid(), Start: myStart}, true }
	var hookStartedIID string
	StartProxyFunc = func(gotIID string) { hookStartedIID = gotIID }

	if err := saveBindingsDoc(d, bindingsDoc{
		seq: 5,
		sessions: map[string]map[string]any{
			"sess-auto": {"cell": "erin", "mesh_id": mid, "mesh_name": "review-ring", "instance_id": iid, "cwd": tmp, "seq": int64(5)},
		},
	}); err != nil {
		t.Fatal(err)
	}
	var hookOut bytes.Buffer
	runHookStart(map[string]any{"session_id": "sess-auto", "cwd": tmp, "source": "resume"}, &hookOut)
	if hookStartedIID != iid {
		t.Fatalf("session-start did not invoke StartProxyFunc: got %q, want %q", hookStartedIID, iid)
	}
}

func TestB2RemovedCellRealSidecarNoLeakAndBaseMismatch(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("A4SX_BASE", "")
	t.Setenv("AGENT_MDX_BASE", "")
	if _, err := EnsureAttachDir(); err != nil {
		t.Fatal(err)
	}
	iid := "ins_44444444444444444444444444444444"
	mid := "msh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Trap proxy listener: if any code leaks a request to an external host, this catches it!
	trapHits := 0
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits++
		w.WriteHeader(500)
	}))
	defer trap.Close()
	t.Setenv("HTTPS_PROXY", trap.URL)
	t.Setenv("HTTP_PROXY", trap.URL)
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")

	regStatus := "revoked"
	regCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regCalls++
		if r.URL.Path != "/me/mesh/cells" || r.Header.Get("Authorization") != "Bearer secret-cell-key-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"cells":[{"instance_id":"`+iid+`","status":"`+regStatus+`"}]}`)
	}))
	defer srv.Close()

	// Seed key + Python-style erin.json sidecar (NO A4SX_BASE set!).
	keyRel := seedStoredCell(t, tmp, iid, "erin", mid, "review-ring", srv.URL, true)
	keyPath := filepath.Join(tmp, "a4sx", "keys", filepath.FromSlash(keyRel))
	if !strings.HasSuffix(keyMetaPath(keyPath), "erin.json") {
		t.Fatalf("wrong sidecar path: %s", keyMetaPath(keyPath))
	}
	cellsDoc := pyjson.Obj{
		{K: "v", V: 1},
		{K: "cells", V: []any{pyjson.Obj{
			{K: "instance_id", V: iid}, {K: "name", V: "erin"}, {K: "mesh_id", V: mid}, {K: "mesh_name", V: "review-ring"}, {K: "key", V: keyRel},
		}}},
	}
	if err := writeAttachJSON(filepath.Join(tmp, "a4sx", "cells.json"), cellsDoc); err != nil {
		t.Fatal(err)
	}
	b := map[string]any{"cell": "erin", "mesh_id": mid, "mesh_name": "review-ring", "instance_id": iid}

	// Non-refusal stop or synthetic mesh=removed must NOT call registry.
	if got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "network down"}, time.Second); got != "" || regCalls != 0 {
		t.Fatalf("non-refusal stop called registry: got=%q calls=%d", got, regCalls)
	}
	if got := removedCellText(b, map[string]any{"mesh": "removed"}, time.Second); got != "" || regCalls != 0 {
		t.Fatalf("synthetic mesh=removed should not trigger: got=%q calls=%d", got, regCalls)
	}

	// Real refusal stop + erin.json sidecar -> contacts srv.URL only, returns TextRemoved, 0 trap hits!
	got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "instance_revoked"}, 2*time.Second)
	wantCmd := "a4sx cell attach --mesh " + mid + " --json"
	want := fmtText(TextRemoved, "cell", "erin", "mesh", "review-ring", "cmd", wantCmd)
	if got != want || regCalls != 1 || trapHits != 0 {
		t.Fatalf("removedCellText revoked: calls=%d trap=%d\ngot:  %q\nwant: %q", regCalls, trapHits, got, want)
	}

	// Real refusal stop + registry says active -> returns "" (keeps TextMeshStopped).
	regStatus = "active"
	if got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "instance_revoked"}, 2*time.Second); got != "" || regCalls != 2 {
		t.Fatalf("removedCellText active should return empty: calls=%d got=%q", regCalls, got)
	}

	// Base-mismatch refusal: A4SX_BASE differs from erin.json sidecar -> refuses with 0 HTTP calls!
	regStatus = "revoked"
	t.Setenv("A4SX_BASE", "127.0.0.1:9")
	if got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "instance_revoked"}, 2*time.Second); got != "" || regCalls != 2 || trapHits != 0 {
		t.Fatalf("base mismatch did not refuse: got=%q calls=%d trap=%d", got, regCalls, trapHits)
	}
	t.Setenv("A4SX_BASE", "")

	// Missing sidecar & no env/amdx.json -> refuses BEFORE any HTTP request (zero hardcoded domain fallback, 0 trap hits!).
	_ = os.Remove(keyMetaPath(keyPath))
	if got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "instance_revoked"}, 2*time.Second); got != "" || regCalls != 2 || trapHits != 0 {
		t.Fatalf("missing base leaked HTTP request: got=%q calls=%d trap=%d", got, regCalls, trapHits)
	}

	// UTF-8 BOM amdx.json fallback works when sidecar has no base.
	cfgA4sx := filepath.Join(tmp, "cfg", "a4sx")
	if err := os.MkdirAll(cfgA4sx, 0o700); err != nil {
		t.Fatal(err)
	}
	bomJSON := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"base":"`+srv.URL+`"}`)...)
	if err := os.WriteFile(filepath.Join(cfgA4sx, "amdx.json"), bomJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := removedCellText(b, map[string]any{"mesh": "stopped", "mesh_why": "instance_revoked"}, 2*time.Second); got != want || regCalls != 3 || trapHits != 0 {
		t.Fatalf("BOM amdx.json fallback failed: calls=%d trap=%d got=%q", regCalls, trapHits, got)
	}
}

func TestS1BuildVersionLdflagsAndRegisterWithClaude(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "a4sx-ver-test.exe")
	testiso.BuildProxy(t, binPath, "-ldflags", "-X main.version=0.59.191")
	// Create a fake claude stub in t.TempDir() so the subprocess NEVER falls back to ancestor walk or touches host claude!
	fakeLog := filepath.Join(tmp, "fake-claude.log")
	var fakeClaude string
	if filepath.Separator == '\\' {
		fakeClaude = filepath.Join(tmp, "claude.cmd")
		script := "@echo off\r\necho %*>>\"" + fakeLog + "\"\r\nexit /b 0\r\n"
		if err := os.WriteFile(fakeClaude, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		fakeClaude = filepath.Join(tmp, "claude")
		script := "#!/bin/sh\necho \"$*\" >> \"" + fakeLog + "\"\nexit 0\n"
		if err := os.WriteFile(fakeClaude, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	stateDir := filepath.Join(tmp, "state")
	cmd := exec.Command(binPath, "plugin", "install", "claude-code")
	cmd.Env = []string{
		"XDG_STATE_HOME=" + stateDir,
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"CLAUDE_CONFIG_DIR=" + filepath.Join(tmp, "claude-cfg"),
		"HOME=" + tmp,
		"USERPROFILE=" + tmp,
		"APPDATA=" + filepath.Join(tmp, "appdata"),
		"LOCALAPPDATA=" + filepath.Join(tmp, "localappdata"),
		"A4SX_CLAUDE=" + fakeClaude,
		"A4SX_TEST_NO_ANCESTOR_CLAUDE=1",
		"PATH=" + tmp,
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
		"COMSPEC=" + os.Getenv("COMSPEC"),
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plugin install failed: %v\n%s", err, string(out))
	}
	mktDir := filepath.Join(stateDir, "a4sx", "claude-code-plugin")
	for _, rel := range []string{"a4sx-mesh/.claude-plugin/plugin.json", ".claude-plugin/marketplace.json"} {
		raw, err := os.ReadFile(filepath.Join(mktDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), `"version": "0.59.191"`) {
			t.Fatalf("%s missing stamped version 0.59.191:\n%s", rel, string(raw))
		}
	}
	logRaw, err := os.ReadFile(fakeLog)
	if err != nil || !strings.Contains(string(logRaw), "plugin install a4sx-mesh@a4sx") {
		t.Fatalf("fake claude stub did not record install: err=%v log=%q", err, string(logRaw))
	}

	// Verify exported RegisterWithClaude returns (false, "") in-process when no fake claude is present (never walks ancestors).
	t.Setenv("PATH", "")
	t.Setenv("A4SX_CLAUDE", "")
	if ok, why := RegisterWithClaude(mktDir, false); ok || why != "" {
		t.Fatalf("RegisterWithClaude without claude on PATH: ok=%v why=%q", ok, why)
	}
}

func TestClaudeCLIIsolationGuardRefusesHostBinary(t *testing.T) {
	// 1. With PATH and A4SX_CLAUDE empty, both guardedFindClaudeCLI and findClaudeCLI (with A4SX_TEST_NO_ANCESTOR_CLAUDE=1) return "".
	t.Setenv("PATH", "")
	t.Setenv("A4SX_CLAUDE", "")
	t.Setenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", "1")
	if got := findClaudeCLIFunc(); got != "" {
		t.Fatalf("findClaudeCLIFunc resolved %q when PATH/A4SX_CLAUDE empty", got)
	}
	if got := findClaudeCLI(); got != "" {
		t.Fatalf("findClaudeCLI resolved %q when A4SX_TEST_NO_ANCESTOR_CLAUDE=1", got)
	}

	// 2. If A4SX_CLAUDE points to any binary outside testTempRoot (including os.TempDir() itself; N1), guardedFindClaudeCLI MUST panic.
	outsidePaths := []string{
		filepath.Join(os.TempDir(), "claude-outside.exe"),
	}
	if filepath.Separator == '\\' {
		outsidePaths = append(outsidePaths, `C:\Program Files\Claude\claude.exe`)
	} else {
		outsidePaths = append(outsidePaths, "/usr/local/bin/claude")
	}
	for _, outsidePath := range outsidePaths {
		t.Setenv("A4SX_CLAUDE", outsidePath)
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_ = findClaudeCLIFunc()
		}()
		if !panicked {
			t.Fatalf("isolation guard failed to refuse outside claude binary %q", outsidePath)
		}
	}
}

func TestRegisterWithClaudeCtxTimeoutAndReinstall(t *testing.T) {
	// Place fake stubs inside testTempRoot so guardedFindClaudeCLI allows them.
	stubDir, err := os.MkdirTemp(testTempRoot, "reg-ctx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stubDir) })
	mktDir := filepath.Join(stubDir, "mkt")
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Fast stub: verify reinstall=false vs reinstall=true and Reinstalled reporting.
	logPath := filepath.Join(stubDir, "steps.log")
	var fastStub string
	if filepath.Separator == '\\' {
		fastStub = filepath.Join(stubDir, "claude.cmd")
		if err := os.WriteFile(fastStub, []byte("@echo off\r\necho %*>>\""+logPath+"\"\r\nexit /b 0\r\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		fastStub = filepath.Join(stubDir, "claude")
		if err := os.WriteFile(fastStub, []byte("#!/bin/sh\necho \"$*\" >> \""+logPath+"\"\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("A4SX_CLAUDE", fastStub)

	ok, reinstalled, detail := RegisterWithClaudeCtx(context.Background(), mktDir, false)
	if !ok || reinstalled || detail != "" {
		t.Fatalf("first RegisterWithClaudeCtx: ok=%v reinstalled=%v detail=%q", ok, reinstalled, detail)
	}
	raw1, err := os.ReadFile(logPath)
	if err != nil || strings.Contains(string(raw1), "marketplace update") || !strings.Contains(string(raw1), "plugin install a4sx-mesh@a4sx") {
		t.Fatalf("first install log unexpected: err=%v log=%q", err, string(raw1))
	}

	_ = os.WriteFile(logPath, nil, 0o600)
	ok, reinstalled, detail = RegisterWithClaudeCtx(context.Background(), mktDir, true)
	if !ok || !reinstalled || detail != "" {
		t.Fatalf("reinstall RegisterWithClaudeCtx: ok=%v reinstalled=%v detail=%q", ok, reinstalled, detail)
	}
	raw2, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw2), "plugin marketplace update a4sx") {
		t.Fatalf("reinstall log missing update step: err=%v log=%q", err, string(raw2))
	}

	// 2. Slow stub spawning a sleeping grandchild: verify ctx timeout kills BOTH child and grandchild (S1).
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gcPidFile := filepath.Join(stubDir, "grandchild.pid")
	var slowStub string
	if filepath.Separator == '\\' {
		slowStub = filepath.Join(stubDir, "claude-slow.cmd")
		script := "@echo off\r\nset A4SX_TEST_SLEEPER_HELPER=parent\r\nset A4SX_TEST_GRANDCHILD_PID_FILE=" + gcPidFile + "\r\n\"" + selfExe + "\"\r\n"
		if err := os.WriteFile(slowStub, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		slowStub = filepath.Join(stubDir, "claude-slow")
		script := "#!/bin/sh\nA4SX_TEST_SLEEPER_HELPER=parent A4SX_TEST_GRANDCHILD_PID_FILE=\"" + gcPidFile + "\" exec \"" + selfExe + "\"\n"
		if err := os.WriteFile(slowStub, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("A4SX_CLAUDE", slowStub)

	// Wait until grandchild PID appears, record its ProcStart while alive, then cancel ctx.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var gcPID int
	var gcStart string
	pidReady := make(chan struct{})
	go func() {
		defer close(pidReady)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if raw, err := os.ReadFile(gcPidFile); err == nil {
				if p, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && p > 0 {
					if st, err := pf.ProcStart(p); err == nil && st != "" {
						gcPID, gcStart = p, st
						cancel()
						return
					}
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	start := time.Now()
	ok, reinstalled, detail = RegisterWithClaudeCtx(ctx, mktDir, false)
	<-pidReady
	elapsed := time.Since(start)
	if ok || reinstalled || detail != context.Canceled.Error() {
		t.Fatalf("canceled RegisterWithClaudeCtx: ok=%v reinstalled=%v detail=%q, want %q", ok, reinstalled, detail, context.Canceled.Error())
	}
	if elapsed > 4*time.Second {
		t.Fatalf("timeout took %v (child process tree was not killed promptly)", elapsed)
	}
	if gcPID <= 0 || gcStart == "" {
		t.Fatalf("grandchild never started (gcPID=%d gcStart=%q)", gcPID, gcStart)
	}
	// Poll briefly for OS process table teardown, then assert the grandchild process itself is DEAD (S1).
	dead := false
	for i := 0; i < 40; i++ {
		if !ProcLive(gcPID, gcStart) {
			dead = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !dead {
		if p, err := os.FindProcess(gcPID); err == nil {
			_ = p.Kill()
		}
		t.Fatalf("grandchild pid %d survived tree kill after ctx cancel!", gcPID)
	}

	// 3. Verify RegisterWithClaude applies cellAttachPluginBudget (15s default, N2).
	if CellAttachPluginBudget != 15*time.Second {
		t.Fatalf("CellAttachPluginBudget = %v, want 15s", CellAttachPluginBudget)
	}
	origBudget := cellAttachPluginBudget
	t.Cleanup(func() { cellAttachPluginBudget = origBudget })
	cellAttachPluginBudget = 250 * time.Millisecond
	_ = os.Remove(gcPidFile)
	startBudget := time.Now()
	okWrap, detailWrap := RegisterWithClaude(mktDir, false)
	if okWrap || !strings.Contains(detailWrap, "took longer than") {
		t.Fatalf("RegisterWithClaude budget wrapper: ok=%v detail=%q", okWrap, detailWrap)
	}
	if time.Since(startBudget) > 3*time.Second {
		t.Fatalf("RegisterWithClaude did not honor cellAttachPluginBudget (%v)", time.Since(startBudget))
	}
}

func TestS3StartMatchesAndSameDirNonExistent(t *testing.T) {
	// Windows FILETIME vs .NET ticks tolerance.
	if !startMatches("639000000000000000", "134420223786174237", "windows") {
		t.Fatal("windows FILETIME vs .NET ticks should match")
	}
	if startMatches("134420223786174238", "134420223786174237", "windows") {
		t.Fatal("two different windows FILETIMEs should not match")
	}
	// macOS spacing, epoch, and timezone shift tolerance.
	base := "Thu Dec 17 21:05:03 2026"
	if !startMatches("Thu Dec  17 21:05:03 2026", base, "darwin") {
		t.Fatal("macOS spacing tolerance failed")
	}
	if !startMatches("Thu Dec 17 23:05:03 2026", base, "darwin") {
		t.Fatal("macOS +2h timezone shift tolerance failed")
	}
	if startMatches("Fri Dec 18 22:05:03 2026", base, "darwin") {
		t.Fatal("macOS +25h shift should not match")
	}
	// sameDir on non-existent path resolves longest existing ancestor.
	tmp := t.TempDir()
	p1 := filepath.Join(tmp, "does-not-exist", "sub")
	p2 := filepath.Join(tmp, "does-not-exist", "x", "..", "sub")
	if !sameDir(p1, p2) {
		t.Fatalf("sameDir failed for non-existent paths %q vs %q", p1, p2)
	}
}

func TestHookModeAllowlistResetAndRealBinaryLatency(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)

	modesDir := filepath.Join(tmp, "a4sx", "attach", "modes")
	if err := pf.MkdirAllPrivate(modesDir); err != nil {
		t.Fatal(err)
	}

	// Unknown mode must be rejected with no file written (kills mutant 2).
	var out bytes.Buffer
	rc := RunHook([]string{"mode"}, strings.NewReader(`{"session_id":"sess-bad","permission_mode":"evilMode"}`), &out)
	if rc != 0 || out.Len() != 0 {
		t.Fatalf("bad mode hook: rc=%d out=%q", rc, out.String())
	}
	if _, err := os.Stat(filepath.Join(modesDir, "sess-bad.json")); !os.IsNotExist(err) {
		t.Fatalf("mode allowlist failed: wrote file for unknown mode")
	}

	// Valid mode writes exact Python-style JSON bytes (S5).
	rc = RunHook([]string{"mode"}, strings.NewReader(`{"session_id":"sess-1","permission_mode":"default"}`), &out)
	if rc != 0 || out.Len() != 0 {
		t.Fatalf("mode hook: rc=%d out=%q", rc, out.String())
	}
	modePath := filepath.Join(modesDir, "sess-1.json")
	raw, err := os.ReadFile(modePath)
	if err != nil {
		t.Fatalf("read mode file: %v", err)
	}
	if string(raw) != `{"v": 1, "perm_mode": "default", "session_id": "sess-1"}` {
		t.Fatalf("mode file bytes = %q, want exact Python-default separators", string(raw))
	}

	// resetModeFile removes pre-existing mode file on session-start (kills mutant 3).
	resetModeFile(filepath.Join(tmp, "a4sx", "attach"), "sess-1")
	if _, err := os.Stat(modePath); !os.IsNotExist(err) {
		t.Fatalf("resetModeFile did not remove %s", modePath)
	}

	// Build real compiled binary and time real subprocess `cc-plugin hook mode` < 100 ms (S6).
	binPath := filepath.Join(tmp, "a4sx-mode-bench.exe")
	testiso.BuildProxy(t, binPath)
	env := append(os.Environ(), "XDG_STATE_HOME="+tmp)
	payload := `{"session_id":"sess-bench","permission_mode":"plan"}`
	// Warm OS page cache once, then measure invocation latency.
	warm := exec.Command(binPath, "cc-plugin", "hook", "mode")
	warm.Env = env
	warm.Stdin = strings.NewReader(payload)
	if err := warm.Run(); err != nil {
		t.Fatalf("warm mode hook failed: %v", err)
	}
	cmd := exec.Command(binPath, "cc-plugin", "hook", "mode")
	cmd.Env = env
	cmd.Stdin = strings.NewReader(payload)
	start := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatalf("timed mode hook failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("real binary `cc-plugin hook mode` took %v, want < 100ms", elapsed)
	}
	var doc map[string]any
	b, err := os.ReadFile(filepath.Join(modesDir, "sess-bench.json"))
	if err != nil || json.Unmarshal(b, &doc) != nil || doc["perm_mode"] != "plan" {
		t.Fatalf("bench mode file invalid: err=%v raw=%q", err, string(b))
	}
}

// TestMCPStatusNeverRequestsDetailLinksAndOmitsLinkList verifies that ccplugin's
// `queryStatus` and full `RunMCP` `status` tool path never request `?detail=links`
// and never expose `link_list` against a `/v1/status` handler that returns `link_list`
// only when `?detail=links` is requested.
func TestMCPStatusNeverRequestsDetailLinksAndOmitsLinkList(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatal(err)
	}
	iid := "ins_55555555555555555555555555555555"
	mid := "msh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tok := strings.Repeat("a", 64)

	var mu sync.Mutex
	var statusQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-A4sx-Host") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/peers":
			_, _ = io.WriteString(w, `{"peers":["bob"]}`)
		case "/v1/status":
			mu.Lock()
			statusQueries = append(statusQueries, r.URL.RawQuery)
			mu.Unlock()
			resp := map[string]any{
				"cell":         "erin",
				"mesh":         "up",
				"links":        1,
				"no_out_rules": false,
			}
			if r.URL.Query().Get("detail") == "links" {
				resp["link_list"] = []map[string]any{
					{"name": "bob", "state": "up", "via": "lan", "last_seen": 1700000000},
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	myStart, err := pf.ProcStart(os.Getpid())
	if err != nil || myStart == "" {
		t.Fatalf("ProcStart(self): start=%q err=%v", myStart, err)
	}
	st := &proxyState{InstanceID: iid, Cell: "erin", MeshID: mid, Port: port, Token: tok}
	host := HostIdentity{PID: os.Getpid(), Start: myStart}

	// 1. Direct queryStatus call must omit link_list and send no query string.
	r := queryStatus(st, host, 2*time.Second)
	if r == nil {
		t.Fatal("queryStatus returned nil")
	}
	if _, leaked := r["link_list"]; leaked {
		t.Fatalf("queryStatus must not receive link_list, got %v", r["link_list"])
	}
	if links, ok := pyjson.Int(r["links"]); !ok || links != 1 {
		t.Fatalf("queryStatus missing links=1: %v", r)
	}

	// 2. Full RunMCP `status` tool call via real FindClaudeHost() ancestor discovery.
	cellsDir := filepath.Join(d, "cells")
	if err := pf.MkdirAllPrivate(cellsDir); err != nil {
		t.Fatal(err)
	}
	if err := writeAttachJSON(filepath.Join(cellsDir, iid+".json"), pyjson.Obj{
		{K: "v", V: 1},
		{K: "pid", V: os.Getpid()},
		{K: "proc_start", V: myStart},
		{K: "port", V: port},
		{K: "token", V: tok},
		{K: "cell", V: "erin"},
		{K: "mesh_id", V: mid},
		{K: "instance_id", V: iid},
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveBindingsDoc(d, bindingsDoc{
		seq: 5,
		sessions: map[string]map[string]any{
			"sess-mcp-status": {"cell": "erin", "mesh_id": mid, "mesh_name": "review-ring", "instance_id": iid, "cwd": tmp, "seq": int64(5)},
		},
	}); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "@anthropic-ai/claude-code")
	cmd.Env = append(os.Environ(), "XDG_STATE_HOME="+tmp, "A4SX_TEST_CC_MCP_HELPER=host")
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("cc-plugin RunMCP status helper failed: %v\nstderr=%s", err, stderr.String())
	}

	var rpcResp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rpcResp); err != nil {
		t.Fatalf("bad JSON-RPC reply %q: %v", stdout.String(), err)
	}
	res, _ := rpcResp["result"].(map[string]any)
	if res["isError"] != false {
		t.Fatalf("cc-plugin MCP status returned error: %v", rpcResp)
	}
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("expected 1 content item, got %v", rpcResp)
	}
	txt, _ := content[0].(map[string]any)["text"].(string)
	wantTxt := fmtText(TextMStatusBound, "cell", "erin", "mesh", "review-ring", "n", "1")
	if txt != wantTxt {
		t.Fatalf("cc-plugin MCP status text = %q, want %q", txt, wantTxt)
	}
	if strings.Contains(txt, "link_list") || strings.Contains(txt, "last_seen") {
		t.Fatalf("cc-plugin MCP status output leaked link_list/last_seen: %q", txt)
	}

	mu.Lock()
	gotQueries := append([]string(nil), statusQueries...)
	mu.Unlock()
	if len(gotQueries) != 2 || gotQueries[0] != "" || gotQueries[1] != "" {
		t.Fatalf("ccplugin status must never request ?detail=links; saw queries=%q", gotQueries)
	}

	// Sanity check: the same handler DOES emit link_list when ?detail=links is explicitly requested.
	cli := meshmcp.NewAttachClient(2 * time.Second)
	code, optIn, _, err := cli.Do(st.endpoint(host), http.MethodGet, "/v1/status?detail=links", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("opt-in detail=links check failed: code=%d err=%v", code, err)
	}
	if ll, ok := optIn["link_list"].([]any); !ok || len(ll) != 1 {
		t.Fatalf("expected handler to return link_list on ?detail=links, got %v", optIn)
	}
}
