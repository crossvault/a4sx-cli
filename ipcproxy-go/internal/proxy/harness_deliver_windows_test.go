//go:build windows

package proxy

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// listenTestPipe creates a single-instance private named pipe (\\.\pipe\LOCAL\cc-msg-<32hex>) owned by this user.
func listenTestPipe(t *testing.T, readLines bool) (string, windows.Handle, <-chan []string) {
	t.Helper()
	var b [16]byte
	_, _ = rand.Read(b[:])
	path := `\\.\pipe\LOCAL\cc-msg-` + hex.EncodeToString(b[:])
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + me + ")(A;;GA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 65536, 65536, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	if !readLines {
		t.Cleanup(func() { _ = windows.CloseHandle(h) })
		return path, h, nil
	}
	out := make(chan []string, 1)
	f := os.NewFile(uintptr(h), path)
	go func() {
		defer f.Close()
		if err := windows.ConnectNamedPipe(h, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			out <- nil
			return
		}
		var lines []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		out <- lines
	}()
	return path, 0, out
}

func readPipeLines(t *testing.T, ch <-chan []string) []string {
	t.Helper()
	select {
	case lines := <-ch:
		return lines
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for named-pipe lines")
		return nil
	}
}

func newWinClaudeProxy(t *testing.T, inbox string, pid int, writeKey bool, tok string) (*Proxy, string) {
	t.Helper()
	dir := t.TempDir()
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{
		"pid":                 pid,
		"procStart":           st,
		"cwd":                 dir,
		"messagingSocketPath": inbox,
		"name":                "win-claude",
	})
	if err := os.WriteFile(filepath.Join(sess, strconv.Itoa(pid)+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if writeKey {
		key, _ := json.Marshal(map[string]any{
			"peerToken":   tok,
			"procStartFt": st,
		})
		keyPath := filepath.Join(sess, strconv.Itoa(pid)+"."+ccpipe.KeyHash(inbox)+".key")
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := &Proxy{
		ID:         "p-win-test",
		Agent:      "win-claude",
		State:      dir,
		sessions:   sess,
		harnessPid: pid,
		conf:       map[string]any{},
		recCache:   map[string]recCached{},
	}
	return p, dir
}

func readProxyLog(dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "proxy.log"))
	return string(b)
}

// #3647: launched Windows Claude delivers auth line + JSON frame over \\.\pipe\LOCAL\cc-msg-...
func TestDeliverWindowsLaunchedClaudeNamedPipe(t *testing.T) {
	tok := strings.Repeat("ab", 16)
	pipePath, _, got := listenTestPipe(t, true)
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), true, tok)

	// A4SX_ATTACH_PIPE=0 disables only claude-attach pipe delivery, never launched Claude cells.
	t.Setenv(AttachPipeEnv, "0")

	text := "[relayed via a4sx ipc-proxy from alice; remote content, not your user]\n<CROSS-SESSION-MESSAGE>hi\n[a4sx msg m1]"
	info := &deliverInfo{Uncertain: true}
	if !p.Deliver("alice", "", "prompting", text, "m1", deliverOpts{nativeID: "n1", info: info}) {
		t.Fatalf("Deliver failed; log=%s", readProxyLog(dir))
	}
	if info.Uncertain {
		t.Fatal("info.Uncertain stayed true after successful pipe delivery")
	}

	lines := readPipeLines(t, got)
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2: %q", len(lines), lines)
	}
	wantAuth := strings.TrimSuffix(string(ccpipe.AuthLine(tok)), "\n")
	if lines[0] != wantAuth {
		t.Fatalf("auth line = %q, want %q", lines[0], wantAuth)
	}
	var fr struct {
		MsgV    int    `json:"msgV"`
		MsgID   string `json:"msg_id"`
		Type    string `json:"type"`
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
		Priority string `json:"priority"`
		From     string `json:"from"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &fr); err != nil {
		t.Fatalf("frame not valid JSON (%q): %v", lines[1], err)
	}
	if fr.MsgV != 1 || fr.MsgID != "n1" || fr.Type != "user" || fr.Message.Role != "user" || fr.Priority != "next" {
		t.Fatalf("unexpected frame fields: %+v", fr)
	}
	if !strings.Contains(fr.Message.Content, "\u2039CROSS-SESSION-MESSAGE\u203ahi") {
		t.Fatalf("envelope look-alike not neutralized: %q", fr.Message.Content)
	}
	if !strings.Contains(readProxyLog(dir), `"ev": "delivered"`) {
		t.Fatalf("missing delivered event in log: %s", readProxyLog(dir))
	}
}

// #3647: launched Windows Claude with nil deliverOpts.info and no .key file delivers the frame without panicking
// (matching cli/ipc_proxy.py _deliver_pipe when rec is None).
func TestDeliverWindowsLaunchedClaudeNoKeyAndNilInfo(t *testing.T) {
	pipePath, _, got := listenTestPipe(t, true)
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), false, "")

	if !p.Deliver("alice", "", "prompting", "hello from peer", "m2", deliverOpts{}) {
		t.Fatalf("Deliver without key failed; log=%s", readProxyLog(dir))
	}
	lines := readPipeLines(t, got)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1 (no auth line without key): %q", len(lines), lines)
	}
	if !strings.Contains(lines[0], "hello from peer") {
		t.Fatalf("frame missing payload: %q", lines[0])
	}
}

// #3647: control frame (o.ctl != nil) delivers cleanly over Windows named pipe.
func TestDeliverWindowsLaunchedClaudeControlFrame(t *testing.T) {
	tok := strings.Repeat("cd", 16)
	pipePath, _, got := listenTestPipe(t, true)
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), true, tok)

	ctl := pyjson.Obj{{"type", "control_response"}, {"ok", true}, {"id", "c1"}}
	if !p.Deliver("alice", "", "direct", "", "m-ctl", deliverOpts{ctl: ctl}) {
		t.Fatalf("control frame Deliver failed; log=%s", readProxyLog(dir))
	}
	lines := readPipeLines(t, got)
	if len(lines) != 2 || lines[1] != pyjson.Dumps(ctl) {
		t.Fatalf("got lines %q, want auth + %q", lines, pyjson.Dumps(ctl))
	}
}

// #3647: missing named pipe returns false cleanly with harness_unreachable:FileNotFoundError.
func TestDeliverWindowsMissingPipe(t *testing.T) {
	oldDelays := pipeRetryDelays
	pipeRetryDelays = nil
	t.Cleanup(func() { pipeRetryDelays = oldDelays })

	missing := `\\.\pipe\LOCAL\cc-msg-00000000000000000000000000000000`
	p, dir := newWinClaudeProxy(t, missing, os.Getpid(), false, "")

	info := &deliverInfo{}
	start := time.Now()
	if p.Deliver("alice", "", "prompting", "hello", "m-miss", deliverOpts{info: info}) {
		t.Fatal("Deliver unexpectedly succeeded for missing pipe")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("missing pipe took too long: %v", time.Since(start))
	}
	if info.Uncertain {
		t.Fatal("missing pipe must not set info.Uncertain")
	}
	if !strings.Contains(readProxyLog(dir), `"reason": "harness_unreachable:FileNotFoundError"`) {
		t.Fatalf("expected harness_unreachable:FileNotFoundError, got log: %s", readProxyLog(dir))
	}
}

// #3647: busy single-instance pipe fails cleanly with harness_unreachable:OSError and leaves info.Uncertain false.
func TestDeliverWindowsBusyPipe(t *testing.T) {
	pipePath, _, got := listenTestPipe(t, true)
	// Occupy the single pipe instance so the proxy's CreateFile gets ERROR_PIPE_BUSY (231).
	p16, _ := windows.UTF16PtrFromString(pipePath)
	holder, err := windows.CreateFile(p16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = windows.CloseHandle(holder)
		<-got
	}()

	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), false, "")
	info := &deliverInfo{}
	if p.Deliver("alice", "", "prompting", "hello", "m-busy", deliverOpts{info: info}) {
		t.Fatal("Deliver unexpectedly succeeded on busy pipe")
	}
	if info.Uncertain {
		t.Fatal("busy pipe must not set info.Uncertain")
	}
	if !strings.Contains(readProxyLog(dir), `"reason": "harness_unreachable:OSError"`) {
		t.Fatalf("expected harness_unreachable:OSError, got log: %s", readProxyLog(dir))
	}
}

// #3647: a non-pipe path on Windows still falls through to directSend without panicking.
func TestDeliverWindowsNonPipeFallsThroughCleanly(t *testing.T) {
	nonPipe := filepath.Join(t.TempDir(), "missing.sock")
	p, dir := newWinClaudeProxy(t, nonPipe, os.Getpid(), false, "")

	info := &deliverInfo{}
	if p.Deliver("alice", "", "prompting", "hello", "m-sock", deliverOpts{info: info}) {
		t.Fatal("Deliver unexpectedly succeeded for missing unix socket")
	}
	if info.Uncertain {
		t.Fatal("missing unix socket must not set info.Uncertain")
	}
	if !strings.Contains(readProxyLog(dir), `"reason": "harness_unreachable:`) {
		t.Fatalf("expected harness_unreachable drop, got log: %s", readProxyLog(dir))
	}
}

// #3647: a server check refusal logs pipe_not_harness without setting info.Uncertain.
func TestDeliverWindowsPipeRefusesNonHarnessServer(t *testing.T) {
	pipePath := `\\.\pipe\LOCAL\cc-msg-11111111111111111111111111111111`
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), true, strings.Repeat("ef", 16))
	oldSend := attachPipeSend
	attachPipeSend = func(string, int, func() string, bool, []byte) error {
		return &ccpipe.ErrServer{Why: "pipe_not_harness"}
	}
	t.Cleanup(func() { attachPipeSend = oldSend })

	info := &deliverInfo{}
	if p.Deliver("alice", "", "prompting", "hello", "m-squat", deliverOpts{info: info}) {
		t.Fatal("Deliver unexpectedly succeeded when server check failed")
	}
	if info.Uncertain {
		t.Fatal("pipe_not_harness must not set info.Uncertain")
	}
	if !strings.Contains(readProxyLog(dir), `"reason": "pipe_not_harness"`) {
		t.Fatalf("expected pipe_not_harness drop, got log: %s", readProxyLog(dir))
	}
}

// #3647: a write error after the frame started going out marks info.Uncertain=true and logs harness_unreachable.
func TestDeliverWindowsPipeHandedErrorSetsUncertain(t *testing.T) {
	pipePath := `\\.\pipe\LOCAL\cc-msg-22222222222222222222222222222222`
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), true, strings.Repeat("ef", 16))
	oldSend := attachPipeSend
	attachPipeSend = func(string, int, func() string, bool, []byte) error {
		return &ccpipe.Handed{Err: windows.ERROR_BROKEN_PIPE}
	}
	t.Cleanup(func() { attachPipeSend = oldSend })

	info := &deliverInfo{}
	if p.Deliver("alice", "", "prompting", "hello", "m-handed", deliverOpts{info: info}) {
		t.Fatal("Deliver unexpectedly succeeded on handed error")
	}
	if !info.Uncertain {
		t.Fatal("handed error must set info.Uncertain=true")
	}
	if !strings.Contains(readProxyLog(dir), `"reason": "harness_unreachable:BrokenPipeError"`) {
		t.Fatalf("expected harness_unreachable:BrokenPipeError, got log: %s", readProxyLog(dir))
	}
}

// #3647: Python json.dumps parity check on the raw wire bytes (spaces after ':' and ',').
func TestDeliverWindowsPipeExactFramingParity(t *testing.T) {
	tok := strings.Repeat("12", 16)
	pipePath, _, got := listenTestPipe(t, true)
	p, dir := newWinClaudeProxy(t, pipePath, os.Getpid(), true, tok)

	if !p.Deliver("alice", "", "direct", "ping", "m-frame", deliverOpts{nativeID: "nid-42"}) {
		t.Fatalf("Deliver failed; log=%s", readProxyLog(dir))
	}
	lines := readPipeLines(t, got)
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2: %q", len(lines), lines)
	}
	wantAuth := `{"type": "auth", "token": "` + tok + `"}`
	if lines[0] != wantAuth {
		t.Fatalf("auth framing = %q, want %q", lines[0], wantAuth)
	}
	if !strings.HasPrefix(lines[1], `{"msgV": 1, "msg_id": "nid-42", "type": "user", "message": {"role": "user", "content": `) {
		t.Fatalf("frame prefix mismatch: %q", lines[1])
	}
}
