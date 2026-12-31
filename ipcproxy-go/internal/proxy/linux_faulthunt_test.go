//go:build linux

package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const faultHuntStormEnv = "A4SX_TEST_LINUX_FAULTHUNT_STORM"

// TestLinuxFaultHunt_SpacesUnicodeAndLongPaths verifies that spaces, parentheses,
// single quotes, and multi-byte UTF-8 paths work cleanly for MCP inbox, agy store,
// attach binding/session resolution, and that the AF_UNIX socket path guard enforces
// byte length (not rune count) on multi-byte UTF-8 paths.
func TestLinuxFaultHunt_SpacesUnicodeAndLongPaths(t *testing.T) {
	base := t.TempDir()
	tricky := filepath.Join(base, "my project (v2)", "über-dir", "cell 'αβγ'")
	stateDir := filepath.Join(tricky, "state")
	attachDir := filepath.Join(tricky, "attach")
	for _, d := range []string{stateDir, attachDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. MCPInbox under spaces + Unicode path.
	inbox, err := NewMCPInbox(MCPInboxDir(stateDir), "ins_Unicode01")
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	msg := MCPInboxMessage{
		MsgID: "m-unicode-1",
		From:  "alice",
		To:    "bob",
		Mesh:  "msh_demo",
		Body:  "hello from über-dir (v2)",
	}
	if err := inbox.Append(msg); err != nil {
		t.Fatalf("MCPInbox.Append under spaces/unicode: %v", err)
	}
	sums, unread, err := inbox.List(true, 10)
	if err != nil || unread != 1 || len(sums) != 1 || sums[0].MsgID != "m-unicode-1" {
		t.Fatalf("MCPInbox.List = (%v, %d, %v), want 1 unread", sums, unread, err)
	}
	got, err := inbox.Read("m-unicode-1")
	if err != nil || got.Body != msg.Body {
		t.Fatalf("MCPInbox.Read = (%+v, %v), want body %q", got, err, msg.Body)
	}
	if err := inbox.Ack("m-unicode-1"); err != nil {
		t.Fatalf("MCPInbox.Ack: %v", err)
	}

	// 2. agyattach.Store under spaces + Unicode path.
	store := agyattach.NewStore(attachDir, "ins_Unicode01")
	ref, err := store.Put(agyattach.StoredMessage{
		MsgID: "m-agy-uni-1",
		From:  "alice",
		To:    "bob",
		Body:  "payload in über-dir",
	})
	if err != nil || ref == "" {
		t.Fatalf("agyattach.Store.Put = (%q, %v)", ref, err)
	}
	gotAgy, err := store.ReadMessage(ref)
	if err != nil || gotAgy.Body != "payload in über-dir" {
		t.Fatalf("agyattach.Store.Get = (%+v, %v)", gotAgy, err)
	}
	if err := store.Purge(); err != nil {
		t.Fatalf("agyattach.Store.Purge: %v", err)
	}

	// 3. attachResolve + agyEndpoint.activeBinding with spaces/Unicode attachDir and cwd.
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart: %v", err)
	}
	sid := "11111111-2222-3333-4444-555555555555"
	sessDoc, _ := json.Marshal(map[string]any{
		"seq": 2,
		"regs": []any{
			map[string]any{
				"host_pid":   pid,
				"proc_start": start,
				"session_id": sid,
				"seq":        2,
				"fork":       false,
				"cwd":        tricky,
			},
		},
	})
	bindDoc, _ := json.Marshal(map[string]any{
		"seq": 2,
		"sessions": map[string]any{
			sid: map[string]any{
				"instance_id":              "ins_Unicode01",
				"seq":                      2,
				"harness":                  AgyAttachHarness,
				"comes_back_after_restart": true,
			},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), sessDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	gotSID, gotBD, ok := attachResolve(attachDir, pid, start)
	if !ok || gotSID != sid || gotBD["instance_id"] != "ins_Unicode01" {
		t.Fatalf("attachResolve under spaces/unicode = (%q, %v, %v)", gotSID, gotBD, ok)
	}

	// 4. Socket path length guard with multi-byte UTF-8 ("ü" is 2 bytes, 1 rune):
	// verify byte length (not rune count) is enforced against SockPathMax.
	shortBase, err := os.MkdirTemp("/tmp", "fh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortBase) })
	shortBase = Realpath(shortBase)

	runGuard := func(rt string) (int, string) {
		cfg := filepath.Join(shortBase, "cfg")
		for p, m := range map[string]string{cfg: OverlayMarker, rt: HrunMarker} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, m), []byte("Iaid\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestGuardSocksHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(),
			guardSocksEnv+"="+shortBase,
			guardSocksEnv+"_RT="+rt,
			guardSocksEnv+"_SOCK=s",
			"XDG_RUNTIME_DIR=", "CLAUDE_CONFIG_DIR=",
		)
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}

	// Build a runtime dir containing spaces & "ü" whose socket path is SockPathMax+1 bytes
	// even though its rune count is well below SockPathMax.
	fixed := len(shortBase) + len("/my ü ") + len("/cc-socks/") + len(LongestSockName)
	padBytes := SockPathMax + 1 - fixed
	if padBytes < 2 {
		t.Skipf("shortBase %s too long for socket byte-length test", shortBase)
	}
	// Use 2-byte UTF-8 "ü" characters so rune count << byte count.
	uCount := (padBytes + 1) / 2
	rtTooLong := filepath.Join(shortBase, "my ü "+strings.Repeat("ü", uCount))
	sockTooLong := filepath.Join(rtTooLong, "cc-socks", LongestSockName)
	if len(sockTooLong) <= SockPathMax {
		t.Fatalf("expected byte len > %d, got %d", SockPathMax, len(sockTooLong))
	}
	if rc, out := runGuard(rtTooLong); rc != ExitGuard || !strings.Contains(out, "is longer than") {
		t.Fatalf("over-length UTF-8 runtime dir: exit %d, want %d; out=%s", rc, ExitGuard, out)
	}

	// Now trim so byte length <= SockPathMax and verify it passes.
	rtFits := filepath.Join(shortBase, "my ü dir")
	if len(filepath.Join(rtFits, "cc-socks", LongestSockName)) > SockPathMax {
		t.Skipf("rtFits %s exceeds SockPathMax", rtFits)
	}
	if rc, out := runGuard(rtFits); rc != 0 {
		t.Fatalf("fitting UTF-8 runtime dir: exit %d, want 0; out=%s", rc, out)
	}
}

// TestLinuxFaultHunt_SymlinkedParentsVsUnsafeTargets verifies that symlinked parent
// directories (e.g. /home -> /var/home) work cleanly for MCPInbox and agyattach.Store,
// while unsafe symlink targets (symlinked inbox dir, symlinked store file, symlinked
// bindings.json/sessions.json) are strictly refused.
func TestLinuxFaultHunt_SymlinkedParentsVsUnsafeTargets(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real-parent")
	linkParent := filepath.Join(base, "link-parent")
	if err := os.MkdirAll(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked parent directory above stateDir / attachDir works cleanly.
	stateDir := filepath.Join(linkParent, "user", "state")
	attachDir := filepath.Join(linkParent, "user", "attach")
	inbox, err := NewMCPInbox(MCPInboxDir(stateDir), "ins_SymParent01")
	if err != nil {
		t.Fatalf("NewMCPInbox under symlinked parent: %v", err)
	}
	if err := inbox.Append(MCPInboxMessage{MsgID: "m-sym-1", From: "alice", Body: "ok"}); err != nil {
		t.Fatalf("MCPInbox.Append under symlinked parent: %v", err)
	}
	if got, err := inbox.Read("m-sym-1"); err != nil || got.Body != "ok" {
		t.Fatalf("MCPInbox.Read under symlinked parent = (%+v, %v)", got, err)
	}
	if err := inbox.Purge(); err != nil {
		t.Fatalf("MCPInbox.Purge under symlinked parent: %v", err)
	}

	store := agyattach.NewStore(attachDir, "ins_SymParent01")
	ref, err := store.Put(agyattach.StoredMessage{MsgID: "m-agy-sym-1", From: "alice", Body: "ok"})
	if err != nil {
		t.Fatalf("agyattach.Store.Put under symlinked parent: %v", err)
	}
	if got, err := store.ReadMessage(ref); err != nil || got.Body != "ok" {
		t.Fatalf("agyattach.Store.Get under symlinked parent = (%+v, %v)", got, err)
	}

	// 2. Unsafe symlink targets MUST be refused and never followed.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(outside, "decoy.json")
	if err := os.WriteFile(decoy, []byte(`{"sentinel":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2a. Symlinked inbox directory.
	badState := filepath.Join(base, "bad-state")
	if err := os.MkdirAll(filepath.Join(badState, "a4sx"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(badState, "a4sx", "inbox")); err != nil {
		t.Fatal(err)
	}
	badInbox, err := NewMCPInbox(MCPInboxDir(badState), "ins_BadInbox01")
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := badInbox.Append(MCPInboxMessage{MsgID: "m-bad-1", From: "alice", Body: "nope"}); !errors.Is(err, ErrMCPInboxSymlink) {
		t.Fatalf("Append through symlinked inbox dir = %v, want ErrMCPInboxSymlink", err)
	}

	// 2b. Symlinked inbox file.
	badFileState := filepath.Join(base, "bad-file-state")
	badInboxDir := MCPInboxDir(badFileState)
	if err := os.MkdirAll(badInboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(badInboxDir, "ins_BadFile01.json")); err != nil {
		t.Fatal(err)
	}
	badFileInbox, err := NewMCPInbox(badInboxDir, "ins_BadFile01")
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := badFileInbox.Append(MCPInboxMessage{MsgID: "m-bad-2", From: "alice", Body: "nope"}); !errors.Is(err, ErrMCPInboxSymlink) {
		t.Fatalf("Append through symlinked inbox file = %v, want ErrMCPInboxSymlink", err)
	}
	rawDecoy, _ := os.ReadFile(decoy)
	if string(rawDecoy) != `{"sentinel":true}` {
		t.Fatalf("decoy overwritten through inbox symlink: %s", rawDecoy)
	}

	// 2c. Symlinked agyattach store file.
	badAttach := filepath.Join(base, "bad-attach")
	if err := os.MkdirAll(filepath.Join(badAttach, "cells"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(badAttach, "cells", "ins_BadStore01.messages.json")); err != nil {
		t.Fatal(err)
	}
	badStore := agyattach.NewStore(badAttach, "ins_BadStore01")
	if _, err := badStore.Put(agyattach.StoredMessage{MsgID: "m-bad-3", From: "alice", Body: "nope"}); err == nil {
		t.Fatalf("agyattach.Store.Put through symlink succeeded, want error")
	}
	rawDecoy, _ = os.ReadFile(decoy)
	if string(rawDecoy) != `{"sentinel":true}` {
		t.Fatalf("decoy overwritten through agy store symlink: %s", rawDecoy)
	}

	// 2d. Symlinked bindings.json and sessions.json fail closed in attachReadJSON.
	if err := os.Symlink(decoy, filepath.Join(badAttach, "bindings.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(badAttach, "sessions.json")); err != nil {
		t.Fatal(err)
	}
	if m := attachReadJSON(filepath.Join(badAttach, "bindings.json")); m != nil {
		t.Fatalf("attachReadJSON followed symlinked bindings.json: %v", m)
	}
	if m := attachReadJSON(filepath.Join(badAttach, "sessions.json")); m != nil {
		t.Fatalf("attachReadJSON followed symlinked sessions.json: %v", m)
	}
}

// TestLinuxFaultHunt_CorruptTruncatedStateFiles verifies that truncated, zero-byte,
// or binary-corrupt bindings.json, sessions.json, restored.json, dedup.log,
// MCPInbox, and agyattach.Store fail closed or recover cleanly with zero panics
// and zero silent message loss.
func TestLinuxFaultHunt_CorruptTruncatedStateFiles(t *testing.T) {
	corruptPayloads := []struct {
		name string
		data []byte
	}{
		{"zero_byte", []byte{}},
		{"truncated_obj", []byte(`{"sessions":{"11111111-2222-3333-4444-555555555555":{"instance_id":"ins_Corrupt`)},
		{"binary_garbage", []byte{0x00, 0xff, 0xfe, 0x80, 0x01, 0x02}},
		{"wrong_type_array", []byte(`[1, 2, 3]`)},
		{"wrong_type_null", []byte(`null`)},
	}

	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart: %v", err)
	}

	for _, tc := range corruptPayloads {
		t.Run("attach_"+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"bindings.json", "sessions.json", "restored.json"} {
				if err := os.WriteFile(filepath.Join(dir, name), tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// attachResolve must fail closed without panicking.
			if sid, bd, ok := attachResolve(dir, pid, start); ok || sid != "" || bd != nil {
				t.Fatalf("attachResolve on corrupt %s = (%q, %v, %v), want unbound", tc.name, sid, bd, ok)
			}
			// attachPrune must not panic.
			_ = attachPrune(dir)
			// agyEndpoint.restoredBinding must fail closed without panicking.
			ep := &agyEndpoint{attachEndpoint: &attachEndpoint{dir: dir, iid: "ins_Corrupt01"}}
			if _, _, _, _, ok := ep.restoredBinding(); ok {
				t.Fatalf("restoredBinding on corrupt %s returned ok=true", tc.name)
			}
		})
	}

	// dedup.log: valid entry followed by truncated/garbage tail must recover the valid entry
	// with zero panic and survive compaction.
	t.Run("dedup_truncated_and_garbage", func(t *testing.T) {
		state := t.TempDir()
		now := nowF()
		validLine := dedupLine("m-survive-1", now)
		corruptLog := validLine + `{"m":"m-truncated","t":` + "\n" + "\x00\xff\xfe\n" + `{"m":123,"t":"bad"}` + "\n"
		if err := os.WriteFile(filepath.Join(state, "dedup.log"), []byte(corruptLog), 0o600); err != nil {
			t.Fatal(err)
		}
		d := NewDedup(state)
		if !d.Has("m-survive-1") {
			t.Fatalf("NewDedup lost valid msg_id before truncated tail")
		}
		if d.Add("m-survive-1") {
			t.Fatalf("NewDedup allowed duplicate of recovered msg_id")
		}
		if !d.Add("m-after-recover") {
			t.Fatalf("NewDedup failed to add new msg_id after recovery")
		}
	})

	t.Run("dedup_zero_byte", func(t *testing.T) {
		state := t.TempDir()
		if err := os.WriteFile(filepath.Join(state, "dedup.log"), []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		d := NewDedup(state)
		if !d.Add("m-zero-1") {
			t.Fatalf("NewDedup failed after zero-byte dedup.log")
		}
	})

	// MCPInbox: zero-byte recovers cleanly; truncated JSON fails closed without clobbering file.
	t.Run("mcp_inbox_corrupt", func(t *testing.T) {
		state := t.TempDir()
		inboxDir := MCPInboxDir(state)
		if err := os.MkdirAll(inboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(inboxDir, "ins_Corrupt02.json")

		// Zero-byte recovers cleanly.
		if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		inbox, err := NewMCPInbox(inboxDir, "ins_Corrupt02")
		if err != nil {
			t.Fatal(err)
		}
		if err := inbox.Append(MCPInboxMessage{MsgID: "m-zero-ok", From: "alice", Body: "ok"}); err != nil {
			t.Fatalf("MCPInbox.Append after zero-byte file: %v", err)
		}

		// Truncated JSON fails closed on Append/List/Read/Ack and does NOT overwrite the corrupt bytes.
		trunc := `{"v":1,"messages":[{"msg_id":"m-precious","body":"don't lose`
		if err := os.WriteFile(path, []byte(trunc), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := inbox.Append(MCPInboxMessage{MsgID: "m-new", From: "alice", Body: "new"}); err == nil {
			t.Fatalf("MCPInbox.Append on truncated JSON succeeded, want error (fail closed)")
		}
		if _, _, err := inbox.List(false, 10); err == nil {
			t.Fatalf("MCPInbox.List on truncated JSON succeeded, want error")
		}
		if _, err := inbox.Read("m-precious"); err == nil {
			t.Fatalf("MCPInbox.Read on truncated JSON succeeded, want error")
		}
		if err := inbox.Ack("m-precious"); err == nil {
			t.Fatalf("MCPInbox.Ack on truncated JSON succeeded, want error")
		}
		after, _ := os.ReadFile(path)
		if string(after) != trunc {
			t.Fatalf("corrupt inbox file was modified/clobbered: got %q", after)
		}
	})

	// agyattach.Store: zero-byte recovers cleanly; truncated JSON fails closed without clobbering file.
	t.Run("agy_store_corrupt", func(t *testing.T) {
		attachDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(attachDir, "cells"), 0o700); err != nil {
			t.Fatal(err)
		}
		store := agyattach.NewStore(attachDir, "ins_Corrupt03")
		if err := os.WriteFile(store.Path(), []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(agyattach.StoredMessage{MsgID: "m-zero-agy", From: "alice", Body: "ok"}); err != nil {
			t.Fatalf("agyattach.Store.Put after zero-byte: %v", err)
		}
		trunc := `{"v":1,"messages":[{"msg_id":"m-precious"`
		if err := os.WriteFile(store.Path(), []byte(trunc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(agyattach.StoredMessage{MsgID: "m-new-agy", From: "alice", Body: "new"}); err == nil {
			t.Fatalf("agyattach.Store.Put on truncated JSON succeeded, want error")
		}
		after, _ := os.ReadFile(store.Path())
		if string(after) != trunc {
			t.Fatalf("corrupt agy store file was clobbered: got %q", after)
		}
	})
}

// TestLinuxFaultHunt_StormHelper is the subprocess target for
// TestLinuxFaultHunt_SigtermSigkillRestartStormAndStaleCleanup.
func TestLinuxFaultHunt_StormHelper(t *testing.T) {
	dir := os.Getenv(faultHuntStormEnv)
	if dir == "" {
		return
	}
	iid := os.Getenv(faultHuntStormEnv + "_IID")
	readyFile := os.Getenv(faultHuntStormEnv + "_READY")
	regDir := filepath.Join(dir, "reg")
	sockPath := filepath.Join(regDir, "cell.sock")

	// Acquire single-instance run lock (tests dead-PID lock recovery after SIGKILL).
	AttachSingleInstance(dir, iid)

	// Bind link listener inside verified private registry dir (tests stale .sock cleanup after SIGKILL).
	stateDir := filepath.Join(dir, "state")
	_ = os.MkdirAll(stateDir, 0o700)
	p := &Proxy{
		State: stateDir,
		conf:  map[string]any{},
		reg:   &Registry{Path: regDir, SockPath: sockPath, Base: dir},
	}
	ln, code, msg, err := p.bindListenerErr()
	if err != nil || code != 0 {
		t.Fatalf("bindLinkListener failed: code=%d msg=%q err=%v", code, msg, err)
	}
	defer ln.Close()

	// Signal parent that lock + socket are active.
	if err := os.WriteFile(readyFile, []byte("ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Block until SIGTERM or SIGKILL.
	for {
		time.Sleep(time.Hour)
	}
}

// TestLinuxFaultHunt_SigtermSigkillRestartStormAndStaleCleanup hammers a cell's
// single-instance run lock and AF_UNIX link listener with rapid alternating SIGKILL
// and SIGTERM restarts, verifying dead-PID lock & stale .sock cleanup recovers
// cleanly every time without wedging, while still refusing planted non-sockets/symlinks.
func TestLinuxFaultHunt_SigtermSigkillRestartStormAndStaleCleanup(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fh-storm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	regDir := filepath.Join(dir, "reg")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	iid := "ins_Storm01"
	sockPath := filepath.Join(regDir, "cell.sock")

	signals := []syscall.Signal{
		syscall.SIGKILL,
		syscall.SIGTERM,
		syscall.SIGKILL,
		syscall.SIGKILL,
		syscall.SIGTERM,
		syscall.SIGKILL,
	}

	for round, sig := range signals {
		readyFile := filepath.Join(dir, "ready-"+strconv.Itoa(round))
		var outBuf bytes.Buffer
		cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxFaultHunt_StormHelper$", "-test.count=1")
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		cmd.Env = append(os.Environ(),
			faultHuntStormEnv+"="+dir,
			faultHuntStormEnv+"_IID="+iid,
			faultHuntStormEnv+"_READY="+readyFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("round %d start: %v", round, err)
		}

		// Wait for helper to acquire lock & bind socket.
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("round %d: helper did not become ready in time; out=%s", round, outBuf.String())
			}
			time.Sleep(15 * time.Millisecond)
		}

		// Verify the socket is actually live before killing.
		conn, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatalf("round %d: dial live sock: %v", round, err)
		}
		_ = conn.Close()

		// Deliver SIGKILL or SIGTERM and reap.
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatalf("round %d signal %v: %v", round, sig, err)
		}
		_ = cmd.Wait()

		// After SIGKILL, stale .sock and .run.lock files remain on disk!
		if sig == syscall.SIGKILL {
			if _, err := os.Lstat(sockPath); err != nil {
				t.Fatalf("round %d: expected stale sock after SIGKILL, got %v", round, err)
			}
			if _, err := os.Lstat(attachRunLockPath(dir, iid)); err != nil {
				t.Fatalf("round %d: expected stale run.lock after SIGKILL, got %v", round, err)
			}
		}
	}

	// Final check: current process recovers stale .sock cleanly after final SIGKILL.
	p := &Proxy{
		State: filepath.Join(dir, "state"),
		conf:  map[string]any{},
		reg:   &Registry{Path: regDir, SockPath: sockPath, Base: dir},
	}
	ln, code, msg, err := p.bindListenerErr()
	if err != nil || code != 0 {
		t.Fatalf("final recovery bindLinkListener failed: code=%d msg=%q err=%v", code, msg, err)
	}
	_ = ln.Close()
	_ = os.Remove(sockPath)

	// Safety check: planted regular file or symlink at sockPath MUST NOT be deleted.
	for _, kind := range []string{"regular", "symlink"} {
		_ = os.Remove(sockPath)
		decoy := filepath.Join(dir, "decoy-"+kind)
		if err := os.WriteFile(decoy, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if kind == "regular" {
			if err := os.WriteFile(sockPath, []byte("not-a-sock"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.Symlink(decoy, sockPath); err != nil {
				t.Fatal(err)
			}
		}
		ln2, code2, _, _ := p.bindListenerErr()
		if ln2 != nil {
			_ = ln2.Close()
			t.Fatalf("bindLinkListener accepted planted %s at sockPath", kind)
		}
		if code2 != ExitConfig {
			t.Fatalf("planted %s: code=%d, want %d", kind, code2, ExitConfig)
		}
		if _, err := os.Lstat(sockPath); err != nil {
			t.Fatalf("bindLinkListener deleted planted %s: %v", kind, err)
		}
	}
}

// TestLinuxFaultHunt_ReadOnlyStateDirDeliveryRefusal verifies that when the inbox,
// agy store, or dedup state directory becomes read-only during delivery, the proxy
// explicitly refuses with nack offline/not_ready, releases the msg_id from dedup,
// NEVER sends a false delivered/rcpt ACK, and delivers cleanly on retry once writable.
func TestLinuxFaultHunt_ReadOnlyStateDirDeliveryRefusal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores 0500 directory permissions")
	}

	makeFrame := func(p *Proxy, mid, body string) []byte {
		return []byte(`{"v": 1, "op": "msg", "msg_id": "` + mid + `", "body": "` + body + `", "rcpt": true,` +
			`"from": {"aid": "` + p.byName["alice"] + `", "name": "alice"}, "to": {"aid": "` + p.Aid + `"},` +
			`"hop": {"count": 1, "path": ["p-x"]}, "origin_proxy": "p-x"}`)
	}
	drainLink := func(l *Link) []string {
		var out []string
		for {
			select {
			case b := <-l.q:
				out = append(out, string(b))
			default:
				return out
			}
		}
	}

	// 1. MCP-attach delivery into a read-only inbox directory.
	t.Run("mcp_attach_readonly_inbox", func(t *testing.T) {
		p := bareProxy(t)
		inboxDir := MCPInboxDir(p.State)
		if err := os.MkdirAll(inboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		inbox, err := NewMCPInbox(inboxDir, "ins_ReadOnly01")
		if err != nil {
			t.Fatal(err)
		}
		p.mcpAttachEP = &mcpAttachEndpoint{
			attachEndpoint: &attachEndpoint{p: p, dir: p.State, iid: "ins_ReadOnly01"},
			inbox:          inbox,
		}
		p.conf["harness"] = MCPAttachHarness
		l := newLink(p, "p-x", nil, nil)

		// Lock inbox directory read-only.
		if err := os.Chmod(inboxDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(inboxDir, 0o700) })

		p.oneFrame(l, makeFrame(p, "m-ro-mcp-1", "must not be lost"))
		replies := drainLink(l)
		joined := strings.Join(replies, "\n")
		if strings.Contains(joined, `"op": "rcpt"`) {
			t.Fatalf("read-only inbox sent false rcpt ACK: %s", joined)
		}
		if !strings.Contains(joined, `"op": "nack"`) || !strings.Contains(joined, `"reason": "offline"`) {
			t.Fatalf("read-only inbox did not send nack offline: %s", joined)
		}
		if p.dedup.Has("m-ro-mcp-1") {
			t.Fatalf("msg_id stayed marked in dedup after read-only refusal")
		}

		// Restore write permissions and retry the SAME msg_id -> must deliver cleanly!
		if err := os.Chmod(inboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		p.oneFrame(l, makeFrame(p, "m-ro-mcp-1", "must not be lost"))
		replies = drainLink(l)
		joined = strings.Join(replies, "\n")
		if !strings.Contains(joined, `"op": "rcpt"`) {
			t.Fatalf("retry after writable did not send rcpt: %s", joined)
		}
		got, err := inbox.Read("m-ro-mcp-1")
		if err != nil || !strings.Contains(got.Body, "must not be lost") {
			t.Fatalf("inbox.Read after retry = (%+v, %v)", got, err)
		}
	})

	// 2. Agy-attach delivery into a read-only cells directory.
	t.Run("agy_attach_readonly_store", func(t *testing.T) {
		p := bareProxy(t)
		attachDir := t.TempDir()
		cellsDir := filepath.Join(attachDir, "cells")
		if err := os.MkdirAll(cellsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		pid := os.Getpid()
		start, err := pf.ProcStart(pid)
		if err != nil {
			t.Fatal(err)
		}
		sid := "22222222-3333-4444-5555-666666666666"
		sessDoc, _ := json.Marshal(map[string]any{
			"seq": 1,
			"regs": []any{
				map[string]any{"host_pid": pid, "proc_start": start, "session_id": sid, "seq": 1, "fork": false},
			},
		})
		bindDoc, _ := json.Marshal(map[string]any{
			"seq": 1,
			"sessions": map[string]any{
				sid: map[string]any{"instance_id": "ins_ReadOnly02", "seq": 1, "harness": AgyAttachHarness},
			},
		})
		if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), sessDoc, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindDoc, 0o600); err != nil {
			t.Fatal(err)
		}
		store := agyattach.NewStore(attachDir, "ins_ReadOnly02")
		p.agyAttachEP = &agyEndpoint{
			attachEndpoint: &attachEndpoint{p: p, dir: attachDir, iid: "ins_ReadOnly02"},
			store:          store,
		}
		p.conf["harness"] = AgyAttachHarness
		l := newLink(p, "p-x", nil, nil)

		if err := os.Chmod(cellsDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cellsDir, 0o700) })

		p.oneFrame(l, makeFrame(p, "m-ro-agy-1", "agy must not lose"))
		replies := drainLink(l)
		joined := strings.Join(replies, "\n")
		if strings.Contains(joined, `"op": "rcpt"`) {
			t.Fatalf("read-only agy store sent false rcpt ACK: %s", joined)
		}
		if !strings.Contains(joined, `"op": "nack"`) || !strings.Contains(joined, `"reason": "offline"`) {
			t.Fatalf("read-only agy store did not send nack offline: %s", joined)
		}
		if p.dedup.Has("m-ro-agy-1") {
			t.Fatalf("msg_id stayed marked in dedup after agy read-only refusal")
		}

		// Restore write permissions and retry -> delivered via pull fallback cleanly.
		if err := os.Chmod(cellsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		p.oneFrame(l, makeFrame(p, "m-ro-agy-1", "agy must not lose"))
		replies = drainLink(l)
		joined = strings.Join(replies, "\n")
		if !strings.Contains(joined, `"op": "rcpt"`) {
			t.Fatalf("agy retry after writable did not send rcpt: %s", joined)
		}
		got, err := store.ReadMessage(agyattach.ShortRef("m-ro-agy-1"))
		if err != nil || !strings.Contains(got.Body, "agy must not lose") {
			t.Fatalf("agy store.Get after retry = (%+v, %v)", got, err)
		}
	})

	// 3. Read-only p.State during dedup compaction.
	t.Run("dedup_compact_readonly_state", func(t *testing.T) {
		p := bareProxy(t)
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fds[1])
		p.hostHold = NewHostHold(p, fds[0])
		defer p.hostHold.conn.Close()
		l := newLink(p, "p-x", nil, nil)

		if err := os.Chmod(p.State, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p.State, 0o700) })

		// #2996/#3188 (PR #4529): dedup compaction is soft/best-effort on disk, so a read-only state dir
		// during compaction never fails delivery and keeps msg_id recorded in memory against duplicates.
		p.dedup.lines = 1 << 20 // force compaction on next Add
		p.oneFrame(l, makeFrame(p, "m-ro-dedup-1", "dedup test"))
		replies := drainLink(l)
		joined := strings.Join(replies, "\n")
		if !strings.Contains(joined, `"op": "rcpt"`) || !strings.Contains(joined, `"status": "held"`) {
			t.Fatalf("soft dedup compaction failed to deliver on read-only state dir: %s", joined)
		}
		if !p.dedup.Has("m-ro-dedup-1") {
			t.Fatalf("msg_id missing from in-memory dedup after soft compaction fault")
		}
		if n := p.hostHold.held.Len(); n != 1 {
			t.Fatalf("expected 1 held delivery, got %d", n)
		}
		if err := os.Chmod(p.State, 0o700); err != nil {
			t.Fatal(err)
		}
		p.oneFrame(l, makeFrame(p, "m-ro-dedup-1", "dedup test"))
		if n := p.hostHold.held.Len(); n != 1 {
			t.Fatalf("duplicate resend after soft compaction fault delivered twice: held=%d", n)
		}
	})

	// 4. Proxy.Event and rotateLog on read-only state dir must never panic and must
	// automatically resume writing once the state dir is writable again.
	t.Run("event_and_rotate_readonly_no_panic", func(t *testing.T) {
		p := bareProxy(t)
		// First, exercise openLog failure when p.logFh == nil.
		if err := os.Chmod(p.State, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p.State, 0o700) })
		p.Event("ro_open_attempt", "ok", false)

		// Restore write perms -> log opens and writes.
		if err := os.Chmod(p.State, 0o700); err != nil {
			t.Fatal(err)
		}
		p.Event("writable_open", "ok", true)

		// Now force rotateLog while state dir is read-only -> must not panic!
		if err := os.Chmod(p.State, 0o500); err != nil {
			t.Fatal(err)
		}
		p.logMu.Lock()
		p.logSize = ProxyLogMax
		p.logMu.Unlock()
		p.Event("ro_rotate_attempt", "ok", false)

		// Restore write perms -> next Event automatically reopens proxy.log and logs!
		if err := os.Chmod(p.State, 0o700); err != nil {
			t.Fatal(err)
		}
		p.Event("resumed_after_ro", "ok", true)
		raw, err := os.ReadFile(filepath.Join(p.State, "proxy.log"))
		if err != nil || !strings.Contains(string(raw), `"ev": "resumed_after_ro"`) {
			t.Fatalf("proxy.log did not resume writing after read-only cleared: err=%v raw=%s", err, raw)
		}
	})
}
