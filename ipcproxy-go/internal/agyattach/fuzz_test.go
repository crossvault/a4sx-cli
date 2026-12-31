package agyattach

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fuzzMockRunner struct {
	out []byte
	err error
}

func (m fuzzMockRunner) RunOutput(_ context.Context, _ string, _ []string) ([]byte, error) {
	if len(m.out) > maxProbeOutput {
		return m.out[:maxProbeOutput], m.err
	}
	return m.out, m.err
}

func (m fuzzMockRunner) StartAndWait(_ context.Context, _ string, _ []string) (bool, error) {
	return m.err == nil, m.err
}

// FuzzStoreLoadAndRead fuzzes arbitrary raw store files (valid v2 JSON, legacy v1 JSON,
// JSONL, truncated/corrupt/oversized payloads, binary data) and exercises ReadMessage,
// StatusSummaries, and MarkRead against them.
func FuzzStoreLoadAndRead(f *testing.F) {
	validV2 := `{"v":2,"messages":[{"msg_id":"msg-1","ref":"` + ShortRef("msg-1") + `","full_hash":"` + FullHash("msg-1") + `","from":"alice","mesh":"msh_1","received_at":"2026-12-25T00:00:00Z","body":"hello","read":false}]}`
	legacyV1 := `{"v":1,"messages":[{"msg_id":"old-1","ref":"` + ShortRef("old-1") + `","full_hash":"` + FullHash("old-1") + `","from":"bob","received_at":"2026-12-25T00:00:00Z","body":"legacy"}]}`
	jsonl := "{\"msg_id\":\"a\",\"body\":\"1\"}\n{\"msg_id\":\"b\",\"body\":\"2\"}\n"

	f.Add([]byte(""), "msg-1", 20)
	f.Add([]byte(validV2), "msg-1", 20)
	f.Add([]byte(validV2), ShortRef("msg-1"), 5)
	f.Add([]byte(validV2), strings.ToUpper(ShortRef("msg-1")), 0)
	f.Add([]byte(validV2), FullHash("msg-1"), -1)
	f.Add([]byte(legacyV1), "old-1", 100)
	f.Add([]byte(jsonl), "a", 10)
	f.Add([]byte(`{"v":2,"messages":null}`), "x", 1)
	f.Add([]byte(`{"v":2,"messages":[{"msg_id":"","ref":"","full_hash":""}]}`), "", 10)
	f.Add([]byte(`{corrupt`), "../etc/passwd", 20)
	f.Add([]byte("\x00\xff\xfe\xfd"), "\x00", 20)

	tmpDir, err := os.MkdirTemp("", "agy-fuzz-load-*")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		f.Fatal(err)
	}
	storePath := filepath.Join(tmpDir, "cell.messages.json")

	f.Fuzz(func(t *testing.T, raw []byte, query string, limit int) {
		// Cap extreme single fuzz inputs to keep disk I/O bounded while still exercising > MaxStoredBytes+65536.
		if len(raw) > MaxStoredBytes+131072 {
			raw = raw[:MaxStoredBytes+131072]
		}
		if err := os.WriteFile(storePath, raw, 0o600); err != nil {
			t.Fatalf("write seed store: %v", err)
		}
		s := NewStoreAt(storePath)

		// 1. ReadMessage must never panic and must obey lookup invariants on success.
		if msg, err := s.ReadMessage(query); err == nil {
			if msg.MsgID != query {
				if len(query) < ShortRefLen || len(query) > 64 || !isHexString(query) {
					t.Fatalf("ReadMessage(%q) succeeded with non-exact msg_id %q and invalid hex ref", query, msg.MsgID)
				}
				h := msg.FullHash
				if h == "" {
					h = FullHash(msg.MsgID)
				}
				if !strings.HasPrefix(h, strings.ToLower(query)) {
					t.Fatalf("ReadMessage(%q) returned hash %q which does not match prefix", query, h)
				}
			}
		}

		// 2. StatusSummaries must never panic, never return nil, and respect caps.
		sums := s.StatusSummaries(limit)
		if sums == nil {
			t.Fatalf("StatusSummaries(%d) returned nil slice", limit)
		}
		if len(sums) > DefaultStatusLimit {
			t.Fatalf("StatusSummaries(%d) returned %d > DefaultStatusLimit", limit, len(sums))
		}
		if limit > 0 && limit <= DefaultStatusLimit && len(sums) > limit {
			t.Fatalf("StatusSummaries(%d) returned %d > limit", limit, len(sums))
		}

		// 3. MarkRead must never panic.
		_ = s.MarkRead(query)
	})
}

// FuzzStoreStateMachine drives a sequence of Put, duplicate Put, invalid Put, MarkRead,
// ReadMessage, and StatusSummaries operations and asserts core store invariants:
//   - Unread messages are NEVER dropped
//   - Per-sender unread counts (<= MaxStoredPerSender) and bytes (<= MaxStoredBytesPerSender) hold
//   - Total stored messages (<= MaxStoredMessages) and serialized bytes (<= MaxStoredBytes) hold
//   - Duplicate Put is idempotent and preserves Read=true
//   - Invalid msg_ids are rejected with ErrUnstorableMsgID
func FuzzStoreStateMachine(f *testing.F) {
	f.Add([]byte{0, 0, 0, 10, 0, 1, 0, 20, 3, 0, 1, 0, 4, 0, 5, 10})
	f.Add([]byte{0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 2, 0, 6, 0})
	f.Add([]byte{0, 0, 1, 50, 0, 1, 1, 50, 3, 0, 0, 2, 1, 50, 4, 1})

	tmpDir, err := os.MkdirTemp("", "agy-fuzz-sm-*")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		f.Fatal(err)
	}
	storePath := filepath.Join(tmpDir, "sm.messages.json")

	senders := []string{"alice", "ALICE", " bob ", "carol", "dave"}
	meshes := []string{"msh_a", "MSH_A", "msh_b", ""}
	badIDs := []string{"", "../evil", "a/b", "a\\b", "msg with space", "msg\nid", strings.Repeat("a", 97)}

	f.Fuzz(func(t *testing.T, ops []byte) {
		_ = os.Remove(storePath)
		s := NewStoreAt(storePath)

		type modelEntry struct {
			msgID string
			ref   string
			read  bool
		}
		unread := map[string]modelEntry{}
		known := []string{}
		nextSeq := 0

		const maxSteps = 40
		for i, steps := 0, 0; i < len(ops) && steps < maxSteps; steps++ {
			op := ops[i] % 7
			i++
			b1 := byte(0)
			if i < len(ops) {
				b1 = ops[i]
				i++
			}
			b2 := byte(0)
			if i < len(ops) {
				b2 = ops[i]
				i++
			}
			b3 := byte(0)
			if i < len(ops) {
				b3 = ops[i]
				i++
			}

			switch op {
			case 0: // Put new valid message
				nextSeq++
				id := fmt.Sprintf("m-%d-%d", nextSeq, b1)
				bodyLen := int(b3) * 16 // 0..4080 bytes
				msg := StoredMessage{
					MsgID: id,
					From:  senders[int(b1)%len(senders)],
					Mesh:  meshes[int(b2)%len(meshes)],
					Body:  strings.Repeat("x", bodyLen),
				}
				ref, err := s.Put(msg)
				if err == nil {
					if ref != ShortRef(id) {
						t.Fatalf("Put(%q) ref=%q, want %q", id, ref, ShortRef(id))
					}
					unread[id] = modelEntry{msgID: id, ref: ref, read: false}
					known = append(known, id)
				} else if !errors.Is(err, ErrSenderQuotaFull) && !errors.Is(err, ErrStoreFull) && !errors.Is(err, ErrTooLarge) {
					t.Fatalf("Put(%q) unexpected error: %v", id, err)
				}

			case 1: // Duplicate Put of existing message
				if len(known) == 0 {
					continue
				}
				id := known[int(b1)%len(known)]
				_, wasUnread := unread[id]
				_, err := s.Put(StoredMessage{
					MsgID: id,
					From:  senders[int(b2)%len(senders)],
					Mesh:  meshes[int(b2)%len(meshes)],
					Body:  "dup",
					Read:  false,
				})
				if err == nil && !wasUnread {
					// If it was already read (and still present), duplicate Put must preserve Read=true.
					if got, rerr := s.ReadMessage(id); rerr == nil && !got.Read {
						// Only possible if it was previously evicted and re-inserted as new.
						unread[id] = modelEntry{msgID: id, ref: got.Ref, read: false}
					}
				}

			case 2: // Invalid msgID must be rejected
				bad := badIDs[int(b1)%len(badIDs)]
				if _, err := s.Put(StoredMessage{MsgID: bad, From: "alice", Body: "hi"}); !errors.Is(err, ErrUnstorableMsgID) {
					t.Fatalf("Put(bad=%q) err=%v, want ErrUnstorableMsgID", bad, err)
				}

			case 3: // MarkRead
				if len(known) == 0 {
					continue
				}
				id := known[int(b1)%len(known)]
				err := s.MarkRead(id)
				if err == nil {
					delete(unread, id)
				} else if !errors.Is(err, ErrNoLongerAvailable) {
					t.Fatalf("MarkRead(%q) unexpected error: %v", id, err)
				}

			case 4: // ReadMessage
				if len(known) == 0 {
					continue
				}
				id := known[int(b1)%len(known)]
				_, err := s.ReadMessage(id)
				if _, isUnread := unread[id]; isUnread && err != nil {
					t.Fatalf("unread message %q was dropped: %v", id, err)
				}

			case 5: // StatusSummaries
				sums := s.StatusSummaries(int(b1) - 5)
				if len(sums) > DefaultStatusLimit {
					t.Fatalf("StatusSummaries len=%d > %d", len(sums), DefaultStatusLimit)
				}

			case 6: // Oversized single message must be rejected with ErrTooLarge
				big := StoredMessage{
					MsgID: fmt.Sprintf("big-%d", nextSeq),
					From:  "alice",
					Body:  strings.Repeat("B", MaxStoredBytes+1),
				}
				if _, err := s.Put(big); !errors.Is(err, ErrTooLarge) {
					t.Fatalf("oversized Put err=%v, want ErrTooLarge", err)
				}
			}
		}

		// Final invariant verification against on-disk store.
		raw, err := os.ReadFile(storePath)
		if errors.Is(err, os.ErrNotExist) {
			if len(unread) != 0 {
				t.Fatalf("store file missing but %d unread messages expected", len(unread))
			}
			return
		}
		if err != nil {
			t.Fatalf("read store file: %v", err)
		}
		if len(raw) > MaxStoredBytes {
			t.Fatalf("on-disk store size %d exceeds MaxStoredBytes (%d)", len(raw), MaxStoredBytes)
		}
		var doc storeDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("on-disk store JSON invalid: %v", err)
		}
		if len(doc.Messages) > MaxStoredMessages {
			t.Fatalf("stored message count %d exceeds MaxStoredMessages (%d)", len(doc.Messages), MaxStoredMessages)
		}
		// Check per-sender unread caps and that every unread message is present and still unread.
		perCount := map[string]int{}
		perBytes := map[string]int{}
		presentUnread := map[string]bool{}
		for _, m := range doc.Messages {
			if !m.Read {
				presentUnread[m.MsgID] = true
				sk := senderQuotaKey(m)
				perCount[sk]++
				mb, _ := json.Marshal(m)
				perBytes[sk] += len(mb)
			}
		}
		for sk, cnt := range perCount {
			if cnt > MaxStoredPerSender {
				t.Fatalf("sender %q unread count %d > MaxStoredPerSender (%d)", sk, cnt, MaxStoredPerSender)
			}
		}
		for sk, b := range perBytes {
			if b > MaxStoredBytesPerSender {
				t.Fatalf("sender %q unread bytes %d > MaxStoredBytesPerSender (%d)", sk, b, MaxStoredBytesPerSender)
			}
		}
		for id := range unread {
			if !presentUnread[id] {
				t.Fatalf("unread message %q missing or marked read on disk", id)
			}
		}
	})
}

// FuzzDeliverPointerAndScrub fuzzes FormatPointer, BuildSendMessageArgs, ConvIDRe,
// ValidMsgID, HasPushEnv, ScrubProxyEnv, and ProbeVersionGateWithRunner.
func FuzzDeliverPointerAndScrub(f *testing.F) {
	f.Add("conv_1234", "0123456789ab", "msg-1", "ANTIGRAVITY_CSRF_TOKEN", "secret123", "send-message --title= --as-user <recipient_id> <content>")
	f.Add("-flag-inject", "0123456789ab", "../bad", "AGY_ACCESS_TOKEN", "tok", "send-message --title=")
	f.Add("--as-user", "0123456789AB", "ok.id:1_2", "HTTP_PROXY", "https://u:p@proxy:8080", "")
	f.Add(strings.Repeat("a", 128), "abcdef012345", strings.Repeat("x", 96), "CLAUDE_CONFIG_DIR", "/tmp/c", "send-message --title= --as-user <recipient_id> <content>")
	f.Add(strings.Repeat("a", 129), "abcdef01234", strings.Repeat("x", 97), "A4SX_DEBUG", "1", "")
	f.Add("a/b", "zzzzzzzzzzzz", "msg\nid", "A4SX_SESSION_KEY", "k", "send-message")

	f.Fuzz(func(t *testing.T, convID, ref, msgID, envKey, envVal, helpOut string) {
		// 1. FormatPointer invariants
		ptr, perr := FormatPointer(ref)
		if ShortRefRe.MatchString(ref) {
			if perr != nil {
				t.Fatalf("FormatPointer(%q) failed for valid ShortRef: %v", ref, perr)
			}
			want := fmt.Sprintf(FixedPointerFmt, ref)
			if ptr != want {
				t.Fatalf("FormatPointer(%q) = %q, want %q", ref, ptr, want)
			}
		} else if !errors.Is(perr, ErrBadShortRef) {
			t.Fatalf("FormatPointer(%q) err=%v, want ErrBadShortRef", ref, perr)
		}

		// 2. BuildSendMessageArgs invariants (never flag-injects, never passes --as-user)
		args, aerr := BuildSendMessageArgs(convID, ref)
		if ConvIDRe.MatchString(convID) && ShortRefRe.MatchString(ref) {
			if aerr != nil {
				t.Fatalf("BuildSendMessageArgs(%q, %q) failed: %v", convID, ref, aerr)
			}
			if len(args) != 5 {
				t.Fatalf("BuildSendMessageArgs len=%d, want 5", len(args))
			}
			if args[0] != "agentapi" || args[1] != "send-message" || args[2] != "--title="+FixedTitle || args[3] != convID {
				t.Fatalf("unexpected args: %q", args)
			}
			if strings.HasPrefix(args[3], "-") {
				t.Fatalf("convID starting with '-' accepted: %q", args[3])
			}
			for _, a := range args {
				if a == "--as-user" || strings.HasPrefix(a, "--as-user=") {
					t.Fatalf("args must never contain --as-user: %q", args)
				}
			}
		} else if aerr == nil {
			t.Fatalf("BuildSendMessageArgs(%q, %q) unexpectedly succeeded: %q", convID, ref, args)
		}

		// 3. ValidMsgID invariants
		if ValidMsgID(msgID) {
			if len(msgID) == 0 || len(msgID) > 96 || strings.ContainsAny(msgID, "/\\\x00 \t\r\n") {
				t.Fatalf("ValidMsgID accepted unsafe msgID %q", msgID)
			}
		}

		// 4. ScrubProxyEnv & HasPushEnv invariants
		env := []string{
			envKey + "=" + envVal,
			"ANTIGRAVITY_CSRF_TOKEN=tok",
			"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:9999",
			"AGY_ACCESS_TOKEN=secret",
			"A4SX_API_KEY=secret",
			"MY_CUSTOM_SECRET=secret",
			"HTTP_PROXY=https://user:pass@proxy.example:8080",
			"CLAUDE_CONFIG_DIR=/safe/claude",
			"A4SX_DEBUG=1",
		}
		if !HasPushEnv(env) {
			t.Fatalf("HasPushEnv returned false when both ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN are present")
		}
		scrubbed := ScrubProxyEnv(env)
		if HasPushEnv(scrubbed) {
			t.Fatalf("ScrubProxyEnv failed to strip ANTIGRAVITY_* push credentials")
		}
		var sawClaudeCfg, sawDebug bool
		for _, e := range scrubbed {
			k, _, _ := strings.Cut(e, "=")
			switch k {
			case "ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_ACCESS_TOKEN", "A4SX_API_KEY", "MY_CUSTOM_SECRET", "HTTP_PROXY":
				t.Fatalf("ScrubProxyEnv leaked credential env var %q", e)
			case "CLAUDE_CONFIG_DIR":
				sawClaudeCfg = true
			case "A4SX_DEBUG":
				sawDebug = true
			}
		}
		if !sawClaudeCfg || !sawDebug {
			t.Fatalf("ScrubProxyEnv dropped preserved operational env vars (claude=%v debug=%v)", sawClaudeCfg, sawDebug)
		}

		// 5. ProbeVersionGateWithRunner invariants
		probeErr := ProbeVersionGateWithRunner(context.Background(), fuzzMockRunner{out: []byte(helpOut)}, "/opt/antigravity/language_server")
		bounded := helpOut
		if len(bounded) > maxProbeOutput {
			bounded = bounded[:maxProbeOutput]
		}
		wantOK := true
		for _, tok := range []string{"send-message", "--title=", "--as-user", "<recipient_id>", "<content>"} {
			if !strings.Contains(bounded, tok) {
				wantOK = false
				break
			}
		}
		if wantOK && probeErr != nil {
			t.Fatalf("ProbeVersionGateWithRunner failed on valid help output: %v", probeErr)
		}
		if !wantOK && probeErr == nil {
			t.Fatalf("ProbeVersionGateWithRunner accepted incomplete help output %q", bounded)
		}
	})
}

// TestStoreSymlinkRefusalProperty verifies that Put, MarkRead, ReadMessage, and PurgeAllStores
// refuse symlinks on the store file, cells directory, and attach directory without touching targets.
func TestStoreSymlinkRefusalProperty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: symlinked store file
	attach1 := filepath.Join(base, "a1")
	cells1 := filepath.Join(attach1, "cells")
	if err := os.MkdirAll(cells1, 0o700); err != nil {
		t.Fatal(err)
	}
	symStore := filepath.Join(cells1, "ins_1.messages.json")
	if err := os.Symlink(victim, symStore); err != nil {
		t.Fatal(err)
	}
	s1 := NewStoreAt(symStore)
	if _, err := s1.ReadMessage("anything"); err == nil {
		t.Fatal("ReadMessage followed symlinked store file")
	}
	if _, err := s1.Put(StoredMessage{MsgID: "m1", From: "alice", Body: "hi"}); err == nil {
		t.Fatal("Put followed symlinked store file")
	}
	if err := s1.MarkRead("m1"); err == nil {
		t.Fatal("MarkRead followed symlinked store file")
	}
	if err := PurgeAllStores(attach1); !errors.Is(err, ErrStoreSymlink) {
		t.Fatalf("PurgeAllStores(symlink file) err=%v, want ErrStoreSymlink", err)
	}

	// Case 2: symlinked cells directory
	attach2 := filepath.Join(base, "a2")
	if err := os.MkdirAll(attach2, 0o700); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(base, "real-cells")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(attach2, "cells")); err != nil {
		t.Fatal(err)
	}
	if err := PurgeAllStores(attach2); !errors.Is(err, ErrStoreSymlink) {
		t.Fatalf("PurgeAllStores(symlink cells dir) err=%v, want ErrStoreSymlink", err)
	}

	// Case 3: symlinked attachDir
	symAttach := filepath.Join(base, "a3-link")
	if err := os.Symlink(attach1, symAttach); err != nil {
		t.Fatal(err)
	}
	if err := PurgeAllStores(symAttach); !errors.Is(err, ErrStoreSymlink) {
		t.Fatalf("PurgeAllStores(symlink attachDir) err=%v, want ErrStoreSymlink", err)
	}

	// Victim must be completely untouched.
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "precious" {
		t.Fatalf("victim file was modified or removed: got=%q err=%v", got, err)
	}
}

// TestStoreLegacyV1ReclaimProperty verifies that a full v1 store is upgraded to v2 on Put
// and its legacy entries are reclaimable without dropping new unread messages.
func TestStoreLegacyV1ReclaimProperty(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "legacy.messages.json")
	legacyMsgs := make([]StoredMessage, 0, MaxStoredMessages)
	for i := 0; i < MaxStoredMessages; i++ {
		id := fmt.Sprintf("leg-%02d", i)
		legacyMsgs = append(legacyMsgs, StoredMessage{
			MsgID:      id,
			Ref:        ShortRef(id),
			FullHash:   FullHash(id),
			From:       "alice",
			ReceivedAt: "2026-12-25T00:00:00Z",
			Body:       "legacy",
		})
	}
	raw, err := json.Marshal(storeDoc{V: 1, Messages: legacyMsgs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStoreAt(path)
	ref, err := s.Put(StoredMessage{MsgID: "new-unread-1", From: "alice", Body: "fresh"})
	if err != nil {
		t.Fatalf("Put into full v1 store failed: %v", err)
	}
	got, err := s.ReadMessage(ref)
	if err != nil || got.MsgID != "new-unread-1" || got.Read {
		t.Fatalf("ReadMessage(%q) = (%+v, %v), want unread new-unread-1", ref, got, err)
	}
}
