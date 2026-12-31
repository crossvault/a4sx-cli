package proxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestMCPInboxPersistAcrossRestartAndReadAck(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	const cellID = "ins_MCPInbox01"

	store1, err := NewMCPInbox(inboxDir, cellID)
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := store1.Append(MCPInboxMessage{
		MsgID: "msg-001", From: "peer1", To: "cellA", Mesh: "mesh-1", Body: "hello world",
	}); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if err := store1.Append(MCPInboxMessage{
		MsgID: "msg-002", From: "peer2", To: "cellA", Mesh: "mesh-1", Body: "second message",
	}); err != nil {
		t.Fatalf("Append 2: %v", err)
	}

	// Verify private file mode on POSIX.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(store1.Path())
		if err != nil {
			t.Fatalf("stat inbox: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("inbox mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Simulate proxy restart by opening a fresh MCPInbox at the same path.
	store2, err := NewMCPInbox(inboxDir, cellID)
	if err != nil {
		t.Fatalf("NewMCPInbox restart: %v", err)
	}
	sums, unread, err := store2.List(false, 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sums) != 2 || unread != 2 {
		t.Fatalf("got len=%d unread=%d, want 2, 2", len(sums), unread)
	}
	if sums[0].MsgID != "msg-001" || sums[1].MsgID != "msg-002" {
		t.Fatalf("unexpected FIFO order: %+v", sums)
	}
	if sums[0].Bytes != len("hello world") {
		t.Fatalf("bytes = %d, want %d", sums[0].Bytes, len("hello world"))
	}

	// Read marks message read durably.
	got, err := store2.Read("msg-001")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.Body != "hello world" || !got.Read || got.ReadAt == "" {
		t.Fatalf("Read unexpected: %+v", got)
	}

	// Verify read state survives another restart.
	store3, err := NewMCPInbox(inboxDir, cellID)
	if err != nil {
		t.Fatalf("NewMCPInbox restart 2: %v", err)
	}
	unreadOnly, unreadCount, err := store3.List(true, 0)
	if err != nil {
		t.Fatalf("List unread: %v", err)
	}
	if unreadCount != 1 || len(unreadOnly) != 1 || unreadOnly[0].MsgID != "msg-002" {
		t.Fatalf("unread list = %+v (unread=%d), want only msg-002", unreadOnly, unreadCount)
	}

	// Ack removes message cleanly.
	if err := store3.Ack("msg-001"); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if _, err := store3.Read("msg-001"); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("Read after Ack = %v, want ErrMCPInboxNotFound", err)
	}
	if err := store3.Ack("msg-001"); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("second Ack = %v, want ErrMCPInboxNotFound", err)
	}
}

func TestMCPInboxFIFOMaxMessagesCap(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPCap64")
	if err != nil {
		t.Fatal(err)
	}
	// Append 64 messages across 4 senders, marking the first 10 as read so read messages evict FIFO.
	for i := 0; i < MCPInboxMaxMessages; i++ {
		id := fmt.Sprintf("m-%03d", i)
		if err := store.Append(MCPInboxMessage{
			MsgID: id,
			From:  fmt.Sprintf("peer-%d", i%4),
			Body:  "short",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if i < 10 {
			if _, err := store.Read(id); err != nil {
				t.Fatalf("Read %d: %v", i, err)
			}
		}
	}
	// 10 more messages from a 5th sender evict the 10 read messages in FIFO order.
	for i := MCPInboxMaxMessages; i < MCPInboxMaxMessages+10; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("m-%03d", i),
			From:  "peer-4",
			Body:  "short",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	sums, unread, err := store.List(false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != MCPInboxMaxMessages || unread != MCPInboxMaxMessages {
		t.Fatalf("got len=%d unread=%d, want %d", len(sums), unread, MCPInboxMaxMessages)
	}
	if sums[0].MsgID != "m-010" || sums[len(sums)-1].MsgID != fmt.Sprintf("m-%03d", MCPInboxMaxMessages+9) {
		t.Fatalf("FIFO window = [%s .. %s], want [m-010 .. m-%03d]", sums[0].MsgID, sums[len(sums)-1].MsgID, MCPInboxMaxMessages+9)
	}
}

func TestMCPInboxFIFOMaxBytesCap(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPCap256K")
	if err != nil {
		t.Fatal(err)
	}
	chunk := strings.Repeat("x", 30*1024)
	// Read messages make room in FIFO order when 256 KiB cap is reached.
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("big-%02d", i)
		if err := store.Append(MCPInboxMessage{
			MsgID: id,
			From:  fmt.Sprintf("peer-%02d", i),
			Body:  chunk,
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if i < 6 {
			if _, err := store.Read(id); err != nil {
				t.Fatalf("Read %d: %v", i, err)
			}
		}
	}
	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MCPInboxMaxBytes {
		t.Fatalf("store size = %d > %d", len(raw), MCPInboxMaxBytes)
	}
	sums, _, err := store.List(false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) == 0 || len(sums) >= 12 {
		t.Fatalf("expected FIFO read-message byte eviction, got %d entries", len(sums))
	}
	if sums[len(sums)-1].MsgID != "big-11" {
		t.Fatalf("newest entry = %s, want big-11", sums[len(sums)-1].MsgID)
	}

	// Single oversized message is refused.
	if err := store.Append(MCPInboxMessage{
		MsgID: "too-big",
		From:  "peer",
		Body:  strings.Repeat("y", MCPInboxMaxBytes),
	}); !errors.Is(err, ErrMCPInboxTooLarge) {
		t.Fatalf("oversized Append = %v, want ErrMCPInboxTooLarge", err)
	}
}

func TestMCPInboxValidationAndPurge(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inbox")
	if _, err := NewMCPInbox(dir, "../escape"); !errors.Is(err, ErrMCPInboxBadCellID) {
		t.Fatalf("bad cell id err = %v, want ErrMCPInboxBadCellID", err)
	}
	store, err := NewMCPInbox(dir, "ins_MCPPurge01")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{MsgID: "../bad", From: "p", Body: "x"}); !errors.Is(err, ErrMCPInboxBadMsgID) {
		t.Fatalf("bad msg id err = %v, want ErrMCPInboxBadMsgID", err)
	}
	if err := store.Append(MCPInboxMessage{MsgID: "ok-1", From: "p", Body: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeInbox(dir, "ins_MCPPurge01"); err != nil {
		t.Fatalf("PurgeInbox: %v", err)
	}
	if _, err := os.Stat(store.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inbox still exists after PurgeInbox: %v", err)
	}
	// Idempotent purge.
	if err := PurgeInbox(dir, "ins_MCPPurge01"); err != nil {
		t.Fatalf("second PurgeInbox: %v", err)
	}
}

func TestMCPInboxSymlinkRefusal(t *testing.T) {
	base := t.TempDir()
	inboxDir := filepath.Join(base, "inbox")
	if err := os.MkdirAll(inboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim.json")
	if err := os.WriteFile(victim, []byte(`{"v":1,"messages":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(inboxDir, "ins_MCPSym01.json")
	if err := os.Symlink(victim, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows without privilege: %v", err)
		}
		t.Fatal(err)
	}
	store, err := NewMCPInbox(inboxDir, "ins_MCPSym01")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{MsgID: "m1", From: "p", Body: "x"}); !errors.Is(err, ErrMCPInboxSymlink) {
		t.Fatalf("Append on symlink = %v, want ErrMCPInboxSymlink", err)
	}
	if _, _, err := store.List(false, 0); !errors.Is(err, ErrMCPInboxSymlink) {
		t.Fatalf("List on symlink = %v, want ErrMCPInboxSymlink", err)
	}
	if err := store.Purge(); !errors.Is(err, ErrMCPInboxSymlink) {
		t.Fatalf("Purge on symlink = %v, want ErrMCPInboxSymlink", err)
	}
}

func TestMCPInboxConcurrentRace(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPRace01")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				mid := fmt.Sprintf("g%d-m%02d", id, i)
				if err := store.Append(MCPInboxMessage{MsgID: mid, From: fmt.Sprintf("peer-%d", id), Body: "payload"}); err != nil && !errors.Is(err, ErrMCPInboxFull) && !errors.Is(err, ErrMCPInboxSenderQuotaFull) {
					t.Errorf("Append %s: %v", mid, err)
					return
				}
				if _, _, err := store.List(false, 10); err != nil {
					t.Errorf("List: %v", err)
					return
				}
				if _, err := store.Read(mid); err != nil && !errors.Is(err, ErrMCPInboxNotFound) {
					t.Errorf("Read %s: %v", mid, err)
					return
				}
				if i%2 == 0 {
					if err := store.Ack(mid); err != nil && !errors.Is(err, ErrMCPInboxNotFound) {
						t.Errorf("Ack %s: %v", mid, err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestMCPInboxDirFromAttachDir(t *testing.T) {
	base := t.TempDir()
	attachDir := filepath.Join(base, "a4sx", "attach")
	got := MCPInboxDirFromAttachDir(attachDir)
	want := filepath.Join(base, "a4sx", "inbox")
	if got != want {
		t.Fatalf("MCPInboxDirFromAttachDir(%q) = %q, want %q", attachDir, got, want)
	}
	custom := filepath.Join(base, "custom")
	if got2 := MCPInboxDirFromAttachDir(custom); got2 != filepath.Join(custom, "inbox") {
		t.Fatalf("MCPInboxDirFromAttachDir(%q) = %q, want %q", custom, got2, filepath.Join(custom, "inbox"))
	}
}

func TestMCPInboxEvictsReadBeforeUnread(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPReadFirst")
	if err != nil {
		t.Fatal(err)
	}
	// Append 64 messages: mark messages 10..19 as READ, keep 0..9 and 20..63 UNREAD.
	for i := 0; i < MCPInboxMaxMessages; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("msg-%03d", i),
			From:  fmt.Sprintf("peer-%02d", i),
			Body:  "hello",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	for i := 10; i < 20; i++ {
		if _, err := store.Read(fmt.Sprintf("msg-%03d", i)); err != nil {
			t.Fatalf("Read %d: %v", i, err)
		}
	}
	// Append 5 new messages -> must evict read messages 10..14, preserving unread 0..9.
	for i := 64; i < 69; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("msg-%03d", i),
			From:  fmt.Sprintf("peer-%02d", i),
			Body:  "new",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	sums, unread, err := store.List(false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != MCPInboxMaxMessages || unread != 59 {
		t.Fatalf("got len=%d unread=%d, want 64, 59", len(sums), unread)
	}
	present := map[string]bool{}
	for _, s := range sums {
		present[s.MsgID] = true
	}
	for i := 0; i < 10; i++ {
		if !present[fmt.Sprintf("msg-%03d", i)] {
			t.Fatalf("older unread msg-%03d was evicted while read messages existed", i)
		}
	}
	for i := 10; i < 15; i++ {
		if present[fmt.Sprintf("msg-%03d", i)] {
			t.Fatalf("oldest read msg-%03d should have been evicted first", i)
		}
	}
}

// 50 small unread messages from other peers + 8 x 32 KiB sends
// from one hostile peer MUST NOT evict any of the 50 other peers' unread messages.
func TestMCPInboxFairnessHostileSender(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPFair01")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("good-%02d", i),
			From:  fmt.Sprintf("peer-%02d", i),
			Body:  "small unread message",
		}); err != nil {
			t.Fatalf("Append good-%02d: %v", i, err)
		}
	}
	big := strings.Repeat("H", 32*1024)
	refused := 0
	for i := 0; i < 8; i++ {
		err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("hostile-%02d", i),
			From:  "hostile-peer",
			Body:  big,
		})
		if errors.Is(err, ErrMCPInboxSenderQuotaFull) {
			refused++
		} else if err != nil {
			t.Fatalf("Append hostile-%02d: %v", i, err)
		}
	}
	if refused == 0 {
		t.Fatal("expected hostile sender to hit ErrMCPInboxSenderQuotaFull")
	}
	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MCPInboxMaxBytes {
		t.Fatalf("inbox file size = %d > %d", len(raw), MCPInboxMaxBytes)
	}
	sums, _, err := store.List(false, 0)
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, s := range sums {
		present[s.MsgID] = true
	}
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("good-%02d", i)
		if !present[id] {
			t.Fatalf("hostile sender evicted another peer's unread message %s", id)
		}
	}
}

func TestMCPInboxShortRefReadAndAck(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPRef01")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{MsgID: "msg-ref-alpha", From: "peer1", Body: "body-alpha"}); err != nil {
		t.Fatal(err)
	}
	sums, _, err := store.List(false, 0)
	if err != nil || len(sums) != 1 {
		t.Fatalf("List = (%v, %v)", sums, err)
	}
	ref := sums[0].Ref
	if len(ref) != 12 {
		t.Fatalf("ref len = %d (%q), want 12", len(ref), ref)
	}
	// <12 hex prefix MUST fail closed.
	if _, err := store.Read(ref[:11]); !errors.Is(err, ErrMCPInboxNotFound) {
		t.Fatalf("<12 hex Read = %v, want ErrMCPInboxNotFound", err)
	}
	// 12-hex prefix reads and marks read.
	got, err := store.Read(ref)
	if err != nil || got.MsgID != "msg-ref-alpha" || got.Body != "body-alpha" || !got.Read {
		t.Fatalf("Read by 12-hex ref = (%+v, %v)", got, err)
	}
	// Ambiguous prefix test: inject two messages sharing the same FullHash prefix directly.
	ambigDoc := `{"v":1,"messages":[` +
		`{"msg_id":"m-a","ref":"abcdef012345","full_hash":"abcdef0123450000000000000000000000000000000000000000000000000001","from":"p","received_at":"2026-12-20T00:00:00Z","body":"a"},` +
		`{"msg_id":"m-b","ref":"abcdef012345","full_hash":"abcdef0123450000000000000000000000000000000000000000000000000002","from":"p","received_at":"2026-12-20T00:00:00Z","body":"b"}]}`
	if err := os.WriteFile(store.Path(), []byte(ambigDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read("abcdef012345"); !errors.Is(err, ErrMCPInboxAmbiguousRef) {
		t.Fatalf("ambiguous ref Read = %v, want ErrMCPInboxAmbiguousRef", err)
	}
	if err := store.Ack("abcdef012345"); !errors.Is(err, ErrMCPInboxAmbiguousRef) {
		t.Fatalf("ambiguous ref Ack = %v, want ErrMCPInboxAmbiguousRef", err)
	}
	// Unambiguous full hash prefix succeeds for Ack.
	if err := store.Ack("abcdef0123450000000000000000000000000000000000000000000000000001"); err != nil {
		t.Fatalf("unambiguous full hash Ack = %v", err)
	}
}

func TestMCPInboxNewcomerEvictedReturnsError(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPNewEvict")
	if err != nil {
		t.Fatal(err)
	}
	// Fill inbox near 256 KiB using 56 distinct peers with ~4.4 KiB unread messages each (~246 KiB total).
	pad := strings.Repeat("a", 4400)
	for i := 0; i < 56; i++ {
		if err := store.Append(MCPInboxMessage{
			MsgID: fmt.Sprintf("peer-msg-%02d", i),
			From:  fmt.Sprintf("peer-%02d", i),
			Body:  pad,
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	// A single 32 KiB newcomer from a new sender exceeds 256 KiB with no read messages to reclaim,
	// so the newcomer is refused -> Append MUST return ErrMCPInboxFull without evicting any unread msg.
	err = store.Append(MCPInboxMessage{
		MsgID: "big-newcomer",
		From:  "new-heavy-sender",
		Body:  strings.Repeat("Z", 32*1024),
	})
	if !errors.Is(err, ErrMCPInboxFull) {
		t.Fatalf("oversized newcomer Append = %v, want ErrMCPInboxFull", err)
	}
	if _, rerr := store.Read("big-newcomer"); !errors.Is(rerr, ErrMCPInboxNotFound) {
		t.Fatalf("evicted newcomer should not be present in inbox: %v", rerr)
	}
}

func TestMCPInboxExactIDvsRefAmbiguity(t *testing.T) {
	inboxDir := filepath.Join(t.TempDir(), "inbox")
	store, err := NewMCPInbox(inboxDir, "ins_MCPHijack01")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(MCPInboxMessage{MsgID: "victim-msg-1", From: "peer-good", Body: "victim body"}); err != nil {
		t.Fatal(err)
	}
	sums, _, err := store.List(false, 0)
	if err != nil || len(sums) != 1 {
		t.Fatalf("List = (%v, %v)", sums, err)
	}
	victimRef := sums[0].Ref
	// Attacker crafts a message whose exact msg_id equals victimRef.
	if err := store.Append(MCPInboxMessage{MsgID: victimRef, From: "peer-evil", Body: "evil body"}); err != nil {
		t.Fatal(err)
	}
	// Querying victimRef matches exact msg_id on evil AND 12-hex ref on victim -> MUST fail closed!
	if _, err := store.Read(victimRef); !errors.Is(err, ErrMCPInboxAmbiguousRef) {
		t.Fatalf("Read(%q) = %v, want ErrMCPInboxAmbiguousRef", victimRef, err)
	}
	if err := store.Ack(victimRef); !errors.Is(err, ErrMCPInboxAmbiguousRef) {
		t.Fatalf("Ack(%q) = %v, want ErrMCPInboxAmbiguousRef", victimRef, err)
	}
	// Exact full msg_id of victim still resolves unambiguously.
	got, err := store.Read("victim-msg-1")
	if err != nil || got.Body != "victim body" {
		t.Fatalf("Read(victim-msg-1) = (%+v, %v)", got, err)
	}
}
