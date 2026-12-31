package agyattach

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestStorePutReadAndDeduplicate(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir, "ins_TestCell01")

	ref, err := st.Put(StoredMessage{
		MsgID:      "01JTESTMSG001.abc123",
		From:       "alice",
		To:         "cell01",
		Mesh:       "team",
		ReceivedAt: "2026-12-18T12:00:00Z",
		Body:       "> hello from alice",
	})
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if len(ref) != ShortRefLen || ref != ShortRef("01JTESTMSG001.abc123") {
		t.Fatalf("unexpected ref %q", ref)
	}

	// Exact msg_id lookup
	got, err := st.ReadMessage("01JTESTMSG001.abc123")
	if err != nil || got.Body != "> hello from alice" || got.From != "alice" {
		t.Fatalf("exact read failed: %+v err=%v", got, err)
	}

	// 12-char lowercase & uppercase hex prefix lookup
	got2, err := st.ReadMessage(strings.ToUpper(ref))
	if err != nil || got2.MsgID != "01JTESTMSG001.abc123" {
		t.Fatalf("short ref read failed: %+v err=%v", got2, err)
	}

	// Longer hex prefix (>= 12) lookup
	got3, err := st.ReadMessage(FullHash("01JTESTMSG001.abc123")[:20])
	if err != nil || got3.MsgID != "01JTESTMSG001.abc123" {
		t.Fatalf("20-char prefix read failed: %+v err=%v", got3, err)
	}

	// < 12 hex chars non-exact must return ErrNoLongerAvailable
	if _, err := st.ReadMessage(ref[:11]); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("11-char prefix err = %v, want ErrNoLongerAvailable", err)
	}

	// Deduplication by msg_id
	if _, err := st.Put(StoredMessage{
		MsgID:      "01JTESTMSG001.abc123",
		From:       "alice",
		ReceivedAt: "2026-12-18T12:01:00Z",
		Body:       "> updated",
	}); err != nil {
		t.Fatalf("dedup Put failed: %v", err)
	}
	sums := st.StatusSummaries(20)
	if len(sums) != 1 || sums[0].Ref != ref || sums[0].From != "alice" {
		t.Fatalf("expected 1 summary after dedup, got %+v", sums)
	}
	// Summary JSON must never contain body
	rawSum, _ := json.Marshal(sums)
	if strings.Contains(string(rawSum), "updated") || strings.Contains(string(rawSum), "body") {
		t.Fatalf("summary leaked body: %s", rawSum)
	}
}

func TestStoreRejectsUnstorableMsgIDAndTooLarge(t *testing.T) {
	st := NewStore(t.TempDir(), "ins_TestCell02")
	for _, bad := range []string{"", "has space", "../escape", "line\nbreak", strings.Repeat("a", 97)} {
		if _, err := st.Put(StoredMessage{MsgID: bad, From: "bob", Body: "hi"}); !errors.Is(err, ErrUnstorableMsgID) {
			t.Errorf("Put(%q) err = %v, want ErrUnstorableMsgID", bad, err)
		}
	}
	big := strings.Repeat("x", MaxStoredBytes)
	if _, err := st.Put(StoredMessage{MsgID: "01BIG.1", From: "bob", Body: big}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized single message err = %v, want ErrTooLarge", err)
	}
}

func TestStoreRefusesWhenFullAndPerSenderQuotaNoEviction(t *testing.T) {
	// 1. 70 messages across 5 senders: 1 noisy sender hits MaxStoredPerSender (16), others fill total (64).
	// ZERO already-accepted messages are evicted; every single one of 70 is either stored/readable or refused.
	st := NewStore(t.TempDir(), "ins_TestCell03")
	var accepted, senderRefused, storeRefused []string
	// Noisy sender sends 20 messages: first 16 accepted, next 4 refused with ErrSenderQuotaFull.
	for i := 0; i < MaxStoredPerSender+4; i++ {
		id := fmt.Sprintf("01NOISY%02d.launch1", i)
		if _, err := st.Put(StoredMessage{MsgID: id, From: "noisy", Body: "spam"}); err == nil {
			accepted = append(accepted, id)
		} else if errors.Is(err, ErrSenderQuotaFull) {
			senderRefused = append(senderRefused, id)
		} else {
			t.Fatalf("noisy Put %d unexpected err: %v", i, err)
		}
	}
	if len(senderRefused) != 4 {
		t.Fatalf("expected 4 noisy sender refusals, got %d (accepted=%d)", len(senderRefused), len(accepted))
	}
	// 4 other senders send 50 messages total (13, 13, 12, 12): 48 fit (64 total), 2 refused with ErrStoreFull.
	others := []string{"alice", "bob", "carol", "dave"}
	for i := 0; i < 50; i++ {
		from := others[i%len(others)]
		id := fmt.Sprintf("01OTHER%02d.launch1", i)
		if _, err := st.Put(StoredMessage{MsgID: id, From: from, Body: "hi"}); err == nil {
			accepted = append(accepted, id)
		} else if errors.Is(err, ErrStoreFull) {
			storeRefused = append(storeRefused, id)
		} else {
			t.Fatalf("other Put %d (%s) unexpected err: %v", i, from, err)
		}
	}
	if len(accepted) != MaxStoredMessages {
		t.Fatalf("expected %d accepted, got %d", MaxStoredMessages, len(accepted))
	}
	if len(storeRefused) != 2 {
		t.Fatalf("expected 2 store-full refusals, got %d", len(storeRefused))
	}
	if len(accepted)+len(senderRefused)+len(storeRefused) != 70 {
		t.Fatalf("accounting mismatch: %d + %d + %d != 70", len(accepted), len(senderRefused), len(storeRefused))
	}
	// Every single accepted message MUST still be readable (zero silent eviction!).
	for _, id := range accepted {
		if _, err := st.ReadMessage(id); err != nil {
			t.Fatalf("accepted msg %s vanished from store: %v", id, err)
		}
	}
	// Duplicate msg_id of an already-accepted message stays idempotent even when the store is 64/64 full!
	if _, err := st.Put(StoredMessage{MsgID: accepted[0], From: "noisy", Body: "spam"}); err != nil {
		t.Fatalf("duplicate msg_id should remain idempotent when full, got %v", err)
	}
	// StatusSummaries default/cap 20 newest-first
	sums := st.StatusSummaries(99)
	if len(sums) != DefaultStatusLimit {
		t.Fatalf("StatusSummaries(99) len = %d, want %d", len(sums), DefaultStatusLimit)
	}
	if sums[0].Ref != ShortRef(accepted[len(accepted)-1]) {
		t.Fatalf("expected newest accepted first, got %+v", sums[0])
	}

	// 2. Per-sender & total byte cap: refuse new message, never evict older messages.
	stBytes := NewStore(t.TempDir(), "ins_TestCell04")
	chunk := strings.Repeat("Z", 30*1024)
	if _, err := stBytes.Put(StoredMessage{MsgID: "01BYTE00.l1", From: "s1", Body: chunk}); err != nil {
		t.Fatalf("Put byte 0: %v", err)
	}
	if _, err := stBytes.Put(StoredMessage{MsgID: "01BYTE01.l1", From: "s1", Body: chunk}); err != nil {
		t.Fatalf("Put byte 1: %v", err)
	}
	// 3rd 30 KiB msg from same sender exceeds MaxStoredBytesPerSender (64 KiB) -> ErrSenderQuotaFull.
	if _, err := stBytes.Put(StoredMessage{MsgID: "01BYTE02.l1", From: "s1", Body: chunk}); !errors.Is(err, ErrSenderQuotaFull) {
		t.Fatalf("expected ErrSenderQuotaFull on 3rd 30KiB msg from s1, got %v", err)
	}
	// Other senders can still store 30 KiB chunks until total MaxStoredBytes (256 KiB) fills -> ErrStoreFull.
	var byteStored []string
	byteStored = append(byteStored, "01BYTE00.l1", "01BYTE01.l1")
	gotStoreFull := false
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("01BYTEX%02d.l1", i)
		from := fmt.Sprintf("peer%d", i)
		_, err := stBytes.Put(StoredMessage{MsgID: id, From: from, Body: chunk})
		if err == nil {
			byteStored = append(byteStored, id)
		} else if errors.Is(err, ErrStoreFull) {
			gotStoreFull = true
			break
		} else {
			t.Fatalf("unexpected byte err for %s: %v", id, err)
		}
	}
	if !gotStoreFull {
		t.Fatal("expected ErrStoreFull when total 256 KiB byte cap reached")
	}
	fi, err := os.Stat(stBytes.Path())
	if err != nil {
		t.Fatalf("stat store failed: %v", err)
	}
	if fi.Size() > MaxStoredBytes {
		t.Fatalf("store file size %d exceeds MaxStoredBytes %d", fi.Size(), MaxStoredBytes)
	}
	// Earlier accepted large messages MUST still be present (zero eviction!).
	for _, id := range byteStored {
		if _, err := stBytes.ReadMessage(id); err != nil {
			t.Fatalf("accepted large msg %s was evicted: %v", id, err)
		}
	}

	// 3. Marking a message read frees its sender's unread quota AND lets total capacity reclaim it
	// without ever evicting any unread message.
	if err := st.MarkRead(accepted[0]); err != nil {
		t.Fatalf("MarkRead(%s): %v", accepted[0], err)
	}
	if _, err := st.Put(StoredMessage{MsgID: "01RECLAIM.launch1", From: "noisy", Body: "fresh"}); err != nil {
		t.Fatalf("Put after MarkRead should reclaim read msg and succeed, got %v", err)
	}
	if _, err := st.ReadMessage(accepted[0]); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("expected reclaimed read msg %s gone, got %v", accepted[0], err)
	}
	for _, id := range accepted[1:] {
		if _, err := st.ReadMessage(id); err != nil {
			t.Fatalf("unread msg %s was evicted during read reclamation: %v", id, err)
		}
	}
}

func TestStoreAmbiguousRefAndPurge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cells", "ins_Amb.messages.json")
	st := NewStoreAt(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// Inject two messages sharing a 12-hex prefix in full_hash to test ambiguity refusal directly.
	doc := storeDoc{
		V: 1,
		Messages: []StoredMessage{
			{MsgID: "m1", Ref: "abcdef012345", FullHash: "abcdef012345aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", From: "a", Body: "1"},
			{MsgID: "m2", Ref: "abcdef012345", FullHash: "abcdef012345bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", From: "b", Body: "2"},
		},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReadMessage("abcdef012345"); !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("ambiguous prefix err = %v, want ErrAmbiguousRef", err)
	}
	// Longer disambiguating prefix still works
	got, err := st.ReadMessage("abcdef012345b")
	if err != nil || got.MsgID != "m2" {
		t.Fatalf("disambiguated prefix failed: %+v err=%v", got, err)
	}
	// Purge removes file cleanly and is idempotent
	if err := st.Purge(); err != nil {
		t.Fatalf("Purge failed: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected file removed, got err=%v", err)
	}
	if err := st.Purge(); err != nil {
		t.Fatalf("second Purge failed: %v", err)
	}
}

func TestStorePrivatePermissionsAndRefusesNonPrivateDir(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir, "ins_Priv01")
	if _, err := st.Put(StoredMessage{MsgID: "01PRIV.1", From: "bob", Body: "secret"}); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	fh, err := pf.OpenNoFollow(st.Path(), os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenNoFollow store failed: %v", err)
	}
	fi, err := fh.Stat()
	if err != nil {
		fh.Close()
		t.Fatalf("Stat store failed: %v", err)
	}
	uid, _ := pf.Uid()
	okPriv := pf.OwnedPrivateFile(fh, fi, uid, 0o077)
	fh.Close()
	if !okPriv {
		t.Fatalf("store file %s is not owned-private (mode=%v)", st.Path(), fi.Mode())
	}
	dirFi, err := os.Lstat(filepath.Dir(st.Path()))
	if err != nil {
		t.Fatalf("Lstat cells dir failed: %v", err)
	}
	if why := pf.CheckSecureDir(dirFi, filepath.Dir(st.Path())); why != "" {
		t.Fatalf("cells dir not secure: %s", why)
	}

	if runtime.GOOS != "windows" {
		// On POSIX, a 0755 cells dir must be refused by ensurePrivateDirLocked.
		badRoot := t.TempDir()
		badCells := filepath.Join(badRoot, "cells")
		if err := os.Mkdir(badCells, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(badCells, 0o755)
		stBad := NewStore(badRoot, "ins_Bad01")
		if _, err := stBad.Put(StoredMessage{MsgID: "01BAD.1", From: "bob", Body: "hi"}); !errors.Is(err, ErrStoreDirNotPrivate) {
			t.Fatalf("expected ErrStoreDirNotPrivate for 0755 dir, got %v", err)
		}
	}
}

func TestPurgeAllStores(t *testing.T) {
	// Empty or missing attachDir is a clean no-op.
	if err := PurgeAllStores(""); err != nil {
		t.Fatalf("PurgeAllStores empty: %v", err)
	}
	if err := PurgeAllStores(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("PurgeAllStores missing: %v", err)
	}

	dir := t.TempDir()
	st1 := NewStore(dir, "ins_CellOne01")
	if _, err := st1.Put(StoredMessage{MsgID: "m1", From: "bob", Body: "hello"}); err != nil {
		t.Fatalf("st1.Put: %v", err)
	}
	st2 := NewStore(dir, "ins_CellTwo02")
	if _, err := st2.Put(StoredMessage{MsgID: "m2", From: "bob", Body: "world"}); err != nil {
		t.Fatalf("st2.Put: %v", err)
	}
	cellsDir := filepath.Join(dir, "cells")
	// Leftover atomic temp file for an agy-attach store should also be purged.
	tmpFile := filepath.Join(cellsDir, "ins_CellOne01.messages.json.0123456789abcdef.tmp")
	if err := os.WriteFile(tmpFile, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unrelated files in cells/ must be left untouched.
	unrelated := filepath.Join(cellsDir, "ins_CellOne01.json")
	if err := os.WriteFile(unrelated, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PurgeAllStores(dir); err != nil {
		t.Fatalf("PurgeAllStores: %v", err)
	}
	for _, gone := range []string{st1.Path(), st2.Path(), tmpFile} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed, got err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(unrelated); err != nil {
		t.Fatalf("expected unrelated file preserved, got err=%v", err)
	}

	// Symlink safety: refuse symlinks on attachDir, cellsDir, and store entries.
	if runtime.GOOS != "windows" {
		targetDir := t.TempDir()
		victim := filepath.Join(targetDir, "victim.messages.json")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Case A: symlinked cells dir
		baseA := t.TempDir()
		if err := os.Symlink(targetDir, filepath.Join(baseA, "cells")); err != nil {
			t.Fatal(err)
		}
		if err := PurgeAllStores(baseA); !errors.Is(err, ErrStoreSymlink) {
			t.Fatalf("symlinked cells dir: err=%v, want ErrStoreSymlink", err)
		}
		if _, err := os.Lstat(victim); err != nil {
			t.Fatalf("victim inside symlinked cells dir must not be deleted: %v", err)
		}

		// Case B: symlinked attachDir
		baseB := t.TempDir()
		linkAttach := filepath.Join(baseB, "attach-link")
		if err := os.Symlink(baseA, linkAttach); err != nil {
			t.Fatal(err)
		}
		if err := PurgeAllStores(linkAttach); !errors.Is(err, ErrStoreSymlink) {
			t.Fatalf("symlinked attachDir: err=%v, want ErrStoreSymlink", err)
		}

		// Case C: symlinked store file entry inside real cells dir
		baseC := t.TempDir()
		cellsC := filepath.Join(baseC, "cells")
		if err := os.MkdirAll(cellsC, 0o700); err != nil {
			t.Fatal(err)
		}
		symEntry := filepath.Join(cellsC, "ins_Sym01.messages.json")
		if err := os.Symlink(victim, symEntry); err != nil {
			t.Fatal(err)
		}
		if err := PurgeAllStores(baseC); !errors.Is(err, ErrStoreSymlink) {
			t.Fatalf("symlinked entry: err=%v, want ErrStoreSymlink", err)
		}
		if _, err := os.Lstat(symEntry); err != nil {
			t.Fatalf("symlink entry itself must not be unlinked: %v", err)
		}
		if _, err := os.Lstat(victim); err != nil {
			t.Fatalf("victim target must remain intact: %v", err)
		}
	}
}

// writeLegacyV1Store writes a store JSON file in the pre-upgrade format (v: 1, no read mark).
func writeLegacyV1Store(t *testing.T, st *Store, n int, from string) {
	t.Helper()
	if _, err := st.Put(StoredMessage{MsgID: "seed-0000000001", From: "seed", Body: "x"}); err != nil {
		t.Fatal(err)
	}
	var ms []map[string]any
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("old-msg-%06d", i)
		ms = append(ms, map[string]any{
			"msg_id": id, "ref": ShortRef(id), "full_hash": FullHash(id),
			"from": from, "to": "b", "received_at": "2026-12-20T00:00:00Z", "body": "old",
		})
	}
	b, err := json.Marshal(map[string]any{"v": 1, "messages": ms})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.Path(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStoreUpgradeV1SameSenderNotBlocked(t *testing.T) {
	st := NewStoreAt(filepath.Join(t.TempDir(), "p", "s.json"))
	writeLegacyV1Store(t, st, 16, "alice")
	if _, err := st.Put(StoredMessage{MsgID: "new-msg-000001", From: "alice", Body: "new"}); err != nil {
		t.Fatalf("16 old v1 from alice should not block new msg from alice: %v", err)
	}
	raw, err := os.ReadFile(st.Path())
	if err != nil {
		t.Fatal(err)
	}
	var doc storeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.V != storeVersion {
		t.Fatalf("expected upgraded store v=%d, got %d", storeVersion, doc.V)
	}
	for _, m := range doc.Messages {
		if m.MsgID == "new-msg-000001" && m.Read {
			t.Fatal("newly stored message must be unread")
		}
		if strings.HasPrefix(m.MsgID, "old-msg-") && !m.Read {
			t.Fatalf("legacy v1 message %s lost read=true on upgrade write", m.MsgID)
		}
	}
}

func TestStoreUpgradeV1FullOtherSenderReclaimsOld(t *testing.T) {
	st := NewStoreAt(filepath.Join(t.TempDir(), "p", "s.json"))
	writeLegacyV1Store(t, st, 64, "alice")
	if _, err := st.Put(StoredMessage{MsgID: "new-msg-000001", From: "bob", Body: "new"}); err != nil {
		t.Fatalf("64 old v1 from alice should reclaim oldest and accept new msg from bob: %v", err)
	}
	if _, err := st.ReadMessage("old-msg-000000"); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("expected oldest legacy message reclaimed, got err=%v", err)
	}
	if _, err := st.ReadMessage("new-msg-000001"); err != nil {
		t.Fatalf("new message missing: %v", err)
	}
}

func TestStoreUpgradeV1PersistAcrossRestartAnd16NewMsgs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p", "s.json")
	st := NewStoreAt(path)
	writeLegacyV1Store(t, st, 64, "legacy")

	// First new message triggers v1 -> v2 write.
	if _, err := st.Put(StoredMessage{MsgID: "after-up-bob-00", From: "bob", Body: "hello"}); err != nil {
		t.Fatalf("first new msg after v1 upgrade failed: %v", err)
	}
	// Simulate restart with a brand-new Store instance loading the persisted v2 file.
	restarted := NewStoreAt(path)
	for i := 0; i < MaxStoredPerSender; i++ {
		id := fmt.Sprintf("after-restart-alice-%02d", i)
		if _, err := restarted.Put(StoredMessage{MsgID: id, From: "alice", Body: "msg"}); err != nil {
			t.Fatalf("msg %d from alice after restart failed: %v", i, err)
		}
	}
	// 17th unread message from alice must still be refused by per-sender unread quota.
	if _, err := restarted.Put(StoredMessage{MsgID: "after-restart-alice-16", From: "alice", Body: "extra"}); !errors.Is(err, ErrSenderQuotaFull) {
		t.Fatalf("17th unread msg from alice err = %v, want ErrSenderQuotaFull", err)
	}
	// All 17 newly received unread messages must still be intact.
	if _, err := restarted.ReadMessage("after-up-bob-00"); err != nil {
		t.Fatalf("unread bob message was evicted: %v", err)
	}
	for i := 0; i < MaxStoredPerSender; i++ {
		id := fmt.Sprintf("after-restart-alice-%02d", i)
		if _, err := restarted.ReadMessage(id); err != nil {
			t.Fatalf("unread alice message %s was evicted: %v", id, err)
		}
	}
}

func TestStoreRoundTrip106To105To106NotBlocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p", "s.json")
	st := NewStoreAt(path)
	// Start on 1.0.6 (writes v: 2).
	if _, err := st.Put(StoredMessage{MsgID: "v2-msg-0001", From: "alice", Body: "hi"}); err != nil {
		t.Fatal(err)
	}
	// Simulate downgrade to 1.0.5 which writes v: 1 and drops read marks.
	writeLegacyV1Store(t, st, 64, "alice")
	// Back to 1.0.6 again: nothing blocked!
	stUp := NewStoreAt(path)
	if _, err := stUp.Put(StoredMessage{MsgID: "back-on-106-alice-00", From: "alice", Body: "ok"}); err != nil {
		t.Fatalf("1.0.6 -> 1.0.5 -> 1.0.6 blocked same sender: %v", err)
	}
	if _, err := stUp.Put(StoredMessage{MsgID: "back-on-106-bob-00", From: "bob", Body: "ok"}); err != nil {
		t.Fatalf("1.0.6 -> 1.0.5 -> 1.0.6 blocked other sender: %v", err)
	}
}

func TestStoreStats(t *testing.T) {
	st := NewStoreAt(filepath.Join(t.TempDir(), "p", "s.json"))
	total, unread, err := st.Stats()
	if err != nil || total != 0 || unread != 0 {
		t.Fatalf("empty Stats() = (%d, %d, %v), want (0, 0, nil)", total, unread, err)
	}
	if _, err := st.Put(StoredMessage{MsgID: "stats-msg-0001", From: "alice", Body: "secret body 1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(StoredMessage{MsgID: "stats-msg-0002", From: "bob", Body: "secret body 2"}); err != nil {
		t.Fatal(err)
	}
	total, unread, err = st.Stats()
	if err != nil || total != 2 || unread != 2 {
		t.Fatalf("2 unread Stats() = (%d, %d, %v), want (2, 2, nil)", total, unread, err)
	}
	if err := st.MarkRead("stats-msg-0001"); err != nil {
		t.Fatal(err)
	}
	total, unread, err = st.Stats()
	if err != nil || total != 2 || unread != 1 {
		t.Fatalf("after MarkRead Stats() = (%d, %d, %v), want (2, 1, nil)", total, unread, err)
	}
}
