// Package agyattach implements the Antigravity host profile core (§41.J.1-§41.J.3):
// per-cell private message store, Authenticode/handle-pinned binary verification,
// version-gated fixed pointer-only delivery over `agentapi send-message`, and
// proxy-child environment credential scrubbing.
package agyattach

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	storeVersion            = 2
	MaxStoredMessages       = 64
	MaxStoredBytes          = 256 * 1024
	MaxStoredPerSender      = 16
	MaxStoredBytesPerSender = 64 * 1024
	ShortRefLen             = 12
	DefaultStatusLimit      = 20
)

var (
	// MsgIDRe matches storable mesh message IDs (same character class and bounds as proxy.MsgIDRe, without trailing newline).
	MsgIDRe = regexp.MustCompile(`\A[A-Za-z0-9._:-]{1,96}\z`)

	ErrUnstorableMsgID    = errors.New("unstorable_msg_id")
	ErrTooLarge           = errors.New("too_large")
	ErrStoreFull          = errors.New("store_full")
	ErrSenderQuotaFull    = errors.New("sender_quota_full")
	ErrNoLongerAvailable  = errors.New("no_longer_available")
	ErrAmbiguousRef       = errors.New("ambiguous_ref")
	ErrStoreDirNotPrivate = errors.New("store_dir_not_private")
	ErrStoreSymlink       = errors.New("store_symlink")
)

// BoolPtr returns a pointer to v (used for tri-state StoredMessage.Announced).
func BoolPtr(v bool) *bool { return &v }

// StoredMessage is one peer message persisted in the per-cell private store (§41.I.4, §41.J.3).
// Announced is tri-state:
//   - nil: legacy pre-1.0.8 entry or stored while wake was off (coalesced into one bulk wake)
//   - &false: stored while wake was on, not yet announced (announced individually)
//   - &true: already announced to the cell
type StoredMessage struct {
	MsgID      string `json:"msg_id"`
	Ref        string `json:"ref"`
	FullHash   string `json:"full_hash"`
	From       string `json:"from"`
	To         string `json:"to,omitempty"`
	Mesh       string `json:"mesh,omitempty"`
	ReceivedAt string `json:"received_at"`
	Body       string `json:"body"`
	Read       bool   `json:"read,omitempty"`
	Announced  *bool  `json:"announced,omitempty"`
}

// IsAnnounced reports whether this stored message has been marked announced.
func (m StoredMessage) IsAnnounced() bool {
	return m.Announced != nil && *m.Announced
}

// MessageSummary is the body-free metadata entry exposed on GET /v1/status for pull fallback (§41.J.4).
type MessageSummary struct {
	Ref        string `json:"ref"`
	From       string `json:"from"`
	ReceivedAt string `json:"received_at"`
}

type storeDoc struct {
	V        int             `json:"v"`
	Messages []StoredMessage `json:"messages"`
}

func ValidMsgID(msgID string) bool { return MsgIDRe.MatchString(msgID) }

func FullHash(msgID string) string {
	sum := sha256.Sum256([]byte(msgID))
	return hex.EncodeToString(sum[:])
}

func ShortRef(msgID string) string { return FullHash(msgID)[:ShortRefLen] }

// Store is a per-cell private bounded JSON message store at <attach_dir>/cells/<iid>.messages.json.
type Store struct {
	mu           sync.Mutex
	path         string
	announcedMem map[string]bool // in-memory fallback when MarkAnnounced fails to write disk
}

func NewStore(attachDir, iid string) *Store {
	return &Store{
		path:         filepath.Join(attachDir, "cells", iid+".messages.json"),
		announcedMem: map[string]bool{},
	}
}

func NewStoreAt(path string) *Store {
	return &Store{path: path, announcedMem: map[string]bool{}}
}
func (s *Store) Path() string { return s.path }

func senderQuotaKey(m StoredMessage) string {
	return strings.ToLower(strings.TrimSpace(m.Mesh)) + "\x00" + strings.ToLower(strings.TrimSpace(m.From))
}

// Put validates msg.MsgID, deduplicates by msg_id idempotently (in place), and enforces per-sender
// UNREAD quotas (<= MaxStoredPerSender messages and <= MaxStoredBytesPerSender bytes) plus total store
// bounds (<= MaxStoredMessages messages and <= MaxStoredBytes serialized bytes).
// When total capacity is reached, Put reclaims the oldest READ message(s) first (matching mcp-attach
// §41.K) so active cells keep working. Unread messages are NEVER evicted: if no read message can be
// reclaimed or the sender's unread quota is full, Put refuses the NEW message with ErrSenderQuotaFull
// or ErrStoreFull.
func (s *Store) Put(msg StoredMessage) (string, error) {
	if !ValidMsgID(msg.MsgID) {
		return "", ErrUnstorableMsgID
	}
	full := FullHash(msg.MsgID)
	ref := full[:ShortRefLen]
	msg.FullHash, msg.Ref = full, ref
	if msg.ReceivedAt == "" {
		msg.ReceivedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	singleData, err := json.Marshal(storeDoc{V: storeVersion, Messages: []StoredMessage{msg}})
	if err != nil {
		return "", err
	}
	if len(singleData) > MaxStoredBytes {
		return "", ErrTooLarge
	}
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	sk := senderQuotaKey(msg)
	kept := make([]StoredMessage, 0, len(msgs)+1)
	dupIdx := -1
	senderCount := 0
	senderBytes := 0
	for _, m := range msgs {
		if m.MsgID == msg.MsgID {
			dupIdx = len(kept)
			if m.Read {
				msg.Read = true
			}
			if m.IsAnnounced() {
				msg.Announced = BoolPtr(true)
			} else if m.Announced != nil && msg.Announced == nil {
				msg.Announced = BoolPtr(*m.Announced)
			}
			kept = append(kept, msg)
			continue
		}
		kept = append(kept, m)
		if !m.Read && senderQuotaKey(m) == sk {
			senderCount++
			mb, merr := json.Marshal(m)
			if merr != nil {
				return "", merr
			}
			senderBytes += len(mb) + 1
		}
	}
	if !msg.Read {
		if dupIdx < 0 && senderCount >= MaxStoredPerSender {
			return "", ErrSenderQuotaFull
		}
		if senderBytes+len(msgBytes) > MaxStoredBytesPerSender {
			return "", ErrSenderQuotaFull
		}
	}
	if dupIdx < 0 {
		kept = append(kept, msg)
	}
	for len(kept) > MaxStoredMessages {
		idx := oldestReadIndex(kept)
		if idx < 0 {
			return "", ErrStoreFull
		}
		kept = append(kept[:idx], kept[idx+1:]...)
	}
	data, err := json.Marshal(storeDoc{V: storeVersion, Messages: kept})
	if err != nil {
		return "", err
	}
	for len(data) > MaxStoredBytes {
		idx := oldestReadIndex(kept)
		if idx < 0 {
			return "", ErrStoreFull
		}
		kept = append(kept[:idx], kept[idx+1:]...)
		if data, err = json.Marshal(storeDoc{V: storeVersion, Messages: kept}); err != nil {
			return "", err
		}
	}
	if err := s.writePrivateAtomicLocked(data); err != nil {
		return "", err
	}
	return ref, nil
}

func oldestReadIndex(msgs []StoredMessage) int {
	for i := 0; i < len(msgs); i++ {
		if msgs[i].Read {
			return i
		}
	}
	return -1
}

// MarkRead marks the stored message matching exact msg_id as read so it no longer counts
// against its sender's unread quota and may be reclaimed when total store capacity is reached.
func (s *Store) MarkRead(msgID string) error {
	if msgID == "" {
		return ErrNoLongerAvailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return err
	}
	found := false
	for i := range msgs {
		if msgs[i].MsgID == msgID {
			if msgs[i].Read {
				return nil
			}
			msgs[i].Read = true
			found = true
			break
		}
	}
	if !found {
		return ErrNoLongerAvailable
	}
	data, err := json.Marshal(storeDoc{V: storeVersion, Messages: msgs})
	if err != nil {
		return err
	}
	return s.writePrivateAtomicLocked(data)
}

// MarkAnnounced marks the stored message matching exact msg_id as announced so it is not
// re-announced on subsequent wake drains or after a proxy restart. Must ONLY be called once
// the wake delivery actually succeeded. If writing to disk fails, msgID is recorded in
// announcedMem so this process will never announce it a second time.
func (s *Store) MarkAnnounced(msgID string) error {
	if msgID == "" {
		return ErrNoLongerAvailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announcedMem == nil {
		s.announcedMem = map[string]bool{}
	}
	msgs, err := s.loadLocked()
	if err != nil {
		s.announcedMem[msgID] = true
		return err
	}
	found := false
	for i := range msgs {
		if msgs[i].MsgID == msgID {
			if msgs[i].IsAnnounced() {
				delete(s.announcedMem, msgID)
				return nil
			}
			msgs[i].Announced = BoolPtr(true)
			found = true
			break
		}
	}
	if !found {
		return ErrNoLongerAvailable
	}
	data, err := json.Marshal(storeDoc{V: storeVersion, Messages: msgs})
	if err != nil {
		s.announcedMem[msgID] = true
		return err
	}
	if err := s.writePrivateAtomicLocked(data); err != nil {
		s.announcedMem[msgID] = true
		return err
	}
	delete(s.announcedMem, msgID)
	return nil
}

// MarkBulkAnnounced marks all unread legacy/wake-off messages (Announced == nil) and all
// explicitly listed msgIDs as announced in one atomic write. On disk write failure, every
// affected msgID is recorded in announcedMem so this process will never re-announce them.
func (s *Store) MarkBulkAnnounced(msgIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announcedMem == nil {
		s.announcedMem = map[string]bool{}
	}
	want := make(map[string]bool, len(msgIDs))
	for _, id := range msgIDs {
		if id != "" {
			want[id] = true
		}
	}
	recordFallback := func(msgs []StoredMessage) {
		for id := range want {
			s.announcedMem[id] = true
		}
		for _, m := range msgs {
			if !m.Read && m.Announced == nil {
				s.announcedMem[m.MsgID] = true
			}
		}
	}
	msgs, err := s.loadLocked()
	if err != nil {
		recordFallback(nil)
		return err
	}
	changed := false
	var marked []string
	for i := range msgs {
		if want[msgs[i].MsgID] || (!msgs[i].Read && msgs[i].Announced == nil) {
			if !msgs[i].IsAnnounced() {
				msgs[i].Announced = BoolPtr(true)
				changed = true
			}
			marked = append(marked, msgs[i].MsgID)
		}
	}
	if !changed {
		for _, id := range marked {
			delete(s.announcedMem, id)
		}
		return nil
	}
	data, err := json.Marshal(storeDoc{V: storeVersion, Messages: msgs})
	if err != nil {
		recordFallback(msgs)
		return err
	}
	if err := s.writePrivateAtomicLocked(data); err != nil {
		recordFallback(msgs)
		return err
	}
	for _, id := range marked {
		delete(s.announcedMem, id)
	}
	return nil
}

// IsAnnounced reports whether msg_id is marked announced on disk or in announcedMem (or already read).
func (s *Store) IsAnnounced(msgID string) (bool, bool, error) {
	if msgID == "" {
		return false, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announcedMem[msgID] {
		return true, true, nil
	}
	msgs, err := s.loadLocked()
	if err != nil {
		return false, false, err
	}
	for _, m := range msgs {
		if m.MsgID == msgID {
			return m.IsAnnounced() || m.Read, true, nil
		}
	}
	return false, false, nil
}

// UnannouncedUnread returns all stored messages that are neither read nor announced
// (checking both disk state and in-memory announcedMem), in oldest-first order.
func (s *Store) UnannouncedUnread() ([]StoredMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	var out []StoredMessage
	for _, m := range msgs {
		if !m.Read && !m.IsAnnounced() && !s.announcedMem[m.MsgID] {
			if m.Ref == "" {
				m.Ref = ShortRef(m.MsgID)
			}
			out = append(out, m)
		}
	}
	return out, nil
}

// OtherUnreadRefs returns up to limit (default/cap DefaultStatusLimit) short refs of other
// unread messages in the store, oldest first, excluding excludeMsgID. Listing refs here does
// NOT mark them read or announced.
func (s *Store) OtherUnreadRefs(excludeMsgID string, limit int) []string {
	if limit <= 0 || limit > DefaultStatusLimit {
		limit = DefaultStatusLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil || len(msgs) == 0 {
		return nil
	}
	var out []string
	for _, m := range msgs {
		if m.Read || m.MsgID == excludeMsgID {
			continue
		}
		ref := m.Ref
		if ref == "" {
			ref = ShortRef(m.MsgID)
		}
		out = append(out, ref)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// ReadMessage looks up a stored message by exact msg_id or by a >= 12-char hex prefix of SHA-256(UTF-8(msg_id)).
func (s *Store) ReadMessage(query string) (StoredMessage, error) {
	if query == "" {
		return StoredMessage{}, ErrNoLongerAvailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return StoredMessage{}, err
	}
	for _, m := range msgs {
		if m.MsgID == query {
			return m, nil
		}
	}
	if len(query) < ShortRefLen || len(query) > 64 || !isHexString(query) {
		return StoredMessage{}, ErrNoLongerAvailable
	}
	q := strings.ToLower(query)
	var match StoredMessage
	hits := 0
	for _, m := range msgs {
		h := m.FullHash
		if h == "" {
			h = FullHash(m.MsgID)
		}
		if strings.HasPrefix(h, q) {
			match, hits = m, hits+1
		}
	}
	if hits == 1 {
		return match, nil
	}
	if hits > 1 {
		return StoredMessage{}, ErrAmbiguousRef
	}
	return StoredMessage{}, ErrNoLongerAvailable
}

// StatusSummaries returns up to limit (default/cap 20) newest message summaries (no body).
func (s *Store) StatusSummaries(limit int) []MessageSummary {
	if limit <= 0 || limit > DefaultStatusLimit {
		limit = DefaultStatusLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil || len(msgs) == 0 {
		return []MessageSummary{}
	}
	n := min(len(msgs), limit)
	out := make([]MessageSummary, 0, n)
	for i := len(msgs) - 1; i >= len(msgs)-n; i-- {
		m := msgs[i]
		ref := m.Ref
		if ref == "" {
			ref = ShortRef(m.MsgID)
		}
		out = append(out, MessageSummary{Ref: ref, From: m.From, ReceivedAt: m.ReceivedAt})
	}
	return out
}

// Stats returns (total, unread) message counts (body-free) for GET /v1/status.
func (s *Store) Stats() (total int, unread int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return 0, 0, err
	}
	for _, m := range msgs {
		if !m.Read {
			unread++
		}
	}
	return len(msgs), unread, nil
}

// Purge removes the backing store file cleanly (for uninstall / cell forget).
func (s *Store) Purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// PurgeAllStores removes every regular agy-attach message store (<iid>.messages.json) and
// leftover atomic temp file (<iid>.messages.json.*.tmp) under <attachDir>/cells, refusing
// symlinks on attachDir, cells, and entries, and ignoring missing directories.
func PurgeAllStores(attachDir string) error {
	clean := filepath.Clean(strings.TrimSpace(attachDir))
	if clean == "" || clean == "." {
		return nil
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(clean) || !fi.IsDir() {
		return ErrStoreSymlink
	}

	cellsDir := filepath.Join(clean, "cells")
	cfi, err := os.Lstat(cellsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if cfi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(cellsDir) || !cfi.IsDir() {
		return ErrStoreSymlink
	}

	entries, err := os.ReadDir(cellsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, ent := range entries {
		name := ent.Name()
		isStore := strings.HasSuffix(name, ".messages.json") && len(name) > len(".messages.json")
		isTmp := strings.HasSuffix(name, ".tmp") && strings.Index(name, ".messages.json.") > 0
		if !isStore && !isTmp {
			continue
		}
		p := filepath.Join(cellsDir, name)
		efi, lerr := os.Lstat(p)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = lerr
			}
			continue
		}
		if efi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(p) || !efi.Mode().IsRegular() {
			if firstErr == nil {
				firstErr = ErrStoreSymlink
			}
			continue
		}
		if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && firstErr == nil {
			firstErr = rerr
		}
	}
	// Best-effort remove cellsDir when empty.
	_ = os.Remove(cellsDir)
	return firstErr
}

func (s *Store) loadLocked() ([]StoredMessage, error) {
	f, err := pf.OpenNoFollow(s.path, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxStoredBytes+65536))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var doc storeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	// Legacy stores (v < 2, written by 1.0.3 / 1.0.5 without a read mark) must not block
	// new messages after upgrade: treat all entries as reclaimable (read) in memory and
	// preserve that mark when written back as v: 2.
	if doc.V < storeVersion {
		for i := range doc.Messages {
			doc.Messages[i].Read = true
		}
	}
	return doc.Messages, nil
}

func (s *Store) ensurePrivateDirLocked() error {
	dir := filepath.Dir(s.path)
	if err := pf.MkdirAllPrivate(dir); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if why := pf.CheckSecureDir(fi, dir); why != "" {
		return fmt.Errorf("%w: %s", ErrStoreDirNotPrivate, why)
	}
	return nil
}

func (s *Store) writePrivateAtomicLocked(data []byte) error {
	if err := s.ensurePrivateDirLocked(); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := s.path + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	f, err := createPrivateTemp(tmp)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = pf.ReplacePrivateState(tmp, s.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}
