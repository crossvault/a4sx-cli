package proxy

// Pull-capable durable per-cell inbox store for --harness-kind mcp-attach (§41.K.3-§41.K.4).
// Persists messages privately at <state>/a4sx/inbox/<cell_id>.json with bounded retention
// (max 64 messages or 256 KiB serialized JSON), atomic 0600 / Windows private ACL replacement
// via fsx.WritePrivateReplace, symlink refusal, and clean purge on uninstall/forget.
//
// Capacity and fairness policy (matching agyattach.Store §41.J.3 / §41.K.3):
//  1. Never evict an UNREAD message. Reclaim oldest READ messages first when total capacity is reached.
//  2. Enforce per-sender UNREAD caps (16 messages / 64 KiB) and total caps (64 messages / 256 KiB).
//  3. When no room remains, refuse the NEW message (ErrMCPInboxSenderQuotaFull / ErrMCPInboxFull).
//  4. Pre-existing fuller inbox files from older versions remain readable with nothing deleted.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	MCPInboxMaxMessages       = 64
	MCPInboxMaxBytes          = 256 * 1024
	MCPInboxMaxPerSender      = 16
	MCPInboxMaxBytesPerSender = 64 * 1024
	MCPInboxDefaultLimit      = 64
)

var (
	ErrMCPInboxBadCellID       = errors.New("bad_cell_id")
	ErrMCPInboxBadMsgID        = errors.New("bad_msg_id")
	ErrMCPInboxTooLarge        = errors.New("too_large")
	ErrMCPInboxFull            = errors.New("inbox_full")
	ErrMCPInboxSenderQuotaFull = errors.New("sender_quota_full")
	ErrMCPInboxNotFound        = errors.New("not_found")
	ErrMCPInboxAmbiguousRef    = errors.New("ambiguous_ref")
	ErrMCPInboxSymlink         = errors.New("symlink_refused")
	ErrMCPInboxDirNotPrivate   = errors.New("inbox_dir_not_private")
	ErrMCPInboxInUse           = errors.New("inbox_in_use")
)

// MCPInboxMessage is one durable message stored in a cell's private mcp-attach inbox.
type MCPInboxMessage struct {
	MsgID      string `json:"msg_id"`
	Ref        string `json:"ref,omitempty"`
	FullHash   string `json:"full_hash,omitempty"`
	From       string `json:"from"`
	To         string `json:"to,omitempty"`
	Mesh       string `json:"mesh,omitempty"`
	ReceivedAt string `json:"received_at"`
	Body       string `json:"body"`
	Read       bool   `json:"read"`
	ReadAt     string `json:"read_at,omitempty"`
	Answered   bool   `json:"answered,omitempty"`
	Announced  *bool  `json:"announced,omitempty"`
}

// IsAnnounced reports whether this inbox message has been marked announced.
func (m MCPInboxMessage) IsAnnounced() bool {
	return m.Announced != nil && *m.Announced
}

// MCPInboxSummary is the body-free metadata entry returned by GET /v1/inbox.
type MCPInboxSummary struct {
	MsgID      string `json:"msg_id"`
	Ref        string `json:"ref,omitempty"`
	From       string `json:"from"`
	To         string `json:"to,omitempty"`
	Mesh       string `json:"mesh,omitempty"`
	ReceivedAt string `json:"received_at"`
	Read       bool   `json:"read"`
	ReadAt     string `json:"read_at,omitempty"`
	Answered   bool   `json:"answered,omitempty"`
	Bytes      int    `json:"bytes"`
}

type mcpInboxDoc struct {
	V        int               `json:"v"`
	Messages []MCPInboxMessage `json:"messages"`
}

// MCPInboxDirFromAttachDir maps <state>/a4sx/attach -> <state>/a4sx/inbox.
// When attachDir does not end in "attach" (e.g. an isolated test directory), it uses <attachDir>/inbox.
func MCPInboxDirFromAttachDir(attachDir string) string {
	clean := filepath.Clean(strings.TrimSpace(attachDir))
	if clean == "" || clean == "." {
		return ""
	}
	if strings.EqualFold(filepath.Base(clean), "attach") {
		return filepath.Join(filepath.Dir(clean), "inbox")
	}
	return filepath.Join(clean, "inbox")
}

// MCPInbox is a concurrency-safe durable private inbox store for one cell.
type MCPInbox struct {
	mu           sync.Mutex
	cellID       string
	path         string
	announcedMem map[string]bool // in-memory fallback when MarkAnnounced fails to write disk
}

// NewMCPInbox creates an inbox backed by <inboxDir>/<cellID>.json.
func NewMCPInbox(inboxDir, cellID string) (*MCPInbox, error) {
	if strings.TrimSpace(inboxDir) == "" || !AttachIIDRe.MatchString(cellID) {
		return nil, ErrMCPInboxBadCellID
	}
	return &MCPInbox{
		cellID:       cellID,
		path:         filepath.Join(inboxDir, cellID+".json"),
		announcedMem: map[string]bool{},
	}, nil
}

// Path returns the backing inbox JSON file path.
func (s *MCPInbox) Path() string { return s.path }

// CellID returns the cell instance ID owning this inbox.
func (s *MCPInbox) CellID() string { return s.cellID }

func mcpSenderQuotaKey(m MCPInboxMessage) string {
	return strings.ToLower(strings.TrimSpace(m.Mesh)) + "\x00" + strings.ToLower(strings.TrimSpace(m.From))
}

func oldestReadMCPIndex(msgs []MCPInboxMessage) int {
	for i := 0; i < len(msgs); i++ {
		if msgs[i].Read {
			return i
		}
	}
	return -1
}

func marshalMCPInboxDoc(doc mcpInboxDoc) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Append persists a new message (deduplicated by msg_id in place), enforcing per-sender UNREAD
// quotas (<= MCPInboxMaxPerSender messages and <= MCPInboxMaxBytesPerSender body bytes) plus total
// store bounds (<= MCPInboxMaxMessages messages and <= MCPInboxMaxBytes serialized bytes).
// When total capacity is reached, Append reclaims the oldest READ message(s) first. Unread
// messages are NEVER evicted: if no read message can be reclaimed or the sender's unread quota
// is full, Append refuses the NEW message with ErrMCPInboxSenderQuotaFull or ErrMCPInboxFull
// without modifying the backing file.
func (s *MCPInbox) Append(msg MCPInboxMessage) error {
	if !agyattach.ValidMsgID(msg.MsgID) {
		return ErrMCPInboxBadMsgID
	}
	full := agyattach.FullHash(msg.MsgID)
	msg.FullHash = full
	msg.Ref = full[:agyattach.ShortRefLen]
	if msg.ReceivedAt == "" {
		msg.ReceivedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	singleData, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: []MCPInboxMessage{msg}})
	if err != nil {
		return err
	}
	if len(singleData) > MCPInboxMaxBytes {
		return ErrMCPInboxTooLarge
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return err
	}
	sk := mcpSenderQuotaKey(msg)
	kept := make([]MCPInboxMessage, 0, len(msgs)+1)
	senderCount := 0
	senderBytes := 0
	for _, m := range msgs {
		if m.MsgID == msg.MsgID {
			// Immutable idempotent deduplication: never overwrite an already-stored message.
			return nil
		}
		kept = append(kept, m)
		if !m.Read && mcpSenderQuotaKey(m) == sk {
			senderCount++
			senderBytes += len(m.Body)
		}
	}
	if !msg.Read {
		if senderCount >= MCPInboxMaxPerSender {
			return ErrMCPInboxSenderQuotaFull
		}
		if senderBytes+len(msg.Body) > MCPInboxMaxBytesPerSender {
			return ErrMCPInboxSenderQuotaFull
		}
	}
	kept = append(kept, msg)
	for len(kept) > MCPInboxMaxMessages {
		idx := oldestReadMCPIndex(kept)
		if idx < 0 {
			return ErrMCPInboxFull
		}
		kept = append(kept[:idx], kept[idx+1:]...)
	}
	data, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: kept})
	if err != nil {
		return err
	}
	for len(data) > MCPInboxMaxBytes {
		idx := oldestReadMCPIndex(kept)
		if idx < 0 {
			return ErrMCPInboxFull
		}
		kept = append(kept[:idx], kept[idx+1:]...)
		if data, err = marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: kept}); err != nil {
			return err
		}
	}
	return s.saveLocked(data)
}

// List returns queued message metadata in FIFO order along with the total unread count.
func (s *MCPInbox) List(unreadOnly bool, limit int) ([]MCPInboxSummary, int, error) {
	if limit <= 0 || limit > MCPInboxMaxMessages {
		limit = MCPInboxDefaultLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return nil, 0, err
	}
	unread := 0
	out := make([]MCPInboxSummary, 0, min(len(msgs), limit))
	for _, m := range msgs {
		if !m.Read {
			unread++
		}
		if unreadOnly && m.Read {
			continue
		}
		if len(out) < limit {
			ref := m.Ref
			if ref == "" {
				ref = agyattach.ShortRef(m.MsgID)
			}
			out = append(out, MCPInboxSummary{
				MsgID:      m.MsgID,
				Ref:        ref,
				From:       m.From,
				To:         m.To,
				Mesh:       m.Mesh,
				ReceivedAt: m.ReceivedAt,
				Read:       m.Read,
				ReadAt:     m.ReadAt,
				Answered:   m.Answered,
				Bytes:      len(m.Body),
			})
		}
	}
	return out, unread, nil
}

// resolveMCPMessageIdx locates a message by exact msg_id or by an unambiguous >=12-char hex
// prefix of SHA-256(UTF-8(msg_id)) (§41.K.3.1). Fails closed on <12 hex or ambiguity, including
// when query matches an exact msg_id on one message AND a >=12-hex Ref prefix on another.
func resolveMCPMessageIdx(msgs []MCPInboxMessage, query string) (int, error) {
	if query == "" {
		return -1, ErrMCPInboxNotFound
	}
	exactIdx := -1
	for i := range msgs {
		if msgs[i].MsgID == query {
			exactIdx = i
			break
		}
	}
	isHexQuery := len(query) >= agyattach.ShortRefLen && len(query) <= 64 && isMCPHexString(query)
	if !isHexQuery {
		if exactIdx >= 0 {
			return exactIdx, nil
		}
		return -1, ErrMCPInboxNotFound
	}
	q := strings.ToLower(query)
	prefixIdx := -1
	prefixHits := 0
	for i := range msgs {
		h := msgs[i].FullHash
		if h == "" {
			h = agyattach.FullHash(msgs[i].MsgID)
		}
		if strings.HasPrefix(h, q) {
			if exactIdx >= 0 && i != exactIdx {
				return -1, ErrMCPInboxAmbiguousRef
			}
			prefixIdx = i
			prefixHits++
		}
	}
	if exactIdx >= 0 {
		return exactIdx, nil
	}
	if prefixHits == 1 {
		return prefixIdx, nil
	}
	if prefixHits > 1 {
		return -1, ErrMCPInboxAmbiguousRef
	}
	return -1, ErrMCPInboxNotFound
}

func isMCPHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// IsRead checks whether msg_id or unambiguous >=12-hex ref is marked Read WITHOUT mutating state.
// If the message is already acked/removed, returns (false, false, nil).
func (s *MCPInbox) IsRead(query string) (bool, bool, error) {
	if query == "" {
		return false, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return false, false, err
	}
	idx, err := resolveMCPMessageIdx(msgs, query)
	if err != nil {
		if errors.Is(err, ErrMCPInboxNotFound) {
			return false, false, nil
		}
		return false, false, err
	}
	return msgs[idx].Read, true, nil
}

// Read returns the full message for msg_id or unambiguous >=12-hex ref and marks it read durably.
func (s *MCPInbox) Read(query string) (MCPInboxMessage, error) {
	if query == "" {
		return MCPInboxMessage{}, ErrMCPInboxNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return MCPInboxMessage{}, err
	}
	idx, err := resolveMCPMessageIdx(msgs, query)
	if err != nil {
		return MCPInboxMessage{}, err
	}
	if msgs[idx].Ref == "" {
		msgs[idx].Ref = agyattach.ShortRef(msgs[idx].MsgID)
	}
	if !msgs[idx].Read {
		msgs[idx].Read = true
		msgs[idx].ReadAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
		data, merr := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: msgs})
		if merr != nil {
			return MCPInboxMessage{}, merr
		}
		if serr := s.saveLocked(data); serr != nil {
			return MCPInboxMessage{}, serr
		}
	}
	return msgs[idx], nil
}

// MarkAnnounced marks the stored message matching exact msg_id as announced durably on disk.
// Must ONLY be called once the wake delivery actually succeeded. On disk write failure,
// msgID is recorded in announcedMem so this process will never announce it a second time.
func (s *MCPInbox) MarkAnnounced(msgID string) error {
	if msgID == "" {
		return ErrMCPInboxNotFound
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
			msgs[i].Announced = agyattach.BoolPtr(true)
			found = true
			break
		}
	}
	if !found {
		return ErrMCPInboxNotFound
	}
	data, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: msgs})
	if err != nil {
		s.announcedMem[msgID] = true
		return err
	}
	if err := s.saveLocked(data); err != nil {
		s.announcedMem[msgID] = true
		return err
	}
	delete(s.announcedMem, msgID)
	return nil
}

// MarkBulkAnnounced marks all unread legacy/wake-off messages (Announced == nil) and all
// explicitly listed msgIDs as announced in one atomic write. On disk write failure, every
// affected msgID is recorded in announcedMem so this process will never re-announce them.
func (s *MCPInbox) MarkBulkAnnounced(msgIDs []string) error {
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
	recordFallback := func(msgs []MCPInboxMessage) {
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
				msgs[i].Announced = agyattach.BoolPtr(true)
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
	data, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: msgs})
	if err != nil {
		recordFallback(msgs)
		return err
	}
	if err := s.saveLocked(data); err != nil {
		recordFallback(msgs)
		return err
	}
	for _, id := range marked {
		delete(s.announcedMem, id)
	}
	return nil
}

// IsAnnounced reports whether msg_id is marked Announced on disk or in announcedMem (or already read).
func (s *MCPInbox) IsAnnounced(msgID string) (bool, bool, error) {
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
	for i := range msgs {
		if msgs[i].MsgID == msgID {
			return msgs[i].IsAnnounced() || msgs[i].Read, true, nil
		}
	}
	return false, false, nil
}

// UnannouncedUnread returns all stored messages that are neither read nor announced
// (checking both disk state and in-memory announcedMem), in oldest-first order.
func (s *MCPInbox) UnannouncedUnread() ([]MCPInboxMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	var out []MCPInboxMessage
	for _, m := range msgs {
		if !m.Read && !m.IsAnnounced() && !s.announcedMem[m.MsgID] {
			if m.Ref == "" {
				m.Ref = agyattach.ShortRef(m.MsgID)
			}
			out = append(out, m)
		}
	}
	return out, nil
}

// OtherUnreadRefs returns up to limit (default/cap agyattach.DefaultStatusLimit) short refs of
// other unread messages in the inbox, oldest first, excluding excludeMsgID. Listing refs here
// does NOT mark them read or announced.
func (s *MCPInbox) OtherUnreadRefs(excludeMsgID string, limit int) []string {
	if limit <= 0 || limit > agyattach.DefaultStatusLimit {
		limit = agyattach.DefaultStatusLimit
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
			ref = agyattach.ShortRef(m.MsgID)
		}
		out = append(out, ref)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Ack removes a message by exact msg_id or unambiguous >=12-hex ref durably on disk.
func (s *MCPInbox) Ack(query string) error {
	if query == "" {
		return ErrMCPInboxNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return err
	}
	idx, err := resolveMCPMessageIdx(msgs, query)
	if err != nil {
		return err
	}
	kept := make([]MCPInboxMessage, 0, len(msgs)-1)
	kept = append(kept, msgs[:idx]...)
	kept = append(kept, msgs[idx+1:]...)
	data, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: kept})
	if err != nil {
		return err
	}
	return s.saveLocked(data)
}

// IsReadFrom strictly checks that the EXACT waking msgID (never an unrelated unread message
// or ambiguous prefix) has been read AND came from expectedFrom (when non-empty).
func (s *MCPInbox) IsReadFrom(msgID, expectedFrom string) (bool, error) {
	if msgID == "" {
		return false, ErrMCPInboxNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return false, err
	}
	for i := range msgs {
		if msgs[i].MsgID != msgID {
			continue
		}
		if expectedFrom != "" && !strings.EqualFold(strings.TrimSpace(msgs[i].From), strings.TrimSpace(expectedFrom)) {
			return false, nil
		}
		return msgs[i].Read, nil
	}
	return false, ErrMCPInboxNotFound
}

// MarkAnswered durably records that a waking message has a sent answer from the proxy.
// A crash/restart before this call leaves Read=true, Answered=false so it stays recorded as read without a sent answer.
func (s *MCPInbox) MarkAnswered(msgID string) error {
	if msgID == "" {
		return ErrMCPInboxNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return err
	}
	for i := range msgs {
		if msgs[i].MsgID != msgID {
			continue
		}
		if msgs[i].Answered {
			return nil
		}
		msgs[i].Answered = true
		data, err := marshalMCPInboxDoc(mcpInboxDoc{V: 1, Messages: msgs})
		if err != nil {
			return err
		}
		return s.saveLocked(data)
	}
	return ErrMCPInboxNotFound
}

// ReadWithoutAnswerIDs returns the msg_ids of messages that have been read without a recorded sent answer.
func (s *MCPInbox) ReadWithoutAnswerIDs() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range msgs {
		if m.Read && !m.Answered {
			out = append(out, m.MsgID)
		}
	}
	return out, nil
}

// PeerOf returns the stored sender name for query without marking the message read.
func (s *MCPInbox) PeerOf(query string) (string, error) {
	if query == "" {
		return "", ErrMCPInboxNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	idx, err := resolveMCPMessageIdx(msgs, query)
	if err != nil {
		return "", err
	}
	return msgs[idx].From, nil
}

// Stats returns (total, unread) message counts for /v1/status.
func (s *MCPInbox) Stats() (total int, unread int, err error) {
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

// mcpInboxLockWait is how long Purge waits for a proxy that is just ending.
var mcpInboxLockWait = 2 * time.Second

// lockKeptStore takes the lock of a deployed cell's kept messages (cli/ipc_proxy.py KeptMessages, mesh-registry
// §28.11), which lie at the same place. (nil, nil): there is no lock file, so no such store is in use.
func lockKeptStore(path string) (*os.File, error) {
	for end := time.Now().Add(mcpInboxLockWait); ; time.Sleep(50 * time.Millisecond) {
		fi, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, ErrMCPInboxSymlink
		}
		f, err := pf.OpenNoFollow(path, os.O_RDWR, 0)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // its proxy just deleted the store itself
		}
		if err != nil {
			return nil, err
		}
		if err = pf.LockNB(f.Fd()); err == nil {
			if lockHasItsName(f, path) {
				return f, nil
			}
		} else if !errors.Is(err, pf.ErrLocked) {
			f.Close()
			return nil, err
		}
		f.Close()
		if !time.Now().Before(end) {
			return nil, ErrMCPInboxInUse
		}
	}
}

// lockHasItsName: a lock on a file whose name is gone, or another file's by now, keeps no proxy out.
func lockHasItsName(f *os.File, path string) bool {
	have, err := f.Stat()
	if err != nil {
		return false
	}
	named, err := os.Lstat(path)
	return err == nil && os.SameFile(have, named)
}

// Purge cleanly removes the backing inbox file, one put aside (.bad), any leftover temp files (<cellID>.json.*.tmp)
// and the lock file, for uninstall / cell forget, refusing symlinks and non-regular files. A store whose lock a
// proxy still holds stays as it is (ErrMCPInboxInUse): that proxy would write it again.
func (s *MCPInbox) Purge() error {
	_, err := s.purge()
	return err
}

// PurgedInbox says what a purge deleted: Messages of a deployed cell's kept ones, Unread of an attached session's
// inbox (those it hadn't read). More: there may have been more, in a file that can't be read.
type PurgedInbox struct {
	Messages int
	Unread   int
	More     bool
	// TextsLeft is the path of a deployed cell's file that may have messages in it and couldn't be deleted.
	TextsLeft string
}

// countKept reads path before it is deleted (cli/amdx.py _mcp_inbox_forget).
func countKept(path string) (n, unread int, unreadable bool) {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return 0, 0, !errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil {
		return 0, 0, true
	}
	var doc struct {
		Messages *[]json.RawMessage `json:"messages"`
		IDs      json.RawMessage    `json:"ids"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Messages == nil {
		return 0, 0, true
	}
	if doc.IDs == nil {
		for _, m := range *doc.Messages {
			var one struct {
				Read any `json:"read"`
			}
			if len(m) > 0 && m[0] == '{' && json.Unmarshal(m, &one) == nil && one.Read != true {
				unread++
			}
		}
		return 0, unread, false
	}
	return len(*doc.Messages), 0, false
}

func (s *MCPInbox) purge() (PurgedInbox, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out PurgedInbox
	lock, err := lockKeptStore(s.path + ".lock")
	if err != nil {
		out.TextsLeft = s.path + ".lock"
		return out, err
	}
	left := func(p string) {
		if lock != nil {
			out.TextsLeft = p
		}
	}
	out.Messages, out.Unread, out.More = countKept(s.path)
	out.More = out.More && lock != nil // without a lock file it was never a deployed cell's store
	if _, err := os.Lstat(s.path + ".bad"); err == nil {
		out.More = true
	}
	firstErr := removeRegularInboxFile(s.path)
	if firstErr != nil {
		out.Messages, out.Unread = 0, 0 // they are still there
		left(s.path)
	}
	if err := removeRegularInboxFile(s.path + ".bad"); err != nil {
		left(s.path + ".bad")
		if firstErr == nil {
			firstErr = err
		}
	}
	dir := filepath.Dir(s.path)
	tmpPrefix := s.cellID + ".json."
	if entries, err := os.ReadDir(dir); err == nil {
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, tmpPrefix) && strings.HasSuffix(name, ".tmp") {
				if perr := removeRegularInboxFile(filepath.Join(dir, name)); perr != nil {
					left(filepath.Join(dir, name))
					if firstErr == nil {
						firstErr = perr
					}
				}
			}
		}
	}
	if lock != nil {
		// While it is ours: a proxy that starts now would else lock it before its name goes. Windows deletes no file
		// that is open, and Python opens it without delete sharing: there it goes only when nobody has it.
		if runtime.GOOS == "windows" {
			lock.Close()
		} else {
			defer lock.Close()
		}
		if err := removeRegularInboxFile(s.path + ".lock"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

func removeRegularInboxFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ErrMCPInboxSymlink
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// MCPInboxDir maps <state> -> <state>/a4sx/inbox (also tolerating <state>/a4sx or <state>/a4sx/inbox).
func MCPInboxDir(stateDir string) string {
	clean := filepath.Clean(strings.TrimSpace(stateDir))
	if clean == "" || clean == "." {
		return ""
	}
	base := filepath.Base(clean)
	if strings.EqualFold(base, "inbox") {
		return clean
	}
	if strings.EqualFold(base, "a4sx") {
		return filepath.Join(clean, "inbox")
	}
	return filepath.Join(clean, "a4sx", "inbox")
}

// PurgeInbox removes the durable inbox file for cellID under inboxDir.
func PurgeInbox(inboxDir, cellID string) error {
	store, err := NewMCPInbox(inboxDir, cellID)
	if err != nil {
		return err
	}
	return store.Purge()
}

// checkInboxDirChainNoSymlink verifies both the intermediate <stateDir>/a4sx parent directory
// and <stateDir>/a4sx/inbox are real directories (not symlinks). Returns (exists, err).
func checkInboxDirChainNoSymlink(inboxDir string) (bool, error) {
	parentDir := filepath.Dir(inboxDir)
	if parentDir != "" && parentDir != inboxDir {
		if fi, err := os.Lstat(parentDir); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return false, ErrMCPInboxSymlink
			}
		} else if errors.Is(err, os.ErrNotExist) {
			return false, nil
		} else {
			return false, err
		}
	}
	fi, err := os.Lstat(inboxDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false, ErrMCPInboxSymlink
	}
	return true, nil
}

// PurgeMCPInbox removes the durable inbox file for cellID under <stateDir>/a4sx/inbox,
// refusing symlinks on the intermediate <stateDir>/a4sx dir, inbox dir, and inbox file (§41.K.3.2).
func PurgeMCPInbox(stateDir, cellID string) error {
	_, err := PurgeMCPInboxCounted(stateDir, cellID)
	return err
}

// PurgeMCPInboxCounted is PurgeMCPInbox that also says what went.
func PurgeMCPInboxCounted(stateDir, cellID string) (PurgedInbox, error) {
	inboxDir := MCPInboxDir(stateDir)
	if inboxDir == "" {
		return PurgedInbox{}, ErrMCPInboxBadCellID
	}
	exists, err := checkInboxDirChainNoSymlink(inboxDir)
	if err != nil || !exists {
		return PurgedInbox{}, err
	}
	store, err := NewMCPInbox(inboxDir, cellID)
	if err != nil {
		return PurgedInbox{}, err
	}
	return store.purge()
}

// PurgeAllMCPInboxes removes every regular durable inbox file (<cellID>.json, with .bad and .lock) and leftover
// temp file (*.tmp) under <stateDir>/a4sx/inbox, refusing symlinks on intermediate dir,
// inbox dir, and entries (§41.K.3.2).
func PurgeAllMCPInboxes(stateDir string) error {
	inboxDir := MCPInboxDir(stateDir)
	if inboxDir == "" {
		return nil
	}
	exists, err := checkInboxDirChainNoSymlink(inboxDir)
	if err != nil || !exists {
		return err
	}
	entries, err := os.ReadDir(inboxDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var firstErr error
	done := map[string]bool{}
	for _, ent := range entries {
		name := ent.Name()
		cellID, rest, _ := strings.Cut(name, ".")
		ofCell := AttachIIDRe.MatchString(cellID)
		if strings.HasSuffix(name, ".tmp") && !(ofCell && strings.HasPrefix(rest, "json.")) {
			if perr := removeRegularInboxFile(filepath.Join(inboxDir, name)); perr != nil && firstErr == nil {
				firstErr = perr
			}
			continue
		}
		// a cell's unfinished write goes with its store: a proxy that still runs may be writing it
		if rest != "json" && rest != "json.bad" && rest != "json.lock" && !strings.HasSuffix(rest, ".tmp") {
			continue
		}
		if !ofCell || done[cellID] {
			continue
		}
		done[cellID] = true
		if perr := PurgeInbox(inboxDir, cellID); perr != nil && firstErr == nil {
			firstErr = perr
		}
	}
	// Best-effort remove inbox dir when empty.
	_ = os.Remove(inboxDir)
	return firstErr
}

func (s *MCPInbox) loadLocked() ([]MCPInboxMessage, error) {
	if fi, err := os.Lstat(s.path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, ErrMCPInboxSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := pf.OpenNoFollow(s.path, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, ErrMCPInboxSymlink
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var doc mcpInboxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Messages, nil
}

func (s *MCPInbox) ensurePrivateDirLocked() error {
	dir := filepath.Dir(s.path)
	if err := pf.MkdirAllPrivate(dir); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrMCPInboxSymlink
	}
	if why := pf.CheckSecureDir(fi, dir); why != "" {
		return fmt.Errorf("%w: %s", ErrMCPInboxDirNotPrivate, why)
	}
	return nil
}

func (s *MCPInbox) saveLocked(data []byte) error {
	if err := s.ensurePrivateDirLocked(); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrMCPInboxSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", s.path, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, s.path, string(data))
}
