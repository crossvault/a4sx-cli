package proxy

// Durable private store for outbound send refusals that could not be returned synchronously
// in the POST /v1/send response (e.g., nack/dropped arriving after the 2s wait window).
// Kept completely separate from peer-message inboxes (mcp-attach inbox/ and agy-attach store)
// so refusals are always clearly attributed to a4sx and never to a peer, survive proxy restarts,
// wake nobody, and are shown once on the next authenticated mesh tool call.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	// SendRefusalsMax bounds the durable ring of pending outbound refusals per cell.
	SendRefusalsMax = 64
	// SendRefusalsMaxBytes bounds reads of send_refusals.json.
	SendRefusalsMaxBytes = 256 * 1024
)

var (
	errSendRefusalsSymlink    = errors.New("send_refusals_symlink")
	errSendRefusalsNotPrivate = errors.New("send_refusals_dir_not_private")
)

// SendRefusalEntry is one durable outbound refusal notice from a4sx (never from a peer).
type SendRefusalEntry struct {
	From        string `json:"from"`
	Authority   string `json:"authority"`
	NotFromPeer bool   `json:"not_from_peer"`
	MsgID       string `json:"msg_id"`
	To          string `json:"to"`
	Reason      string `json:"reason"`
	Text        string `json:"text"`
	At          string `json:"at"`
}

type sendRefusalDoc struct {
	V        int                `json:"v"`
	Refusals []SendRefusalEntry `json:"refusals"`
}

type sendRefusalStore struct {
	mu   sync.Mutex
	path string
}

func newSendRefusalStore(stateDir, cellID string) *sendRefusalStore {
	clean := filepath.Clean(strings.TrimSpace(stateDir))
	if clean == "" || clean == "." {
		return nil
	}
	var path string
	if AttachIIDRe.MatchString(cellID) {
		path = filepath.Join(clean, "a4sx", "send_refusals", cellID+".json")
	} else {
		path = filepath.Join(clean, "a4sx", "send_refusals.json")
	}
	return &sendRefusalStore{path: path}
}

func (s *sendRefusalStore) checkChainNoSymlinkLocked() error {
	dir := filepath.Dir(s.path)
	parent := filepath.Dir(dir)
	for _, d := range []string{parent, dir} {
		if d == "" || d == "." {
			continue
		}
		if fi, err := os.Lstat(d); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return errSendRefusalsSymlink
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if fi, err := os.Lstat(s.path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errSendRefusalsSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *sendRefusalStore) ensurePrivateDirLocked() error {
	dir := filepath.Dir(s.path)
	if err := pf.MkdirAllPrivate(dir); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errSendRefusalsSymlink
	}
	if why := pf.CheckSecureDir(fi, dir); why != "" {
		return fmt.Errorf("%w: %s", errSendRefusalsNotPrivate, why)
	}
	return nil
}

func (s *sendRefusalStore) loadLocked() ([]SendRefusalEntry, error) {
	if err := s.checkChainNoSymlinkLocked(); err != nil {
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
		return nil, errSendRefusalsSymlink
	}
	raw, err := io.ReadAll(io.LimitReader(f, SendRefusalsMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > SendRefusalsMaxBytes {
		raw = raw[:SendRefusalsMaxBytes]
	}
	var doc sendRefusalDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Refusals, nil
}

func (s *sendRefusalStore) saveLocked(entries []SendRefusalEntry) error {
	if len(entries) == 0 {
		err := removeRegularInboxFile(s.path)
		if errors.Is(err, ErrMCPInboxSymlink) {
			return errSendRefusalsSymlink
		}
		return err
	}
	if err := s.ensurePrivateDirLocked(); err != nil {
		return err
	}
	if err := s.checkChainNoSymlinkLocked(); err != nil {
		return err
	}
	data, err := json.Marshal(sendRefusalDoc{V: 1, Refusals: entries})
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", s.path, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, s.path, string(data))
}

func (s *sendRefusalStore) record(e SendRefusalEntry) error {
	if s == nil {
		return nil
	}
	e.From = "a4sx"
	e.Authority = "a4sx"
	e.NotFromPeer = true
	if e.At == "" {
		e.At = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.loadLocked()
	if err != nil {
		// Do not clobber a symlink/untrusted file; ignore corrupt JSON only by checking symlink error.
		if errors.Is(err, errSendRefusalsSymlink) || errors.Is(err, errSendRefusalsNotPrivate) {
			return err
		}
		entries = nil
	}
	if e.MsgID != "" {
		for _, prev := range entries {
			if prev.MsgID == e.MsgID {
				return nil
			}
		}
	}
	entries = append(entries, e)
	if len(entries) > SendRefusalsMax {
		entries = entries[len(entries)-SendRefusalsMax:]
	}
	return s.saveLocked(entries)
}

func (s *sendRefusalStore) drain() ([]SendRefusalEntry, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.loadLocked()
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	if err := s.saveLocked(nil); err != nil {
		return nil, err
	}
	return entries, nil
}

func (p *Proxy) sendRefusalStore() *sendRefusalStore {
	if p == nil || strings.TrimSpace(p.State) == "" {
		return nil
	}
	p.sendRefMu.Lock()
	defer p.sendRefMu.Unlock()
	if p.sendRef == nil {
		p.sendRef = newSendRefusalStore(p.State, p.attachCell())
	}
	return p.sendRef
}

func (p *Proxy) hasToolEndpoint() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	has := p.mcpAttachEP != nil || p.agyAttachEP != nil || p.attachEP != nil
	p.mu.Unlock()
	return has
}

// recordSendRefusal reports whether the store has it.
func (p *Proxy) recordSendRefusal(msgID, target, reason, text string) bool {
	if !p.hasToolEndpoint() {
		return false
	}
	s := p.sendRefusalStore()
	if s == nil {
		return false
	}
	if err := s.record(SendRefusalEntry{
		From:        "a4sx",
		Authority:   "a4sx",
		NotFromPeer: true,
		MsgID:       msgID,
		To:          target,
		Reason:      reason,
		Text:        text,
		At:          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}); err != nil {
		p.Event("send_refusal_unwritten", "error", pf.PyErrName(err), "msg_id", msgID)
		return false
	}
	p.mu.Lock()
	if r := p.lastEndLocked(msgID); r != nil && p.noticesInMemory() { // it outlives this program there, and such a chat reads it
		r.stored = true // (the tools of an attached Claude Code don't show it)
	}
	p.mu.Unlock()
	return true
}

// chatAsks: is this /v1/status read in the chat? Not when the app looks (detail=links) or a4sx itself (X-A4sx-By): what is
// shown once stays for the chat.
func chatAsks(r *http.Request) bool {
	return r.URL.Query().Get("detail") != "links" && r.Header.Get("X-A4sx-By") == ""
}

func (p *Proxy) attachSendRefusals(obj pyjson.Obj) pyjson.Obj {
	if p == nil {
		return obj
	}
	s := p.sendRefusalStore()
	if s == nil {
		return obj
	}
	entries, err := s.drain()
	if err != nil {
		p.Event("send_refusal_drain_failed", "error", pf.PyErrName(err))
		return obj
	}
	if len(entries) == 0 {
		return obj
	}
	out := make([]any, len(entries))
	for i, e := range entries {
		out[i] = pyjson.Obj{
			{K: "from", V: "a4sx"},
			{K: "authority", V: "a4sx"},
			{K: "not_from_peer", V: true},
			{K: "msg_id", V: e.MsgID},
			{K: "to", V: e.To},
			{K: "reason", V: e.Reason},
			{K: "text", V: e.Text},
			{K: "at", V: e.At},
		}
	}
	return append(obj, pyjson.KV{K: "a4sx_send_refusals", V: out})
}
