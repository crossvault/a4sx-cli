package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The claude-attach message store (#3309, cli/ipc_proxy.py AttachEndpoint.store_message / read_message, #3343):
// <attach dir>/cells/<iid>/msgs/<sha256(msg_id)[:32]>.json, private, the newest attachMsgsKeep messages and at most
// attachMsgsBytes of them per cell, so read_message gives a message's whole text when the watch line had to be short
// (and after a restart).

const (
	attachMsgsKeep  = 64         // ATTACH_MSGS_KEEP
	attachMsgsBytes = 256 * 1024 // ATTACH_MSGS_BYTES
)

var (
	attachMsgIDRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`) // ATTACH_MSG_ID_RE
	attachMsgFileRe = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)
	attachMsgTmpRe  = regexp.MustCompile(`^[0-9a-f]{32}\.json\.[0-9a-f]{16}\.tmp$`)
	attachMsgRefRe  = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
)

func (ep *attachEndpoint) msgsDir() string { return filepath.Join(ep.dir, "cells", ep.iid, "msgs") }

func (ep *attachEndpoint) msgPath(msgID string) string {
	h := sha256.Sum256([]byte(msgID))
	return filepath.Join(ep.msgsDir(), hex.EncodeToString(h[:])[:32]+".json")
}

// storeMessage is store_message: one delivered message (its raw text: the quoting is applied when it is read, as on
// the watch line), written private (created with the private DACL on Windows, 0600 elsewhere), then the store pruned.
// Never fails the delivery.
func (ep *attachEndpoint) storeMessage(doc pyjson.Obj) {
	v, _ := doc.Get("msg_id")
	mid, _ := v.(string)
	if !attachMsgIDRe.MatchString(mid) {
		return
	}
	ep.msgMu.Lock()
	defer ep.msgMu.Unlock()
	err := func() error {
		if err := pf.MkdirAllPrivate(ep.msgsDir()); err != nil {
			return err
		}
		full := append(append(pyjson.Obj{}, doc...), pyjson.KV{K: "v", V: 1},
			pyjson.KV{K: "at", V: float64(time.Now().UnixNano()) / 1e9})
		if err := writePrivateFile(ep.msgPath(mid), []byte(pyjson.Dumps(full))); err != nil {
			return err
		}
		ep.pruneMessages()
		return nil
	}()
	if err != nil {
		ep.p.Event("attach_store_failed", "error", pf.PyErrName(err))
	}
}

// writePrivateFile is pf_write_private: a fresh temp file next to path, created private, synced, renamed over it.
func writePrivateFile(path string, data []byte) error {
	var b [8]byte
	_, _ = rand.Read(b[:])
	tmp := path + "." + hex.EncodeToString(b[:]) + ".tmp"
	f, err := createPrivateNew(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return pf.ReplacePrivateState(tmp, path)
}

// pruneMessages is prune_messages: the newest attachMsgsKeep / attachMsgsBytes stay; a crashed write's temp file older
// than a minute goes.
func (ep *attachEndpoint) pruneMessages() {
	d := ep.msgsDir()
	ents, err := os.ReadDir(d)
	if err != nil {
		return
	}
	type row struct {
		t    int64
		name string
		size int64
	}
	var rows []row
	now := time.Now()
	for _, e := range ents {
		n := e.Name()
		p := filepath.Join(d, n)
		if attachMsgTmpRe.MatchString(n) {
			if fi, err := os.Lstat(p); err == nil && now.Sub(fi.ModTime()) > time.Minute {
				_ = os.Remove(p)
			}
			continue
		}
		if !attachMsgFileRe.MatchString(n) {
			continue
		}
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		rows = append(rows, row{fi.ModTime().UnixNano(), n, fi.Size()})
	}
	sort.Slice(rows, func(i, j int) bool { // newest first
		if rows[i].t != rows[j].t {
			return rows[i].t > rows[j].t
		}
		return rows[i].name > rows[j].name
	})
	var total int64
	for i, r := range rows {
		total += r.size
		if i >= attachMsgsKeep || total > attachMsgsBytes {
			_ = os.Remove(filepath.Join(d, r.name))
		}
	}
}

// readMessage is read_message: the stored message as the watch would have shown it in full (the quoting applied
// now), or nil. msgID is a message id, or the watch's short reference (a prefix of sha256(msg_id), at least 12 hex:
// exactly one match, never a guess).
func (ep *attachEndpoint) readMessage(msgID string) pyjson.Obj {
	if !attachMsgIDRe.MatchString(msgID) {
		return nil
	}
	path := ep.msgPath(msgID)
	if _, err := os.Lstat(path); err != nil && attachMsgRefRe.MatchString(msgID) {
		ents, err := os.ReadDir(ep.msgsDir())
		var hits []string
		if err == nil {
			for _, e := range ents {
				n := e.Name()
				if strings.HasSuffix(n, ".json") && (strings.HasPrefix(n, msgID) || strings.HasPrefix(msgID, n[:len(n)-5])) {
					hits = append(hits, n)
				}
			}
		}
		if len(hits) != 1 {
			return nil
		}
		path = filepath.Join(ep.msgsDir(), hits[0])
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, AttachTextMax*8+4096))
	if err != nil {
		return nil
	}
	for _, c := range raw {
		if c >= 0x80 { // .decode("ascii")
			return nil
		}
	}
	v, err := pyjson.LoadsOrdered(raw)
	doc, ok := v.(pyjson.Obj)
	if err != nil || !ok {
		return nil
	}
	gotID, ok1 := getStr(doc, "msg_id")
	rawText, ok2 := getStr(doc, "raw")
	if !ok1 || !ok2 {
		return nil
	}
	if gotID != msgID {
		h := sha256.Sum256([]byte(gotID))
		if !strings.HasPrefix(hex.EncodeToString(h[:]), msgID) {
			return nil
		}
	}
	get := func(k string) any { x, _ := doc.Get(k); return x }
	return pyjson.Obj{{K: "type", V: "a4sx.peer_message"}, {K: "from", V: get("from")}, {K: "to", V: get("to")},
		{K: "mesh", V: get("mesh")}, {K: "authority", V: "none"}, {K: "note", V: AttachNote},
		{K: "msg_id", V: gotID}, {K: "received_at", V: get("received_at")},
		{K: "body", V: harness.HcNeutralLines(rawText, harness.PeerTextHosts[AttachHarness])}}
}

func getStr(o pyjson.Obj, k string) (string, bool) {
	v, ok := o.Get(k)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
