package ccattach

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	// ForgottenFile is the per-attach-dir tombstone store for sessions whose bound cell was forgotten.
	ForgottenFile = "forgotten.json"
	forgottenMax  = 256
	forgottenTTL  = 7 * 24 * time.Hour
)

// forgottenNow is overridable in tests for TTL pruning checks.
var forgottenNow = func() time.Time { return time.Now().UTC() }

type forgottenEntry struct {
	cellName   string
	instanceID string
	noticed    bool
	at         string
	atTime     time.Time
}

// ForgottenNotice renders the approved texts-cell-forgotten-notice-1 message for cellName.
func ForgottenNotice(cellName string) string {
	clean := strings.TrimSpace(cli.Clean(cellName, 64))
	if clean == "" {
		clean = "unknown"
	}
	return cli.Format(cli.TextCellForgottenNotice, "cell_name", clean)
}

func parseForgottenTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func readForgottenEntries(attachDir string) (map[string]forgottenEntry, bool) {
	out := map[string]forgottenEntry{}
	if strings.TrimSpace(attachDir) == "" {
		return out, false
	}
	doc := Read(filepath.Join(attachDir, ForgottenFile))
	if doc == nil {
		return out, false
	}
	sv, ok := doc.Get("sessions")
	if !ok {
		return out, false
	}
	sm, ok := sv.(cli.Obj)
	if !ok {
		return out, false
	}
	now := forgottenNow()
	cutoff := now.Add(-forgottenTTL)
	pruned := false
	for _, kv := range sm {
		sid := kv.K
		if !IDRE.MatchString(sid) || sid == "." || sid == ".." {
			pruned = true
			continue
		}
		rec, ok := kv.V.(cli.Obj)
		if !ok {
			pruned = true
			continue
		}
		cn := strings.TrimSpace(cli.Clean(cli.GetStr(rec, "cell_name"), 64))
		if cn == "" {
			pruned = true
			continue
		}
		iid := strings.TrimSpace(cli.GetStr(rec, "instance_id"))
		if iid != "" && !IIDRE.MatchString(iid) {
			iid = ""
		}
		nv, _ := rec.Get("noticed")
		noticed, _ := nv.(bool)
		atStr := strings.TrimSpace(cli.GetStr(rec, "at"))
		atT, okT := parseForgottenTime(atStr)
		if !okT {
			atT = now
			atStr = now.Format("2006-01-02T15:04:05Z")
		} else if atT.Before(cutoff) {
			pruned = true
			continue
		}
		out[sid] = forgottenEntry{
			cellName:   cn,
			instanceID: iid,
			noticed:    noticed,
			at:         atStr,
			atTime:     atT,
		}
	}
	if len(out) > forgottenMax {
		pruneExcessForgotten(out)
		pruned = true
	}
	return out, pruned
}

func pruneExcessForgotten(m map[string]forgottenEntry) {
	if len(m) <= forgottenMax {
		return
	}
	type item struct {
		sid string
		t   time.Time
	}
	items := make([]item, 0, len(m))
	for sid, e := range m {
		items = append(items, item{sid: sid, t: e.atTime})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].t.Equal(items[j].t) {
			return items[i].t.Before(items[j].t)
		}
		return items[i].sid < items[j].sid
	})
	drop := len(m) - forgottenMax
	for i := 0; i < drop; i++ {
		delete(m, items[i].sid)
	}
}

func writeForgottenEntries(attachDir string, entries map[string]forgottenEntry) error {
	path := filepath.Join(attachDir, ForgottenFile)
	if len(entries) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	pruneExcessForgotten(entries)
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sess := make(cli.Obj, 0, len(keys))
	for _, k := range keys {
		e := entries[k]
		rec := cli.Obj{
			{K: "cell_name", V: e.cellName},
		}
		if e.instanceID != "" {
			rec = append(rec, pyjson.KV{K: "instance_id", V: e.instanceID})
		}
		rec = append(rec,
			pyjson.KV{K: "noticed", V: e.noticed},
			pyjson.KV{K: "at", V: e.at},
		)
		sess = append(sess, pyjson.KV{K: k, V: rec})
	}
	return Write(path, cli.Obj{
		{K: "v", V: 1},
		{K: "sessions", V: sess},
	})
}

// syntheticHarnessSessionPrefixes lists deterministic bindings.json session key prefixes
// used by harness adapters (`<harness>-<instance_id>`).
var syntheticHarnessSessionPrefixes = []string{
	cli.ClaudeDesktopHarness + "-",
	cli.ChatGPTHarness + "-",
	cli.CodexHarness + "-",
	cli.CodexCLIHarness + "-",
	cli.CodexDesktopHarness + "-",
	cli.OpenCodeHarness + "-",
	cli.GrokHarness + "-",
	cli.GrokBuildHarness + "-",
	cli.CursorHarness + "-",
}

func matchesSyntheticHarnessSessionKey(sid, iid string) bool {
	for _, prefix := range syntheticHarnessSessionPrefixes {
		if sid == prefix+iid {
			return true
		}
	}
	return false
}

// UnbindForgottenCellInDir removes any bindings for iid from <attachDir>/bindings.json
// under attach.lock and records a one-shot forgotten tombstone in <attachDir>/forgotten.json
// for each unbound session so the live session reappears as unattached and receives
// texts-cell-forgotten-notice-1 once on its next hook and as an error on mesh tool calls.
func UnbindForgottenCellInDir(attachDir, iid, cellName string) ([]string, error) {
	if strings.TrimSpace(attachDir) == "" || !IIDRE.MatchString(iid) {
		return nil, nil
	}
	fi, err := os.Lstat(attachDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	l, err := Lock(attachDir, -1)
	if err != nil {
		return nil, err
	}
	defer l.Unlock()

	b := ReadBindings(attachDir)
	var unbound []string
	cellBySID := map[string]string{}
	for _, kv := range b.Sessions {
		entryIID := cli.GetStr(kv.V, "instance_id")
		if entryIID == iid || (entryIID == "" && matchesSyntheticHarnessSessionKey(kv.K, iid)) {
			unbound = append(unbound, kv.K)
			name := strings.TrimSpace(cli.Clean(cellName, 64))
			if name == "" {
				name = strings.TrimSpace(cli.Clean(cli.GetStr(kv.V, "cell"), 64))
			}
			cellBySID[kv.K] = name
		}
	}
	if len(unbound) == 0 {
		return nil, nil
	}
	sort.Strings(unbound)
	for _, sid := range unbound {
		b.del(sid)
	}
	if err := Write(filepath.Join(attachDir, "bindings.json"), b.obj()); err != nil {
		return nil, err
	}

	entries, _ := readForgottenEntries(attachDir)
	now := forgottenNow()
	nowStr := now.Format("2006-01-02T15:04:05Z")
	for _, sid := range unbound {
		if !IDRE.MatchString(sid) || sid == "." || sid == ".." {
			continue
		}
		cn := cellBySID[sid]
		if cn == "" {
			cn = iid
		}
		entries[sid] = forgottenEntry{
			cellName:   cn,
			instanceID: iid,
			noticed:    false,
			at:         nowStr,
			atTime:     now,
		}
	}
	if err := writeForgottenEntries(attachDir, entries); err != nil {
		return unbound, err
	}
	return unbound, nil
}

// ConsumeForgottenNotice checks whether sid has an undelivered forgotten-cell notice in
// <attachDir>/forgotten.json. If so, it atomically marks it noticed=true under attach.lock
// and returns (notice, true). Subsequent calls for the same sid return ("", false), while
// the tombstone stays available for MCP tool errors until re-attached or expired.
func ConsumeForgottenNotice(attachDir, sid string) (string, bool) {
	if strings.TrimSpace(attachDir) == "" || !IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return "", false
	}
	if _, err := os.Lstat(filepath.Join(attachDir, ForgottenFile)); err != nil {
		return "", false
	}
	l, err := Lock(attachDir, 2*time.Second)
	if err != nil {
		return "", false
	}
	defer l.Unlock()

	entries, pruned := readForgottenEntries(attachDir)
	e, ok := entries[sid]
	if !ok {
		if pruned {
			_ = writeForgottenEntries(attachDir, entries)
		}
		return "", false
	}
	if e.noticed {
		if pruned {
			_ = writeForgottenEntries(attachDir, entries)
		}
		return "", false
	}
	e.noticed = true
	entries[sid] = e
	_ = writeForgottenEntries(attachDir, entries)
	return ForgottenNotice(e.cellName), true
}

// LookupForgotten returns the formatted forgotten-cell notice if sid has a tombstone in
// <attachDir>/forgotten.json (regardless of whether the one-shot hook notice was already
// delivered). Used by MCP tool handlers to explain why mesh tools stopped working.
func LookupForgotten(attachDir, sid string) (string, bool) {
	if strings.TrimSpace(attachDir) == "" || !IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return "", false
	}
	entries, _ := readForgottenEntries(attachDir)
	e, ok := entries[sid]
	if !ok {
		return "", false
	}
	return ForgottenNotice(e.cellName), true
}

// LookupForgottenByCell returns the formatted forgotten-cell notice if any tombstone matches
// iid or cellName (for harnesses like Claude Desktop mcp-attach that address cells without
// a per-host session registration in sessions.json).
func LookupForgottenByCell(attachDir, iid, cellName string) (string, bool) {
	if strings.TrimSpace(attachDir) == "" {
		return "", false
	}
	iid = strings.TrimSpace(iid)
	cellName = strings.TrimSpace(cellName)
	if iid == "" && cellName == "" {
		return "", false
	}
	entries, _ := readForgottenEntries(attachDir)
	var best forgottenEntry
	found := false
	for _, e := range entries {
		match := false
		if iid != "" && e.instanceID == iid {
			match = true
		} else if cellName != "" && (e.cellName == cellName || e.instanceID == cellName) {
			match = true
		}
		if match && (!found || e.atTime.After(best.atTime)) {
			best = e
			found = true
		}
	}
	if !found {
		return "", false
	}
	return ForgottenNotice(best.cellName), true
}

// ClearForgotten removes any forgotten-cell tombstone for sid under attach.lock.
func ClearForgotten(attachDir, sid string) {
	if strings.TrimSpace(attachDir) == "" || !IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return
	}
	if _, err := os.Lstat(filepath.Join(attachDir, ForgottenFile)); err != nil {
		return
	}
	l, err := Lock(attachDir, 2*time.Second)
	if err != nil {
		return
	}
	defer l.Unlock()
	ClearForgottenLocked(attachDir, sid)
}

// ClearForgottenLocked removes any forgotten-cell tombstone for sid when the caller already
// holds attach.lock on attachDir.
func ClearForgottenLocked(attachDir, sid string) {
	if strings.TrimSpace(attachDir) == "" || !IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return
	}
	if _, err := os.Lstat(filepath.Join(attachDir, ForgottenFile)); err != nil {
		return
	}
	entries, pruned := readForgottenEntries(attachDir)
	_, existed := entries[sid]
	if !existed && !pruned {
		return
	}
	delete(entries, sid)
	_ = writeForgottenEntries(attachDir, entries)
}
