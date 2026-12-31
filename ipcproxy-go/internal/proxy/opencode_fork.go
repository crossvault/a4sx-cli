package proxy

// OpenCode fork + *:deny + exact read-back wake lifecycle and private marker ledger.
//
// Invariants:
//   - orig_id is NEVER PATCHed, prompted, or DELETEd.
//   - GET /api/config?location[directory]=... is fail-closed: unreadable config blocks wake.
//   - Fork creation uses POST /api/session/{orig_id}/fork ({}). Only if the fork route is
//     absent or returns 404/405/501 do we fall back to an empty session (POST /api/session
//     with no parentID), surfacing OpenCodeNoHistoryFallbackText.
//   - A private ledger record (<state>/a4sx/opencode-forks/<cell_id>.json, 0600/DACL,
//     symlink refusal) is durably written BEFORE PATCH or prompt.
//   - Ruleset PATCH uses exact order:
//       [*:deny, execute:allow, a4sx-mesh_a4sx_mesh_read_message:allow, ...user deny rules last]
//   - Mandatory GET /api/session/{fork_id} read-back verifies id, markerID, and exact ordered
//     slice equality BEFORE any prompt is sent. Mismatch deletes the fork and leaves unread.
//   - Prompt is pointer-only with delivery="queue", resume=true, and a 15-minute run timeout.
//   - Cleanup DELETEs ONLY ledger-recorded, marker-verified fork IDs (never by title, never orig_id).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// OpenCodeNoHistoryFallbackText is shown verbatim when /fork is unavailable and an empty session is used.
	OpenCodeNoHistoryFallbackText = "OpenCode answers these messages without knowing this chat."
	// OpenCodeWakeBoxDescText describes the restricted fork-wake capability.
	OpenCodeWakeBoxDescText = "A woken OpenCode only reads the message and writes an answer. It doesn't open files or run anything."
	// OpenCodeOwnDenyRuleText is shown verbatim when OpenCode's own user deny rules block reading mesh messages.
	OpenCodeOwnDenyRuleText = "OpenCode isn't allowed to read mesh messages by its own settings."
	// OpenCodeUntriedVersionTextFmt warns verbatim when a version outside TriedOpenCodeWakeVersions is encountered.
	OpenCodeUntriedVersionTextFmt = "OpenCode %s hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer."
	// OpenCodeUnknownVersionText warns verbatim when the OpenCode server version cannot be read from /api/info.
	OpenCodeUnknownVersionText = "a4sx couldn't find out which version of OpenCode this is, so new messages wait and don't start this chat."
	// OpenCodeLedgerFailedText is shown verbatim when 64 undeletable copies fill the ledger.
	OpenCodeLedgerFailedText = "Too many temporary OpenCode chats couldn't be cleaned up, so new messages wait here. Delete old temporary chats in OpenCode to resume."
)

// Paging bounds for the pre-DELETE proof that nobody else used a copy. Small pages keep each read
// small; an oversized page or hitting the page cap stops short of proof and keeps the chat.
var (
	openCodeForkProofPageSize     = 10
	openCodeForkProofMaxPages     = 30
	openCodeForkProofPageMaxBytes = int64(openCodeMaxAssistantRespBytes / 2)
)

type openCodePermissionRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

type openCodeSessionInfo struct {
	ID       string `json:"id"`
	ParentID string `json:"parentID,omitempty"`
	Fork     *struct {
		SessionID string `json:"sessionID"`
	} `json:"fork,omitempty"`
	Agent   string `json:"agent,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Time    *struct {
		Created float64 `json:"created"`
		Updated float64 `json:"updated"`
		Busy    float64 `json:"busy"`
		Idle    float64 `json:"idle"`
	} `json:"time,omitempty"`
	Metadata    map[string]any           `json:"metadata,omitempty"`
	Permissions []openCodePermissionRule `json:"permissions,omitempty"`
	Location    *struct {
		Directory string `json:"directory"`
	} `json:"location,omitempty"`
}

type openCodeSessionResp struct {
	Data *openCodeSessionInfo `json:"data"`
}

type openCodeConfigEntry struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
	Info *struct {
		DefaultAgent string                   `json:"default_agent,omitempty"`
		Permissions  []openCodePermissionRule `json:"permissions,omitempty"`
		Policies     []openCodePermissionRule `json:"policies,omitempty"`
		Agents       map[string]struct {
			Permissions []openCodePermissionRule `json:"permissions,omitempty"`
		} `json:"agents,omitempty"`
	} `json:"info,omitempty"`
}

type openCodeSessionPatchReq struct {
	Metadata    map[string]any           `json:"metadata,omitempty"`
	Permissions []openCodePermissionRule `json:"permissions"`
}

type openCodeAssistantMessagesResp struct {
	Data []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Time *struct {
			Created float64 `json:"created"`
		} `json:"time"`
		Content []struct {
			Type  string `json:"type"`
			Text  string `json:"text,omitempty"`
			Name  string `json:"name,omitempty"`
			State *struct {
				Status string `json:"status"`
			} `json:"state,omitempty"`
		} `json:"content"`
	} `json:"data"`
}

// OpenCodeForkRecord tracks a fork/fallback session created by a4sx so cleanup only deletes owned sessions.
type OpenCodeForkRecord struct {
	ForkID             string `json:"fork_id"`
	MarkerID           string `json:"marker_id"`
	OriginID           string `json:"origin_session_id"`
	MsgID              string `json:"msg_id"`
	Ref                string `json:"ref"`
	MadeAsEmptySession bool   `json:"made_as_empty_session,omitempty"`
	ShowNoHistory      bool   `json:"show_no_history,omitempty"`
	CreatedAt          string `json:"created_at"`
}

type openCodeForkLedgerDoc struct {
	V       int                  `json:"v"`
	Records []OpenCodeForkRecord `json:"records"`
}

// OpenCodeForkWakeResult summarizes one completed isolated OpenCode wake run.
type OpenCodeForkWakeResult struct {
	ForkID             string
	FallbackNoHistory  bool
	PromptSent         bool
	DraftText          string
	ReadToolError      bool
	UserDenyBlocksRead bool
	PolicyDenyPossible bool
	ConfigDigest       string
	Duration           time.Duration
}

// OpenCodeForkDirFromAttachDir maps <state>/a4sx/attach -> <state>/a4sx/opencode-forks.
func OpenCodeForkDirFromAttachDir(attachDir string) string {
	clean := filepath.Clean(strings.TrimSpace(attachDir))
	if clean == "" || clean == "." {
		return ""
	}
	if strings.EqualFold(filepath.Base(clean), "attach") {
		return filepath.Join(filepath.Dir(clean), "opencode-forks")
	}
	return filepath.Join(clean, "opencode-forks")
}

// OpenCodeForkLedgerPath returns <state>/a4sx/opencode-forks/<cell_id>.json for a valid cell ID.
func OpenCodeForkLedgerPath(attachDir, cellID string) string {
	dir := OpenCodeForkDirFromAttachDir(attachDir)
	if dir == "" || !AttachIIDRe.MatchString(cellID) {
		return ""
	}
	return filepath.Join(dir, cellID+".json")
}

type openCodeForkLedger struct {
	mu   sync.Mutex
	path string
}

func newOpenCodeForkLedger(path string) *openCodeForkLedger {
	return &openCodeForkLedger{path: path}
}

func (l *openCodeForkLedger) ensurePrivateDirLocked() error {
	dir := filepath.Dir(l.path)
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

func (l *openCodeForkLedger) loadLocked() ([]OpenCodeForkRecord, error) {
	if l == nil || strings.TrimSpace(l.path) == "" {
		return nil, &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	if fi, err := os.Lstat(l.path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, ErrMCPInboxSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := pf.OpenNoFollow(l.path, os.O_RDONLY, 0)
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
	raw, err := io.ReadAll(io.LimitReader(f, openCodeMaxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > openCodeMaxConfigBytes {
		return nil, &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var doc openCodeForkLedgerDoc
	if err := decodeSingleJSON(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Records, nil
}

func (l *openCodeForkLedger) saveLocked(records []OpenCodeForkRecord) error {
	if l == nil || strings.TrimSpace(l.path) == "" {
		return &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	if err := l.ensurePrivateDirLocked(); err != nil {
		return err
	}
	if fi, err := os.Lstat(l.path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrMCPInboxSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.Marshal(openCodeForkLedgerDoc{V: 1, Records: records})
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", l.path, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, l.path, string(data))
}

func openCodeRecordTime(createdAt string) time.Time {
	s := strings.TrimSpace(createdAt)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse("2006-01-02T15:04:05Z", s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

func openCodeTimestampMs(v float64) int64 {
	if v <= 0 {
		return 0
	}
	if v < 1e12 {
		return int64(v * 1000)
	}
	return int64(v)
}

func (l *openCodeForkLedger) add(rec OpenCodeForkRecord) error {
	if l == nil {
		return &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	recs, err := l.loadLocked()
	if err != nil {
		return err
	}
	for i := range recs {
		if recs[i].ForkID == rec.ForkID {
			recs[i] = rec
			return l.saveLocked(recs)
		}
	}
	// Evict stale other-origin entries (oldest first) so origin changes never wedge the ledger at 64.
	// Current-origin entries are never evicted automatically.
	for len(recs) >= openCodeMaxForkLedger {
		evictIdx := -1
		var evictTime time.Time
		for i, r := range recs {
			if r.OriginID == rec.OriginID {
				continue
			}
			rt := openCodeRecordTime(r.CreatedAt)
			if evictIdx < 0 || rt.Before(evictTime) {
				evictIdx = i
				evictTime = rt
			}
		}
		if evictIdx < 0 {
			return &OpenCodeWakeError{Code: "opencode_ledger_failed"}
		}
		recs = append(recs[:evictIdx], recs[evictIdx+1:]...)
	}
	recs = append(recs, rec)
	return l.saveLocked(recs)
}

func (l *openCodeForkLedger) get(forkID string) (OpenCodeForkRecord, bool, error) {
	if l == nil {
		return OpenCodeForkRecord{}, false, &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	recs, err := l.loadLocked()
	if err != nil {
		return OpenCodeForkRecord{}, false, err
	}
	for _, r := range recs {
		if r.ForkID == forkID {
			return r, true, nil
		}
	}
	return OpenCodeForkRecord{}, false, nil
}

func (l *openCodeForkLedger) remove(forkID string) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	recs, err := l.loadLocked()
	if err != nil {
		return err
	}
	kept := make([]OpenCodeForkRecord, 0, len(recs))
	changed := false
	for _, r := range recs {
		if r.ForkID == forkID {
			changed = true
			continue
		}
		kept = append(kept, r)
	}
	if !changed {
		return nil
	}
	return l.saveLocked(kept)
}

func (l *openCodeForkLedger) list() ([]OpenCodeForkRecord, error) {
	if l == nil {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	recs, err := l.loadLocked()
	if err != nil {
		return nil, err
	}
	out := make([]OpenCodeForkRecord, len(recs))
	copy(out, recs)
	return out, nil
}

// buildOpenCodeWakeRuleset returns the exact ordered ruleset for a woken OpenCode fork:
//
//	0: *:deny
//	1: execute:allow
//	2: a4sx-mesh_a4sx_mesh_read_message:allow
//	3+: user deny rules verbatim in lowest->highest priority order (last-match wins)
func buildOpenCodeWakeRuleset(userDeny []openCodePermissionRule) []openCodePermissionRule {
	out := make([]openCodePermissionRule, 0, 3+len(userDeny))
	out = append(out,
		openCodePermissionRule{Action: "*", Resource: "*", Effect: "deny"},
		openCodePermissionRule{Action: "execute", Resource: "*", Effect: "allow"},
		openCodePermissionRule{Action: openCodeReadToolName, Resource: "*", Effect: "allow"},
	)
	out = append(out, userDeny...)
	return out
}

func equalPermissionRulesets(a, b []openCodePermissionRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Action != b[i].Action || a[i].Resource != b[i].Resource || a[i].Effect != b[i].Effect {
			return false
		}
	}
	return true
}

func simpleWildcardMatch(pattern, value string) bool {
	p := strings.TrimSpace(pattern)
	if p == "*" {
		return true
	}
	if !strings.Contains(p, "*") {
		return p == value
	}
	parts := strings.Split(p, "*")
	rest := value
	if !strings.HasPrefix(rest, parts[0]) {
		return false
	}
	rest = rest[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	last := parts[len(parts)-1]
	return strings.HasSuffix(rest, last)
}

func userDenyBlocksRead(userDeny []openCodePermissionRule) bool {
	for _, r := range userDeny {
		if r.Effect != "deny" {
			continue
		}
		if simpleWildcardMatch(r.Action, openCodeReadToolName) || simpleWildcardMatch(r.Action, "execute") {
			return true
		}
	}
	return false
}

func policyBlocksRead(r openCodePermissionRule) bool {
	if r.Effect != "deny" {
		return false
	}
	switch r.Action {
	case "*", "mcp.use", "tool.use":
		res := strings.TrimSpace(r.Resource)
		if res == "" || res == "*" {
			return true
		}
		return simpleWildcardMatch(res, openCodeReadToolName) || simpleWildcardMatch(res, "a4sx-mesh") || simpleWildcardMatch(res, "execute")
	default:
		return false
	}
}

// SetForkLedgerPath configures the private marker ledger path for this OpenCodeWaker.
func (w *OpenCodeWaker) SetForkLedgerPath(path string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	if strings.TrimSpace(path) == "" {
		w.ledger = nil
	} else {
		w.ledger = newOpenCodeForkLedger(path)
	}
	w.mu.Unlock()
}

// SetAllowUntriedVersionFunc sets a live predicate checked when server version is outside
// TriedOpenCodeWakeVersions, receiving the exact detected version string.
func (w *OpenCodeWaker) SetAllowUntriedVersionFunc(fn func(version string) bool) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.allowUntriedVersionFn = fn
	w.mu.Unlock()
}

// LastVersion returns the last normalized version string read from /api/info ("" if unreadable).
func (w *OpenCodeWaker) LastVersion() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastVersion
}

// NoHistoryFallback reports whether the last wake used an empty session because /fork was unavailable.
func (w *OpenCodeWaker) NoHistoryFallback() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.noHistoryFallback
}

// UntriedVersionWarning returns the user-facing warning if the last probed version is untried.
func (w *OpenCodeWaker) UntriedVersionWarning() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	ver := w.lastVersion
	w.mu.Unlock()
	if ver == "" {
		return OpenCodeUnknownVersionText
	}
	if IsTriedOpenCodeWakeVersion(ver) {
		return ""
	}
	return fmt.Sprintf(OpenCodeUntriedVersionTextFmt, ver)
}

func (w *OpenCodeWaker) getLedger() *openCodeForkLedger {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ledger
}

func (w *OpenCodeWaker) fetchOriginSession(ctx context.Context) (*openCodeSessionInfo, error) {
	resp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+w.sessionID, nil)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, &OpenCodeWakeError{Code: openCodeStatusErrCode(resp.StatusCode)}
	}
	if !isJSONContentType(resp.Header.Get("Content-Type")) {
		return nil, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxJSONBytes)
	if err != nil {
		return nil, &OpenCodeWakeError{Code: "opencode_unreachable"}
	}
	if tooBig {
		return nil, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	var parsed openCodeSessionResp
	if err := decodeSingleJSON(raw, &parsed); err != nil || parsed.Data == nil {
		return nil, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	if parsed.Data.ID != w.sessionID {
		return nil, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	if parsed.Data.Location == nil || strings.TrimSpace(parsed.Data.Location.Directory) == "" {
		return nil, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	return parsed.Data, nil
}

// fetchUserDenyRules reads GET /api/config?location[directory]=... and extracts all deny rules
// in lowest->highest priority order (global + project documents, plus effective agent permissions).
// Fails closed with opencode_config_unreadable on any error, redirect, 401/403, non-200,
// non-JSON content type, oversized body, malformed JSON, empty origDir, or unexpected entry type.
func (w *OpenCodeWaker) fetchUserDenyRules(ctx context.Context, origDir, origAgent string) ([]openCodePermissionRule, string, bool, error) {
	dir := strings.TrimSpace(origDir)
	if dir == "" {
		return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	path := openCodeV2ConfigRoutePath + "?location[directory]=" + url.QueryEscape(dir)
	resp, err := w.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		if OpenCodeWakeErrCode(err) == "opencode_non_loopback" {
			return nil, "", false, err
		}
		return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxConfigBytes)
	if err != nil || tooBig {
		return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}
	var entries []openCodeConfigEntry
	if err := decodeSingleJSON(raw, &entries); err != nil {
		return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
	}

	var docDenies []openCodePermissionRule
	var policyDenies []openCodePermissionRule
	policyDenyPossible := false
	effectiveAgent := strings.TrimSpace(origAgent)
	if effectiveAgent == "" {
		for _, ent := range entries {
			if ent.Type == "document" && ent.Info != nil {
				if da := strings.TrimSpace(ent.Info.DefaultAgent); da != "" {
					effectiveAgent = da
				}
			}
		}
	}
	for _, ent := range entries {
		switch ent.Type {
		case "directory":
			continue
		case "document":
			if ent.Info == nil {
				return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
			}
			for _, r := range ent.Info.Permissions {
				if r.Effect == "deny" && strings.TrimSpace(r.Action) != "" && strings.TrimSpace(r.Resource) != "" {
					docDenies = append(docDenies, r)
				}
			}
			for _, pr := range ent.Info.Policies {
				if pr.Effect == "deny" && strings.TrimSpace(pr.Action) != "" {
					policyDenies = append(policyDenies, pr)
					if policyBlocksRead(pr) {
						policyDenyPossible = true
					}
				}
			}
		default:
			return nil, "", false, &OpenCodeWakeError{Code: "opencode_config_unreadable"}
		}
	}
	var agentDenies []openCodePermissionRule
	if effectiveAgent != "" {
		for _, ent := range entries {
			if ent.Type != "document" || ent.Info == nil || ent.Info.Agents == nil {
				continue
			}
			ag, ok := ent.Info.Agents[effectiveAgent]
			if !ok {
				continue
			}
			for _, r := range ag.Permissions {
				if r.Effect == "deny" && strings.TrimSpace(r.Action) != "" && strings.TrimSpace(r.Resource) != "" {
					agentDenies = append(agentDenies, r)
				}
			}
		}
	}
	denyRules := make([]openCodePermissionRule, 0, len(docDenies)+len(agentDenies))
	denyRules = append(denyRules, docDenies...)
	denyRules = append(denyRules, agentDenies...)

	digestPayload, _ := json.Marshal(struct {
		Deny       []openCodePermissionRule `json:"deny"`
		PolicyDeny []openCodePermissionRule `json:"policy_deny"`
	}{Deny: denyRules, PolicyDeny: policyDenies})
	sum := sha256.Sum256(digestPayload)
	return denyRules, hex.EncodeToString(sum[:]), policyDenyPossible, nil
}

func isValidForkSessionID(id, origID string) bool {
	return id != "" && id != origID && strings.HasPrefix(id, "ses") && OpenCodeSessionIDRe.MatchString(id)
}

func (w *OpenCodeWaker) createWakeSession(ctx context.Context, origDir string, hasForkRoute bool) (sess *openCodeSessionInfo, madeAsEmpty bool, showNoHistory bool, err error) {
	showNoHistory = true
	if hasForkRoute {
		resp, err := w.doRequest(ctx, http.MethodPost, "/api/session/"+w.sessionID+"/fork", []byte(`{}`))
		if err != nil {
			return nil, false, false, err
		}
		st := resp.StatusCode
		ct := resp.Header.Get("Content-Type")
		var raw []byte
		var tooBig bool
		var readErr error
		if (st == http.StatusOK && isJSONContentType(ct)) || st == http.StatusBadRequest {
			raw, tooBig, readErr = readBoundedBody(resp.Body, openCodeMaxJSONBytes)
		}
		drainAndClose(resp)

		switch st {
		case http.StatusOK:
			if !isJSONContentType(ct) || readErr != nil || tooBig {
				// Unexpected fork response: fall back to dedicated empty session WITH no-history sentence.
				break
			}
			var parsed openCodeSessionResp
			if err := decodeSingleJSON(raw, &parsed); err != nil || parsed.Data == nil {
				break
			}
			if !isValidForkSessionID(parsed.Data.ID, w.sessionID) {
				break
			}
			if parsed.Data.Fork == nil || parsed.Data.Fork.SessionID != w.sessionID {
				break
			}
			return parsed.Data, false, false, nil
		case http.StatusBadRequest:
			// Real opencode.exe v2.6.7 returns 400 empty_session when forking an empty chat.
			// Nothing to know yet: start a dedicated empty session WITHOUT the no-history sentence.
			if readErr == nil && !tooBig && strings.Contains(strings.ToLower(string(raw)), "empty_session") {
				showNoHistory = false
			}
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, false, false, &OpenCodeWakeError{Code: "opencode_unauthorized"}
		default:
			if st >= 300 && st < 400 {
				return nil, false, false, &OpenCodeWakeError{Code: "opencode_redirect_refused"}
			}
			// Any other fork error (404/405/501/500/etc.): fall back to empty session WITH sentence.
		}
	}

	// Fallback: dedicated empty session with NO parentID (so finishing never wakes orig_id).
	body, err := json.Marshal(struct {
		Location struct {
			Directory string `json:"directory"`
		} `json:"location"`
	}{
		Location: struct {
			Directory string `json:"directory"`
		}{Directory: origDir},
	})
	if err != nil {
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	resp, err := w.doRequest(ctx, http.MethodPost, openCodeV2CreatePath, body)
	if err != nil {
		return nil, true, showNoHistory, err
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_redirect_refused"}
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_unauthorized"}
		}
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	if !isJSONContentType(resp.Header.Get("Content-Type")) {
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxJSONBytes)
	if err != nil || tooBig {
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	var parsed openCodeSessionResp
	if err := decodeSingleJSON(raw, &parsed); err != nil || parsed.Data == nil {
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	if !isValidForkSessionID(parsed.Data.ID, w.sessionID) {
		return nil, true, showNoHistory, &OpenCodeWakeError{Code: "opencode_fallback_create_failed"}
	}
	return parsed.Data, true, showNoHistory, nil
}

func (w *OpenCodeWaker) patchAndVerifyWakeSession(ctx context.Context, forkID, markerID, ref string, want []openCodePermissionRule) error {
	if forkID == w.sessionID {
		return &OpenCodeWakeError{Code: "opencode_fork_patch_failed"}
	}
	body, err := json.Marshal(openCodeSessionPatchReq{
		Metadata: map[string]any{
			openCodeForkMarkerKey:    markerID,
			openCodeOriginSessionKey: w.sessionID,
			openCodeWakeRefKey:       ref,
		},
		Permissions: want,
	})
	if err != nil {
		return &OpenCodeWakeError{Code: "opencode_encode_failed"}
	}
	resp, err := w.doRequest(ctx, http.MethodPatch, "/api/session/"+forkID, body)
	if err != nil {
		return err
	}
	st := resp.StatusCode
	drainAndClose(resp)
	if st != http.StatusNoContent {
		if st >= 300 && st < 400 {
			return &OpenCodeWakeError{Code: "opencode_redirect_refused"}
		}
		if st == http.StatusUnauthorized || st == http.StatusForbidden {
			return &OpenCodeWakeError{Code: "opencode_unauthorized"}
		}
		return &OpenCodeWakeError{Code: "opencode_fork_patch_failed"}
	}

	// Mandatory GET /api/session/{fork_id} read-back gate BEFORE any prompt.
	rbResp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+forkID, nil)
	if err != nil {
		return &OpenCodeWakeError{Code: "opencode_permissions_readback_failed"}
	}
	defer drainAndClose(rbResp)
	if rbResp.StatusCode != http.StatusOK || !isJSONContentType(rbResp.Header.Get("Content-Type")) {
		return &OpenCodeWakeError{Code: "opencode_permissions_readback_failed"}
	}
	raw, tooBig, err := readBoundedBody(rbResp.Body, openCodeMaxJSONBytes)
	if err != nil || tooBig {
		return &OpenCodeWakeError{Code: "opencode_permissions_readback_failed"}
	}
	var parsed openCodeSessionResp
	if err := decodeSingleJSON(raw, &parsed); err != nil || parsed.Data == nil {
		return &OpenCodeWakeError{Code: "opencode_permissions_readback_failed"}
	}
	if parsed.Data.ID != forkID || parsed.Data.ID == w.sessionID {
		return &OpenCodeWakeError{Code: "opencode_permissions_mismatch"}
	}
	gotMarker, _ := parsed.Data.Metadata[openCodeForkMarkerKey].(string)
	if gotMarker != markerID {
		return &OpenCodeWakeError{Code: "opencode_permissions_mismatch"}
	}
	if !equalPermissionRulesets(parsed.Data.Permissions, want) {
		return &OpenCodeWakeError{Code: "opencode_permissions_mismatch"}
	}
	return nil
}

func (w *OpenCodeWaker) promptFork(ctx context.Context, forkID, ref string, canWake func() bool) (string, float64, bool, error) {
	if forkID == w.sessionID {
		return "", 0, false, &OpenCodeWakeError{Code: "opencode_bad_request"}
	}
	if canWake != nil && !canWake() {
		return "", 0, false, &OpenCodeWakeError{Code: "opencode_wake_disabled"}
	}
	delivery := openCodeDeliveryQueue
	resume := true
	body, err := json.Marshal(openCodePromptReq{
		ID:       openCodeWakeIDPrefix + ref,
		Text:     fmt.Sprintf(agyattach.FixedPointerFmt, ref),
		Delivery: delivery,
		Resume:   &resume,
	})
	if err != nil {
		return "", 0, false, &OpenCodeWakeError{Code: "opencode_encode_failed"}
	}
	resp, err := w.doRequest(ctx, http.MethodPost, "/api/session/"+forkID+"/prompt", body)
	if err != nil {
		// Unless the request was refused before sending, the prompt may have arrived even though
		// the response was lost; count it as sent so WakeBrake counts this run.
		code := OpenCodeWakeErrCode(err)
		maybeSent := code != "opencode_bad_request" && code != "opencode_non_loopback"
		return "", 0, maybeSent, err
	}
	defer drainAndClose(resp)

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			w.clearProbeCache()
		}
		return "", 0, false, &OpenCodeWakeError{Code: openCodeStatusErrCode(resp.StatusCode)}
	}
	// HTTP 200: the server accepted the prompt for this fork session.
	const accepted = true
	if !isJSONContentType(resp.Header.Get("Content-Type")) {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxJSONBytes)
	if err != nil {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_unreachable"}
	}
	if tooBig {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	var parsed openCodePromptResp
	if err := decodeSingleJSON(raw, &parsed); err != nil || parsed.Data == nil {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	if !strings.HasPrefix(parsed.Data.ID, "msg_") ||
		parsed.Data.SessionID != forkID ||
		parsed.Data.Type != "user" {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	if parsed.Data.Delivery != "" &&
		parsed.Data.Delivery != openCodeDeliverySteer &&
		parsed.Data.Delivery != openCodeDeliveryQueue {
		return "", 0, accepted, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	var created float64
	if parsed.Data.Time != nil {
		created = parsed.Data.Time.Created
	}
	return parsed.Data.ID, created, accepted, nil
}

func (w *OpenCodeWaker) waitForForkCompletion(ctx context.Context, forkID string, hasWaitRoute bool) error {
	if hasWaitRoute {
		resp, err := w.doRequestWithClient(ctx, w.waitClient, http.MethodPost, "/api/experimental/session/"+forkID+"/wait", nil)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || OpenCodeWakeErrCode(err) == "opencode_wait_timeout" {
				return &OpenCodeWakeError{Code: "opencode_wait_timeout"}
			}
			return err
		}
		st := resp.StatusCode
		drainAndClose(resp)
		switch st {
		case http.StatusNoContent:
			return nil
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			// Fall back to bounded poll below.
		case http.StatusUnauthorized, http.StatusForbidden:
			return &OpenCodeWakeError{Code: "opencode_unauthorized"}
		default:
			if st >= 300 && st < 400 {
				return &OpenCodeWakeError{Code: "opencode_redirect_refused"}
			}
			return &OpenCodeWakeError{Code: openCodeStatusErrCode(st)}
		}
	}

	delay := 100 * time.Millisecond
	for {
		resp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+forkID, nil)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || OpenCodeWakeErrCode(err) == "opencode_wait_timeout" {
				return &OpenCodeWakeError{Code: "opencode_wait_timeout"}
			}
			return err
		}
		st := resp.StatusCode
		ct := resp.Header.Get("Content-Type")
		var raw []byte
		var tooBig bool
		var readErr error
		if st == http.StatusOK && isJSONContentType(ct) {
			raw, tooBig, readErr = readBoundedBody(resp.Body, openCodeMaxJSONBytes)
		}
		drainAndClose(resp)
		if st == http.StatusOK && isJSONContentType(ct) && readErr == nil && !tooBig {
			var parsed openCodeSessionResp
			if decodeSingleJSON(raw, &parsed) == nil && parsed.Data != nil {
				if parsed.Data.Outcome != "" {
					return nil
				}
				if parsed.Data.Time != nil && parsed.Data.Time.Idle > 0 && parsed.Data.Time.Idle >= parsed.Data.Time.Busy {
					return nil
				}
			}
		} else if st == http.StatusUnauthorized || st == http.StatusForbidden {
			return &OpenCodeWakeError{Code: "opencode_unauthorized"}
		} else if st >= 300 && st < 400 {
			return &OpenCodeWakeError{Code: "opencode_redirect_refused"}
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return &OpenCodeWakeError{Code: "opencode_wait_timeout"}
		case <-timer.C:
		}
		if delay < time.Second {
			delay *= 2
			if delay > time.Second {
				delay = time.Second
			}
		}
	}
}

func (w *OpenCodeWaker) readAssistantDraft(ctx context.Context, forkID string, promptCreated float64) (string, bool, error) {
	promptMs := openCodeTimestampMs(promptCreated)
	if promptMs <= 0 {
		// Without a prompt created timestamp we cannot distinguish a fresh answer from copied history.
		return "", false, nil
	}
	resp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+forkID+"/message?type=assistant&order=desc&limit=5", nil)
	if err != nil {
		return "", false, err
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return "", false, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxAssistantRespBytes)
	if err != nil || tooBig {
		return "", false, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	var parsed openCodeAssistantMessagesResp
	if err := decodeSingleJSON(raw, &parsed); err != nil {
		return "", false, &OpenCodeWakeError{Code: "opencode_bad_response"}
	}
	var readToolErr bool
	for _, m := range parsed.Data {
		if m.Type != "assistant" {
			continue
		}
		if m.Time == nil || m.Time.Created <= 0 || openCodeTimestampMs(m.Time.Created) < promptMs {
			continue
		}
		var texts []string
		for _, c := range m.Content {
			switch c.Type {
			case "text":
				if t := strings.TrimSpace(c.Text); t != "" {
					texts = append(texts, t)
				}
			case "tool":
				if c.State != nil && c.State.Status == "error" && (c.Name == openCodeReadToolName || c.Name == "execute") {
					readToolErr = true
				}
			}
		}
		if len(texts) > 0 || readToolErr {
			return strings.TrimSpace(strings.Join(texts, "\n")), readToolErr, nil
		}
	}
	return "", readToolErr, nil
}

// deleteOwnedFork deletes ONLY a fork/fallback session that is recorded in our private ledger
// with a non-empty markerID and verified (when GET succeeds) to carry that marker or origin fork link.
// orig_id is ALWAYS refused.
func (w *OpenCodeWaker) deleteOwnedFork(ctx context.Context, forkID string) error {
	if w == nil || forkID == "" || forkID == w.sessionID || !OpenCodeSessionIDRe.MatchString(forkID) {
		return &OpenCodeWakeError{Code: "opencode_unsafe_delete_refused"}
	}
	ledger := w.getLedger()
	rec, ok, err := ledger.get(forkID)
	if err != nil {
		return &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}
	if !ok || rec.MarkerID == "" || rec.OriginID != w.sessionID {
		return &OpenCodeWakeError{Code: "opencode_unsafe_delete_refused"}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Verify marker/ownership before issuing DELETE when GET succeeds.
	getResp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+forkID, nil)
	if err != nil {
		return &OpenCodeWakeError{Code: "opencode_fork_delete_failed"}
	}
	gst := getResp.StatusCode
	gct := getResp.Header.Get("Content-Type")
	var graw []byte
	var gTooBig bool
	var gReadErr error
	if gst == http.StatusOK && isJSONContentType(gct) {
		graw, gTooBig, gReadErr = readBoundedBody(getResp.Body, openCodeMaxJSONBytes)
	}
	drainAndClose(getResp)

	if gst == http.StatusNotFound {
		_ = ledger.remove(forkID)
		return nil
	}
	if gst != http.StatusOK || !isJSONContentType(gct) || gReadErr != nil || gTooBig {
		return &OpenCodeWakeError{Code: "opencode_fork_delete_failed"}
	}
	var info openCodeSessionResp
	if decodeSingleJSON(graw, &info) != nil || info.Data == nil || info.Data.ID != forkID || info.Data.ID == w.sessionID {
		return &OpenCodeWakeError{Code: "opencode_unsafe_delete_refused"}
	}
	gotMarker, _ := info.Data.Metadata[openCodeForkMarkerKey].(string)
	markerMatch := gotMarker == rec.MarkerID
	prePatchForkMatch := gotMarker == "" && info.Data.Fork != nil && info.Data.Fork.SessionID == rec.OriginID
	if !markerMatch && !prePatchForkMatch {
		// If PATCH never ran on a session made as empty (no marker, no fork link), only delete if
		// metadata is empty and ParentID is empty and created in our ledger. Otherwise refuse!
		if gotMarker != "" || !rec.MadeAsEmptySession || info.Data.ParentID != "" {
			return &OpenCodeWakeError{Code: "opencode_unsafe_delete_refused"}
		}
	}

	// Before DELETE, list ALL message types on the copy (no type=user filter): if the person
	// interacted with this chat (any non-assistant, non-idle, non-msg_a4sx_ entry newer than the
	// copy — including shell commands run without a typed user prompt), or if the list cannot be
	// read, KEEP the chat. When such activity is found, also drop our ledger record.
	var copyCreatedMs int64
	if info.Data.Time != nil && info.Data.Time.Created > 0 {
		copyCreatedMs = openCodeTimestampMs(info.Data.Time.Created)
	}
	if copyCreatedMs <= 0 {
		if ct := openCodeRecordTime(rec.CreatedAt); !ct.IsZero() {
			copyCreatedMs = ct.UnixMilli()
		}
	}
	if err := w.proveForkUnused(ctx, forkID, copyCreatedMs); err != nil {
		if OpenCodeWakeErrCode(err) == "opencode_fork_kept_user_message" {
			_ = ledger.remove(forkID)
		}
		return err
	}

	delResp, err := w.doRequest(ctx, http.MethodDelete, "/api/session/"+forkID, nil)
	if err != nil {
		return &OpenCodeWakeError{Code: "opencode_fork_delete_failed"}
	}
	dst := delResp.StatusCode
	drainAndClose(delResp)
	if dst == http.StatusNoContent || dst == http.StatusNotFound {
		_ = ledger.remove(forkID)
		return nil
	}
	return &OpenCodeWakeError{Code: "opencode_fork_delete_failed"}
}

// proveForkUnused pages through ALL message types on the copy, newest first, following
// cursor.next, until it reaches an entry not newer than the copy or the list ends. It returns nil
// ONLY with that proof. A foreign (non-assistant, non-idle, non-msg_a4sx_) entry newer than the
// copy returns opencode_fork_kept_user_message. Anything else that stops short of proof (page cap,
// missing cursor, read error, oversized page, undecodable page) returns opencode_fork_delete_failed
// so the caller keeps the chat.
func (w *OpenCodeWaker) proveForkUnused(ctx context.Context, forkID string, copyCreatedMs int64) error {
	failed := &OpenCodeWakeError{Code: "opencode_fork_delete_failed"}
	base := "/api/session/" + forkID + "/message?limit=" + strconv.Itoa(openCodeForkProofPageSize)
	path := base + "&order=desc"
	for page := 0; page < openCodeForkProofMaxPages; page++ {
		resp, err := w.doRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return failed
		}
		st := resp.StatusCode
		ct := resp.Header.Get("Content-Type")
		var raw []byte
		var tooBig bool
		var readErr error
		if st == http.StatusOK && isJSONContentType(ct) {
			raw, tooBig, readErr = readBoundedBody(resp.Body, openCodeForkProofPageMaxBytes)
		}
		drainAndClose(resp)
		if st != http.StatusOK || !isJSONContentType(ct) || readErr != nil || tooBig {
			return failed
		}
		var list struct {
			Data []struct {
				ID   string `json:"id"`
				Type string `json:"type"`
				Time *struct {
					Created float64 `json:"created"`
				} `json:"time"`
			} `json:"data"`
			Cursor *struct {
				Next *string `json:"next"`
			} `json:"cursor"`
		}
		if decodeSingleJSON(raw, &list) != nil || list.Data == nil || list.Cursor == nil {
			return failed
		}
		for _, m := range list.Data {
			var createdMs int64
			if m.Time != nil && m.Time.Created > 0 {
				createdMs = openCodeTimestampMs(m.Time.Created)
			}
			if copyCreatedMs > 0 && createdMs > 0 && createdMs <= copyCreatedMs {
				// Newest-first: everything from here on predates the copy (copied history).
				return nil
			}
			// Our own wake turn produces assistant replies, idle markers, and msg_a4sx_ user prompts.
			if m.Type == "assistant" || m.Type == "idle" {
				continue
			}
			if m.Type == "user" && strings.HasPrefix(m.ID, openCodeWakeIDPrefix) {
				continue
			}
			if m.ID == "" || copyCreatedMs <= 0 || createdMs <= 0 {
				return failed
			}
			return &OpenCodeWakeError{Code: "opencode_fork_kept_user_message"}
		}
		if list.Cursor.Next == nil || *list.Cursor.Next == "" {
			// End of list reached with no foreign entry newer than the copy.
			return nil
		}
		if len(list.Data) == 0 {
			// A next cursor on an empty page cannot make progress.
			return failed
		}
		path = base + "&cursor=" + url.QueryEscape(*list.Cursor.Next)
	}
	return failed
}

// SweepOrphanForks deletes any leftover owned sessions still present in the private fork ledger.
func (w *OpenCodeWaker) SweepOrphanForks(ctx context.Context) int {
	if w == nil {
		return 0
	}
	ledger := w.getLedger()
	if ledger == nil {
		return 0
	}
	recs, err := ledger.list()
	if err != nil || len(recs) == 0 {
		return 0
	}
	cleaned := 0
	for _, rec := range recs {
		cctx, cancel := context.WithTimeout(ctx, OpenCodeWakeTimeout)
		err := w.deleteOwnedFork(cctx, rec.ForkID)
		cancel()
		if err == nil {
			cleaned++
		}
	}
	return cleaned
}

// WakeForkedWithGuard executes the full isolated OpenCode fork + *:deny + read-back + pointer-only
// prompt + 15m wait + draft extraction + ledger-verified DELETE cleanup flow.
func (w *OpenCodeWaker) WakeForkedWithGuard(ctx context.Context, msgID, ref string, canWake func() bool) (OpenCodeForkWakeResult, error) {
	start := time.Now()
	var res OpenCodeForkWakeResult
	if w == nil {
		return res, &OpenCodeWakeError{Code: "opencode_waker_nil"}
	}
	if !agyattach.ShortRefRe.MatchString(ref) {
		return res, agyattach.ErrBadShortRef
	}
	if ctx == nil {
		ctx = context.Background()
	}
	caps, err := w.ensureV2Server(ctx)
	if err != nil {
		return res, err
	}
	orig, err := w.fetchOriginSession(ctx)
	if err != nil {
		return res, err
	}
	origDir := orig.Location.Directory
	userDeny, digest, policyDeny, err := w.fetchUserDenyRules(ctx, origDir, orig.Agent)
	if err != nil {
		return res, err
	}
	res.ConfigDigest = digest
	res.UserDenyBlocksRead = userDenyBlocksRead(userDeny)
	res.PolicyDenyPossible = policyDeny

	if canWake != nil && !canWake() {
		return res, &OpenCodeWakeError{Code: "opencode_wake_disabled"}
	}

	ledger := w.getLedger()
	if ledger == nil {
		return res, &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}

	forkInfo, madeAsEmpty, showNoHistory, err := w.createWakeSession(ctx, origDir, caps.hasForkRoute)
	if err != nil {
		return res, err
	}
	forkID := forkInfo.ID
	res.ForkID = forkID
	res.FallbackNoHistory = showNoHistory
	w.mu.Lock()
	w.noHistoryFallback = showNoHistory
	w.mu.Unlock()

	markerID := openCodeForkMarkerPrefix + TokenHex(16)
	rec := OpenCodeForkRecord{
		ForkID:             forkID,
		MarkerID:           markerID,
		OriginID:           w.sessionID,
		MsgID:              msgID,
		Ref:                ref,
		MadeAsEmptySession: madeAsEmpty,
		ShowNoHistory:      showNoHistory,
		CreatedAt:          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	err = ledger.add(rec)
	if OpenCodeWakeErrCode(err) == "opencode_ledger_failed" {
		// The ledger may be full of copies that are now deletable (e.g. the person deleted them in
		// OpenCode). Sweep once and retry, so OpenCodeLedgerFailedText's advice actually resumes.
		w.SweepOrphanForks(ctx)
		err = ledger.add(rec)
	}
	if err != nil {
		// Best-effort cleanup of unrecorded session using a direct DELETE only if we just created it.
		if forkID != w.sessionID && isValidForkSessionID(forkID, w.sessionID) {
			cctx, cancel := context.WithTimeout(context.Background(), OpenCodeWakeTimeout)
			if resp, derr := w.doRequest(cctx, http.MethodDelete, "/api/session/"+forkID, nil); derr == nil {
				drainAndClose(resp)
			}
			cancel()
		}
		return res, &OpenCodeWakeError{Code: "opencode_ledger_failed"}
	}

	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), OpenCodeWakeTimeout)
		_ = w.deleteOwnedFork(cctx, forkID)
		cancel()
		res.Duration = time.Since(start)
	}()

	wantRules := buildOpenCodeWakeRuleset(userDeny)
	if err := w.patchAndVerifyWakeSession(ctx, forkID, markerID, ref, wantRules); err != nil {
		return res, err
	}

	runCtx, runCancel := context.WithTimeout(ctx, OpenCodeForkRunTimeout)
	defer runCancel()

	promptMsgID, promptCreated, promptSent, err := w.promptFork(runCtx, forkID, ref, canWake)
	res.PromptSent = promptSent
	if err != nil {
		return res, err
	}
	if err := w.waitForForkCompletion(runCtx, forkID, caps.hasWaitRoute); err != nil {
		return res, err
	}
	draftText, readToolErr, err := w.readAssistantDraft(runCtx, forkID, promptCreated)
	res.DraftText = draftText
	res.ReadToolError = readToolErr
	_ = promptMsgID
	if err != nil {
		return res, err
	}
	return res, nil
}

// openCodeWakeController serializes background OpenCode fork wakes for a single cell
// (strictly one run at a time; later messages coalesce in ep.inbox). Mirrors grokWakeController.
type openCodeWakeController struct {
	ep *mcpAttachEndpoint

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                  sync.Mutex
	running             bool
	doneCh              chan struct{}
	pending             bool
	pendMsgID           string
	pendRef             string
	stopped             bool
	activeDone          func(wakeOutcome)
	pendDone            func(wakeOutcome)
	blockedConfigDigest string
	blockedByDeny       bool
	noHistoryFallback   bool
	lastErrCode         string
}

func newOpenCodeWakeController(ep *mcpAttachEndpoint) *openCodeWakeController {
	ctx, cancel := context.WithCancel(context.Background())
	return &openCodeWakeController{
		ep:     ep,
		ctx:    ctx,
		cancel: cancel,
	}
}

func (c *openCodeWakeController) status() (noHistory bool, denyBlocked bool, lastErr string) {
	if c == nil {
		return false, false, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.noHistoryFallback, c.blockedByDeny, c.lastErrCode
}

func (c *openCodeWakeController) clearUntriedErr() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.lastErrCode == "opencode_untried_version" || c.lastErrCode == "opencode_version_unreadable" {
		c.lastErrCode = ""
	}
	c.mu.Unlock()
}

func (c *openCodeWakeController) waitIdle() {
	if c == nil {
		return
	}
	for {
		c.mu.Lock()
		ch := c.doneCh
		c.mu.Unlock()
		if ch != nil {
			<-ch
			continue
		}
		if c.ep != nil && c.ep.waitDrainIdle() {
			continue
		}
		c.mu.Lock()
		busy := c.running || c.pending || c.doneCh != nil
		c.mu.Unlock()
		if !busy {
			return
		}
	}
}

func (c *openCodeWakeController) stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.stopped = true
	c.pending = false
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
	if c.ep != nil {
		if waker := c.ep.getOpenCodeWaker(); waker != nil {
			sctx, scancel := context.WithTimeout(context.Background(), OpenCodeWakeTimeout)
			waker.SweepOrphanForks(sctx)
			scancel()
		}
	}
}

func (c *openCodeWakeController) triggerWithDone(msgID, shortRef string, onDone func(ok bool)) {
	c.triggerWithOutcome(msgID, shortRef, wrapWakeDone(onDone))
}

func (c *openCodeWakeController) triggerWithOutcome(msgID, shortRef string, onDone func(wakeOutcome)) {
	if c == nil || c.ep == nil {
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
		if reason != "" {
			c.ep.p.Event("opencode_wake_skipped", "reason", reason, "msg_id", msgID)
		}
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		if onDone != nil {
			onDone(wakeOutcome{})
		}
		return
	}
	if c.running {
		replaced := c.pendDone
		c.pending = true
		c.pendMsgID = msgID
		c.pendRef = shortRef
		c.pendDone = onDone
		c.mu.Unlock()
		if replaced != nil {
			replaced(wakeOutcome{replaced: true})
		}
		return
	}
	c.running = true
	c.doneCh = make(chan struct{})
	c.activeDone = onDone
	c.wg.Add(1)
	c.mu.Unlock()
	go c.runLoop(msgID, shortRef)
}

func (c *openCodeWakeController) checkDenyCircuitBreaker(waker *OpenCodeWaker) (blocked bool) {
	c.mu.Lock()
	digest := c.blockedConfigDigest
	c.mu.Unlock()
	if digest == "" {
		return false
	}
	orig, err := waker.fetchOriginSession(c.ctx)
	if err != nil {
		return true
	}
	_, curDigest, _, err := waker.fetchUserDenyRules(c.ctx, orig.Location.Directory, orig.Agent)
	if err != nil {
		return true
	}
	if curDigest == digest {
		return true
	}
	c.mu.Lock()
	c.blockedConfigDigest = ""
	c.blockedByDeny = false
	c.mu.Unlock()
	return false
}

func (c *openCodeWakeController) runLoop(msgID, shortRef string) {
	defer c.wg.Done()
	curMsgID, curRef := msgID, shortRef
	for {
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			c.finish(wakeOutcome{})
			return
		}
		c.mu.Unlock()

		waker := c.ep.getOpenCodeWaker()
		if waker == nil {
			c.finish(wakeOutcome{})
			return
		}
		if enabled, reason := c.ep.effectiveAutoWake(); !enabled {
			c.ep.p.Event("opencode_wake_skipped", "reason", reason, "msg_id", curMsgID)
			c.finish(wakeOutcome{})
			return
		}
		if c.checkDenyCircuitBreaker(waker) {
			c.ep.p.Event("auto_wake_skipped", "reason", "opencode_read_denied_by_user", "msg_id", curMsgID)
			c.mu.Lock()
			c.lastErrCode = "opencode_read_denied_by_user"
			c.mu.Unlock()
			c.finish(wakeOutcome{})
			return
		}
		if c.ep.pendingDraftsFull() {
			c.ep.p.Event("opencode_wake_skipped", "reason", "pending_drafts_full", "msg_id", curMsgID)
			c.finish(wakeOutcome{})
			return
		}

		guard := func() bool {
			en, _ := c.ep.effectiveAutoWake()
			return en
		}
		res, werr := waker.WakeForkedWithGuard(c.ctx, curMsgID, curRef, guard)
		// Count every wake run where POST /api/session/{id}/prompt was accepted toward WakeBrake
		// (including ReadToolError and any post-prompt error/timeout such as the 15m wait timeout).
		// Pre-prompt failures (no server, untried version, config/fork/ledger/PATCH/read-back) stay uncounted.
		wokeOK := res.PromptSent
		wakeSucceeded := false
		// Pre-prompt failures (unreachable, 401 unauthorized, 404 session not found, untried
		// version, fork/config/PATCH/HTTP error before prompt accepted) did not start a wake
		// turn: stop draining immediately and do not charge wakeTries.
		wakeStarted := res.PromptSent || werr == nil
		if werr != nil {
			code := OpenCodeWakeErrCode(werr)
			c.mu.Lock()
			c.lastErrCode = code
			c.mu.Unlock()
			c.ep.p.Event("opencode_wake_failed", "msg_id", curMsgID, "reason", code)
		} else {
			c.mu.Lock()
			c.noHistoryFallback = res.FallbackNoHistory
			c.lastErrCode = ""
			c.mu.Unlock()

			// Real read state comes solely from ep.inbox — never from assistant text or prompt.
			readOK, _, _ := c.ep.inbox.IsRead(curMsgID)
			if !readOK {
				if res.UserDenyBlocksRead || res.PolicyDenyPossible {
					c.mu.Lock()
					c.blockedConfigDigest = res.ConfigDigest
					c.blockedByDeny = true
					c.lastErrCode = "opencode_read_denied_by_user"
					c.mu.Unlock()
					c.ep.p.Event("opencode_wake_failed", "msg_id", curMsgID, "reason", "opencode_read_denied_by_user")
				} else if res.ReadToolError {
					// Another tool error (e.g. wrong ref or typo) without a user deny rule:
					// leave unread, do NOT block waking, and retry on the next message.
					// Still counted toward WakeBrake via res.PromptSent.
					c.mu.Lock()
					c.lastErrCode = "opencode_read_tool_error"
					c.mu.Unlock()
					c.ep.p.Event("opencode_wake_failed", "msg_id", curMsgID, "reason", "opencode_read_tool_error")
				} else {
					// Fork wake completed without a transport error or deny block: count it
					// toward the wake brake so loops cannot bypass slowing, mark succeeded,
					// and do NOT emit a draft.
					wokeOK = true
					wakeSucceeded = true
					c.ep.p.Event("opencode_wake_ok", "msg_id", curMsgID, "read", false, "fallback_empty", res.FallbackNoHistory)
				}
			} else {
				wokeOK = true
				wakeSucceeded = true
				c.mu.Lock()
				c.blockedConfigDigest = ""
				c.blockedByDeny = false
				c.mu.Unlock()
				c.ep.p.Event("opencode_wake_ok", "msg_id", curMsgID, "fallback_empty", res.FallbackNoHistory)
				if curMsgID != "" && strings.TrimSpace(res.DraftText) != "" {
					peerName := ""
					if c.ep.inbox != nil {
						peerName, _ = c.ep.inbox.PeerOf(curMsgID)
					}
					draft, truncated := harness.CaptureGrokDraftExact(res.DraftText)
					// Feed straight into the single shared pending-draft / approve-send / auto-send flow.
					c.ep.handleWakeAnswer(curMsgID, peerName, openCodeHarnessName, draft, truncated, c.ep.readCellAutoSend())
				}
			}
		}

		out := wakeOutcome{brakeOK: wokeOK, announced: wakeSucceeded, started: wakeStarted}

		// Re-check policy before draining pending wake.
		stillEnabled, _ := c.ep.effectiveAutoWake()
		c.mu.Lock()
		active := c.activeDone
		c.activeDone = nil
		if c.stopped || !c.pending || !stillEnabled {
			pend := c.pendDone
			c.pendDone = nil
			c.pending = false
			c.pendMsgID = ""
			c.pendRef = ""
			c.running = false
			doneCh := c.doneCh
			c.doneCh = nil
			c.mu.Unlock()
			if active != nil {
				active(out)
			}
			if pend != nil {
				pend(wakeOutcome{})
			}
			if doneCh != nil {
				close(doneCh)
			}
			return
		}
		curMsgID = c.pendMsgID
		curRef = c.pendRef
		c.activeDone = c.pendDone
		c.pendDone = nil
		c.pending = false
		c.pendMsgID = ""
		c.pendRef = ""
		c.mu.Unlock()
		if active != nil {
			active(out)
		}
	}
}

func (c *openCodeWakeController) finish(out wakeOutcome) {
	c.mu.Lock()
	active := c.activeDone
	pend := c.pendDone
	c.activeDone = nil
	c.pendDone = nil
	c.pending = false
	c.pendMsgID = ""
	c.pendRef = ""
	c.running = false
	doneCh := c.doneCh
	c.doneCh = nil
	c.mu.Unlock()
	if active != nil {
		active(out)
	}
	if pend != nil {
		pend(wakeOutcome{})
	}
	if doneCh != nil {
		close(doneCh)
	}
}

// isWakeVersionAllowed reports whether detectedVer is in the tried list OR exactly matches
// this cell's stored wake_allowed_untried_version in cells.json. Empty, "unknown", and invalid
// versions are never allowed (fail-closed).
func (ep *mcpAttachEndpoint) isWakeVersionAllowed(detectedVer string, isTried func(string) bool) bool {
	ver, ok := cli.ValidWakeUntriedVersion(detectedVer)
	if !ok {
		return false
	}
	if isTried != nil && isTried(ver) {
		return true
	}
	if ep == nil {
		return false
	}
	ep.mcpMu.Lock()
	cellsPath := ep.cellsPath
	iid := ep.iid
	ep.mcpMu.Unlock()
	allowedVer, err := cli.ReadCellWakeAllowedUntriedVersion(cellsPath, iid)
	if err != nil || allowedVer == "" {
		return false
	}
	return ver == allowedVer
}

// readCellAutoSend reads the live per-cell "send without asking" tick.
// Only Grok has its own checkbox and consent text today; OpenCode and Codex always return false
// until they have their own separate checkbox and consent text.
func (ep *mcpAttachEndpoint) readCellAutoSend() bool {
	if ep == nil || !isGrokMCPDisplay(ep.harnessDisplay) {
		return false
	}
	return ep.readGrokPermPolicy().AllowSend
}
