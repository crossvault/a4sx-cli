package status

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Verbatim approved copy for waking chats of other programs
// (measured on Windows).
// Note: "This counts for all your Grok chats on this computer." is intentionally OMITTED for Grok
// because permissions are passed per-run via `--allow` and stored per-cell (config.toml untouched).
const (
	GrokPermWakeSentenceFmt = "New messages from other cells can start work in this chat by themselves. That uses your %s plan or credit. You can turn this off at any time in the cell's settings."
	GrokPermWakeSentence    = "New messages from other cells can start work in this chat by themselves. That uses your Grok plan or credit. You can turn this off at any time in the cell's settings."
	GrokPermAllowReadFmt    = "Let %s read mesh messages without asking you."
	GrokPermAllowRead       = "Let Grok read mesh messages without asking you."
	GrokPermAllowSendFmt    = "Let %s answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them and what's in this chat, even while nobody is here."
	GrokPermAllowSend       = "Let Grok answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them and what's in this chat, even while nobody is here."
	GrokPermWritersFmt      = "Can write to this chat now: %s."
	GrokPermFooter          = "Nothing else changes."
	GrokPermWakeOffWarnFmt  = "%s can run commands or open web pages without asking you. A message from another cell can start that, even while nobody is here."
	GrokPermWakeOffWarn     = "Grok can read files of this account without asking you, and its answer can contain what they say. A message from another cell can start that, even while nobody is here."

	GrokReadDeclinedLabel        = "Reads when asked"
	GrokReadBlockedLabelFmt      = "%s isn't allowed to read mesh messages by its own settings."
	GrokReadBlockedLabel         = "Grok isn't allowed to read mesh messages by its own settings."
	GrokPendingSendTitle         = "An answer is waiting for your yes."
	GrokPendingSendHeaderFmt     = "«%s» wants to answer «%s»:"
	GrokPendingSendExactNote     = "Only exactly this text is sent."
	GrokPendingSendNoDraftFmt    = "«%s» wanted to answer «%s», but sending isn't allowed. Open the chat to answer."
	GrokPendingSendHiddenNote    = "This text contains hidden characters. They are shown here as [U+....]."
	GrokPendingSendCLINote       = "You can't approve it here. Copy it, or open the chat to answer."
	GrokPendingSendNoTokenNote   = "This app didn't start this cell's proxy, so it can't send for you."
	GrokPendingSendFailedNote    = "The answer wasn't sent. Try again."
	GrokPendingSendApproveLabel  = "Send"
	GrokPendingSendAlwaysLabel   = "Send without asking from now on"
	GrokPendingSendDiscardLabel  = "Discard"
	PendingSendDiscardConfirm    = "Discard this answer? It won't be sent. The message stays in the chat."
	PendingSendsFullText         = "32 answers are waiting here. Send, copy or discard some of them. Until then new messages wait and don't start this chat."
	GrokPendingSendRetryLabel    = "Try again"
	GrokPendingSendCopyLabel     = "Copy"
	GrokPendingSendOpenLabel     = "Open chat"
	GrokGroupGrewLineFmt         = "«%s» can now write to «%s» too. This chat answers without asking you."
	WakeUntriedVersionTextFmt    = "%s %s hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer."
	WakeUnreadableVersionTextFmt = "a4sx couldn't find out which version of %s this is, so new messages wait and don't start this chat."
	WakeUntriedStartAnywayLabel  = "Start it anyway"
)

// decodeUntriedVersionField decodes *_untried_version from /v1/status (exact string, "unknown",
// or legacy bool true) into (version, unreadable).
func decodeUntriedVersionField(raw json.RawMessage, explicitUnreadable bool) (ver string, unreadable bool) {
	unreadable = explicitUnreadable
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		if unreadable {
			return "unknown", true
		}
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = cleanDisplayField(s)
		if strings.EqualFold(s, "unknown") {
			return "unknown", true
		}
		if s == "" {
			if unreadable {
				return "unknown", true
			}
			return "", false
		}
		return s, unreadable
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil && b {
		// Legacy boolean true without exact version: treat as unreadable (never allow blind consent).
		return "unknown", true
	}
	if unreadable {
		return "unknown", true
	}
	return "", false
}

// WakePermProfileSpec defines safe per-(program, OS) defaults and verbatim choice text.
// SendDefaultTicked is ALWAYS false for every program and every OS (per-chat only, never copied).
type WakePermProfileSpec struct {
	Program              string `json:"program"`
	GOOS                 string `json:"goos"`
	HeldToFolder         bool   `json:"held_to_folder"`
	WakeDefaultOn        bool   `json:"wake_default_on"`
	ReadDefaultTicked    bool   `json:"read_default_ticked"`
	SendDefaultTicked    bool   `json:"send_default_ticked"`
	WakeSentence         string `json:"wake_sentence"`
	ReadCheckboxText     string `json:"read_checkbox_text"`
	SendCheckboxText     string `json:"send_checkbox_text"`
	WakeOffByDefaultText string `json:"wake_off_by_default_text,omitempty"`
}

// WakePermProfile returns the conservative default permission profile for (program, goos).
// Untested combinations default to HeldToFolder=false and WakeDefaultOn=false.
// Read is ticked at first; Send is NEVER ticked at first for ANY program or ANY OS.
func WakePermProfile(program, goos string) WakePermProfileSpec {
	name := strings.TrimSpace(program)
	if name == "" {
		name = "Grok"
	}
	spec := WakePermProfileSpec{
		Program:           name,
		GOOS:              strings.ToLower(strings.TrimSpace(goos)),
		HeldToFolder:      false,
		WakeDefaultOn:     false,
		ReadDefaultTicked: true,
		SendDefaultTicked: false, // NEVER ticked at first, for ANY program or ANY OS.
		WakeSentence:      fmt.Sprintf(GrokPermWakeSentenceFmt, name),
		ReadCheckboxText:  fmt.Sprintf(GrokPermAllowReadFmt, name),
		SendCheckboxText:  fmt.Sprintf(GrokPermAllowSendFmt, name),
	}
	// Only programs/OSes explicitly proven safe default wake on; all others stay off with warning.
	if !spec.WakeDefaultOn {
		if strings.EqualFold(name, "Grok") {
			spec.WakeOffByDefaultText = GrokPermWakeOffWarn
		} else {
			spec.WakeOffByDefaultText = fmt.Sprintf(GrokPermWakeOffWarnFmt, name)
		}
	}
	return spec
}

// isHiddenOrBidiRune reports whether r is invisible, zero-width, bidi/direction-changing,
// a format character, or a control character (excluding normal newline '\n' and tab '\t').
func isHiddenOrBidiRune(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) {
		return true
	}
	switch r {
	case '\u00A0', '\u034F', '\u061C', '\u115F', '\u1160', '\u17B4', '\u17B5',
		'\u180E', '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
		'\u2028', '\u2029', '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2060', '\u2061', '\u2062', '\u2063', '\u2064',
		'\u2066', '\u2067', '\u2068', '\u2069',
		'\u3164', '\uFEFF', '\uFFA0':
		return true
	}
	return false
}

// FormatVisibleDraft renders exact draft text for human review with ALL invisible, zero-width,
// bidi/direction-changing, and control characters (except '\n' and '\t') escaped as [U+XXXX].
// The raw stored draft bytes used for SHA-256 verification and sending are never modified.
func FormatVisibleDraft(s string) (visible string, hasHidden bool) {
	if s == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isHiddenOrBidiRune(r) {
			hasHidden = true
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), hasHidden
}

// In-memory-only app UI token registry.
// NEVER written to disk, NEVER exposed to JS/logs/Snapshot, NEVER falls back to ep.token.
var (
	uiTokenMu           sync.RWMutex
	uiTokenStore        = map[string]string{}
	pendingUITokenMu    sync.Mutex
	pendingUITokenStore = map[string]pendingUITokenEntry{}
)

type pendingUITokenEntry struct {
	token     string
	createdAt time.Time
}

const (
	pendingUITokenTTL = time.Hour
	pendingUITokenMax = 64
)

func registerPendingUIToken(sessionID, token string) {
	sid := strings.TrimSpace(sessionID)
	tok := strings.TrimSpace(token)
	if sid == "" || !cli.ValidUITokenShape(tok) {
		return
	}
	now := time.Now()
	pendingUITokenMu.Lock()
	defer pendingUITokenMu.Unlock()
	for k, e := range pendingUITokenStore {
		if now.Sub(e.createdAt) > pendingUITokenTTL {
			delete(pendingUITokenStore, k)
		}
	}
	if _, exists := pendingUITokenStore[sid]; !exists && len(pendingUITokenStore) >= pendingUITokenMax {
		oldestK := ""
		var oldestT time.Time
		for k, e := range pendingUITokenStore {
			if oldestK == "" || e.createdAt.Before(oldestT) {
				oldestK = k
				oldestT = e.createdAt
			}
		}
		if oldestK != "" {
			delete(pendingUITokenStore, oldestK)
		}
	}
	pendingUITokenStore[sid] = pendingUITokenEntry{token: tok, createdAt: now}
}

func claimStatusHash(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])[:32]
}

// promotePendingUITokens inspects claim status files ONLY when an in-memory pending browser-approval
// token is waiting. Once the detached claim poller attaches a cell and records ui_approval_ready=true
// with its instance_id, the token is moved into uiTokenStore[instance_id] immediately.
func promotePendingUITokens(a4sxDir string) {
	if strings.TrimSpace(a4sxDir) == "" {
		return
	}
	now := time.Now()
	pendingUITokenMu.Lock()
	if len(pendingUITokenStore) == 0 {
		pendingUITokenMu.Unlock()
		return
	}
	type pendingSnap struct {
		sid   string
		token string
	}
	var snaps []pendingSnap
	for sid, e := range pendingUITokenStore {
		if now.Sub(e.createdAt) > pendingUITokenTTL {
			delete(pendingUITokenStore, sid)
			continue
		}
		snaps = append(snaps, pendingSnap{sid: sid, token: e.token})
	}
	pendingUITokenMu.Unlock()

	for _, sn := range snaps {
		path := filepath.Join(a4sxDir, "attach", "claims", claimStatusHash(sn.sid)+".json")
		var cs map[string]any
		if !readJSON(path, 64<<10, &cs) {
			continue
		}
		st, _ := cs["state"].(string)
		switch st {
		case "attached":
			ready, _ := cs["ui_approval_ready"].(bool)
			iid, _ := cs["instance_id"].(string)
			iid = strings.TrimSpace(iid)
			if ready && cli.MeshInsIDRE.MatchString(iid) {
				RegisterUIToken(iid, sn.token)
			}
			pendingUITokenMu.Lock()
			if cur, ok := pendingUITokenStore[sn.sid]; ok && cur.token == sn.token {
				delete(pendingUITokenStore, sn.sid)
			}
			pendingUITokenMu.Unlock()
		case "denied", "expired", "failed", "standalone":
			pendingUITokenMu.Lock()
			if cur, ok := pendingUITokenStore[sn.sid]; ok && cur.token == sn.token {
				delete(pendingUITokenStore, sn.sid)
			}
			pendingUITokenMu.Unlock()
		}
	}
}

// RegisterUIToken stores the app-only UI approval token for instanceID strictly in memory.
func RegisterUIToken(instanceID, token string) {
	iid := strings.TrimSpace(instanceID)
	tok := strings.TrimSpace(token)
	if iid == "" || tok == "" {
		return
	}
	uiTokenMu.Lock()
	uiTokenStore[iid] = tok
	uiTokenMu.Unlock()
}

// LookupUIToken returns the in-memory app-only UI approval token for instanceID, or "".
func LookupUIToken(instanceID string) string {
	iid := strings.TrimSpace(instanceID)
	if iid == "" {
		return ""
	}
	uiTokenMu.RLock()
	tok := uiTokenStore[iid]
	uiTokenMu.RUnlock()
	return tok
}

// ClearUIToken removes the in-memory UI approval token for instanceID.
func ClearUIToken(instanceID string) {
	iid := strings.TrimSpace(instanceID)
	if iid == "" {
		return
	}
	uiTokenMu.Lock()
	delete(uiTokenStore, iid)
	uiTokenMu.Unlock()
}

type uiTokenCtxKey struct{}

func withUIToken(ctx context.Context, tok string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !cli.ValidUITokenShape(tok) {
		return ctx
	}
	return context.WithValue(ctx, uiTokenCtxKey{}, tok)
}

func cmdUIToken(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tok, _ := ctx.Value(uiTokenCtxKey{}).(string)
	if !cli.ValidUITokenShape(tok) {
		return ""
	}
	return tok
}

// maybeRegisterUITokenFromAttach registers tok in memory ONLY when the CLI attach response
// confirms it passed the token to a newly spawned proxy (ui_approval_ready == true) and names
// a valid instance_id, OR parks tok in memory by session_id when a detached claim poller is
// waiting on browser approval (state == "approve_in_browser" && ui_approval_pending == true).
func maybeRegisterUITokenFromAttach(parsed map[string]any, tok string) {
	if parsed == nil || !cli.ValidUITokenShape(tok) {
		return
	}
	if applied, _ := parsed["ui_approval_ready"].(bool); applied {
		iid, _ := parsed["instance_id"].(string)
		iid = strings.TrimSpace(iid)
		if cli.MeshInsIDRE.MatchString(iid) {
			RegisterUIToken(iid, tok)
		}
		return
	}
	if state, _ := parsed["state"].(string); strings.TrimSpace(state) == ActionStatusApproveInBrowser {
		if pending, _ := parsed["ui_approval_pending"].(bool); pending {
			if sid, _ := parsed["session_id"].(string); strings.TrimSpace(sid) != "" {
				registerPendingUIToken(sid, tok)
			}
		}
	}
}

// SaveCellGrokPerm atomically persists per-cell Grok permission ticks in <state>/a4sx/cells.json
// via cli.CellsListSet (private 0600 / DACL, temp-file atomic replace, symlink refusal).
// When declined is true, leaves grok_allow_read and grok_allow_send unchanged and sets grok_perm_declined=true
// so the setup window is never shown automatically again (changeable later in cell settings).
func SaveCellGrokPerm(instanceID string, allowRead, allowSend, declined bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "grok-perm-save"}
	iid := strings.TrimSpace(instanceID)
	if !cli.MeshInsIDRE.MatchString(iid) {
		res.Status = ActionStatusError
		res.Summary = "Couldn't save Grok permissions"
		res.Error = "invalid_instance_id"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	found := false
	_, err := cli.CellsListSet(cli.Streams{Out: io.Discard, Err: io.Discard}, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID != iid {
				continue
			}
			found = true
			if declined {
				l.Cells[i].GrokPermDeclined = true
			} else {
				l.Cells[i].GrokAllowRead = allowRead
				l.Cells[i].GrokAllowSend = allowSend
				l.Cells[i].GrokPermDeclined = false
			}
		}
	})
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't save Grok permissions"
		res.Error = cli.Clean(err.Error(), 200)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !found {
		res.Status = ActionStatusError
		res.Summary = "Couldn't find this cell in settings"
		res.Error = "cell_not_found"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	if declined {
		res.Summary = GrokReadDeclinedLabel
	} else {
		res.Summary = "Saved Grok permissions"
	}
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func postLoopbackWakeAction(a4sxDir, action, path, cellName, instanceID string, payloadObj map[string]string, requireUIToken bool, okSummary, failSummary string, client *http.Client) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: action, Cell: strings.TrimSpace(cellName)}
	iid := strings.TrimSpace(instanceID)
	name := strings.TrimSpace(cellName)
	var target *attachCellState
	states := readAttachCellStates(a4sxDir)
	if iid != "" {
		for i := range states {
			if states[i].InstanceID == iid {
				target = &states[i]
				break
			}
		}
	} else if name != "" {
		matches := 0
		for i := range states {
			if states[i].Cell == name {
				target = &states[i]
				matches++
			}
		}
		if matches > 1 {
			res.Status = ActionStatusError
			res.Summary = "Couldn't tell which cell to update"
			res.Error = "ambiguous_cell"
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	if target == nil || target.PID <= 0 || !procAliveFn(target.PID, procStartString(target.ProcStart)) {
		res.Status = ActionStatusError
		res.Summary = "Cell isn't running"
		res.Error = "not_running"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if target.Port <= 0 || target.Port > 65535 {
		res.Status = ActionStatusError
		res.Summary = "Couldn't reach cell proxy"
		res.Error = "no_endpoint"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	var bearer string
	if requireUIToken {
		// approve-send strictly requires the separate in-memory app-only uiToken; NEVER fall back to target.Token.
		bearer = LookupUIToken(target.InstanceID)
		if bearer == "" {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = GrokPendingSendCLINote
			res.Error = "approval_unavailable"
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	} else {
		bearer = strings.TrimSpace(target.Token)
		if bearer == "" {
			res.Status = ActionStatusError
			res.Summary = "Couldn't reach cell proxy"
			res.Error = "no_token"
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	payload := []byte("{}")
	if len(payloadObj) > 0 {
		b, err := json.Marshal(payloadObj)
		if err != nil {
			res.Status = ActionStatusError
			res.Summary = failSummary
			res.Error = "encode_failed"
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		payload = b
	}
	if client == nil {
		client = defaultLoopbackClient
	}
	url := fmt.Sprintf("http://127.0.0.1:%d%s", target.Port, path)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = failSummary
		res.Error = "bad_request"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	// Never send Origin (proxy refuses Origin with 403). Host is automatically 127.0.0.1:<port>.
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't reach cell proxy"
		res.Error = "unreachable"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = failSummary
		res.Error = "read_failed"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Status = ActionStatusError
		res.Summary = failSummary
		res.Error = fmt.Sprintf("http %d", resp.StatusCode)
		var em map[string]any
		if json.Unmarshal(plainJSON(body), &em) == nil {
			if s, ok := em["error"].(string); ok && s != "" {
				res.Error = cleanDisplayField(s)
			}
		}
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	var parsed map[string]any
	if err := json.Unmarshal(plainJSON(body), &parsed); err != nil {
		res.Status = ActionStatusError
		res.Summary = failSummary
		res.Error = "invalid_json"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if okVal, exists := parsed["ok"].(bool); exists && !okVal {
		res.Status = ActionStatusError
		res.Summary = failSummary
		if s, ok := parsed["error"].(string); ok && s != "" {
			res.Error = cleanDisplayField(s)
		}
		res.Data = parsed
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = okSummary
	res.Data = parsed
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

// ApproveGrokSend sends an authenticated loopback POST /v1/wake/approve-send request
// using ONLY the separate in-memory uiToken and {"draft_id", "sha256"} (NO text field!).
// The proxy sends ONLY its own exact stored draft bytes.
func ApproveGrokSend(a4sxDir, cellName, instanceID, draftID, sha256 string) ActionResult {
	return ApproveGrokSendWithClient(a4sxDir, cellName, instanceID, draftID, sha256, defaultLoopbackClient)
}

// ApproveGrokSendWithClient is ApproveGrokSend with a caller-supplied HTTP client (for tests).
func ApproveGrokSendWithClient(a4sxDir, cellName, instanceID, draftID, sha256 string, client *http.Client) ActionResult {
	draftID = strings.TrimSpace(draftID)
	sha256 = strings.ToLower(strings.TrimSpace(sha256))
	if draftID == "" || len(draftID) > 128 || sha256 == "" || len(sha256) != 64 ||
		strings.ContainsFunc(draftID, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ActionResult{
			Action:  "grok-approve-send",
			Cell:    strings.TrimSpace(cellName),
			Status:  ActionStatusError,
			Summary: GrokPendingSendFailedNote,
			Error:   "invalid_draft_ref",
		}
	}
	payload := map[string]string{
		"draft_id": draftID,
		"sha256":   sha256,
	}
	return postLoopbackWakeAction(
		a4sxDir,
		"grok-approve-send",
		"/v1/wake/approve-send",
		cellName,
		instanceID,
		payload,
		true, // strictly requires app-only uiToken
		"Sent answer",
		GrokPendingSendFailedNote,
		client,
	)
}

// DiscardWakeDraft removes one waiting draft by draft_id via POST /v1/wake/discard-draft
// using the normal cell token (never sends; the message stays in the chat).
func DiscardWakeDraft(a4sxDir, cellName, instanceID, draftID string) ActionResult {
	return DiscardWakeDraftWithClient(a4sxDir, cellName, instanceID, draftID, defaultLoopbackClient)
}

// DiscardWakeDraftWithClient is DiscardWakeDraft with a caller-supplied HTTP client (for tests).
func DiscardWakeDraftWithClient(a4sxDir, cellName, instanceID, draftID string, client *http.Client) ActionResult {
	draftID = strings.TrimSpace(draftID)
	if draftID == "" || len(draftID) > 128 ||
		strings.ContainsFunc(draftID, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ActionResult{
			Action:  "wake-discard-draft",
			Cell:    strings.TrimSpace(cellName),
			Status:  ActionStatusError,
			Summary: "Couldn't discard answer",
			Error:   "invalid_draft_ref",
		}
	}
	return postLoopbackWakeAction(
		a4sxDir,
		"wake-discard-draft",
		"/v1/wake/discard-draft",
		cellName,
		instanceID,
		map[string]string{"draft_id": draftID},
		false, // uses normal cell token
		"Discarded answer",
		"Couldn't discard answer",
		client,
	)
}

// ResetGrokReadBlock clears a user-settings read block on a Grok cell proxy via
// authenticated loopback POST /v1/wake/reset-read-block (normal cell token, no Origin header).
func ResetGrokReadBlock(a4sxDir, cellName, instanceID string) ActionResult {
	return ResetGrokReadBlockWithClient(a4sxDir, cellName, instanceID, defaultLoopbackClient)
}

// ResetGrokReadBlockWithClient is ResetGrokReadBlock with a caller-supplied HTTP client (for tests).
func ResetGrokReadBlockWithClient(a4sxDir, cellName, instanceID string, client *http.Client) ActionResult {
	return postLoopbackWakeAction(
		a4sxDir,
		"grok-reset-read-block",
		"/v1/wake/reset-read-block",
		cellName,
		instanceID,
		nil,
		false, // uses normal cell token
		"Checking Grok settings again",
		"Couldn't reset Grok read check",
		client,
	)
}

// AllowUntriedWakeVersion persists exact untried-version consent for instanceID in cells.json
// (`wake_allowed_untried_version`) and nudges the running proxy via POST /v1/wake/retry-untried.
// Rejects "", "unknown", wildcards, and non-semver strings (fail-closed).
func AllowUntriedWakeVersion(a4sxDir, cellName, instanceID, version string) ActionResult {
	return AllowUntriedWakeVersionWithClient(a4sxDir, cellName, instanceID, version, defaultLoopbackClient)
}

// AllowUntriedWakeVersionWithClient is AllowUntriedWakeVersion with a caller-supplied HTTP client (for tests).
func AllowUntriedWakeVersionWithClient(a4sxDir, cellName, instanceID, version string, client *http.Client) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "wake-allow-untried-version", Cell: strings.TrimSpace(cellName)}
	iid := strings.TrimSpace(instanceID)
	if !cli.MeshInsIDRE.MatchString(iid) {
		res.Status = ActionStatusError
		res.Summary = "Couldn't save version permission"
		res.Error = "invalid_instance_id"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	normVer, ok := cli.ValidWakeUntriedVersion(version)
	if !ok {
		res.Status = ActionStatusError
		res.Summary = "Couldn't save version permission"
		res.Error = "invalid_version"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	found := false
	_, err := cli.CellsListSet(cli.Streams{Out: io.Discard, Err: io.Discard}, func(l *cli.CellList) {
		for i := range l.Cells {
			if l.Cells[i].InstanceID != iid {
				continue
			}
			found = true
			l.Cells[i].WakeAllowedUntriedVersion = normVer
		}
	})
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't save version permission"
		res.Error = cli.Clean(err.Error(), 200)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !found {
		res.Status = ActionStatusError
		res.Summary = "Couldn't find this cell in settings"
		res.Error = "cell_not_found"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	retryRes := postLoopbackWakeAction(
		a4sxDir,
		"wake-allow-untried-version",
		"/v1/wake/retry-untried",
		cellName,
		iid,
		nil,
		false, // uses normal cell token
		"Allowed version "+normVer,
		"Saved version "+normVer,
		client,
	)
	res.OK = true
	res.Status = ActionStatusOK
	if retryRes.OK {
		res.Summary = retryRes.Summary
	} else {
		res.Summary = "Saved version " + normVer
	}
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}
