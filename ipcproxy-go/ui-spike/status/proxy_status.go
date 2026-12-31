package status

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// RateLimitWindow represents one non-secret rate-limit / quota window (e.g. "5h limit" or "Weekly limit").
type RateLimitWindow struct {
	Label        string  `json:"label"`
	RemainingPct float64 `json:"remaining_pct"`
	UsedPct      float64 `json:"used_pct"`
	ResetsAt     string  `json:"resets_at,omitempty"`
	Source       string  `json:"source,omitempty"`
}

// ProxyCounters holds the W4 monotonic traffic counters returned by GET /v1/status.
type ProxyCounters struct {
	MsgsIn    int64 `json:"msgs_in"`
	MsgsOut   int64 `json:"msgs_out"`
	FramesIn  int64 `json:"frames_in"`
	FramesOut int64 `json:"frames_out"`
	Dropped   int64 `json:"dropped"`
}

// ProxyRates holds the W4 60-second sliding-window per-minute rates returned by GET /v1/status.
type ProxyRates struct {
	FramesInPerMin  int64 `json:"frames_in_per_min"`
	FramesOutPerMin int64 `json:"frames_out_per_min"`
	MsgsInPerMin    int64 `json:"msgs_in_per_min"`
	MsgsOutPerMin   int64 `json:"msgs_out_per_min"`
}

// ProxyLink is one peer link entry from GET /v1/status (W4 `link_list` or array `links`).
type ProxyLink struct {
	Name      string `json:"name"`
	Peer      string `json:"peer"`
	State     string `json:"state"`
	Transport string `json:"transport"`
	Via       string `json:"via"`
	LastSeen  string `json:"last_seen,omitempty"`
	MsgsIn    *int64 `json:"msgs_in,omitempty"`
	MsgsOut   *int64 `json:"msgs_out,omitempty"`
	FramesIn  *int64 `json:"frames_in,omitempty"`
	FramesOut *int64 `json:"frames_out,omitempty"`
}

// HasTrafficCounters reports whether this link entry includes W6 per-link traffic counters.
func (l ProxyLink) HasTrafficCounters() bool {
	return l.MsgsIn != nil || l.MsgsOut != nil || l.FramesIn != nil || l.FramesOut != nil
}

// WakeBrakePeerStatus is the status snapshot for one slowed sender pair from GET /v1/status.
type WakeBrakePeerStatus struct {
	Peer          string `json:"peer"`
	Reason        string `json:"reason"`
	NextWakeAt    string `json:"next_wake_at"`
	WakesInWindow int    `json:"wakes_in_window"`
	Pending       bool   `json:"pending"`
}

// WakeBrakeStatus mirrors the wake_brake object returned by GET /v1/status (secret-free).
type WakeBrakeStatus struct {
	Enabled         bool                  `json:"enabled"`
	State           string                `json:"state"`
	Limit           int                   `json:"limit"`
	WindowMin       int                   `json:"window_min"`
	SlowIntervalMin int                   `json:"slow_interval_min"`
	DeliverNowLabel string                `json:"deliver_now_label"`
	SwitchLabel     string                `json:"switch_label"`
	SlowedPeers     []WakeBrakePeerStatus `json:"slowed_peers,omitempty"`
	Peer            string                `json:"peer,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	NextWakeAt      string                `json:"next_wake_at,omitempty"`
	WakesInWindow   int                   `json:"wakes_in_window,omitempty"`
}

// AutoSentSummary describes the most recent proxy-sent answer for visibility afterwards.
type AutoSentSummary struct {
	MsgID       string `json:"msg_id,omitempty"`
	WakingMsgID string `json:"waking_msg_id,omitempty"`
	Peer        string `json:"peer,omitempty"`
	Text        string `json:"text,omitempty"`
	TextVisible string `json:"text_visible,omitempty"`
	HasHidden   bool   `json:"has_hidden,omitempty"`
	SentAt      string `json:"sent_at,omitempty"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
}

// PendingSendSummary describes one immutable waiting draft awaiting the person's click.
type PendingSendSummary struct {
	DraftID      string `json:"draft_id"`
	SHA256       string `json:"sha256"`
	WakingMsgID  string `json:"waking_msg_id"`
	OutMsgID     string `json:"out_msg_id,omitempty"`
	Peer         string `json:"peer"`
	PeerID       string `json:"peer_id,omitempty"`
	Program      string `json:"program,omitempty"`
	Harness      string `json:"harness,omitempty"`
	Draft        string `json:"draft,omitempty"`
	DraftVisible string `json:"draft_visible,omitempty"`
	HasHidden    bool   `json:"has_hidden,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
	State        string `json:"state"`
	Error        string `json:"error,omitempty"`
}

// ProxyStatus is the decoded, secret-free live state of one local cell proxy from GET /v1/status
// (enriched with non-secret metadata from <state>/a4sx/attach/cells/<iid>.json).
type ProxyStatus struct {
	Cell                      string               `json:"cell"`
	InstanceID                string               `json:"instance_id,omitempty"`
	MeshID                    string               `json:"mesh_id,omitempty"`
	MeshName                  string               `json:"mesh_name,omitempty"`
	PID                       int                  `json:"pid,omitempty"`
	Port                      int                  `json:"port,omitempty"`
	StartedAt                 string               `json:"started_at,omitempty"`
	Reachable                 bool                 `json:"reachable"`
	Mesh                      string               `json:"mesh,omitempty"`
	MeshWhy                   string               `json:"mesh_why,omitempty"`
	NoOutRules                bool                 `json:"no_out_rules,omitempty"`
	Watchers                  int                  `json:"watchers"`
	Bound                     bool                 `json:"bound"`
	Watching                  bool                 `json:"watching"`
	Inbox                     bool                 `json:"inbox"`
	InboxCount                int                  `json:"inbox_count,omitempty"`
	UnreadCount               int                  `json:"unread_count,omitempty"`
	WaitingReplyCount         int                  `json:"waiting_reply_count,omitempty"`
	WaitingReplyPeer          string               `json:"waiting_reply_peer,omitempty"`
	Impl                      string               `json:"impl,omitempty"`
	Version                   string               `json:"version,omitempty"`
	ClientVersion             string               `json:"client_version,omitempty"`
	AgyAttach                 bool                 `json:"agy_attach,omitempty"`
	MCPAttach                 bool                 `json:"mcp_attach,omitempty"`
	DeliveryMode              string               `json:"delivery_mode,omitempty"`
	AutoWake                  bool                 `json:"auto_wake,omitempty"`
	HasAutoWake               bool                 `json:"has_auto_wake,omitempty"`
	AutoWakeReason            string               `json:"auto_wake_reason,omitempty"`
	CursorAutoWake            bool                 `json:"cursor_auto_wake,omitempty"`
	GrokAutoWake              bool                 `json:"grok_auto_wake,omitempty"`
	GrokAllowRead             bool                 `json:"grok_allow_read,omitempty"`
	GrokAllowSend             bool                 `json:"grok_allow_send,omitempty"`
	GrokPermDeclined          bool                 `json:"grok_perm_declined,omitempty"`
	GrokReadBlocked           bool                 `json:"grok_read_blocked,omitempty"`
	GrokReadStatus            string               `json:"grok_read_status,omitempty"`
	GrokUntriedVersion        string               `json:"grok_untried_version,omitempty"`
	GrokVersionUnreadable     bool                 `json:"grok_version_unreadable,omitempty"`
	CodexUntriedVersion       string               `json:"codex_untried_version,omitempty"`
	CodexVersionUnreadable    bool                 `json:"codex_version_unreadable,omitempty"`
	OpenCodeUntriedVersion    string               `json:"opencode_untried_version,omitempty"`
	OpenCodeVersionUnreadable bool                 `json:"opencode_version_unreadable,omitempty"`
	OpenCodeUntriedWarning    string               `json:"opencode_untried_warning,omitempty"`
	OpenCodeLedgerFailed      bool                 `json:"opencode_ledger_failed,omitempty"`
	OpenCodeLedgerFailedText  string               `json:"opencode_ledger_failed_text,omitempty"`
	GrokUIApprovalAvailable   bool                 `json:"grok_ui_approval_available,omitempty"`
	UIApprovalAvailable       bool                 `json:"ui_approval_available,omitempty"`
	GrokWriters               []string             `json:"grok_writers,omitempty"`
	GrokNewWriters            []string             `json:"grok_new_writers,omitempty"`
	ReadWithoutAnswerMsgIDs   []string             `json:"read_without_answer_msg_ids,omitempty"`
	PendingSendsCount         int                  `json:"pending_sends_count,omitempty"`
	PendingSendsFull          bool                 `json:"pending_sends_full,omitempty"`
	PendingSendsFullText      string               `json:"pending_sends_full_text,omitempty"`
	PendingSends              []PendingSendSummary `json:"pending_sends,omitempty"`
	PendingSendApproval       bool                 `json:"pending_send_approval,omitempty"`
	PendingSendDraftID        string               `json:"pending_send_draft_id,omitempty"`
	PendingSendSHA256         string               `json:"pending_send_sha256,omitempty"`
	PendingSendMsgID          string               `json:"pending_send_msg_id,omitempty"`
	PendingSendOutMsgID       string               `json:"pending_send_out_msg_id,omitempty"`
	PendingSendPeer           string               `json:"pending_send_peer,omitempty"`
	PendingSendPeerID         string               `json:"pending_send_peer_id,omitempty"`
	PendingSendProgram        string               `json:"pending_send_program,omitempty"`
	PendingSendDraft          string               `json:"pending_send_draft,omitempty"`
	PendingSendDraftVisible   string               `json:"pending_send_draft_visible,omitempty"`
	PendingSendHasHidden      bool                 `json:"pending_send_has_hidden,omitempty"`
	PendingSendDraftTrunc     bool                 `json:"pending_send_draft_truncated,omitempty"`
	PendingSendState          string               `json:"pending_send_state,omitempty"`
	PendingSendError          string               `json:"pending_send_error,omitempty"`
	LastAutoSent              *AutoSentSummary     `json:"last_auto_sent,omitempty"`
	WakeBrake                 *WakeBrakeStatus     `json:"wake_brake,omitempty"`
	PushReady                 bool                 `json:"push_ready,omitempty"`
	PushEnvMissing            bool                 `json:"push_env_missing,omitempty"`
	PushNotice                string               `json:"push_notice,omitempty"`
	ConversationID            string               `json:"conversation_id,omitempty"`
	Harness                   string               `json:"harness,omitempty"`
	WakeMode                  string               `json:"wake_mode,omitempty"`
	LinkCount                 int                  `json:"links"`
	Links                     []ProxyLink          `json:"link_list,omitempty"`
	HasLinks                  bool                 `json:"has_links"`
	Counters                  *ProxyCounters       `json:"counters,omitempty"`
	Rates                     *ProxyRates          `json:"rates,omitempty"`
	RateLimits                []RateLimitWindow    `json:"rate_limits,omitempty"`
	Error                     string               `json:"error,omitempty"`
}

// HasW4Metrics reports whether this status response carries W4 counters or rates.
func (ps ProxyStatus) HasW4Metrics() bool {
	return ps.Reachable && (ps.Counters != nil || ps.Rates != nil)
}

// HasW4Links reports whether this status response carries a W4 structured link list.
func (ps ProxyStatus) HasW4Links() bool {
	return ps.Reachable && ps.HasLinks
}

// RelayLinkCount counts live links currently routed via the a4sx relay.
func (ps ProxyStatus) RelayLinkCount() int {
	n := 0
	for _, l := range ps.Links {
		if l.State == "up" && (l.Transport == "relay" || l.Via == "relay") {
			n++
		}
	}
	return n
}

// IsAgyHarness reports whether a harness/entrypoint string represents Antigravity (agy-attach).
func IsAgyHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "agy-attach" || n == "agy" || n == "antigravity" ||
		strings.Contains(n, "agy") || strings.Contains(n, "antigravity")
}

// IsCursorHarness reports whether a harness/entrypoint string represents Cursor.
func IsCursorHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "cursor" || strings.Contains(n, "cursor")
}

// IsOpenCodeHarness reports whether a harness/entrypoint string represents OpenCode.
func IsOpenCodeHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "opencode" || n == "open-code" || strings.Contains(n, "opencode") || strings.Contains(n, "open-code")
}

// IsChatGPTHarness reports whether a harness/entrypoint string represents ChatGPT.
func IsChatGPTHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "chatgpt" || n == "chatgpt-desktop" || strings.Contains(n, "chatgpt")
}

// IsCodexHarness reports whether a harness/entrypoint string represents Codex.
func IsCodexHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "codex" || strings.Contains(n, "codex")
}

// IsGrokHarness reports whether a harness/entrypoint string represents Grok Build.
func IsGrokHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "grok" || n == "grok-build" || strings.HasPrefix(n, "grok-") || strings.HasPrefix(n, "grok_")
}

// IsClaudeHarness reports whether a harness/entrypoint string represents Claude Code.
func IsClaudeHarness(s string) bool {
	n := strings.ToLower(strings.TrimSpace(s))
	return n == "claude" || n == "claude-code" || n == "claude-attach" || n == "claude-vscode" || n == "cli" || strings.HasPrefix(n, "claude")
}

func isGenericHarnessPlaceholder(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "generic", "cli", "mcp-attach", "mcp_attach":
		return true
	default:
		return false
	}
}

func normalizeExplicitHarness(s string) string {
	n := strings.ToLower(strings.TrimSpace(s))
	if n == "" {
		return ""
	}
	if n == "claude-desktop" {
		return "claude-desktop"
	}
	if IsAgyHarness(n) {
		return "agy-attach"
	}
	if IsChatGPTHarness(n) {
		return "chatgpt"
	}
	if IsCursorHarness(n) {
		return "cursor"
	}
	if IsOpenCodeHarness(n) {
		return "opencode"
	}
	if IsCodexHarness(n) {
		return "codex"
	}
	if IsGrokHarness(n) {
		return "grok"
	}
	if n == "claude-vscode" {
		return "claude-vscode"
	}
	if n == "claude-attach" || n == "claude-code" || n == "claude" {
		return "claude-code"
	}
	return ""
}

// splitCmdlineTokens splits a process command line into argv-like tokens, respecting
// simple single- and double-quoted segments without treating Windows backslashes as escapes.
func splitCmdlineTokens(cmdline string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	hasTok := false
	for i := 0; i < len(cmdline); i++ {
		c := cmdline[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
			hasTok = true
		case ' ', '\t', '\r', '\n':
			if hasTok {
				out = append(out, cur.String())
				cur.Reset()
				hasTok = false
			}
		default:
			cur.WriteByte(c)
			hasTok = true
		}
	}
	if hasTok {
		out = append(out, cur.String())
	}
	return out
}

func cmdlineFlagValue(tokens []string, flag string) string {
	prefix := flag + "="
	for i := 0; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if strings.EqualFold(tok, flag) {
			if i+1 < len(tokens) {
				return strings.TrimSpace(tokens[i+1])
			}
			return ""
		}
		if len(tok) > len(prefix) && strings.EqualFold(tok[:len(prefix)], prefix) {
			return strings.TrimSpace(tok[len(prefix):])
		}
	}
	return ""
}

// DetectHarnessFromCmdline infers Antigravity, ChatGPT, Cursor, OpenCode, Codex, Grok, or Claude Desktop
// from a process command line or executable path. Explicit `--harness` / `--harness-kind` flags take
// precedence over path substrings so paths containing another harness name never hijack detection.
func DetectHarnessFromCmdline(cmdline string) string {
	trimmed := strings.TrimSpace(cmdline)
	if trimmed == "" {
		return ""
	}
	tokens := splitCmdlineTokens(trimmed)
	if hv := cmdlineFlagValue(tokens, "--harness"); hv != "" {
		if nh := normalizeExplicitHarness(hv); nh != "" {
			return nh
		}
	}
	if hk := cmdlineFlagValue(tokens, "--harness-kind"); hk != "" {
		if strings.EqualFold(hk, "mcp-attach") || strings.EqualFold(hk, "mcp_attach") {
			// Generic mcp-attach proxy without `--harness`: do not let unrelated directory
			// path substrings (e.g. a workspace named antigravity) misclassify it.
			return ""
		}
		if nh := normalizeExplicitHarness(hk); nh != "" {
			return nh
		}
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "antigravity") || strings.Contains(low, "bridge.py") ||
		strings.Contains(low, "agy-attach") || strings.Contains(low, "agy_attach") {
		return "agy-attach"
	}
	if strings.Contains(low, "claude-desktop") {
		return "claude-desktop"
	}
	if strings.Contains(low, "chatgpt") {
		return "chatgpt"
	}
	if strings.Contains(low, "cursor") {
		return "cursor"
	}
	if strings.Contains(low, "opencode") || strings.Contains(low, "open-code") {
		return "opencode"
	}
	if strings.Contains(low, "codex") {
		return "codex"
	}
	for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '/' || r == '\\' || r == '=' || r == '"' || r == '\''
	}) {
		switch tok {
		case "grok", "grok.exe", "grok.cmd", "grok-build", "grok-build.exe", "grok-build.cmd", "grok-cli", "grok-desktop":
			return "grok"
		}
	}
	return ""
}

// DetectHarnessFromCellName infers harness from whole cell-name tokens (e.g. laptop-agy, laptop-cursor, cell-opencode, cell-chatgpt, cell-grok).
func DetectHarnessFromCellName(cellName string) string {
	low := strings.ToLower(strings.TrimSpace(cellName))
	if low == "" {
		return ""
	}
	tokens := strings.FieldsFunc(low, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/' || r == ' '
	})
	for _, tok := range tokens {
		switch tok {
		case "agy", "antigravity":
			return "agy-attach"
		case "chatgpt":
			return "chatgpt"
		case "cursor":
			return "cursor"
		case "opencode":
			return "opencode"
		case "codex":
			return "codex"
		case "grok":
			return "grok"
		}
	}
	return ""
}

// DetectHarness normalizes a cell or session harness label from explicit harness, entrypoint, and agy_attach flag.
func DetectHarness(harness, entrypoint string, agyAttach bool) string {
	return DetectHarnessFull(harness, entrypoint, agyAttach, "", "")
}

// DetectHarnessFull normalizes a harness label using explicit fields first, then process command line, then cell-name tokens.
func DetectHarnessFull(harness, entrypoint string, agyAttach bool, cmdline, cellName string) string {
	h := strings.TrimSpace(harness)
	ep := strings.TrimSpace(entrypoint)
	if agyAttach || IsAgyHarness(h) || IsAgyHarness(ep) {
		return "agy-attach"
	}
	if strings.EqualFold(h, "claude-desktop") || strings.EqualFold(ep, "claude-desktop") {
		return "claude-desktop"
	}
	if IsChatGPTHarness(h) || IsChatGPTHarness(ep) {
		return "chatgpt"
	}
	if IsCursorHarness(h) || IsCursorHarness(ep) {
		return "cursor"
	}
	if IsOpenCodeHarness(h) || IsOpenCodeHarness(ep) {
		return "opencode"
	}
	if IsCodexHarness(h) || IsCodexHarness(ep) {
		return "codex"
	}
	if IsGrokHarness(h) || IsGrokHarness(ep) {
		return "grok"
	}
	if strings.EqualFold(h, "claude-vscode") {
		return "claude-vscode"
	}
	if strings.EqualFold(h, "claude-attach") || strings.EqualFold(h, "claude-code") || strings.EqualFold(h, "claude") {
		return "claude-code"
	}
	if !isGenericHarnessPlaceholder(h) {
		return h
	}
	if ch := DetectHarnessFromCmdline(cmdline); ch != "" {
		return ch
	}
	if nh := DetectHarnessFromCellName(cellName); nh != "" {
		return nh
	}
	if h != "" {
		if strings.EqualFold(h, "cli") {
			return "claude-code"
		}
		return h
	}
	if strings.EqualFold(ep, "claude-attach") || strings.EqualFold(ep, "claude") || strings.EqualFold(ep, "claude-code") {
		return "claude-code"
	}
	return ep
}

type rawProxyStatus struct {
	Cell                      string               `json:"cell"`
	MeshID                    string               `json:"mesh_id"`
	MeshName                  string               `json:"mesh_name"`
	InstanceID                string               `json:"instance_id"`
	Links                     json.RawMessage      `json:"links"`
	LinkList                  []ProxyLink          `json:"link_list"`
	Watchers                  int                  `json:"watchers"`
	Bound                     bool                 `json:"bound"`
	Watching                  bool                 `json:"watching"`
	Inbox                     bool                 `json:"inbox"`
	InboxCount                int                  `json:"inbox_count"`
	UnreadCount               int                  `json:"unread_count"`
	WaitingReplyCount         int                  `json:"waiting_reply_count"`
	WaitingReplyPeer          string               `json:"waiting_reply_peer"`
	Day0WS                    bool                 `json:"day0_ws"`
	Mesh                      string               `json:"mesh"`
	MeshWhy                   string               `json:"mesh_why"`
	NoOutRules                bool                 `json:"no_out_rules"`
	Counters                  *ProxyCounters       `json:"counters"`
	Rates                     *ProxyRates          `json:"rates"`
	Impl                      string               `json:"impl"`
	Version                   string               `json:"version"`
	ClientVersion             string               `json:"client_version"`
	AgyAttach                 bool                 `json:"agy_attach"`
	MCPAttach                 bool                 `json:"mcp_attach"`
	DeliveryMode              string               `json:"delivery_mode"`
	AutoWake                  *bool                `json:"auto_wake"`
	AutoWakeReason            string               `json:"auto_wake_reason"`
	CursorAutoWake            bool                 `json:"cursor_auto_wake"`
	GrokAutoWake              bool                 `json:"grok_auto_wake"`
	GrokAllowRead             bool                 `json:"grok_allow_read"`
	GrokAllowSend             bool                 `json:"grok_allow_send"`
	GrokPermDeclined          bool                 `json:"grok_perm_declined"`
	GrokReadBlocked           bool                 `json:"grok_read_blocked"`
	GrokReadStatus            string               `json:"grok_read_status"`
	GrokUntriedVersion        json.RawMessage      `json:"grok_untried_version"`
	GrokVersionUnreadable     bool                 `json:"grok_version_unreadable"`
	CodexUntriedVersion       json.RawMessage      `json:"codex_untried_version"`
	CodexVersionUnreadable    bool                 `json:"codex_version_unreadable"`
	OpenCodeUntriedVersion    json.RawMessage      `json:"opencode_untried_version"`
	OpenCodeVersionUnreadable bool                 `json:"opencode_version_unreadable"`
	OpenCodeUntriedWarning    string               `json:"opencode_untried_warning"`
	OpenCodeLedgerFailed      bool                 `json:"opencode_ledger_failed"`
	OpenCodeLedgerFailedText  string               `json:"opencode_ledger_failed_text"`
	GrokUIApprovalAvailable   bool                 `json:"grok_ui_approval_available"`
	UIApprovalAvailable       bool                 `json:"ui_approval_available"`
	GrokWriters               []string             `json:"grok_writers"`
	GrokNewWriters            []string             `json:"grok_new_writers"`
	ReadWithoutAnswerMsgIDs   []string             `json:"read_without_answer_msg_ids"`
	PendingSendsCount         int                  `json:"pending_sends_count"`
	PendingSendsFull          bool                 `json:"pending_sends_full"`
	PendingSendsFullText      string               `json:"pending_sends_full_text"`
	PendingSends              []PendingSendSummary `json:"pending_sends"`
	PendingSendApproval       bool                 `json:"pending_send_approval"`
	PendingSendDraftID        string               `json:"pending_send_draft_id"`
	PendingSendSHA256         string               `json:"pending_send_sha256"`
	PendingSendMsgID          string               `json:"pending_send_msg_id"`
	PendingSendOutMsgID       string               `json:"pending_send_out_msg_id"`
	PendingSendPeer           string               `json:"pending_send_peer"`
	PendingSendPeerID         string               `json:"pending_send_peer_id"`
	PendingSendProgram        string               `json:"pending_send_program"`
	PendingSendDraft          string               `json:"pending_send_draft"`
	PendingSendDraftTrunc     bool                 `json:"pending_send_draft_truncated"`
	PendingSendState          string               `json:"pending_send_state"`
	PendingSendError          string               `json:"pending_send_error"`
	LastAutoSent              *AutoSentSummary     `json:"last_auto_sent"`
	WakeBrake                 *WakeBrakeStatus     `json:"wake_brake"`
	PushReady                 bool                 `json:"push_ready"`
	PushEnvMissing            *bool                `json:"push_env_missing"`
	ConversationID            string               `json:"conversation_id"`
	Harness                   string               `json:"harness"`
	HarnessDisplay            string               `json:"harness_display"`
	WakeMode                  string               `json:"wake_mode"`
	RateLimits                json.RawMessage      `json:"rate_limits"`
}

// DecodeProxyStatus decodes a GET /v1/status response body, handling both legacy payloads and W4 payloads
// (impl, version, inbox, counters, rates, link_list / array links, agy_attach, harness).
func DecodeProxyStatus(raw []byte) (ProxyStatus, error) {
	ps, _, err := decodeProxyStatus(raw, true)
	return ps, err
}

func decodeProxyStatus(raw []byte, withNotice bool) (ProxyStatus, bool, error) {
	var r rawProxyStatus
	if err := json.Unmarshal(plainJSON(raw), &r); err != nil {
		return ProxyStatus{}, false, err
	}
	pushEnvMissingSet := r.PushEnvMissing != nil
	// Preserve exact unmutated bytes of pending_send_draft, pending_sends[i].draft, and
	// last_auto_sent.text from raw JSON so plainJSON() never strips invisible/bidi/control
	// characters needed for SHA-256 verification and [U+XXXX] display.
	var rawExact struct {
		PendingSendDraft string `json:"pending_send_draft"`
		PendingSends     []struct {
			DraftID string `json:"draft_id"`
			Draft   string `json:"draft"`
		} `json:"pending_sends"`
		LastAutoSent *struct {
			Text string `json:"text"`
		} `json:"last_auto_sent"`
	}
	if json.Unmarshal(raw, &rawExact) == nil {
		r.PendingSendDraft = rawExact.PendingSendDraft
		if r.LastAutoSent != nil && rawExact.LastAutoSent != nil {
			r.LastAutoSent.Text = rawExact.LastAutoSent.Text
		}
		if len(r.PendingSends) > 0 && len(rawExact.PendingSends) > 0 {
			if len(r.PendingSends) == len(rawExact.PendingSends) {
				for i := range r.PendingSends {
					r.PendingSends[i].Draft = rawExact.PendingSends[i].Draft
				}
			} else {
				exactByID := make(map[string]string, len(rawExact.PendingSends))
				for _, ex := range rawExact.PendingSends {
					exactByID[ex.DraftID] = ex.Draft
				}
				for i := range r.PendingSends {
					if rawDraft, ok := exactByID[r.PendingSends[i].DraftID]; ok {
						r.PendingSends[i].Draft = rawDraft
					}
				}
			}
		}
	}
	for i := range r.PendingSends {
		psItem := &r.PendingSends[i]
		psItem.DraftID = cleanDisplayField(psItem.DraftID)
		psItem.SHA256 = cleanDisplayField(psItem.SHA256)
		psItem.WakingMsgID = cleanDisplayField(psItem.WakingMsgID)
		psItem.OutMsgID = cleanDisplayField(psItem.OutMsgID)
		psItem.Peer = cleanDisplayField(psItem.Peer)
		psItem.PeerID = cleanDisplayField(psItem.PeerID)
		psItem.Program = cleanDisplayField(psItem.Program)
		psItem.Harness = cleanDisplayField(psItem.Harness)
		psItem.State = cleanDisplayField(psItem.State)
		psItem.Error = cleanDisplayField(psItem.Error)
		vis, hid := FormatVisibleDraft(psItem.Draft)
		psItem.DraftVisible = vis
		psItem.HasHidden = hid
	}
	draftVis, draftHidden := FormatVisibleDraft(r.PendingSendDraft)
	grokUntriedVer, grokVerUnreadable := decodeUntriedVersionField(r.GrokUntriedVersion, r.GrokVersionUnreadable)
	codexUntriedVer, codexVerUnreadable := decodeUntriedVersionField(r.CodexUntriedVersion, r.CodexVersionUnreadable)
	ocUntriedVer, ocVerUnreadable := decodeUntriedVersionField(r.OpenCodeUntriedVersion, r.OpenCodeVersionUnreadable)
	var lastSent *AutoSentSummary
	if r.LastAutoSent != nil {
		tv, th := FormatVisibleDraft(r.LastAutoSent.Text)
		ls := *r.LastAutoSent
		ls.TextVisible = tv
		ls.HasHidden = th
		ls.Peer = cleanDisplayField(ls.Peer)
		ls.Error = cleanDisplayField(ls.Error)
		lastSent = &ls
	}
	uiAvail := r.UIApprovalAvailable || r.GrokUIApprovalAvailable
	ps := ProxyStatus{
		Cell:                      r.Cell,
		InstanceID:                r.InstanceID,
		MeshID:                    r.MeshID,
		MeshName:                  r.MeshName,
		Reachable:                 true,
		Mesh:                      r.Mesh,
		MeshWhy:                   r.MeshWhy,
		NoOutRules:                r.NoOutRules,
		Watchers:                  r.Watchers,
		Bound:                     r.Bound,
		Watching:                  r.Watching,
		Inbox:                     r.Inbox,
		InboxCount:                max(0, r.InboxCount),
		UnreadCount:               max(0, r.UnreadCount),
		WaitingReplyCount:         max(0, r.WaitingReplyCount),
		WaitingReplyPeer:          cleanDisplayField(r.WaitingReplyPeer),
		Impl:                      r.Impl,
		Version:                   r.Version,
		ClientVersion:             r.ClientVersion,
		AgyAttach:                 r.AgyAttach,
		MCPAttach:                 r.MCPAttach,
		DeliveryMode:              strings.TrimSpace(r.DeliveryMode),
		AutoWakeReason:            cleanDisplayField(r.AutoWakeReason),
		CursorAutoWake:            r.CursorAutoWake,
		GrokAutoWake:              r.GrokAutoWake,
		GrokAllowRead:             r.GrokAllowRead,
		GrokAllowSend:             r.GrokAllowSend,
		GrokPermDeclined:          r.GrokPermDeclined,
		GrokReadBlocked:           r.GrokReadBlocked,
		GrokReadStatus:            cleanDisplayField(r.GrokReadStatus),
		GrokUntriedVersion:        grokUntriedVer,
		GrokVersionUnreadable:     grokVerUnreadable,
		CodexUntriedVersion:       codexUntriedVer,
		CodexVersionUnreadable:    codexVerUnreadable,
		OpenCodeUntriedVersion:    ocUntriedVer,
		OpenCodeVersionUnreadable: ocVerUnreadable,
		OpenCodeUntriedWarning:    cleanDisplayField(r.OpenCodeUntriedWarning),
		OpenCodeLedgerFailed:      r.OpenCodeLedgerFailed,
		OpenCodeLedgerFailedText:  cleanDisplayField(r.OpenCodeLedgerFailedText),
		GrokUIApprovalAvailable:   r.GrokUIApprovalAvailable,
		UIApprovalAvailable:       uiAvail,
		GrokWriters:               r.GrokWriters,
		GrokNewWriters:            r.GrokNewWriters,
		ReadWithoutAnswerMsgIDs:   r.ReadWithoutAnswerMsgIDs,
		PendingSendsCount:         max(0, r.PendingSendsCount),
		PendingSendsFull:          r.PendingSendsFull,
		PendingSendsFullText:      cleanDisplayField(r.PendingSendsFullText),
		PendingSends:              r.PendingSends,
		PendingSendApproval:       r.PendingSendApproval,
		PendingSendDraftID:        cleanDisplayField(r.PendingSendDraftID),
		PendingSendSHA256:         cleanDisplayField(r.PendingSendSHA256),
		PendingSendMsgID:          cleanDisplayField(r.PendingSendMsgID),
		PendingSendOutMsgID:       cleanDisplayField(r.PendingSendOutMsgID),
		PendingSendPeer:           cleanDisplayField(r.PendingSendPeer),
		PendingSendPeerID:         cleanDisplayField(r.PendingSendPeerID),
		PendingSendProgram:        cleanDisplayField(r.PendingSendProgram),
		PendingSendDraft:          r.PendingSendDraft, // exact raw bytes preserved for SHA-256 verification
		PendingSendDraftVisible:   draftVis,
		PendingSendHasHidden:      draftHidden,
		PendingSendDraftTrunc:     r.PendingSendDraftTrunc,
		PendingSendState:          cleanDisplayField(r.PendingSendState),
		PendingSendError:          cleanDisplayField(r.PendingSendError),
		LastAutoSent:              lastSent,
		WakeBrake:                 r.WakeBrake,
		PushReady:                 r.PushReady,
		PushEnvMissing:            pushEnvMissingSet && *r.PushEnvMissing,
		ConversationID:            r.ConversationID,
		Counters:                  r.Counters,
		Rates:                     r.Rates,
	}
	if withNotice {
		ps.PushNotice = agyPushNotice(ps)
	}
	if r.LinkList != nil {
		ps.Links = r.LinkList
		ps.HasLinks = true
	}
	trimmed := bytes.TrimSpace(r.Links)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if trimmed[0] == '[' {
			var list []ProxyLink
			if err := json.Unmarshal(trimmed, &list); err == nil {
				if !ps.HasLinks {
					ps.Links = list
					ps.HasLinks = true
				}
				up := 0
				for _, l := range list {
					if l.State == "" || l.State == "up" {
						up++
					}
				}
				ps.LinkCount = up
			}
		} else {
			var cnt int
			if err := json.Unmarshal(trimmed, &cnt); err == nil {
				ps.LinkCount = cnt
			}
		}
	}
	if ps.LinkCount == 0 && len(ps.Links) > 0 {
		up := 0
		for _, l := range ps.Links {
			if l.State == "" || l.State == "up" {
				up++
			}
		}
		ps.LinkCount = up
	}
	rawH := r.Harness
	if isGenericHarnessPlaceholder(rawH) && strings.TrimSpace(r.HarnessDisplay) != "" {
		rawH = r.HarnessDisplay
	}
	ps.Harness = DetectHarnessFull(rawH, "", r.AgyAttach, "", r.Cell)
	if IsAgyHarness(ps.Harness) {
		ps.AgyAttach = true
	}
	if r.AutoWake != nil {
		ps.HasAutoWake = true
		ps.AutoWake = *r.AutoWake
	}
	ps.WakeMode = strings.TrimSpace(r.WakeMode)
	dm := strings.ToLower(strings.TrimSpace(r.DeliveryMode))
	if dm == "push" || (r.AutoWake != nil && *r.AutoWake) {
		ps.WakeMode = "auto"
	} else if dm == "pull" && r.MCPAttach {
		ps.WakeMode = WakeModePullOnly
	}
	if ps.WakeMode == "" {
		ps.WakeMode = HarnessWakeMode(ps.Harness)
	}
	if ps.WakeMode == "" && (r.MCPAttach || dm == "pull") {
		ps.WakeMode = WakeModePullOnly
	}
	if len(bytes.TrimSpace(r.RateLimits)) > 0 {
		ps.RateLimits = decodeRateLimitsJSON(r.RateLimits, "v1/status")
	}
	return ps, pushEnvMissingSet, nil
}

type rawRateLimitWindow struct {
	Label               string   `json:"label"`
	UsedPercentage      *float64 `json:"used_percentage"`
	UsedPct             *float64 `json:"used_pct"`
	RemainingPercentage *float64 `json:"remaining_percentage"`
	RemainingPct        *float64 `json:"remaining_pct"`
	ResetsAt            any      `json:"resets_at"`
}

type rawRateLimitObject struct {
	FiveHour  *rawRateLimitWindow `json:"five_hour"`
	SevenDay  *rawRateLimitWindow `json:"seven_day"`
	UpdatedAt any                 `json:"updated_at"`
}

func decodeRateLimitsJSON(raw json.RawMessage, source string) []RateLimitWindow {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var list []rawRateLimitWindow
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil
		}
		var out []RateLimitWindow
		for _, item := range list {
			if w, ok := buildRateLimitWindow(item.Label, item, source); ok {
				out = append(out, w)
			}
		}
		return out
	}
	var obj rawRateLimitObject
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil
	}
	return buildRateLimitsFromObject(obj, source)
}

func buildRateLimitsFromObject(obj rawRateLimitObject, source string) []RateLimitWindow {
	var out []RateLimitWindow
	if obj.SevenDay != nil {
		lbl := obj.SevenDay.Label
		if strings.TrimSpace(lbl) == "" {
			lbl = "Weekly limit"
		}
		if w, ok := buildRateLimitWindow(lbl, *obj.SevenDay, source); ok {
			out = append(out, w)
		}
	}
	if obj.FiveHour != nil {
		lbl := obj.FiveHour.Label
		if strings.TrimSpace(lbl) == "" {
			lbl = "5h limit"
		}
		if w, ok := buildRateLimitWindow(lbl, *obj.FiveHour, source); ok {
			out = append(out, w)
		}
	}
	return out
}

func buildRateLimitWindow(label string, raw rawRateLimitWindow, source string) (RateLimitWindow, bool) {
	lbl := cleanDisplayField(label)
	if lbl == "" {
		return RateLimitWindow{}, false
	}
	var used, rem float64
	switch {
	case raw.UsedPercentage != nil:
		used = clampPct(*raw.UsedPercentage)
		rem = roundPct(100 - used)
	case raw.UsedPct != nil:
		used = clampPct(*raw.UsedPct)
		rem = roundPct(100 - used)
	case raw.RemainingPercentage != nil:
		rem = clampPct(*raw.RemainingPercentage)
		used = roundPct(100 - rem)
	case raw.RemainingPct != nil:
		rem = clampPct(*raw.RemainingPct)
		used = roundPct(100 - rem)
	default:
		return RateLimitWindow{}, false
	}
	return RateLimitWindow{
		Label:        lbl,
		RemainingPct: rem,
		UsedPct:      used,
		ResetsAt:     normalizeTimestamp(raw.ResetsAt),
		Source:       source,
	}, true
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return roundPct(v)
}

func roundPct(v float64) float64 {
	return math.Round(v*10) / 10
}

func normalizeTimestamp(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
		return ""
	case float64:
		if x <= 0 || math.IsNaN(x) || math.IsInf(x, 0) {
			return ""
		}
		sec := int64(x)
		if sec > 1e12 {
			sec /= 1000 // milliseconds -> seconds
		}
		return time.Unix(sec, 0).UTC().Format(time.RFC3339)
	case int64:
		if x <= 0 {
			return ""
		}
		if x > 1e12 {
			x /= 1000
		}
		return time.Unix(x, 0).UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

// FormatResetCountdown formats an RFC3339 resets_at timestamp relative to now (e.g. "Resets in 6d 19h").
func FormatResetCountdown(resetsAt string, now time.Time) string {
	if strings.TrimSpace(resetsAt) == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, resetsAt)
	if err != nil {
		return ""
	}
	d := t.Sub(now)
	if d <= time.Minute {
		return "Resets soon"
	}
	totalMins := int(d.Minutes())
	days := totalMins / (60 * 24)
	hours := (totalMins % (60 * 24)) / 60
	mins := totalMins % 60
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf(TextResetsInDH, days, hours)
	case days > 0:
		return fmt.Sprintf("Resets in %dd", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf(TextResetsInHM, hours, mins)
	case hours > 0:
		return fmt.Sprintf("Resets in %dh", hours)
	default:
		return fmt.Sprintf("Resets in %dm", mins)
	}
}

// attachCellState mirrors <state>/a4sx/attach/cells/<iid>.json. The bearer token stays unexported
// and is never emitted to Snapshot, Live, logs, or UI payloads.
type attachCellState struct {
	V              int      `json:"v"`
	PID            int      `json:"pid"`
	ProcStart      any      `json:"proc_start"`
	Port           int      `json:"port"`
	Token          string   `json:"token"`
	Cell           string   `json:"cell"`
	MeshID         string   `json:"mesh_id"`
	InstanceID     string   `json:"instance_id"`
	StartedAt      string   `json:"started_at"`
	Day0WS         bool     `json:"day0_ws"`
	AgyAttach      bool     `json:"agy_attach"`
	MCPAttach      bool     `json:"mcp_attach"`
	PushReady      bool     `json:"push_ready"`
	PushEnvMissing bool     `json:"push_env_missing"`
	Harness        string   `json:"harness"`
	HarnessDisplay string   `json:"harness_display"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	Impl           string   `json:"impl"`
	Version        string   `json:"version"`
}

func readAttachCellStates(a4sxDir string) []attachCellState {
	dir := filepath.Join(a4sxDir, "attach", "cells")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []attachCellState
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var st attachCellState
		if !readJSON(filepath.Join(dir, e.Name()), 256<<10, &st) {
			continue
		}
		st.Cell = plainChars(st.Cell)
		if st.InstanceID == "" {
			st.InstanceID = strings.TrimSuffix(e.Name(), ".json")
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cell != out[j].Cell {
			return out[i].Cell < out[j].Cell
		}
		return out[i].InstanceID < out[j].InstanceID
	})
	return out
}

type launchLockInfo struct {
	V       int   `json:"v"`
	PID     int   `json:"pid"`
	Started int64 `json:"started"`
}

type launchLockPair struct {
	lockPath string
	infoPath string
}

func launchLockPairs(a4sxDir, cellName string) []launchLockPair {
	dir := filepath.Join(a4sxDir, "agents", cellName, "state")
	if island, err := cli.Island(); err == nil && strings.TrimSpace(island) != "" {
		return []launchLockPair{{
			lockPath: filepath.Join(dir, "launch-"+island+".lock"),
			infoPath: filepath.Join(dir, "launch-"+island+".json"),
		}}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var pairs []launchLockPair
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "launch-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		isl := strings.TrimSuffix(strings.TrimPrefix(name, "launch-"), ".json")
		if isl == "" {
			continue
		}
		pairs = append(pairs, launchLockPair{
			lockPath: filepath.Join(dir, "launch-"+isl+".lock"),
			infoPath: filepath.Join(dir, name),
		})
	}
	return pairs
}

func isLaunchLockHeld(lockPath string) bool {
	f, err := pf.OpenNoFollow(lockPath, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	err = pf.LockNB(f.Fd())
	if err == nil {
		return false
	}
	return errors.Is(err, pf.ErrLocked)
}

// CellLaunchPIDs snapshots the live PIDs currently recorded for cellName across both
// attach records (<a4sxDir>/attach/cells/*.json) and real a4sx launch records
// (<a4sxDir>/agents/<cellName>/state/launch-<island>.json with launch-<island>.lock held).
func CellLaunchPIDs(a4sxDir, cellName string) map[int]bool {
	want := strings.TrimSpace(cellName)
	pids := map[int]bool{}
	if strings.TrimSpace(a4sxDir) == "" || want == "" {
		return pids
	}
	for _, st := range readAttachCellStates(a4sxDir) {
		if st.Cell == want && st.PID > 0 && procAliveFn(st.PID, procStartString(st.ProcStart)) {
			pids[st.PID] = true
		}
	}
	for _, pair := range launchLockPairs(a4sxDir, want) {
		var info launchLockInfo
		if readJSON(pair.infoPath, 65536, &info) && info.PID > 0 && isLaunchLockHeld(pair.lockPath) && procAliveFn(info.PID, "") {
			pids[info.PID] = true
		}
	}
	return pids
}

// CellStartedAfter reports whether a running record for cellName exists under either
// attach records (<a4sxDir>/attach/cells/*.json) or real a4sx launch records
// (<a4sxDir>/agents/<cellName>/state/launch-<island>.json with launch-<island>.lock held)
// newer than after and with a live process (when PID is recorded).
func CellStartedAfter(a4sxDir, cellName string, after time.Time) bool {
	return CellStartedAfterExcluding(a4sxDir, cellName, after, nil)
}

type diagnoseSnapshot struct {
	Cell       string `json:"cell"`
	HarnessPID int    `json:"harness_pid"`
	ProxyPID   int    `json:"proxy_pid"`
	ProxyExit  *int   `json:"proxy_exit"`
	Updated    string `json:"updated"`
}

func diagnoseReadyAfter(a4sxDir, cellName string, after time.Time) bool {
	var diag diagnoseSnapshot
	diagPath := filepath.Join(a4sxDir, "harness", cellName, "claude", "a4sx-diagnose.json")
	if !readJSON(diagPath, 65536, &diag) {
		return false
	}
	if diag.HarnessPID <= 0 || diag.ProxyPID <= 0 || diag.ProxyExit != nil {
		return false
	}
	updatedStr := strings.TrimSpace(diag.Updated)
	if updatedStr == "" {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, updatedStr)
	if err != nil {
		return false
	}
	if updatedAt.Before(after.Truncate(time.Second)) {
		return false
	}
	return procAliveFn(diag.HarnessPID, "") && procAliveFn(diag.ProxyPID, "")
}

// CellStartedAfterExcluding is like CellStartedAfter, but also rejects any PID present in
// preClickPIDs so a cell that was already running before the click never falsely counts.
// For real a4sx launch records (which store whole-second Unix timestamps), after is truncated
// to whole seconds before comparison, and a4sx-diagnose.json in the cell's overlay folder
// must report live harness_pid and proxy_pid, no proxy_exit, and updated >= after truncated
// to whole seconds.
func CellStartedAfterExcluding(a4sxDir, cellName string, after time.Time, preClickPIDs map[int]bool) bool {
	want := strings.TrimSpace(cellName)
	if strings.TrimSpace(a4sxDir) == "" || want == "" {
		return false
	}
	for _, st := range readAttachCellStates(a4sxDir) {
		if st.Cell != want {
			continue
		}
		if st.PID > 0 && preClickPIDs[st.PID] {
			continue
		}
		ts := strings.TrimSpace(st.StartedAt)
		if ts == "" {
			continue
		}
		startedAt, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if !startedAt.After(after) {
			continue
		}
		if st.PID > 0 && !procAliveFn(st.PID, procStartString(st.ProcStart)) {
			continue
		}
		return true
	}
	for _, pair := range launchLockPairs(a4sxDir, want) {
		var info launchLockInfo
		if readJSON(pair.infoPath, 65536, &info) && info.PID > 0 && info.Started > 0 && !preClickPIDs[info.PID] {
			startedAt := time.Unix(info.Started, 0)
			if !startedAt.Before(after.Truncate(time.Second)) && isLaunchLockHeld(pair.lockPath) && procAliveFn(info.PID, "") && diagnoseReadyAfter(a4sxDir, want, after) {
				return true
			}
		}
	}
	return false
}

// newLoopbackClient creates an HTTP client that talks directly to 127.0.0.1 without consulting HTTP_PROXY.
func newLoopbackClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DisableKeepAlives:     false,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   128,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: timeout,
		},
	}
}

var defaultLoopbackClient = newLoopbackClient(1500 * time.Millisecond)

// procAliveFn checks whether a proxy PID is alive (overridable in unit tests).
var procAliveFn = func(pid int, wantStart string) bool {
	if pid <= 0 {
		return false
	}
	st := procStart(pid)
	if st == "" {
		return false
	}
	if wantStart != "" && st != "alive" && st != wantStart {
		return false
	}
	return true
}

func procStartString(v any) string {
	if v == nil {
		return ""
	}
	s := strings.TrimSpace(fmt.Sprint(v))
	if s == "<nil>" || s == "0" {
		return ""
	}
	return s
}

// procCmdlineFn returns a best-effort process command line or executable path (overridable in tests).
var procCmdlineFn = procCmdline

// fetchProxyStatus calls GET http://127.0.0.1:<port>/v1/status?detail=links with the cell's bearer token.
func fetchProxyStatus(client *http.Client, st attachCellState) ProxyStatus {
	return fetchProxyStatusWithCLI(client, st, agyNoticeCLIExeFn)
}

func fetchProxyStatusWithCLI(client *http.Client, st attachCellState, resolveCLI func() string) ProxyStatus {
	cmdline := strings.TrimSpace(st.Command + " " + strings.Join(st.Args, " "))
	if cmdline == "" && st.PID > 0 {
		cmdline = procCmdlineFn(st.PID)
	}
	stHarness := st.Harness
	if isGenericHarnessPlaceholder(stHarness) && strings.TrimSpace(st.HarnessDisplay) != "" {
		stHarness = st.HarnessDisplay
	}
	base := ProxyStatus{
		Cell:           st.Cell,
		InstanceID:     st.InstanceID,
		MeshID:         st.MeshID,
		PID:            st.PID,
		Port:           st.Port,
		StartedAt:      st.StartedAt,
		Impl:           st.Impl,
		Version:        st.Version,
		AgyAttach:      st.AgyAttach,
		MCPAttach:      st.MCPAttach,
		PushReady:      st.PushReady,
		PushEnvMissing: st.PushEnvMissing,
		Harness:        DetectHarnessFull(stHarness, "", st.AgyAttach, cmdline, st.Cell),
	}
	if IsAgyHarness(base.Harness) {
		base.AgyAttach = true
	}
	base.WakeMode = HarnessWakeMode(base.Harness)
	if base.WakeMode == "" && base.MCPAttach {
		base.WakeMode = WakeModePullOnly
	}
	if st.PID <= 0 || !procAliveFn(st.PID, procStartString(st.ProcStart)) {
		base.Error = "stale"
		return base
	}
	if st.Port <= 0 || st.Port > 65535 || st.Token == "" {
		base.Error = "no endpoint"
		return base
	}
	if client == nil {
		client = defaultLoopbackClient
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/v1/status?detail=links", st.Port)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		base.Error = "bad request"
		return base
	}
	// Never send Origin (proxy refuses Origin with 403).
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := client.Do(req)
	if err != nil {
		base.Error = "unreachable"
		return base
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		base.Error = fmt.Sprintf("http %d", resp.StatusCode)
		return base
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		base.Error = "read failed"
		return base
	}
	ps, pushEnvMissingSet, err := decodeProxyStatus(body, false)
	if err != nil {
		base.Error = "invalid json"
		return base
	}
	// Fall back to cells/<iid>.json when /v1/status omits push_env_missing; live field is authoritative.
	if !pushEnvMissingSet {
		ps.PushEnvMissing = base.PushEnvMissing
	}
	// Fill non-secret metadata from the cell state file when absent in /v1/status.
	if ps.Cell == "" {
		ps.Cell = base.Cell
	}
	if ps.InstanceID == "" {
		ps.InstanceID = base.InstanceID
	}
	if ps.MeshID == "" {
		ps.MeshID = base.MeshID
	}
	ps.PID = base.PID
	ps.Port = base.Port
	if ps.StartedAt == "" {
		ps.StartedAt = base.StartedAt
	}
	if ps.Impl == "" {
		ps.Impl = base.Impl
	}
	if ps.Version == "" {
		ps.Version = base.Version
	}
	if base.AgyAttach {
		ps.AgyAttach = true
	}
	if base.MCPAttach {
		ps.MCPAttach = true
	}
	ps.Harness = DetectHarnessFull(ps.Harness, base.Harness, ps.AgyAttach, cmdline, ps.Cell)
	if IsAgyHarness(ps.Harness) {
		ps.AgyAttach = true
	}
	if ps.WakeMode == "" {
		ps.WakeMode = HarnessWakeMode(ps.Harness)
	}
	if ps.WakeMode == "" && ps.MCPAttach {
		ps.WakeMode = WakeModePullOnly
	}
	ps.PushNotice = agyPushNoticeWithResolver(ps, resolveCLI)
	return ps
}

// agyPushNoticeWindows gates the push_env_missing cell-row notice to Windows
// (Linux/macOS disable push in agyattach/trust_unix.go).
var agyPushNoticeWindows = runtime.GOOS == "windows"

// agyNoticeCLIExeFn resolves the native a4sx executable path used by the desktop app
// when formatting the Antigravity push_env_missing notice (overridable in tests).
var agyNoticeCLIExeFn = func() string {
	a := FindCLI("")
	if a.IsNative() {
		return a.Bin
	}
	return ""
}

// agyPushNotice returns the approved notice when an Antigravity cell
// on Windows is running without push env and not yet push-ready.
func agyPushNotice(ps ProxyStatus) string {
	return agyPushNoticeWithResolver(ps, agyNoticeCLIExeFn)
}

func agyPushNoticeWithResolver(ps ProxyStatus, resolve func() string) string {
	if agyPushNoticeWindows && ps.AgyAttach && ps.PushEnvMissing && !ps.PushReady && ps.Cell != "" {
		msg := strings.ReplaceAll(TextAgyPushEnvMissingCellRow, "{name}", ps.Cell)
		if resolve != nil {
			if exe := strings.TrimSpace(resolve()); exe != "" {
				return cli.ApplyNativeCmd(msg, cli.NativeCmdForExe(exe))
			}
		}
		return msg
	}
	return ""
}

// PollProxyStatuses queries GET /v1/status?detail=links in parallel for every cell state file under <a4sxDir>/attach/cells/.
func PollProxyStatuses(a4sxDir string) map[string]ProxyStatus {
	return PollProxyStatusesWithClient(a4sxDir, defaultLoopbackClient)
}

// PollProxyStatusesWithClient is PollProxyStatuses with a caller-supplied HTTP client (for isolated tests).
func PollProxyStatusesWithClient(a4sxDir string, client *http.Client) map[string]ProxyStatus {
	promotePendingUITokens(a4sxDir)
	states := readAttachCellStates(a4sxDir)
	if len(states) == 0 {
		return map[string]ProxyStatus{}
	}
	var (
		cliOnce sync.Once
		cliExe  string
	)
	resolveCLI := func() string {
		cliOnce.Do(func() {
			if agyNoticeCLIExeFn != nil {
				cliExe = strings.TrimSpace(agyNoticeCLIExeFn())
			}
		})
		return cliExe
	}
	results := make([]ProxyStatus, len(states))
	var wg sync.WaitGroup
	wg.Add(len(states))
	for i, st := range states {
		go func(idx int, cs attachCellState) {
			defer wg.Done()
			results[idx] = fetchProxyStatusWithCLI(client, cs, resolveCLI)
		}(i, st)
	}
	wg.Wait()
	out := make(map[string]ProxyStatus, len(results))
	for _, ps := range results {
		key := ps.Cell
		if key == "" {
			key = ps.InstanceID
		}
		if key == "" {
			continue
		}
		// Prefer a reachable status over a stale duplicate for the same cell name.
		if prev, ok := out[key]; ok && prev.Reachable && !ps.Reachable {
			continue
		}
		// Intersect with this app's in-memory uiToken store so app-restart (proxy still holds
		// old app's token) and CLI-started proxies both honestly show Send as unavailable.
		if (ps.GrokUIApprovalAvailable || ps.UIApprovalAvailable) && LookupUIToken(ps.InstanceID) == "" {
			ps.GrokUIApprovalAvailable = false
			ps.UIApprovalAvailable = false
		}
		out[key] = ps
	}
	return out
}

// DeliverWakeNow sends an authenticated loopback POST /v1/wake/deliver-now request to the
// target local cell proxy (no Origin header; bearer token is never returned or logged).
func DeliverWakeNow(a4sxDir, cellName, instanceID, peer string) ActionResult {
	return DeliverWakeNowWithClient(a4sxDir, cellName, instanceID, peer, defaultLoopbackClient)
}

// DeliverWakeNowWithClient is DeliverWakeNow with a caller-supplied HTTP client (for isolated tests).
func DeliverWakeNowWithClient(a4sxDir, cellName, instanceID, peer string, client *http.Client) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "wake-deliver-now", Cell: strings.TrimSpace(cellName)}
	peer = strings.TrimSpace(peer)
	if len(peer) > 128 || strings.ContainsFunc(peer, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = "invalid_peer"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	iid := strings.TrimSpace(instanceID)
	name := strings.TrimSpace(cellName)
	var target *attachCellState
	states := readAttachCellStates(a4sxDir)
	for i := range states {
		if iid != "" && states[i].InstanceID == iid {
			target = &states[i]
			break
		}
	}
	if target == nil && name != "" {
		for i := range states {
			if states[i].Cell == name {
				target = &states[i]
				break
			}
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
	// DeliverWakeNow uses the normal cell token (as in develop), not the app-only uiToken.
	tok := strings.TrimSpace(target.Token)
	if tok == "" {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = "no_token"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	payload := []byte("{}")
	if peer != "" {
		b, err := json.Marshal(map[string]string{"peer": peer})
		if err != nil {
			res.Status = ActionStatusError
			res.Summary = "Couldn't deliver now"
			res.Error = "encode_failed"
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		payload = b
	}
	if client == nil {
		client = defaultLoopbackClient
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/v1/wake/deliver-now", target.Port)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = "bad_request"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	// Never send Origin (proxy refuses Origin with 403).
	req.Header.Set("Authorization", "Bearer "+tok)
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
	if resp.StatusCode != http.StatusOK {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = fmt.Sprintf("http %d", resp.StatusCode)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = "read_failed"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	var parsed map[string]any
	if err := json.Unmarshal(plainJSON(body), &parsed); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't deliver now"
		res.Error = "invalid_json"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Delivered now"
	res.Data = parsed
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}
