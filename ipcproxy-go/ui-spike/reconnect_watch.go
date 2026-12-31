package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/notify"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	// DefaultReconnectTimeout is how long after a cell's program runs again before
	// reporting "<cell> didn't come back" with [Connect again].
	DefaultReconnectTimeout = 60 * time.Second

	reconnectPrefsFilename = "reconnect-prefs.json"
	reconnectPrefsMaxBytes = 8 * 1024
)

// CellConnState is one of the four explicit connectivity states shown in the sidebar and cell page.
type CellConnState string

const (
	CellStateOnline              CellConnState = "online"
	CellStateProgramClosed       CellConnState = "program_closed"
	CellStateRunningDisconnected CellConnState = "running_disconnected"
	CellStateUnknown             CellConnState = "unknown"
)

// ProgramStatusSupport documents what each supported program allows inside its own UI for status lines.
type ProgramStatusSupport struct {
	Program   string `json:"program"`
	Display   string `json:"display"`
	Supported bool   `json:"supported"`
	Mechanism string `json:"mechanism"`
	Hint      string `json:"hint"`
}

// StatusLineCapabilities returns the verified status-line capability table for all 6 programs.
func StatusLineCapabilities() []ProgramStatusSupport {
	return []ProgramStatusSupport{
		{
			Program:   "claude",
			Display:   "Claude Code",
			Supported: true,
			Mechanism: "settings.json statusLine",
			Hint:      TextReconnectHintClaude,
		},
		{
			Program:   "opencode",
			Display:   "OpenCode",
			Supported: true,
			Mechanism: "@opencode/plugin/tui",
			Hint:      TextReconnectHintOpenCode,
		},
		{
			Program:   "codex",
			Display:   "Codex",
			Supported: false,
			Mechanism: "config.toml [tui].status_line",
			Hint:      TextReconnectHintCodex,
		},
		{
			Program:   "grok",
			Display:   "Grok",
			Supported: true,
			Mechanism: "config.toml [ui.status_line]",
			Hint:      TextReconnectHintGrok,
		},
		{
			Program:   "antigravity",
			Display:   "Antigravity",
			Supported: true,
			Mechanism: "settings.json statusLine",
			Hint:      TextReconnectHintAntigravity,
		},
		{
			Program:   "chatgpt",
			Display:   "ChatGPT",
			Supported: false,
			Mechanism: "none",
			Hint:      TextReconnectHintChatGPT,
		},
	}
}

func programStatusSupport(programKey string) ProgramStatusSupport {
	for _, cap := range StatusLineCapabilities() {
		if cap.Program == programKey {
			return cap
		}
	}
	return ProgramStatusSupport{
		Program:   programKey,
		Display:   displayProgramName(programKey, ""),
		Supported: false,
		Mechanism: "none",
	}
}

// ReconnectCellTarget identifies a single local cell for [Connect again].
type ReconnectCellTarget struct {
	CellName   string `json:"cell_name"`
	MeshID     string `json:"mesh_id,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
}

// ReconnectNotice is the single-line, one-shot notice emitted per restart or 60s timeout.
type ReconnectNotice struct {
	ID           string                `json:"id"`
	Kind         string                `json:"kind"` // "back_online" | "timeout"
	Message      string                `json:"message"`
	Reason       string                `json:"reason,omitempty"`
	CanReconnect bool                  `json:"can_reconnect,omitempty"`
	ActionLabel  string                `json:"action_label,omitempty"`
	Waiting      int                   `json:"waiting,omitempty"`
	Cells        []string              `json:"cells"`
	Targets      []ReconnectCellTarget `json:"targets,omitempty"`
	At           string                `json:"at"`
}

// ReconnectCellView is the per-cell live state rendered in the sidebar, cell detail page, and tray.
type ReconnectCellView struct {
	Key                 string        `json:"key"`
	CellName            string        `json:"cell_name"`
	MeshID              string        `json:"mesh_id,omitempty"`
	MeshName            string        `json:"mesh_name,omitempty"`
	InstanceID          string        `json:"instance_id,omitempty"`
	Program             string        `json:"program"`
	Harness             string        `json:"harness,omitempty"`
	State               CellConnState `json:"state"`
	StateWord           string        `json:"state_word"`
	StateText           string        `json:"state_text"`
	Since               string        `json:"since,omitempty"`
	Waiting             int           `json:"waiting"`
	WaitingText         string        `json:"waiting_text,omitempty"`
	Reason              string        `json:"reason,omitempty"`
	PullOnly            bool          `json:"pull_only,omitempty"`
	CopyPrompt          string        `json:"copy_prompt,omitempty"`
	CopyLabel           string        `json:"copy_label,omitempty"`
	TimedOut            bool          `json:"timed_out,omitempty"`
	CanReconnect        bool          `json:"can_reconnect,omitempty"`
	StatusLine          string        `json:"status_line,omitempty"`
	StatusLineSupported bool          `json:"status_line_supported"`
	StatusLineMechanism string        `json:"status_line_mechanism,omitempty"`
	StatusLineHint      string        `json:"status_line_hint,omitempty"`
}

// ReconnectStatusView is returned to the WebView via main.UI.GetReconnectStatus.
type ReconnectStatusView struct {
	Enabled      bool                   `json:"enabled"`
	AllOnline    bool                   `json:"all_online"`
	NeedsYou     int                    `json:"needs_you"`
	TotalCells   int                    `json:"total_cells"`
	ActiveNotice *ReconnectNotice       `json:"active_notice,omitempty"`
	Cells        []ReconnectCellView    `json:"cells"`
	Capabilities []ProgramStatusSupport `json:"capabilities"`
}

type reconnectPrefs struct {
	Enabled *bool `json:"enabled,omitempty"`
}

func reconnectPrefsPath(a4sxDir string) string {
	return filepath.Join(a4sxDir, reconnectPrefsFilename)
}

func loadReconnectNoticesEnabled(a4sxDir string) bool {
	if strings.TrimSpace(a4sxDir) == "" {
		return true
	}
	f, err := openUIPrefsFile(reconnectPrefsPath(a4sxDir))
	if err != nil {
		return true
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > reconnectPrefsMaxBytes {
		return true
	}
	b, err := io.ReadAll(io.LimitReader(f, reconnectPrefsMaxBytes+1))
	if err != nil || len(b) > reconnectPrefsMaxBytes {
		return true
	}
	var p reconnectPrefs
	if err := json.Unmarshal(b, &p); err != nil || p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

func saveReconnectNoticesEnabled(a4sxDir string, on bool) error {
	if strings.TrimSpace(a4sxDir) == "" {
		return fmt.Errorf("%s", status.InternalError("empty state dir"))
	}
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		return err
	}
	val := on
	b, err := json.MarshalIndent(reconnectPrefs{Enabled: &val}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(a4sxDir, ".reconnect-prefs-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, reconnectPrefsPath(a4sxDir)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type observedCell struct {
	Key            string
	CellName       string
	MeshID         string
	MeshName       string
	InstanceID     string
	Harness        string
	Impl           string
	DeliveryMode   string
	AutoWake       bool
	ProgramKey     string
	Program        string
	State          CellConnState
	StartedAt      time.Time
	Waiting        int
	Reason         string
	PullOnly       bool
	StoppedByUsr   bool
	LeftTreeOnline bool
}

type trackedCell struct {
	obs              observedCell
	since            time.Time
	sawRestart       bool
	programRunningAt time.Time
	backOnlineFired  bool
	timeoutFired     bool
}

type reconnectWatcher struct {
	mu           sync.Mutex
	prefsDir     string
	enabled      bool
	timeout      time.Duration
	nowFn        func() time.Time
	primed       bool
	noticeSeq    uint64
	activeNotice *ReconnectNotice
	cells        map[string]*trackedCell
}

func newReconnectWatcher(prefsDir string, timeout time.Duration, nowFn func() time.Time) *reconnectWatcher {
	if timeout <= 0 {
		timeout = DefaultReconnectTimeout
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &reconnectWatcher{
		prefsDir: prefsDir,
		enabled:  loadReconnectNoticesEnabled(prefsDir),
		timeout:  timeout,
		nowFn:    nowFn,
		cells:    make(map[string]*trackedCell),
	}
}

func normalizeProgramKey(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "":
		return ""
	case strings.Contains(low, "chatgpt"):
		return "chatgpt"
	case strings.Contains(low, "claude"):
		return "claude"
	case low == "cc":
		return "claude"
	case strings.Contains(low, "codex"):
		return "codex"
	case strings.Contains(low, "opencode"):
		return "opencode"
	case strings.Contains(low, "grok"):
		return "grok"
	case strings.Contains(low, "agy") || strings.Contains(low, "antigravity"):
		return "antigravity"
	case strings.Contains(low, "cursor"):
		return "cursor"
	default:
		return low
	}
}

func displayProgramName(harness, impl string) string {
	k := normalizeProgramKey(harness)
	if k == "" {
		k = normalizeProgramKey(impl)
	}
	switch k {
	case "chatgpt":
		return "ChatGPT"
	case "claude":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "grok":
		return "Grok"
	case "antigravity":
		return "Antigravity"
	case "cursor":
		return "Cursor"
	case "":
		return TextReconnectDefaultProgram
	default:
		return k
	}
}

// IsPullOnlyProgram reports whether a cell only reads incoming messages when its user asks it to.
func IsPullOnlyProgram(harness, impl, deliveryMode string, autoWake bool) bool {
	dm := strings.ToLower(strings.TrimSpace(deliveryMode))
	if dm == "pull" || dm == "ask_only" || dm == "manual" {
		return true
	}
	k := normalizeProgramKey(harness)
	if k == "" {
		k = normalizeProgramKey(impl)
	}
	if k == "chatgpt" {
		return true
	}
	if dm == "push" || dm == "auto" {
		return false
	}
	switch k {
	case "codex", "grok", "antigravity":
		return !autoWake
	default:
		return false
	}
}

// FormatClaudeStatusLine formats the Claude Code status line text for a cell.
func FormatClaudeStatusLine(cell, mesh string, state CellConnState, waiting int) string {
	_ = cell
	word := "unknown"
	switch state {
	case CellStateOnline:
		word = "online"
	case CellStateProgramClosed:
		word = "offline"
	case CellStateRunningDisconnected:
		word = "disconnected"
	}
	cleanMesh := notify.SanitizeCellName(mesh)
	var base string
	if cleanMesh != "" {
		base = fmt.Sprintf(TextReconnectStatusLineClaudeFmt, word, cleanMesh)
	} else {
		base = fmt.Sprintf(TextReconnectStatusLineClaudeNoMeshFmt, word)
	}
	if waiting > 0 {
		return fmt.Sprintf(TextReconnectStatusLineClaudeWaitFmt, base, waiting)
	}
	return base
}

func formatReconnectStateWord(state CellConnState) string {
	switch state {
	case CellStateOnline:
		return "online"
	case CellStateProgramClosed:
		return TextReconnectProgramClosedShort
	case CellStateRunningDisconnected:
		return TextReconnectRunningDiscShort
	default:
		return "unknown"
	}
}

func formatReconnectStateText(state CellConnState, since time.Time, program string) string {
	clock := ""
	if !since.IsZero() {
		clock = since.Local().Format("15:04")
	}
	if program == "" {
		program = TextReconnectDefaultProgram
	}
	switch state {
	case CellStateOnline:
		if clock != "" {
			return fmt.Sprintf(TextReconnectStateOnlineSinceFmt, clock)
		}
		return "Online"
	case CellStateProgramClosed:
		if clock != "" {
			return fmt.Sprintf(TextReconnectStateClosedSinceFmt, clock, program)
		}
		return fmt.Sprintf(TextReconnectStateClosedFmt, program)
	case CellStateRunningDisconnected:
		if clock != "" {
			return fmt.Sprintf(TextReconnectStateRunningDiscSinceFmt, clock)
		}
		return TextReconnectStateRunningDiscFmt
	default:
		if clock != "" {
			return fmt.Sprintf(TextReconnectStateUnknownSinceFmt, clock)
		}
		return TextReconnectStateUnknown
	}
}

func formatWaitingText(waiting int) string {
	if waiting <= 0 {
		return ""
	}
	if waiting == 1 {
		return TextReconnectWaitingOne
	}
	return fmt.Sprintf(TextReconnectWaitingManyFmt, waiting)
}

func formatBackOnlineNotice(cells []observedCell) string {
	totalWaiting := 0
	for _, c := range cells {
		if c.Waiting > 0 {
			totalWaiting += c.Waiting
		}
	}
	switch len(cells) {
	case 1:
		name := notify.SanitizeCellName(cells[0].CellName)
		if name == "" {
			name = "cell"
		}
		switch totalWaiting {
		case 0:
			return fmt.Sprintf(TextReconnectBackOnlineFmt, name)
		case 1:
			return fmt.Sprintf(TextReconnectBackOnlineWaitOneFmt, name)
		default:
			return fmt.Sprintf(TextReconnectBackOnlineWaitManyFmt, name, totalWaiting)
		}
	case 2:
		n1 := notify.SanitizeCellName(cells[0].CellName)
		n2 := notify.SanitizeCellName(cells[1].CellName)
		switch totalWaiting {
		case 0:
			return fmt.Sprintf(TextReconnectTwoBackOnlineFmt, n1, n2)
		case 1:
			return fmt.Sprintf(TextReconnectTwoBackOnlineWaitOneFmt, n1, n2)
		default:
			return fmt.Sprintf(TextReconnectTwoBackOnlineWaitManyFmt, n1, n2, totalWaiting)
		}
	default:
		n := len(cells)
		switch totalWaiting {
		case 0:
			return fmt.Sprintf(TextReconnectManyBackOnlineFmt, n)
		case 1:
			return fmt.Sprintf(TextReconnectManyBackOnlineWaitOneFmt, n)
		default:
			return fmt.Sprintf(TextReconnectManyBackOnlineWaitManyFmt, n, totalWaiting)
		}
	}
}

func formatTimeoutNotice(cells []observedCell) (string, string) {
	if len(cells) == 1 {
		name := notify.SanitizeCellName(cells[0].CellName)
		if name == "" {
			name = "cell"
		}
		reason := cells[0].Reason
		if reason == "" {
			reason = TextReconnectReasonProxyDown
		}
		return fmt.Sprintf(TextReconnectDidntComeBackFmt, name), reason
	}
	names := make([]string, 0, len(cells))
	for _, c := range cells {
		if n := notify.SanitizeCellName(c.CellName); n != "" {
			names = append(names, "«"+n+"»")
		}
	}
	msg := fmt.Sprintf(TextReconnectManyDidntComeBackFmt, len(cells))
	reason := TextReconnectManyTimeoutReason
	if len(names) > 0 {
		reason = fmt.Sprintf(TextReconnectManyCellsTimeoutSummaryFmt, strings.Join(names, ", "))
	}
	return msg, reason
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func strFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func cellKeyFor(instanceID, cellName string) string {
	if id := strings.ToLower(strings.TrimSpace(instanceID)); id != "" {
		return id
	}
	return strings.ToLower(strings.TrimSpace(cellName))
}

// cellIdentityMatches enforces strict instance-ID precedence and mesh scoping:
//   - When both sides have an instance ID, ONLY the instance ID may decide a match.
//   - Name fallback is allowed only when an instance ID is missing, and only within
//     the same mesh (when wantMesh is known, candMesh must match it).
func cellIdentityMatches(candIID, candName, candMesh, wantIID, wantName, wantMesh string) bool {
	cIID := strings.TrimSpace(candIID)
	wIID := strings.TrimSpace(wantIID)
	if cIID != "" && wIID != "" {
		return strings.EqualFold(cIID, wIID)
	}
	cName := strings.TrimSpace(candName)
	wName := strings.TrimSpace(wantName)
	if cName == "" || wName == "" || !strings.EqualFold(cName, wName) {
		return false
	}
	wMesh := strings.TrimSpace(wantMesh)
	cMesh := strings.TrimSpace(candMesh)
	if wMesh != "" && (cMesh == "" || !strings.EqualFold(cMesh, wMesh)) {
		return false
	}
	return true
}

func matchProxyForCell(s status.Snapshot, meshID, instanceID, cellName string) (status.ProxyStatus, bool) {
	if len(s.Proxies) == 0 {
		return status.ProxyStatus{}, false
	}
	if cellName != "" {
		if ps, ok := s.Proxies[cellName]; ok {
			if cellIdentityMatches(ps.InstanceID, firstNonEmptyStr(ps.Cell, cellName), ps.MeshID, instanceID, cellName, meshID) {
				return ps, true
			}
		}
	}
	// First pass: exact instance ID match when both sides have one.
	if instanceID != "" {
		for _, ps := range s.Proxies {
			if ps.InstanceID != "" && strings.EqualFold(ps.InstanceID, instanceID) {
				return ps, true
			}
		}
	}
	// Second pass: name fallback only when an instance ID is missing, scoped to meshID.
	for name, ps := range s.Proxies {
		if cellIdentityMatches(ps.InstanceID, firstNonEmptyStr(ps.Cell, name), ps.MeshID, instanceID, cellName, meshID) {
			return ps, true
		}
	}
	return status.ProxyStatus{}, false
}

func hasLiveSessionForCell(s status.Snapshot, meshID, instanceID, cellName string) (status.Session, bool) {
	for _, sess := range s.Sessions {
		if !sess.Live {
			continue
		}
		if cellIdentityMatches(sess.InstanceID, sess.Cell, sess.Mesh, instanceID, cellName, meshID) {
			return sess, true
		}
	}
	return status.Session{}, false
}

func hasLiveFlowForCell(s status.Snapshot, meshID, cellName string) (status.Flow, bool) {
	if cellName == "" {
		return status.Flow{}, false
	}
	for name, fl := range s.Flows {
		if !strings.EqualFold(name, cellName) {
			continue
		}
		if meshID != "" && (fl.Mesh == "" || !strings.EqualFold(fl.Mesh, meshID)) {
			continue
		}
		st := strings.ToLower(strings.TrimSpace(fl.State))
		if fl.PID > 0 && st != "stale" && st != "dead" && st != "stopped" && st != "unknown" {
			return fl, true
		}
	}
	return status.Flow{}, false
}

// meshPeerOnlineForCell checks snap.MeshPeers (handling both bare array and {"peers": [...]} shapes,
// matching assets/app.js allMeshCells) for presence=="online".
// Strictly scoped to meshID when meshID is non-empty (never falls back to other meshes).
func meshPeerOnlineForCell(s status.Snapshot, meshID, instanceID, cellName string) bool {
	if len(s.MeshPeers) == 0 {
		return false
	}
	checkList := func(raw any) bool {
		var list []any
		switch v := raw.(type) {
		case []any:
			list = v
		case map[string]any:
			if arr, ok := v["peers"].([]any); ok {
				list = arr
			}
		}
		for _, item := range list {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pName := strFromMap(pm, "name", "cell")
			pIID := strFromMap(pm, "instance_id", "id")
			matched := false
			if instanceID != "" && pIID != "" {
				// Both sides have instance ID: ONLY instance ID may decide match.
				matched = strings.EqualFold(pIID, instanceID)
			} else if cellName != "" && pName != "" {
				matched = strings.EqualFold(pName, cellName)
			}
			if !matched {
				continue
			}
			if strings.EqualFold(strFromMap(pm, "presence"), "online") {
				return true
			}
		}
		return false
	}
	if meshID != "" {
		if raw, ok := s.MeshPeers[meshID]; ok {
			return checkList(raw)
		}
		return false
	}
	for _, raw := range s.MeshPeers {
		if checkList(raw) {
			return true
		}
	}
	return false
}

// isCellOnlineByLeftTree reports whether the cell has a live connection to the mesh
// (proxy.reachable && proxy.mesh!="stopped") or mesh_peers presence=="online".
// A running local process (local.state=="running") alone does NOT count as online.
func isCellOnlineByLeftTree(localState string, hasLocal bool, ps status.ProxyStatus, hasPS bool, peerOnline bool) bool {
	_, _ = localState, hasLocal
	if hasPS && ps.Reachable && !strings.EqualFold(strings.TrimSpace(ps.Mesh), "stopped") {
		return true
	}
	if peerOnline {
		return true
	}
	return false
}

func observeSnapshotCells(s status.Snapshot) []observedCell {
	cellsErr := s.Errors != nil && strings.TrimSpace(s.Errors["cells"]) != ""
	stoppedByUser := map[string]bool{}
	if s.Attention != nil {
		for _, n := range s.Attention.StoppedByUser {
			stoppedByUser[strings.ToLower(strings.TrimSpace(n))] = true
		}
	}

	seen := map[string]bool{}
	var out []observedCell

	addCell := func(name, meshID, meshName, instanceID, harness string, localState string, hasLocal bool) {
		name = notify.SanitizeCellName(name)
		if name == "" && instanceID == "" {
			return
		}
		key := cellKeyFor(instanceID, name)
		if seen[key] {
			return
		}
		seen[key] = true

		ps, hasPS := matchProxyForCell(s, meshID, instanceID, name)
		sess, hasSess := hasLiveSessionForCell(s, meshID, instanceID, name)
		fl, hasFlow := hasLiveFlowForCell(s, meshID, name)

		effHarness := firstNonEmptyStr(harness, ps.Harness, sess.Harness, fl.Harness)
		effImpl := ps.Impl
		effMeshID := firstNonEmptyStr(meshID, ps.MeshID, sess.Mesh, fl.Mesh)
		effMeshName := firstNonEmptyStr(meshName, ps.MeshName)
		effInstanceID := firstNonEmptyStr(instanceID, ps.InstanceID, sess.InstanceID)
		progKey := normalizeProgramKey(firstNonEmptyStr(effHarness, effImpl))
		progName := displayProgramName(effHarness, effImpl)
		pullOnly := IsPullOnlyProgram(effHarness, effImpl, ps.DeliveryMode, ps.AutoWake)

		var startedAt time.Time
		if ps.StartedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, ps.StartedAt); err == nil {
				startedAt = t
			} else if t, err := time.Parse(time.RFC3339, ps.StartedAt); err == nil {
				startedAt = t
			}
		}

		state := CellStateUnknown
		reason := ""
		switch {
		case hasPS && ps.Reachable && ps.Bound && !strings.EqualFold(ps.Mesh, "stopped"):
			state = CellStateOnline
		case hasPS && ps.Reachable && strings.EqualFold(ps.Mesh, "stopped"):
			state = CellStateRunningDisconnected
			reason = TextReconnectReasonMeshStopped
		case hasPS && ps.Reachable && !ps.Bound:
			state = CellStateRunningDisconnected
			reason = TextReconnectReasonUnbound
		case (hasSess || hasFlow) && hasPS && !ps.Reachable && ps.Error == "stale":
			state = CellStateRunningDisconnected
			reason = TextReconnectReasonStale
		case hasSess || hasFlow:
			state = CellStateRunningDisconnected
			reason = TextReconnectReasonProxyDown
		case cellsErr:
			state = CellStateUnknown
		case hasPS && !ps.Reachable && (ps.Error == "stale" || ps.Error == "unreachable"):
			state = CellStateProgramClosed
		case hasLocal && (localState == "stopped" || localState == "stored" || localState == ""):
			state = CellStateProgramClosed
		default:
			state = CellStateUnknown
		}

		waiting := 0
		if hasPS && ps.UnreadCount > 0 {
			waiting = ps.UnreadCount
		}

		isUserStopped := stoppedByUser[strings.ToLower(name)] || (effInstanceID != "" && stoppedByUser[strings.ToLower(effInstanceID)])
		if !isUserStopped && s.RebootRecovery != nil {
			if s.RebootRecovery[name] == "stopped_by_user" || (effInstanceID != "" && s.RebootRecovery[effInstanceID] == "stopped_by_user") {
				isUserStopped = true
			}
		}

		peerOnline := meshPeerOnlineForCell(s, effMeshID, effInstanceID, name)
		leftTreeOnline := isCellOnlineByLeftTree(localState, hasLocal, ps, hasPS, peerOnline)

		out = append(out, observedCell{
			Key:            key,
			CellName:       name,
			MeshID:         effMeshID,
			MeshName:       effMeshName,
			InstanceID:     effInstanceID,
			Harness:        effHarness,
			Impl:           effImpl,
			DeliveryMode:   ps.DeliveryMode,
			AutoWake:       ps.AutoWake,
			ProgramKey:     progKey,
			Program:        progName,
			State:          state,
			StartedAt:      startedAt,
			Waiting:        waiting,
			Reason:         reason,
			PullOnly:       pullOnly,
			StoppedByUsr:   isUserStopped,
			LeftTreeOnline: leftTreeOnline,
		})
	}

	if m, ok := s.Cells.(map[string]any); ok {
		if list, ok := m["cells"].([]any); ok {
			for _, raw := range list {
				cm, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				loc, hasLocal := cm["local"].(map[string]any)
				if !hasLocal {
					continue
				}
				name := strFromMap(cm, "name", "cell")
				meshID := strFromMap(cm, "mesh_id", "mesh")
				meshName := strFromMap(cm, "mesh_name")
				iid := strFromMap(cm, "instance_id", "id")
				harness := strFromMap(cm, "harness", "program")
				localState := strings.ToLower(strFromMap(loc, "state"))
				addCell(name, meshID, meshName, iid, harness, localState, true)
			}
		}
	}

	// Include live proxies that weren't listed under s.Cells["cells"].
	proxyNames := make([]string, 0, len(s.Proxies))
	for name := range s.Proxies {
		proxyNames = append(proxyNames, name)
	}
	sort.Strings(proxyNames)
	for _, name := range proxyNames {
		ps := s.Proxies[name]
		effName := firstNonEmptyStr(ps.Cell, name)
		key := cellKeyFor(ps.InstanceID, effName)
		if seen[key] {
			continue
		}
		addCell(effName, ps.MeshID, ps.MeshName, ps.InstanceID, ps.Harness, "", false)
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].CellName) < strings.ToLower(out[j].CellName)
	})
	return out
}

// Observe inspects one Snapshot, updates cell states/timestamps, and emits at most one
// back-online or 60s timeout notice per restart cycle (combining simultaneous cells into one line).
func (w *reconnectWatcher) Observe(s status.Snapshot) *ReconnectNotice {
	if w == nil {
		return nil
	}
	now := w.nowFn()
	observed := observeSnapshotCells(s)

	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.primed {
		w.primed = true
		for _, obs := range observed {
			since := now
			if (obs.State == CellStateOnline || obs.LeftTreeOnline) && !obs.StartedAt.IsZero() {
				since = obs.StartedAt
			}
			// Never arm the timeout clock on the initial baseline snapshot: cells that were
			// already running before the app started must never trigger a false "didn't come back" notice.
			tc := &trackedCell{
				obs:   obs,
				since: since,
			}
			w.cells[obs.Key] = tc
		}
		return nil
	}

	var backOnline []observedCell
	var timedOut []observedCell

	present := make(map[string]bool, len(observed))
	for _, obs := range observed {
		present[obs.Key] = true
		tc, exists := w.cells[obs.Key]
		if !exists {
			since := now
			if (obs.State == CellStateOnline || obs.LeftTreeOnline) && !obs.StartedAt.IsZero() {
				since = obs.StartedAt
			}
			tc = &trackedCell{obs: obs, since: since}
			if obs.State == CellStateRunningDisconnected && !obs.StoppedByUsr && !obs.LeftTreeOnline {
				tc.sawRestart = true
				tc.programRunningAt = now
			}
			w.cells[obs.Key] = tc
			continue
		}

		prevState := tc.obs.State
		tc.obs = obs
		if obs.State != prevState {
			tc.since = now
			if obs.State == CellStateOnline && !obs.StartedAt.IsZero() && prevState != CellStateOnline {
				tc.since = now
			}
		}

		switch obs.State {
		case CellStateProgramClosed:
			if prevState == CellStateOnline && !obs.StoppedByUsr {
				tc.sawRestart = true
			}
			tc.programRunningAt = time.Time{}
			tc.backOnlineFired = false
			tc.timeoutFired = false
		case CellStateRunningDisconnected:
			// Anyone online by the left-tree green dot source is NEVER in the "didn't come back" notice.
			if obs.StoppedByUsr || obs.LeftTreeOnline {
				tc.sawRestart = false
				tc.programRunningAt = time.Time{}
				tc.timeoutFired = false
				break
			}
			if prevState == CellStateOnline || prevState == CellStateProgramClosed || prevState == CellStateUnknown {
				tc.sawRestart = true
				if tc.programRunningAt.IsZero() {
					tc.programRunningAt = now
				}
				tc.backOnlineFired = false
				tc.timeoutFired = false
			}
			if !tc.programRunningAt.IsZero() && !tc.timeoutFired && !obs.LeftTreeOnline && now.Sub(tc.programRunningAt) >= w.timeout {
				tc.timeoutFired = true
				timedOut = append(timedOut, obs)
			}
		case CellStateOnline:
			if tc.sawRestart && !tc.backOnlineFired {
				tc.backOnlineFired = true
				tc.sawRestart = false
				tc.timeoutFired = false
				tc.programRunningAt = time.Time{}
				backOnline = append(backOnline, obs)
			}
		case CellStateUnknown:
			// Keep existing restart clock intact across transient snapshot glitches.
		}
	}

	// Cells that vanished from the snapshot retain their tracked state until seen again or pruned.
	for key, tc := range w.cells {
		if !present[key] && tc.obs.State != CellStateUnknown {
			tc.obs.State = CellStateUnknown
			tc.since = now
		}
	}

	if !w.enabled {
		w.activeNotice = nil
		return nil
	}

	// Prioritize simultaneous timeout or back-online notice; combine multiple cells into ONE line.
	if len(timedOut) > 0 {
		msg, reason := formatTimeoutNotice(timedOut)
		w.noticeSeq++
		names := make([]string, 0, len(timedOut))
		targets := make([]ReconnectCellTarget, 0, len(timedOut))
		for _, c := range timedOut {
			names = append(names, c.CellName)
			targets = append(targets, ReconnectCellTarget{
				CellName:   c.CellName,
				MeshID:     c.MeshID,
				InstanceID: c.InstanceID,
			})
		}
		w.activeNotice = &ReconnectNotice{
			ID:           fmt.Sprintf("rc-%d", w.noticeSeq),
			Kind:         "timeout",
			Message:      msg,
			Reason:       reason,
			CanReconnect: true,
			ActionLabel:  TextReconnectConnectAgainBtn,
			Cells:        names,
			Targets:      targets,
			At:           now.UTC().Format(time.RFC3339),
		}
		cp := *w.activeNotice
		return &cp
	}

	if len(backOnline) > 0 {
		totalWaiting := 0
		names := make([]string, 0, len(backOnline))
		for _, c := range backOnline {
			names = append(names, c.CellName)
			if c.Waiting > 0 {
				totalWaiting += c.Waiting
			}
		}
		w.noticeSeq++
		w.activeNotice = &ReconnectNotice{
			ID:      fmt.Sprintf("rc-%d", w.noticeSeq),
			Kind:    "back_online",
			Message: formatBackOnlineNotice(backOnline),
			Waiting: totalWaiting,
			Cells:   names,
			At:      now.UTC().Format(time.RFC3339),
		}
		cp := *w.activeNotice
		return &cp
	}

	return nil
}

// ResetForReconnect re-arms the 60s timer after the user clicks [Connect again].
func (w *reconnectWatcher) ResetForReconnect(cellName, instanceID string) {
	if w == nil {
		return
	}
	now := w.nowFn()
	key := cellKeyFor(instanceID, cellName)
	w.mu.Lock()
	defer w.mu.Unlock()
	if tc, ok := w.cells[key]; ok {
		tc.sawRestart = true
		tc.programRunningAt = now
		tc.timeoutFired = false
		tc.backOnlineFired = false
	}
	if w.activeNotice != nil && w.activeNotice.Kind == "timeout" {
		if len(w.activeNotice.Cells) <= 1 {
			w.activeNotice = nil
		}
	}
}

// Dismiss clears the currently displayed notice without disabling future notices.
func (w *reconnectWatcher) Dismiss() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.activeNotice = nil
	w.mu.Unlock()
}

// SetEnabled persists the one-click notices toggle and clears any active banner when turned off.
func (w *reconnectWatcher) SetEnabled(on bool) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	w.enabled = on
	if !on {
		w.activeNotice = nil
	}
	dir := w.prefsDir
	w.mu.Unlock()
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	return saveReconnectNoticesEnabled(dir, on)
}

// View returns a thread-safe snapshot of all cell connectivity states and any active one-shot notice.
func (w *reconnectWatcher) View() ReconnectStatusView {
	if w == nil {
		return ReconnectStatusView{
			Enabled:      true,
			Cells:        []ReconnectCellView{},
			Capabilities: StatusLineCapabilities(),
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	cells := make([]ReconnectCellView, 0, len(w.cells))
	onlineCount := 0
	needsYou := 0
	for _, tc := range w.cells {
		obs := tc.obs
		if obs.State == CellStateOnline || obs.LeftTreeOnline {
			onlineCount++
		} else if !obs.StoppedByUsr && (tc.timeoutFired || obs.State == CellStateRunningDisconnected) {
			needsYou++
		}
		capInfo := programStatusSupport(obs.ProgramKey)
		cv := ReconnectCellView{
			Key:                 obs.Key,
			CellName:            obs.CellName,
			MeshID:              obs.MeshID,
			MeshName:            obs.MeshName,
			InstanceID:          obs.InstanceID,
			Program:             obs.Program,
			Harness:             obs.Harness,
			State:               obs.State,
			StateWord:           formatReconnectStateWord(obs.State),
			StateText:           formatReconnectStateText(obs.State, tc.since, obs.Program),
			Waiting:             obs.Waiting,
			WaitingText:         formatWaitingText(obs.Waiting),
			Reason:              obs.Reason,
			PullOnly:            obs.PullOnly,
			TimedOut:            tc.timeoutFired && !obs.LeftTreeOnline,
			CanReconnect:        obs.State != CellStateOnline && !obs.LeftTreeOnline && !obs.StoppedByUsr,
			StatusLineSupported: capInfo.Supported,
			StatusLineMechanism: capInfo.Mechanism,
			StatusLineHint:      capInfo.Hint,
		}
		if !tc.since.IsZero() {
			cv.Since = tc.since.UTC().Format(time.RFC3339)
		}
		if obs.PullOnly && obs.Waiting > 0 {
			cv.CopyPrompt = TextReconnectPullOnlyPrompt
			cv.CopyLabel = TextReconnectPullOnlyCopyLabel
		}
		if obs.ProgramKey == "claude" {
			meshLabel := firstNonEmptyStr(obs.MeshName, obs.MeshID)
			cv.StatusLine = FormatClaudeStatusLine(obs.CellName, meshLabel, obs.State, obs.Waiting)
		}
		cells = append(cells, cv)
	}
	sort.Slice(cells, func(i, j int) bool {
		return strings.ToLower(cells[i].CellName) < strings.ToLower(cells[j].CellName)
	})

	var noticeCopy *ReconnectNotice
	if w.enabled && w.activeNotice != nil {
		cp := *w.activeNotice
		cp.Cells = append([]string(nil), w.activeNotice.Cells...)
		cp.Targets = append([]ReconnectCellTarget(nil), w.activeNotice.Targets...)
		noticeCopy = &cp
	}

	return ReconnectStatusView{
		Enabled:      w.enabled,
		AllOnline:    len(cells) > 0 && onlineCount == len(cells),
		NeedsYou:     needsYou,
		TotalCells:   len(cells),
		ActiveNotice: noticeCopy,
		Cells:        cells,
		Capabilities: StatusLineCapabilities(),
	}
}

func (u *UI) reconnectWatcher() *reconnectWatcher {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.reconnect == nil {
		u.reconnect = newReconnectWatcher(u.statePrefsDir(), DefaultReconnectTimeout, time.Now)
	}
	return u.reconnect
}

func (u *UI) observeReconnect(s status.Snapshot) {
	if u == nil {
		return
	}
	notice := u.reconnectWatcher().Observe(s)
	if notice != nil && u.app != nil && u.app.Event != nil {
		u.app.Event.Emit("reconnect:update", u.reconnectWatcher().View())
	}
}

// GetReconnectStatus returns the live back-online watcher view for the WebView.
func (u *UI) GetReconnectStatus() ReconnectStatusView {
	if u == nil {
		return ReconnectStatusView{
			Enabled:      true,
			Cells:        []ReconnectCellView{},
			Capabilities: StatusLineCapabilities(),
		}
	}
	return u.reconnectWatcher().View()
}

// DismissReconnectNotice dismisses the active one-shot banner without turning off future notices.
func (u *UI) DismissReconnectNotice() ReconnectStatusView {
	if u == nil {
		return ReconnectStatusView{Enabled: true, Cells: []ReconnectCellView{}, Capabilities: StatusLineCapabilities()}
	}
	u.reconnectWatcher().Dismiss()
	return u.reconnectWatcher().View()
}

// SetReconnectNoticesEnabled toggles back-online / didn't-come-back notices on or off in one click.
func (u *UI) SetReconnectNoticesEnabled(on bool) ReconnectStatusView {
	if u == nil {
		return ReconnectStatusView{Enabled: on, Cells: []ReconnectCellView{}, Capabilities: StatusLineCapabilities()}
	}
	_ = u.reconnectWatcher().SetEnabled(on)
	return u.reconnectWatcher().View()
}

// isCellOnline reports whether the watched cell is currently online or running by the left-tree source.
func (w *reconnectWatcher) isCellOnline(cellName, meshID, instanceID string) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if instanceID != "" {
		if tc, ok := w.cells[strings.ToLower(strings.TrimSpace(instanceID))]; ok {
			if tc.obs.State == CellStateOnline || tc.obs.LeftTreeOnline {
				return true
			}
		}
	}
	for _, tc := range w.cells {
		if cellIdentityMatches(tc.obs.InstanceID, tc.obs.CellName, tc.obs.MeshID, instanceID, cellName, meshID) &&
			(tc.obs.State == CellStateOnline || tc.obs.LeftTreeOnline) {
			return true
		}
	}
	return false
}

// currentCellOnline is the fail-closed online guard for UI.ReconnectCell.
// It checks a live snapshot directly when available (so a cell that came up since
// the last cached snapshot does not trigger a spurious reconnect), falling back to
// the cached snapshot and watcher state only when no live taker is configured.
// If the live snapshot reports Errors["cells"], it returns a non-empty checkErr so
// the caller refuses to act.
func (u *UI) currentCellOnline(cellName, meshID, instanceID string) (bool, string) {
	if u == nil {
		return false, ""
	}
	u.mu.Lock()
	take := u.takeFn
	amdx := u.amdx
	snapPtr := u.snap
	u.mu.Unlock()

	if take == nil && (strings.TrimSpace(amdx.Bin) != "" || strings.TrimSpace(amdx.Script) != "") {
		take = status.Take
	}
	var checkSnap *status.Snapshot
	if take != nil {
		live := take(amdx)
		checkSnap = &live
	} else {
		checkSnap = snapPtr
	}

	if checkSnap != nil {
		if checkSnap.Errors != nil && strings.TrimSpace(checkSnap.Errors["cells"]) != "" {
			return false, "Couldn't check whether the cell is running. Try again."
		}
		for _, obs := range observeSnapshotCells(*checkSnap) {
			if !cellIdentityMatches(obs.InstanceID, obs.CellName, obs.MeshID, instanceID, cellName, meshID) {
				continue
			}
			if obs.State == CellStateOnline || obs.LeftTreeOnline {
				return true, ""
			}
		}
		if ps, ok := matchProxyForCell(*checkSnap, meshID, instanceID, cellName); ok {
			if ps.Reachable && !strings.EqualFold(strings.TrimSpace(ps.Mesh), "stopped") {
				return true, ""
			}
		}
		if take != nil {
			u.reconnectWatcher().Observe(*checkSnap)
			return false, ""
		}
	}
	return u.reconnectWatcher().isCellOnline(cellName, meshID, instanceID), ""
}

// ReconnectCell triggers [Connect again] for a local cell and re-arms its 60s reconnect timer.
func (u *UI) ReconnectCell(cellName, meshID, instanceID string) status.ActionResult {
	cellName = strings.TrimSpace(cellName)
	meshID = strings.TrimSpace(meshID)
	instanceID = strings.TrimSpace(instanceID)
	res := status.ActionResult{Action: "cell-reconnect", Cell: cellName}
	if err := status.ValidateCellName(cellName); err != nil {
		res.Status = status.ActionStatusError
		res.Summary = TextReconnectInvalidTarget
		res.Error = err.Error()
		return res
	}
	if meshID != "" && meshID != "standalone" {
		if err := status.ValidateMeshID(meshID); err != nil {
			res.Status = status.ActionStatusError
			res.Summary = TextReconnectInvalidTarget
			res.Error = err.Error()
			return res
		}
	}
	if instanceID != "" && !cli.MeshInsIDRE.MatchString(instanceID) {
		res.Status = status.ActionStatusError
		res.Summary = TextReconnectInvalidTarget
		res.Error = "invalid_instance_id"
		return res
	}

	// Fail-closed safety lock: never touch a cell that is already online/running
	// by the left-tree green dot source or live proxy check, or when cells cannot be read.
	online, checkErr := u.currentCellOnline(cellName, meshID, instanceID)
	if checkErr != "" {
		res.OK = false
		res.Status = status.ActionStatusError
		res.Error = "cells_unavailable"
		res.Summary = checkErr
		return res
	}
	if online {
		res.OK = false
		res.Status = status.ActionStatusError
		res.Error = "already_running"
		res.Summary = fmt.Sprintf("%s is already running — nothing was changed.", notify.SanitizeCellName(cellName))
		return res
	}

	u.reconnectWatcher().ResetForReconnect(cellName, instanceID)
	target := status.CellTarget{
		Name:   cellName,
		MeshID: meshID,
	}
	if u.reconnectCellFn != nil {
		out := u.reconnectCellFn(target)
		if out.OK {
			u.refresh()
		}
		return out
	}
	bulk := u.StartCells([]status.CellTarget{target})
	if bulk.Succeeded > 0 || bulk.NeedsUser > 0 {
		res.OK = true
		res.Status = status.ActionStatusOK
		res.Summary = fmt.Sprintf(TextReconnectSummaryConnectedFmt, notify.SanitizeCellName(cellName))
		return res
	}
	res.Status = status.ActionStatusError
	res.Summary = fmt.Sprintf(TextReconnectSummaryNeedStart, notify.SanitizeCellName(cellName))
	if len(bulk.Items) > 0 && bulk.Items[0].Error != "" {
		res.Error = bulk.Items[0].Error
		if (res.Error == errAgainNoProgram.Error() || res.Error == errAgainNoFolder.Error()) && bulk.Items[0].Summary != "" {
			res.Summary = bulk.Items[0].Summary
		}
		if res.Error == errMacReducedIsolationRequired.Error() {
			consentMesh := meshID
			if consentMesh == "" {
				consentMesh = strings.TrimSpace(bulk.Items[0].MeshID)
			}
			if consentMesh != "" && consentMesh != "standalone" {
				res.Data = map[string]any{
					"mesh_id":               consentMesh,
					"mac_consent_mesh_id":   consentMesh,
					"mac_consent_cell_name": cellName,
				}
			}
		}
	}
	return res
}

const (
	defaultCellRestartWaitTimeout  = 15 * time.Second
	defaultCellRestartPollInterval = 200 * time.Millisecond
)

func (u *UI) resolveRestartMesh(cellName, meshID, instanceID string) (string, error) {
	mesh := strings.TrimSpace(meshID)
	snap := u.currentSnapshot()
	localCells := extractLocalCells(snap.Cells)
	// A caller's "standalone" means the standalone cell: never turn it into a mesh cell of the same name.
	if mesh == "standalone" {
		if _, ok := sidebarCellMesh(localCells, cellName, launch.StandaloneMeshDir, instanceID); !ok {
			return "", errors.New(SidebarLaunchTwinErr)
		}
		return "standalone", nil
	}
	if mesh != "" {
		return mesh, nil
	}
	// Empty mesh: resolve unambiguously from snapshot first, then CellsBack(). Never pick the first twin.
	resolved, ok := sidebarCellMesh(localCells, cellName, "", instanceID)
	if !ok {
		return "", errors.New(SidebarLaunchTwinErr)
	}
	if resolved != "" {
		return resolved, nil
	}
	var matches []CellBack
	for _, b := range u.CellsBack() {
		if b.Name == cellName && (instanceID == "" || b.Cell == instanceID) {
			matches = append(matches, b)
		}
	}
	if len(matches) > 1 {
		return "", errors.New(SidebarLaunchTwinErr)
	}
	if len(matches) == 1 {
		if matches[0].home == "" {
			return "standalone", nil
		}
		return matches[0].home, nil
	}
	return "", nil
}

// preflightRestartCell checks before stopping a running cell that it can actually be started again:
// macOS reduced-isolation consent, known program, existing folder, and runnable launcher/chat state.
// Returns nil when safe to stop and restart; otherwise returns an ActionResult with Data["stopped"]=false.
func (u *UI) preflightRestartCell(cellName, meshID, instanceID string) *status.ActionResult {
	mesh := strings.TrimSpace(meshID)
	if mesh == "standalone" {
		mesh = ""
	}
	fail := func(errCode, summary string, extra map[string]any) *status.ActionResult {
		data := map[string]any{"stopped": false}
		for k, v := range extra {
			data[k] = v
		}
		return &status.ActionResult{
			Action:  "cell-restart",
			Cell:    cellName,
			OK:      false,
			Status:  status.ActionStatusError,
			Error:   errCode,
			Summary: summary,
			Data:    data,
		}
	}

	var matches []CellBack
	for _, b := range u.CellsBack() {
		if b.Name != cellName || b.home != mesh {
			continue
		}
		if instanceID != "" && b.Cell != "" && b.Cell != instanceID {
			continue
		}
		matches = append(matches, b)
	}
	if len(matches) > 1 {
		return fail("ambiguous_cell", SidebarLaunchTwinErr, nil)
	}
	if len(matches) == 0 {
		return fail("unknown_cell", fmt.Sprintf("Can't restart %s because this app doesn't know how to start it again.", notify.SanitizeCellName(cellName)), nil)
	}

	b := matches[0]
	if b.Kind == backTerminal {
		if u.currentGOOS() == "darwin" {
			harnessKey := macTerminalHarnessKey(b)
			if harnessKey == "" {
				return fail(errAgainNoProgram.Error(), status.TextOpenAgainNoProgram, nil)
			}
			workDir, noFolder := u.cellStartFolder(harnessKey, b.Folder, cellName, mesh, b.Cell)
			if noFolder != "" {
				return fail(errAgainNoFolder.Error(), noFolder, nil)
			}
			if isMacMeshCell("darwin", mesh) && !u.HasMacReducedIsolationConsent(mesh, cellName) {
				return fail(errMacReducedIsolationRequired.Error(), MacReducedIsolationConsentBody, map[string]any{
					"mesh_id":               mesh,
					"mac_consent_mesh_id":   mesh,
					"mac_consent_cell_name": cellName,
				})
			}
			if u.launchCellFn == nil && u.reconnectCellFn == nil {
				planReq := SidebarCellExecRequest{
					CellName:   cellName,
					MeshID:     mesh,
					InstanceID: b.Cell,
					HarnessKey: harnessKey,
					WorkDir:    workDir,
					LocalLogin: harnessKey == "claude" && macTerminalLocalLogin(b, mesh),
				}
				plan, planErr := u.planSidebarCellLaunch(planReq)
				if planErr != nil {
					return fail("launch_failed", fmt.Sprintf(SidebarLaunchFailedFmt, cellName, planErr), nil)
				}
				if checkErr := u.checkSidebarCellStart(context.Background(), plan, planReq); checkErr != nil {
					msg := strings.TrimPrefix(strings.TrimSpace(checkErr.Error()), "a4sx: ")
					if !strings.Contains(msg, "didn't start:") {
						msg = fmt.Sprintf(SidebarLaunchFailedFmt, cellName, checkErr)
					}
					return fail("launch_failed", msg, nil)
				}
			}
		} else if u.reconnectCellFn == nil {
			return fail("terminal_managed", "It runs in a terminal. Open it there; the side panel shows how.", nil)
		}
	} else if b.State == chatClosed {
		return fail("chat_closed", "Its chat isn't open. Open it first.", nil)
	}
	return nil
}

func (u *UI) waitUntilCellOffline(cellName, meshID, instanceID string, timeout, interval time.Duration) (bool, string) {
	if timeout <= 0 {
		timeout = defaultCellRestartWaitTimeout
	}
	if interval <= 0 {
		interval = defaultCellRestartPollInterval
	}
	deadline := time.Now().Add(timeout)
	for {
		online, checkErr := u.currentCellOnline(cellName, meshID, instanceID)
		if !online && checkErr == "" {
			return true, ""
		}
		if time.Now().After(deadline) {
			return false, checkErr
		}
		time.Sleep(interval)
	}
}

// RestartCell safely restarts a local cell from Diagnostics > Advanced:
// 1. Resolves the cell's real mesh if omitted.
// 2. Runs all start preflight checks (macOS reduced-isolation consent, known program, existing folder, launcher) BEFORE stopping.
// 3. Stops the cell and waits (bounded, default 15s) until it is genuinely offline.
// 4. Starts it via ReconnectCell; if that still reports already_running, waits again and retries once.
func (u *UI) RestartCell(cellName, meshID, instanceID string) status.ActionResult {
	cellName = strings.TrimSpace(cellName)
	meshID = strings.TrimSpace(meshID)
	instanceID = strings.TrimSpace(instanceID)
	safeName := notify.SanitizeCellName(cellName)
	res := status.ActionResult{Action: "cell-restart", Cell: cellName}
	if err := status.ValidateCellName(cellName); err != nil {
		res.Status = status.ActionStatusError
		res.Summary = TextReconnectInvalidTarget
		res.Error = err.Error()
		res.Data = map[string]any{"stopped": false}
		return res
	}
	if meshID != "" && meshID != "standalone" {
		if err := status.ValidateMeshID(meshID); err != nil {
			res.Status = status.ActionStatusError
			res.Summary = TextReconnectInvalidTarget
			res.Error = err.Error()
			res.Data = map[string]any{"stopped": false}
			return res
		}
	}
	if instanceID != "" && !cli.MeshInsIDRE.MatchString(instanceID) {
		res.Status = status.ActionStatusError
		res.Summary = TextReconnectInvalidTarget
		res.Error = "invalid_instance_id"
		res.Data = map[string]any{"stopped": false}
		return res
	}

	resolvedMesh, resolveErr := u.resolveRestartMesh(cellName, meshID, instanceID)
	if resolveErr != nil {
		res.Status = status.ActionStatusError
		res.Error = "ambiguous_cell"
		res.Summary = resolveErr.Error()
		res.Data = map[string]any{"stopped": false}
		return res
	}
	if pre := u.preflightRestartCell(cellName, resolvedMesh, instanceID); pre != nil {
		return *pre
	}

	stopMesh := resolvedMesh
	if stopMesh == "" {
		stopMesh = "standalone"
	}
	stopRes := u.StopCellInMesh(cellName, stopMesh)
	if !stopRes.OK {
		reason := strings.TrimSpace(stopRes.Summary)
		if reason == "" {
			reason = strings.TrimSpace(stopRes.Error)
		}
		if reason == "" {
			reason = "Couldn't stop the cell."
		}
		res.Status = status.ActionStatusError
		res.Error = stopRes.Error
		if res.Error == "" {
			res.Error = "stop_failed"
		}
		res.Summary = fmt.Sprintf("Couldn't restart %s: %s", safeName, reason)
		res.Data = map[string]any{"stopped": false}
		return res
	}

	waitTimeout := u.restartWaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultCellRestartWaitTimeout
	}
	pollInterval := u.restartPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultCellRestartPollInterval
	}

	reconnectMesh := resolvedMesh
	if reconnectMesh == "standalone" {
		reconnectMesh = ""
	}
	offline, checkErr := u.waitUntilCellOffline(cellName, reconnectMesh, instanceID, waitTimeout, pollInterval)
	if !offline {
		reason := "it didn't finish shutting down in time."
		if checkErr != "" {
			reason = checkErr
		}
		res.Status = status.ActionStatusError
		res.Error = "stop_timeout"
		res.Summary = fmt.Sprintf("Stopped %s, but %s Press Start to bring it back.", safeName, reason)
		res.Data = map[string]any{"stopped": true, "mesh_id": reconnectMesh}
		return res
	}

	startRes := u.ReconnectCell(cellName, reconnectMesh, instanceID)
	if !startRes.OK && startRes.Error == "already_running" {
		if retryOffline, _ := u.waitUntilCellOffline(cellName, reconnectMesh, instanceID, waitTimeout, pollInterval); retryOffline {
			startRes = u.ReconnectCell(cellName, reconnectMesh, instanceID)
		}
	}

	if startRes.OK {
		res.OK = true
		res.Status = status.ActionStatusOK
		res.Summary = fmt.Sprintf("Restarted %s.", safeName)
		res.Data = map[string]any{"stopped": true, "mesh_id": reconnectMesh}
		return res
	}

	reason := strings.TrimSpace(startRes.Summary)
	if reason == "" {
		reason = strings.TrimSpace(startRes.Error)
	}
	if reason == "" {
		reason = "Couldn't start it again."
	}
	data := map[string]any{"stopped": true, "mesh_id": reconnectMesh}
	for k, v := range startRes.Data {
		data[k] = v
	}
	res.Status = status.ActionStatusError
	res.Error = startRes.Error
	res.Summary = fmt.Sprintf("Stopped %s, but couldn't start it again: %s", safeName, reason)
	res.Data = data
	return res
}

// reconnectTrayOverride adapts the tray dot/tooltip for Point 3 ("everything online / one needs you").
func (u *UI) reconnectTrayOverride(st, tip string) (string, string) {
	if u == nil {
		return st, tip
	}
	view := u.reconnectWatcher().View()
	if view.TotalCells == 0 {
		return st, tip
	}
	if view.Enabled && view.ActiveNotice != nil && view.ActiveNotice.Kind == "timeout" {
		if len(view.ActiveNotice.Cells) == 1 {
			return "warn", truncateUTF16(fmt.Sprintf(TextReconnectTrayDidntComeBackFmt, appName, notify.SanitizeCellName(view.ActiveNotice.Cells[0])), maxTrayTooltipUTF16)
		}
		return "warn", truncateUTF16(fmt.Sprintf(TextReconnectTrayNeedsYouFmt, appName, len(view.ActiveNotice.Cells)), maxTrayTooltipUTF16)
	}
	if view.NeedsYou > 0 && st == "ok" {
		return "warn", truncateUTF16(fmt.Sprintf(TextReconnectTrayNeedsYouFmt, appName, view.NeedsYou), maxTrayTooltipUTF16)
	}
	if view.AllOnline && st == "ok" {
		if view.TotalCells == 1 {
			return "ok", truncateUTF16(fmt.Sprintf(TextReconnectTrayOneOnlineFmt, appName), maxTrayTooltipUTF16)
		}
		return "ok", truncateUTF16(fmt.Sprintf(TextReconnectTrayAllOnlineFmt, appName, view.TotalCells), maxTrayTooltipUTF16)
	}
	return st, tip
}
