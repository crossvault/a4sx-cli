package proxy

// Shared per-pair auto-wake slow-down brake .
//
// ONE shared component in internal/proxy/ usable by OpenCode, Codex, Grok, Cursor, and Antigravity:
//   1. Per-PAIR ping-pong counting: counts ONLY when this chat is woken by a message from peer P
//      after this chat has itself sent something to P since the last wake-up by P. Other messages
//      do NOT count.
//   2. Threshold (> 30 in 10m per pair P by default): once a pair P exceeds limit ping-pong
//      wake-ups in window, messages from P wake this chat only every slowInterval (10m) — one
//      coalesced wake-up for everything from P that waits. All other senders wake at once.
//      Nothing is ever dropped or refused.
//   3. Auto-recovery (no 24-hour rule): returns to normal by itself when the pair is quiet for
//      30 minutes (< 3 such wake-ups) OR when a person writes in the chat.
//   4. One line at the cell / in /v1/status, NOTHING into the chat:
//        "This chat and «{peer}» keep answering each other. Messages from «{peer}» now arrive every 10 minutes."
//      Button: "Deliver now" (one immediate wake-up; brake stays active).
//      Switch: "Slow down endless replies" (ON by default, per cell).
//   5. Security & durability:
//      - Waiting messages stay in the durable inbox; the person is told once per transition.
//      - What a person typed is never slowed.
//      - Neither the other chat nor a proxy restart can reset the count (canonical peer keys,
//        atomic private 0600 persistence via fsx.WritePrivateReplace, symlink refusal).
//   6. Coalescing: while a wake is in flight, no second wake-up fires; when done, one wake-up
//      covers everything that came in meanwhile.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	WakeBrakeDefaultLimit            = 30
	WakeBrakeDefaultWindow           = 10 * time.Minute
	WakeBrakeDefaultUnattendedLimit  = 120
	WakeBrakeDefaultUnattendedWindow = time.Hour
	WakeBrakeDefaultHumanSilent      = 15 * time.Minute
	WakeBrakeDefaultSlowInterval     = 10 * time.Minute
	WakeBrakeDefaultQuietWindow      = 30 * time.Minute
	WakeBrakeDefaultQuietMax         = 3 // fewer than 3 wake-ups in 30m => recover

	wakeBrakeReasonPair       = "pair"
	wakeBrakeReasonUnattended = "unattended"

	// The exact texts.
	WakeBrakeReasonFmt     = "This chat and \u00ab%s\u00bb keep answering each other. Messages from \u00ab%s\u00bb now arrive every 10 minutes."
	WakeBrakeDeliverNowLbl = "Deliver now"
	WakeBrakeSwitchLbl     = "Slow down endless replies"

	// Optional env overrides (default: ON, 30 / 10m).
	WakeBrakeDisableEnv   = "A4SX_WAKE_BRAKE"
	WakeBrakeLimitEnv     = "A4SX_WAKE_BRAKE_LIMIT"
	WakeBrakeWindowMinEnv = "A4SX_WAKE_BRAKE_WINDOW_MIN"

	wakeBrakeStateVersion = 1
	wakeBrakeMaxPeers     = 256
	wakeBrakeMaxFileBytes = 512 * 1024
)

var (
	ErrWakeBrakeSymlink       = errors.New("wake_brake_symlink_refused")
	ErrWakeBrakeDirNotPrivate = errors.New("wake_brake_dir_not_private")
)

// WakeBrakeConfig configures a WakeBrake instance.
type WakeBrakeConfig struct {
	Enabled          bool
	Limit            int           // ping-pong wake-ups allowed per window before slowing (0 = disabled)
	Window           time.Duration // rolling window for counting ping-pong wakes (0 = disabled)
	UnattendedLimit  int           // per-partner unattended reply-chain wakes allowed per UnattendedWindow (default 120)
	UnattendedWindow time.Duration // rolling window for unattended reply-chain counting (default 1h)
	HumanSilentMin   time.Duration // human silence required before unattended counting activates (default 15m)
	CountOnly        bool          // true for Claude Code: count only, DO NOT slow
	SlowInterval     time.Duration // interval between coalesced wakes while slowed (default 10m)
	QuietWindow      time.Duration // quiet duration required for automatic recovery (default 30m)
	QuietMax         int           // recover if wakes in QuietWindow < QuietMax (default 3)
	StatePath        string        // private 0600 JSON path; empty = in-memory only
	Clock            func() time.Time
	OnEvent          func(ev string, kv ...any)
}

// DefaultWakeBrakeConfig returns the default config (ON, 30 ping-pong wakes / 10m, 120 unattended wakes / 1h).
func DefaultWakeBrakeConfig() WakeBrakeConfig {
	return WakeBrakeConfig{
		Enabled:          true,
		Limit:            WakeBrakeDefaultLimit,
		Window:           WakeBrakeDefaultWindow,
		UnattendedLimit:  WakeBrakeDefaultUnattendedLimit,
		UnattendedWindow: WakeBrakeDefaultUnattendedWindow,
		HumanSilentMin:   WakeBrakeDefaultHumanSilent,
		SlowInterval:     WakeBrakeDefaultSlowInterval,
		QuietWindow:      WakeBrakeDefaultQuietWindow,
		QuietMax:         WakeBrakeDefaultQuietMax,
	}
}

// WakeBrakeDirFromAttachDir maps <state>/a4sx/attach -> <state>/a4sx/wake_brake.
// When attachDir does not end in "attach" (e.g. an isolated test dir), it uses <attachDir>/wake_brake.
func WakeBrakeDirFromAttachDir(attachDir string) string {
	clean := filepath.Clean(strings.TrimSpace(attachDir))
	if clean == "" || clean == "." {
		return ""
	}
	if strings.EqualFold(filepath.Base(clean), "attach") {
		return filepath.Join(filepath.Dir(clean), "wake_brake")
	}
	return filepath.Join(clean, "wake_brake")
}

// WakeBrakeStatePath returns <wakeBrakeDir>/<cellID>.json or "" if invalid.
func WakeBrakeStatePath(attachDir, cellID string) string {
	dir := WakeBrakeDirFromAttachDir(attachDir)
	if dir == "" || !AttachIIDRe.MatchString(cellID) {
		return ""
	}
	return filepath.Join(dir, cellID+".json")
}

// WakeDecision is the result of evaluating an inbound automatic wake for a sender pair.
type WakeDecision struct {
	Allow                bool          // true: fire one wake now (covers everything waiting)
	Slowed               bool          // true: this sender pair is currently slowed
	JustSlowed           bool          // true: this call transitioned the pair into slowed state (log once; NO chat message)
	Coalesced            bool          // true: another wake is currently in flight; saved for one follow-up wake
	WaitDuration         time.Duration // when !Allow && Slowed, wait duration until NextWakeAt
	NextWakeAt           time.Time     // next allowed wake time while slowed
	Peer                 string        // sanitized display label for the sender
	PeerKey              string        // canonical lowercase key for the sender
	Reason               string        // verbatim slow-down sentence when Slowed
	SlowedReason         string        // "pair" or "unattended" when Slowed
	WakesInWin           int           // active rule wake count in the current window
	UnattendedWakesInWin int           // per-partner unattended reply-chain wake count in the 1h window
}

// WakePending describes a queued/waiting wake claimed for immediate or scheduled delivery.
type WakePending struct {
	PeerKey string
	Peer    string
	MsgID   string
	Ref     string
}

// WakeBrakePeerStatus is the status snapshot for a single slowed sender pair.
type WakeBrakePeerStatus struct {
	Peer          string `json:"peer"`
	Reason        string `json:"reason"`
	NextWakeAt    string `json:"next_wake_at"`
	WakesInWindow int    `json:"wakes_in_window"`
	Pending       bool   `json:"pending"`
}

// WakeBrakeStatus is the structured snapshot exposed in GET /v1/status.
type WakeBrakeStatus struct {
	Enabled         bool                  `json:"enabled"`
	State           string                `json:"state"` // "normal" or "slowed"
	Limit           int                   `json:"limit"`
	WindowMin       int                   `json:"window_min"`
	SlowIntervalMin int                   `json:"slow_interval_min"`
	DeliverNowLabel string                `json:"deliver_now_label"`
	SwitchLabel     string                `json:"switch_label"`
	SlowedPeers     []WakeBrakePeerStatus `json:"slowed_peers"`
	Peer            string                `json:"peer,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	NextWakeAt      string                `json:"next_wake_at,omitempty"`
	WakesInWindow   int                   `json:"wakes_in_window,omitempty"`
}

// ToPyObj renders WakeBrakeStatus as a deterministic pyjson.Obj for /v1/status.
func (s WakeBrakeStatus) ToPyObj() pyjson.Obj {
	peers := make([]any, 0, len(s.SlowedPeers))
	for _, sp := range s.SlowedPeers {
		peers = append(peers, pyjson.Obj{
			{K: "peer", V: sp.Peer},
			{K: "reason", V: sp.Reason},
			{K: "next_wake_at", V: sp.NextWakeAt},
			{K: "wakes_in_window", V: sp.WakesInWindow},
			{K: "pending", V: sp.Pending},
		})
	}
	obj := pyjson.Obj{
		{K: "enabled", V: s.Enabled},
		{K: "state", V: s.State},
		{K: "limit", V: s.Limit},
		{K: "window_min", V: s.WindowMin},
		{K: "slow_interval_min", V: s.SlowIntervalMin},
		{K: "deliver_now_label", V: s.DeliverNowLabel},
		{K: "switch_label", V: s.SwitchLabel},
		{K: "slowed_peers", V: peers},
	}
	if s.Peer != "" {
		obj = append(obj,
			pyjson.KV{K: "peer", V: s.Peer},
			pyjson.KV{K: "reason", V: s.Reason},
			pyjson.KV{K: "next_wake_at", V: s.NextWakeAt},
			pyjson.KV{K: "wakes_in_window", V: s.WakesInWindow},
		)
	}
	return obj
}

type wakeBrakePeerState struct {
	Peer              string      `json:"peer"`
	SentSinceLastWake bool        `json:"sent_since_last_wake,omitempty"`
	PingPongWakes     []time.Time `json:"ping_pong_wakes,omitempty"`
	UnattendedWakes   []time.Time `json:"unattended_wakes,omitempty"`
	Slowed            bool        `json:"slowed,omitempty"`
	SlowedReason      string      `json:"slowed_reason,omitempty"`
	SlowedAt          time.Time   `json:"slowed_at,omitempty"`
	SlowWakes         []time.Time `json:"slow_wakes,omitempty"`
	NextWakeAt        time.Time   `json:"next_wake_at,omitempty"`
	Pending           bool        `json:"pending,omitempty"`
	PendingMsgID      string      `json:"pending_msg_id,omitempty"`
	PendingRef        string      `json:"pending_ref,omitempty"`
	LastActivityAt    time.Time   `json:"last_activity_at,omitempty"`
}

type wakeBrakeDoc struct {
	V                int                            `json:"v"`
	LastHumanMsgID   string                         `json:"last_human_msg_id,omitempty"`
	LastHumanMs      int64                          `json:"last_human_ms,omitempty"`
	LastWakeMs       int64                          `json:"last_wake_ms,omitempty"`
	SentAnySinceWake bool                           `json:"sent_any_since_wake,omitempty"`
	Peers            map[string]*wakeBrakePeerState `json:"peers,omitempty"`
}

// WakeBrake is a thread-safe, restart-durable per-pair and per-partner auto-wake slow-down brake.
type WakeBrake struct {
	mu               sync.Mutex
	enabled          bool
	limit            int
	window           time.Duration
	unattendedLimit  int
	unattendedWindow time.Duration
	humanSilentMin   time.Duration
	countOnly        bool
	slowInterval     time.Duration
	quietWindow      time.Duration
	quietMax         int
	statePath        string
	clock            func() time.Time
	onEvent          func(ev string, kv ...any)

	doc wakeBrakeDoc

	// Ephemeral in-flight coalescing state (not persisted; resets cleanly on restart).
	inFlight                bool
	inFlightKey             string
	inFlightAdded           bool // true if inFlight appended a timestamp to PingPongWakes
	inFlightUnattendedAdded bool // true if inFlight appended a timestamp to UnattendedWakes
	inFlightSlowed          bool // true if inFlight appended a timestamp to SlowWakes
	inFlightPrevTS          bool // prior SentSinceLastWake value for rollback on failed wake
	inFlightPrevSentAny     bool // prior SentAnySinceWake value for rollback on failed wake
	coalesceOrder           []string
	coalesceSet             map[string]bool
}

// NewWakeBrake creates a WakeBrake, loading any persisted state from cfg.StatePath.
// If the state file is missing, it starts clean. If it is corrupt (invalid JSON), it starts
// fresh and logs a warning event rather than crashing proxy startup.
// Symlinks or non-regular files are strictly refused (error returned).
func NewWakeBrake(cfg WakeBrakeConfig) (*WakeBrake, error) {
	if cfg.SlowInterval <= 0 {
		cfg.SlowInterval = WakeBrakeDefaultSlowInterval
	}
	if cfg.QuietWindow <= 0 {
		cfg.QuietWindow = WakeBrakeDefaultQuietWindow
	}
	if cfg.QuietMax <= 0 {
		cfg.QuietMax = WakeBrakeDefaultQuietMax
	}
	if cfg.UnattendedWindow <= 0 {
		cfg.UnattendedWindow = WakeBrakeDefaultUnattendedWindow
	}
	if cfg.HumanSilentMin <= 0 {
		cfg.HumanSilentMin = WakeBrakeDefaultHumanSilent
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	b := &WakeBrake{
		enabled:          cfg.Enabled,
		limit:            cfg.Limit,
		window:           cfg.Window,
		unattendedLimit:  cfg.UnattendedLimit,
		unattendedWindow: cfg.UnattendedWindow,
		humanSilentMin:   cfg.HumanSilentMin,
		countOnly:        cfg.CountOnly,
		slowInterval:     cfg.SlowInterval,
		quietWindow:      cfg.QuietWindow,
		quietMax:         cfg.QuietMax,
		statePath:        cfg.StatePath,
		clock:            cfg.Clock,
		onEvent:          cfg.OnEvent,
		doc: wakeBrakeDoc{
			V:     wakeBrakeStateVersion,
			Peers: map[string]*wakeBrakePeerState{},
		},
		coalesceSet: map[string]bool{},
	}
	if b.statePath != "" {
		if err := b.loadLocked(); err != nil {
			if errors.Is(err, ErrWakeBrakeSymlink) {
				return nil, err
			}
			// Corrupt JSON: keep brake active with fresh state and emit one warning.
			b.doc = wakeBrakeDoc{V: wakeBrakeStateVersion, Peers: map[string]*wakeBrakePeerState{}}
			b.emit("wake_brake_state_reset", "reason", "corrupt")
		}
	}
	if b.doc.LastHumanMs == 0 {
		b.doc.LastHumanMs = b.now().UnixMilli()
	}
	return b, nil
}

// WakeBrakeConfigFromEnvMap parses optional env overrides while keeping defaults ON (30 / 10m).
func WakeBrakeConfigFromEnvMap(env map[string]string, statePath string, onEvent func(string, ...any)) WakeBrakeConfig {
	cfg := DefaultWakeBrakeConfig()
	cfg.StatePath = statePath
	cfg.OnEvent = onEvent
	if strings.TrimSpace(env[WakeBrakeDisableEnv]) == "0" {
		cfg.Enabled = false
	}
	if s := strings.TrimSpace(env[WakeBrakeLimitEnv]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			cfg.Limit = n
			if n == 0 {
				cfg.Enabled = false
			}
		}
	}
	if s := strings.TrimSpace(env[WakeBrakeWindowMinEnv]); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			cfg.Window = time.Duration(n) * time.Minute
			if n == 0 {
				cfg.Enabled = false
			}
		}
	}
	return cfg
}

func (b *WakeBrake) now() time.Time {
	return b.clock().UTC()
}

func (b *WakeBrake) emit(ev string, kv ...any) {
	if b.onEvent != nil {
		b.onEvent(ev, kv...)
	}
}

func (b *WakeBrake) isActiveLocked() bool {
	return b.enabled && b.limit > 0 && b.window > 0
}

func (b *WakeBrake) isUnattendedActiveLocked() bool {
	return b.enabled && b.unattendedLimit > 0 && b.unattendedWindow > 0
}

func (b *WakeBrake) isHumanSilentLocked(now time.Time) bool {
	if b.humanSilentMin <= 0 || b.doc.LastHumanMs <= 0 {
		return true
	}
	lastHuman := time.UnixMilli(b.doc.LastHumanMs).UTC()
	return !now.Before(lastHuman.Add(b.humanSilentMin))
}

// NeedsHumanCheck reports whether any peer currently has ping-pong/unattended wakes, is slowed,
// or this cell has sent a message since its last wake, avoiding unnecessary harness API reads
// during completely idle/one-way traffic.
func (b *WakeBrake) NeedsHumanCheck() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.doc.SentAnySinceWake {
		return true
	}
	for _, ps := range b.doc.Peers {
		if ps.Slowed || len(ps.PingPongWakes) > 0 || len(ps.UnattendedWakes) > 0 {
			return true
		}
	}
	return false
}

// Configure updates live per-cell settings without restarting the proxy.
func (b *WakeBrake) Configure(enabled bool, limit int, window time.Duration) {
	b.mu.Lock()
	b.enabled = enabled
	b.limit = limit
	b.window = window
	b.mu.Unlock()
}

// normalizeBrakePeer canonicalizes a peer label into a stable case-insensitive key plus
// a safe display string (no mesh suffix, no guillemets/control chars, max 64 chars).
// Ensures a remote peer cannot dodge the brake via casing, whitespace, or mesh suffixes.
func normalizeBrakePeer(raw string) (key, display string) {
	s := strings.TrimSpace(raw)
	if base, _, ok := strings.Cut(s, " ("); ok {
		s = base
	}
	s = attachFromDropRe.ReplaceAllString(s, "")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "unknown", "unknown"
	}
	return strings.ToLower(s), s
}

func (b *WakeBrake) reasonFor(peer string) string {
	if b.slowInterval == 10*time.Minute {
		return fmt.Sprintf(WakeBrakeReasonFmt, peer, peer)
	}
	mins := int(b.slowInterval / time.Minute)
	if mins < 1 {
		mins = 1
	}
	return fmt.Sprintf("This chat and \u00ab%s\u00bb keep answering each other. Messages from \u00ab%s\u00bb now arrive every %d minutes.", peer, peer, mins)
}

func (b *WakeBrake) reasonForPeerLocked(ps *wakeBrakePeerState) string {
	if ps != nil && ps.SlowedReason == wakeBrakeReasonUnattended {
		return strings.ReplaceAll(WakeBrakeUnattendedReasonText, "{p}", ps.Peer)
	}
	peer := ""
	if ps != nil {
		peer = ps.Peer
	}
	return b.reasonFor(peer)
}

func (b *WakeBrake) wakesInWindowLocked(ps *wakeBrakePeerState) int {
	if ps == nil {
		return 0
	}
	if ps.SlowedReason == wakeBrakeReasonUnattended {
		return len(ps.UnattendedWakes)
	}
	return len(ps.PingPongWakes)
}

func (b *WakeBrake) peerLocked(key, display string) *wakeBrakePeerState {
	if b.doc.Peers == nil {
		b.doc.Peers = map[string]*wakeBrakePeerState{}
	}
	ps := b.doc.Peers[key]
	if ps == nil {
		b.evictIdlePeersLocked()
		ps = &wakeBrakePeerState{Peer: display}
		b.doc.Peers[key] = ps
	} else if ps.Peer == "" && display != "" {
		ps.Peer = display
	}
	return ps
}

func (b *WakeBrake) evictIdlePeersLocked() {
	if len(b.doc.Peers) < wakeBrakeMaxPeers {
		return
	}
	var oldestKey string
	var oldestAt time.Time
	for k, ps := range b.doc.Peers {
		if ps.Slowed || ps.Pending {
			continue
		}
		if oldestKey == "" || ps.LastActivityAt.Before(oldestAt) {
			oldestKey = k
			oldestAt = ps.LastActivityAt
		}
	}
	if oldestKey != "" {
		delete(b.doc.Peers, oldestKey)
	}
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return nil
	}
	keep := ts[:0]
	for _, t := range ts {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	out := make([]time.Time, len(keep))
	copy(out, keep)
	return out
}

// pruneAndRecoverLocked prunes expired window entries and automatically recovers any slowed pair
// that has been quiet for quietWindow (fewer than quietMax wake-ups). Returns true if state changed.
func (b *WakeBrake) pruneAndRecoverLocked(now time.Time) (changed bool, recovered []string) {
	if b.window > 0 {
		winCutoff := now.Add(-b.window)
		for _, ps := range b.doc.Peers {
			oldLen := len(ps.PingPongWakes)
			ps.PingPongWakes = pruneTimes(ps.PingPongWakes, winCutoff)
			if len(ps.PingPongWakes) != oldLen {
				changed = true
			}
		}
	}
	if b.unattendedWindow > 0 {
		unattCutoff := now.Add(-b.unattendedWindow)
		for _, ps := range b.doc.Peers {
			oldLen := len(ps.UnattendedWakes)
			ps.UnattendedWakes = pruneTimes(ps.UnattendedWakes, unattCutoff)
			if len(ps.UnattendedWakes) != oldLen {
				changed = true
			}
		}
	}
	quietCutoff := now.Add(-b.quietWindow)
	for _, ps := range b.doc.Peers {
		if !ps.Slowed {
			continue
		}
		oldSlowLen := len(ps.SlowWakes)
		ps.SlowWakes = pruneTimes(ps.SlowWakes, quietCutoff)
		if len(ps.SlowWakes) != oldSlowLen {
			changed = true
		}
		// Recover once quietWindow has elapsed with fewer than quietMax wakes, while ensuring a
		// steady 1/10m loop (even with realistic turn/timer jitter) does NOT prematurely un-slow
		// right before its scheduled 3rd/next coalesced wake fires.
		awaitingDueWake := !ps.NextWakeAt.IsZero() &&
			!now.After(ps.NextWakeAt.Add(2*time.Minute)) &&
			(ps.Pending || len(ps.SlowWakes) >= b.quietMax-1)
		if !ps.SlowedAt.IsZero() && now.After(ps.SlowedAt.Add(b.quietWindow)) && !awaitingDueWake && len(ps.SlowWakes) < b.quietMax {
			ps.Slowed = false
			ps.SlowedReason = ""
			ps.SlowedAt = time.Time{}
			ps.SlowWakes = nil
			ps.NextWakeAt = time.Time{}
			ps.PingPongWakes = nil
			ps.UnattendedWakes = nil
			changed = true
			recovered = append(recovered, ps.Peer)
		}
	}
	sort.Strings(recovered)
	return changed, recovered
}

func (b *WakeBrake) enqueueCoalesceLocked(key string) {
	if b.coalesceSet == nil {
		b.coalesceSet = map[string]bool{}
	}
	if !b.coalesceSet[key] {
		b.coalesceSet[key] = true
		b.coalesceOrder = append(b.coalesceOrder, key)
	}
}

func (b *WakeBrake) removeCoalesceLocked(key string) {
	if !b.coalesceSet[key] {
		return
	}
	delete(b.coalesceSet, key)
	out := b.coalesceOrder[:0]
	for _, k := range b.coalesceOrder {
		if k != key {
			out = append(out, k)
		}
	}
	b.coalesceOrder = out
}

// RecordSend marks that this chat has sent a message to peer.
// The NEXT wake-up from peer will count as a ping-pong turn.
func (b *WakeBrake) RecordSend(peer string) {
	if b == nil {
		return
	}
	key, display := normalizeBrakePeer(peer)
	b.mu.Lock()
	now := b.now()
	ps := b.peerLocked(key, display)
	ps.SentSinceLastWake = true
	ps.LastActivityAt = now
	b.doc.SentAnySinceWake = true
	err := b.saveLocked()
	b.mu.Unlock()
	if err != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(err))
	}
}

// RecordHumanActivity records that a person wrote in this chat, recovering all slowed pairs
// and clearing ping-pong counters immediately.
func (b *WakeBrake) RecordHumanActivity() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	now := b.now()
	var recovered []string
	changed := false
	for _, ps := range b.doc.Peers {
		if ps.Slowed {
			recovered = append(recovered, ps.Peer)
		}
		if ps.Slowed || len(ps.PingPongWakes) > 0 || len(ps.UnattendedWakes) > 0 || len(ps.SlowWakes) > 0 || ps.SentSinceLastWake {
			ps.Slowed = false
			ps.SlowedReason = ""
			ps.SlowedAt = time.Time{}
			ps.SlowWakes = nil
			ps.NextWakeAt = time.Time{}
			ps.PingPongWakes = nil
			ps.UnattendedWakes = nil
			ps.SentSinceLastWake = false
			ps.LastActivityAt = now
			changed = true
		}
		b.removeCoalesceLocked(strings.ToLower(ps.Peer))
	}
	if b.doc.SentAnySinceWake {
		b.doc.SentAnySinceWake = false
		changed = true
	}
	// Clear in-flight rollback snapshots so a failed pre-human wake cannot resurrect
	// SentAnySinceWake or SentSinceLastWake after human activity reset them.
	b.inFlightAdded = false
	b.inFlightUnattendedAdded = false
	b.inFlightSlowed = false
	b.inFlightPrevTS = false
	b.inFlightPrevSentAny = false
	b.doc.LastHumanMs = now.UnixMilli()
	var saveErr error
	if changed {
		saveErr = b.saveLocked()
	}
	b.mu.Unlock()
	if saveErr != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(saveErr))
	}
	sort.Strings(recovered)
	for _, peer := range recovered {
		b.emit("wake_brake_recovered", "peer", peer, "by", "human")
	}
	return len(recovered)
}

// RecordHumanMessageID idempotently records a genuine human message observed via a harness API
// (e.g., OpenCode v2 GET /api/session/{id}/message). Ignores a4sx wake IDs (msg_a4sx_*), empty IDs,
// already-seen IDs, and messages created before the last recorded wake or human message.
func (b *WakeBrake) RecordHumanMessageID(msgID string, createdMs int64) bool {
	if b == nil {
		return false
	}
	id := strings.TrimSpace(msgID)
	if id == "" || strings.HasPrefix(id, openCodeWakeIDPrefix) {
		return false
	}
	b.mu.Lock()
	if id == b.doc.LastHumanMsgID {
		b.mu.Unlock()
		return false
	}
	if createdMs > 0 {
		if b.doc.LastHumanMs > 0 && createdMs <= b.doc.LastHumanMs {
			b.mu.Unlock()
			return false
		}
		if b.doc.LastWakeMs > 0 && createdMs < b.doc.LastWakeMs {
			b.mu.Unlock()
			return false
		}
	}
	b.doc.LastHumanMsgID = id
	if createdMs > 0 {
		b.doc.LastHumanMs = createdMs
	} else {
		b.doc.LastHumanMs = b.now().UnixMilli()
	}
	var recovered []string
	for _, ps := range b.doc.Peers {
		if ps.Slowed {
			recovered = append(recovered, ps.Peer)
		}
		ps.Slowed = false
		ps.SlowedReason = ""
		ps.SlowedAt = time.Time{}
		ps.SlowWakes = nil
		ps.NextWakeAt = time.Time{}
		ps.PingPongWakes = nil
		ps.UnattendedWakes = nil
		ps.SentSinceLastWake = false
	}
	b.doc.SentAnySinceWake = false
	// Clear in-flight rollback snapshots so a failed pre-human wake cannot resurrect
	// SentAnySinceWake or SentSinceLastWake after human activity reset them.
	b.inFlightAdded = false
	b.inFlightUnattendedAdded = false
	b.inFlightSlowed = false
	b.inFlightPrevTS = false
	b.inFlightPrevSentAny = false
	b.coalesceOrder = nil
	b.coalesceSet = map[string]bool{}
	saveErr := b.saveLocked()
	b.mu.Unlock()
	if saveErr != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(saveErr))
	}
	sort.Strings(recovered)
	for _, peer := range recovered {
		b.emit("wake_brake_recovered", "peer", peer, "by", "human")
	}
	return true
}

// DecideWake evaluates whether an automatic wake for (peer, msgID, ref) may fire right now.
// When Allow == true, the caller MUST subsequently call FinishWake(succeeded).
func (b *WakeBrake) DecideWake(peer, msgID, ref string) WakeDecision {
	if b == nil {
		return WakeDecision{Allow: true, Peer: peer}
	}
	key, display := normalizeBrakePeer(peer)
	b.mu.Lock()
	now := b.now()
	_, recovered := b.pruneAndRecoverLocked(now)

	if !b.isActiveLocked() && !b.isUnattendedActiveLocked() {
		b.mu.Unlock()
		for _, rp := range recovered {
			b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
		}
		return WakeDecision{Allow: true, Peer: display, PeerKey: key}
	}

	ps := b.peerLocked(key, display)
	ps.LastActivityAt = now

	pairTurn := ps.SentSinceLastWake
	unattendedTurn := b.isUnattendedActiveLocked() && b.doc.SentAnySinceWake && b.isHumanSilentLocked(now)
	pairTripped := !b.countOnly && b.isActiveLocked() && pairTurn && len(ps.PingPongWakes) >= b.limit
	unattendedTripped := !b.countOnly && unattendedTurn && len(ps.UnattendedWakes) >= b.unattendedLimit

	var dec WakeDecision
	var saveErr error

	switch {
	case ps.Slowed && !b.countOnly:
		if !ps.NextWakeAt.IsZero() && now.Before(ps.NextWakeAt) {
			ps.Pending = true
			if msgID != "" {
				ps.PendingMsgID = msgID
			}
			if ref != "" {
				ps.PendingRef = ref
			}
			saveErr = b.saveLocked()
			dec = WakeDecision{
				Allow:                false,
				Slowed:               true,
				WaitDuration:         ps.NextWakeAt.Sub(now),
				NextWakeAt:           ps.NextWakeAt,
				Peer:                 ps.Peer,
				PeerKey:              key,
				Reason:               b.reasonForPeerLocked(ps),
				SlowedReason:         ps.SlowedReason,
				WakesInWin:           b.wakesInWindowLocked(ps),
				UnattendedWakesInWin: len(ps.UnattendedWakes),
			}
		} else if b.inFlight {
			ps.Pending = true
			if msgID != "" {
				ps.PendingMsgID = msgID
			}
			if ref != "" {
				ps.PendingRef = ref
			}
			b.enqueueCoalesceLocked(key)
			saveErr = b.saveLocked()
			dec = WakeDecision{
				Allow:                false,
				Slowed:               true,
				Coalesced:            true,
				NextWakeAt:           ps.NextWakeAt,
				Peer:                 ps.Peer,
				PeerKey:              key,
				Reason:               b.reasonForPeerLocked(ps),
				SlowedReason:         ps.SlowedReason,
				WakesInWin:           b.wakesInWindowLocked(ps),
				UnattendedWakesInWin: len(ps.UnattendedWakes),
			}
		} else {
			prevSent := ps.SentSinceLastWake
			prevSentAny := b.doc.SentAnySinceWake
			addedPair := false
			addedUnatt := false
			addedSlow := false
			if pairTurn {
				ps.PingPongWakes = append(ps.PingPongWakes, now)
				ps.SentSinceLastWake = false
				addedPair = true
			}
			if unattendedTurn {
				ps.UnattendedWakes = append(ps.UnattendedWakes, now)
				addedUnatt = true
			}
			if pairTurn || unattendedTurn {
				ps.SlowWakes = append(ps.SlowWakes, now)
				addedSlow = true
			}
			b.doc.SentAnySinceWake = false
			ps.Pending = false
			ps.PendingMsgID = ""
			ps.PendingRef = ""
			ps.NextWakeAt = now.Add(b.slowInterval)
			b.doc.LastWakeMs = now.UnixMilli()
			b.inFlight = true
			b.inFlightKey = key
			b.inFlightAdded = addedPair
			b.inFlightUnattendedAdded = addedUnatt
			b.inFlightSlowed = addedSlow
			b.inFlightPrevTS = prevSent
			b.inFlightPrevSentAny = prevSentAny
			b.removeCoalesceLocked(key)
			saveErr = b.saveLocked()
			dec = WakeDecision{
				Allow:                true,
				Slowed:               true,
				NextWakeAt:           ps.NextWakeAt,
				Peer:                 ps.Peer,
				PeerKey:              key,
				Reason:               b.reasonForPeerLocked(ps),
				SlowedReason:         ps.SlowedReason,
				WakesInWin:           b.wakesInWindowLocked(ps),
				UnattendedWakesInWin: len(ps.UnattendedWakes),
			}
		}

	case pairTripped || unattendedTripped:
		// Exceeds per-pair ping-pong limit (30/10m) OR per-partner unattended reply-chain limit (120/1h).
		// Keep SentSinceLastWake / SentAnySinceWake intact so the coalesced wake at +10m counts as slow wake #1.
		ps.Slowed = true
		if pairTripped {
			ps.SlowedReason = wakeBrakeReasonPair
		} else {
			ps.SlowedReason = wakeBrakeReasonUnattended
		}
		ps.SlowedAt = now
		ps.SlowWakes = nil
		ps.NextWakeAt = now.Add(b.slowInterval)
		ps.Pending = true
		if msgID != "" {
			ps.PendingMsgID = msgID
		}
		if ref != "" {
			ps.PendingRef = ref
		}
		b.removeCoalesceLocked(key)
		saveErr = b.saveLocked()
		dec = WakeDecision{
			Allow:                false,
			Slowed:               true,
			JustSlowed:           true,
			WaitDuration:         b.slowInterval,
			NextWakeAt:           ps.NextWakeAt,
			Peer:                 ps.Peer,
			PeerKey:              key,
			Reason:               b.reasonForPeerLocked(ps),
			SlowedReason:         ps.SlowedReason,
			WakesInWin:           b.wakesInWindowLocked(ps),
			UnattendedWakesInWin: len(ps.UnattendedWakes),
		}

	case b.inFlight:
		ps.Pending = true
		if msgID != "" {
			ps.PendingMsgID = msgID
		}
		if ref != "" {
			ps.PendingRef = ref
		}
		b.enqueueCoalesceLocked(key)
		saveErr = b.saveLocked()
		dec = WakeDecision{
			Allow:                false,
			Coalesced:            true,
			Peer:                 ps.Peer,
			PeerKey:              key,
			WakesInWin:           len(ps.PingPongWakes),
			UnattendedWakesInWin: len(ps.UnattendedWakes),
		}

	default:
		prevSent := ps.SentSinceLastWake
		prevSentAny := b.doc.SentAnySinceWake
		addedPair := false
		addedUnatt := false
		if pairTurn {
			ps.PingPongWakes = append(ps.PingPongWakes, now)
			ps.SentSinceLastWake = false
			addedPair = true
		}
		if unattendedTurn {
			ps.UnattendedWakes = append(ps.UnattendedWakes, now)
			addedUnatt = true
		}
		b.doc.SentAnySinceWake = false
		ps.Pending = false
		ps.PendingMsgID = ""
		ps.PendingRef = ""
		b.doc.LastWakeMs = now.UnixMilli()
		b.inFlight = true
		b.inFlightKey = key
		b.inFlightAdded = addedPair
		b.inFlightUnattendedAdded = addedUnatt
		b.inFlightSlowed = false
		b.inFlightPrevTS = prevSent
		b.inFlightPrevSentAny = prevSentAny
		b.removeCoalesceLocked(key)
		saveErr = b.saveLocked()
		dec = WakeDecision{
			Allow:                true,
			Peer:                 ps.Peer,
			PeerKey:              key,
			WakesInWin:           len(ps.PingPongWakes),
			UnattendedWakesInWin: len(ps.UnattendedWakes),
		}
	}

	winMin := int(b.window / time.Minute)
	slowMin := int(b.slowInterval / time.Minute)
	b.mu.Unlock()
	if saveErr != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(saveErr))
	}
	for _, rp := range recovered {
		b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
	}
	if dec.JustSlowed {
		b.emit("wake_brake_slowed",
			"peer", dec.Peer,
			"reason", dec.Reason,
			"count", dec.WakesInWin,
			"window_min", winMin,
			"slow_interval_min", slowMin,
		)
	}
	return dec
}

// TryStartNoticeWake claims the in-flight wake slot for a local notice wake (which does
// not count toward peer ping-pong or unattended-turn counters). Returns false when a wake
// is already in flight so callers coalesce instead of dispatching a concurrent wake.
func (b *WakeBrake) TryStartNoticeWake() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inFlight {
		return false
	}
	b.inFlight = true
	b.inFlightKey = ""
	b.inFlightAdded = false
	b.inFlightUnattendedAdded = false
	b.inFlightSlowed = false
	b.inFlightPrevTS = false
	b.inFlightPrevSentAny = false
	return true
}

// FinishWake completes an in-flight wake started by DecideWake.
// If succeeded == false, any ping-pong wake timestamp optimistically recorded for this attempt is
// rolled back so transport outages cannot falsely slow a pair.
// Returns the next coalesced pending wake that is ready to fire right now, if any.
func (b *WakeBrake) FinishWake(succeeded bool) (WakePending, bool) {
	if b == nil {
		return WakePending{}, false
	}
	b.mu.Lock()
	changed := false
	if !succeeded && b.inFlight && b.inFlightKey != "" {
		if ps := b.doc.Peers[b.inFlightKey]; ps != nil {
			if b.inFlightAdded && len(ps.PingPongWakes) > 0 {
				ps.PingPongWakes = ps.PingPongWakes[:len(ps.PingPongWakes)-1]
				changed = true
			}
			if b.inFlightUnattendedAdded && len(ps.UnattendedWakes) > 0 {
				ps.UnattendedWakes = ps.UnattendedWakes[:len(ps.UnattendedWakes)-1]
				changed = true
			}
			if b.inFlightSlowed && len(ps.SlowWakes) > 0 {
				ps.SlowWakes = ps.SlowWakes[:len(ps.SlowWakes)-1]
				changed = true
			}
			if b.inFlightPrevTS {
				ps.SentSinceLastWake = true
				changed = true
			}
		}
		if b.inFlightPrevSentAny {
			b.doc.SentAnySinceWake = true
			changed = true
		}
	}
	b.inFlight = false
	b.inFlightKey = ""
	b.inFlightAdded = false
	b.inFlightUnattendedAdded = false
	b.inFlightSlowed = false
	b.inFlightPrevTS = false
	b.inFlightPrevSentAny = false

	now := b.now()
	var next WakePending
	var hasNext bool
	for len(b.coalesceOrder) > 0 {
		k := b.coalesceOrder[0]
		b.coalesceOrder = b.coalesceOrder[1:]
		delete(b.coalesceSet, k)
		ps := b.doc.Peers[k]
		if ps == nil || !ps.Pending {
			continue
		}
		if ps.Slowed && !ps.NextWakeAt.IsZero() && now.Before(ps.NextWakeAt) {
			continue
		}
		next = WakePending{
			PeerKey: k,
			Peer:    ps.Peer,
			MsgID:   ps.PendingMsgID,
			Ref:     ps.PendingRef,
		}
		hasNext = true
		break
	}
	var saveErr error
	if changed {
		saveErr = b.saveLocked()
	}
	b.mu.Unlock()
	if saveErr != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(saveErr))
	}
	return next, hasNext
}

// ClaimDuePending checks whether peer has a pending slowed wake whose NextWakeAt has arrived.
// Used by the 10-minute coalesced wake timer.
func (b *WakeBrake) ClaimDuePending(peer string) (WakePending, bool) {
	if b == nil {
		return WakePending{}, false
	}
	key, _ := normalizeBrakePeer(peer)
	b.mu.Lock()
	now := b.now()
	_, recovered := b.pruneAndRecoverLocked(now)
	ps := b.doc.Peers[key]
	if ps == nil || !ps.Pending {
		b.mu.Unlock()
		for _, rp := range recovered {
			b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
		}
		return WakePending{}, false
	}
	if ps.Slowed && !ps.NextWakeAt.IsZero() && now.Before(ps.NextWakeAt) {
		b.mu.Unlock()
		return WakePending{}, false
	}
	wp := WakePending{
		PeerKey: key,
		Peer:    ps.Peer,
		MsgID:   ps.PendingMsgID,
		Ref:     ps.PendingRef,
	}
	b.mu.Unlock()
	for _, rp := range recovered {
		b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
	}
	return wp, true
}

// DeliverNow triggers ONE immediate coalesced wake-up for the named slowed peer (or all slowed
// peers when peerFilter == "") while KEEPING the brake active (counts and slowed state are NOT reset).
func (b *WakeBrake) DeliverNow(peerFilter string) []WakePending {
	if b == nil {
		return nil
	}
	var filterKey string
	if strings.TrimSpace(peerFilter) != "" {
		filterKey, _ = normalizeBrakePeer(peerFilter)
	}
	b.mu.Lock()
	now := b.now()
	_, recovered := b.pruneAndRecoverLocked(now)
	var keys []string
	for k, ps := range b.doc.Peers {
		if !ps.Slowed {
			continue
		}
		if filterKey != "" && k != filterKey {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []WakePending
	for _, k := range keys {
		ps := b.doc.Peers[k]
		out = append(out, WakePending{
			PeerKey: k,
			Peer:    ps.Peer,
			MsgID:   ps.PendingMsgID,
			Ref:     ps.PendingRef,
		})
		// Clear pending slot and push next automatic wake forward by slowInterval,
		// while STRICTLY preserving Slowed, SlowedAt, PingPongWakes, and SlowWakes!
		ps.Pending = false
		ps.PendingMsgID = ""
		ps.PendingRef = ""
		ps.NextWakeAt = now.Add(b.slowInterval)
		b.removeCoalesceLocked(k)
	}
	var saveErr error
	if len(out) > 0 {
		saveErr = b.saveLocked()
	}
	b.mu.Unlock()
	if saveErr != nil {
		b.emit("wake_brake_save_failed", "reason", pf.PyErrName(saveErr))
	}
	for _, rp := range recovered {
		b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
	}
	for _, wp := range out {
		b.emit("wake_brake_deliver_now", "peer", wp.Peer)
	}
	return out
}

// PendingTimers returns (peerKey, waitDuration) for all slowed peers that currently have a
// pending message waiting for their scheduled wake-up (used to arm timers after proxy restart).
func (b *WakeBrake) PendingTimers() map[string]time.Duration {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	out := map[string]time.Duration{}
	for k, ps := range b.doc.Peers {
		if !ps.Slowed || !ps.Pending {
			continue
		}
		wait := time.Duration(0)
		if !ps.NextWakeAt.IsZero() && now.Before(ps.NextWakeAt) {
			wait = ps.NextWakeAt.Sub(now)
		}
		out[k] = wait
	}
	return out
}

// Status returns the current brake status snapshot for GET /v1/status.
// Automatically prunes expired windows and recovers quiet pairs before reporting.
func (b *WakeBrake) Status() WakeBrakeStatus {
	if b == nil {
		return WakeBrakeStatus{
			Enabled:         false,
			State:           "normal",
			Limit:           WakeBrakeDefaultLimit,
			WindowMin:       int(WakeBrakeDefaultWindow / time.Minute),
			SlowIntervalMin: int(WakeBrakeDefaultSlowInterval / time.Minute),
			DeliverNowLabel: WakeBrakeDeliverNowLbl,
			SwitchLabel:     WakeBrakeSwitchLbl,
			SlowedPeers:     []WakeBrakePeerStatus{},
		}
	}
	b.mu.Lock()
	now := b.now()
	changed, recovered := b.pruneAndRecoverLocked(now)
	if changed && len(recovered) > 0 {
		_ = b.saveLocked()
	}
	st := WakeBrakeStatus{
		Enabled:         b.isActiveLocked(),
		State:           "normal",
		Limit:           b.limit,
		WindowMin:       int(b.window / time.Minute),
		SlowIntervalMin: int(b.slowInterval / time.Minute),
		DeliverNowLabel: WakeBrakeDeliverNowLbl,
		SwitchLabel:     WakeBrakeSwitchLbl,
		SlowedPeers:     []WakeBrakePeerStatus{},
	}
	var earliest time.Time
	type row struct {
		sp   WakeBrakePeerStatus
		next time.Time
	}
	var rows []row
	if !b.countOnly {
		for _, ps := range b.doc.Peers {
			if !ps.Slowed {
				continue
			}
			nextStr := ""
			if !ps.NextWakeAt.IsZero() {
				nextStr = ps.NextWakeAt.UTC().Format(time.RFC3339)
			}
			rows = append(rows, row{
				sp: WakeBrakePeerStatus{
					Peer:          ps.Peer,
					Reason:        b.reasonForPeerLocked(ps),
					NextWakeAt:    nextStr,
					WakesInWindow: b.wakesInWindowLocked(ps),
					Pending:       ps.Pending,
				},
				next: ps.NextWakeAt,
			})
		}
	}
	b.mu.Unlock()
	for _, rp := range recovered {
		b.emit("wake_brake_recovered", "peer", rp, "by", "quiet_30m")
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].sp.Peer != rows[j].sp.Peer {
			return rows[i].sp.Peer < rows[j].sp.Peer
		}
		return rows[i].next.Before(rows[j].next)
	})
	for i, r := range rows {
		st.SlowedPeers = append(st.SlowedPeers, r.sp)
		if i == 0 || (!r.next.IsZero() && (earliest.IsZero() || r.next.Before(earliest))) {
			earliest = r.next
			st.Peer = r.sp.Peer
			st.Reason = r.sp.Reason
			st.NextWakeAt = r.sp.NextWakeAt
			st.WakesInWindow = r.sp.WakesInWindow
		}
	}
	if len(st.SlowedPeers) > 0 {
		st.State = "slowed"
	}
	return st
}

func (b *WakeBrake) loadLocked() error {
	if fi, err := os.Lstat(b.statePath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrWakeBrakeSymlink
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return nil
	} else {
		return err
	}
	f, err := pf.OpenNoFollow(b.statePath, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ErrWakeBrakeSymlink
	}
	raw, err := io.ReadAll(io.LimitReader(f, wakeBrakeMaxFileBytes+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > wakeBrakeMaxFileBytes {
		return errors.New("wake_brake_state_too_large")
	}
	var doc wakeBrakeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.Peers == nil {
		doc.Peers = map[string]*wakeBrakePeerState{}
	}
	// Guard against hand-tampered or empty keys; re-canonicalize keys safely.
	canon := make(map[string]*wakeBrakePeerState, len(doc.Peers))
	for k, ps := range doc.Peers {
		if ps == nil {
			continue
		}
		ck, disp := normalizeBrakePeer(k)
		if ps.Peer == "" {
			ps.Peer = disp
		}
		canon[ck] = ps
	}
	doc.Peers = canon
	doc.V = wakeBrakeStateVersion
	b.doc = doc
	return nil
}

func (b *WakeBrake) ensurePrivateDirLocked() error {
	dir := filepath.Dir(b.statePath)
	if err := pf.MkdirAllPrivate(dir); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrWakeBrakeSymlink
	}
	if why := pf.CheckSecureDir(fi, dir); why != "" {
		return fmt.Errorf("%w: %s", ErrWakeBrakeDirNotPrivate, why)
	}
	return nil
}

func (b *WakeBrake) saveLocked() error {
	if b.statePath == "" {
		return nil
	}
	if err := b.ensurePrivateDirLocked(); err != nil {
		return err
	}
	if fi, err := os.Lstat(b.statePath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrWakeBrakeSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b.doc.V = wakeBrakeStateVersion
	data, err := json.Marshal(b.doc)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", b.statePath, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, b.statePath, string(data))
}

// latestUnreadRefForPeer returns (msgID, ref, ok) for the newest unread message from peer in inbox.
func latestUnreadRefForPeer(inbox *MCPInbox, peer string) (string, string, bool) {
	if inbox == nil {
		return "", "", false
	}
	wantKey, _ := normalizeBrakePeer(peer)
	sums, _, err := inbox.List(true, MCPInboxMaxMessages)
	if err != nil {
		return "", "", false
	}
	for i := len(sums) - 1; i >= 0; i-- {
		k, _ := normalizeBrakePeer(sums[i].From)
		if k == wantKey && !sums[i].Read && agyattach.ValidMsgID(sums[i].MsgID) {
			ref := sums[i].Ref
			if ref == "" {
				ref = agyattach.ShortRef(sums[i].MsgID)
			}
			return sums[i].MsgID, ref, true
		}
	}
	return "", "", false
}

// readCellsJSONBrakeOverride reads per-cell wake brake settings from cells.json via
// cli.ReadCellAutoWakePolicy (single source of truth: `slow_down_replies_off`).
// Fail-safe: missing, corrupt, non-private, or symlink files keep the brake ON with defaults.
func readCellsJSONBrakeOverride(cellsPath, iid string, base WakeBrakeConfig) WakeBrakeConfig {
	cfg := base
	if cellsPath == "" || iid == "" {
		return cfg
	}
	pol, err := cli.ReadCellAutoWakePolicy(cellsPath, iid)
	if err != nil {
		// Fail-safe for brake: unreadable/symlink/non-private/corrupt cells.json keeps brake ON.
		return cfg
	}
	if !pol.SlowDownReplies {
		cfg.Enabled = false
		return cfg
	}
	f, err := pf.OpenNoFollow(cellsPath, os.O_RDONLY|attachONonblock, 0)
	if err != nil {
		return cfg
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return cfg
	}
	me, err := pf.Uid()
	if err != nil || !pf.OwnedPrivateFile(f, fi, me, 0o077) {
		return cfg
	}
	raw, err := io.ReadAll(io.LimitReader(f, AttachFileMax+1))
	if err != nil || len(raw) > AttachFileMax {
		return cfg
	}
	doc, ok := pyjson.LoadsObject(raw)
	if !ok {
		return cfg
	}
	if lm, has := doc["wake_brake_limit"].(map[string]any); has {
		if n, ok := pyjson.Int(lm[iid]); ok && n >= 0 {
			cfg.Limit = int(n)
			if n == 0 {
				cfg.Enabled = false
			}
		}
	}
	if wm, has := doc["wake_brake_window_min"].(map[string]any); has {
		if n, ok := pyjson.Int(wm[iid]); ok && n >= 0 {
			cfg.Window = time.Duration(n) * time.Minute
			if n == 0 {
				cfg.Enabled = false
			}
		}
	}
	return cfg
}

// resolveCellsJSONPath locates cells.json.
func resolveCellsJSONPath(p *Proxy, attachDir string) string {
	if p != nil && p.conf != nil {
		if explicit, ok := p.conf["cells_json"].(string); ok && strings.TrimSpace(explicit) != "" {
			return strings.TrimSpace(explicit)
		}
	}
	clean := filepath.Clean(strings.TrimSpace(attachDir))
	if clean != "" && clean != "." && strings.EqualFold(filepath.Base(clean), "attach") {
		return filepath.Join(filepath.Dir(clean), "cells.json")
	}
	if p != nil && p.conf != nil {
		if mc, ok := p.conf["mesh"].(map[string]any); ok {
			if kr, ok := mc["key_root"].(string); ok {
				kclean := filepath.Clean(strings.TrimSpace(kr))
				if kclean != "" && kclean != "." && strings.EqualFold(filepath.Base(kclean), "keys") {
					return filepath.Join(filepath.Dir(kclean), "cells.json")
				}
			}
		}
	}
	return ""
}
