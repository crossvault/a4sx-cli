package mesh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// DefaultTiming mirrors cli/ipc_proxy.py MESH_TIMING.
var DefaultTiming = map[string]float64{
	"ping_s":                        25.0,
	"pong_misses":                   3.0,
	"token_refresh_s":               300.0,
	"token_margin_s":                120.0,
	"revocations_every_s":           60.0,
	"revocations_wait_s":            25.0,
	"peers_wait_s":                  25.0,
	"publish_s":                     150.0,
	"jwks_max_age_s":                300.0,
	"jwks_kid_s":                    60.0,
	"backoff_start_s":               1.0,
	"backoff_max_s":                 60.0,
	"relay_offline_backoff_start_s": 5.0,
	"handshake_s":                   10.0,
	"hello_s":                       5.0,
	"record_ttl_s":                  600.0,
	"send_timeout_s":                10.0,
	"poll_floor_s":                  5.0,
	"publish_gap_s":                 11.0,
	"relay_first_s":                 3.0, // links up first (P1): the first publish waits at most this long for the listen's `ready`
	"relay_dial_s":                  20.0,
	"relay_ping_s":                  25.0,
	"relay_dead_s":                  80.0,
	"relay_missing_s":               300.0,
	"site_connect_s":                1.5, // v0.2 §8.1a: the TCP connect to a LAN address is short, then the next candidate
	"site_attempt_s":                2.0, // ... and the whole LAN attempt (connect, TLS, the hello answer) too
	"policy_cut_keep_s":             600.0,
	"relay_recent_s":                600.0, // #2318: a pair that talked in the last 10 min keeps/gets back its relayed link
	"relay_lru_idle_s":              60.0,  // #2318: a relayed link closed to make room must be idle at least this long
	"relay_idle_close_s":            60.0,  // #2318: idle relayed links close on their own to free account slots
	"relay_limit_backoff_s":         30.0,  // #2318: dial refused at relay link cap waits 30 s, doubling up to 10 min
	"relay_limit_backoff_max_s":     600.0,
	"relay_kept_pause_s":            3600.0, // the account has no room for more links: only those that a message needs
	"relay_demand_every_s":          5.0,    // #2318: burst of queued messages clears backoff at most once per 5 s
	"relay_free_wait_s":             3.0,    // #2318: after closing a link to make room, let relay count catch up
}

const (
	DeliveryTTLDefaultS  = 900
	DeliveryTTLMaxS      = 86400
	DeliveryQueueDefault = 20
	DeliveryQueueMin     = 20
	DeliveryQueueMax     = 200
	PolicyNoticeLinesMax = 6
)

// DeliveryPolicy holds the active mesh delivery policy from our own verified revocation list.
type DeliveryPolicy struct {
	TTLS     int
	Offline  string // "drop" | "queue"
	QueueMax int
	Overflow string // "drop_newest" | "drop_oldest"
}

// Config configures a live mesh Mode instance.
type Config struct {
	MeshID          string
	Tier            string
	Registry        string
	Issuer          string
	KeyRoot         string
	Key             string
	Agent           string
	Cell            string
	LaunchMode      *LaunchMode // --mesh-launch-mode / --config `launch` (nil: none, counts as unattended)
	ClientVersion   string
	ListenHost      string
	ListenPort      int
	ListenEnd       int
	AllowLoopback   bool
	PresenceNotices bool
	Relay           bool // --mesh-relay: relay_for_mesh (this build relays for no member, so it publishes false)
	RelayPins       []string
	KeepSignins     bool
	LanInterfaces   []string // --mesh-lan-interface (#1723): the site interfaces of a reduced-tier cell
	Timing          map[string]float64
	DeliveryTTLMin  func() float64
	// OwnPrefixes is a tests-only stand-in for mesh_own_prefixes (MeshMode.own_prefixes, a fake LAN); nil reads the
	// host's interfaces. Never set from --config or the command line.
	OwnPrefixes func(allowed []string) []OwnPrefix

	// NoRelayUpgrade is a tests-only switch (A4SX_IPC_TEST_NO_RELAY_UPGRADE=1 with --config): our hellos leave
	// `relay_upgrade` out, as an older peer's, so the opener-id rule decides every duplicate link (conformance c12).
	NoRelayUpgrade bool
}

// Host is the Proxy surface that mesh.Mode calls back into.
type Host interface {
	AgentName() string
	Event(ev string, kv ...any)
	MeshWants(peerAid string) bool
	AddMeshAid(peerAid string)
	OnMeshLinkUp(ml *MeshLink)
	OnMeshLinkDown(ml *MeshLink)
	OnMeshFrame(ml *MeshLink, m map[string]any)
	OnMeshNotice(ml *MeshLink, code, reason, mid string)
	OnMeshLinkNotice(ml *MeshLink, code string, presence bool)
	OnMeshLocalNotice(key, text string, quiet bool)
	OnMeshPolicyChanged()
	// MeshPresence is MeshMode.presence: what the cell's record says of its session, "online" or "away".
	MeshPresence() string
	// MeshInFlight is host_in_flight: a message of ours that went out on `ml` still waits for its receipt.
	MeshInFlight(ml *MeshLink) bool
	CellIdent(aid string) (meshID, iid, mbr string, ok bool)
	HasWaitingFor(peerAid string) bool
	FormatPolicyNotice(meshName string, rev *big.Int, beforeIn, beforeOut, afterIn, afterOut map[string]bool,
		nameOf func(string) string, cells bool) string
	RulesUnavailableText() string
	NoOutRulesText(cell, meshName string) string
	// PeerViewInactiveFlows is write_peer_view_rows_note: the ids of this host's live allows that add nothing under
	// access rules (one side this cell's agent, the other a mesh session).
	PeerViewInactiveFlows() []string
}

// PeerRecord is one verified peer record from GET /meshes/{id}/peers.
type PeerRecord struct {
	MeshID      string
	InstanceID  string
	Aid         string
	Name        string
	SpkiS256    string
	Role        string
	Presence    string
	Kind        string
	Person      string
	Own         bool
	HasOwn      bool
	Candidates  []map[string]any
	Until       time.Time
	HasRelay    bool
	RelayMarker bool
	Seq         int64 // the record's `seq` (signed into its site candidates)
	HasSeq      bool  // `seq` was a JSON integer (lan_candidates takes no site candidate without one)
}

// MeshLink is one live authenticated TLS 1.3 mesh link (direct TCP or WS-relayed).
type MeshLink struct {
	Peer       string
	MeshID     string
	Aid        string
	Name       string
	Kind       string // "tls" | "relay"
	Via        bool
	Path       string // §24.8: how the link runs ("lan", "direct", "relay"); dial_tls's link.path
	PeerSPKI   []byte
	Conn       *tls.Conn
	Outbound   bool
	GoneWhy    string
	RemoteCode string

	// PeerUpgrades is link.peer_upgrades: the peer's hello on this link carried `relay_upgrade: 1`.
	PeerUpgrades bool

	alive      atomic.Bool
	seq        atomic.Uint64 // N1: monotonic per-Mode registration sequence (guards OnMeshLinkUp ordering)
	activeAt   atomic.Int64  // #2318: unix nano when a msg frame last went or came (LRU eviction)
	onActive   func()        // optional hook set by Mode.linkUp to update relayRecent & clock-aware activeAt
	writeMu    sync.Mutex
	seqMu      sync.Mutex
	sendSeq    int64
	rxMu       sync.Mutex
	rxAt       time.Time
	lastPing   time.Time
	unanswered int
	pongAcked  func()
	upAt       time.Time // when the handshake ended
	heard      bool      // a frame came on it; only the reader touches it (onLinkFrame)
	closeOnce  sync.Once
	claimsMu   sync.Mutex
	claims     *PeerClaims // replaced by an in-band token refresh (onToken); read through Claims()
	downMu     sync.Mutex
	onDown     func() // set by linkUp before the link is published; read under downMu
}

// Claims is the link's current verified peer claims (a refresh replaces them; never mutated in place).
func (ml *MeshLink) Claims() *PeerClaims {
	if ml == nil {
		return nil
	}
	ml.claimsMu.Lock()
	defer ml.claimsMu.Unlock()
	return ml.claims
}

func (ml *MeshLink) setClaims(c *PeerClaims) {
	ml.claimsMu.Lock()
	ml.claims = c
	ml.claimsMu.Unlock()
}

func (ml *MeshLink) setOnDown(fn func()) {
	ml.downMu.Lock()
	ml.onDown = fn
	ml.downMu.Unlock()
}

func (ml *MeshLink) runOnDown() {
	ml.downMu.Lock()
	fn := ml.onDown
	ml.downMu.Unlock()
	if fn != nil {
		fn()
	}
}

func newMeshLink(res *HandshakeResult, kind, name string, outbound bool) *MeshLink {
	now := time.Now()
	path := "direct" // MeshLink: kind if kind in ("island", "relay") else "direct"
	if kind == "relay" {
		path = "relay"
	}
	ml := &MeshLink{
		Path:     path,
		Peer:     res.Peer.Sub,
		MeshID:   res.Peer.Aud,
		Aid:      res.Peer.Aid,
		Name:     name,
		Kind:     kind,
		PeerSPKI: res.PeerSPKI,
		claims:   res.Peer,
		Conn:     res.Conn,
		Outbound: outbound,
		rxAt:     now,
		lastPing: now,
		upAt:     now,

		PeerUpgrades: res.PeerUpgrades,
	}
	ml.alive.Store(true)
	ml.activeAt.Store(now.UnixNano())
	return ml
}

// ActiveAt returns the time of the last message frame sent or received on this link (or upAt if none).
func (ml *MeshLink) ActiveAt() time.Time {
	if ml == nil {
		return time.Time{}
	}
	ns := ml.activeAt.Load()
	if ns == 0 {
		return ml.upAt
	}
	return time.Unix(0, ns)
}

func (ml *MeshLink) touchActive(t time.Time) {
	if ml != nil {
		ml.activeAt.Store(t.UnixNano())
	}
}

func (ml *MeshLink) Alive() bool { return ml != nil && ml.alive.Load() }

// Seq returns the monotonic registration sequence assigned by Mode when ml was installed in direct (0 if unset).
func (ml *MeshLink) Seq() uint64 {
	if ml == nil {
		return 0
	}
	return ml.seq.Load()
}

func (ml *MeshLink) setSeq(n uint64) {
	if ml != nil {
		ml.seq.Store(n)
	}
}

// NewMeshLinkForTest constructs an alive MeshLink with an explicit sequence for deterministic race tests.
// SetPeersForTest seeds m.peers for cross-package unit tests.
func (m *Mode) SetPeersForTest(peers map[string]*PeerRecord) {
	m.mu.Lock()
	m.peers = peers
	m.mu.Unlock()
}

func NewMeshLinkForTest(peer, meshID, aid, name, kind string, conn *tls.Conn, seq uint64) *MeshLink {
	ml := &MeshLink{Peer: peer, MeshID: meshID, Aid: aid, Name: name, Kind: kind, Conn: conn}
	ml.alive.Store(true)
	ml.seq.Store(seq)
	return ml
}

func (ml *MeshLink) SendT(fr map[string]any) bool {
	if !ml.Alive() {
		return false
	}
	ml.writeMu.Lock()
	defer ml.writeMu.Unlock()
	if !ml.Alive() {
		return false
	}
	_ = ml.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := WriteFrame(ml.Conn, fr)
	_ = ml.Conn.SetWriteDeadline(time.Time{})
	if err != nil {
		ml.markDead()
		return false
	}
	return true
}

func (ml *MeshLink) SendFrame(m map[string]any) bool {
	if m["op"] == "nack" {
		if reason, _ := m["reason"].(string); reason == "denied" {
			fr := map[string]any{"t": "notice", "code": "gate_refused"}
			if mid, ok := m["msg_id"].(string); ok && mid != "" {
				fr["msg_id"] = mid
			}
			return ml.SendT(fr)
		}
	}
	ok := ml.SendT(map[string]any{"t": "msg", "m": m})
	if ok {
		ml.touchActive(time.Now())
		if ml.onActive != nil {
			ml.onActive()
		}
	}
	return ok
}

func (ml *MeshLink) SendFrameSeq(m map[string]any) (bool, int64) {
	if !ml.Alive() {
		return false, 0
	}
	ml.writeMu.Lock()
	defer ml.writeMu.Unlock()
	if !ml.Alive() {
		return false, 0
	}
	ml.seqMu.Lock()
	ml.sendSeq++
	seq := ml.sendSeq
	ml.seqMu.Unlock()
	_ = ml.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := WriteFrame(ml.Conn, map[string]any{"t": "msg", "m": m})
	_ = ml.Conn.SetWriteDeadline(time.Time{})
	if err != nil {
		ml.markDead()
		return false, 0
	}
	ml.touchActive(time.Now())
	if ml.onActive != nil {
		ml.onActive()
	}
	return true, seq
}

func (ml *MeshLink) CloseWith(code string) {
	ml.closeOnce.Do(func() {
		wasAlive := ml.alive.Swap(false)
		if wasAlive && code != "" {
			ml.writeMu.Lock()
			_ = ml.Conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
			_ = WriteFrame(ml.Conn, map[string]any{"t": "close", "code": code})
			ml.writeMu.Unlock()
		}
		_ = ml.Conn.Close()
		ml.runOnDown()
	})
}

func (ml *MeshLink) markDead() {
	ml.closeOnce.Do(func() {
		ml.alive.Store(false)
		_ = ml.Conn.Close()
		ml.runOnDown()
	})
}

func (ml *MeshLink) SetPongAcked(fn func()) {
	ml.rxMu.Lock()
	ml.pongAcked = fn
	ml.rxMu.Unlock()
}

type policyHeldEnt struct {
	in  bool
	out bool
	rev *big.Int
}

// MintRetryGap is how soon a failed mint is tried again: Python's control tick (_control_loop sleeps 1 s).
const MintRetryGap = time.Second

// #3859: member-token refusal remint backoff (matches Python's remint_gap: 10 s doubling up to 300 s).
const (
	remintGapInit = 10 * time.Second
	remintGapMax  = 300 * time.Second
)

type backoffEnt struct {
	n     int
	until time.Time
}

// Mode operates one live cell in one mesh.
type Mode struct {
	Host   Host
	Cfg    Config
	MeshID string
	Ident  *Identity
	IID    string
	Reg    *RegistryClient
	JWKS   *JWKSCache
	Nonces *NonceCache

	// policy has no lock of its own (#3029): every access goes through polMu (the policy* helpers below).
	polMu  sync.Mutex
	policy *PolicyEngine
	// Convs is MeshMode.convs: the conversations of this cell under access rules (§26.8).
	Convs MeshConvs
	// budget is MeshMode.budget: ONE MeshDialBudget for every dial of this mesh mode (§8.1).
	budget *DialBudget
	// preauth is MeshMode.preauth_tls: the direct listener's connections before their hello (§8.2).
	preauth *PreAuth
	// acceptRate is MeshMode.accept_rate: checked before preauth on the direct listener.
	acceptRate *AcceptRate
	// OnInstance (set before Start) hears the id that a registration gave this cell when it is a new one; no lock is held.
	OnInstance func(iid string)
	// OnRegister (the same) hears it at every registration.
	OnRegister func(iid string)
	launchID   string // mint_body's launch_id: a fresh id per start (§26.7)
	preRefused map[string]int
	preSaidAt  time.Time
	preFlushOn bool
	// testDialHook (tests only) sees every cold dial that passed the filter and the budget.
	testDialHook func(addr string, port int, site bool)
	// testNow, testRegDo and sayTo (tests only): the clock, the registry round trip and MeshMode.say's stderr.
	testNow   func() time.Time
	testSleep func(time.Duration) bool
	// testAsk stands in for askAnewOnce, testFetchKeys for the key fetch in it (parts.go)
	testAsk       func(part string) string
	testFetchKeys func(context.Context) bool
	testRegDo     func(RequestOpts) RequestResult
	testDialWS    func(origin, path string, headers map[string]string, timeout time.Duration) (*WSConn, error)
	// testAfterSkewUnlock (tests only) runs in handlePopClockSkew right after m.mu is released on a skew past the
	// notice threshold: a test drives a concurrent answer into that window.
	testAfterSkewUnlock func()
	// testAfterListVerify (tests only) runs in ApplyLists after VerifyRevocationList succeeds and before m.mu is
	// acquired to commit the list: a test drives a concurrent ApplyLists call into that window.
	testAfterListVerify func(aud string, lst *RevocationList)
	sayTo               io.Writer
	// testConnect (tests only) makes the TCP connect of dialTLS instead of the dialer, after siteDial set it up (a
	// LAN candidate's address can be reached on a test host only this way).
	testConnect func(d *net.Dialer, addr string, port int) (net.Conn, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu                 sync.Mutex
	stopped            bool
	linkSeq            uint64       // N1: monotonic sequence for MeshLink registrations in direct
	clockOffsetS       int64        // #3041: the bounded PoP timestamp offset (clock_offset_s), 0: none
	clockSkewS         *int64       // #3041: server_date - local time when it is over 60 s (clock_skew_s)
	lastClockNotice    *clockNotice // #3041: the clock notice last said (_last_clock_notice)
	authError          string       // #3041: this cell's own registry sign-in failure (auth_error), "": none
	authErrorCount     int          // #3041: failures counted toward a non-persistent one (auth_error_count)
	token              string
	tokenMbr           string
	tokenIat           int64
	tokenExp           int64
	tokenAt            time.Time     // when the current token was minted (token_refresh_s)
	remintAsked        time.Time     // #3859: last remint requested on member_token_invalid/member_revoked
	remintGap          time.Duration // #3859: doubles from 10 s up to 300 s while refusals continue
	remintRefusedAt    time.Time     // #3859: time of the last refusal counted toward remintGap
	published          bool          // a record of ours was accepted (publish_status)
	publishErr         string        // the last publish's refusal code, "" once one is accepted
	publishErrHTTP     int
	publishErrReason   string // v0.3 §19.6: why mesh mode stopped (publish_error's reason), "": none
	stoppedCode        string // stop_mode's stopped_code: running, but off the mesh (and why); "": none
	publishedEndpoints int    // `tls` candidates in the last accepted record
	registered         bool
	peerViewMu         sync.Mutex
	peerView           string // the last peers.json body written, without `at` or `list_at` value
	peerViewAt         time.Time
	peerViewListFresh  bool
	relayListenWS      *WSConn
	clientInfoRefused  bool
	// regChallengeAbsent is reg_challenge_absent (§4.3a): the registry showed it serves no registration challenges
	// (to this key), so registrations take the timestamp form for the rest of this process. register only.
	regChallengeAbsent  bool
	mintCompat          bool
	lists               map[string]*RevocationList
	listSeq             map[string]int64
	listAt              time.Time
	clockBack           float64       // clock_back: seconds this clock was behind at the last fetch for it, 0: none
	clockFetchAt        time.Time     // clock_fetch_at: that fetch
	clockMintAt         time.Time     // clock_mint_at: no refresh of the own token before then
	clockNoticed        bool          // clock_noticed: this pause was said (ClockBackText)
	listAhead           bool          // list_ahead: the last fetch: the registry's time is ahead of this clock
	revWake             chan struct{} // rev_wake: ends the revocations loop's wait
	peers               map[string]*PeerRecord
	peerNames           map[string]string
	peerGoneWhy         map[string]string
	sendRefreshAt       time.Time // L13: the last RefreshForSend
	peersCursor         string
	peersHold           *peersHold // a restart's shrunk full list: held once (pollPeers)
	peersCutAt          time.Time  // last time a peers poll got no answer at all (restart signal)
	peersWarmAt         time.Time  // last time a peers poll saw 502/504/503-warming (restart signal)
	peersPolls          uint64
	peersApplied        uint64
	direct              map[string]*MeshLink
	dialing             map[string]bool
	backoff             map[string]backoffEnt
	mintGate            *mintGate // MeshMode.warm for the mint (MeshWarmGate)
	mintNext            time.Time // a failed mint waits until then (the next Python control tick)
	pubSeq              int64
	publishedAt         time.Time
	listenLn            net.Listener
	listenAddr          string
	listenPort          int
	relayUp             bool       // the relay said `ready` on our listen connection (the `relay` marker is published)
	partsMu             sync.Mutex // partsStarted and partsDown (parts.go)
	partsStarted        map[string]bool
	partsDown           map[string]*partDown
	relaySettled        atomic.Bool        // links up first: the first listen said `ready`, or it failed or closed
	firstPublish        bool               // the bootstrap's first publish is under way: a `ready` from now publishes itself
	pubInFlight         int                // publishes whose PUT is on its way (publishSoon waits for them)
	pubDoneAt           time.Time          // when the last PUT came back (the registry's gap counts from its arrival)
	pubPending          bool               // a publishSoon is waiting for the gap: further changes ride on it
	pubPresence         string             // the presence the last accepted record carried
	pubNext             time.Time          // the last publish failed: when it may be tried again (zero: it didn't fail)
	pubBackoff          time.Duration      // the wait behind pubNext, doubled by the next failure (publishFailed)
	relayAccepting      map[string]bool    // relay accepts in flight, by the dialler's instance id
	relayNo             map[string]relayNo // what the relay last said about a peer it couldn't link us with
	relayRateLimitUntil time.Time          // shared cooldown after relay 429/rate_limited so concurrent dials don't starve the bucket
	relayRateLimitN     int
	// #2318: on-demand relayed links, cap backoff, and LRU eviction
	relayOnDemand    bool
	relayRecent      map[string]time.Time
	relayLimited     map[string]int
	relayLimitedCode map[string]string
	relayDemandAt    map[string]time.Time
	keptOpenPause    time.Time // no room for links nobody has asked for until then
	keptOpenDials    int
	idleClosedAt     map[string]time.Time // when the other end last closed a relayed link that was idle (idleClosedThere)
	relayRefusedSaid map[string]int64

	// _drop_refused: candidates the registry refused (400 bad_endpoint at their index), left out: the relay marker
	// for a minute, a direct address for the rest of this process
	relayMarkerRefusedUntil time.Time
	directRefused           map[string]bool
	// retiring is MeshMode.retiring: per peer, the relayed link a direct one replaced (relay_upgrade) while it
	// retires, and that direct link. testRetire (tests only) shortens its waits.
	retiring   map[string]retirePair
	testRetire *retireTiming

	// Policy / rules state
	policyMu       sync.Mutex
	grantsSeen     string
	hasGrantsSet   bool
	rulesNoticed   bool
	noOutNoticed   bool
	pendingNoticed map[string]bool // #2283: pending cells already announced once to this admin cell
	policySeen     string
	reachKnown     bool
	reachBefore    ReachSet
	reachPrevRev   *big.Int
	reachPrevMod   string
	policyHeld     map[string]*policyHeldEnt
	policyCut      map[string]time.Time
}

// ModeError is MeshMode.__init__'s MeshError: a code and its message (Proxy.start_mesh says "CODE: MESSAGE").
type ModeError struct {
	Code string
	Msg  string
}

func (e *ModeError) Error() string { return e.Code + ": " + e.Msg }

// NewMode validates config, loads/creates Ed25519 identity, and prepares the mesh runtime.
func NewMode(host Host, cfg Config) (*Mode, error) {
	if !ObjRe.MatchString(cfg.MeshID) || !strings.HasPrefix(cfg.MeshID, "msh_") {
		return nil, &ModeError{"bad_mesh", BadMeshIDText}
	}
	if cfg.Tier == "" {
		cfg.Tier = "reduced"
	}
	if cfg.Tier == "uid" {
		return nil, &ModeError{"bad_tier", UidTierText}
	}
	if cfg.Tier != "sandbox" && cfg.Tier != "reduced" {
		return nil, &ModeError{"bad_tier", BadTierText}
	}
	if cfg.Agent == "" {
		cfg.Agent = host.AgentName()
	}
	reg, err := NewRegistryClient(cfg.Registry, cfg.Issuer)
	if err != nil {
		return nil, &ModeError{"bad_registry", err.Error()}
	}
	keyDir := filepath.Join(cfg.KeyRoot, cfg.Agent, "mesh", cfg.MeshID)
	ident, err := LoadOrCreateIdentity(keyDir)
	if err != nil {
		return nil, &ModeError{"identity", err.Error()}
	}
	timing := make(map[string]float64, len(DefaultTiming))
	for k, v := range DefaultTiming {
		timing[k] = v
	}
	for k, v := range cfg.Timing {
		timing[k] = v
	}
	cfg.Timing = timing
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mode{
		Host:             host,
		Cfg:              cfg,
		MeshID:           cfg.MeshID,
		Ident:            ident,
		IID:              ident.InstanceID,
		Reg:              reg,
		policy:           NewPolicyEngine(cfg.MeshID, ident.InstanceID, "", cfg.LaunchMode),
		budget:           NewDialBudget(),
		preauth:          NewPreAuth(PreAuthTLS, PreAuthPerSrc),
		launchID:         newLaunchID(),
		preRefused:       map[string]int{},
		relayAccepting:   map[string]bool{},
		relayOnDemand:    true,
		relayRecent:      map[string]time.Time{},
		relayLimited:     map[string]int{},
		relayLimitedCode: map[string]string{},
		relayDemandAt:    map[string]time.Time{},
		relayRefusedSaid: map[string]int64{},
		Nonces:           NewNonceCache(),
		ctx:              ctx,
		cancel:           cancel,
		lists:            map[string]*RevocationList{},
		revWake:          make(chan struct{}, 1),
		listSeq:          map[string]int64{},
		peers:            map[string]*PeerRecord{},
		peerNames:        map[string]string{},
		peerGoneWhy:      map[string]string{},
		direct:           map[string]*MeshLink{},
		dialing:          map[string]bool{},
		backoff:          map[string]backoffEnt{},
		policyHeld:       map[string]*policyHeldEnt{},
		policyCut:        map[string]time.Time{},
	}
	tg := func(k string, d float64) float64 {
		if v, ok := timing[k]; ok && v > 0 {
			return v
		}
		return d
	}
	m.acceptRate = NewAcceptRate(tg("accept_per_s", 30.0), tg("accept_burst", 60), tg("accept_src_per_s", 3.0),
		tg("accept_src_burst", 10), tg("accept_net_per_s", 10.0), tg("accept_net_burst", 20))
	m.mintGate = newMintGate(tg("warming_backoff_start_s", 1.0), tg("warming_backoff_max_s", 30.0),
		tg("backoff_start_s", 1.0), tg("backoff_max_s", 60.0))
	m.JWKS = NewJWKSCache(reg)
	m.JWKS.MaxAge = time.Duration(timing["jwks_max_age_s"] * float64(time.Second))
	m.JWKS.KidMinGap = time.Duration(timing["jwks_kid_s"] * float64(time.Second))
	return m, nil
}

func (m *Mode) dur(key string) time.Duration {
	v := m.Cfg.Timing[key]
	if v <= 0 {
		v = DefaultTiming[key]
	}
	return time.Duration(v * float64(time.Second))
}

func (m *Mode) Start() {
	go m.guarded("start", m.bootstrap, nil)
}

func (m *Mode) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	links := m.linksToCloseLocked()
	ln := m.listenLn
	rws := m.relayListenWS
	m.relayListenWS = nil
	tok := m.token
	iid := m.IID
	m.mu.Unlock()

	m.cancel()
	if ln != nil {
		_ = ln.Close()
	}
	if rws != nil {
		_ = rws.Close(1000, "leaving")
	}
	m.preauth.ShutAll() // review of #2249: handshakes in flight end now
	for _, ml := range links {
		ml.CloseWith("leaving")
	}
	if tok != "" && iid != "" {
		dctx, dcancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		_ = m.Reg.Do(dctx, RequestOpts{
			Method:    "DELETE",
			Path:      "/meshes/" + m.MeshID + "/peers/self",
			Bearer:    tok,
			PoPIdent:  m.Ident,
			PoPInstID: iid,
			Timeout:   1500 * time.Millisecond,
		})
		dcancel()
	}
}

// linksToCloseLocked (m.mu held, with stopped set) is what _close_all closes: every direct link, and every relayed
// link still retiring (relay first). That one is no longer in direct, and left open the far end would take it up
// again once our direct link closed, so the pair stayed linked though our mesh mode stopped. It is taken out of
// retiring here, so it never takes the direct link's place again either (linkGone), and it goes first: the far end
// then hears it close before the direct link that would have it restored there.
func (m *Mode) linksToCloseLocked() []*MeshLink {
	links := make([]*MeshLink, 0, len(m.direct)+len(m.retiring))
	for peer, got := range m.retiring {
		links = append(links, got.relay)
		delete(m.retiring, peer)
	}
	for _, ml := range m.direct {
		links = append(links, ml)
	}
	return links
}

func (m *Mode) bootstrap() {
	wait := m.dur("backoff_start_s")
	if wait <= 0 {
		wait = 200 * time.Millisecond
	}
	maxWait := m.dur("backoff_max_s")
	if maxWait < wait {
		maxWait = 10 * time.Second
	}
	retried := false
	// §4.3a: this bootstrap registered already, so a retry after a later step (the mint) doesn't again: a cell whose
	// mint keeps failing (a clock more than an hour off, say) would spend a registration challenge from its account's
	// allowance on every retry (MeshMode._bootstrap's `registered`)
	registered := false
	for {
		if m.ctx.Err() != nil {
			return
		}
		err := m.bootstrapOnce(&registered)
		if err == nil {
			m.mu.Lock()
			m.registered = true
			m.mu.Unlock()
			if retried {
				os.Stderr.WriteString("ipc-proxy: mesh: " + MeshUpAfterRetryText + "\n")
			}
			break
		}
		code, msg := errCodeMsg(err)
		if m.reregisterAfter(code) {
			registered = false
		}
		if bootstrapStopCodes[code] { // a refusal that won't go away: mesh mode is off for this session
			m.bootstrapStop(err)
			return
		}
		m.Host.Event("mesh_bootstrap_retry", "code", code)
		if !retried {
			retried = true
			os.Stderr.WriteString("ipc-proxy: mesh: " + printable(bootstrapRetryLine(code, msg), 1<<20) + "\n")
		}
		sleep := wait
		if r := m.mintGate.remaining(); r > sleep { // a warming registry: its wait
			sleep = r
		}
		t := time.NewTimer(sleep)
		select {
		case <-m.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait *= 2
		if wait > maxWait {
			wait = maxWait
		}
	}
	m.startPart("lists", m.revocationsLoop, nil)
	m.startPart("peers", m.peersLoop, nil)
	m.startPart("control", m.controlLoop, nil)
	m.startPart("relay", m.relayLoop, m.relayFailed) // (relayFirst started it before the first publish)
	// Release one-time bootstrap heap (JWKS/RSA/TLS/peer init) back to the OS promptly
	// instead of waiting for Go's background scavenger (~5 min).
	go func() {
		t := time.NewTimer(1500 * time.Millisecond)
		defer t.Stop()
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			runtime.GC()
			debug.FreeOSMemory()
		}
	}()
}

// bootstrapStopCodes is the generated BootstrapStopCodes as a set: MeshMode._bootstrap's codes that stop mesh mode
// for this session (a revoked key, no membership, a refused certificate, ...). Retrying them would only spend a
// registration challenge each time (§4.3a). Python's other stop, openssl failing MESH_OPENSSL_TRIES times in a row,
// has no Go counterpart: the Go proxy signs without openssl.
var bootstrapStopCodes = func() map[string]bool {
	s := make(map[string]bool, len(BootstrapStopCodes))
	for _, c := range BootstrapStopCodes {
		s[c] = true
	}
	return s
}()

// nameShowRe is MESH_NAME_SHOW_RE (moved_text shows the agent name only when it matches).
var nameShowRe = regexp.MustCompile(NameShowPattern)

// movedText is MeshMode.moved_text: MESH_TEXT_CELL_MOVED with this cell's name.
func (m *Mode) movedText() string {
	name := MeshThisCellText
	if nameShowRe.MatchString(m.Cfg.Agent) {
		name = m.Cfg.Agent
	}
	return fmt.Sprintf(MeshCellMovedText, name)
}

// bootstrapStop is the stop branch of MeshMode._bootstrap: the stop line, the texts that go with some codes (cell_first, client_update_required, cell_moved),
// the mesh_stopped event ("registry" when an HTTP status came with the code, else "proxy"), the reason in the peer
// view, and mesh mode off for this session.
func (m *Mode) bootstrapStop(err error) {
	code, msg := errCodeMsg(err)
	var re *RegError
	status := 0
	var details map[string]any
	if errors.As(err, &re) {
		status, details = re.Status, re.Details
	}
	reason, _ := details["reason"].(string)
	if code != "key_not_instance_capable" || (reason != "cell_first" && reason != "other_cell") {
		reason = ""
	}
	if endsSentence(msg) {
		m.say(printable(fmt.Sprintf(MeshBootstrapRetrySentenceText, code, strings.TrimRightFunc(msg, unicode.IsSpace),
			MeshOffSessionSentenceText), 1<<20))
	} else {
		m.say(printable(fmt.Sprintf(MeshOffSessionText, code, msg), 1<<20))
	}
	if reason == "cell_first" { // v0.3 §19.6: this host's key can't add sessions any more
		m.say(MeshCellFirstText)
		m.Host.OnMeshLocalNotice("mesh-cell-first", MeshCellFirstText, true)
	}
	if code == "client_update_required" { // v0.7 §26.5: a mesh in grants mode, an older client
		m.say(MeshClientUpdateText)
		m.Host.OnMeshLocalNotice("mesh-client-update", MeshClientUpdateText, true)
	}
	if code == "cell_moved" { // v0.9 §30.4: started on another computer
		m.say(m.movedText())
		m.Host.OnMeshLocalNotice("mesh-cell-moved", m.movedText(), true)
	}
	source := "proxy"
	if status != 0 {
		source = "registry"
	}
	kv := []any{"code", code, "source", source}
	if reason != "" {
		kv = append(kv, "reason", reason)
	}
	m.Host.Event("mesh_stopped", kv...)
	m.mu.Lock()
	m.publishErr, m.publishErrHTTP, m.publishErrReason = code, status, reason
	m.stopped = true
	m.mu.Unlock()
	m.writePeerView()
	if m.cancel != nil {
		m.cancel()
	}
}

// mintStopCodes is the generated MintStopCodes (MESH_MINT_STOP_CODES) as a set.
var mintStopCodes = func() map[string]bool {
	s := make(map[string]bool, len(MintStopCodes))
	for _, c := range MintStopCodes {
		s[c] = true
	}
	return s
}()

// mintOrStop is MeshMode._mint_or_stop's answer handling (the timers are the caller's): mint; on a failure the
// mint_failed event and the next try after MintRetryGap, except where mesh mode ends over the answer: cell_moved (its
// text and notice, then off) and MESH_MINT_STOP_CODES (the stop line, the review's short sentence form after a full stop; client_update_required's text and notice), never tried again. False: mesh mode ended (or had).
// The bootstrap's own mint is not this: its failures go to the bootstrap's stop codes and backoff.
func (m *Mode) mintOrStop() bool {
	m.mu.Lock()
	stopped := m.stopped
	m.mu.Unlock()
	if stopped {
		return false
	}
	err := m.mint()
	if err == nil {
		return true
	}
	code, msg := errCodeMsg(err)
	m.Host.Event("mint_failed", "code", code)
	m.mu.Lock()
	m.mintNext = time.Now().Add(MintRetryGap)
	m.mu.Unlock()
	source := "proxy"
	var re *RegError
	if errors.As(err, &re) && re.Status != 0 {
		source = "registry"
	}
	switch {
	case code == "cell_moved": // v0.9 §30.4: started on another computer: one notice, then off
		m.say(m.movedText())
		m.Host.OnMeshLocalNotice("mesh-cell-moved", m.movedText(), true)
		m.stopMode(code, source)
		return false
	case mintStopCodes[code]:
		if endsSentence(msg) {
			m.say(printable(fmt.Sprintf(MeshBootstrapRetrySentenceText, code,
				strings.TrimRightFunc(msg, unicode.IsSpace), MeshOffSessionShortSentenceText), 1<<20))
		} else {
			m.say(printable(fmt.Sprintf(MeshOffSessionShortText, code, msg), 1<<20))
		}
		if code == "client_update_required" {
			m.say(MeshClientUpdateText)
			m.Host.OnMeshLocalNotice("mesh-client-update", MeshClientUpdateText, true)
		}
		m.stopMode(code, source)
		return false
	}
	return true
}

// stopMode is MeshMode.stop_mode(code=, source=): mesh mode ends now (local peers keep working): stopped with its
// code (the peer view's `mesh_stopped`), the mesh_stopped event, every link closed with `leaving`, the peer view
// written at once. Unlike Stop (the shutdown) it deletes no peer record. The loops end with the context.
func (m *Mode) stopMode(code, source string) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped, m.stoppedCode = true, code
	links := m.linksToCloseLocked()
	ln := m.listenLn
	m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if m.preauth != nil {
		m.preauth.ShutAll()
	}
	m.Host.Event("mesh_stopped", "code", code, "source", source)
	for _, ml := range links {
		ml.CloseWith("leaving")
	}
	m.writePeerView()
}

// bootstrapRetryLine is MeshMode._bootstrap's first retry line: f"{e.code}: {e}; {MESH_TEXT_RETRYING}", or, where
// `{code}: {text}` ends in a full stop (mesh_ends_sentence, the review's rule), the tail as a sentence
// of its own: f"{e.code}: {str(e).rstrip()} {MESH_TEXT_RETRYING_SENTENCE}" (never a ".;" join).
func bootstrapRetryLine(code, msg string) string {
	if endsSentence(msg) {
		return fmt.Sprintf(MeshBootstrapRetrySentenceText, code, strings.TrimRightFunc(msg, unicode.IsSpace),
			MeshRetryingSentenceText)
	}
	return fmt.Sprintf(MeshBootstrapRetryText, code, msg, MeshRetryingText)
}

// endsSentence is mesh_ends_sentence: does a stderr line's text end in a full stop (trailing white space aside)?
func endsSentence(s string) bool {
	return strings.HasSuffix(strings.TrimRightFunc(s, unicode.IsSpace), ".")
}

// reregisterAfter: does a bootstrap step that failed with code register again before the next try? The registry may
// not know the instance (any more, MESH_REREGISTER_CODES), or its key moved (pop_invalid). A mint refused because
// this host's clock is too far off (clock_skew) is not that: the registration took, and doing it again changes
// nothing.
func (m *Mode) reregisterAfter(code string) bool {
	m.mu.Lock()
	clock := m.authError == "clock_skew"
	m.mu.Unlock()
	return code == "instance_not_found" || (code == "pop_invalid" && !clock)
}

// bootstrapOnce is one try of MeshMode._bootstrap: the registration unless *registered (then set), the mint, the
// JWKS and the rest.
func (m *Mode) bootstrapOnce(registered *bool) error {
	if !*registered {
		if err := m.register(); err != nil {
			return err
		}
		*registered = true
	}
	if err := m.mint(); err != nil {
		return err
	}
	if m.JWKS.Get(m.ctx) == nil {
		return errors.New("jwks_unavailable")
	}
	// Mark registered before initial revocations/publish/peers write peers.json so
	// peers.json starts with registered=true and avoids a redundant rewrite on the next poll.
	m.mu.Lock()
	m.registered = true
	m.mu.Unlock()
	if err := m.openListener(); err != nil {
		m.Host.Event("mesh_listen_failed", "error", err.Error())
	}
	_ = m.pollRevocations(0)
	m.publishFirst()
	_ = m.pollPeers(0)
	return nil
}

// publishFirst is the bootstrap's first publish (§8.3: right after the first token), after the relay listen had its
// chance to come up (relayFirst).
func (m *Mode) publishFirst() {
	m.relayFirst()
	m.mu.Lock()
	m.firstPublish = true
	m.mu.Unlock()
	_ = m.publish()
}

// publishSoon is publish_if_due's #2190 gap for a candidate change (the relay marker coming or going): one publish
// once publish_gap_s has passed since the last PUT CAME BACK, after waiting for one still in flight (the registry
// counts from the request's arrival, which can be late on a fresh connection; the answer is never before it). None
// sent yet but one about to be: counted from now. Never a PUT the registry would refuse with a 429 (the change then
// waited publish_s). Changes while one waits ride on it: a flapping listen makes one publish at the deadline, not a
// burst.
func (m *Mode) publishSoon() {
	m.mu.Lock()
	if m.pubPending {
		m.mu.Unlock()
		return
	}
	m.pubPending = true
	since := time.Now()
	m.mu.Unlock()
	go m.task("publish", func() {
		for {
			m.mu.Lock()
			at := m.pubDoneAt
			if at.IsZero() {
				at = since
			}
			d := max(time.Until(at.Add(m.dur("publish_gap_s"))), time.Until(m.pubNext)) // pubNext zero: long past
			if m.pubInFlight > 0 && d < 20*time.Millisecond {
				d = 20 * time.Millisecond // a PUT on its way: its answer sets the gap's start
			}
			if d <= 0 {
				m.pubPending = false
				m.mu.Unlock()
				break
			}
			m.mu.Unlock()
			if !m.sleepCtx(d) {
				return
			}
		}
		_ = m.publish()
	}, func() {
		m.mu.Lock()
		m.pubPending = false
		m.mu.Unlock()
	})
}

// relayFirst ports MeshMode._relay_first (links up first, P1): the relay listen starts before the first publish,
// which waits for its `ready` at most relay_first_s, so the first record already carries the `relay` marker. The
// wait ends early when the first listen fails; there is none where relayLoop tries no listen at once (no `relay`
// claim in our own list, our own credentials not fine, no token). A listen not up in time: the record goes out
// without the marker, and the `ready` publishes it later (relayText).
func (m *Mode) relayFirst() {
	m.startPart("relay", m.relayLoop, m.relayFailed) // runs while our own list's `relay` claim offers the relay (relay_claim)
	m.mu.Lock()
	tok := m.token
	m.mu.Unlock()
	if _, ok := m.relayClaim(); !ok || m.OwnOK() != "" || tok == "" {
		return
	}
	// relay_first_s 0 (or less) means no wait, as in Python (dur would read it as unset: the default 3 s)
	bound := DefaultTiming["relay_first_s"]
	if v, ok := m.Cfg.Timing["relay_first_s"]; ok {
		bound = v
	}
	t0 := time.Now()
	for !m.relaySettled.Load() && time.Since(t0) < time.Duration(bound*float64(time.Second)) {
		if !m.sleepCtx(20 * time.Millisecond) {
			return
		}
	}
	m.mu.Lock()
	up := m.relayUp
	m.mu.Unlock()
	m.Host.Event("relay_listen_first", "up", up, "waited_ms", time.Since(t0).Milliseconds())
}

// regBody is MeshMode._registration_body: the registration body with its `proof` over the body without it (§5.6):
// the challenge form `c1.new.<challenge>.<sig>` (§4.3a) with a challenge, else the timestamp form at this host's time
// + offsetS (the bounded registry-Date offset, §4.3a "Every other PoP").
func (m *Mode) regBody(path, challenge string, offsetS int64) (map[string]any, error) {
	body := map[string]any{
		"aid":       m.Ident.Aid,
		"name":      m.Cfg.Agent,
		"key_alg":   "ed25519",
		"pop_spki":  B64U(m.Ident.SPKI),
		"pop_cert":  B64U(m.Ident.CertBytes),
		"isolation": m.Cfg.Tier,
	}
	if !m.clientInfoRefused {
		body["os"] = runtime.GOOS
		if m.Cfg.ClientVersion != "" {
			body["client_version"] = m.Cfg.ClientVersion
		}
	}
	if m.Cfg.Cell != "" {
		body["instance_id"] = m.Cfg.Cell
	}
	// what `proof` signs as its body: the body without `proof` in the ASCII JSON of §1.5 (mesh_registration_body_bytes:
	// sorted keys, no spaces, ensure_ascii), whatever bytes encoding/json then sends
	rawNoProof := []byte(pyjson.Canonical(body))
	var proof string
	var err error
	if challenge != "" {
		proof, err = m.Ident.RegChallengeProof(path, challenge, rawNoProof)
	} else {
		proof, err = m.Ident.PoPHeaderAt("new", "POST", path, rawNoProof, time.Now().Unix()+offsetS)
	}
	if err != nil {
		return nil, err
	}
	body["proof"] = proof
	return body, nil
}

func errCodeFrom(res RequestResult) (string, map[string]any) {
	if res.JSON == nil {
		return "", nil
	}
	em, _ := res.JSON["error"].(map[string]any)
	if em == nil {
		return "", nil
	}
	code, _ := em["code"].(string)
	det, _ := em["details"].(map[string]any)
	return code, det
}

// register is MeshMode.register: POST /meshes/{id}/instances (§5.6), idempotent for the same key; `proof` signs the
// body without it. §4.3a: a challenge fetched right before each try and used once (registrationChallenge), so this
// host's clock plays no part; a 401 challenge_invalid (whatever its reason) is tried once more with a new challenge,
// and a second one in a row is returned with MeshChallengeInvalidText (the bootstrap's backoff retries). A registry
// that serves no challenges gets the timestamp form, with the bounded Date offset. v0.3 §17.7: `os` and
// `client_version` go along; a registry that doesn't know them answers 400 bad_field naming one, and the
// registration is sent once more without both, which holds for the rest of this session.
func (m *Mode) register() error {
	path := "/meshes/" + m.MeshID + "/instances"
	// at most RegChallengesPerCall challenges per call: "in a row" means in a row (a bad_field retry between two
	// challenge_invalid starts the count again), and the call never spends more than two
	challengeRetried := false
	fetches := 0
	var res RequestResult
	for {
		sent := !m.clientInfoRefused // os always goes along until refused (regBody)
		var err error
		res, err = m.registerOnce(path, &fetches)
		if err == nil {
			break
		}
		e, ok := err.(*RegError)
		if !ok {
			return err
		}
		if e.Code == "challenge_invalid" && e.RegForm == "c1" {
			var reason any
			if r, ok := e.Details["reason"].(string); ok && regChallengeReasonRe.MatchString(r) {
				reason = r
			}
			m.Host.Event("mesh_reg_challenge_invalid", "reason", reason, "again", challengeRetried)
			if !challengeRetried && fetches < RegChallengesPerCall {
				challengeRetried = true
				continue
			}
			return &RegError{Code: "challenge_invalid", Msg: MeshChallengeInvalidText, Status: e.Status,
				RetryAfter: e.RetryAfter, Details: e.Details, ServerDate: e.ServerDate, RegForm: e.RegForm}
		}
		if e.Code == "bad_pop_key" {
			m.noteCertAhead(e)
		}
		f, _ := e.Details["field"].(string)
		if !(sent && e.Code == "bad_field" && (f == "os" || f == "client_version")) {
			return e
		}
		m.clientInfoRefused = true
		m.Host.Event("client_info_refused", "field", f)
		challengeRetried = false
		if !m.regChallengeAbsent && fetches >= RegChallengesPerCall {
			return e // the next registration (the bootstrap's backoff) goes without the fields
		}
	}
	// MeshMode.register's own refusals of the answer, with its texts (MeshError(code, text): no HTTP status, so a stop
	// over one is the proxy's own, source "proxy")
	ins, _ := res.JSON["instance"].(map[string]any)
	iid, _ := ins["instance_id"].(string)
	if !ObjRe.MatchString(iid) || !strings.HasPrefix(iid, "ins_") {
		return &RegError{Code: "bad_answer", Msg: RegNoInstanceText}
	}
	if aid, ok := ins["aid"]; ok && aid != nil && aid != any(m.Ident.Aid) { // ins.get("aid") not in (None, aid)
		return &RegError{Code: "bad_aid", Msg: BadAidText}
	}
	if m.Cfg.Cell != "" && iid != m.Cfg.Cell {
		return &RegError{Code: "bad_answer", Msg: RegOtherInstanceText}
	}
	isNew := iid != m.IID
	if isNew {
		if err := m.Ident.SaveInstance(iid); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.IID = iid
	m.mu.Unlock()
	m.polMu.Lock()
	m.policy.OwnInsID = iid
	m.polMu.Unlock()
	m.Host.Event("mesh_registered", "instance_id", iid)
	if m.OnRegister != nil {
		m.OnRegister(iid)
	}
	if isNew && m.OnInstance != nil {
		m.OnInstance(iid)
	}
	return nil
}

func (m *Mode) mintBody() map[string]any {
	body := map[string]any{"instance_id": m.IID}
	if !m.mintCompat {
		body["features"] = []string{"rules"}
		body["launch_id"] = m.launchID
		if lm := m.Cfg.LaunchMode.MintValue(); lm != nil { // mint_body: dict(self.launch_mode) when the launcher wrote one
			d := make(map[string]any, len(lm)) // the registry body goes through encoding/json: a JSON object, not a KV list
			for _, kv := range lm {
				d[kv.K] = kv.V
			}
			body["launch_mode"] = d
		}
	}
	return body
}

// #3041 (client resilience): this cell's own clock and sign-in, so a send never blames the other cell for them.
// regCall's auth kinds are MeshMode._call's: "key" the mesh:join key, "key+pop" the key plus the PoP, "mt" the
// member token plus the PoP.
const (
	authKey    = "key"
	authKeyPoP = "key+pop"
	authMT     = "mt"
)

// ownRefusalCodes is the generated OwnRefusalCodes (gen_texts.py reads them from MeshMode._call's source) as a set:
// the codes that count as this cell's own sign-in failing on a key or key+pop call, beside any 401.
var ownRefusalCodes = func() map[string]bool {
	s := make(map[string]bool, len(OwnRefusalCodes))
	for _, c := range OwnRefusalCodes {
		s[c] = true
	}
	return s
}()

// clockNotice is _last_clock_notice: the kind ("bounded", "unbounded") and offset of the clock notice last said.
type clockNotice struct {
	kind   string
	offset int64
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// pyFields fills Python str.format fields ({name}) of a generated template.
func pyFields(tmpl string, kv ...string) string {
	return strings.NewReplacer(kv...).Replace(tmpl)
}

func (m *Mode) now() time.Time {
	if m.testNow != nil {
		return m.testNow()
	}
	return time.Now()
}

// say is MeshMode.say: one line on the proxy's stderr.
func (m *Mode) say(text string) {
	w := m.sayTo
	if w == nil {
		w = os.Stderr
	}
	_, _ = io.WriteString(w, "ipc-proxy: mesh: "+text+"\n")
}

// meshErrorCode is mesh_error_code: the answer's §6.1 error code, or "".
func meshErrorCode(j map[string]any) string {
	em, _ := j["error"].(map[string]any)
	if c, ok := em["code"].(string); ok && meshErrCodeRe.MatchString(c) {
		return c
	}
	return ""
}

// HTTPDate is mesh_http_date: an HTTP Date header as a UTC time (zero: none or unreadable). Python's
// email.utils.parsedate_to_datetime takes the RFC 7231 forms and RFC 5322's numeric zones; http.ParseTime the
// first, net/mail the second.
func HTTPDate(v string) time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.UTC()
	}
	if t, err := mail.ParseDate(v); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// LocalFault is MeshMode.local_fault: this cell's own failure a send names instead of the other cell
// ("mesh_stopped", "clock_skew", "mesh_auth_failed"), or "".
func (m *Mode) LocalFault() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.stopped:
		return "mesh_stopped"
	case m.authError == "clock_skew":
		return "clock_skew"
	case m.authError != "":
		return "mesh_auth_failed"
	}
	return ""
}

// AuthState is (auth_error, clock_skew_s, clock_offset_s) now; hasSkew is false while clock_skew_s is None.
func (m *Mode) AuthState() (authErr string, skew int64, hasSkew bool, offset int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockSkewS != nil {
		skew, hasSkew = *m.clockSkewS, true
	}
	return m.authError, skew, hasSkew, m.clockOffsetS
}

// handlePopClockSkew is _handle_pop_clock_skew: on a 401 pop_invalid, the registry's Date (the TLS-authenticated
// answer's) against this host's clock. Within ClockSkewNoticeS a stale offset and clock_skew_s are cleared; up to
// ClockSkewMaxS either way the PoP timestamps take the offset; past it nothing is corrected and the cell's own
// sign-in counts as failing (clock_skew). A notice is said again only for another kind or an offset more than 30 s
// from the one said. True: the offset moved by more than 30 s, so the caller may retry once.
func (m *Mode) handlePopClockSkew(serverDate time.Time) bool {
	if serverDate.IsZero() {
		return false
	}
	offset := int64(math.RoundToEven(serverDate.Sub(m.now()).Seconds())) // Python's round(): half to even
	m.mu.Lock()
	prev := m.clockOffsetS
	if absInt64(offset) <= ClockSkewNoticeS {
		if prev == 0 && m.clockSkewS == nil {
			m.mu.Unlock()
			return false
		}
		m.clockOffsetS, m.clockSkewS, m.lastClockNotice = 0, nil, nil
		m.Reg.SetClockOffset(0) // under m.mu with clockOffsetS: the two never disagree (#3042 N1)
		m.mu.Unlock()
		m.Host.Event("mesh_clock_skew", "code", "cleared", "offset_s", int64(0))
		m.writePeerView()
		return prev != 0
	}
	dir, code := "ahead of", "ahead"
	if offset > 0 {
		dir, code = "behind", "behind"
	}
	sk := offset
	m.clockSkewS = &sk
	kind, tmpl, retry := "bounded", ClockSkewTmpl, absInt64(offset-prev) > 30
	if absInt64(offset) <= ClockSkewMaxS {
		m.clockOffsetS = offset
	} else {
		m.clockOffsetS, m.authError = 0, "clock_skew"
		kind, tmpl, code, retry = "unbounded", ClockSkewUnboundedTmpl, "unbounded", false
	}
	last := m.lastClockNotice
	tell := last == nil || last.kind != kind || absInt64(offset-last.offset) > 30
	if kind == "bounded" && offset > 0 && m.lists[m.MeshID].clockBack() > 0 {
		tell = false // the cell is paused meanwhile, and that is said (ClockBackText)
	}
	if tell {
		m.lastClockNotice = &clockNotice{kind: kind, offset: offset}
	}
	// the signing offset is set under m.mu with clockOffsetS, so a concurrent answer can't leave "no skew" recorded
	// while every PoP is still signed with an offset (#3042 N1)
	m.Reg.SetClockOffset(m.clockOffsetS)
	m.mu.Unlock()
	if m.testAfterSkewUnlock != nil {
		m.testAfterSkewUnlock()
	}
	m.Host.Event("mesh_clock_skew", "code", code, "offset_s", offset)
	if tell {
		text := pyFields(tmpl, "{skew_s}", strconv.FormatInt(absInt64(offset), 10), "{dir}", dir)
		m.say(text)
		m.Host.OnMeshLocalNotice("mesh-clock-skew", text, true)
	}
	m.writePeerView()
	return retry
}

// noteAuthError is _note_auth_error: this cell's own sign-in failing, so the peer view, the diagnose and a send
// name it instead of blaming the other cell. A non-persistent code counts from its second failure on.
func (m *Mode) noteAuthError(code string, persistent bool) {
	m.mu.Lock()
	m.authErrorCount++
	if !persistent && m.authErrorCount < 2 {
		m.mu.Unlock()
		return
	}
	changed := m.authError != code
	m.authError = code
	m.mu.Unlock()
	if changed && code != "clock_skew" {
		text := pyFields(AuthFailedTmpl, "{code}", code)
		m.say(text)
		m.Host.OnMeshLocalNotice("mesh-auth-failed", text, true)
	}
	if changed {
		m.writePeerView()
	}
}

// clearAuthError is _clear_auth_error(clock) (an answer that took the sign-in): a stale clock_skew_s goes too once no
// offset is applied. clock false: the call carried no timestamp the registry checked (a challenge-form registration,
// its challenge, §4.3a), so it says nothing about this host's clock: a clock_skew failure and the measured skew stay
// as they are.
func (m *Mode) clearAuthError(clock bool) {
	m.mu.Lock()
	if !clock && m.authError == "clock_skew" {
		m.mu.Unlock()
		return
	}
	had := m.authError != ""
	m.authError, m.authErrorCount = "", 0
	if clock && m.clockOffsetS == 0 && m.clockSkewS != nil {
		m.clockSkewS, m.lastClockNotice = nil, nil
		had = true
	}
	m.mu.Unlock()
	if had {
		m.writePeerView()
	}
}

// noteRefusal is the end of MeshMode._call for a non-2xx answer: which refusals count as this cell's own sign-in
// failing, and how (persistent at once, or from the second).
// askRemint schedules a fresh member token on the next controlTick, at most once per remintGap (10 s, doubling
// up to 300 s while refusals continue; #3859, matching Python MeshMode._ask_remint).
func (m *Mode) askRemint(why string, replaced bool) bool {
	now := m.now()
	m.mu.Lock()
	if m.remintGap == 0 {
		m.remintGap = remintGapInit
	}
	if !replaced {
		m.remintRefusedAt = now
	}
	due := !replaced && (m.remintAsked.IsZero() || now.Sub(m.remintAsked) >= m.remintGap)
	if due {
		m.remintAsked = now
		m.remintGap *= 2
		if m.remintGap > remintGapMax {
			m.remintGap = remintGapMax
		}
		m.tokenAt = time.Time{} // controlTick mints on the next tick (within a second)
	}
	m.mu.Unlock()
	if due && m.Host != nil {
		m.Host.Event("mesh_token_remint", "why", why)
	}
	return due
}

func (m *Mode) noteRefusal(auth string, status int, code string, hasPoP bool, bearer string, serverDate time.Time) {
	switch {
	case code == "cell_paused":
		// §35.4 pauses the cell (_enter_paused, not in this build); never this cell's sign-in
	case code == "pop_invalid" && hasPoP:
		m.mu.Lock()
		skew, offset := m.clockSkewS, m.clockOffsetS
		m.mu.Unlock()
		// clock_skew only while the clock is still uncorrected: with a bounded offset that lines up with the
		// registry's Date, this pop_invalid has another cause
		uncorrected := skew != nil && absInt64(*skew) > ClockSkewNoticeS && (offset == 0 || (!serverDate.IsZero() &&
			absInt64(int64(math.RoundToEven(serverDate.Sub(m.now()).Seconds()-float64(offset)))) > ClockSkewNoticeS))
		if uncorrected {
			m.noteAuthError("clock_skew", true)
		} else {
			m.noteAuthError("pop_invalid", true)
		}
	case code == "challenge_invalid":
		// §4.3a: the registration's challenge, not this cell's sign-in: register fetches a new one and tries once
		// more, and reports a second one (MeshChallengeInvalidText); never a sign-in failure
	case (code == "member_token_invalid" || code == "member_revoked") && auth == authMT:
		m.mu.Lock()
		replaced := bearer != m.token
		m.mu.Unlock()
		m.askRemint(code, replaced)
		if !replaced {
			m.noteAuthError(code, false)
		}
	case (auth == authKey || auth == authKeyPoP) && (status == 401 || ownRefusalCodes[code]):
		m.noteAuthError(code, true)
	case auth == authMT && code == "instance_revoked":
		m.noteAuthError(code, true)
	case auth == authMT && status == 401:
		m.noteAuthError(code, false)
	}
}

// regCall is MeshMode._call's sign-in handling around one registry call: a 2xx clears this cell's sign-in failure;
// a 401 pop_invalid whose Date moved the clock offset is retried once with it; any other refusal goes to
// noteRefusal.
func (m *Mode) regCall(auth string, opts RequestOpts) RequestResult {
	res, _ := m.regCallProof(auth, opts, nil)
	return res
}

// regCallProof is regCall with MeshMode._call's `ts_proof`: a registration in the timestamp form (§5.6), tsProof(off)
// -> its body with the `proof` signed at this host's time + off (the registry client's clock offset); its 401
// pop_invalid takes the registry's Date exactly as a PoP header's does (the bounded offset, one retry). A call that
// carried no timestamp the registry checked (a key call: the challenge, a challenge-form registration) clears no
// clock_skew failure on success (_clear_auth_error(clock=False)). The error is tsProof's.
func (m *Mode) regCallProof(auth string, opts RequestOpts, tsProof func(off int64) (map[string]any, error)) (
	RequestResult, error) {
	var res RequestResult
	proved := opts.PoPIdent != nil || tsProof != nil // a timestamp the registry checks goes along
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 && auth == authMT { // _call reads self.token again for the retry
			m.mu.Lock()
			if m.token != "" {
				opts.Bearer = m.token
			}
			m.mu.Unlock()
		}
		if tsProof != nil {
			body, err := tsProof(m.Reg.ClockOffset())
			if err != nil {
				return RequestResult{}, err
			}
			opts.Body = body
		}
		sentAt := m.now() // #3859: only reset remintGap for answers to requests sent after the last refusal
		if m.testRegDo != nil {
			res = m.testRegDo(opts)
		} else {
			res = m.Reg.Do(m.ctx, opts)
		}
		if res.Status >= 200 && res.Status < 300 {
			m.clearAuthError(proved)
			if auth == authMT {
				m.mu.Lock()
				if m.remintGap > remintGapInit && opts.Bearer == m.token && sentAt.After(m.remintRefusedAt) {
					m.remintGap = remintGapInit
				}
				m.mu.Unlock()
			}
			return res, nil
		}
		code := meshErrorCode(res.JSON)
		if code == "" {
			code = "unreachable"
			if res.Status != 0 {
				code = fmt.Sprintf("http_%d", res.Status)
			}
		}
		if res.Status == 401 && code == "pop_invalid" && proved && attempt == 0 && m.handlePopClockSkew(res.ServerDate) {
			continue
		}
		m.noteRefusal(auth, res.Status, code, proved, opts.Bearer, res.ServerDate)
		return res, nil
	}
	return res, nil
}

func (m *Mode) mint() error {
	path := "/meshes/" + m.MeshID + "/credential"
	res := m.regCall(authKeyPoP, RequestOpts{
		Method:    "POST",
		Path:      path,
		Body:      m.mintBody(),
		Bearer:    m.Cfg.Key,
		PoPIdent:  m.Ident,
		PoPInstID: m.IID,
	})
	if res.Status == 400 {
		code, det := errCodeFrom(res)
		f, _ := det["field"].(string)
		if code == "bad_field" && f != "" && f != "instance_id" && !m.mintCompat {
			m.mintCompat = true
			m.Host.Event("mint_fields_refused", "field", f)
			res = m.regCall(authKeyPoP, RequestOpts{
				Method:    "POST",
				Path:      path,
				Body:      m.mintBody(),
				Bearer:    m.Cfg.Key,
				PoPIdent:  m.Ident,
				PoPInstID: m.IID,
			})
		}
	}
	// MeshWarmGate.note: a warming or down registry (or none at all, twice) holds the next mint back (controlTick)
	gcode, gdet := errCodeFrom(res)
	gra := res.RetryAfter
	if gra == 0 && res.Status == 503 {
		if ra, ok := RetryAfterSeconds(gdet["retry_after_s"], time.Now()); ok && ra > 0 {
			gra = time.Duration(ra * float64(time.Second))
		}
	}
	m.mintGate.note(res.Status, gcode, gra, gcode != "")
	if res.Status < 200 || res.Status >= 300 || res.JSON == nil {
		code, _ := errCodeFrom(res)
		if code == "client_update_required" {
			m.Host.Event("mesh_client_update_required")
		}
		if code == "" && res.Status >= 200 && res.Status < 300 {
			return errors.New("bad_answer")
		}
		return regErrFrom(res)
	}
	tok, _ := res.JSON["member_token"].(string)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return errors.New("bad_answer")
	}
	pb, err := B64UDecode(parts[1])
	if err != nil {
		return errors.New("bad_answer")
	}
	claims, err := jsonObj(pb)
	if err != nil {
		return errors.New("bad_answer")
	}
	sub, _ := claims["sub"].(string)
	aud, _ := claims["aud"].(string)
	mbr, _ := claims["mbr"].(string)
	cnf, _ := claims["cnf"].(map[string]any)
	s256, _ := cnf["spki_s256"].(string)
	exp, okExp := exactInt(claims["exp"])
	iat, okIat := exactInt(claims["iat"])
	if sub != m.IID || aud != m.MeshID || s256 != m.Ident.S256 || !okExp || !okIat {
		return errors.New("bad_answer")
	}
	// No `relay_url` (or any other host) from the mint answer is read: every relay connection goes to the registry's
	// own host (mesh_ws_connect), on our own signed list's `relay` claim port (relayOriginURL).
	m.mu.Lock()
	m.token = tok
	m.tokenMbr = mbr
	m.tokenIat = iat
	m.tokenExp = exp
	m.tokenAt = time.Now()
	m.polMu.Lock()
	m.policy.OwnMbrID = mbr
	m.polMu.Unlock()
	links := make([]*MeshLink, 0, len(m.direct))
	for _, ml := range m.direct {
		links = append(links, ml)
	}
	m.mu.Unlock()
	for _, ml := range links {
		ml.SendT(map[string]any{"t": "token", "member_token": tok})
	}
	return nil
}

func (m *Mode) ownList() *RevocationList {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lists[m.MeshID].inForce()
}

// heldLists is a copy of the accepted lists as every check reads them (inForce). Called under m.mu.
func (m *Mode) heldLists() map[string]*RevocationList {
	out := make(map[string]*RevocationList, len(m.lists))
	for k, v := range m.lists {
		out[k] = v.inForce()
	}
	return out
}

func (m *Mode) OwnOK() string {
	m.mu.Lock()
	own := m.lists[m.MeshID].inForce()
	iid, mbr, iat, exp := m.IID, m.tokenMbr, m.tokenIat, m.tokenExp
	m.mu.Unlock()
	return OwnOK(own, iid, mbr, iat, exp, time.Now().Unix())
}

func (m *Mode) OwnMbr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokenMbr
}

func (m *Mode) MeshLabel() string {
	own := m.ownList()
	if own != nil {
		if nm, ok := own.Claims["mesh_name"].(string); ok && nm != "" {
			return nm
		}
	}
	return m.MeshID
}

func trafficPolicyOf(own *RevocationList, now int64) string {
	if own == nil || own.Exp <= now || own.MeshStatus != "active" {
		return "closed"
	}
	v, _ := own.Claims["traffic"].(string)
	if v == "open" || v == "own" {
		return v
	}
	return "closed"
}

func (m *Mode) TrafficPolicy() string {
	return trafficPolicyOf(m.ownList(), time.Now().Unix())
}

func (m *Mode) Delivery() DeliveryPolicy {
	out := DeliveryPolicy{
		TTLS:     DeliveryTTLDefaultS,
		Offline:  "drop",
		QueueMax: DeliveryQueueDefault,
		Overflow: "drop_newest",
	}
	own := m.ownList()
	if own == nil || own.Exp <= time.Now().Unix() || own.MeshStatus != "active" {
		return out
	}
	d, _ := own.Claims["delivery"].(map[string]any)
	if d == nil {
		return out
	}
	v, ok := exactInt(d["v"])
	if !ok || v != 1 {
		return out
	}
	minTTL := 30.0
	if m.Cfg.DeliveryTTLMin != nil {
		minTTL = m.Cfg.DeliveryTTLMin()
	}
	if ttl, ok := exactInt(d["ttl_s"]); ok && float64(ttl) >= minTTL && ttl <= DeliveryTTLMaxS {
		out.TTLS = int(ttl)
	}
	if off, _ := d["offline"].(string); off == "queue" {
		if q, ok := exactInt(d["queue_max"]); ok && q >= DeliveryQueueMin && q <= DeliveryQueueMax {
			out.Offline = "queue"
			out.QueueMax = int(q)
			if ov, _ := d["overflow"].(string); ov == "drop_newest" || ov == "drop_oldest" {
				out.Overflow = ov
			}
		}
	}
	return out
}

// GrantsOn ports grants_on: a list without `policy_mode` (or `preset`) is a preset; ANY other value (an empty
// string, a number, null) is handled as access rules, so an unknown mode fails closed, never back to a preset.
func (m *Mode) GrantsOn() bool {
	own := m.ownList()
	if own == nil {
		return false
	}
	mode, _ := policyModeOf(own)
	return mode != "preset"
}

// policyModeOf is `own.get("policy_mode", "preset")`: the mode when it is a string (absent: "preset"), and
// whether it is one. A non-string value gives ("", false): neither "preset" nor "grants", i.e. fail closed.
func policyModeOf(own *RevocationList) (string, bool) {
	if own == nil {
		return "preset", true
	}
	v, present := own.Claims["policy_mode"]
	if !present {
		return "preset", true
	}
	pm, ok := v.(string)
	if !ok {
		return "", false
	}
	return pm, true
}

// LinkAllowed is PolicyEngine.LinkAllowed under polMu (the engine has no lock of its own).
func (m *Mode) LinkAllowed(peerMesh, peerIns string) bool {
	m.polMu.Lock()
	defer m.polMu.Unlock()
	return m.policy.LinkAllowed(peerMesh, peerIns)
}

func newLaunchID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return B64U(b[:])
}

func (m *Mode) RulesNow() *AccessRules {
	own := m.ownList()
	if own == nil || own.Exp <= time.Now().Unix() || own.MeshStatus != "active" {
		return nil
	}
	pm, _ := own.Claims["policy_mode"].(string)
	if pm != "grants" {
		return nil
	}
	m.polMu.Lock()
	defer m.polMu.Unlock()
	return m.policy.CurrentRules()
}

// PeerOfAid is the registry record's name for the session `aid`, and whether it is one of this person's own cells.
func (m *Mode) PeerOfAid(aid string) (name string, own bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.peers {
		if r.Aid == aid {
			if name == "" {
				name = r.Name
			}
			own = own || r.Own
		}
	}
	return name, own
}

func (m *Mode) GrantsIdentity(peerAid string, link *MeshLink) (meshID, iid, mbr string, ok bool) {
	if c := link.Claims(); c != nil && c.Sub != "" {
		return c.Aud, c.Sub, c.Mbr, true
	}
	m.mu.Lock()
	var match *PeerRecord
	count := 0
	for _, r := range m.peers {
		if r.Aid == peerAid {
			match = r
			count++
		}
	}
	m.mu.Unlock()
	if count == 1 && match != nil {
		return match.MeshID, match.InstanceID, "", true
	}
	return m.Host.CellIdent(peerAid)
}

func (m *Mode) GrantsCheck(peerAid string, link *MeshLink, capName, direction string) string {
	rules := m.RulesNow()
	if rules == nil {
		return "rules_unavailable"
	}
	pMesh, pIID, pMbr, ok := m.GrantsIdentity(peerAid, link)
	if !ok || pMesh != m.MeshID || pIID == "" {
		return "not_granted"
	}
	pHex, okHex := PeerHex(pIID)
	if !okHex {
		return "not_granted"
	}
	sameMbr := pMbr != "" && pMbr == m.OwnMbr()
	return GrantsRefusal(rules, m.Cfg.LaunchMode, pHex, sameMbr, capName, direction)
}

func (m *Mode) PolicyCovers(peerAid string, link *MeshLink) bool {
	pol := m.TrafficPolicy()
	if pol == "closed" {
		return false
	}
	if c := link.Claims(); c != nil {
		if c.Aud != m.MeshID {
			return false
		}
		if pol == "open" {
			return true
		}
		return pol == "own" && c.Mbr != "" && c.Mbr == m.OwnMbr()
	}
	m.mu.Lock()
	var match *PeerRecord
	count := 0
	for _, r := range m.peers {
		if r.Aid == peerAid && r.MeshID == m.MeshID {
			match = r
			count++
		}
	}
	m.mu.Unlock()
	if count == 1 && match != nil {
		if pol == "open" {
			return true
		}
		return pol == "own" && match.Own
	}
	pMesh, _, pMbr, ok := m.Host.CellIdent(peerAid)
	if !ok || pMesh != m.MeshID {
		return false
	}
	if pol == "open" {
		return true
	}
	return pol == "own" && pMbr != "" && pMbr == m.OwnMbr()
}

// ListedOwn: does the registry's record of the cell iid mark it as this person's, and is there one?
func (m *Mode) ListedOwn(iid string) (own, listed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.peers[iid]
	return r != nil && r.Own, r != nil
}

// NamedAids is the addresses of every cell of our own mesh the registry lists under name.
func (m *Mode) NamedAids(name string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.peers {
		if r.Name == name && r.MeshID == m.MeshID && r.InstanceID != m.IID && r.Aid != "" {
			out = append(out, r.Aid)
		}
	}
	return out
}

// RememberedRevoked: does the list in force name the cell iid or its member mbr, for a token issued at iat?
func (m *Mode) RememberedRevoked(iid, mbr string, iat int64) bool {
	own := m.ownList()
	return own != nil && isRevoked(own.Entries, map[string]bool{iid: true, mbr: true}, iat,
		map[string]bool{"member": true, "instance": true})
}

func (m *Mode) HasPeer(iid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.peers[iid]
	return ok
}

// canBeReached (L13, Python _can_be_reached): the cell iid has a link, or a record that names a way to it. A cell that
// has just joined has a record without any way for some seconds: until then no notice says "may now message".
func (m *Mode) canBeReached(iid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.peers[iid]
	return ok && (len(rec.Candidates) > 0 || m.direct[iid] != nil)
}

// RecordAid (L13, Python record_aid): the aid of the one cell of our own mesh the registry lists under name, whether or
// not it can be reached yet (it has just joined, or its link is up and its announcement, which makes the route, isn't
// here yet), when the local rules want it; else "". A message to it is judged by the mesh's rules and waits queued.
func (m *Mode) RecordAid(name string) string {
	if aid := m.ListedAid(name); aid != "" && m.Host.MeshWants(aid) {
		return aid
	}
	return ""
}

// PeerListed (Python peer_listed): is the cell with this address online, as far as the registry says, and may a link to it
// still come up?
func (m *Mode) PeerListed(aid string) bool {
	if aid == "" || m.OwnOK() != "" {
		return false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.peers {
		if r.Aid == aid && r.MeshID == m.MeshID && now.Before(r.Until) {
			return !m.stopped
		}
	}
	return false
}

// ListedAid: the address of the one cell of our own mesh the registry lists under name, whether or not the rules let us
// write to it: for telling cells apart, never for reaching one.
func (m *Mode) ListedAid(name string) string {
	if name == "" {
		return ""
	}
	m.mu.Lock()
	aid, n := "", 0
	for _, r := range m.peers {
		if r.Name == name && r.MeshID == m.MeshID && r.InstanceID != m.IID {
			aid, n = r.Aid, n+1
		}
	}
	m.mu.Unlock()
	if n != 1 {
		return ""
	}
	return aid
}

// SendRefreshEvery and SendRefreshWait (L13): a message our own rules would refuse makes the proxy ask the registry for
// newer ones, this often at most, and the message waits this long at most.
const (
	SendRefreshEvery = 5 * time.Second
	SendRefreshWait  = 6 * time.Second
)

// RefreshForSend (L13, Python refresh_for_send) fetches the own mesh's rules and peer records now, because they would
// refuse a message of ours. True: an answer was taken.
func (m *Mode) RefreshForSend() bool {
	m.mu.Lock()
	if !m.sendRefreshAt.IsZero() && time.Since(m.sendRefreshAt) < SendRefreshEvery {
		m.mu.Unlock()
		return false
	}
	m.sendRefreshAt = time.Now()
	m.mu.Unlock()
	var took atomic.Bool
	done := make(chan struct{})
	go m.task("refresh", func() {
		defer close(done)
		for _, step := range []func(int) error{m.pollRevocations, m.pollPeers} {
			if err := step(0); err != nil {
				m.Host.Event("send_refresh_failed", "code", "registry")
				continue
			}
			took.Store(true)
		}
	}, nil)
	t := time.NewTimer(SendRefreshWait)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
	return took.Load()
}

func (m *Mode) PeerCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.peers)
}

// PeerRecordsByName returns a snapshot of active verified peer records keyed by peer cell name.
// Exposes only fields already present in the §2.6 wire peer record (no protocol changes).
func (m *Mode) PeerRecordsByName() map[string]PeerRecord {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]PeerRecord, len(m.peers))
	for _, r := range m.peers {
		if r == nil || r.Name == "" {
			continue
		}
		if !r.Until.IsZero() && now.After(r.Until) {
			continue
		}
		if prev, ok := out[r.Name]; ok {
			prevSame := prev.MeshID == m.MeshID
			curSame := r.MeshID == m.MeshID
			if prevSame && !curSame {
				continue
			}
			if prevSame == curSame {
				if prev.Until.After(r.Until) || (prev.Until.Equal(r.Until) && prev.InstanceID < r.InstanceID) {
					continue
				}
			}
		}
		cp := *r
		cp.Candidates = nil
		out[r.Name] = cp
	}
	return out
}

func (m *Mode) PolicyCutRecent(iid string) bool {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	t, ok := m.policyCut[iid]
	if !ok {
		return false
	}
	return time.Since(t) < m.dur("policy_cut_keep_s")
}

func (m *Mode) pollRevocations(waitSec int) error {
	m.mu.Lock()
	tok := m.token
	iid := m.IID
	seq, hasSeq := m.listSeq[m.MeshID]
	if m.lists[m.MeshID].clockBack() > 0 {
		waitSec = 0 // §4.7: a fresh list now, without `since` (one with the held number is accepted)
	}
	m.mu.Unlock()
	if tok == "" || iid == "" {
		return errors.New("no_token")
	}
	q := fmt.Sprintf("?federated=1&wait=%d", waitSec)
	if hasSeq && waitSec > 0 {
		q += fmt.Sprintf("&since=%d", seq)
	}
	timeout := time.Duration(waitSec+15) * time.Second
	res := m.regCall(authMT, RequestOpts{
		Method:    "GET",
		Path:      "/meshes/" + m.MeshID + "/revocations" + q,
		Bearer:    tok,
		PoPIdent:  m.Ident,
		PoPInstID: iid,
		Timeout:   timeout,
	})
	if res.Status == 401 {
		m.mu.Lock()
		if m.authError == "clock_skew" && m.clockSkewS != nil && *m.clockSkewS > SkewS { // refused over this computer's time
			m.listAhead = true
		}
		m.mu.Unlock()
		m.mintOrStop()
		return errors.New("unauthorized")
	}
	if res.Status < 200 || res.Status >= 300 || res.JSON == nil {
		return fmt.Errorf(RevocationsHTTPText, res.Status)
	}
	rawLists, _ := res.JSON["lists"].([]any)
	jwss := make([]string, 0, len(rawLists))
	for _, x := range rawLists {
		if s, ok := x.(string); ok {
			jwss = append(jwss, s)
		}
	}
	m.ApplyLists(jwss)
	return nil
}

func (m *Mode) ApplyLists(jwss []string) {
	changed := false
	ownTaken := false

	for _, jws := range jwss {
		parts := strings.Split(jws, ".")
		if len(parts) != 3 {
			continue
		}
		pb, err := B64UDecode(parts[1])
		if err != nil {
			continue
		}
		raw, err := jsonObj(pb)
		if err != nil {
			continue
		}
		aud, _ := raw["aud"].(string)
		if aud != m.MeshID {
			continue
		}
		hdrKid := jwsKid(jws)
		for attempt := 0; attempt < 2; attempt++ {
			jwks := m.JWKS.Get(m.ctx)
			if jwks == nil {
				break
			}
			m.mu.Lock()
			var lastSeq *int64
			if s, ok := m.listSeq[aud]; ok {
				sc := s
				lastSeq = &sc
			}
			revKids := map[string]bool{}
			for _, lc := range m.lists {
				for _, k := range lc.KidsRevoked {
					revKids[k] = true
				}
			}
			m.mu.Unlock()
			clk := readClocks() // before the check: a step of the clock from here on counts (§4.7)
			now := time.Now().Unix()
			lst, err := VerifyRevocationList(jws, jwks, m.Reg.Issuer, aud, lastSeq, now, revKids)
			if err != nil {
				if iat, ok := exactInt(raw["iat"]); ok && iat > now+SkewS {
					// refused only because this computer's clock is behind the time it was signed?
					if _, early := VerifyRevocationList(jws, jwks, m.Reg.Issuer, aud, lastSeq, iat, revKids); early == nil {
						m.mu.Lock()
						m.listAhead = true
						m.mu.Unlock()
						m.Host.Event("revocation_list_refused", "mesh", aud)
						break
					}
				}
				if attempt == 0 && m.JWKS.RefreshForKid(m.ctx) {
					continue
				}
				m.Host.Event("revocation_list_refused", "mesh", aud)
				break
			}
			if fn := m.testAfterListVerify; fn != nil {
				fn(aud, lst)
			}
			lst.clk = &clk
			m.mu.Lock()
			curSeq, hasCurSeq := m.listSeq[aud]
			curLst := m.lists[aud].inForce() // (a clock set back: any fresh list, §4.7)
			kidRevoked := false
			if hdrKid != "" {
				for _, lc := range m.lists {
					if lc == nil {
						continue
					}
					for _, k := range lc.KidsRevoked {
						if k == hdrKid {
							kidRevoked = true
							break
						}
					}
					if kidRevoked {
						break
					}
				}
			}
			stale := (hasCurSeq && lst.Seq < curSeq) ||
				(hasCurSeq && lst.Seq == curSeq && curLst != nil && lst.Exp < curLst.Exp) ||
				kidRevoked
			if !stale {
				m.lists[aud] = lst
				m.listSeq[aud] = lst.Seq
			}
			m.mu.Unlock()
			if stale {
				m.Host.Event("revocation_list_refused", "mesh", aud)
				break
			}
			changed = true
			if aud == m.MeshID {
				ownTaken = true
			}
			break
		}
	}
	if ownTaken {
		m.mu.Lock()
		m.listAt = time.Now()
		m.listAhead = false
		m.mu.Unlock()
	}
	if changed {
		m.applyRules()
		m.recheckLinks()
		m.dropRevokedHeld()
		m.policyMu.Lock()
		pol := m.TrafficPolicy()
		polChanged := pol != m.policySeen
		if polChanged {
			m.policySeen = pol
		}
		m.policyMu.Unlock()
		if polChanged {
			m.Host.Event("traffic_policy", "policy", pol)
			m.Host.OnMeshPolicyChanged()
			m.DialWanted()
		}
		m.closeRelayListenIfUnclaimed()
	}
	m.writePeerView()
}

func (m *Mode) computeReach(mode string, rules *AccessRules) ReachSet {
	if mode != "grants" || rules == nil {
		return ReachSet{In: map[string]bool{}, Out: map[string]bool{}}
	}
	inSet := map[string]bool{}
	outSet := map[string]bool{}
	for pHex, bits := range rules.Peers {
		iid := "ins_" + pHex
		if bits&(GrantIn|GrantInNamed) != 0 {
			inSet[iid] = true
		}
		if bits&GrantOut != 0 {
			outSet[iid] = true
		}
	}
	return ReachSet{In: inSet, Out: outSet}
}

func (m *Mode) policyNameOf(iid string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.peers[iid]; r != nil && r.Name != "" {
		return r.Name
	}
	return m.peerNames[iid]
}

func (m *Mode) applyRules() {
	m.policyMu.Lock()
	m.mu.Lock()
	own := m.lists[m.MeshID].inForce()
	iid := m.IID
	mode, isStr := policyModeOf(own)
	if !isStr {
		mode = "?" // a non-string policy_mode: access rules, none in force (apply_rules: rules None, fail closed)
	}
	pol := trafficPolicyOf(own, time.Now().Unix())
	var rules *AccessRules
	m.polMu.Lock()
	if mode == "preset" {
		m.policy.ApplyPreset(pol)
	} else if mode == "grants" {
		rawRules, _ := own.Claims["rules"].(map[string]any)
		parsed, _ := ParseAccessRules(rawRules, iid)
		if ok, _ := m.policy.ApplyRules(parsed); ok {
			rules = parsed
		}
	} else {
		m.policy.ApplyRules(nil)
	}
	m.polMu.Unlock()
	m.mu.Unlock()

	rulesJSON := ""
	if rules != nil {
		b, _ := json.Marshal(rules)
		rulesJSON = string(b)
	}
	seenKey := mode + "|" + rulesJSON

	if m.hasGrantsSet && seenKey == m.grantsSeen {
		m.policyMu.Unlock()
		return
	}
	first := !m.hasGrantsSet
	m.hasGrantsSet = true
	m.grantsSeen = seenKey
	m.endConvs(rules)
	prevKnown := m.reachKnown
	prevReach := m.reachBefore
	prevRev := m.reachPrevRev
	prevMod := m.reachPrevMod
	afterReach := m.computeReach(mode, rules)
	var curRev *big.Int
	if rules != nil {
		curRev = new(big.Int).Set(rules.Rev)
	}
	m.reachKnown = true
	m.reachBefore = afterReach
	m.reachPrevRev = curRev
	m.reachPrevMod = mode
	m.policyMu.Unlock()

	kv := []any{"mode", mode, "ok", rules != nil}
	if rules != nil {
		kv = append(kv, "policy_rev", json.Number(rules.Rev.String()), "peers", len(rules.Peers))
	}
	m.Host.Event("access_rules", kv...)

	if mode != "preset" && rules == nil {
		m.policyMu.Lock()
		already := m.rulesNoticed
		m.rulesNoticed = true
		m.policyMu.Unlock()
		if !already {
			m.Host.OnMeshLocalNotice("rules_unavailable", m.Host.RulesUnavailableText(), true)
		}
	} else {
		m.policyMu.Lock()
		m.rulesNoticed = false
		m.policyMu.Unlock()
	}

	m.noOutNotice(mode, rules, own)

	if prevKnown {
		m.policyChangedNotice(prevMod, prevRev, prevReach, mode, curRev, afterReach, own)
	}

	if !first || mode != "preset" {
		m.Host.OnMeshPolicyChanged()
		m.DialWanted()
	}
}

// endConvs: tightening is immediate (§26.5): the conversations whose reply bit is gone end.
func (m *Mode) endConvs(rules *AccessRules) {
	gone := func(bits int64) func(ConvPeer) bool {
		return func(p ConvPeer) bool {
			hex, ok := PeerHex(p.IID)
			return rules == nil || !ok || p.MeshID != m.MeshID || rules.Peers[hex]&bits == 0
		}
	}
	m.Convs.EndWhere(gone(GrantReplyFrom|GrantReplyFromNamed), gone(GrantReplyTo))
}

func (m *Mode) noOutNotice(mode string, rules *AccessRules, own *RevocationList) {
	if mode != "grants" || rules == nil {
		m.policyMu.Lock()
		m.noOutNoticed = false
		m.policyMu.Unlock()
		return
	}
	for _, bits := range rules.Peers {
		if bits&(GrantOut|GrantReplyTo) != 0 {
			m.policyMu.Lock()
			m.noOutNoticed = false
			m.policyMu.Unlock()
			return
		}
	}
	m.policyMu.Lock()
	if m.noOutNoticed {
		m.policyMu.Unlock()
		return
	}
	m.noOutNoticed = true
	m.policyMu.Unlock()
	meshName := ""
	if own != nil {
		meshName, _ = own.Claims["mesh_name"].(string)
	}
	text := m.Host.NoOutRulesText(m.Cfg.Agent, meshName)
	m.Host.Event("no_out_rules", "policy_rev", json.Number(rules.Rev.String()))
	m.Host.OnMeshLocalNotice("no-out-rules", text, true)
}

func (m *Mode) policyChangedNotice(prevMod string, prevRev *big.Int, before ReachSet,
	curMod string, curRev *big.Int, after ReachSet, own *RevocationList) {

	cells := curMod == prevMod && curMod != "preset" && curRev != nil && prevRev != nil && curRev.Cmp(prevRev) == 0

	m.policyMu.Lock()
	heldBeforeIn := map[string]bool{}
	heldBeforeOut := map[string]bool{}
	for iid, h := range m.policyHeld {
		if h.in {
			heldBeforeIn[iid] = true
		}
		if h.out {
			heldBeforeOut[iid] = true
		}
	}
	for iid := range after.In {
		if !before.In[iid] && !m.canBeReached(iid) {
			h := m.policyHeld[iid]
			if h == nil && len(m.policyHeld) < RulesPeersMax {
				h = &policyHeldEnt{}
				m.policyHeld[iid] = h
			}
			if h != nil {
				h.in = true
				if !cells && curRev != nil {
					r := *curRev
					h.rev = &r
				}
			}
		}
	}
	for iid := range after.Out {
		if !before.Out[iid] && !m.canBeReached(iid) {
			h := m.policyHeld[iid]
			if h == nil && len(m.policyHeld) < RulesPeersMax {
				h = &policyHeldEnt{}
				m.policyHeld[iid] = h
			}
			if h != nil {
				h.out = true
				if !cells && curRev != nil {
					r := *curRev
					h.rev = &r
				}
			}
		}
	}
	for iid, h := range m.policyHeld {
		if h.in && !after.In[iid] {
			h.in = false
		}
		if h.out && !after.Out[iid] {
			h.out = false
		}
		if !h.in && !h.out {
			delete(m.policyHeld, iid)
		}
	}
	heldAfterIn := map[string]bool{}
	heldAfterOut := map[string]bool{}
	for iid, h := range m.policyHeld {
		if h.in {
			heldAfterIn[iid] = true
		}
		if h.out {
			heldAfterOut[iid] = true
		}
	}

	now := time.Now()
	for iid := range before.In {
		if !after.In[iid] && !after.Out[iid] {
			m.policyCut[iid] = now
		}
	}
	for iid := range before.Out {
		if !after.In[iid] && !after.Out[iid] {
			m.policyCut[iid] = now
		}
	}
	for iid := range after.In {
		delete(m.policyCut, iid)
	}
	for iid := range after.Out {
		delete(m.policyCut, iid)
	}
	m.policyMu.Unlock()

	sub := func(src, minus map[string]bool) map[string]bool {
		out := map[string]bool{}
		for k := range src {
			if !minus[k] {
				out[k] = true
			}
		}
		return out
	}
	shownBeforeIn := sub(before.In, heldBeforeIn)
	shownBeforeOut := sub(before.Out, heldBeforeOut)
	shownAfterIn := sub(after.In, heldAfterIn)
	shownAfterOut := sub(after.Out, heldAfterOut)

	meshName := ""
	if own != nil {
		meshName, _ = own.Claims["mesh_name"].(string)
	}
	text := m.Host.FormatPolicyNotice(meshName, curRev, shownBeforeIn, shownBeforeOut, shownAfterIn, shownAfterOut,
		m.policyNameOf, cells)
	if text == "" {
		return
	}
	sum := sha256.Sum256([]byte(text))
	m.Host.Event("policy_reach_changed", "cells", cells)
	m.Host.OnMeshLocalNotice("policy:"+hex.EncodeToString(sum[:8]), text, true)
}

func (m *Mode) releaseHeldOpens() {
	m.policyMu.Lock()
	if !m.reachKnown || len(m.policyHeld) == 0 {
		m.policyMu.Unlock()
		return
	}
	ready := map[string]*policyHeldEnt{}
	for iid, h := range m.policyHeld {
		if m.canBeReached(iid) {
			ready[iid] = h
			delete(m.policyHeld, iid)
		}
	}
	cur := m.reachBefore
	m.policyMu.Unlock()
	if len(ready) == 0 {
		return
	}
	afterIn, afterOut := map[string]bool{}, map[string]bool{}
	beforeIn, beforeOut := map[string]bool{}, map[string]bool{}
	var maxRev *big.Int
	for iid, h := range ready {
		if cur.In[iid] {
			afterIn[iid] = true
			if !h.in {
				beforeIn[iid] = true
			}
		}
		if cur.Out[iid] {
			afterOut[iid] = true
			if !h.out {
				beforeOut[iid] = true
			}
		}
		if h.rev != nil && (maxRev == nil || h.rev.Cmp(maxRev) > 0) {
			maxRev = new(big.Int).Set(h.rev)
		}
	}
	own := m.ownList()
	meshName := ""
	if own != nil {
		meshName, _ = own.Claims["mesh_name"].(string)
	}
	text := m.Host.FormatPolicyNotice(meshName, maxRev, beforeIn, beforeOut, afterIn, afterOut,
		m.policyNameOf, maxRev == nil)
	if text == "" {
		return
	}
	sum := sha256.Sum256([]byte(text))
	m.Host.Event("policy_reach_released", "gained", len(afterIn)+len(afterOut))
	m.Host.OnMeshLocalNotice("policy:"+hex.EncodeToString(sum[:8]), text, true)
}

func (m *Mode) Gate(ml *MeshLink) string {
	if code := m.gateCore(ml); code != "" {
		return code
	}
	if m.GrantsOn() && !m.LinkAllowed(ml.MeshID, ml.Peer) {
		return "gate_refused"
	}
	return ""
}

// gateCore is MeshMode.gate: own_ok() or step8(link.info) (the access-rules link bit is Gate's extra, per frame).
func (m *Mode) gateCore(ml *MeshLink) string {
	m.mu.Lock()
	stopped := m.stopped
	listsCopy := m.heldLists()
	own := listsCopy[m.MeshID]
	iid, mbr, iat, exp := m.IID, m.tokenMbr, m.tokenIat, m.tokenExp
	m.mu.Unlock()
	if stopped {
		return "leaving"
	}
	now := time.Now().Unix()
	if code := OwnOK(own, iid, mbr, iat, exp, now); code != "" {
		return code
	}
	return Step8(ml.Claims(), m.MeshID, listsCopy, now)
}

// recheckLinks is MeshMode.recheck_links, run on every control tick (and when a new list arrives): each live link
// through the gate (own_ok, then step8: a kid in kids_revoked, a revoked member, an expired token close it), then
// the access-rules link bit, closed quietly. A refusal of our own side (no fresh list, our own token ran out) and a
// peer token that ran out are presence; anything else is said.
func (m *Mode) recheckLinks() {
	ownCode := m.OwnOK()
	m.mu.Lock()
	links := make([]*MeshLink, 0, len(m.direct))
	for _, ml := range m.direct {
		links = append(links, ml)
	}
	m.mu.Unlock()
	for _, ml := range links {
		if !ml.Alive() {
			continue
		}
		if code := m.gateCore(ml); code != "" {
			m.Host.Event("mesh_link_refused", "peer", ml.Peer, "code", code)
			ml.CloseWith(code)
			quiet := ((ownCode == "revocation_stale" || ownCode == "token_expired") && code == ownCode) ||
				(ownCode == "" && code == "token_expired")
			m.Host.OnMeshLinkNotice(ml, code, quiet)
			continue
		}
		if m.GrantsOn() && !m.LinkAllowed(ml.MeshID, ml.Peer) {
			m.Host.Event("mesh_link_refused", "peer", ml.Peer, "code", "gate_refused", "reason", "not_granted")
			ml.CloseWith("gate_refused")
		}
	}
}

func (m *Mode) openListener() error {
	host := m.Cfg.ListenHost
	port := m.Cfg.ListenPort
	endPort := m.Cfg.ListenEnd
	m.mu.Lock()
	have := m.listenLn != nil // a bootstrap started again keeps the listener it has
	m.mu.Unlock()
	if host == "" || have {
		return nil
	}
	if endPort < port {
		endPort = port
	}
	var ln net.Listener
	var err error
	for p := port; p <= endPort; p++ {
		ln, err = net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p)))
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	ta, _ := ln.Addr().(*net.TCPAddr)
	m.mu.Lock()
	if m.stopped { // Stop ran while we bound: this listener is never served (_open_listeners after stop())
		m.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	m.listenLn = ln
	m.listenAddr = host
	if ta != nil {
		m.listenPort = ta.Port
	}
	m.mu.Unlock()
	m.startPart("listen", func() { m.acceptLoop(ln) }, nil)
	return nil
}

// candidates ports MeshMode.candidates for what this build serves: a `direct` candidate for each listener address
// that passes the §8.1 dial filter (mesh_dialable; a wildcard listener lists the host's own addresses of the
// families it accepts), and the `relay` marker while our listen connection on the a4sx relay is up (v0.5 §8.1).
// No `site` (LAN) candidate is published by this build yet (see dialSeq: the dial side is complete), no island,
// punch or via one.
func (m *Mode) candidates() []map[string]any {
	m.mu.Lock()
	addr := m.listenAddr
	port := m.listenPort
	relayUp := m.relayUp && !time.Now().Before(m.relayMarkerRefusedUntil)
	refused := map[string]bool{}
	for k := range m.directRefused {
		refused[k] = true
	}
	m.mu.Unlock()
	out := []map[string]any{}
	if addr != "" && port > 0 {
		own := []string{addr}
		if addr == "0.0.0.0" || addr == "::" {
			own = nil
			for _, p := range m.prefixes(nil, false) {
				if p.Own.Is4() || addr == "::" { // 0.0.0.0 accepts IPv4 only; :: is dual-stack here
					own = append(own, p.Own.String())
				}
			}
		}
		for _, a := range own {
			if Dialable(a, port, m.Cfg.AllowLoopback) && !refused[a+"|"+strconv.Itoa(port)] {
				out = append(out, map[string]any{"kind": "tls", "addr": a, "port": port, "reach": "direct"})
			}
		}
	}
	if relayUp {
		out = append(out, map[string]any{"kind": "relay"})
	}
	if len(out) > MaxCandidates {
		out = out[:MaxCandidates]
	}
	return out
}

func (m *Mode) publish() error { return m.publishAt(0) }

// publishDue is publish_if_due's timing: a publish that failed is tried again once its wait is over (publishFailed),
// also the very first one; otherwise the record is due every publish_s, and when the presence isn't the published one
// any more, as soon as publish_gap_s is over (#2190). Not while a PUT is on its way or a publishSoon waits (it
// publishes itself). What goes out is the state at that moment (publishAt).
func (m *Mode) publishDue(now time.Time) bool {
	presence := m.Host.MeshPresence()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pubPending || m.pubInFlight > 0 {
		return false
	}
	if !m.pubNext.IsZero() {
		return !now.Before(m.pubNext)
	}
	if m.publishedAt.IsZero() {
		return false
	}
	return now.Sub(m.publishedAt) >= m.dur("publish_s") ||
		(presence != m.pubPresence && now.Sub(m.pubDoneAt) >= m.dur("publish_gap_s"))
}

// publishFailed is _publish_failed's backoff: doubling from poll_floor_s up to publish_s, at least the registry's
// retry_after_s, but never longer than publish_s: the record is the cell's heartbeat (v0.9 §30.2).
func (m *Mode) publishFailed(det map[string]any) {
	floor := m.dur("poll_floor_s")
	limit := max(floor, m.dur("publish_s"))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pubBackoff = min(limit, max(floor, 2*m.pubBackoff))
	wait := m.pubBackoff
	if ra, ok := RetryAfterSeconds(det["retry_after_s"], time.Now()); ok {
		wait = min(limit, max(wait, time.Duration(ra*float64(time.Second))))
	}
	m.pubNext = time.Now().Add(wait)
}

// publishAt is _publish: `depth` counts the republishes after a refused candidate was dropped (each one only once).
func (m *Mode) publishAt(depth int) error {
	m.mu.Lock()
	tok := m.token
	iid := m.IID
	// as Python: max(seq + 1, now in ms), so a restarted proxy never publishes below its own earlier record
	m.pubSeq = max(m.pubSeq+1, time.Now().UnixMilli())
	seq := m.pubSeq
	if tok != "" && iid != "" {
		m.pubInFlight++
	}
	m.mu.Unlock()
	if tok == "" || iid == "" {
		return errors.New("no_token")
	}
	cands := m.candidates()
	presence := m.Host.MeshPresence()
	body := map[string]any{
		"presence":       presence,
		"candidates":     cands,
		"relay_for_mesh": false,
		"seq":            seq,
		"ttl_s":          int64(m.dur("record_ttl_s").Seconds()),
	}
	res := m.regCall(authMT, RequestOpts{
		Method:    "PUT",
		Path:      "/meshes/" + m.MeshID + "/peers/self",
		Body:      body,
		Bearer:    tok,
		PoPIdent:  m.Ident,
		PoPInstID: iid,
	})
	m.mu.Lock()
	m.pubInFlight--
	m.pubDoneAt = time.Now()
	m.mu.Unlock()
	if res.Status == 401 {
		m.publishFailed(nil)
		m.mintOrStop()
		return errors.New("unauthorized")
	}
	if res.Status < 200 || res.Status >= 300 {
		code, det := errCodeFrom(res)
		if depth <= MaxCandidates && m.dropRefused(code, regErrFrom(res).Msg, det, cands) {
			return m.publishAt(depth + 1)
		}
		m.publishFailed(det)
		m.Host.Event("publish_failed", "code", code)
		m.mu.Lock()
		if code == "" {
			code = fmt.Sprintf("http_%d", res.Status)
		}
		m.publishErr, m.publishErrHTTP, m.publishErrReason = code, res.Status, ""
		m.mu.Unlock()
		m.writePeerView()
		return fmt.Errorf("publish_http_%d", res.Status)
	}
	nTLS := 0
	for _, c := range cands {
		if c["kind"] == "tls" {
			nTLS++
		}
	}
	m.mu.Lock()
	m.publishedAt = time.Now()
	m.published = true
	m.pubPresence = presence
	recovered := !m.pubNext.IsZero()
	m.pubNext, m.pubBackoff = time.Time{}, 0
	m.publishErr, m.publishErrHTTP, m.publishErrReason = "", 0, ""
	m.publishedEndpoints = nTLS
	m.mu.Unlock()
	defer m.writePeerView()
	if recovered {
		m.Host.Event("publish_recovered")
	}
	m.Host.Event("published", "seq", seq, "candidates", len(cands))
	return nil
}

// dropRefused is _drop_refused for the candidates this proxy publishes: a 400 bad_endpoint names the refused one by
// its index (details.index). The relay marker is left out for a minute (a registry without the relay, or that
// doesn't see our listen connection yet); a direct address for the rest of this process, said once. True when
// something was dropped (publish the rest at once), false when the refusal stands.
// msg is the registry's own message (str(e): printable, at most 200 characters, the code when it has none).
func (m *Mode) dropRefused(code, msg string, det map[string]any, cands []map[string]any) bool {
	if code != "bad_endpoint" || det == nil {
		return false
	}
	n, isInt := pyjson.Int(det["index"]) // an int (never a bool, never a float), as Python's isinstance check
	if f, isF := det["index"].(float64); !isInt && isF && f == float64(int64(f)) {
		n, isInt = int64(f), true
	}
	if !isInt || n < 0 || n >= int64(len(cands)) {
		return false
	}
	i := int(n)
	c := cands[i]
	switch {
	case c["kind"] == "relay":
		m.mu.Lock()
		m.relayMarkerRefusedUntil = time.Now().Add(60 * time.Second)
		m.mu.Unlock()
		m.Host.Event("relay_marker_refused")
		return true
	case c["kind"] == "tls" && c["reach"] == "direct":
		addr, _ := c["addr"].(string)
		port, _ := c["port"].(int)
		k := addr + "|" + strconv.Itoa(port)
		m.mu.Lock()
		if m.directRefused[k] {
			m.mu.Unlock()
			return false
		}
		if m.directRefused == nil {
			m.directRefused = map[string]bool{}
		}
		m.directRefused[k] = true
		m.mu.Unlock()
		reason := code // the registry's own code and message, as _drop_refused says it
		if msg != "" && msg != code {
			reason = code + ": " + msg
		}
		m.say(pyFields(DirectRefusedTmpl, "{addr}", addr, "{reason}", reason))
		m.Host.Event("direct_refused", "code", code)
		return true
	}
	return false
}

// A full peer list is held once (Mode.pollPeers) ONLY after a registry restart: it misses more than
// MeshPeersShrinkFrac of the live records we hold AND it came within MeshPeersWarmRecentS of a restart signal
// (the warming gate opened again or a peers poll got no answer / 502 / 503 warming / 504). Without that signal
// a full list is applied at once, however much it shrinks (§26.6).
const (
	MeshPeersShrinkFrac        = 0.5
	MeshPeersWarmRecentS       = 60.0
	DefaultPeersShrinkRecheckS = 150.0
	DefaultPeersShrinkHoldS    = 330.0
)

type peersHold struct {
	iids map[string]bool
	at   time.Time
	poll uint64
	sent uint64
}

type peersShrinkCounts struct {
	held   int
	had    int
	listed int
}

func (m *Mode) peersShrinkRecheck() time.Duration {
	if d := m.dur("peers_shrink_recheck_s"); d > 0 {
		return d
	}
	return time.Duration(DefaultPeersShrinkRecheckS * float64(time.Second))
}

func (m *Mode) peersShrinkHold() time.Duration {
	if d := m.dur("peers_shrink_hold_s"); d > 0 {
		return d
	}
	return time.Duration(DefaultPeersShrinkHoldS * float64(time.Second))
}

// prunePeers drops peer records past their expires_at and expires any held shrunk full-list records past
// peers_shrink_hold_s (Python MeshMode.prune_peers).
func (m *Mode) prunePeers() {
	now := m.now()
	dropped := 0
	m.mu.Lock()
	for iid, rec := range m.peers {
		if !rec.Until.After(now) {
			delete(m.peers, iid)
		}
	}
	if hold := m.peersHold; hold != nil && !now.Before(hold.at.Add(m.peersShrinkHold())) {
		m.peersHold = nil
		for iid := range hold.iids {
			if _, ok := m.peers[iid]; ok {
				delete(m.peers, iid)
			}
		}
		dropped = len(hold.iids)
	}
	m.mu.Unlock()
	if dropped > 0 {
		m.Host.Event("peers_full_shrink_expired", "dropped", dropped)
	}
}

// fullListShrinkLocked is Python MeshMode._full_list_shrink (called under m.mu).
func (m *Mode) fullListShrinkLocked(rawPeers, rawRem []any, before map[string]*PeerRecord, mine uint64) ([]string, *peersShrinkCounts, bool) {
	hold := m.peersHold
	if hold != nil && mine > hold.sent {
		return nil, nil, false
	}
	listed := make(map[string]bool, len(rawPeers))
	for _, x := range rawPeers {
		if rm, ok := x.(map[string]any); ok {
			if piid, _ := rm["instance_id"].(string); piid != "" {
				listed[piid] = true
			}
		}
	}
	gone := make(map[string]bool, len(rawRem))
	for _, x := range rawRem {
		if rm, ok := x.(map[string]any); ok {
			if piid, _ := rm["instance_id"].(string); piid != "" {
				gone[piid] = true
			}
		}
	}
	now := m.now()
	var live []string
	for iid, rec := range before {
		if rec != nil && rec.Until.After(now) {
			live = append(live, iid)
		}
	}
	var missing []string
	for _, iid := range live {
		if !listed[iid] && !gone[iid] {
			missing = append(missing, iid)
		}
	}
	if hold != nil {
		return missing, nil, true
	}
	if len(live) == 0 || float64(len(missing)) <= MeshPeersShrinkFrac*float64(len(live)) {
		return nil, nil, false
	}
	warmWin := time.Duration(MeshPeersWarmRecentS * float64(time.Second))
	recentWarm := (m.mintGate != nil && m.mintGate.recent(warmWin)) || (!m.peersWarmAt.IsZero() && now.Sub(m.peersWarmAt) < warmWin)
	recentCut := !m.peersCutAt.IsZero() && now.Sub(m.peersCutAt) < warmWin
	if !recentWarm && !recentCut {
		return nil, nil, false
	}
	return missing, &peersShrinkCounts{held: len(missing), had: len(live), listed: len(listed)}, false
}

// dropRevokedHeld drops any held record from a shrunk full list as soon as a verified revocation list
// (our own or its mesh's) has an `instance` entry for its instance id (Python MeshMode._drop_revoked_held).
func (m *Mode) dropRevokedHeld() {
	dropped := 0
	m.mu.Lock()
	hold := m.peersHold
	if hold != nil && len(hold.iids) > 0 {
		ownList := m.lists[m.MeshID].inForce()
		for iid := range hold.iids {
			rec := m.peers[iid]
			revoked := false
			for _, lc := range []*RevocationList{ownList, func() *RevocationList {
				if rec != nil && rec.MeshID != "" && rec.MeshID != m.MeshID {
					return m.lists[rec.MeshID].inForce()
				}
				return nil
			}()} {
				if lc == nil {
					continue
				}
				for _, e := range lc.Entries {
					if e.Kind == "instance" && e.ID == iid {
						revoked = true
						break
					}
				}
				if revoked {
					break
				}
			}
			if revoked {
				delete(hold.iids, iid)
				delete(m.peers, iid)
				dropped++
			}
		}
	}
	m.mu.Unlock()
	if dropped > 0 {
		m.Host.Event("peers_held_revoked", "dropped", dropped)
	}
}

func (m *Mode) pollPeers(waitSec int) error {
	recheckS := m.peersShrinkRecheck()
	m.mu.Lock()
	tok := m.token
	iid := m.IID
	cursor := m.peersCursor
	m.peersPolls++
	mine := m.peersPolls
	hold := m.peersHold
	m.mu.Unlock()
	if tok == "" || iid == "" {
		return errors.New("no_token")
	}
	now0 := m.now()
	recheck := hold != nil && !now0.Before(hold.at.Add(recheckS))
	if hold != nil && !recheck && waitSec > 0 {
		rem := int(hold.at.Add(recheckS).Sub(now0).Seconds()) + 1
		if rem < 1 {
			rem = 1
		}
		if rem < waitSec {
			waitSec = rem
		}
	}
	q := fmt.Sprintf("?federated=1&wait=%d", waitSec)
	if cursor != "" && waitSec > 0 && !recheck {
		q += "&since=" + url.QueryEscape(cursor)
	}
	res := m.regCall(authMT, RequestOpts{
		Method:    "GET",
		Path:      "/meshes/" + m.MeshID + "/peers" + q,
		Bearer:    tok,
		PoPIdent:  m.Ident,
		PoPInstID: iid,
		Timeout:   time.Duration(waitSec+15) * time.Second,
	})
	if res.Status == 0 {
		m.mu.Lock()
		m.peersCutAt = m.now()
		m.mu.Unlock()
	} else if res.Status == 502 || res.Status == 504 || res.Status == 503 {
		code, _ := errCodeFrom(res)
		if res.Status != 503 || code == "warming" || code == "" {
			m.mu.Lock()
			m.peersWarmAt = m.now()
			m.mu.Unlock()
		}
	}
	if res.Status == 401 {
		m.mintOrStop()
		return errors.New("unauthorized")
	}
	if res.Status < 200 || res.Status >= 300 || res.JSON == nil {
		return fmt.Errorf("peers_http_%d", res.Status)
	}
	ttl := m.dur("record_ttl_s")
	now := m.now()

	var addedAids []string
	var addedIIDs []string
	rawPeers, _ := res.JSON["peers"].([]any)
	rawRem, _ := res.JSON["removed"].([]any)
	full, _ := res.JSON["full"].(bool)

	m.mu.Lock()
	if mine < m.peersApplied {
		m.mu.Unlock()
		m.Host.Event("peers_answer_superseded")
		return nil
	}
	m.peersApplied = mine
	before := m.peers
	curHold := m.peersHold
	var held []string
	var shrink *peersShrinkCounts
	joined := false
	if full {
		held, shrink, joined = m.fullListShrinkLocked(rawPeers, rawRem, before, mine)
		m.peers = map[string]*PeerRecord{}
	}
	for _, x := range rawPeers {
		rm, _ := x.(map[string]any)
		if rm == nil {
			continue
		}
		piid, _ := rm["instance_id"].(string)
		pmesh, _ := rm["mesh_id"].(string)
		paid, _ := rm["aid"].(string)
		ps256, _ := rm["pop_spki_s256"].(string)
		pname, _ := rm["name"].(string)
		if !m.recordOK(rm) {
			continue
		}
		ownFlag, hasOwn := rm["own"].(bool)
		prole, _ := rm["role"].(string)
		ppres, _ := rm["presence"].(string)
		pkind, _ := rm["kind"].(string)
		pperson, _ := rm["person"].(string)
		pseq, hasSeq := exactInt(rm["seq"])
		var cands []map[string]any
		hasRelay := false
		if cl, ok := rm["candidates"].([]any); ok {
			for _, cx := range cl {
				if cm, ok := cx.(map[string]any); ok {
					cands = append(cands, cm)
					if cm["kind"] == "relay" {
						hasRelay = true
					}
				}
			}
		}
		prev := before[piid]
		m.peers[piid] = &PeerRecord{
			MeshID:     pmesh,
			InstanceID: piid,
			Aid:        paid,
			Name:       pname,
			SpkiS256:   ps256,
			Role:       prole,
			Presence:   ppres,
			Kind:       pkind,
			Person:     pperson,
			Own:        ownFlag,
			HasOwn:     hasOwn,
			Candidates: cands,
			Until:      now.Add(ttl),
			HasRelay:   hasRelay,
			Seq:        pseq,
			HasSeq:     hasSeq,
		}
		delete(m.peerGoneWhy, piid)
		cameOnline := prev == nil || (!prev.HasRelay && hasRelay)
		if cameOnline || prev.Seq != pseq { // it has started or published again: what the relay said is old
			delete(m.relayNo, piid)
		}
		if cameOnline && !m.now().Before(m.relayRateLimitUntil) {
			delete(m.backoff, piid)
		}
		if pname != "" {
			m.peerNames[piid] = pname
		}
		addedAids = append(addedAids, paid)
		addedIIDs = append(addedIIDs, piid)
	}
	if len(held) > 0 {
		for _, hiid := range held {
			if _, ok := m.peers[hiid]; !ok && before[hiid] != nil {
				m.peers[hiid] = before[hiid]
			}
		}
		if joined && m.peersHold != nil {
			for _, hiid := range held {
				m.peersHold.iids[hiid] = true
			}
		} else {
			hset := make(map[string]bool, len(held))
			for _, hiid := range held {
				hset[hiid] = true
			}
			m.peersHold = &peersHold{iids: hset, at: now, poll: mine, sent: m.peersPolls}
		}
	} else if full && !joined {
		m.peersHold = nil
	}
	if m.peersHold != nil {
		for _, x := range rawPeers {
			if rm, ok := x.(map[string]any); ok {
				if piid, _ := rm["instance_id"].(string); piid != "" {
					delete(m.peersHold.iids, piid)
				}
			}
		}
	}
	for _, x := range rawRem {
		rm, _ := x.(map[string]any)
		if rm == nil {
			continue
		}
		piid, _ := rm["instance_id"].(string)
		if piid == "" {
			continue
		}
		delete(m.peers, piid)
		delete(m.idleClosedAt, piid) // it stopped: that's no lack of room
		if m.peersHold != nil {
			delete(m.peersHold.iids, piid)
		}
		if why, _ := rm["why"].(string); why != "" {
			m.peerGoneWhy[piid] = why
		}
	}
	if cur, ok := res.JSON["cursor"]; ok && cur != nil {
		switch v := cur.(type) {
		case string:
			m.peersCursor = v
		case json.Number:
			m.peersCursor = v.String()
		case float64:
			m.peersCursor = strconv.FormatInt(int64(v), 10)
		}
	}
	recheckDropped := 0
	recheckHeld := 0
	if curHold != nil && full && !joined {
		recheckHeld = len(curHold.iids)
		for hiid := range curHold.iids {
			if _, ok := m.peers[hiid]; !ok {
				recheckDropped++
			}
		}
	}
	m.mu.Unlock()
	if shrink != nil {
		m.Host.Event("peers_full_shrink_held", "held", shrink.held, "had", shrink.had, "listed", shrink.listed)
	} else if curHold != nil && full && !joined {
		m.Host.Event("peers_full_shrink_rechecked", "held", recheckHeld, "dropped", recheckDropped)
	}
	if len(held) > 0 {
		m.dropRevokedHeld()
	}
	book, _ := m.Host.(interface{ RememberAid(iid, aid string) })
	for i, paid := range addedAids {
		m.Host.AddMeshAid(paid)
		if book != nil {
			book.RememberAid(addedIIDs[i], paid)
		}
	}

	if rawPending, ok := res.JSON["pending_cells"]; ok {
		m.handlePendingCells(rawPending)
	}
	m.releaseHeldOpens()
	m.Host.OnMeshPolicyChanged() // #2318: on-demand peers' rows follow the peer list
	m.DialWanted()
	m.writePeerView()
	return nil
}

func cleanPendingField(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// handlePendingCells (#2283): announce each pending cell waiting for approval ONCE to the admin's running cell.
func (m *Mode) handlePendingCells(raw any) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return
	}
	type pendingNotice struct {
		iid      string
		name     string
		meshName string
		cellsURL string
	}
	var fresh []pendingNotice
	m.mu.Lock()
	if m.pendingNoticed == nil {
		m.pendingNoticed = map[string]bool{}
	}
	for _, x := range items {
		rm, ok := x.(map[string]any)
		if !ok {
			continue
		}
		iid, _ := rm["instance_id"].(string)
		if iid == "" || m.pendingNoticed[iid] {
			continue
		}
		name, _ := rm["name"].(string)
		meshName, _ := rm["mesh_name"].(string)
		cellsURL, _ := rm["cells_url"].(string)
		name = cleanPendingField(name, 80)
		if name == "" {
			name = iid
		}
		meshName = cleanPendingField(meshName, 80)
		if meshName == "" {
			meshName = m.MeshID
		}
		cellsURL = cleanPendingField(cellsURL, 256)
		m.pendingNoticed[iid] = true
		fresh = append(fresh, pendingNotice{iid: iid, name: name, meshName: meshName, cellsURL: cellsURL})
	}
	m.mu.Unlock()
	for _, it := range fresh {
		text := fmt.Sprintf(MeshPendingCellNoticeText, it.name, it.meshName, it.cellsURL)
		m.Host.OnMeshLocalNotice("pending_cell:"+it.iid, text, true)
	}
}

func (m *Mode) handshakeCfg() (HandshakeConfig, error) {
	jwks := m.JWKS.Get(m.ctx)
	if jwks == nil {
		return HandshakeConfig{}, errors.New("jwks_unavailable")
	}
	m.mu.Lock()
	listsCopy := m.heldLists()
	cfg := HandshakeConfig{
		Identity: m.Ident,
		GateAllow: func(peerMeshID, peerInstanceID string) bool {
			if m.GrantsOn() {
				return m.LinkAllowed(peerMeshID, peerInstanceID)
			}
			return true
		},
		MeshID:      m.MeshID,
		InstanceID:  m.IID,
		MemberToken: m.token,
		JWKS:        jwks,
		Issuer:      m.Reg.Issuer,
		Lists:       listsCopy,
		Nonces:      m.Nonces,
		Timeout:     m.dur("hello_s"),

		NoRelayUpgrade: m.Cfg.NoRelayUpgrade,
	}
	m.mu.Unlock()
	return cfg, nil
}

func (m *Mode) acceptLoop(ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			m.mu.Lock()
			stopped := m.stopped
			m.mu.Unlock()
			if stopped || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		// _accept_loop: first the accept rate (MeshAcceptRate: per source, per network, in all; over it: reset at
		// once), then the pre-auth slots (MeshPreAuth: 4 per source, 32 in all, the oldest evicted) before any
		// work; a source over its share is shut at once.
		src := PreAuthSource(raw.RemoteAddr())
		if !m.acceptRate.Admit(src) {
			if tc, ok := raw.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // _mesh_reset_close: an RST, nothing more on our side
			}
			_ = raw.Close()
			m.preauthRefused("rate")
			continue
		}
		key := m.preauth.Admit(src, raw)
		if key == nil {
			m.preauthRefused("per_source")
			_ = raw.Close()
			continue
		}
		go m.task("handshake", func() { m.serveAccepted(raw, key) }, func() { key.Done(); _ = raw.Close() })
	}
}

func (m *Mode) serveTLS(raw net.Conn, kind, expectMesh, expectIns string) {
	res := m.serveHandshake(raw, kind, expectMesh, expectIns)
	if res == nil {
		return
	}
	m.linkUp(newMeshLink(res, kind, m.policyNameOf(res.Peer.Sub), false))
}

// dialTLS ports dial_tls for a cold dial: the §8.1 filter (mesh_site_addr_ok plus an own source address for a LAN
// candidate, else mesh_dialable), then the dial budget (budget.take(addr, port)), then the connect: a LAN one from
// our own `src` with the short site_connect_s timeout and the whole attempt bounded by site_attempt_s. A LAN
// candidate's `sig` is checked against the key the pin just proved, before a byte of ours (rule 2).
func (m *Mode) dialTLS(rec *PeerRecord, addr string, port int, site *siteCand) *MeshLink {
	var ok bool
	if site != nil {
		ok = SiteAddrOK(addr, port, m.Cfg.AllowLoopback) && site.src.IsValid()
	} else {
		ok = Dialable(addr, port, m.Cfg.AllowLoopback)
	}
	if !ok {
		m.Host.Event("dial_refused", "peer", rec.InstanceID, "reason", "filter")
		return nil
	}
	if !m.budget.Take(addr, port, false) {
		m.Host.Event("dial_refused", "peer", rec.InstanceID, "reason", "budget")
		return nil
	}
	if m.testDialHook != nil {
		m.testDialHook(addr, port, site != nil)
	}
	if m.OwnOK() != "" {
		return nil
	}
	hcfg, err := m.handshakeCfg()
	if err != nil {
		return nil
	}
	reach := "direct"
	d := &net.Dialer{Timeout: m.dur("handshake_s")}
	if site != nil {
		reach = "site"
		m.siteDial(d, &hcfg, rec, site)
	}
	var raw net.Conn
	if m.testConnect != nil {
		raw, err = m.testConnect(d, addr, port)
	} else {
		raw, err = d.DialContext(m.ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	}
	if err != nil {
		m.Host.Event("dial_failed", "peer", rec.InstanceID, "code", "OSError", "reach", reach)
		return nil
	}
	res, err := DialTLS(raw, hcfg, rec.MeshID, rec.InstanceID, rec.SpkiS256)
	if err != nil {
		code := "OSError"
		var ve *VerifyError
		if errors.As(err, &ve) {
			code = ve.Code
		}
		m.Host.Event("dial_failed", "peer", rec.InstanceID, "code", code, "reach", reach)
		_ = raw.Close()
		return nil
	}
	ml := newMeshLink(res, "tls", rec.Name, true)
	if site != nil {
		ml.Path = "lan"
	}
	if !m.linkUp(ml) {
		return nil
	}
	m.Host.Event("dial_ok", "peer", rec.InstanceID, "reach", reach)
	return ml
}

// The relay_upgrade rule (relay first, MESH_HELLO_RELAY_UPGRADE): a relayed link that a direct one replaced closes
// once nothing of ours waits on it for a receipt, at most RelayRetireMax late; never before the far end shows it has
// the direct link (a frame came on it, at most RelayRetireSeen waited for) and RelayRetireMin passed. Only the end
// that opened the relayed link retires it; the other end closes it itself only when nothing came after
// RelayRetireOrphan (a far end that went away meanwhile). As RELAY_RETIRE_* in ipc_proxy.py.
const (
	RelayRetireMax    = 10 * time.Second
	RelayRetireMin    = 1 * time.Second
	RelayRetireSeen   = 5 * time.Second
	RelayRetireOrphan = 60 * time.Second
)

type retireTiming struct{ max, min, seen, orphan, step time.Duration }

func (m *Mode) retireTiming() retireTiming {
	if m.testRetire != nil {
		return *m.testRetire
	}
	return retireTiming{RelayRetireMax, RelayRetireMin, RelayRetireSeen, RelayRetireOrphan, 50 * time.Millisecond}
}

type retirePair struct{ relay, direct *MeshLink }

// openedBy is link.opened_by: the instance id of the end that opened the link.
func (m *Mode) openedBy(ml *MeshLink) string {
	if ml.Outbound {
		return m.IID
	}
	return ml.Peer
}

// upgrades: both hellos on this link said `relay_upgrade: 1` (ours always does, unless the tests-only switch is on).
func (m *Mode) upgrades(ml *MeshLink) bool {
	return ml.PeerUpgrades && !m.Cfg.NoRelayUpgrade
}

// linkUp publishes a new link: the duplicate-link rule, then its down hook BEFORE it is visible (so a link that
// dies at once is still taken down), then OnMeshLinkUp, then its reader. A down hook that fires during
// OnMeshLinkUp waits until that returned, so the host never hears "down" before "up". False: not kept.
//
// The duplicate-link rule is _link_up's: of a relayed and a non-relayed link to the same peer, the non-relayed one
// stays when the peer's hellos on BOTH links carried `relay_upgrade: 1` (relay first; both ends apply the same rule,
// so they keep the same link), and the relayed one retires (retire). Otherwise §8.2 step 7: the link opened by the
// lower instance id stays, and of two the same end opened, the older one.
func (m *Mode) linkUp(ml *MeshLink) bool {
	upDone := make(chan struct{})
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		ml.CloseWith("leaving")
		return false
	}
	var displaced *MeshLink
	retire := false
	if prev, ok := m.direct[ml.Peer]; ok && prev.Alive() {
		var keepOld bool
		if (prev.Kind == "relay") != (ml.Kind == "relay") && m.upgrades(prev) && m.upgrades(ml) {
			keepOld = ml.Kind == "relay"
		} else {
			keepOld = m.openedBy(prev) <= m.openedBy(ml)
		}
		if keepOld {
			m.mu.Unlock()
			m.Host.Event("link_refused", "peer", ml.Peer, "reason", "duplicate")
			ml.CloseWith("leaving")
			return false
		}
		displaced = prev
		retire = prev.Kind == "relay" && ml.Kind != "relay" && m.upgrades(ml)
	}
	ml.setOnDown(func() {
		go m.task("link", func() {
			<-upDone
			m.linkGone(ml)
		}, nil)
	})
	ml.touchActive(m.now())
	ml.onActive = func() {
		now := m.now()
		ml.touchActive(now)
		if ml.Path == "relay" {
			m.noteRelayActive(ml.Peer, now)
		}
	}
	m.linkSeq++
	ml.setSeq(m.linkSeq)
	m.direct[ml.Peer] = ml
	delete(m.backoff, ml.Peer)
	delete(m.relayNo, ml.Peer)
	if ml.Path == "relay" {
		delete(m.relayLimited, ml.Peer)
		delete(m.relayLimitedCode, ml.Peer)
		m.noteRelayActiveLocked(ml.Peer, m.now())
	}
	if retire {
		if m.retiring == nil {
			m.retiring = map[string]retirePair{}
		}
		m.retiring[ml.Peer] = retirePair{relay: displaced, direct: ml}
	}
	m.mu.Unlock()

	if displaced != nil && !retire {
		displaced.CloseWith("leaving")
	}
	m.Host.Event("mesh_link_up", "peer", ml.Peer, "kind", ml.Kind)
	m.mu.Lock()
	stillCur := !m.stopped && m.direct[ml.Peer] == ml && ml.Alive()
	m.mu.Unlock()
	if stillCur || ml.Alive() {
		m.Host.OnMeshLinkUp(ml)
	}
	close(upDone)
	if ml.Alive() {
		go m.task("link", func() { m.readLinkLoop(ml) }, func() { ml.CloseWith("leaving") })
	}
	if !stillCur {
		return false
	}
	if retire {
		m.Host.Event("relay_upgraded", "peer", ml.Peer, "path", ml.Path)
		m.retire(displaced, ml)
	}
	go m.task("view", m.writePeerView, nil)
	return true
}

// retire is _retire: the relayed link `relay` that `nw` replaced. New messages already go over `nw` (the host's
// link for the peer). Only the end that opened the relayed link closes it (`leaving`): first the far end shows it
// has `nw` (a frame came on it; we ping to ask) or the seen wait passed, and the minimum passed; then once no
// message of ours on it waits for its receipt, at most the max wait. The other end keeps it until the opener closes
// it (the orphan wait at most). Should `nw` go first, the relayed link takes its place again (linkGone).
func (m *Mode) retire(relay, nw *MeshLink) {
	peer := relay.Peer
	mine := relay.Outbound
	rx0 := nw.lastRx()
	if mine {
		nw.SendT(map[string]any{"t": "ping"})
	}
	rt := m.retireTiming()
	current := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		got, ok := m.retiring[peer]
		return !m.stopped && m.direct[peer] == nw && ok && got.relay == relay
	}
	go m.task("retire", func() {
		t0 := time.Now()
		if !mine {
			for relay.Alive() && current() && time.Since(t0) < rt.orphan {
				time.Sleep(4 * rt.step)
			}
		} else {
			for relay.Alive() && current() && time.Since(t0) < rt.seen &&
				(nw.lastRx().Equal(rx0) || time.Since(t0) < rt.min) {
				time.Sleep(rt.step)
			}
			end := time.Now().Add(rt.max)
			for relay.Alive() && current() && time.Now().Before(end) && m.Host.MeshInFlight(relay) {
				time.Sleep(2 * rt.step)
			}
		}
		if !current() {
			return // `nw` went (the relayed link is back in its place) or the relayed link went by itself
		}
		m.mu.Lock()
		delete(m.retiring, peer)
		m.mu.Unlock()
		if relay.Alive() {
			m.Host.Event("relay_retired", "peer", peer, "opener", mine)
			relay.CloseWith("leaving")
		}
	}, nil)
}

func (ml *MeshLink) lastRx() time.Time {
	ml.rxMu.Lock()
	defer ml.rxMu.Unlock()
	return ml.rxAt
}

// linkGone is link_gone, with _unretire: when the direct link that replaced a relayed one still open goes first,
// the relayed link takes its place again, before the host hears that the direct one is down.
func (m *Mode) linkGone(ml *MeshLink) {
	m.mu.Lock()
	replaced := false
	if cur, ok := m.direct[ml.Peer]; ok && cur == ml {
		delete(m.direct, ml.Peer)
	} else if cur != nil && cur.Alive() {
		replaced = true
	}
	if ml.Path == "relay" && (ml.GoneWhy == "leaving" || ml.RemoteCode == "leaving") {
		delete(m.relayRecent, ml.Peer)
	}
	m.idleClosedThere(ml)
	var restored, halted *MeshLink
	if got, ok := m.retiring[ml.Peer]; ok && got.relay == ml {
		delete(m.retiring, ml.Peer) // the relayed link went by itself while it retired
	} else if ok && got.direct == ml {
		delete(m.retiring, ml.Peer)
		if m.stopped {
			halted = got.relay // mesh mode ended: never taken up again, closed (as Stop does)
		} else if _, taken := m.direct[ml.Peer]; !taken && got.relay.Alive() {
			m.linkSeq++
			got.relay.setSeq(m.linkSeq)
			m.direct[ml.Peer] = got.relay
			restored = got.relay
		}
	}
	m.mu.Unlock()
	if halted != nil {
		halted.CloseWith("leaving")
	}
	if restored != nil {
		m.mu.Lock()
		stillCur := !m.stopped && m.direct[ml.Peer] == restored && restored.Alive()
		m.mu.Unlock()
		if stillCur {
			m.Host.Event("relay_restored", "peer", ml.Peer)
			m.Host.OnMeshLinkUp(restored)
			replaced = true
		}
	}
	m.Host.OnMeshLinkDown(ml)
	if !replaced {
		m.DialWanted()
	}
	m.writePeerView()
}

// idleClosedThere (under m.mu): the other end closed a relayed link that was idle. A cell does that when it stops, and when
// its account has no room for a link it needs. Twice in a short time is the second: the links we keep though nobody asked
// (keptOpen) may be what fills the account, so we stop keeping them for a while, as after a refused dial of our own. A cell
// whose record is gone has stopped, and doesn't count (pollPeers forgets it, too).
func (m *Mode) idleClosedThere(ml *MeshLink) {
	now, idle := m.now(), m.dur("relay_idle_close_s")
	if ml.Path != "relay" || ml.RemoteCode != "leaving" || now.Sub(ml.ActiveAt()) < idle*3/4 || m.peers[ml.Peer] == nil {
		return
	}
	for iid, at := range m.idleClosedAt {
		if now.Sub(at) >= 5*idle {
			delete(m.idleClosedAt, iid)
		}
	}
	if _, again := m.idleClosedAt[ml.Peer]; again {
		m.keptOpenPause = now.Add(m.dur("relay_kept_pause_s"))
	}
	if m.idleClosedAt == nil {
		m.idleClosedAt = map[string]time.Time{}
	}
	m.idleClosedAt[ml.Peer] = now
}

func (m *Mode) readLinkLoop(ml *MeshLink) {
	defer ml.markDead()
	for ml.Alive() {
		fr, err := ReadFrame(ml.Conn, FrameMax)
		if err != nil {
			var ve *VerifyError
			if errors.As(err, &ve) && (ve.Code == "frame_too_large" || ve.Code == "protocol_error") {
				ml.CloseWith(ve.Code)
			}
			return
		}
		ml.rxMu.Lock()
		ml.rxAt = time.Now()
		ml.rxMu.Unlock()
		m.onLinkFrame(ml, fr)
	}
}

// LateRefusal is MESH_LATE_REFUSAL_S: a Python dialler up to CLI 1.0.2 that waited in vain for our hello (10 s) closed
// with protocol_error. As the very first frame on a link we accepted, this long after it came up, that only says the
// connection was lost.
const LateRefusal = 5 * time.Second

func (m *Mode) onLinkFrame(ml *MeshLink, fr map[string]any) {
	first := !ml.heard
	ml.heard = true
	t, _ := fr["t"].(string)
	switch t {
	case "msg":
		inner, _ := fr["m"].(map[string]any)
		if inner == nil {
			ml.CloseWith("protocol_error")
			return
		}
		now := m.now()
		ml.touchActive(now)
		if ml.Path == "relay" {
			m.noteRelayActive(ml.Peer, now)
		}
		m.deliverIn(ml, inner)
	case "ping":
		ml.SendT(map[string]any{"t": "pong"})
	case "pong":
		ml.rxMu.Lock()
		ml.unanswered = 0
		ack := ml.pongAcked
		ml.rxMu.Unlock()
		if ack != nil {
			ack()
		}
	case "token", "link":
		tok, _ := fr["member_token"].(string)
		if c := ml.Claims(); tok == "" && c != nil {
			tok = c.Token
		}
		ltok, _ := fr["link_token"].(string)
		m.onToken(ml, tok, ltok)
	case "notice":
		code, _ := fr["code"].(string)
		reason, _ := fr["reason"].(string)
		mid, _ := fr["msg_id"].(string)
		m.Host.OnMeshNotice(ml, code, reason, mid)
	case "close":
		code, _ := fr["code"].(string)
		if code == "" {
			code = "protocol_error"
		}
		m.mu.Lock()
		ml.RemoteCode = code
		if code == "revoked" {
			if why, ok := m.peerGoneWhy[ml.Peer]; ok {
				ml.GoneWhy = why
			}
		}
		m.mu.Unlock()
		ml.markDead()
		presence := code == "token_expired" || code == "revocation_stale"
		if fr["code"] == "protocol_error" && first && !ml.Outbound && time.Since(ml.upAt) >= LateRefusal {
			m.Host.Event("mesh_late_refusal", "peer", ml.Peer, "code", code) // keeps what came, as RemoteCode does
			code = "keepalive_timeout"
		}
		m.Host.OnMeshLinkNotice(ml, code, presence)
	default:
		m.Host.Event("mesh_frame_ignored", "peer", ml.Peer, "t", t)
	}
}

func (m *Mode) deliverIn(ml *MeshLink, inner map[string]any) {
	if code := m.Gate(ml); code != "" {
		op, _ := inner["op"].(string)
		m.Host.Event("gate_refused", "peer", ml.Peer, "code", code, "op", op)
		if op == "msg" {
			if mid, ok := inner["msg_id"].(string); ok && mid != "" {
				ml.SendT(map[string]any{"t": "notice", "code": "gate_refused", "msg_id": mid})
			}
		}
		return
	}
	m.Host.OnMeshFrame(ml, inner)
}

func (m *Mode) onToken(ml *MeshLink, tok, ltok string) {
	jwks := m.JWKS.Get(m.ctx)
	if jwks == nil {
		ml.CloseWith("token_signature")
		m.Host.OnMeshLinkNotice(ml, "token_signature", false)
		return
	}
	m.mu.Lock()
	listsCopy := m.heldLists()
	m.mu.Unlock()
	claims, err := VerifyPeer(VerifyPeerOpts{
		MemberToken: tok,
		PeerSPKIDER: ml.PeerSPKI,
		OwnMeshID:   m.MeshID,
		JWKS:        jwks,
		Issuer:      m.Reg.Issuer,
		Lists:       listsCopy,
		LinkToken:   ltok,
		// on_token: verify_peer(token, link.peer_spki, link_token=...) with expected=None. The link's own SPKI was
		// pinned (dialler) or proven by the hello signature (listener) when it came up; Python passes no pin here.
		NoPin: true,
	})
	if err != nil {
		code := "token_signature"
		var ve *VerifyError
		if errors.As(err, &ve) {
			code = ve.Code
		}
		ml.CloseWith(code)
		m.Host.OnMeshLinkNotice(ml, code, false)
		return
	}
	if c := ml.Claims(); c != nil && (claims.Sub != c.Sub || claims.Aud != c.Aud || claims.Mbr != c.Mbr) {
		ml.CloseWith("pin_mismatch")
		return
	}
	ml.setClaims(claims)
	m.Host.Event("mesh_token_refreshed", "peer", ml.Peer, "exp", claims.Exp)
}

// reachableFor is _reachable_for as far as this build goes: our relay listen connection makes us reachable for a
// peer whose record carries the relay marker; else the TCP listener counts.
func (m *Mode) reachableFor(rec *PeerRecord) bool {
	m.mu.Lock()
	relayUp, listening := m.relayUp, m.listenPort > 0 && m.listenAddr != ""
	m.mu.Unlock()
	if relayUp && rec.HasRelay {
		return true
	}
	return listening
}

func (m *Mode) DialWanted() {
	if m.OwnOK() != "" {
		return
	}
	now := time.Now()
	grantsOn := m.GrantsOn()
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	var cands []*PeerRecord
	for iid, rec := range m.peers {
		if now.After(rec.Until) {
			delete(m.peers, iid)
			continue
		}
		if cur, ok := m.direct[iid]; ok && cur.Alive() {
			continue
		}
		if m.dialing[iid] {
			continue
		}
		if b, ok := m.backoff[iid]; ok && now.Before(b.until) {
			continue
		}
		cp := *rec
		cands = append(cands, &cp)
	}
	m.mu.Unlock()

	var todo []*PeerRecord
	keptFor := map[string]bool{}
	for _, rec := range cands {
		if grantsOn && !m.LinkAllowed(rec.MeshID, rec.InstanceID) {
			continue
		}
		if !m.Host.MeshWants(rec.Aid) {
			continue
		}
		if !(m.IID < rec.InstanceID || !m.reachableFor(rec) || m.Host.HasWaitingFor(rec.Aid) || m.relayPinned(rec)) {
			continue
		}
		// #2318: when the relay is the only path and no message/pin/recent chat needs it, don't dial eagerly, except to a
		// cell that may wait for us to do it (keptOpen).
		kept := false
		if rec.HasRelay && len(m.lanCandidates(rec, nil, false)) == 0 && len(directCandidates(rec)) == 0 && !m.relayNeeded(rec) {
			if !m.keptOpenTake(rec) {
				continue
			}
			kept = true
		}
		m.mu.Lock()
		if m.stopped || m.dialing[rec.InstanceID] {
			if kept {
				m.keptOpenDials--
			}
			m.mu.Unlock()
			continue
		}
		if cur, ok := m.direct[rec.InstanceID]; ok && cur.Alive() {
			if kept {
				m.keptOpenDials--
			}
			m.mu.Unlock()
			continue
		}
		m.dialing[rec.InstanceID] = true
		m.mu.Unlock()
		keptFor[rec.InstanceID] = kept
		todo = append(todo, rec)
	}
	for _, rec := range todo {
		go func() {
			m.task("dial", func() { m.dialSeq(rec) }, nil)
			if keptFor[rec.InstanceID] {
				m.mu.Lock()
				m.keptOpenDials--
				m.mu.Unlock()
				m.task("dial", m.DialWanted, nil) // the next one of those that had to wait
			}
		}()
	}
}

// dialSeq ports _dial_seq/dial_record for the steps this build has: the LAN `site` candidates first
// (lan_candidates: reach site, net, sig, our own subnet), then `direct` ones (IPv6 first), then the a4sx relay
// (relay_wanted). Every cold TLS dial goes through dialTLS: the filter and ONE dial budget per mesh mode. A punch
// (and so budget.take(..., punch=True)) and `via` are not in this build.
func (m *Mode) dialSeq(rec *PeerRecord) {
	ok := false
	relayOffline := false
	var refused *RelayError // the relay refused this peer alone (relayRefusesPeer)
	defer func() {
		m.mu.Lock()
		delete(m.dialing, rec.InstanceID)
		if !ok {
			b := m.backoff[rec.InstanceID]
			b.n++
			start := m.dur("backoff_start_s")
			maxW := m.dur("backoff_max_s")
			if relayOffline {
				offlineStart := m.dur("relay_offline_backoff_start_s")
				if offlineStart <= 0 {
					offlineStart = 5 * time.Second
				}
				if offlineStart > start {
					start = offlineStart
				}
			}
			var wait time.Duration
			if refused != nil && isRelayLinkCapCode(refused.Code) {
				// #2318: 30 s doubling up to 10 min (Retry-After honoured if longer).
				capN := m.relayLimited[rec.InstanceID]
				if capN <= 0 {
					capN = b.n
				}
				wait = m.relayCapBackoff(capN, refused)
			} else {
				if refused != nil && start < relayPause {
					start = relayPause
				}
				if maxW > 0 && start > maxW {
					start = maxW
				}
				wait = start
				for i := 1; i < b.n && (maxW <= 0 || wait < maxW); i++ {
					if maxW > 0 && wait > maxW/2 {
						wait = maxW
						break
					}
					wait *= 2
				}
				if maxW > 0 && wait > maxW {
					wait = maxW
				}
				if relayOffline && wait > 0 {
					var jitterMax time.Duration
					if maxW > 0 && wait >= maxW {
						jitterMax = maxW / 10
					} else {
						jitterMax = wait / 4
						if maxW > 0 && wait+jitterMax > maxW {
							jitterMax = maxW - wait
						}
					}
					if jitterMax > 0 {
						wait += time.Duration(rand64n(int64(jitterMax)))
					}
				}
				if ra := m.relayListenRetryAfter(refused); ra > wait {
					wait = ra
				}
			}
			b.until = m.now().Add(wait)
			if m.relayRateLimitUntil.After(b.until) {
				b.until = m.relayRateLimitUntil
			}
			m.backoff[rec.InstanceID] = b
		}
		m.mu.Unlock()
	}()
	for _, sc := range m.lanCandidates(rec, nil, false) {
		sc := sc
		if m.dialTLS(rec, sc.addr, sc.port, &sc) != nil {
			ok = true
			return
		}
	}
	for _, c := range directCandidates(rec) {
		addr, okA := c["addr"].(string)
		port, okP := candPort(c["port"])
		if !okA || !okP {
			m.Host.Event("dial_refused", "peer", rec.InstanceID, "reason", "filter")
			continue
		}
		if m.dialTLS(rec, addr, port, nil) != nil {
			ok = true
			return
		}
	}
	if m.relayWanted(rec) && (m.relayNeeded(rec) || m.keptOpen(rec)) {
		ml, code, re := m.relayDialCode(rec)
		if ml != nil {
			ok = true
		} else if code == "relay_peer_offline" {
			relayOffline = true
		} else if relayRefusesPeer(re) {
			refused = re
		}
	}
}

// relayOriginURL is where every relay connection goes: the registry's OWN host (mesh_ws_connect, §24.5: never
// another one, whatever an answer says), on the port of our own list's `relay` claim when it names one.
func (m *Mode) relayOriginURL(claimPort int) string {
	if claimPort == 0 {
		return m.Reg.Origin
	}
	u, err := url.Parse(m.Reg.Origin)
	if err != nil {
		return m.Reg.Origin
	}
	return u.Scheme + "://" + net.JoinHostPort(u.Hostname(), strconv.Itoa(claimPort))
}

func (m *Mode) dialRelayWS(query string) (*WSConn, error) {
	port, ok := m.relayClaim()
	if !ok {
		return nil, &RelayError{Code: "relay_unavailable"}
	}
	path := "/meshes/" + m.MeshID + "/relay?" + query
	// #3041 (_relay_connect): the PoP carries the clock offset; a 401 pop_invalid whose Date moves it is dialled once
	// more, and an accepted upgrade clears this cell's sign-in failure
	for attempt := 0; ; attempt++ {
		m.mu.Lock()
		tok := m.token
		iid := m.IID
		m.mu.Unlock()
		if tok == "" || iid == "" {
			return nil, errors.New("token_expired")
		}
		pop, err := m.Ident.PoPHeaderAt(iid, "GET", path, nil, m.now().Unix()+m.Reg.ClockOffset())
		if err != nil {
			return nil, err
		}
		hdrs := map[string]string{
			"Authorization": "Bearer " + tok,
			"A4sx-Mesh-PoP": pop,
		}
		dial := DialWS
		if m.testDialWS != nil {
			dial = m.testDialWS
		}
		ws, err := dial(m.relayOriginURL(port), path, hdrs, m.dur("relay_dial_s"))
		if err == nil {
			m.clearAuthError(true)
			return ws, nil
		}
		var re *RelayError
		if errors.As(err, &re) && re.Status == 401 && re.Code == "pop_invalid" {
			if attempt == 0 && m.handlePopClockSkew(re.ServerDate) {
				continue
			}
			m.noteRefusal(authMT, re.Status, re.Code, true, tok, re.ServerDate)
		}
		return nil, err
	}
}

// relayListenRetryAfter returns a bounded (1..300 s) cooldown from a 429/502/503/504 (or rate_limited) relay
// refusal's Retry-After header or details.retry_after_s, matching cli/ipc_proxy.py MeshMode._relay_retry_after.
func (m *Mode) relayListenRetryAfter(re *RelayError) time.Duration {
	if re == nil {
		return 0
	}
	if re.Status != 429 && re.Status != 502 && re.Status != 503 && re.Status != 504 && re.Code != "rate_limited" {
		return 0
	}
	var wait time.Duration
	if re.RetryAfter > 0 {
		if ra, ok := RetryAfterSeconds(re.RetryAfter.Seconds(), m.now()); ok {
			wait = time.Duration(ra * float64(time.Second))
		}
	}
	if ra, ok := RetryAfterSeconds(re.Details["retry_after_s"], m.now()); ok {
		if d := time.Duration(ra * float64(time.Second)); d > wait {
			wait = d
		}
	}
	return wait
}

// relayLoop ports _relay_loop: one listen connection while our own list offers the relay, reconnecting with
// backoff; the keepalive runs on it (ReadMessage answers pings but sends none of its own).
func (m *Mode) relayLoop() {
	delay := m.dur("backoff_start_s")
	for m.ctx.Err() == nil {
		if _, ok := m.relayClaim(); !ok || m.OwnOK() != "" {
			if !m.sleepCtx(time.Second) {
				return
			}
			continue
		}
		ws, err := m.dialRelayWS("op=listen")
		if err != nil {
			code := err.Error()
			status := 0
			var re *RelayError
			if errors.As(err, &re) {
				status = re.Status
			}
			m.relaySettled.Store(true) // the first listen failed: the first publish waits no longer
			m.Host.Event("relay_listen_failed", "code", code, "status", status)
			if status == 404 {
				missWait := m.dur("relay_missing_s")
				if missWait <= 0 {
					missWait = 300 * time.Second
				}
				if !m.sleepCtx(missWait) {
					return
				}
				continue
			}
			wait := time.Duration(rand64n(int64(delay)) + 1)
			if ra := m.relayListenRetryAfter(re); ra > wait {
				wait = ra
			}
			if !m.sleepCtx(wait) {
				return
			}
			delay = min(delay*2, m.dur("backoff_max_s"))
			continue
		}
		ws.StartKeepalive()
		m.mu.Lock()
		m.relayListenWS = ws
		stoppedNow := m.stopped
		m.mu.Unlock()
		if stoppedNow {
			_ = ws.Close(1000, "leaving")
		}
		m.closeRelayListenIfUnclaimed()
		stop := make(chan struct{})
		go func() { // if the context ends outside Stop(), close the listen connection
			select {
			case <-stop:
			case <-ws.done:
			case <-m.ctx.Done():
				_ = ws.Close(1000, "leaving")
			}
		}()
		for {
			msg, err := ws.ReadMessage()
			if err != nil {
				_ = ws.Close(1000, "")
				break
			}
			if msg.Opcode != WSOpText {
				continue
			}
			obj, err := jsonObj(msg.Payload)
			if err != nil {
				continue
			}
			m.relayText(ws, obj)
		}
		close(stop)
		m.mu.Lock()
		if m.relayListenWS == ws {
			m.relayListenWS = nil
		}
		m.mu.Unlock()
		m.relaySettled.Store(true) // closed before (or after) `ready`
		m.mu.Lock()
		wasUp := m.relayUp
		m.relayUp = false
		m.mu.Unlock()
		m.Host.Event("relay_down")
		if wasUp {
			delay = m.dur("backoff_start_s")
			m.publishSoon() // the marker withdrawn, after the registry's gap (#2190)
		}
		if !m.sleepCtx(time.Duration(rand64n(int64(delay)) + 1)) {
			return
		}
		delay = min(delay*2, m.dur("backoff_max_s"))
	}
}

// relayConsent is _relay_incoming's consent rule; true reserves the accept slot for frm (the caller frees it).
func (m *Mode) relayConsent(frm string) bool {
	m.mu.Lock()
	rec := m.peers[frm]
	cur, linked := m.direct[frm]
	linked = linked && cur.Alive()
	busy := m.relayAccepting[frm]
	tokOK := m.token != ""
	m.mu.Unlock()
	if rec == nil || rec.MeshID != m.MeshID || m.OwnOK() != "" || !tokOK || linked || busy ||
		m.relayedCount() >= RelayLinksMax || !m.Host.MeshWants(rec.Aid) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.relayAccepting[frm] {
		return false
	}
	m.relayAccepting[frm] = true
	return true
}

// relayDial ports relay_dial: a dial connection, held by the relay until the target accepts, then the §8.2 TLS
// CLIENT side on the spliced connection, pinned to the record's key before a byte of ours.
func (m *Mode) relayDial(rec *PeerRecord) *MeshLink {
	ml, _, _ := m.relayDialCode(rec)
	return ml
}

// relayPause is the first wait after a 429 to a relayed dial; it doubles twice (15, 30, 60 s).
const relayPause = 15 * time.Second

// relayPausesAll: the relay counts all dials of this cell together and says the count is used up (or a 429 doesn't say
// why), so no peer is dialled there for a while.
func relayPausesAll(re *RelayError) bool {
	return re != nil && (re.Code == "rate_limited" || re.Code == "http_429")
}

// relayRefusesPeer: a 429 with another reason (relay_peer_quota, a link cap) holds up the peer it was said for only.
func relayRefusesPeer(re *RelayError) bool {
	return re != nil && re.Status == 429 && !relayPausesAll(re)
}

// pauseRelayDials starts the pause of all relayed dials. A refusal of a dial that was already under way belongs to the
// same pause: only its Retry-After can still make it longer.
func (m *Mode) pauseRelayDials(re *RelayError) {
	ra := m.relayListenRetryAfter(re)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var wait time.Duration
	if !now.Before(m.relayRateLimitUntil) {
		wait = relayPause << min(m.relayRateLimitN, 2)
		m.relayRateLimitN++
	}
	if until := now.Add(max(wait, ra)); until.After(m.relayRateLimitUntil) {
		m.relayRateLimitUntil = until
	}
}

// isRelayLinkCapCode reports whether code is one of Python's RELAY_LINK_CAP_CODES (#2318).
func isRelayLinkCapCode(code string) bool {
	for _, c := range RelayLinkCapCodes {
		if c == code {
			return true
		}
	}
	return false
}

const relayRecentMax = 512

func (m *Mode) noteRelayActiveLocked(iid string, now time.Time) {
	if m.relayRecent == nil {
		m.relayRecent = map[string]time.Time{}
	}
	m.relayRecent[iid] = now
	if len(m.relayRecent) > relayRecentMax {
		cut := now.Add(-m.dur("relay_recent_s"))
		for k, t := range m.relayRecent {
			if t.Before(cut) {
				delete(m.relayRecent, k)
			}
		}
	}
}

func (m *Mode) noteRelayActive(iid string, now time.Time) {
	m.mu.Lock()
	m.noteRelayActiveLocked(iid, now)
	m.mu.Unlock()
}

func (m *Mode) relayPinned(rec *PeerRecord) bool {
	if rec == nil || len(m.Cfg.RelayPins) == 0 {
		return false
	}
	for _, p := range m.Cfg.RelayPins {
		if p != "" && (p == rec.Name || p == rec.InstanceID) {
			return true
		}
	}
	return false
}

func (m *Mode) relayDemanded(rec *PeerRecord) bool {
	return rec != nil && rec.Aid != "" && m.Host.HasWaitingFor(rec.Aid)
}

// relayNeeded ports Python #2318 relay_needed: a relayed link is opened only when pinned, demanded by a waiting
// message, or recently active within relay_recent_s (10 min).
func (m *Mode) relayNeeded(rec *PeerRecord) bool {
	if !m.relayOnDemand {
		return true
	}
	if m.relayPinned(rec) || m.relayDemanded(rec) {
		return true
	}
	if rec == nil {
		return false
	}
	m.mu.Lock()
	last, ok := m.relayRecent[rec.InstanceID]
	m.mu.Unlock()
	return ok && m.now().Sub(last) < m.dur("relay_recent_s")
}

// keptOpen: the relayed link to rec is ours to open and to keep, though no message waits for it. Of two cells the one
// with the lower id opens the link. The Go programs up to 1.0.7 know nothing else: the one with the higher id waits,
// and refuses every message to a cell it has no link with. If we waited for a message of our own, it could never write
// to us; so we open and keep the link, as 1.0.7 does. Only where the account has room: a link that a message needs goes
// first (keptOpenPause).
func (m *Mode) keptOpen(rec *PeerRecord) bool {
	if rec == nil || !m.relayOnDemand || m.IID >= rec.InstanceID || rec.MeshID != m.MeshID {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.now().Before(m.keptOpenPause)
}

// keptOpenAtOnce: so many dials nobody waits for run at the same time; the relay counts the dials of a cell.
const keptOpenAtOnce = 3

func (m *Mode) keptOpenTake(rec *PeerRecord) bool {
	if !m.keptOpen(rec) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keptOpenDials >= keptOpenAtOnce || m.now().Before(m.relayRateLimitUntil) {
		return false
	}
	m.keptOpenDials++
	return true
}

// relayCapBackoff computes #2318 cap backoff: 30 s doubling up to 10 min, honouring Retry-After if longer.
func (m *Mode) relayCapBackoff(n int, re *RelayError) time.Duration {
	start := m.dur("relay_limit_backoff_s")
	if start <= 0 {
		start = 30 * time.Second
	}
	maxW := m.dur("relay_limit_backoff_max_s")
	if maxW <= 0 {
		maxW = 600 * time.Second
	}
	if start > maxW {
		start = maxW
	}
	wait := start
	for i := 1; i < n && wait < maxW; i++ {
		if wait > maxW/2 {
			wait = maxW
			break
		}
		wait *= 2
	}
	if wait > maxW {
		wait = maxW
	}
	if ra := m.relayListenRetryAfter(re); ra > wait {
		wait = ra
	}
	return wait
}

// RelayDemand (#2318) is called when a message is queued for aid: clears dial/cap backoff (at most once per
// relay_demand_every_s while not globally relay-paused) and dials on demand.
func (m *Mode) RelayDemand(aid string) {
	if aid != "" {
		now := m.now()
		every := m.dur("relay_demand_every_s")
		m.mu.Lock()
		for iid, rec := range m.peers {
			if rec == nil || rec.Aid != aid || rec.MeshID != m.MeshID || !rec.HasRelay {
				continue
			}
			if !rec.Until.IsZero() && now.After(rec.Until) {
				continue
			}
			last := m.relayDemandAt[iid]
			if !now.Before(m.relayRateLimitUntil) && (last.IsZero() || now.Sub(last) >= every) {
				if m.relayNo[iid].n <= relayNoQuick {
					delete(m.backoff, iid)
				}
				delete(m.relayLimited, iid)
				delete(m.relayLimitedCode, iid)
				if m.relayDemandAt == nil {
					m.relayDemandAt = map[string]time.Time{}
				}
				m.relayDemandAt[iid] = now
			}
		}
		m.mu.Unlock()
	}
	m.DialWanted()
}

// relayNo is the relay's last answer for a peer it couldn't link us with: relay_declined (it is there and refused, or
// didn't accept in time) or relay_peer_offline.
type relayNo struct {
	code string
	n    int // how often in a row the relay had no link for us
	at   time.Time
}

// relayNoQuick: after so many of these answers in a row a new message no longer starts the quick dials again. Each dial
// counts at the relay for this pair and for this cell, and too many of them stop the links to everybody else.
const relayNoQuick = 4

// relayDeclinedKeep: the longest wait between two dials is 60 s, and the relay holds one for 10 s.
const relayDeclinedKeep = 2 * time.Minute

func (m *Mode) noteRelayNo(iid, code string) {
	if code != "relay_declined" && code != "relay_peer_offline" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.relayNo == nil {
		m.relayNo = map[string]relayNo{}
	}
	m.relayNo[iid] = relayNo{code: code, n: m.relayNo[iid].n + 1, at: m.now()}
}

// RelayDeclines: the peer with aid is there, but refuses a link with this cell (a block on its computer, most often).
// Once isn't enough: a cell that has just started, or is slow, declines too.
func (m *Mode) RelayDeclines(aid string) bool {
	if aid == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for iid, rec := range m.peers {
		if rec.MeshID != m.MeshID || rec.Aid != aid {
			continue
		}
		if cur, ok := m.direct[iid]; ok && cur.Alive() {
			return false
		}
		if no := m.relayNo[iid]; no.code == "relay_declined" && no.n > 1 && m.now().Sub(no.at) < relayDeclinedKeep {
			return true
		}
	}
	return false
}

// OnDemandReach is on_demand_reach: a message to aid brings up its link by itself, so having none yet isn't news. That is
// one listed cell of our own mesh with the relay's marker while our relay is up, or one whose link is up and whose
// announcement is still on the way. Not one the relay has just said no for more than once.
func (m *Mode) OnDemandReach(aid string) bool {
	if aid == "" {
		return false
	}
	m.mu.Lock()
	var rec *PeerRecord
	n := 0
	for _, r := range m.peers {
		if r.MeshID == m.MeshID && r.Aid == aid && (r.Until.IsZero() || !time.Now().After(r.Until)) {
			rec, n = r, n+1
		}
	}
	if n != 1 {
		m.mu.Unlock()
		return false
	}
	if cur, ok := m.direct[rec.InstanceID]; ok && cur.Alive() {
		m.mu.Unlock()
		return true
	}
	no := m.relayNo[rec.InstanceID]
	reach := m.relayOnDemand && m.relayUp && rec.HasRelay && !(no.n > 1 && m.now().Sub(no.at) < relayDeclinedKeep)
	m.mu.Unlock()
	return reach && m.Host.MeshWants(aid)
}

// RelayCapCodeFor returns the active relay link cap refusal code for aid if it has no live link and was refused at
// the relay link cap; "" otherwise.
func (m *Mode) RelayCapCodeFor(aid string) string {
	if aid == "" {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for iid, rec := range m.peers {
		if rec.MeshID == m.MeshID && rec.Aid == aid {
			if cur, ok := m.direct[iid]; ok && cur.Alive() {
				return ""
			}
			if m.relayLimited[iid] > 0 {
				return m.relayLimitedCode[iid]
			}
		}
	}
	return ""
}

// RelayCapCodeForName returns the active relay link cap refusal code for a peer named name if unlinked and cap-limited.
func (m *Mode) RelayCapCodeForName(name string) string {
	if name == "" {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for iid, rec := range m.peers {
		if rec.MeshID == m.MeshID && rec.Name == name {
			if cur, ok := m.direct[iid]; ok && cur.Alive() {
				return ""
			}
			if m.relayLimited[iid] > 0 {
				return m.relayLimitedCode[iid]
			}
		}
	}
	return ""
}

// OnDemandAid returns the aid of a uniquely-named live same-mesh peer reachable via on-demand relay.
// Do not skip peers with a live m.direct link: between link establishment and the peer's announce frame
// populating Proxy.byName, WantMirror falls back to OnDemandAid, and skipping an already-connected link
// would cause a transient 404 no_peer during the handshake window.
func (m *Mode) OnDemandAid(name string) string {
	if name == "" {
		return ""
	}
	now := time.Now()
	m.mu.Lock()
	var hits []*PeerRecord
	for _, rec := range m.peers {
		if rec.MeshID != m.MeshID || rec.Name != name || !rec.HasRelay || now.After(rec.Until) {
			continue
		}
		cp := *rec
		hits = append(hits, &cp)
	}
	m.mu.Unlock()
	if len(hits) != 1 || hits[0].Aid == "" || !m.Host.MeshWants(hits[0].Aid) {
		return ""
	}
	return hits[0].Aid
}

// OnDemandPeerNames returns names of live same-mesh peers with a relay marker that this cell wants to message.
func (m *Mode) OnDemandPeerNames() []string {
	now := time.Now()
	m.mu.Lock()
	var recs []*PeerRecord
	for _, rec := range m.peers {
		if rec.MeshID == m.MeshID && rec.HasRelay && rec.Name != "" && !now.After(rec.Until) {
			cp := *rec
			recs = append(recs, &cp)
		}
	}
	m.mu.Unlock()
	var out []string
	for _, rec := range recs {
		if rec.Aid != "" && m.Host.MeshWants(rec.Aid) {
			out = append(out, rec.Name)
		}
	}
	return out
}

type lruRelayCand struct {
	activeAt   time.Time
	openedByMe bool
	iid        string
	ml         *MeshLink
	rec        *PeerRecord
}

// relayFreeOne (#2318) closes the longest-idle open relayed link (idle >= relay_lru_idle_s, not pinned, no waiting
// messages, no in-flight/unconfirmed messages) to make room for keepIID. Prefers links opened by this cell; falls
// back to any eligible relayed link held by this cell so accepting-only cells can also free an account slot.
func (m *Mode) relayFreeOne(keepIID string) bool {
	now := m.now()
	idleMin := m.dur("relay_lru_idle_s")
	var cands []lruRelayCand
	m.mu.Lock()
	for iid, ml := range m.direct {
		if iid == keepIID || ml == nil || !ml.Alive() || ml.Path != "relay" {
			continue
		}
		act := ml.ActiveAt()
		if now.Sub(act) < idleMin {
			continue
		}
		rec := m.peers[iid]
		if m.relayPinned(rec) {
			continue
		}
		var recCopy *PeerRecord
		if rec != nil {
			cp := *rec
			recCopy = &cp
		}
		cands = append(cands, lruRelayCand{
			activeAt:   act,
			openedByMe: m.openedBy(ml) == m.IID,
			iid:        iid,
			ml:         ml,
			rec:        recCopy,
		})
	}
	m.mu.Unlock()

	var bestMine, bestAny *lruRelayCand
	for i := range cands {
		c := &cands[i]
		if !c.ml.Alive() || m.relayDemanded(c.rec) || m.Host.MeshInFlight(c.ml) {
			continue
		}
		if c.openedByMe {
			if bestMine == nil || c.activeAt.Before(bestMine.activeAt) {
				bestMine = c
			}
		}
		if bestAny == nil || c.activeAt.Before(bestAny.activeAt) {
			bestAny = c
		}
	}
	victim := bestMine
	if victim == nil {
		victim = bestAny
	}
	if victim == nil {
		return false
	}
	m.Host.Event("relay_lru_close", "peer", victim.iid)
	m.mu.Lock()
	delete(m.relayRecent, victim.iid)
	m.mu.Unlock()
	victim.ml.CloseWith("leaving")
	if wait := m.dur("relay_free_wait_s"); wait > 0 {
		if !m.sleepCtx(wait) {
			return false
		}
	}
	return true
}

// reapIdleRelayLinks closes relayed links that have been idle >= relay_idle_close_s (not pinned, no waiting or
// in-flight messages) so idle cells release shared account relay slots back to the pool.
func (m *Mode) reapIdleRelayLinks() {
	if !m.relayOnDemand {
		return
	}
	idleClose := m.dur("relay_idle_close_s")
	if idleClose <= 0 {
		return
	}
	now := m.now()
	var cands []lruRelayCand
	m.mu.Lock()
	if !now.Before(m.keptOpenPause) { // there is room: they stay (keptOpen), and an older cell can write to us
		m.mu.Unlock()
		return
	}
	for iid, ml := range m.direct {
		if ml == nil || !ml.Alive() || ml.Path != "relay" {
			continue
		}
		act := ml.ActiveAt()
		if now.Sub(act) < idleClose {
			continue
		}
		rec := m.peers[iid]
		if m.relayPinned(rec) {
			continue
		}
		var recCopy *PeerRecord
		if rec != nil {
			cp := *rec
			recCopy = &cp
		}
		cands = append(cands, lruRelayCand{activeAt: act, iid: iid, ml: ml, rec: recCopy})
	}
	m.mu.Unlock()
	for _, c := range cands {
		if !c.ml.Alive() || m.relayDemanded(c.rec) || m.Host.MeshInFlight(c.ml) {
			continue
		}
		m.Host.Event("relay_idle_close", "peer", c.iid)
		m.mu.Lock()
		delete(m.relayRecent, c.iid)
		m.mu.Unlock()
		c.ml.CloseWith("leaving")
	}
}

func (m *Mode) relayLinkRefused(rec *PeerRecord, code string) {
	day := m.now().UTC().Unix() / 86400
	m.mu.Lock()
	if m.relayRefusedSaid == nil {
		m.relayRefusedSaid = map[string]int64{}
	}
	if prev, ok := m.relayRefusedSaid[code]; ok && prev == day {
		m.mu.Unlock()
		return
	}
	m.relayRefusedSaid[code] = day
	m.mu.Unlock()
	name := rec.Name
	if name == "" {
		name = rec.InstanceID
	}
	why := MeshTextRelayCapWhy[code]
	if why == "" {
		why = code
	}
	text := strings.NewReplacer("{name}", name, "{why}", why).Replace(MeshTextRelayOnDemand)
	m.Host.OnMeshLocalNotice("relay-cap:"+code, text, true)
}

// relayDialCode is relayDial with the reason of a failure, and the relay's own refusal if it was one.
func (m *Mode) relayDialCode(rec *PeerRecord) (*MeshLink, string, *RelayError) {
	return m.relayDialCodeAttempt(rec, false)
}

func (m *Mode) relayDialCodeAttempt(rec *PeerRecord, retried bool) (*MeshLink, string, *RelayError) {
	now := m.now()
	m.mu.Lock()
	limited := now.Before(m.relayRateLimitUntil)
	m.mu.Unlock()
	if limited {
		return nil, "rate_limited", nil
	}
	ws, err := m.dialRelayWS("op=dial&to=" + url.QueryEscape(rec.InstanceID))
	if err != nil {
		m.Host.Event("relay_dial_failed", "peer", rec.InstanceID, "code", err.Error())
		code := err.Error()
		var re *RelayError
		if errors.As(err, &re) {
			if re.Code != "" {
				code = re.Code
			}
			m.noteRelayNo(rec.InstanceID, re.Code)
			if relayPausesAll(re) {
				m.pauseRelayDials(re)
			}
			if isRelayLinkCapCode(re.Code) {
				needed := m.relayNeeded(rec)
				m.mu.Lock()
				m.keptOpenPause = m.now().Add(m.dur("relay_kept_pause_s"))
				m.mu.Unlock()
				if !needed { // nobody asked for this link: nothing to tell, and a message starts afresh
					return nil, code, re
				}
				if !retried && (m.relayDemanded(rec) || m.relayPinned(rec)) && m.relayFreeOne(rec.InstanceID) {
					return m.relayDialCodeAttempt(rec, true)
				}
				m.mu.Lock()
				if m.relayLimited == nil {
					m.relayLimited = map[string]int{}
				}
				if m.relayLimitedCode == nil {
					m.relayLimitedCode = map[string]string{}
				}
				m.relayLimited[rec.InstanceID]++
				m.relayLimitedCode[rec.InstanceID] = re.Code
				m.mu.Unlock()
				m.relayLinkRefused(rec, re.Code)
			}
		}
		return nil, code, re
	}
	m.mu.Lock()
	if !m.now().Before(m.relayRateLimitUntil) {
		m.relayRateLimitN = 0
	}
	delete(m.relayLimited, rec.InstanceID)
	delete(m.relayLimitedCode, rec.InstanceID)
	m.mu.Unlock()
	pipe := ws.SplicePipe()
	hcfg, err := m.handshakeCfg()
	if err != nil {
		_ = pipe.Close()
		return nil, err.Error(), nil
	}
	res, err := DialTLS(pipe, hcfg, rec.MeshID, rec.InstanceID, rec.SpkiS256)
	if err != nil {
		_ = pipe.Close()
		return nil, err.Error(), nil
	}
	ml := newMeshLink(res, "relay", rec.Name, true)
	if !m.linkUp(ml) {
		return nil, "link_rejected", nil
	}
	m.noteRelayActive(rec.InstanceID, m.now())
	m.Host.Event("dial_ok", "peer", rec.InstanceID, "reach", "relay")
	return ml, "", nil
}

func (m *Mode) revocationsLoop() {
	waitS := int(m.Cfg.Timing["revocations_wait_s"])
	if waitS <= 0 {
		waitS = 5
	}
	floor := m.dur("poll_floor_s")
	if floor <= 0 {
		floor = 200 * time.Millisecond
	}
	for {
		if m.ctx.Err() != nil {
			return
		}
		t0 := time.Now()
		err := m.pollRevocations(waitS)
		sleep := floor - time.Since(t0)
		if err != nil && sleep < 500*time.Millisecond {
			sleep = 500 * time.Millisecond
		}
		if m.clockWrong() { // nothing to gain until the clock moves
			sleep = max(sleep, m.dur("revocations_every_s"))
		}
		if sleep > 0 {
			t := time.NewTimer(sleep)
			select {
			case <-m.ctx.Done():
				t.Stop()
				return
			case <-m.revWake:
				t.Stop()
			case <-t.C:
			}
		}
	}
}

func (m *Mode) peersLoop() {
	waitS := int(m.Cfg.Timing["peers_wait_s"])
	if waitS <= 0 {
		waitS = 5
	}
	floor := m.dur("poll_floor_s")
	if floor <= 0 {
		floor = 200 * time.Millisecond
	}
	for {
		if m.ctx.Err() != nil {
			return
		}
		t0 := time.Now()
		err := m.pollPeers(waitS)
		sleep := floor - time.Since(t0)
		if err != nil && sleep < 500*time.Millisecond {
			sleep = 500 * time.Millisecond
		}
		if sleep > 0 {
			t := time.NewTimer(sleep)
			select {
			case <-m.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}
}

// controlTickInterval returns 10s when a production cell is completely idle
// (published, no direct links, no pending dial backoff or relay demand), 2s when
// direct links or retries are active under production timings, and 500ms when
// shortened test timings are configured.
func (m *Mode) controlTickInterval() time.Duration {
	if m.dur("ping_s") < 10*time.Second || m.dur("token_refresh_s") < 60*time.Second {
		return 500 * time.Millisecond
	}
	m.mu.Lock()
	active := len(m.direct) > 0 || len(m.backoff) > 0 || len(m.relayDemandAt) > 0 || !m.published || m.publishErr != ""
	m.mu.Unlock()
	if active {
		return 2 * time.Second
	}
	return 10 * time.Second
}

func (m *Mode) closeRelayListenIfUnclaimed() {
	if _, ok := m.relayClaim(); ok {
		return
	}
	m.mu.Lock()
	rws := m.relayListenWS
	m.mu.Unlock()
	if rws != nil {
		_ = rws.Close(1000, "leaving")
	}
}

func (m *Mode) controlLoop() {
	t := time.NewTimer(m.controlTickInterval())
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.controlTick()
			t.Reset(m.controlTickInterval())
		}
	}
}

func (m *Mode) controlTick() {
	m.clockCheck()
	now := time.Now()
	m.mu.Lock()
	exp := m.tokenExp
	tokenAt := m.tokenAt
	mintNext := m.mintNext
	if m.clockMintAt.After(mintNext) {
		mintNext = m.clockMintAt
	}
	links := make([]*MeshLink, 0, len(m.direct))
	for _, ml := range m.direct {
		links = append(links, ml)
	}
	m.mu.Unlock()

	margin := int64(m.Cfg.Timing["token_margin_s"])
	if margin <= 0 {
		margin = 60
	}
	// _mint_due: every token_refresh_s, or within token_margin_s of the token's exp (each refresh goes to every
	// link in-band, where the peer re-verifies it: on_token)
	if exp > 0 && (tokenAt.IsZero() || now.Sub(tokenAt) >= m.dur("token_refresh_s") || now.Unix() >= exp-margin) {
		// _mint_or_stop: while the registry is warming (or gave no answer, MESH_UNREACHABLE_AFTER times) the mint
		// waits for its gate; any other failure is tried again on the next control tick (Python's 1 s), each one a
		// mint_failed event
		if m.mintGate.waiting() {
			// (Python's mint_failed_code "warming"/"unreachable": no call goes out)
		} else if !now.Before(mintNext) && !m.mintOrStop() {
			return // mesh mode ended over the answer
		} else if !now.Before(mintNext) {
			m.clockHoldMint(now)
		}
	}
	// control_tick: recheck_links every tick, not only when a new list arrives (a list that passed its exp, a kid
	// revoked, a peer token that ran out: the link closes now, with its notice)
	m.recheckLinks()
	m.prunePeers()
	if m.Convs.Sweep() { // §26.8: an ended conversation takes its reply-only peer row with it
		m.Host.OnMeshPolicyChanged()
	}
	if m.publishDue(now) {
		_ = m.publish()
	}
	m.reapIdleRelayLinks()
	pingS := m.dur("ping_s")
	misses := int(m.Cfg.Timing["pong_misses"])
	if misses <= 0 {
		misses = 3
	}
	for _, ml := range links {
		if !ml.Alive() {
			continue
		}
		if c := ml.Claims(); c != nil && c.Exp <= now.Unix() {
			ml.CloseWith("token_expired")
			m.Host.OnMeshLinkNotice(ml, "token_expired", true)
			continue
		}
		ml.rxMu.Lock()
		sinceRx := now.Sub(ml.rxAt)
		sincePing := now.Sub(ml.lastPing)
		unans := ml.unanswered
		ml.rxMu.Unlock()
		if sinceRx >= pingS && sincePing >= pingS {
			if unans >= misses {
				ml.CloseWith("keepalive_timeout")
				m.Host.OnMeshLinkNotice(ml, "keepalive_timeout", true)
				continue
			}
			ml.rxMu.Lock()
			ml.lastPing = now
			ml.unanswered++
			ml.rxMu.Unlock()
			ml.SendT(map[string]any{"t": "ping"})
		}
	}
	m.closeRelayListenIfUnclaimed()
	m.DialWanted()
	own := m.ownList()
	listFresh := own != nil && own.Exp > now.Unix()
	m.peerViewMu.Lock()
	needPeerView := m.peerViewAt.IsZero() || now.Sub(m.peerViewAt) >= PeerViewRefresh || listFresh != m.peerViewListFresh
	m.peerViewMu.Unlock()
	if needPeerView || m.GrantsOn() {
		m.writePeerView()
	}
}

// SortedPeerIDs returns sorted keys of a map[string]bool (helper for deterministic policy notices).
func SortedPeerIDs(s map[string]bool) []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// siteIfs is MeshMode.site_ifs: ipc.site_interfaces (tier (a) only; not carried by this build) plus the
// --mesh-lan-interface names of this launch.
func (m *Mode) siteIfs() []string {
	ifs := m.Cfg.LanInterfaces
	if len(ifs) > LanIfMax {
		ifs = ifs[:LanIfMax]
	}
	return ifs
}

// prefixes ports MeshMode.prefixes: the host's directly attached prefixes (OwnPrefixes, or the tests' stand-in);
// `site`: only those that may be a `site` candidate or take a site dial (never a VPN/overlay link or space).
func (m *Mode) prefixes(allowed []string, site bool) []OwnPrefix {
	var got []OwnPrefix
	if m.Cfg.OwnPrefixes != nil {
		got = m.Cfg.OwnPrefixes(allowed)
	} else {
		got = OwnPrefixes(allowed)
	}
	if site {
		return SitePrefixes(got, allowed)
	}
	return got
}

// lanCandidates ports MeshMode.lan_candidates (v0.2 §8.1a): a record's `site` candidates this proxy may dial cold
// over the LAN: `kind` tls, `reach` site, a string `net` and a string `sig`, from a record of our OWN mesh that has
// an integer `seq`; the first MaxSite of them, each only when it lies inside a prefix attached to one of our own
// counted interfaces (mesh_site_source, rule 5). The publisher's `net` is never trusted beyond being present.
func (m *Mode) lanCandidates(rec *PeerRecord, prefixes []OwnPrefix, havePrefixes bool) []siteCand {
	if rec.MeshID != m.MeshID || !rec.HasSeq {
		return nil
	}
	var cands []map[string]any
	for _, c := range rec.Candidates {
		if c["kind"] != "tls" || c["reach"] != "site" {
			continue
		}
		if _, ok := c["net"].(string); !ok {
			continue
		}
		if _, ok := c["sig"].(string); !ok {
			continue
		}
		cands = append(cands, c)
	}
	if len(cands) == 0 {
		return nil
	}
	if !havePrefixes {
		prefixes = m.prefixes(m.siteIfs(), true)
	}
	if len(cands) > MaxSite {
		cands = cands[:MaxSite]
	}
	var out []siteCand
	for _, c := range cands {
		addr, okA := c["addr"].(string)
		port, okP := candPort(c["port"])
		if !okA || !okP {
			continue
		}
		if src, ok := SiteSource(addr, port, prefixes, m.Cfg.AllowLoopback); ok {
			out = append(out, siteCand{cand: c, addr: addr, port: port, src: src})
		}
	}
	return out
}

// directCandidates is dial_record's `direct` step: `kind` tls with `reach` direct only (a site candidate without a
// `net`, and a punch one, are never dialled cold), IPv6 addresses first.
func directCandidates(rec *PeerRecord) []map[string]any {
	var v6, v4 []map[string]any
	for _, c := range rec.Candidates {
		if c["kind"] != "tls" || c["reach"] != "direct" {
			continue
		}
		if a, _ := c["addr"].(string); strings.Contains(a, ":") {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	return append(v6, v4...)
}

// serveAccepted is _serve_guarded: the TLS listener side on an admitted connection; its slot is freed when the
// handshake ends, and a connection evicted meanwhile is never used.
func (m *Mode) serveAccepted(raw net.Conn, key *PreAuthKey) {
	res := m.serveHandshake(raw, "tls", "", "")
	ok := key.Done()
	if res == nil {
		return
	}
	if !ok { // evicted while its hello was verified: shut, as Python's `fired` check right after authed()
		_ = res.Conn.Close()
		return
	}
	m.linkUp(newMeshLink(res, "tls", m.policyNameOf(res.Peer.Sub), false))
}

// preauthRefused is _preauth_refused: counted, and said as one `mesh_preauth_refused` event per reason at once for
// the first refusal, then at most every MESH_PREAUTH_FLUSH_S.
func (m *Mode) preauthRefused(reason string) {
	m.mu.Lock()
	m.preRefused[reason]++
	m.mu.Unlock()
	m.flushPreauthRefused(false)
}

func (m *Mode) flushPreauthRefused(tick bool) {
	now := time.Now()
	m.mu.Lock()
	if tick {
		m.preFlushOn = false
	}
	if len(m.preRefused) == 0 {
		m.mu.Unlock()
		return
	}
	if !m.preSaidAt.IsZero() && now.Sub(m.preSaidAt) < preAuthFlushS*time.Second {
		if !m.preFlushOn && !m.stopped {
			m.preFlushOn = true
			wait := m.preSaidAt.Add(preAuthFlushS * time.Second).Sub(now)
			time.AfterFunc(wait, func() { m.flushPreauthRefused(true) })
		}
		m.mu.Unlock()
		return
	}
	got := m.preRefused
	m.preRefused = map[string]int{}
	m.preSaidAt = now
	m.mu.Unlock()
	reasons := make([]string, 0, len(got))
	for r := range got {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		m.Host.Event("mesh_preauth_refused", "reason", r, "count", got[r])
	}
}

// serveHandshake runs the §8.2 listener side and the access-rules gate; nil when the connection was refused (and
// closed). The relay accept (kind "relay") uses it directly; the TCP listener through serveAccepted.
func (m *Mode) serveHandshake(raw net.Conn, kind, expectMesh, expectIns string) *HandshakeResult {
	if m.OwnOK() != "" {
		_ = raw.Close()
		return nil
	}
	hcfg, err := m.handshakeCfg()
	if err != nil {
		_ = raw.Close()
		return nil
	}
	res, err := ServeTLS(raw, hcfg, expectMesh, expectIns)
	if err != nil {
		_ = raw.Close()
		var ve *VerifyError
		if errors.As(err, &ve) {
			m.Host.Event("mesh_handshake_refused", "code", ve.Code)
		}
		return nil
	}
	if m.GrantsOn() && !m.LinkAllowed(res.Peer.Aud, res.Peer.Sub) {
		_ = WriteFrame(res.Conn, map[string]any{"t": "close", "code": "gate_refused"})
		_ = res.Conn.Close()
		m.Host.Event("mesh_handshake_refused", "code", "gate_refused", "peer", res.Peer.Sub)
		return nil
	}
	return res
}

// relayClaim ports relay_claim: the `relay` claim of our OWN mesh's verified list ({"v": 1, "port"?}) while that
// list is fresh and the mesh active; port 0 when the claim names none (or an invalid one). Nothing a peer sends,
// and nothing a registry answer says outside that signed list, is read for it.
func (m *Mode) relayClaim() (port int, ok bool) {
	own := m.ownList()
	if own == nil || own.Exp <= time.Now().Unix() || own.MeshStatus != "active" {
		return 0, false
	}
	c, _ := own.Claims["relay"].(map[string]any)
	if c == nil {
		return 0, false
	}
	if v, okV := exactInt(c["v"]); !okV || v != 1 {
		return 0, false
	}
	if p, okP := exactInt(c["port"]); okP && p >= 1 && p <= 65535 {
		return int(p), true
	}
	return 0, true
}

func (m *Mode) relayedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, l := range m.direct {
		if l.Alive() && l.Kind == "relay" {
			n++
		}
	}
	return n + len(m.relayAccepting)
}

// relayWanted ports relay_wanted: our own list offers the relay, the peer is of our own mesh with the relay
// marker, and we hold fewer than MESH_RELAY_LINKS_MAX relayed links.
func (m *Mode) relayWanted(rec *PeerRecord) bool {
	_, ok := m.relayClaim()
	return ok && rec.MeshID == m.MeshID && rec.HasRelay && m.relayedCount() < RelayLinksMax
}

func (m *Mode) sleepCtx(d time.Duration) bool {
	if m.testSleep != nil {
		return m.testSleep(d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-m.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// relayText ports _relay_text: `ready` on the listen connection (the relay marker goes into our record), and
// `incoming` links, each checked (a relay link id, an instance id, our own mesh) before its own goroutine.
func (m *Mode) relayText(ws *WSConn, fr map[string]any) {
	switch fr["t"] {
	case "ready":
		m.mu.Lock()
		was := m.relayUp
		m.relayUp = true
		first := m.firstPublish
		m.mu.Unlock()
		m.relaySettled.Store(true)
		m.Host.Event("relay_up")
		if !was && first { // before the first publish (relayFirst's wait) that publish carries the marker itself
			m.publishSoon()
		}
	case "incoming":
		lid, _ := fr["link"].(string)
		frm, _ := fr["from_instance"].(string)
		fm, _ := fr["from_mesh"].(string)
		if RelayLinkRe.MatchString(lid) && ObjRe.MatchString(frm) && fm == m.MeshID {
			go m.task("relay_link", func() { m.relayIncoming(ws, lid, frm) }, nil)
		}
	}
}

// relayIncoming ports _relay_incoming (§24.4 rule 4): consent only to a same-mesh peer whose record we hold, that
// the flows (or the policy) want a link with, that we have no link to (nor an accept in flight), while our own
// credentials are fine and we hold fewer than MESH_RELAY_LINKS_MAX relayed links; else decline. Accepting runs
// the §8.2 TLS SERVER side on our end of the spliced relay connection.
func (m *Mode) relayIncoming(ws *WSConn, lid, frm string) {
	if !m.relayConsent(frm) {
		m.Host.Event("relay_declined", "peer", frm)
		b, _ := json.Marshal(map[string]any{"t": "decline", "link": lid})
		_ = ws.WriteFrame(WSOpText, b)
		return
	}
	defer func() {
		m.mu.Lock()
		delete(m.relayAccepting, frm)
		m.mu.Unlock()
	}()
	acc, err := m.dialRelayWS("op=accept&link=" + lid)
	if err != nil {
		m.Host.Event("relay_accept_failed", "peer", frm, "code", err.Error())
		return
	}
	m.serveTLS(acc.SplicePipe(), "relay", "", "")
}

// rand64n is a full-jitter wait in [0, n) (random.uniform(0, delay)); 0 for n <= 0.
func rand64n(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return mrand.Int64N(n)
}

// siteCand is one LAN candidate lan_candidates hands out, with the own address it is dialled from.
type siteCand struct {
	cand map[string]any
	addr string
	port int
	src  netip.Addr
}

// RelayLinkRe is MESH_RELAY_LINK_RE: a relay link id in an `incoming` notice.
var RelayLinkRe = regexp.MustCompile(`^rl_[0-9a-f]{32}$`)

var (
	recAidRe  = regexp.MustCompile(`\AI[A-Za-z0-9_-]{43}\n?\z`)     // AID_RE (Python's `$`)
	recNameRe = regexp.MustCompile(`\A[a-z0-9][a-z0-9._-]{0,47}\z`) // NAME_RE
)

// recordOK ports _record_ok: a peer record we may act on has the §2.6 shape, is of our own mesh (this build holds
// no link tokens, so no partner mesh), is not us, has at most MESH_MAX_CANDIDATES candidates in a list, and a name
// that is absent or a valid one. Call with m.mu held.
func (m *Mode) recordOK(rm map[string]any) bool {
	mid, okM := rm["mesh_id"].(string)
	iid, okI := rm["instance_id"].(string)
	if !okM || !okI || !ObjRe.MatchString(iid) || !strings.HasPrefix(iid, "ins_") {
		return false
	}
	if iid == m.IID || mid != m.MeshID {
		return false
	}
	aid, okA := rm["aid"].(string)
	s256, okS := rm["pop_spki_s256"].(string)
	if !okA || !recAidRe.MatchString(aid) || !okS || utf8.RuneCountInString(s256) != 43 {
		return false
	}
	cl, okC := rm["candidates"].([]any)
	if !okC || len(cl) > MaxCandidates {
		return false
	}
	if nm, present := rm["name"]; present && nm != nil {
		ns, ok := nm.(string)
		if !ok || !recNameRe.MatchString(ns) {
			return false
		}
	}
	return true
}

// PeerViewRefresh is PEER_VIEW_REFRESH_S: peers.json is rewritten at least this often.
const PeerViewRefresh = 3600 * time.Second

// writePeerView ports MeshMode.write_peer_view: peers.json in this instance's 0700 key dir, the same-mesh sessions
// the registry's peer records list (instance id, mesh aid, name; whether a LAN path exists; whether the rules open
// the pair each way now; how our link runs), this session's publish status, the traffic policy, the own list's
// freshness and, under access rules, the rules state and the inactive local allows. No address, no token, no
// member. A hint for the CLI (`a4sx mesh peers`, `a4sx mesh allow NAME@MESH`, `a4sx cell who`), never a trust
// anchor. Rewritten when it changes and at least every PEER_VIEW_REFRESH_S. Fields this build has no source for
// (the key exchange of a link, the registry's warming state) are left out or null, as Python leaves them unknown.
func (m *Mode) writePeerView() {
	if m.Ident == nil || m.Ident.Dir == "" {
		return
	}
	m.peerViewMu.Lock()
	defer m.peerViewMu.Unlock()
	m.mu.Lock()
	var recs []*PeerRecord
	for _, r := range m.peers {
		if r.MeshID == m.MeshID {
			cp := *r
			recs = append(recs, &cp)
		}
	}
	paths := map[string]string{}
	for iid, l := range m.direct {
		if l.Alive() {
			paths[iid] = l.Path
		}
	}
	listening := m.listenLn != nil
	status := map[string]any{"published": m.publishErr == "" && m.published, "error": nil, "http": nil,
		"dropped": []string{}, "refused": map[string]any{}, "endpoints": nil}
	if m.publishErr != "" {
		status["error"], status["http"] = m.publishErr, m.publishErrHTTP
	}
	if m.publishErr != "" && m.publishErrReason != "" { // v0.3 §19.6: why mesh mode stopped (a fixed code)
		status["reason"] = m.publishErrReason
	}
	if m.stopped && m.stoppedCode != "" { // #2309 F3: running, but off the mesh (and why)
		status["mesh_stopped"] = m.stoppedCode
	}
	if listening {
		status["endpoints"] = m.publishedEndpoints
	}
	if down, first := m.partsNow(); len(down) > 0 && !m.stopped { // parts that failed unexpectedly and are started again
		status["restarting"], status["restarting_since"], status["restarting_why"] = down, first.since.Unix(), first.why
	}
	if m.authError != "" { // #3041 publish_status: this cell's own sign-in failure and clock difference
		status["auth_error"] = m.authError
	}
	if m.clockSkewS != nil {
		status["clock_skew_s"] = *m.clockSkewS
	}
	listAt := m.listAt
	registered := m.registered
	iid := m.IID
	m.mu.Unlock()

	var pre []OwnPrefix
	havePre := false
	for _, r := range recs {
		for _, c := range r.Candidates {
			if _, hasNet := c["net"]; c["reach"] == "site" && hasNet && !havePre {
				pre, havePre = m.prefixes(m.siteIfs(), true), true
			}
		}
	}
	own := m.ownList()
	mode, isStr := policyModeOf(own)
	mayIn, mayOut := map[string]bool{}, map[string]bool{}
	if isStr && mode == "preset" {
		if pol := m.TrafficPolicy(); pol == "open" || pol == "own" {
			for _, r := range recs {
				if r.InstanceID != iid && (pol == "open" || r.Own) {
					mayIn[r.InstanceID], mayOut[r.InstanceID] = true, true
				}
			}
		}
	} else if rules := m.RulesNow(); rules != nil {
		for h, b := range rules.Peers {
			if b&GrantIn != 0 {
				mayIn["ins_"+h] = true
			}
			if b&GrantOut != 0 {
				mayOut["ins_"+h] = true
			}
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].InstanceID < recs[j].InstanceID })
	rows := []map[string]any{}
	for _, r := range recs {
		row := map[string]any{"instance_id": r.InstanceID, "aid": r.Aid, "name": nil,
			"lan":    havePre && len(pre) > 0 && len(m.lanCandidates(r, pre, true)) > 0,
			"may_in": mayIn[r.InstanceID], "may_out": mayOut[r.InstanceID]}
		if r.Name != "" {
			row["name"] = r.Name
		}
		if p := paths[r.InstanceID]; p != "" {
			row["path"] = p
		}
		rows = append(rows, row)
		if len(rows) == 1000 {
			break
		}
	}
	listFresh := own != nil && own.Exp > time.Now().Unix()
	doc := map[string]any{"v": 1, "mesh_id": m.MeshID, "instance_id": iid, "peers": rows, "publish": status,
		"traffic": m.TrafficPolicy(), "list_fresh": listFresh, "list_at": !listAt.IsZero(),
		"mesh_status": nil, "registry": nil, "registry_at": nil, "registered": registered}
	if own != nil {
		doc["mesh_status"] = own.MeshStatus
	}
	if m.GrantsOn() {
		rs := "unavailable"
		if m.RulesNow() != nil {
			rs = "ok"
		}
		doc["policy_mode"], doc["rules"], doc["inactive_flows"] = "grants", rs, m.Host.PeerViewInactiveFlows()
	}
	shape, err := json.Marshal(doc)
	if err != nil {
		return
	}
	if string(shape) == m.peerView && time.Since(m.peerViewAt) < PeerViewRefresh {
		m.peerViewListFresh = listFresh
		return
	}
	if !listAt.IsZero() {
		doc["list_at"] = listAt.Unix()
	} else {
		doc["list_at"] = nil
	}
	doc["at"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	body, err := json.Marshal(doc)
	if err != nil {
		return
	}
	// #3041 write_peer_view: the write and the rename run under peerViewMu (_peer_view_lock), from a temp name of
	// this write's own (Python: pid and thread id; here CreateTemp's, unique per call), so two writers never share or
	// rename each other's file. The zero Mutex works on a Mode built without New (the nullcontext fallback).
	f, err := os.CreateTemp(m.Ident.Dir, "peers.json.*.tmp") // mode 0600, in the 0700 key dir
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := f.Write(body)
	cerr := f.Close()
	if werr != nil || cerr != nil || pf.ReplacePrivateState(tmp, filepath.Join(m.Ident.Dir, "peers.json")) != nil {
		_ = os.Remove(tmp)
		return
	}
	m.peerView, m.peerViewAt, m.peerViewListFresh = string(shape), time.Now(), listFresh
}

// siteDial sets up a LAN attempt (dial_tls with `site`): from our own source address on that subnet, the connect
// bounded by site_connect_s and the whole attempt by site_attempt_s, and the candidate's `sig` checked against the
// key the pin proved before our hello (§8.1 rule 2).
func (m *Mode) siteDial(d *net.Dialer, hcfg *HandshakeConfig, rec *PeerRecord, site *siteCand) {
	budget := min(m.dur("handshake_s"), m.dur("site_attempt_s"))
	d.Timeout = min(m.dur("site_connect_s"), budget)
	d.LocalAddr = &net.TCPAddr{IP: net.IP(site.src.AsSlice())}
	hcfg.Timeout = budget
	cand, recMesh, recIns, seq := site.cand, rec.MeshID, rec.InstanceID, rec.Seq
	hcfg.PinnedCheck = func(spki []byte) bool { return SiteSigOK(cand, recMesh, recIns, seq, spki) }
}
