// Package proxy is the Go ipc-proxy core (local only, Linux): one proxy fronts one local Claude
// Code harness and shows each allowed peer agent to it as a mirror. It matches cli/ipc_proxy.py's process
// interface, files, link wire, proxy.log events and texts (spec.md Part A; tests/ipc_proxy_contract.py).
// Mesh mode (spec.md Part B) is not in this build: `mesh-capabilities` reports "mesh": [], and a --mesh / --config
// mesh start says so on stderr in the launcher's contract form and runs local-only.
package proxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Version is the Go proxy's version (stamped by the build script with -X).
var Version = "0.1.0"

// Slot is one announced slot of a route.
type Slot struct {
	Launch string
	Seq    int64
	Epoch  any
}

// Route is what an announcement taught: aid -> {name, origin, slots, link, caps}.
type Route struct {
	Name   string
	Origin string
	Slots  map[string]Slot
	Link   *Link
	Caps   map[string]bool
	ann    map[string]any // a mesh one: the announcement it came from
	local  localWay       // a mesh one: the same cell's local address (localBeforeLocked)
}

func (r *Route) firstSlot() string {
	keys := make([]string, 0, len(r.Slots))
	for k := range r.Slots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

type window struct {
	until float64
	left  int
}

type winKey struct{ granter, replier string }

type pendingNotice struct {
	aid, key, direction, nid string
}

type wildKey struct{ key, aid string }

// dstate is the sender side of a tracked message (#2130 receipts).
type dstate struct {
	to, peer             string
	link                 *Link
	t                    float64
	state                string
	caps                 bool
	said                 map[string]bool
	wait                 float64
	ttl                  float64 // 0 = None
	launch               string
	aid                  string
	slot                 string
	resentOnce           bool
	answerPendingNoticed bool
}

// rcptEnt is the receiver side: the message's id, the link it came in on, the sender's name.
type rcptEnt struct {
	mid    string
	link   *Link
	name   string
	t      float64
	said   map[string]bool
	last   *[2]string // (status, detail) said last
	sentOn *Link
	cause  string // #2438: the hint's predicted held cause (predictHold), for Claude Code's own held without one
}

type sweptEnt struct {
	to, peer string
	t        float64
}

type senderPending struct {
	target, text, noticeID string
	t                      float64
	fallback               bool
	short                  string // its short form (shortNotice), or \"\"
}

// mdeliv is one delivery handed to a mirror and waiting for its answer (_deliver_via_mirror's slot): done is closed
// once, by the answer (mirrorDelivered) or by the mirror going down (mirrorGone); ans is the answer, nil without
// one. Every field is under Proxy.mu.
type mdeliv struct {
	done  chan struct{}
	fired bool
	ans   map[string]any
	m     *Mirror
}

type outboxEnt struct{ target, peer string }

// Proxy is one ipc-proxy.
type Proxy struct {
	conf       map[string]any
	mu         sync.Mutex
	logMu      sync.Mutex
	logFh      *os.File
	logSize    int64
	logBad     int     // failures in a row
	logTorn    bool    // half a line may be there
	logOpenAt  float64 // after two failures in a row: no new try before it
	rate       map[string]int
	inbound    *Bucket
	Agent      string
	Island     string // "" = None
	State      string
	localMode  bool
	Aid        string
	ID         string
	reg        *Registry
	cfg, rt    string
	sessions   string
	sockdir    string
	launch     string
	homes      map[string]string
	flows      *FlowSource
	senderChk  bool
	windowS    float64
	replyCap   int
	harnessPid int
	launcher   int // the launch that started us, where we have to watch it ourselves; else 0 (only watchHarness)

	pinned            *pinnedHarness
	winAlias          *winHarnessAlias // Windows .cmd wrapper child alias (cli/ipc_proxy.py _win_alias), guarded by mu
	pipeDeadMu        sync.Mutex
	pipeDeadUntil     map[pipeDeadKey]time.Time // 30s cooldown after a full missing-pipe retry round fails
	ambiguous         bool
	links             map[string]*Link
	meshPeerSeq       map[string]uint64 // N1: highest MeshLink.Seq seen per peer (guarded by mu)
	shutdownDrainMax  time.Duration     // N1: optional override for shutdown drain window (0 = ShutdownDrainS)
	dialing           map[string]bool
	routes            map[string]*Route
	byName            map[string]string
	seenAnn           *OMap[string, bool]
	outbox            *OMap[string, outboxEnt]
	mirrors           map[string]*Mirror
	ways              twoWays // under mu
	windows           map[winKey]*window
	flowsPolld        float64
	pending           []pendingNotice
	wildNotice        map[wildKey]bool
	flushMu           sync.Mutex
	flushAgain        atomic.Bool
	mineKeys          map[string]bool
	liveKeys          map[string]bool
	dedup             *Dedup
	seqMu             sync.Mutex
	seqNext           int64
	seqHi             int64
	recCache          map[string]recCached
	recUnread         map[string]recUnread // session records that can't be read, until one can
	recClock          func() float64       // tests only: the clock for recUnread (default mono)
	recMu             sync.Mutex
	linksDirty        atomic.Bool
	watchWake         chan struct{} // wakeWatch
	stopping          atomic.Bool   // shutdown runs: nothing is published again
	lastDrain         atomic.Bool   // drainBeforeStop runs: what is left then is told by failQueuedOnStop, once
	flowsBadNt        string
	flowsBadSeq       uint64
	flowsRetryState   string
	flowsRetryDelay   time.Duration
	flowsRetryAt      time.Time
	flowsRetryHadSock bool
	nowFunc           func() time.Time // tests only: injectable clock (default time.Now), guarded by p.mu
	flowsPassMu       sync.Mutex       // guards flowsRev, blocksSaid, blocksWritten; never held together with mu or across Deliver
	flowsRev          *[2]int
	blocksSaid        map[string]bool
	blocksWritten     *string               // nil: whatever an earlier run left is replaced or removed
	mirrorFail        map[string][2]float64 // name -> (fails, retry at)
	syncPassMu        sync.Mutex
	syncAgain         atomic.Bool
	syncWanted        chan struct{}
	syncRetry         *float64
	noteSock          string
	noteIno           uint64
	harnessOn         atomic.Bool
	away              atomic.Pointer[awayTime]
	presenceMu        sync.Mutex     // harnessOn and the announcements it causes, in one step
	sessionLast       *pinnedHarness // the session last seen here
	sessionUnseen     bool           // announced though it isn't found right now (said once in the log),
	unseenAt          float64        // since then (mono)
	sendAnswers       map[string]*sendAnswer
	sendRefMu         sync.Mutex
	sendRef           *sendRefusalStore
	ownWords          *OMap[string, string] // msg_id -> an own message's first words: never written or logged
	pullNoticedPeers  map[string]bool       // pull-only peers already noticed asynchronously in this proxy run
	syncPullNoticed   *OMap[string, bool]   // msg_id -> true when /v1/send notices=true already carried pull-only notice
	keptNotices       []*keptNotice         // notices that found no session, oldest first (sayFrom)
	unsent            *unsent               // with a mesh
	leaving           atomic.Bool           // the stop has begun (stayToSend); set under presenceMu
	sessionGone       bool                  // the session had ended then (only the stop)
	sup               *supervisor
	listenPath        string
	listenIno         uint64
	pidfileIno        uint64
	meshNotice        map[string]float64
	mesh              *mesh.Mode
	testLocalFault    func() string                  // tests only: stands in for mesh.LocalFault (localFault)
	testSpawnMirror   func(name, aid string) *Mirror // tests only: stands in for exec.Command("mirror")
	meshAids          map[string]bool
	meshLinks         map[*mesh.MeshLink]*Link
	presenceNotices   bool
	cells             map[string]*cellMem
	queues            map[string][]*queueItem
	queueBytes        int
	draining          map[string]bool
	inHand            map[string]*queueItem            // name -> the queued message that its drain has taken out and not finished
	drainPace         map[string]*Bucket               // a backlog's pace (drainPacing), for as long as it has one
	drainWaits        map[string]*drainSlot            // msg_id of a drained message whose answer the drain waits for
	sentStamp         int64                            // the last sentStampLocked
	testMono          func() float64                   // tests only: the queue's clock (queueMono)
	testOnRcptDone    func(mid, status, detail string) // tests only: called after onRcpt finishes notice delivery
	sentCopy          *OMap[string, *sentCopyEnt]
	sentCopyBytes     int
	grantsPlans       *OMap[string, *grantsPlan] // msg_id -> its conversation once planned: a retry reuses it
	deliveries        []deliveryRow
	deliveriesDirty   bool
	deliveriesAt      float64

	dstate     *OMap[string, *dstate]
	unconfGone *OMap[string, float64]
	nativeIn   *OMap[string, *rcptEnt]
	mdeliv     map[int64]*mdeliv
	mdelivRid  int64
	rcptKept   map[string]bool
	announced  float64
	inbHint    string
	nativeOut  *OMap[string, string]
	senderDir  string
	senderPend *OMap[string, senderPending]
	senderSeen []string
	swept      *OMap[string, sweptEnt]
	// racePeers is ipc_proxy.py race_peers (#2434): a message sent again after a reconnect race -> (to, peer), so
	// that its expiry keeps the "lost" notice's promise of a correction (queueExpired). Made on first use.
	racePeers   *OMap[string, [2]string]
	hostHold    *HostHold
	meshOff     bool
	meshOffWhy  string             // why mesh mode didn't start (Python's mesh_off_why: the error's text, else its code): /v1/status
	attachEP    *attachEndpoint    // claude-attach: the loopback endpoint (StartAttach), nil otherwise
	agyAttachEP *agyEndpoint       // agy-attach: the loopback endpoint (StartAgyAttach), nil otherwise
	mcpAttachEP *mcpAttachEndpoint // mcp-attach: the loopback endpoint + durable inbox (StartMCPAttach), nil otherwise
	// claude-attach pipe-first (#3303): one lookup of the bound session's inbox, reused for attachPipeCacheS seconds
	attachPipeMu  sync.Mutex
	attachPipeHit bool
	attachPipeAt  float64
	attachNoInbox *pinnedHarness // the last lookup found the bound session running, but no inbox to write to
	attachPipeVal map[string]any
	metrics       trafficMetrics

	// Rate limiters for optional op:"peer_notice" frames (guarded by mu).
	peerNoticeGlobalBucket *Bucket
	peerNoticePeerBuckets  map[string]*Bucket
}

// pinnedHarness is the harness once it was resolved uniquely by name: (pid, procStart).
type pinnedHarness struct {
	pid   int
	start string
}

// New is Proxy(conf): validates the config, reads the identity, runs the isolation guard, makes the dirs.
func New(conf map[string]any) *Proxy {
	p := &Proxy{conf: conf, links: map[string]*Link{}, dialing: map[string]bool{}, routes: map[string]*Route{},
		byName: map[string]string{}, seenAnn: NewOMap[string, bool](), outbox: NewOMap[string, outboxEnt](),
		mirrors: map[string]*Mirror{}, windows: map[winKey]*window{}, flowsPolld: -1e18,
		wildNotice: map[wildKey]bool{}, recCache: map[string]recCached{},
		mirrorFail: map[string][2]float64{}, syncWanted: make(chan struct{}, 1), watchWake: make(chan struct{}, 1), meshNotice: map[string]float64{},
		meshAids: map[string]bool{}, meshLinks: map[*mesh.MeshLink]*Link{}, cells: map[string]*cellMem{},
		queues: map[string][]*queueItem{}, draining: map[string]bool{}, inHand: map[string]*queueItem{},
		drainPace: map[string]*Bucket{}, drainWaits: map[string]*drainSlot{},
		sentCopy: NewOMap[string, *sentCopyEnt](), grantsPlans: NewOMap[string, *grantsPlan](),
		dstate: NewOMap[string, *dstate](), unconfGone: NewOMap[string, float64](),
		nativeIn: NewOMap[string, *rcptEnt](), mdeliv: map[int64]*mdeliv{}, rcptKept: map[string]bool{},
		nativeOut: NewOMap[string, string](), senderPend: NewOMap[string, senderPending](),
		swept: NewOMap[string, sweptEnt](), pullNoticedPeers: map[string]bool{},
		syncPullNoticed: NewOMap[string, bool](), seqHi: -1}
	p.linksDirty.Store(true)
	p.away.Store(&awayTime{off: true, since: mono()})
	p.rate = RateConf(conf["rate"])
	p.inbound = NewBucket(p.rate["total_burst"], p.rate["total_per_min"])
	agent, _ := conf["agent"].(string)
	if _, ok := conf["agent"].(string); !ok || !NameRe.MatchString(agent) {
		die(ExitConfig, fmt.Sprintf(BadAgentNameText, PyRepr(conf["agent"])))
	}
	p.Agent = agent
	if v, ok := conf["island"]; ok && v != nil {
		s, isStr := v.(string)
		if !isStr || !NameRe.MatchString(s) {
			die(ExitConfig, fmt.Sprintf(BadIslandText, PyRepr(v)))
		}
		p.Island = s
	}
	st, ok := conf["state_dir"].(string)
	if !ok || st == "" {
		die(ExitConfig, "no state dir")
	}
	p.State = st
	p.localMode = truthy(conf["registry"])
	if p.localMode && p.Island == "" {
		die(ExitConfig, LocalNeedsIslandText)
	}
	identPath, _ := conf["identity_file"].(string)
	if identPath == "" {
		if p.localMode {
			abs, _ := filepath.Abs(p.State)
			identPath = filepath.Join(filepath.Dir(abs), "identity.json")
		} else {
			identPath = filepath.Join(p.State, "identity.json")
		}
	}
	ident := ReadIdentity(identPath, p.Agent, p.Island)
	if ident != nil {
		p.Aid, _ = ident["aid"].(string)
	}
	if p.localMode {
		if p.Aid != "" {
			p.ID = ProxyIDOf(p.Aid)
		} else {
			p.ID = "p-"
		}
	} else {
		p.ID, _ = conf["proxy_id"].(string)
	}
	if p.ID == "" {
		die(ExitConfig, "no proxy_id")
	}
	var listen string
	if p.localMode {
		regPath, _ := conf["registry"].(string)
		base, _ := conf["registry_base"].(string)
		if base == "" {
			abs, _ := filepath.Abs(regPath)
			base = filepath.Dir(abs)
		}
		p.reg = NewRegistry(p, regPath, base)
		listen = p.reg.SockPath
	} else {
		listen, _ = conf["link_listen"].(string)
		if listen == "" {
			listen = DefaultLinkSock()
		}
	}
	cfgDir, _ := conf["config_dir"].(string)
	rtDir, _ := conf["runtime_dir"].(string)
	p.cfg, p.rt = GuardIsolation(cfgDir, rtDir, p.State, p.Aid, []string{listen})
	p.sessions = filepath.Join(p.cfg, "sessions")
	p.sockdir = filepath.Join(p.rt, "cc-socks")
	dirs := []string{p.State}
	if p.usesMirrors() {
		dirs = append(dirs, p.sessions, p.sockdir)
	}
	for _, d := range dirs {
		if err := pf.MkdirAllPrivate(d); err != nil { // Windows: private from the start, never tightened later
			die(ExitConfig, fmt.Sprintf(CannotCreateText, d, pf.StrError(err)))
		}
		if why := pf.SettleOwnDir(d); why != "" { // POSIX: TightenOwnedDir, never a refusal
			die(ExitConfig, why)
		}
	}
	if truthy(ident["pending"]) {
		adopted := pyjson.Obj{}
		for _, kv := range identOrdered(identPath) {
			if kv.K != "pending" {
				adopted = append(adopted, kv)
			}
		}
		if !truthy(ident["island"]) {
			var isl any
			if p.Island != "" {
				isl = p.Island
			}
			adopted = adopted.Set("island", isl)
		}
		if _, err := fsx.AtomicJSON(identPath, pyjson.Dumps(adopted)); err != nil {
			die(ExitConfig, fmt.Sprintf(CannotAdoptText, identPath, pf.StrError(err)))
		}
		p.Event("identity_adopted", "aid", p.Aid)
	}
	for _, l := range confList(conf["links"]) {
		lm, _ := l.(map[string]any)
		if truthy(lm["accept"]) && !(truthy(lm["peer_sock"]) || truthy(lm["stdio"])) {
			die(ExitConfig, fmt.Sprintf(AcceptedLinkNeedsText, PyRepr(lm["peer"])))
		}
	}
	p.launch = TokenHex(8)
	p.homes = map[string]string{}
	if hm, ok := conf["homes"].(map[string]any); ok {
		for k, v := range hm {
			if s, ok := v.(string); ok {
				p.homes[k] = s
			}
		}
	}
	flowsFile, _ := conf["flows_file"].(string)
	p.flows = NewFlowSource(p, flowsFile, confList(conf["flows"]))
	if o, _ := conf["flows_other"].(string); o != "" {
		p.flows.AlsoBlocks(o)
	}
	p.senderChk = os.Getenv(NoSenderChecksEnv) != "1"
	if _, ok := conf["sender_checks"]; ok {
		p.Event("config_ignored", "key", "sender_checks")
	}
	p.windowS = DefaultReplyWindowS
	if v, ok := pyjson.Number(conf["reply_window_s"]); ok {
		p.windowS = v
	}
	p.replyCap = DefaultReplyCap
	if v, ok := pyjson.Int(conf["reply_cap"]); ok {
		p.replyCap = int(v)
	}
	p.retiredTrustBypass(conf)
	if v, ok := pyjson.Int(conf["harness_pid"]); ok {
		p.harnessPid = int(v)
	}
	p.dedup = NewDedup(p.State)
	p.announced = mono()
	if h, ok := conf["inbound_hint"].(string); ok && inList(h, InboundHints) {
		p.inbHint = h
	}
	if d, ok := conf["sender_notices_dir"].(string); ok {
		p.senderDir = d
	}
	if fd, ok := pyjson.Int(conf["host_control_fd"]); ok { // AHP host (#2129): every peer message waits for it
		p.hostHold = NewHostHold(p, int(fd))
	}
	return p
}

func confList(v any) []any {
	l, _ := v.([]any)
	return l
}

// identOrdered is the identity file's members in file order (so adopting a pending identity keeps its layout).
func identOrdered(path string) pyjson.Obj {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	v, err := pyjson.LoadsOrdered(b)
	if err != nil {
		return nil
	}
	o, _ := v.(pyjson.Obj)
	return o
}

// Event writes one proxy.log line: {"t", "proxy", "ev", ...kv}.
func (p *Proxy) Event(kind string, kv ...any) {
	p.metrics.recordEvent(kind)
	o := pyjson.Obj{{"t", nowF()}, {"proxy", p.ID}, {"ev", kind}}
	for i := 0; i+1 < len(kv); i += 2 {
		o = append(o, pyjson.KV{K: kv[i].(string), V: kv[i+1]})
	}
	line := pyjson.Dumps(o) + "\n"
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if p.logFh == nil && p.logBad > 1 && mono() < p.logOpenAt {
		return
	}
	if !p.logWrite(line) && !p.logWrite(line) {
		p.logBad++
		p.logOpenAt = mono() + ProxyLogReopenS
		return
	}
	p.logBad = 0
	if p.logSize >= ProxyLogMax {
		p.rotateLog()
	}
}

// logWrite is _log_write: true when the line is in the file (logMu held). Otherwise the file is closed and forgotten, so
// the next try opens it again; from the second failure in a row, Event waits ProxyLogReopenS before that.
func (p *Proxy) logWrite(line string) bool {
	if p.logFh == nil && p.openLog() != nil {
		return false
	}
	if p.logTorn {
		line = "\n" + line
	}
	n, err := p.logFh.WriteString(line)
	p.logSize += int64(n)
	if err != nil {
		_ = p.logFh.Close()
		p.logFh, p.logTorn = nil, p.logTorn || n > 0
		return false
	}
	p.logTorn = false
	return true
}

var logOpenFile = pf.OpenNoFollow // a test stands a full disk in here

func (p *Proxy) openLog() error {
	path := filepath.Join(p.State, "proxy.log")
	f, err := logOpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	fi, _ := f.Stat()
	p.logFh = f
	if fi != nil {
		p.logSize = fi.Size()
	}
	return nil
}

func (p *Proxy) rotateLog() {
	path := filepath.Join(p.State, "proxy.log")
	same := false
	if fi, err := os.Stat(path); err == nil {
		if pf.InoAt(path, fi) == pf.InoOf(p.logFh) {
			same = true
		}
	}
	p.logFh.Close()
	p.logFh = nil
	if same {
		_ = pf.RotateFile(path, path+".1")
	}
	_ = p.openLog()
}

// NextSeq is next_seq: monotonic across restarts (a reserved block's top is written before it is used).
func (p *Proxy) NextSeq() int64 {
	p.seqMu.Lock()
	defer p.seqMu.Unlock()
	if p.seqNext > p.seqHi {
		path := filepath.Join(p.State, "seq")
		var last int64
		if b, err := os.ReadFile(path); err == nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
				last = n
			}
		}
		p.seqNext = max(p.seqNext, last+1, nowMs())
		p.seqHi = p.seqNext + SeqBlock - 1
		tmp := path + ".tmp"
		f, err := fsx.OpenPrivate(tmp, false)
		if err != nil {
			panic(err)
		}
		if _, err := f.WriteString(strconv.FormatInt(p.seqHi, 10)); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			panic(err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			panic(err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			panic(err)
		}
		if err := pf.ReplacePrivateState(tmp, path); err != nil {
			_ = os.Remove(tmp)
			panic(err)
		}
	}
	seq := p.seqNext
	p.seqNext++
	return seq
}

// ---- policy

// tenantDeny is the hook for tenant mesh settings (P3): nothing is denied yet.
func (p *Proxy) tenantDeny(string, string) bool { return false }

func (p *Proxy) who(name string) Who {
	if name == p.Agent {
		return Who{Aid: p.Aid, Name: name}
	}
	p.mu.Lock()
	aid := p.byName[name]
	p.mu.Unlock()
	return Who{Aid: aid, Name: name}
}

func (p *Proxy) me() Who { return Who{Aid: p.Aid, Name: p.Agent} }

// match is _match: an island wildcard (`*`) never matches a mesh peer.
func (p *Proxy) match(f *Flow, side string, who Who) bool {
	if v, ok := f.Raw[side+"_aid"]; ok && v == "*" && who.Aid != "" {
		p.mu.Lock()
		isMesh := p.meshAids[who.Aid]
		p.mu.Unlock()
		if isMesh {
			return false
		}
	}
	return f.side(side, who)
}

func (p *Proxy) fromSide(who Who) []*Flow { return p.flows.FromSide(who) }

// Flow is flow(src, dst): "direct", "reply" or "" (denied).
func (p *Proxy) Flow(src, dst string) string {
	s, d := p.who(src), p.who(dst)
	return p.flowWho(s, d)
}

func (p *Proxy) flowWho(s, d Who) string {
	if p.tenantDeny(s.Aid, d.Aid) || p.flows.Denied(s, d) {
		return ""
	}
	if res, handled := p.grantsFlowWho(s, d); handled {
		return res
	}
	for _, f := range p.fromSide(s) {
		if p.match(f, "to", d) {
			return "direct"
		}
	}
	if p.policyGrantsWho(s, d) {
		return "direct"
	}
	var back []*Flow
	for _, f := range p.fromSide(d) {
		if p.match(f, "to", s) {
			back = append(back, f)
		}
	}
	for _, f := range back {
		if f.Direction == "both" {
			return "direct"
		}
	}
	for _, f := range back {
		if f.Direction == "one-way" && f.Replies == "allowed" {
			return "reply"
		}
	}
	return ""
}

// WantLink: is there a live flow between this agent and peerAid, in either direction (`*` = any agent)?
func (p *Proxy) WantLink(peerAid string) bool {
	me, peer := p.me(), Who{Aid: peerAid, NoName: true}
	for _, f := range p.fromSide(me) {
		if p.match(f, "to", peer) {
			return true
		}
	}
	for _, f := range p.fromSide(peer) {
		if p.match(f, "to", me) {
			return true
		}
	}
	return false
}

// openWindow is open_window: a src -> dst message went through; if dst may reply to src, that window is (re)opened. Under
// access rules the conversations of §26.8 do this instead.
func (p *Proxy) openWindow(src, dst string) {
	if p.grantsMesh(p.who(src).Aid) != nil || p.grantsMesh(p.who(dst).Aid) != nil {
		return
	}
	if p.Flow(dst, src) == "reply" {
		p.mu.Lock()
		p.windows[winKey{src, dst}] = &window{until: mono() + p.windowS, left: p.replyCap}
		p.mu.Unlock()
	}
}

// useWindow takes one reply slot: false when there is none. The function gives exactly this one back (once).
func (p *Proxy) useWindow(replier, granter string) (func(), bool) {
	k := winKey{granter, replier}
	p.mu.Lock()
	w := p.windows[k]
	if w == nil || w.until < mono() || w.left <= 0 {
		p.mu.Unlock()
		return nil, false
	}
	w.left--
	closed := w.left <= 0
	p.mu.Unlock()
	if closed {
		p.RequestSync()
	}
	return func() {
		p.mu.Lock()
		used := w
		w = nil
		// never into a window renewed since, one past its time, or one whose rule went (CheckFlows ends it)
		if used == nil || used.until < mono() || p.windows[k] != used {
			p.mu.Unlock()
			return
		}
		used.left++
		opened := used.left == 1
		p.mu.Unlock()
		if opened {
			p.RequestSync() // its reply-only peer row again
		}
	}, true
}

// tidyWindows is tidy_windows, from the main loop: the windows past their time go (true: there were some). One without
// a slot left stays until then: its last slot may come back (useWindow), and CheckFlows has to find it here when its
// rule goes.
func (p *Proxy) tidyWindows() (stale bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := mono()
	for k, w := range p.windows {
		if w.until < now {
			delete(p.windows, k)
			stale = true
		}
	}
	return stale
}

func (p *Proxy) windowOpen(granter, replier string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	w := p.windows[winKey{granter, replier}]
	return w != nil && w.until >= mono() && w.left > 0
}

func (p *Proxy) maySend(src, dst string, consume bool) bool {
	return p.maySendWho(p.who(src), dst, consume)
}

// maySendWho judges the sender by the address in s, not by the one its name has now.
func (p *Proxy) maySendWho(s Who, dst string, consume bool) bool {
	src := s.Name
	switch p.flowWho(s, p.who(dst)) {
	case "direct":
		return true
	case "reply":
		if consume {
			_, ok := p.useWindow(src, dst)
			return ok
		}
		return p.windowOpen(dst, src)
	}
	return false
}

// takeSend is maySend with the reply slot taken; the function gives it back (nil when none was needed).
func (p *Proxy) takeSend(src, dst string) (func(), bool) { return p.takeSendWho(p.who(src), dst) }

func (p *Proxy) takeSendWho(s Who, dst string) (func(), bool) {
	if p.flowWho(s, p.who(dst)) == "reply" {
		return p.useWindow(s.Name, dst)
	}
	return nil, p.maySendWho(s, dst, false)
}

func (p *Proxy) peerAids(f *Flow) []string {
	var other string
	var ok bool
	if f.side("from", p.me()) {
		other, ok = f.aidSide("to")
	} else {
		other, ok = f.aidSide("from")
	}
	if ok && other != "" && other != p.Aid {
		return []string{other}
	}
	return nil
}

// CheckFlows polls the flows file; on any change of the live set it narrows at once and tells the harness, once,
// about each newly allowed peer.
func (p *Proxy) CheckFlows() {
	p.flows.Poll(false)
	if p.reg != nil && p.flows.path != "" {
		p.reg.SayRules(p.flows.ReadState())
	}
	p.flowsStateNotice()
	p.blocksNotes()
	// Rev, not Poll's own answer: a message polls too, and would take the change from under this pass
	p.flowsPassMu.Lock()
	rev := p.flows.Rev()
	changed := p.flowsRev == nil || *p.flowsRev != rev
	p.flowsRev = &rev
	p.flowsPassMu.Unlock()
	live := p.flows.Live()
	keys := map[string]bool{}
	for _, f := range live {
		keys[f.Key] = true
	}
	p.mu.Lock()
	same := p.liveKeys != nil && sameSet(keys, p.liveKeys)
	mineKeys := p.mineKeys
	p.mu.Unlock()
	if !changed && same {
		return
	}
	p.linksDirty.Store(true)
	me := p.me()
	mine := map[string]*Flow{}
	var mineOrder []string
	for _, f := range live {
		if f.side("from", me) || (f.Direction == "both" && f.side("to", me)) {
			if _, ok := mine[f.Key]; !ok {
				mineOrder = append(mineOrder, f.Key)
			}
			mine[f.Key] = f
		}
	}
	if mineKeys != nil {
		for _, k := range mineOrder {
			if mineKeys[k] {
				continue
			}
			f := mine[k]
			for _, aid := range p.peerAids(f) {
				p.mu.Lock()
				p.pending = append(p.pending, pendingNotice{aid, k, f.Direction, "widen-" + ULID()})
				if len(p.pending) > PendingNoticesMax {
					p.pending = p.pending[len(p.pending)-PendingNoticesMax:]
				}
				p.mu.Unlock()
			}
			p.Event("flow_widened", "direction", f.Direction)
		}
	}
	mk := map[string]bool{}
	for k := range mine {
		mk[k] = true
	}
	p.mu.Lock()
	p.mineKeys, p.liveKeys = mk, keys
	p.mu.Unlock()
	p.mu.Lock()
	ks := make([]winKey, 0, len(p.windows))
	for k := range p.windows {
		ks = append(ks, k)
	}
	p.mu.Unlock()
	for _, k := range ks {
		if p.Flow(k.replier, k.granter) != "reply" {
			p.mu.Lock()
			if w := p.windows[k]; w != nil {
				w.until = -1e18 // ended for good: no slot is given back to it
			}
			delete(p.windows, k)
			p.mu.Unlock()
		}
	}
	p.SyncMirrors()
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

const (
	flowsNoticeBackoffInit = 5 * time.Second
	flowsNoticeBackoffMax  = 60 * time.Second
)

func (p *Proxy) clockNowLocked() time.Time {
	if p.nowFunc != nil {
		return p.nowFunc()
	}
	return time.Now()
}

func (p *Proxy) resetFlowsRetryLocked() {
	p.flowsRetryState = ""
	p.flowsRetryDelay = 0
	p.flowsRetryAt = time.Time{}
	p.flowsRetryHadSock = false
}

// blocksNotes is _blocks_notes: blocks.json in the state dir, what this running proxy has to say about the person's blocks, for
// `a4sx cell diagnose` (a program of its own). Only there while there is something to say.
func (p *Proxy) blocksNotes() {
	p.flowsPassMu.Lock()
	defer p.flowsPassMu.Unlock()
	lines, neighbours := p.flows.Notes()
	for _, t := range neighbours {
		if !p.blocksSaid[t] {
			p.Event("blocks_file", "level", "warn", "text", t)
		}
	}
	p.blocksSaid = map[string]bool{}
	vals := []any{}
	for _, t := range lines {
		p.blocksSaid[t] = true
		vals = append(vals, t)
	}
	doc := ""
	if len(lines) > 0 {
		doc = pyjson.Dumps(pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "lines", V: vals}})
	}
	if p.blocksWritten != nil && *p.blocksWritten == doc {
		return
	}
	path := filepath.Join(p.State, BlocksNotesFile)
	if doc == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return
		}
	} else if !writePrivateAtomic(path, []byte(doc)) {
		return
	}
	p.blocksWritten = &doc
}

// flowsStateNotice: an invalid or too large flows file denies everything; the harness is told once.
func (p *Proxy) flowsStateNotice() {
	st := p.flows.shut().StateNow()
	p.mu.Lock()
	if st != "invalid" && st != "too_big" {
		if p.flowsBadNt != "" || p.flowsRetryState != "" || p.flowsRetryDelay != 0 {
			p.flowsBadNt = ""
			p.flowsBadSeq++
			p.resetFlowsRetryLocked()
		}
		p.mu.Unlock()
		return
	}
	if p.flowsBadNt == st || !p.harnessPresent() {
		p.mu.Unlock()
		return
	}
	sock := p.noteSock
	if sock == "" && p.usesMirrors() {
		// Record that noteSock is absent so its appearance clears any prior backoff immediately.
		p.flowsRetryHadSock = false
		p.mu.Unlock()
		return
	}
	// Reset retry backoff immediately when the broken state changed or noteSock appeared after being empty.
	if (p.flowsRetryState != "" && p.flowsRetryState != st) || (sock != "" && !p.flowsRetryHadSock && p.flowsRetryDelay != 0) {
		p.resetFlowsRetryLocked()
	}
	now := p.clockNowLocked()
	if !p.flowsRetryAt.IsZero() && now.Before(p.flowsRetryAt) {
		p.mu.Unlock()
		return
	}
	p.flowsBadNt = st
	p.flowsBadSeq++
	seq := p.flowsBadSeq
	p.mu.Unlock()
	why := FlowsInvalidText
	if st == "too_big" {
		why = fmt.Sprintf(FlowsTooBigText, MaxFlowsBytes>>20)
	}
	nid := "flows-" + ULID()
	text := fmt.Sprintf(FlowsNoticeText, why, Marker(nid))
	info := &deliverInfo{}
	if p.Deliver(ProxyNoticeLabel, sock, "prompting", text, nid, deliverOpts{notice: true, info: info}) {
		p.mu.Lock()
		if p.flowsBadSeq == seq {
			p.resetFlowsRetryLocked()
		}
		p.mu.Unlock()
		p.Event("flows_notice", "state", st, "nid", nid)
		return
	}
	// Not delivered: clear flowsBadNt and apply exponential backoff (5s -> 10s -> 20s -> 40s -> 60s cap)
	// so CheckFlows retries without spamming every tick, unless the write was uncertain (may already be
	// in the session) or a newer state change/attempt superseded this claim.
	if info.Uncertain {
		return
	}
	p.mu.Lock()
	if p.flowsBadSeq == seq && p.flowsBadNt == st {
		p.flowsBadNt = ""
		if sock == "" && p.noteSock != "" {
			// noteSock appeared while our attempt without noteSock was in flight: allow immediate retry.
			p.resetFlowsRetryLocked()
		} else {
			nextDelay := flowsNoticeBackoffInit
			if p.flowsRetryState == st && p.flowsRetryDelay > 0 {
				nextDelay = p.flowsRetryDelay * 2
				if nextDelay > flowsNoticeBackoffMax {
					nextDelay = flowsNoticeBackoffMax
				}
			}
			p.flowsRetryState = st
			p.flowsRetryDelay = nextDelay
			p.flowsRetryAt = p.clockNowLocked().Add(nextDelay)
			p.flowsRetryHadSock = sock != ""
		}
	}
	p.mu.Unlock()
}

func (p *Proxy) harnessPresent() bool { return p.harnessOn.Load() }

// retiredTrustBypass is #2872 piece 2 (H9): the name-keyed trust_remote_bypass is retired (a name the owner chose
// plus a claim the receiver can't verify): never honoured, said once (this start) when a config still has it.
func (p *Proxy) retiredTrustBypass(conf map[string]any) {
	if _, has := conf["trust_remote_bypass"]; has {
		p.Event("config_ignored", "key", "trust_remote_bypass")
	}
}
