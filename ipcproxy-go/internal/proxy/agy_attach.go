package proxy

// agy-attach (spec §41.J.1-§41.J.3): Antigravity host adapter. Embeds attachEndpoint to reuse
// §41.I identity, peer list, mesh state, send validation, and session resolution without modifying
// attach.go, adding per-cell private message storage (internal/agyattach), handle-pinned Authenticode
// + version gate verification, fixed pointer-only delivery over `language_server agentapi send-message`,
// pull-only fallback, and explicit caller-only POST /v1/bind.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// AgyAttachHarness is the --harness-kind value for Antigravity (§41.J).
const (
	AgyAttachHarness   = "agy-attach"
	maxAgyNotices      = 16
	maxWakeTriesPerMsg = 2
)

type agyLocalNotice struct {
	MsgID      string
	From       string
	Text       string
	ReceivedAt string
}

type agyEndpoint struct {
	*attachEndpoint
	store                *agyattach.Store
	verifier             *agyattach.Verifier
	runner               agyattach.CommandRunner
	binPath              string
	verifyFn             func(path string) (*agyattach.TrustResult, error)
	hostAliveFn          func(pid int, wantStart string) bool // nil uses attachLive
	envHostCheckInterval time.Duration                        // 0 uses defaultAgyEnvWatchInterval
	shutdownFn           func()                               // optional test seam; nil calls ep.p.Shutdown
	lnAddr               net.Addr
	pushEnvMissing       bool
	envHostPID           int    // Antigravity host whose env the proxy copied (0: unknown)
	envHostStart         string // its proc_start

	envWatchOnce sync.Once
	envWatchStop chan struct{}

	cellsPath    string
	wakeBrake    *WakeBrake
	brakeBaseCfg WakeBrakeConfig

	agyMu        sync.Mutex
	stopCtx      context.Context
	stopCancel   context.CancelFunc
	probeCached  bool
	probeID      agyattach.FileIdentity
	pushReady    bool
	notices      []agyLocalNotice
	brakeTimers  map[string]*time.Timer
	brakeStopped bool
	drainWG      sync.WaitGroup
	wakeTries    map[string]int  // per-msg_id wake attempts for the life of the process (cap maxWakeTriesPerMsg)
	inFlightMsgs map[string]bool // prevents concurrent duplicate wakes for the same msg_id (even when WakeBrake is off)
}

const (
	defaultAgyEnvWatchInterval = 5 * time.Second
	agyStopDrainGrace          = 3 * time.Second
)

// agyPushGOOS is overridden in tests; Antigravity push auto-wake is gated to Windows and Linux
// until macOS is verified on real hardware.
var agyPushGOOS = runtime.GOOS

func agyPushEnabledForOS(goos string) bool {
	return goos == "windows" || goos == "linux"
}

var errCellAlreadyBound = errors.New("cell_already_bound")

func resolveAgyHostBinary(hostPID int, hostStart string) string {
	if hostPID > 0 && hostStart != "" && (!attachWin || hostStart != "0") {
		if s1, err := pf.ProcStart(hostPID); err == nil && s1 == hostStart {
			if exe, err := pf.ExePath(hostPID); err == nil && agyattach.IsLanguageServerBasename(exe) {
				if s2, err := pf.ProcStart(hostPID); err == nil && s2 == hostStart {
					return exe
				}
			}
		}
	}
	return agyattach.DefaultBinaryPath()
}

func newAgyEndpoint(p *Proxy, dir, iid string, sendEnv []string) *agyEndpoint {
	hostPID, hostStart := parseAgyEnvHost(sendEnv)
	cellsPath := resolveCellsJSONPath(p, dir)
	baseBrake := WakeBrakeConfigFromEnvMap(envMap(os.Environ()), WakeBrakeStatePath(dir, iid), func(ev string, kv ...any) {
		if p != nil {
			p.Event(ev, kv...)
		}
	})
	effBrake := readCellsJSONBrakeOverride(cellsPath, iid, baseBrake)
	brake, err := NewWakeBrake(effBrake)
	if err != nil {
		if p != nil {
			p.Event("wake_brake_state_reset", "reason", pf.PyErrName(err))
		}
		effBrake.StatePath = ""
		brake, _ = NewWakeBrake(effBrake)
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &agyEndpoint{
		attachEndpoint: newAttachEndpoint(p, dir, iid),
		store:          agyattach.NewStore(dir, iid),
		verifier:       &agyattach.Verifier{},
		runner:         agyattach.ExecRunner{SendEnv: withoutAgyEnvHost(sendEnv)},
		binPath:        resolveAgyHostBinary(hostPID, hostStart),
		pushEnvMissing: !agyattach.HasPushEnv(sendEnv),
		envHostPID:     hostPID,
		envHostStart:   hostStart,
		cellsPath:      cellsPath,
		wakeBrake:      brake,
		brakeBaseCfg:   baseBrake,
		stopCtx:        stopCtx,
		stopCancel:     stopCancel,
		brakeTimers:    map[string]*time.Timer{},
		wakeTries:      map[string]int{},
		inFlightMsgs:   map[string]bool{},
	}
}

// parseAgyEnvHost reads agyattach.EnvHostEnv ("<pid>:<proc_start>") from environ.
func parseAgyEnvHost(environ []string) (int, string) {
	for _, kv := range environ {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.EqualFold(name, agyattach.EnvHostEnv) {
			continue
		}
		ps, start, ok := strings.Cut(val, ":")
		pid, err := strconv.Atoi(ps)
		if !ok || err != nil || pid <= 0 || start == "" || (attachWin && start == "0") {
			return 0, ""
		}
		return pid, start
	}
	return 0, ""
}

// withoutAgyEnvHost drops agyattach.EnvHostEnv from environ (it is never passed on to agentapi).
func withoutAgyEnvHost(environ []string) []string {
	out := environ[:0:0]
	for _, kv := range environ {
		if name, _, _ := strings.Cut(kv, "="); strings.EqualFold(name, agyattach.EnvHostEnv) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func (ep *agyEndpoint) start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	ep.lnAddr = ln.Addr()
	ep.port = ln.Addr().(*net.TCPAddr).Port
	ep.srv = &http.Server{Handler: ep, ReadHeaderTimeout: AttachReqTimeout, MaxHeaderBytes: AttachHeaderMax}
	ep.markStarted()
	go func() { _ = ep.srv.Serve(ln) }()
	ep.armPersistedBrakeTimers()
	if err := ep.writeState(); err != nil {
		return err
	}
	ep.startEnvWatch()
	if ep.store != nil {
		if pending, err := ep.store.UnannouncedUnread(); err == nil && len(pending) > 0 {
			ep.spawnDrain("")
		}
	}
	return nil
}

func (ep *agyEndpoint) spawnDrain(skipJustFailed string) {
	if ep == nil {
		return
	}
	ep.agyMu.Lock()
	if ep.brakeStopped {
		ep.agyMu.Unlock()
		return
	}
	ep.drainWG.Add(1)
	ep.agyMu.Unlock()
	go func() {
		defer ep.drainWG.Done()
		ep.drainNextUnannounced(skipJustFailed)
	}()
}

func (ep *agyEndpoint) lifecycleCtx() context.Context {
	if ep == nil {
		return context.Background()
	}
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	if ep.stopCtx == nil {
		ep.stopCtx, ep.stopCancel = context.WithCancel(context.Background())
		if ep.brakeStopped {
			ep.stopCancel()
		}
	}
	return ep.stopCtx
}

func (ep *agyEndpoint) stop() {
	if ep == nil {
		return
	}
	ep.agyMu.Lock()
	ep.brakeStopped = true
	if ep.stopCancel != nil {
		ep.stopCancel()
	}
	for k, t := range ep.brakeTimers {
		t.Stop()
		delete(ep.brakeTimers, k)
	}
	ep.agyMu.Unlock()
	done := make(chan struct{})
	go func() {
		ep.drainWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(agyStopDrainGrace)
	select {
	case <-done:
		timer.Stop()
	case <-timer.C:
	}
	ep.envWatchOnce.Do(func() {
		if ep.envWatchStop != nil {
			close(ep.envWatchStop)
		}
	})
	ep.attachEndpoint.stop()
}

func (ep *agyEndpoint) refreshWakeBrakeConfig() {
	if ep == nil || ep.wakeBrake == nil {
		return
	}
	ep.agyMu.Lock()
	base := ep.brakeBaseCfg
	cellsPath := ep.cellsPath
	iid := ep.iid
	ep.agyMu.Unlock()
	eff := readCellsJSONBrakeOverride(cellsPath, iid, base)
	ep.wakeBrake.Configure(eff.Enabled, eff.Limit, eff.Window)
}

func (ep *agyEndpoint) armPersistedBrakeTimers() {
	if ep == nil || ep.wakeBrake == nil {
		return
	}
	for peerKey, wait := range ep.wakeBrake.PendingTimers() {
		ep.scheduleBrakeTimer(peerKey, wait)
	}
}

func (ep *agyEndpoint) scheduleBrakeTimer(peerKey string, wait time.Duration) {
	if ep == nil || peerKey == "" {
		return
	}
	if wait < 0 {
		wait = 0
	}
	ep.agyMu.Lock()
	if ep.brakeStopped {
		ep.agyMu.Unlock()
		return
	}
	if ep.brakeTimers == nil {
		ep.brakeTimers = map[string]*time.Timer{}
	}
	if prev, ok := ep.brakeTimers[peerKey]; ok {
		prev.Stop()
	}
	ep.brakeTimers[peerKey] = time.AfterFunc(wait, func() {
		ep.flushBrakePending(peerKey)
	})
	ep.agyMu.Unlock()
}

func (ep *agyEndpoint) isBrakeStopped() bool {
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	return ep.brakeStopped
}

func (ep *agyEndpoint) tryClaimWake(msgID string) bool {
	if ep == nil || msgID == "" {
		return true
	}
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	if ep.inFlightMsgs == nil {
		ep.inFlightMsgs = map[string]bool{}
	}
	if ep.inFlightMsgs[msgID] || ep.wakeTries[msgID] >= maxWakeTriesPerMsg {
		return false
	}
	ep.inFlightMsgs[msgID] = true
	return true
}

func (ep *agyEndpoint) releaseWake(msgID string) {
	if ep == nil || msgID == "" {
		return
	}
	ep.agyMu.Lock()
	delete(ep.inFlightMsgs, msgID)
	ep.agyMu.Unlock()
}

func (ep *agyEndpoint) recordWakeTry(msgID string) int {
	if ep == nil || msgID == "" {
		return 0
	}
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	if ep.wakeTries == nil {
		ep.wakeTries = map[string]int{}
	}
	ep.wakeTries[msgID]++
	return ep.wakeTries[msgID]
}

func (ep *agyEndpoint) wakeTriesExhausted(msgID string) bool {
	if ep == nil || msgID == "" {
		return false
	}
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	return ep.wakeTries[msgID] >= maxWakeTriesPerMsg
}

func (ep *agyEndpoint) resetWakeTries(msgID string) {
	if ep == nil || msgID == "" {
		return
	}
	ep.agyMu.Lock()
	delete(ep.wakeTries, msgID)
	ep.agyMu.Unlock()
}

func (ep *agyEndpoint) oldestUnannouncedForPeer(peer string, respectCap bool) (agyattach.StoredMessage, bool) {
	if ep == nil || ep.store == nil {
		return agyattach.StoredMessage{}, false
	}
	wantKey, _ := normalizeBrakePeer(peer)
	pending, err := ep.store.UnannouncedUnread()
	if err != nil {
		return agyattach.StoredMessage{}, false
	}
	for _, m := range pending {
		if respectCap && ep.wakeTriesExhausted(m.MsgID) {
			continue
		}
		k, _ := normalizeBrakePeer(m.From)
		if k == wantKey {
			return m, true
		}
	}
	return agyattach.StoredMessage{}, false
}

func (ep *agyEndpoint) latestRefForPeer(peer string) (string, bool) {
	if ep == nil || ep.store == nil {
		return "", false
	}
	wantKey, _ := normalizeBrakePeer(peer)
	for _, s := range ep.store.StatusSummaries(agyattach.DefaultStatusLimit) {
		k, _ := normalizeBrakePeer(s.From)
		if k == wantKey && s.Ref != "" {
			return s.Ref, true
		}
	}
	return "", false
}

func (ep *agyEndpoint) pushPointer(sid, msgID, ref, fromLabel, mode string) (pushed bool, started bool) {
	ctx := ep.lifecycleCtx()
	tr, pushOK, verr := ep.verifyAndProbe(ctx)
	if !pushOK || tr == nil {
		if ep.p != nil {
			ep.p.Event("agy_push_off", "reason", agyTrustReason(verr), "msg_id", msgID)
		}
		return false, false
	}
	started, derr := agyattach.DeliverPointer(ctx, ep.runner, tr.Path, sid, ref)
	_ = tr.Close()
	if derr == nil {
		if ep.p != nil {
			ep.p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "push")
		}
		return true, true
	}
	if !ep.checkEnvHostAlive() {
		if ep.p != nil {
			ep.p.Event("agy_push_off", "reason", "env_host_gone", "msg_id", msgID)
		}
		return false, started
	}
	if started {
		if ep.p != nil {
			ep.p.Event("drop", "reason", "agy_push_uncertain", "msg_id", msgID)
		}
		return false, true
	}
	if ep.p != nil {
		ep.p.Event("drop", "reason", "agy_push_start_failed", "msg_id", msgID)
	}
	return false, false
}

func (ep *agyEndpoint) flushBrakePending(peerKey string) {
	ep.agyMu.Lock()
	if ep.brakeStopped {
		ep.agyMu.Unlock()
		return
	}
	delete(ep.brakeTimers, peerKey)
	ep.agyMu.Unlock()
	if ep.wakeBrake == nil {
		return
	}
	sid, _, _, _, hasTarget := ep.pushTarget()
	if !hasTarget {
		return
	}
	wp, ok := ep.wakeBrake.ClaimDuePending(peerKey)
	if !ok {
		return
	}
	peerName, msgID, ref := wp.Peer, wp.MsgID, wp.Ref
	var chosenBulk bool
	if m, found := ep.oldestUnannouncedForPeer(peerKey, true); found {
		peerName, msgID, ref = m.From, m.MsgID, m.Ref
		chosenBulk = m.Announced == nil
	} else {
		// Nothing eligible (unread, unannounced, under try cap) remains for this peer.
		return
	}
	ep.refreshWakeBrakeConfig()
	dec := ep.wakeBrake.DecideWake(peerName, msgID, ref)
	if !dec.Allow {
		if dec.Slowed && dec.WaitDuration > 0 {
			ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
		}
		return
	}
	if ann, _, _ := ep.store.IsAnnounced(msgID); ann || !ep.tryClaimWake(msgID) {
		ep.finishWakeAndDrain(false, true, "")
		return
	}
	defer ep.releaseWake(msgID)
	var bulkIDs []string
	if chosenBulk {
		if all, err := ep.store.UnannouncedUnread(); err == nil {
			for _, u := range all {
				if u.Announced == nil {
					bulkIDs = append(bulkIDs, u.MsgID)
				}
			}
		}
	}
	ep.recordWakeTry(msgID)
	pushed, started := ep.pushPointer(sid, msgID, ref, peerName, "scheduled")
	if pushed {
		var markErr error
		if chosenBulk {
			markErr = ep.store.MarkBulkAnnounced(bulkIDs)
		} else {
			markErr = ep.store.MarkAnnounced(msgID)
		}
		if markErr != nil {
			if ep.p != nil {
				ep.p.Event("agy_mark_announced_failed", "msg_id", msgID, "reason", pf.PyErrName(markErr))
			}
			ep.finishWakeAndDrain(true, false, "")
			return
		}
		ep.finishWakeAndDrain(true, true, "")
		return
	}
	canContinue := ep.checkEnvHostAlive() && ep.isPushReady()
	ep.finishWakeAndDrain(started, canContinue, msgID)
}

func (ep *agyEndpoint) finishWakeAndDrain(wokeOK bool, continueDrain bool, skipJustFailed string) {
	if ep == nil {
		return
	}
	if ep.wakeBrake != nil {
		_, _ = ep.wakeBrake.FinishWake(wokeOK)
	}
	if !continueDrain || ep.isBrakeStopped() {
		return
	}
	ep.spawnDrain(skipJustFailed)
}

// drainNextUnannounced checks the durable store for the oldest unread message that has not
// yet been announced (and has not reached maxWakeTriesPerMsg attempts in this process) and
// wakes the cell for it through WakeBrake, looping until no eligible message remains.
//   - Messages with Announced == nil (legacy pre-1.0.8 or stored while wake was off) are
//     coalesced into ONE single bulk wake naming the oldest of them; on success, all of them
//     are marked announced together.
//   - Slowed peers arm their brake timer without starving non-slowed peers.
//   - Each msg_id is attempted at most maxWakeTriesPerMsg (2) times for the life of the
//     process (reset only on restart, explicit deliver-now, or same msg_id redelivery).
//   - Disk write errors in MarkAnnounced/MarkBulkAnnounced record in announcedMem and stop
//     the drain immediately so no message is announced twice.
func (ep *agyEndpoint) drainNextUnannounced(skipJustFailed string) {
	if ep == nil || ep.store == nil || ep.isBrakeStopped() {
		return
	}
	skipRound := map[string]bool{}
	if skipJustFailed != "" {
		skipRound[skipJustFailed] = true
	}
	for !ep.isBrakeStopped() {
		pending, err := ep.store.UnannouncedUnread()
		if err != nil || len(pending) == 0 {
			return
		}
		sid, _, _, _, hasTarget := ep.pushTarget()
		if !hasTarget {
			return
		}
		var chosen *agyattach.StoredMessage
		seenSlowed := map[string]bool{}
		for i := range pending {
			m := &pending[i]
			if skipRound[m.MsgID] || ep.wakeTriesExhausted(m.MsgID) {
				continue
			}
			peerKey, _ := normalizeBrakePeer(m.From)
			if seenSlowed[peerKey] {
				continue
			}
			if ep.wakeBrake != nil {
				ep.refreshWakeBrakeConfig()
				dec := ep.wakeBrake.DecideWake(m.From, m.MsgID, m.Ref)
				if !dec.Allow {
					if dec.Slowed {
						seenSlowed[peerKey] = true
						if dec.WaitDuration > 0 {
							ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
						}
						continue
					}
					// Another wake is in flight; its completion will re-run drainNextUnannounced.
					return
				}
			}
			if ann, _, _ := ep.store.IsAnnounced(m.MsgID); ann || !ep.tryClaimWake(m.MsgID) {
				if ep.wakeBrake != nil {
					_, _ = ep.wakeBrake.FinishWake(false)
				}
				continue
			}
			chosen = m
			break
		}
		if chosen == nil {
			return
		}
		var bulkIDs []string
		isBulk := chosen.Announced == nil
		if isBulk {
			for _, u := range pending {
				if u.Announced == nil {
					bulkIDs = append(bulkIDs, u.MsgID)
				}
			}
		}
		ep.recordWakeTry(chosen.MsgID)
		pushed, started := ep.pushPointer(sid, chosen.MsgID, chosen.Ref, chosen.From, "coalesced")
		if pushed {
			var markErr error
			if isBulk {
				markErr = ep.store.MarkBulkAnnounced(bulkIDs)
			} else {
				markErr = ep.store.MarkAnnounced(chosen.MsgID)
			}
			ep.releaseWake(chosen.MsgID)
			if ep.wakeBrake != nil {
				_, _ = ep.wakeBrake.FinishWake(true)
			}
			if markErr != nil {
				if ep.p != nil {
					ep.p.Event("agy_mark_announced_failed", "msg_id", chosen.MsgID, "reason", pf.PyErrName(markErr))
				}
				return
			}
			clear(skipRound)
			continue
		}
		ep.releaseWake(chosen.MsgID)
		skipRound[chosen.MsgID] = true
		if ep.wakeBrake != nil {
			_, _ = ep.wakeBrake.FinishWake(started)
		}
		if !ep.checkEnvHostAlive() || !ep.isPushReady() {
			return
		}
	}
}

func (ep *agyEndpoint) startEnvWatch() {
	if ep.envHostPID <= 0 || ep.envHostStart == "" || ep.isPushEnvMissing() {
		return
	}
	interval := ep.envHostCheckInterval
	if interval <= 0 {
		interval = defaultAgyEnvWatchInterval
	}
	ch := make(chan struct{})
	ep.envWatchStop = ch
	go func() {
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-ch:
				return
			case <-tk.C:
				if !ep.checkEnvHostAlive() {
					return
				}
			}
		}
	}()
}

func (ep *agyEndpoint) writeState() error {
	start, _ := pf.ProcStart(os.Getpid())
	ep.agyMu.Lock()
	pushReady := ep.pushReady
	pushEnvMissing := ep.pushEnvMissing
	ep.agyMu.Unlock()
	st := pyjson.Obj{
		{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: start}, {K: "port", V: ep.port},
		{K: "token", V: ep.token}, {K: "cell", V: ep.p.Agent}, {K: "mesh_id", V: ep.meshID()},
		{K: "instance_id", V: ep.iid}, {K: "started_at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		{K: "day0_ws", V: false}, {K: "agy_attach", V: true}, {K: "push_ready", V: pushReady},
		{K: "push_env_missing", V: pushEnvMissing},
	}
	if ep.envHostPID > 0 && ep.envHostStart != "" {
		st = append(st, pyjson.KV{K: "env_host_pid", V: ep.envHostPID}, pyjson.KV{K: "env_host_proc_start", V: ep.envHostStart})
	}
	st = append(st, ep.identity()...)
	if err := pf.MkdirAllPrivate(filepath.Dir(ep.statePath)); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", ep.statePath, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, ep.statePath, pyjson.Compact(st))
}

func (ep *agyEndpoint) verifyBinary() (*agyattach.TrustResult, error) {
	if ep.verifyFn != nil {
		return ep.verifyFn(ep.binPath)
	}
	return ep.verifier.Verify(ep.binPath)
}

func (ep *agyEndpoint) setPushReady(ready bool) {
	ep.agyMu.Lock()
	if ready && ep.pushEnvMissing {
		ep.agyMu.Unlock()
		return
	}
	changed := ep.pushReady != ready
	ep.pushReady = ready
	ep.agyMu.Unlock()
	if changed && ep.p != nil {
		for _, l := range ep.p.linkList() {
			l.annDue.Store(true)
		}
	}
}
func (ep *agyEndpoint) isPushReady() bool {
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	return ep.pushReady
}

func (ep *agyEndpoint) isPushEnvMissing() bool {
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	return ep.pushEnvMissing
}

func (ep *agyEndpoint) envHostAlive(pid int, start string) bool {
	if ep.hostAliveFn != nil {
		return ep.hostAliveFn(pid, start)
	}
	return attachLive(pid, start)
}

// checkEnvHostAlive verifies that the Antigravity host process whose address/token this proxy
// copied is still running with the same proc_start. Unknown hosts (envHostPID <= 0) are left
// unchanged. Once the host is gone, the proxy flips to pull-only (push_ready=false,
// push_env_missing=true), updates its state file, marks live links to re-announce pull_only,
// and stops sending the stale token to the old port.
func (ep *agyEndpoint) checkEnvHostAlive() bool {
	if ep.envHostPID <= 0 || ep.envHostStart == "" {
		return true
	}
	if ep.isPushEnvMissing() {
		return false
	}
	if ep.envHostAlive(ep.envHostPID, ep.envHostStart) {
		return true
	}
	ep.agyMu.Lock()
	flipped := !ep.pushEnvMissing
	changed := ep.pushReady
	ep.pushEnvMissing = true
	ep.pushReady = false
	ep.agyMu.Unlock()
	if flipped {
		if changed && ep.p != nil {
			for _, l := range ep.p.linkList() {
				l.annDue.Store(true)
			}
		}
		if ep.port > 0 {
			_ = ep.writeState()
		}
		if ep.p != nil {
			ep.p.Event("agy_push_off", "reason", "env_host_gone")
		}
	}
	return false
}

// verifyAndProbe verifies the binary (returning the held TrustResult on success) and runs
// ProbeVersionGate, caching only successful probes per verified FileIdentity so transient
// probe failures/timeouts recover on the next delivery. Caller MUST call tr.Close() when tr != nil.
func (ep *agyEndpoint) verifyAndProbe(ctx context.Context) (*agyattach.TrustResult, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if !agyPushEnabledForOS(agyPushGOOS) {
		ep.setPushReady(false)
		return nil, false, agyattach.ErrPlatformUnsupported
	}
	if !ep.checkEnvHostAlive() || ep.isPushEnvMissing() {
		ep.setPushReady(false)
		return nil, false, agyattach.ErrPushEnvMissing
	}
	tr, err := ep.verifyBinary()
	if err != nil {
		ep.setPushReady(false)
		return nil, false, err
	}
	if tr.RevocationOffline {
		ep.p.Event("agy_trust_notice", "reason", "revocation_offline", "path", tr.Path)
	}
	ep.agyMu.Lock()
	cached := ep.probeCached && ep.probeID == tr.Identity
	ep.agyMu.Unlock()

	if !cached {
		perr := agyattach.ProbeVersionGateWithRunner(ctx, ep.runner, tr.Path)
		if perr != nil {
			tr.Close()
			ep.setPushReady(false)
			return nil, false, perr
		}
		ep.agyMu.Lock()
		ep.probeCached, ep.probeID = true, tr.Identity
		ep.agyMu.Unlock()
	}
	ep.setPushReady(true)
	return tr, true, nil
}

func (ep *agyEndpoint) recordNotice(fromLabel, text, msgID string) {
	n := agyLocalNotice{
		MsgID:      msgID,
		From:       fromLabel,
		Text:       harness.EnvTagNeutral(harness.HcNormalise(text)),
		ReceivedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	ep.agyMu.Lock()
	ep.notices = append(ep.notices, n)
	if len(ep.notices) > maxAgyNotices {
		ep.notices = ep.notices[len(ep.notices)-maxAgyNotices:]
	}
	ep.agyMu.Unlock()
}

func (ep *agyEndpoint) snapshotNotices() []any {
	ep.agyMu.Lock()
	defer ep.agyMu.Unlock()
	if len(ep.notices) == 0 {
		return nil
	}
	out := make([]any, len(ep.notices))
	for i, n := range ep.notices {
		out[i] = pyjson.Obj{
			{K: "msg_id", V: n.MsgID}, {K: "from", V: n.From},
			{K: "text", V: n.Text}, {K: "received_at", V: n.ReceivedAt},
		}
	}
	return out
}

// PurgeStore removes this cell's private message store file (Decision 8).
func (ep *agyEndpoint) PurgeStore() error {
	if ep == nil || ep.store == nil {
		return nil
	}
	return ep.store.Purge()
}

// resolveCallerReg finds the matching live sessions.json registration for X-A4sx-Host (even if unbound).
// When wantSID is non-empty, matches (pid, start, wantSID); otherwise returns the newest reg on (pid, start).
func (ep *agyEndpoint) resolveCallerReg(h, wantSID string) (*attachReg, bool) {
	pid, start, ok := parseHost(h)
	if !ok || !attachLive(pid, start) || (attachWin && (start == "" || start == "0")) {
		return nil, false
	}
	_, regs := attachRegs(ep.dir)
	var best *attachReg
	for i := range regs {
		r := &regs[i]
		if r.pid == pid && r.start == start && (wantSID == "" || r.sid == wantSID) && (best == nil || r.seq > best.seq) {
			best = r
		}
	}
	return best, best != nil
}

// activeBinding returns the newest live session bound to this cell with a valid conversation ID.
// Multiple conversations may share one live host (pid, start); each (pid, start, sid) is evaluated
// independently against bindings.json without collapsing by host.
func (ep *agyEndpoint) activeBinding() (sid string, pid int, start string, bd map[string]any, ok bool) {
	_, regs := attachRegs(ep.dir)
	if len(regs) == 0 {
		return "", 0, "", nil, false
	}
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	if len(sess) == 0 {
		return "", 0, "", nil, false
	}
	type regKey struct {
		pid   int
		start string
		sid   string
	}
	newest := map[regKey]attachReg{}
	for _, r := range regs {
		if attachWin && (r.start == "" || r.start == "0") {
			continue
		}
		k := regKey{r.pid, r.start, r.sid}
		if prev, exists := newest[k]; !exists || r.seq > prev.seq {
			newest[k] = r
		}
	}
	type hostKey struct {
		pid   int
		start string
	}
	live := map[hostKey]bool{}
	var bestBSeq int64 = -1
	var bestRSeq int64 = -1
	for _, r := range newest {
		if !agyattach.ConvIDRe.MatchString(r.sid) {
			continue
		}
		rbd, _ := sess[r.sid].(map[string]any)
		if rbd == nil || rbd["instance_id"] != ep.iid {
			continue
		}
		bseq, okSeq := pyjson.Int(rbd["seq"])
		if _, isBool := rbd["seq"].(bool); isBool || !okSeq {
			continue
		}
		if r.fork && bseq <= r.seq {
			continue
		}
		hk := hostKey{r.pid, r.start}
		isLive, checked := live[hk]
		if !checked {
			isLive = attachLive(r.pid, r.start)
			live[hk] = isLive
		}
		if !isLive {
			continue
		}
		if !ok || bseq > bestBSeq || (bseq == bestBSeq && r.seq > bestRSeq) {
			sid, pid, start, bd, ok, bestBSeq, bestRSeq = r.sid, r.pid, r.start, rbd, true, bseq, r.seq
		}
	}
	return sid, pid, start, bd, ok
}

// agyRestoredFile mirrors agyplugin.RestoredFile: restored marks written when an Antigravity host
// came back after a restart/reboot and adopted this cell's remembered binding (push target only).
const agyRestoredFile = "restored.json"

// restoredBinding returns a valid restored mark for this cell: a live host that adopted the cell's
// latest agy-attach binding (comes_back_after_restart == true) after a restart. It is a push target
// only; identify() (tool identity for read/send/status details) never consults it.
func (ep *agyEndpoint) restoredBinding() (sid string, pid int, start string, bd map[string]any, ok bool) {
	doc := attachReadJSON(filepath.Join(ep.dir, agyRestoredFile))
	list, _ := doc["marks"].([]any)
	if len(list) == 0 {
		return "", 0, "", nil, false
	}
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	latestSID, latestBD := "", map[string]any(nil)
	var latestSeq int64 = -1
	for k, v := range sess {
		m, _ := v.(map[string]any)
		if m == nil || m["instance_id"] != ep.iid || !agyattach.ConvIDRe.MatchString(k) {
			continue
		}
		s, okSeq := pyjson.Int(m["seq"])
		if _, isBool := m["seq"].(bool); isBool || !okSeq {
			continue
		}
		if s > latestSeq || (s == latestSeq && k > latestSID) {
			latestSeq, latestSID, latestBD = s, k, m
		}
	}
	if latestBD == nil || latestBD["harness"] != AgyAttachHarness || latestBD["comes_back_after_restart"] != true {
		return "", 0, "", nil, false
	}
	var bestSeq int64 = -1
	for _, x := range list {
		m, _ := x.(map[string]any)
		if m == nil || m["instance_id"] != ep.iid || m["session_id"] != latestSID {
			continue
		}
		mpid, okP := pyjson.Int(m["host_pid"])
		_, bP := m["host_pid"].(bool)
		mstart, _ := m["proc_start"].(string)
		if bP || !okP || mpid <= 0 || mstart == "" || (attachWin && mstart == "0") || !attachLive(int(mpid), mstart) {
			continue
		}
		mseq, _ := pyjson.Int(m["seq"])
		if !ok || mseq > bestSeq {
			sid, pid, start, bd, ok, bestSeq = latestSID, int(mpid), mstart, latestBD, true, mseq
		}
	}
	return sid, pid, start, bd, ok
}

// pushTarget is where inbound messages are pushed: the active binding, else a restored mark (so a
// newer unrelated registration on the restored host never steals the push of the restored chat).
// Tool-facing status and binding keep using activeBinding only.
func (ep *agyEndpoint) pushTarget() (sid string, pid int, start string, bd map[string]any, ok bool) {
	if sid, pid, start, bd, ok = ep.activeBinding(); ok {
		return
	}
	return ep.restoredBinding()
}

func (ep *agyEndpoint) agyStatus(bound bool, convID string, detailLinks bool) pyjson.Obj {
	_ = ep.checkEnvHostAlive()
	st := ep.attachEndpoint.statusDetail(bound, false, detailLinks)
	pushReady := ep.isPushReady()
	pushEnvMissing := ep.isPushEnvMissing()
	hasActive := false
	if bound && agyattach.ConvIDRe.MatchString(convID) {
		hasActive = true
	} else {
		_, _, _, _, hasActive = ep.activeBinding()
	}
	agyInbox := pushReady && hasActive
	st = st.Set("inbox", agyInbox)
	var cid any
	if bound && convID != "" {
		cid = convID
	}
	total, unread, statsErr := ep.store.Stats()
	if statsErr != nil {
		ep.p.Event("agy_store_stats_failed", "reason", pf.PyErrName(statsErr))
	}
	st = append(st, pyjson.KV{K: "agy_attach", V: true}, pyjson.KV{K: "push_ready", V: pushReady},
		pyjson.KV{K: "push_env_missing", V: pushEnvMissing},
		pyjson.KV{K: "conversation_bound", V: hasActive},
		pyjson.KV{K: "conversation_id", V: cid},
		pyjson.KV{K: "inbox_count", V: total},
		pyjson.KV{K: "unread_count", V: unread})
	if statsErr != nil {
		st = append(st, pyjson.KV{K: "inbox_stats_error", V: pf.PyErrName(statsErr)})
	}
	ep.refreshWakeBrakeConfig()
	if ep.wakeBrake != nil {
		st = append(st, pyjson.KV{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()})
	}
	// §41.I.3 / §41.I.4: stored message metadata and local notices are exposed ONLY to the bound session.
	if bound {
		sums := ep.store.StatusSummaries(agyattach.DefaultStatusLimit)
		msgList := make([]any, len(sums))
		for i, s := range sums {
			msgList[i] = pyjson.Obj{{K: "ref", V: s.Ref}, {K: "from", V: s.From}, {K: "received_at", V: s.ReceivedAt}}
		}
		st = append(st, pyjson.KV{K: "messages", V: msgList})
		if notices := ep.snapshotNotices(); len(notices) > 0 {
			st = append(st, pyjson.KV{K: "notices", V: notices})
		}
	}
	return st
}

func (ep *agyEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if e := recover(); e != nil {
			ep.p.Event("attach_error", "error", "panic")
			agyErr(w, 500, "failed")
		}
	}()
	// Origin refusal (403) MUST precede bearer token check (401) (§41.I.2 / §41.J).
	if _, has := r.Header["Origin"]; has {
		agyErr(w, 403, "origin")
		return
	}
	tok, okBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !okBearer || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(ep.token)) != 1 {
		agyErr(w, 401, "unauthorized")
		return
	}
	path, _, _ := strings.Cut(r.URL.Path, "?")
	switch r.Method {
	case http.MethodGet:
		ep.handleGet(w, r, path)
	case http.MethodPost:
		switch path {
		case "/v1/send":
			ep.postSend(w, r)
		case "/v1/bind":
			ep.postBind(w, r)
		case "/v1/wake/deliver-now":
			ep.handleWakeDeliverNow(w, r)
		case "/v1/shutdown":
			ep.postShutdown(w, r)
		default:
			agyErr(w, 404, "not_found")
		}
	default:
		agyErr(w, 405, "method")
	}
}

func (ep *agyEndpoint) postShutdown(w http.ResponseWriter, _ *http.Request) {
	attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}})
	fn := ep.shutdownFn
	if fn == nil {
		fn = ep.p.Shutdown
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		fn()
	}()
}

func agyErr(w http.ResponseWriter, code int, msg string) {
	attachReply(w, code, pyjson.Obj{{K: "error", V: msg}})
}

func hostHeader(r *http.Request) (string, bool) {
	if hdr := r.Header["X-A4sx-Host"]; len(hdr) > 0 {
		return hdr[0], true
	}
	return "", false
}

func sessionHeader(r *http.Request) string {
	if hdr := r.Header["X-A4sx-Session"]; len(hdr) > 0 {
		return strings.TrimSpace(hdr[0])
	}
	return ""
}

// identifyAgy checks X-A4sx-Host liveness and optional X-A4sx-Session attribution against
// sessions.json and bindings.json for this cell. When X-A4sx-Session is present, requires an
// exact (pid, start, sid) match bound to ep.iid. When absent, succeeds only if a unique live
// reg on (pid, start) is bound to ep.iid.
func (ep *agyEndpoint) identifyAgy(r *http.Request) (string, map[string]any, bool) {
	h, hasHdr := hostHeader(r)
	if !hasHdr {
		return "", nil, false
	}
	pid, start, ok := parseHost(h)
	if !ok || !attachLive(pid, start) || (attachWin && (start == "" || start == "0")) {
		return "", nil, false
	}
	_, regs := attachRegs(ep.dir)
	bySID := map[string]attachReg{}
	for _, reg := range regs {
		if reg.pid != pid || reg.start != start {
			continue
		}
		if prev, exists := bySID[reg.sid]; !exists || reg.seq > prev.seq {
			bySID[reg.sid] = reg
		}
	}
	if len(bySID) == 0 {
		return "", nil, false
	}
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	checkBound := func(reg attachReg) (map[string]any, bool) {
		bd, _ := sess[reg.sid].(map[string]any)
		if bd == nil || bd["instance_id"] != ep.iid {
			return nil, false
		}
		bseq, okSeq := pyjson.Int(bd["seq"])
		if _, isBool := bd["seq"].(bool); isBool || !okSeq {
			return nil, false
		}
		if reg.fork && bseq <= reg.seq {
			return nil, false
		}
		return bd, true
	}
	if wantSID := sessionHeader(r); wantSID != "" {
		reg, exists := bySID[wantSID]
		if !exists {
			return "", nil, false
		}
		bd, bound := checkBound(reg)
		if !bound {
			return "", nil, false
		}
		return reg.sid, bd, true
	}
	var matchSID string
	var matchBD map[string]any
	matches := 0
	for _, reg := range bySID {
		if bd, bound := checkBound(reg); bound {
			matches++
			matchSID, matchBD = reg.sid, bd
		}
	}
	if matches != 1 {
		return "", nil, false
	}
	return matchSID, matchBD, true
}

func (ep *agyEndpoint) handleGet(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/v1/status":
		sid, _, bound := ep.identifyAgy(r)
		detailLinks := r.URL.Query().Get("detail") == "links"
		out := ep.agyStatus(bound, sid, detailLinks)
		if bound && chatAsks(r) {
			out = ep.p.attachSendRefusals(out)
		}
		if attachReplyErr(w, 200, out) == nil && chatAsks(r) {
			ep.p.statusRead(out)
		}
	case path == "/v1/peers":
		_, _, bound := ep.identifyAgy(r)
		peers := ep.peers()
		list := make([]any, len(peers))
		for i, n := range peers {
			list[i] = n
		}
		out := pyjson.Obj{{K: "peers", V: list}}
		if wantPeerDetails(r) {
			out = append(out, pyjson.KV{K: "peer_details", V: ep.peerDetails(peers)})
		}
		if bound {
			out = ep.p.attachSendRefusals(out)
		}
		attachReply(w, 200, out)
	case strings.HasPrefix(path, "/v1/messages/"):
		if _, _, ok := ep.identifyAgy(r); !ok {
			agyErr(w, 409, "unbound")
			return
		}
		ref := strings.TrimPrefix(path, "/v1/messages/")
		if ref == "" || strings.Contains(ref, "/") {
			agyErr(w, 404, "no_longer_available")
			return
		}
		msg, err := ep.store.ReadMessage(ref)
		if err != nil {
			if errors.Is(err, agyattach.ErrNoLongerAvailable) || errors.Is(err, agyattach.ErrAmbiguousRef) {
				agyErr(w, 404, "no_longer_available")
				return
			}
			agyErr(w, 500, "failed")
			return
		}
		otherUnread := ep.store.OtherUnreadRefs(msg.MsgID, agyattach.DefaultStatusLimit)
		reply := pyjson.Obj{
			{K: "type", V: "a4sx.peer_message"}, {K: "from", V: msg.From}, {K: "to", V: ep.p.Agent},
			{K: "mesh", V: nilIfEmpty(msg.Mesh)}, {K: "msg_id", V: msg.MsgID}, {K: "ref", V: msg.Ref},
			{K: "authority", V: "none"}, {K: "note", V: AttachNote},
			{K: "received_at", V: msg.ReceivedAt}, {K: "body", V: msg.Body},
		}
		if len(otherUnread) > 0 {
			list := make([]any, len(otherUnread))
			for i, r := range otherUnread {
				list[i] = r
			}
			reply = append(reply, pyjson.KV{K: "other_unread_refs", V: list})
		}
		if err := attachReplyErr(w, 200, ep.p.attachSendRefusals(reply)); err == nil {
			_ = ep.store.MarkRead(msg.MsgID)
		}
	default:
		agyErr(w, 404, "not_found")
	}
}

func (ep *agyEndpoint) readPostBody(w http.ResponseWriter, r *http.Request, allowEmpty bool) (map[string]any, bool) {
	if r.ContentLength < 0 {
		agyErr(w, 400, "bad")
		return nil, false
	}
	if r.ContentLength > AttachBodyMax {
		agyErr(w, 413, "too_large")
		return nil, false
	}
	if r.ContentLength == 0 && allowEmpty {
		return map[string]any{}, true
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(AttachReqTimeout))
	raw, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		agyErr(w, 400, "bad")
		return nil, false
	}
	if len(strings.TrimSpace(string(raw))) == 0 && allowEmpty {
		return map[string]any{}, true
	}
	body, ok := pyjson.LoadsObject(raw)
	if !ok {
		agyErr(w, 400, "bad")
		return nil, false
	}
	return body, true
}

func (ep *agyEndpoint) checkCellParam(w http.ResponseWriter, body map[string]any) bool {
	if rawCell, has := body["cell"]; has && rawCell != nil {
		if cs, ok := rawCell.(string); !ok || (cs != "" && cs != ep.iid && cs != ep.p.Agent) {
			agyErr(w, 403, "cell_mismatch")
			return false
		}
	}
	return true
}

func (ep *agyEndpoint) postSend(w http.ResponseWriter, r *http.Request) {
	if _, _, idOK := ep.identifyAgy(r); !idOK {
		agyErr(w, 409, "unbound")
		return
	}
	body, ok := ep.readPostBody(w, r, false)
	if !ok || !ep.checkCellParam(w, body) {
		return
	}
	code, ans := ep.send(body["to"], body["text"], 0, "", pyjson.IsTrue(body["notices"])) // sender derived strictly from binding; `from` ignored
	if code == 200 {
		if !sendAnswerFailed(ans) && ep.wakeBrake != nil {
			if toS, ok := body["to"].(string); ok {
				ep.wakeBrake.RecordSend(toS)
			}
		}
	}
	if gone := ep.p.answerUnread(r, body["to"], ans); code == 200 && !gone {
		ans = ep.p.attachSendRefusals(ans)
	}
	attachReply(w, code, ans)
}

// handleWakeDeliverNow handles POST /v1/wake/deliver-now (authenticated loopback IPC).
// Triggers ONE immediate coalesced push for slowed peer(s) while keeping the brake ACTIVE.
func (ep *agyEndpoint) handleWakeDeliverNow(w http.ResponseWriter, r *http.Request) {
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	peerFilter, _ := body["peer"].(string)
	ep.refreshWakeBrakeConfig()
	if ep.wakeBrake == nil {
		attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}, {K: "delivered", V: 0}})
		return
	}
	sid, _, _, _, hasTarget := ep.pushTarget()
	if !hasTarget {
		attachReply(w, 200, pyjson.Obj{
			{K: "ok", V: true},
			{K: "delivered", V: 0},
			{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()},
		})
		return
	}
	items := ep.wakeBrake.DeliverNow(peerFilter)
	delivered := 0
	markFailed := false
	for _, wp := range items {
		ep.agyMu.Lock()
		if t, ok := ep.brakeTimers[wp.PeerKey]; ok {
			t.Stop()
			delete(ep.brakeTimers, wp.PeerKey)
		}
		ep.agyMu.Unlock()
		msgID, ref := wp.MsgID, wp.Ref
		isBulk := false
		if m, found := ep.oldestUnannouncedForPeer(wp.Peer, false); found {
			msgID, ref = m.MsgID, m.Ref
			isBulk = m.Announced == nil
		} else if ref == "" {
			if r, found := ep.latestRefForPeer(wp.Peer); found {
				ref = r
			} else {
				continue
			}
		}
		ep.resetWakeTries(msgID)
		ep.recordWakeTry(msgID)
		if pushed, _ := ep.pushPointer(sid, msgID, ref, wp.Peer, "deliver_now"); pushed {
			delivered++
			if msgID != "" {
				var markErr error
				if isBulk {
					markErr = ep.store.MarkBulkAnnounced([]string{msgID})
				} else {
					markErr = ep.store.MarkAnnounced(msgID)
				}
				if markErr != nil {
					markFailed = true
					if ep.p != nil {
						ep.p.Event("agy_mark_announced_failed", "msg_id", msgID, "reason", pf.PyErrName(markErr))
					}
				}
			}
		}
	}
	if delivered > 0 && !markFailed && !ep.isBrakeStopped() {
		ep.spawnDrain("")
	}
	attachReply(w, 200, pyjson.Obj{
		{K: "ok", V: true},
		{K: "delivered", V: delivered},
		{K: "wake_brake", V: ep.wakeBrake.Status().ToPyObj()},
	})
}

func (ep *agyEndpoint) postBind(w http.ResponseWriter, r *http.Request) {
	h, ok := hostHeader(r)
	reg, rok := ep.resolveCallerReg(h, sessionHeader(r))
	if !ok || !rok {
		agyErr(w, 409, "unbound")
		return
	}
	if !agyattach.ConvIDRe.MatchString(reg.sid) {
		agyErr(w, 400, "bad_conversation_id")
		return
	}
	body, ok := ep.readPostBody(w, r, true)
	if !ok {
		return
	}
	if rawCID, has := body["conversation_id"]; has && rawCID != nil {
		if cid, ok := rawCID.(string); !ok || (cid != "" && cid != reg.sid) {
			agyErr(w, 403, "conversation_mismatch")
			return
		}
	}
	if !ep.checkCellParam(w, body) {
		return
	}
	if err := ep.writeBinding(reg); err != nil {
		if errors.Is(err, errCellAlreadyBound) {
			agyErr(w, 409, "cell_already_bound")
			return
		}
		agyErr(w, 500, "failed")
		return
	}
	attachReply(w, 200, pyjson.Obj{
		{K: "ok", V: true}, {K: "bound", V: true}, {K: "conversation_id", V: reg.sid},
		{K: "instance_id", V: ep.iid}, {K: "cell", V: ep.p.Agent},
	})
}

func (ep *agyEndpoint) writeBinding(reg *attachReg) error {
	lf, err := pf.OpenNoFollow(filepath.Join(ep.dir, "attach.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if !attachLock(lf) {
		return errors.New("attach_lock_busy")
	}
	// §41.J.4: check active binding UNDER attach.lock so concurrent binds cannot race.
	if curSID, _, _, _, hasActive := ep.activeBinding(); hasActive && curSID != reg.sid {
		return errCellAlreadyBound
	}
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	if sess == nil {
		sess = map[string]any{}
	}
	maxSeq := reg.seq
	var existingMeshName any
	var existingComesBack bool
	hasExistingComesBack := false
	for k, v := range sess {
		if bd, ok := v.(map[string]any); ok {
			if s, ok := pyjson.Int(bd["seq"]); ok && s > maxSeq {
				maxSeq = s
			}
			if bd["instance_id"] == ep.iid {
				if mn, ok := bd["mesh_name"].(string); ok && existingMeshName == nil {
					existingMeshName = mn
				}
				if cb, ok := bd["comes_back_after_restart"].(bool); ok && (!hasExistingComesBack || k == reg.sid) {
					existingComesBack = cb
					hasExistingComesBack = true
				}
				if k != reg.sid {
					delete(sess, k)
				}
			}
		}
	}
	entry := map[string]any{"seq": maxSeq + 1, "instance_id": ep.iid, "harness": AgyAttachHarness}
	if ep.p != nil && ep.p.Agent != "" {
		entry["cell"] = ep.p.Agent
	}
	if hasExistingComesBack {
		entry["comes_back_after_restart"] = existingComesBack
	}
	if mid := ep.meshID(); mid != nil {
		entry["mesh_id"] = mid
	}
	if existingMeshName != nil {
		entry["mesh_name"] = existingMeshName
	}
	sess[reg.sid] = entry
	path := filepath.Join(ep.dir, "bindings.json")
	tmp := fmt.Sprintf("%s.%s.tmp", path, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, path, pyjson.Compact(pyjson.Obj{{K: "v", V: 1}, {K: "sessions", V: sess}}))
}

// StartAgyAttach snapshots host env for `agentapi send-message`, then scrubs host credentials
// from the proxy process env (§41.J.1 Decision 6), prunes dead sessions, initializes push
// readiness, and starts the agy-attach endpoint.
func (p *Proxy) StartAgyAttach() {
	sendEnv := append([]string(nil), os.Environ()...)
	agyattach.ScrubCurrentProcessEnv()
	_ = os.Unsetenv(agyattach.EnvHostEnv)
	dir, _ := p.conf["attach_dir"].(string)
	iid := p.attachCell()
	if dir == "" || !AttachIIDRe.MatchString(iid) {
		die(ExitConfig, strings.Replace(AttachCellText, AttachHarness, AgyAttachHarness, 1))
	}
	attachPrune(dir)
	ep := newAgyEndpoint(p, dir, iid, sendEnv)
	if tr, ok, err := ep.verifyAndProbe(ep.lifecycleCtx()); ok && tr != nil {
		tr.Close()
	} else if err != nil {
		p.Event("agy_push_off", "reason", agyTrustReason(err))
	}
	if err := ep.start(); err != nil {
		p.Event("attach_off", "error", pf.PyErrName(err))
		ep.stop()
		die(ExitConfig, fmt.Sprintf(strings.Replace(AttachEndpointText, AttachHarness, AgyAttachHarness, 1), pf.PyErrName(err)))
	}
	p.mu.Lock()
	p.agyAttachEP = ep
	p.mu.Unlock()
	p.Event("attach_on", "port", ep.port, "harness", AgyAttachHarness, "push_ready", ep.isPushReady())
}

func (p *Proxy) agyAttachEndpoint() *agyEndpoint {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.agyAttachEP
}

// PurgeAgyStore removes this cell's private agy-attach message store (Decision 8).
func (p *Proxy) PurgeAgyStore() error {
	return p.agyAttachEndpoint().PurgeStore()
}

// MainAgyPurgeStore implements `a4sx-ipc-proxy agy-purge-store --attach-dir DIR --cell IID` (Decision 8).
func MainAgyPurgeStore(argv []string) {
	a := parseArgs([]argSpec{{"--attach-dir", "str", true}, {"--cell", "str", true}}, argv)
	dir, iid := argStr(a, "--attach-dir"), argStr(a, "--cell")
	if dir == "" || !AttachIIDRe.MatchString(iid) {
		die(ExitConfig, strings.Replace(AttachCellText, AttachHarness, AgyAttachHarness, 1))
	}
	if err := agyattach.NewStore(dir, iid).Purge(); err != nil {
		die(ExitConfig, pf.PyErrName(err))
	}
}

func (p *Proxy) agyAttachRecord() map[string]any {
	ep := p.agyAttachEndpoint()
	if ep == nil {
		return nil
	}
	sid, pid, start, _, ok := ep.pushTarget()
	if !ok {
		return nil
	}
	return map[string]any{"pid": pid, "procStart": start, "harness": AgyAttachHarness, "name": p.Agent, "sessionId": sid, "status": "idle"}
}

func agyTrustReason(err error) string {
	for _, sentinel := range []error{
		agyattach.ErrPushEnvMissing,
		agyattach.ErrPlatformUnsupported, agyattach.ErrWrapperForbidden, agyattach.ErrInstallRootUnset,
		agyattach.ErrOutsideInstallRoot, agyattach.ErrRevoked, agyattach.ErrWrongSigner,
		agyattach.ErrWrongIssuerCA, agyattach.ErrVersionGateFailed,
	} {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	return "trust_failed"
}

// deliverAgyAttach handles inbound delivery for --harness-kind agy-attach (§41.J.2-§41.J.3).
func (p *Proxy) deliverAgyAttach(h map[string]any, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil {
		p.Event("drop", "reason", "agy_attach_no_ctl", "msg_id", msgID)
		return false
	}
	ep := p.agyAttachEndpoint()
	if ep == nil {
		p.Event("drop", "reason", "agy_attach_no_endpoint", "msg_id", msgID)
		return false
	}
	if !agyattach.ValidMsgID(msgID) {
		if o.info != nil {
			o.info.BadFrame = true
		}
		p.Event("drop", "reason", "bad_frame", "msg_id", echoID(msgID))
		return false
	}
	sid, _, _, bd, ok := ep.pushTarget()
	if !ok {
		p.Event("drop", "reason", "agy_attach_unbound", "msg_id", msgID)
		return false
	}
	if hsid, _ := h["sessionId"].(string); hsid != "" && agyattach.ConvIDRe.MatchString(hsid) {
		sid = hsid
	}

	// Local proxy notices are NEVER framed as peer messages, NEVER stored in the peer message store
	// as `from: "a4sx"`, and NEVER pushed with the "another mesh cell ... remote peer" pointer.
	if o.notice {
		ep.recordNotice(fromLabel, text, msgID)
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "notice")
		return true
	}

	var fromName, body string
	_, rest, _ := strings.Cut(text, "\n")
	raw, last, nl := rpartition(rest, "\n")
	if strings.HasPrefix(text, harness.RelayFirst) && nl && strings.HasPrefix(last, harness.RelayLast) {
		body = harness.HcNeutralLines(raw, "markup")
		if len(raw) > AttachTextMax || len(body) > AttachTextMax {
			p.Event("drop", "reason", "too_large_after_normalise", "msg_id", msgID)
			return false
		}
		name, _, _ := strings.Cut(fromLabel, " (")
		name = attachFromDropRe.ReplaceAllString(name, "")
		if len(name) > 64 {
			name = name[:64]
		}
		fromName = name
	} else {
		body = harness.EnvTagNeutral(harness.HcNormalise(text))
		if len(text) > AttachTextMax || len(body) > AttachTextMax {
			p.Event("drop", "reason", "too_large_after_normalise", "msg_id", msgID)
			return false
		}
		fromName = "a4sx"
	}

	meshLabel, _ := bd["mesh_name"].(string)
	if meshLabel == "" {
		meshLabel, _ = bd["mesh_id"].(string)
	}
	meshLabel = harness.HcNormalise(meshLabel)
	if utf8.RuneCountInString(meshLabel) > 64 {
		meshLabel = string([]rune(meshLabel)[:64])
	}

	ep.resetWakeTries(msgID)
	var initAnnounced *bool
	if agyPushEnabledForOS(agyPushGOOS) && !ep.isPushEnvMissing() {
		initAnnounced = agyattach.BoolPtr(false)
	}
	ref, err := ep.store.Put(agyattach.StoredMessage{
		MsgID: msgID, From: fromName, To: p.Agent, Mesh: meshLabel,
		ReceivedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Body: body,
		Announced: initAnnounced,
	})
	if err != nil {
		if errors.Is(err, agyattach.ErrUnstorableMsgID) {
			if o.info != nil {
				o.info.BadFrame = true
			}
			p.Event("drop", "reason", "bad_frame", "msg_id", echoID(msgID))
			return false
		}
		if errors.Is(err, agyattach.ErrStoreFull) || errors.Is(err, agyattach.ErrSenderQuotaFull) {
			if o.info != nil {
				o.info.Drop = "queue_full"
			}
			reason := "agy_store_full"
			if errors.Is(err, agyattach.ErrSenderQuotaFull) {
				reason = "agy_sender_quota_full"
			}
			p.Event("drop", "reason", reason, "msg_id", msgID)
			return false
		}
		p.Event("drop", "reason", "agy_store_failed", "msg_id", msgID)
		return false
	}

	ctx := ep.lifecycleCtx()
	tr, pushOK, verr := ep.verifyAndProbe(ctx)
	if !pushOK || tr == nil {
		if o.info != nil {
			o.info.PullOnly = true
		}
		p.Event("agy_push_off", "reason", agyTrustReason(verr), "msg_id", msgID)
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "pull")
		return true
	}

	if ep.wakeBrake != nil {
		ep.refreshWakeBrakeConfig()
		dec := ep.wakeBrake.DecideWake(fromName, msgID, ref)
		if !dec.Allow {
			_ = tr.Close()
			if dec.Slowed {
				if dec.WaitDuration > 0 {
					ep.scheduleBrakeTimer(dec.PeerKey, dec.WaitDuration)
				}
				p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "pull_brake_delayed")
			} else {
				p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "pull_coalesced")
			}
			return true
		}
	}

	if ann, _, _ := ep.store.IsAnnounced(msgID); ann || !ep.tryClaimWake(msgID) {
		_ = tr.Close()
		ep.finishWakeAndDrain(false, true, "")
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "pull_coalesced")
		return true
	}

	ep.recordWakeTry(msgID)
	started, derr := agyattach.DeliverPointer(ctx, ep.runner, tr.Path, sid, ref)
	_ = tr.Close()
	if derr == nil {
		markErr := ep.store.MarkAnnounced(msgID)
		ep.releaseWake(msgID)
		if markErr != nil {
			p.Event("agy_mark_announced_failed", "msg_id", msgID, "reason", pf.PyErrName(markErr))
			ep.finishWakeAndDrain(true, false, "")
		} else {
			ep.finishWakeAndDrain(true, true, "")
		}
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "push")
		return true
	}
	ep.releaseWake(msgID)
	// If the recorded Antigravity host exited mid-push, report pull_only immediately instead of
	// leaving the sender waiting on "Not confirmed" while the message sits safely in the store.
	if !ep.checkEnvHostAlive() {
		ep.finishWakeAndDrain(started, false, "")
		if o.info != nil {
			o.info.PullOnly = true
		}
		p.Event("agy_push_off", "reason", "env_host_gone", "msg_id", msgID)
		p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AgyAttachHarness, "delivery", "pull")
		return true
	}
	ep.finishWakeAndDrain(started, true, msgID)
	if started {
		if o.info != nil {
			o.info.Uncertain = true
			o.info.NoRcpt = true
		}
		p.Event("drop", "reason", "agy_push_uncertain", "msg_id", msgID)
		return false
	}
	p.Event("drop", "reason", "agy_push_start_failed", "msg_id", msgID)
	return false
}
