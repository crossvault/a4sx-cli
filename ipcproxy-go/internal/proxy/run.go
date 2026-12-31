package proxy

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Run is Proxy.run: bind, publish, start every loop, then watch the harness until SIGTERM.
func (p *Proxy) Run() {
	prewarmExeIdentity()
	p.sup = newSupervisor()
	if p.reg != nil {
		p.reg.EnsureDir()
		p.reg.LockName()
	}
	ln := p.bindListener()
	if p.reg != nil {
		p.reg.Publish(p.listenIno)
	}
	var island any
	if p.Island != "" {
		island = p.Island
	}
	p.Event("start", "aid", nilIfEmpty(p.Aid), "launch", p.launch, "island", island, "local", p.localMode)
	go p.syncer()
	if p.usesMirrors() {
		sweepDeadSessions(p.sessions)
		p.bindNoteSock()
	}
	go p.listen(ln)
	p.CheckFlows() // baseline: no widening notices for what was already allowed at start
	tmpl, _ := p.conf["link_cmd"].(string)
	for _, x := range confList(p.conf["links"]) {
		l, _ := x.(map[string]any)
		peer, _ := l["peer"].(string)
		var cmd []string
		if c, ok := l["cmd"].([]any); ok && len(c) > 0 {
			for _, part := range c {
				if s, ok := part.(string); ok {
					cmd = append(cmd, s)
				}
			}
		}
		if len(cmd) == 0 && truthy(l["host"]) && tmpl != "" {
			host := pyStr(l["host"])
			for _, part := range strings.Fields(tmpl) {
				cmd = append(cmd, strings.ReplaceAll(strings.ReplaceAll(part, "{host}", host), "{peer}", peer))
			}
		}
		addr, _ := l["dial"].(string)
		if truthy(l["dial"]) || len(cmd) > 0 {
			delay, _ := pyjson.Number(l["delay_s"])
			go p.dial(peer, addr, cmd, delay)
		}
	}
	if p.reg != nil {
		go p.registryLoop()
	}
	if fd, ok := pyjson.Int(p.conf["launcher_notice_fd"]); ok {
		go p.launcherNotices(int(fd))
	}
	if p.hostHold != nil {
		p.hostHold.start()
	}
	if mc, ok := p.conf["mesh"].(map[string]any); ok {
		p.presenceNotices = truthy(mc["presence_notices"])
		cfg, err := buildMeshConfig(p, mc)
		if err != nil { // main_run reads the --config key_file: a failure is EXIT_GUARD ("mesh: ...")
			die(ExitGuard, "mesh: "+err.Error())
		}
		m, merr := mesh.NewMode(p, cfg)
		if merr == nil {
			p.mesh = m
			if m.Ident != nil {
				p.unsent = newUnsent(p, m.Ident.Dir, cfg.Cell)
				m.OnRegister = p.unsent.know
				m.OnInstance = func(iid string) { p.meshCellKnown(iid, m.Ident.Aid) }
				p.meshCellKnown(m.IID, m.Ident.Aid) // "": the registration says it
			}
			m.Start()
		} else {
			p.meshOff = true
			code, msg := "mesh_init_failed", merr.Error()
			var me *mesh.ModeError
			if errors.As(merr, &me) {
				code, msg = me.Code, me.Msg
			}
			p.meshOffWhy = strings.TrimSpace(msg)
			if p.meshOffWhy == "" {
				p.meshOffWhy = code
			}
			fmt.Fprintf(os.Stderr, MeshOffInitText, code, msg)
			p.Event("mesh_stopped", "code", code, "source", "proxy")
		}
	}
	if p.conf["harness"] == AttachHarness { // cc-live-attach: the loopback endpoint and its state file
		p.StartAttach()
	} else if p.conf["harness"] == AgyAttachHarness { // agy-attach: loopback endpoint + per-cell message store
		p.StartAgyAttach()
	} else if p.conf["harness"] == MCPAttachHarness { // mcp-attach: loopback endpoint + durable private inbox
		p.StartMCPAttach()
	}
	sigs := make(chan os.Signal, 1)
	pf.NotifyStop(sigs)
	go func() {
		<-sigs
		p.Shutdown()
	}()
	if endsWithLauncher && p.harnessPid != 0 {
		p.launcher = os.Getppid()
	}
	p.watchHarness()
}

// macOS has no PR_SET_PDEATHSIG: there an a4sx that a launch started (--harness-pid; an attached cell's has none) looks
// itself whether its launcher is gone, as cli/ipc_proxy.py does. A variable only for the tests.
var endsWithLauncher = runtime.GOOS == "darwin"

// launcherGone: the parent is another one than at the start, or was launchd (1) already then: it died before we looked.
// The system keeps the parent up to date, so a process number used again is never taken for the launcher.
func launcherGone(launcher, parent int) bool { return parent != launcher || launcher == 1 }

func (p *Proxy) watchHarness() {
	for {
		if p.launcher != 0 && launcherGone(p.launcher, os.Getppid()) {
			p.Event("launcher_gone", "pid", p.launcher)
			p.launcher = 0
			go p.Shutdown() // beside this loop, as after a signal
		}
		p.presenceTick(p.Harness())
		p.unsentTick()
		if p.flowsDue() {
			func() {
				defer func() {
					if r := recover(); r != nil {
						p.Event("flows_error", "error", "Exception")
					}
				}()
				p.CheckFlows()
			}()
		}
		if p.tidyWindows() {
			func() { // the main loop never dies of one pass (the syncer recovers its own the same way)
				defer func() {
					if r := recover(); r != nil {
						p.Event("sync_error", "error", "Exception")
					}
				}()
				p.SyncMirrors()
			}()
		}
		p.deliveryTick()
		if p.hostHold != nil {
			func() {
				defer func() {
					if r := recover(); r != nil {
						p.Event("host_tick_error", "error", "Exception")
					}
				}()
				p.hostHold.Tick()
			}()
		}
		p.dedup.Tick()
		p.mu.Lock()
		due := p.syncRetry != nil && mono() >= *p.syncRetry
		if due {
			p.syncRetry = nil
		}
		p.mu.Unlock()
		if due {
			p.RequestSync()
		}
		t := time.NewTimer(p.watchSleep())
		select {
		case <-t.C:
		case <-p.watchWake: // something is owed since: the next pass sees it
			t.Stop()
		}
	}
}

// watchSleep returns 5s when an attach-mode proxy is completely idle under
// production timings, cutting idle wakeups while keeping 300ms whenever work is
// pending or test timings are active. Message delivery is event-driven on sockets/HTTP
// and flows are polled on demand during send/recv.
func (p *Proxy) watchSleep() time.Duration {
	h := p.conf["harness"]
	if (h != MCPAttachHarness && h != AgyAttachHarness) || p.hostHold != nil || DeliverySkewS != 60.0 {
		return 300 * time.Millisecond
	}
	p.mu.Lock()
	busy := len(p.windows) > 0 || p.syncRetry != nil || (p.senderPend != nil && p.senderPend.Len() > 0) || len(p.rcptKept) > 0 ||
		len(p.queues) > 0 || len(p.ways.again) > 0 || p.unsent != nil && p.unsent.owed.Load()
	p.mu.Unlock()
	if busy {
		return 300 * time.Millisecond
	}
	if p.dedup != nil {
		p.dedup.mu.Lock()
		unsynced := p.dedup.unsynced > 0
		p.dedup.mu.Unlock()
		if unsynced {
			return 300 * time.Millisecond
		}
	}
	return 5 * time.Second
}

// wakeWatch ends a long sleep of the main loop: work came up that only the loop does.
func (p *Proxy) wakeWatch() {
	select {
	case p.watchWake <- struct{}{}:
	default:
	}
}

func (p *Proxy) flowsDue() bool {
	now := mono()
	if now-p.flowsPolld >= FlowPollS {
		p.flowsPolld = now
		return true
	}
	return false
}

var shutdownOnce sync.Once

// canStillGo is _can_still_go: something waits for a cell that is online: it has a route, or the registry lists it (a link
// comes up for it).
func (p *Proxy) canStillGo() bool {
	p.mu.Lock()
	var aids []string
	for name, q := range p.queues {
		if len(q) == 0 {
			continue
		}
		if _, live := p.byName[name]; live {
			p.mu.Unlock()
			return true
		}
		aids = append(aids, q[0].aid)
	}
	p.mu.Unlock()
	return p.mesh != nil && slices.ContainsFunc(aids, func(aid string) bool { return p.mesh.PeerListed(aid) && !p.mesh.RelayDeclines(aid) })
}

// stayToSend: the stop has begun. `a4sx launch` ends the session first, but what waits for a cell that is online still goes
// out, and for that the peers need this cell's route: from here on it stays announced until the links go, or is announced
// again (sendOutMeshRow tells the link before the message).
func (p *Proxy) stayToSend() {
	s := p.sessionNow(p.Harness())
	p.presenceMu.Lock()
	defer p.presenceMu.Unlock()
	p.sessionGone = s == nil || !p.harnessPresent()
	p.leaving.Store(true)
	if !p.harnessPresent() && p.canStillGo() {
		p.setPresent(true, "by", "stop")
	}
}

// hasPendingOutbound: something may still go out or be confirmed. While the session is there, what waits for a cell that
// is offline gets the time too: it may come back. Without it the stop waits only for what can go.
func (p *Proxy) hasPendingOutbound() bool {
	p.mu.Lock()
	waits, out := false, len(p.draining) > 0
	for _, q := range p.queues {
		waits = waits || len(q) > 0
	}
	p.dstate.Each(func(_ string, st *dstate) {
		if st.state == "sent" && st.caps {
			out = true
		}
	})
	p.mu.Unlock()
	return out || waits && (!p.sessionGone && p.harnessPresent() || p.canStillGo())
}

// drainBeforeStop gives queued and in-flight outbound messages a bounded window to send and confirm
// before tearing down links on orderly shutdown/restart (N1).
func (p *Proxy) drainBeforeStop() {
	p.lastDrain.Store(true)
	if !p.hasPendingOutbound() {
		return
	}
	maxDur := p.shutdownDrainMax
	if maxDur <= 0 {
		maxDur = time.Duration(ShutdownDrainS * float64(time.Second))
	}
	p.mu.Lock() // the waits between two tries are longer than a stop: one more try now, at the usual pace
	for _, q := range p.queues {
		for _, it := range q {
			it.nextTry = 0
		}
	}
	p.mu.Unlock()
	end := time.Now().Add(maxDur)
	nextDial := time.Time{}
	for time.Now().Before(end) && p.hasPendingOutbound() {
		p.queueTick()
		p.dedup.Tick() // the main loop's rests when it is the one that stops
		p.unsentTick()
		now := time.Now()
		if p.mesh != nil && !now.Before(nextDial) {
			p.mu.Lock()
			hasQ := false
			for _, q := range p.queues {
				if len(q) > 0 {
					hasQ = true
					break
				}
			}
			p.mu.Unlock()
			if hasQ {
				p.mesh.DialWanted()
			}
			nextDial = now.Add(500 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, l := range p.linkList() {
		l.Flush(500 * time.Millisecond)
	}
}

// failQueuedOnStop reports any message still queued when the shutdown drain window expires (N1).
func (p *Proxy) failQueuedOnStop() {
	type remEnt struct {
		target string
		it     *queueItem
		resent bool
	}
	var rem []remEnt
	p.mu.Lock()
	for name, q := range p.queues {
		for _, it := range q {
			rem = append(rem, remEnt{name, it, it.race || p.resentLocked(it.mid, it.resentOnce)})
		}
		delete(p.queues, name)
	}
	p.queueBytes = 0
	p.mu.Unlock()
	for _, r := range rem {
		if r.resent {
			p.outcome("out", r.target, nil, r.it.mid, "lost", "proxy_stopping")
			p.sayFrom(r.target, NoticePrefix+RcptText(r.target, "lost", "")+"\n[a4sx msg "+Marker(r.it.mid)+"]",
				"lost-"+r.it.mid, rcptShort(r.target, "lost", ""))
		} else {
			p.outcome("out", r.target, nil, r.it.mid, "dropped", "proxy_stopping")
			p.tellSender(r.target, r.it.mid,
				p.deliveryText("queue_stopped", r.target, nil),
				false, true, deliveryShort("queue_stopped", r.target, "", 0))
		}
	}
}

// failUnconfirmedOnStop reports any sent message still unconfirmed after links close on shutdown (N1).
func (p *Proxy) failUnconfirmedOnStop() {
	type lostEnt struct {
		mid string
		st  *dstate
	}
	var lost []lostEnt
	p.mu.Lock()
	p.dstate.Each(func(mid string, st *dstate) {
		if st.state == "sent" {
			lost = append(lost, lostEnt{mid, st})
		}
	})
	for _, x := range lost {
		p.dstate.Pop(x.mid)
		p.outbox.Pop(x.mid)
	}
	p.mu.Unlock()
	for _, x := range lost {
		if !x.st.caps {
			continue
		}
		p.outcome("out", x.st.to, x.st.peer, x.mid, "lost", "proxy_stopping")
		p.sayFrom(x.st.to, NoticePrefix+RcptText(x.st.to, "lost", "")+"\n[a4sx msg "+Marker(x.mid)+"]",
			"lost-"+x.mid, rcptShort(x.st.to, "lost", ""))
	}
}

// Shutdown is shutdown(): drain waiting outbound messages (bounded), report anything unsent, expire held
// messages (senders told), withdraw, announce the withdrawal, stop every mirror, remove only our own files, then exit 0.
func (p *Proxy) Shutdown() {
	shutdownOnce.Do(func() {
		if p.usesMirrors() {
			p.mu.Lock()
			names := make([]string, 0, len(p.mirrors))
			for n := range p.mirrors {
				names = append(names, n)
			}
			p.mu.Unlock()
			for _, n := range names {
				p.dropMirror(n)
			}
		}
		p.stayToSend()
		p.drainBeforeStop()
		p.sweepNoticesAfter(0) // the next start empties that folder
		p.stopping.Store(true)
		p.failQueuedOnStop()
		p.unsentAtStop()       // already now: signing off may take longer than the launcher waits
		if p.hostHold != nil { // before the links go: the senders hear "expired", never nothing
			p.hostHold.ExpireAll()
			for _, l := range p.linkList() {
				l.Flush(500 * time.Millisecond)
			}
		}
		if p.mesh != nil {
			p.mesh.Stop()
			p.failQueuedOnStop() // one that a drain put back meanwhile
			p.failUnconfirmedOnStop()
			p.unsentAtStop()
			p.writeDeliveries(true)
		}
		if p.reg != nil {
			p.reg.Withdraw()
		}
		if p.harnessPresent() {
			for _, l := range p.linkList() {
				p.announce(l, "withdraw")
			}
			for _, l := range p.linkList() {
				l.Flush(500 * time.Millisecond)
			}
		}
		if p.usesMirrors() {
			p.mu.Lock()
			names := make([]string, 0, len(p.mirrors))
			for n := range p.mirrors {
				names = append(names, n)
			}
			p.mu.Unlock()
			for _, n := range names {
				p.dropMirror(n)
			}
		}
		if p.noteSock != "" {
			fsx.UnlinkIfIno(p.noteSock, p.noteIno)
		}
		if p.listenPath != "" {
			fsx.UnlinkIfIno(p.listenPath, p.listenIno)
			if p.pidfileIno != 0 {
				fsx.UnlinkIfIno(p.listenPath+".pid", p.pidfileIno)
			}
		}
		if ep := p.attachEndpoint(); ep != nil { // cc-live-attach: its watchers end, its state file goes
			ep.stop()
		}
		if ep := p.agyAttachEndpoint(); ep != nil { // agy-attach: endpoint stops, its state file goes
			ep.stop()
		}
		if ep := p.mcpAttachEndpoint(); ep != nil { // mcp-attach: endpoint stops, its state file goes
			ep.stop()
		}
		p.Event("stop")
		p.dedup.Flush() // else an id taken since the last Tick is new again after the restart
		os.Exit(0)
	})
	select {} // another goroutine is already shutting down
}
