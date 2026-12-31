package launch

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// stopSignals are what a person or the system stops a4sx with (Ctrl-C, Ctrl-\, a closed terminal, a shutdown).
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP}

// startStop catches a stop between "the new cell is stored" and Claude Code running, so the person always reads how that
// ended. Much of that time is spent in calls nobody can break off (the router token, the identity of the proxy), so the
// process ends right there. Every method works on nil: a cell that was stored before needs none of this.
type startStop struct {
	end func(status int) // says it and ends the process

	mu   sync.Mutex
	sig  chan os.Signal
	done chan struct{} // everything in sig has been looked at
	hold bool          // someone else answers a stop now: storeCell, or the start of Claude Code itself
	by   os.Signal
}

// catch begins. What comes before the first letGo waits for it.
func (g *startStop) catch() {
	sig, done := make(chan os.Signal, 1), make(chan struct{})
	g.mu.Lock()
	g.sig, g.done, g.hold = sig, done, true
	g.mu.Unlock()
	signal.Notify(sig, stopSignals...)
	go func() {
		defer close(done)
		for sg := range sig {
			g.mu.Lock()
			if g.by == nil {
				g.by = sg
			}
			g.check()
			g.mu.Unlock()
		}
	}()
}

func (g *startStop) check() {
	if g.by != nil && !g.hold {
		g.hold = true // once
		g.end(stopStatus(g.by))
	}
}

// letGo: from here on a stop ends the process at once, also one that waited.
func (g *startStop) letGo() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.sig != nil {
		g.hold = false
		g.check()
	}
	g.mu.Unlock()
}

// starting: Claude Code is being started; started answers for a stop now.
func (g *startStop) starting() {
	if g != nil {
		g.mu.Lock()
		g.hold = true
		g.mu.Unlock()
	}
}

// started gives the signals back. asked: a stop came while Claude Code was being started; it may not have reached it.
// Safe to call more than once (e.g. via defer on early return before Supervise).
func (g *startStop) started() (status int, asked bool) {
	if g == nil {
		return 0, false
	}
	g.mu.Lock()
	sig, done := g.sig, g.done
	g.sig = nil
	g.mu.Unlock()
	if sig == nil {
		return 0, false
	}
	signal.Stop(sig) // none is sent any more
	close(sig)
	<-done
	g.mu.Lock()
	by := g.by
	g.mu.Unlock()
	return stopStatus(by), by != nil
}

// stopStatus is the exit code of a program that this signal ended.
func stopStatus(sg os.Signal) int {
	if n, ok := sg.(syscall.Signal); ok {
		return 128 + int(n)
	}
	return 1
}
