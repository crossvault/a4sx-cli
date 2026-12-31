package mesh

import (
	"math"
	"time"
)

// ClockBackS is ipc_proxy.py MESH_CLOCK_BACK_S (§4.7): this much in total since a list was stored is a clock set back.
const ClockBackS = 5

// clockRoundS is MESH_CLOCK_ROUND_S: ... also where the clocks' floating-point seconds make it a little less.
const clockRoundS = 1e-6

// clockPair is this computer's clock and one that nobody sets and that keeps counting while the computer sleeps
// (bootClock), read together, in seconds.
type clockPair struct{ wall, boot float64 }

var clockStart = time.Now()

// monoClock stands in where a system has no such clock.
func monoClock() float64 { return time.Since(clockStart).Seconds() }

// readClocks is mesh_clocks. The wall clock is read between two readings of the other, again when they are apart: a
// freeze right there would put the pair off by its length.
func readClocks() clockPair {
	var c clockPair
	for i := 0; i < 5; i++ {
		b0 := bootClock()
		c.wall = float64(time.Now().UnixNano()) / 1e9
		if c.boot = bootClock(); c.boot-b0 < 0.5 {
			break
		}
	}
	return c
}

// clockBack is mesh_list_clock_back: by how many seconds this computer's clock is behind where it was when the list was
// stored, or 0 for an ordinary correction (less than ClockBackS in total). A list signed further ahead than any accepted
// one can be says the same, also where a sleep hid the step from clk.
func (l *RevocationList) clockBack() float64 {
	if l == nil {
		return 0
	}
	return l.clockBackAt(readClocks())
}

// clockBackAt is clockBack at the moment `now`.
func (l *RevocationList) clockBackAt(now clockPair) float64 {
	if l.clk != nil {
		if back := (l.clk.wall - l.clk.boot) - (now.wall - now.boot); back >= ClockBackS-clockRoundS {
			return back
		}
	}
	if ahead := float64(l.Iat) - now.wall; ahead >= SkewS+ClockBackS-clockRoundS {
		return ahead
	}
	return 0
}

// inForce is mesh_list_in_force: the list as every check reads it: itself, or a copy that has expired (Exp 0, the rest
// kept) while this computer's clock is behind (clockBack).
func (l *RevocationList) inForce() *RevocationList {
	if l.clockBack() == 0 {
		return l
	}
	c := *l
	c.Exp = 0
	return &c
}

// clockCheck is _clock_check (§4.7, a clock set back), on every control tick: every check already reads a held list as
// expired then (inForce); here a fresh one is fetched at once, once per step of the clock and at most once per
// poll_floor_s. A larger step leaves no list acceptable until the time is right again: that is said once, the lists are
// asked for only every revocations_every_s (revocationsLoop), and at once when the clock is back.
func (m *Mode) clockCheck() {
	now := time.Now()
	m.mu.Lock()
	back := 0.0
	for _, l := range m.lists {
		back = max(back, l.clockBack())
	}
	if back == 0 {
		was := m.clockBack != 0
		if was {
			m.clockBack, m.listAhead, m.clockNoticed, m.clockMintAt = 0, false, false, time.Time{}
		}
		m.mu.Unlock()
		if was {
			select {
			case m.revWake <- struct{}{}:
			default:
			}
		}
		return
	}
	fetch := (m.clockBack == 0 || math.Abs(back-m.clockBack) > ClockBackS) &&
		(m.clockFetchAt.IsZero() || now.Sub(m.clockFetchAt) >= m.dur("poll_floor_s"))
	if fetch {
		m.clockBack, m.clockFetchAt = back, now
	}
	m.mu.Unlock()
	if fetch {
		m.Host.Event("mesh_clock_back", "back_s", int64(back))
		if err := m.pollRevocations(0); err != nil {
			m.Host.Event("revocations_failed", "code", err.Error())
		}
	}
	m.mu.Lock()
	say := m.clockBack != 0 && m.listAhead && !m.clockNoticed && m.lists[m.MeshID].clockBack() > 0
	if say {
		m.clockNoticed = true
	}
	m.mu.Unlock()
	if say {
		m.Host.OnMeshLocalNotice("revocation_stale", ClockBackText, true)
	}
}

// clockWrong: no list is acceptable by this computer's clock since it was set back.
func (m *Mode) clockWrong() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clockBack != 0 && m.listAhead
}

// clockHoldMint: a refresh of the own token refused while the clock is behind isn't tried on every tick.
func (m *Mode) clockHoldMint(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockBack != 0 && m.mintNext.After(now) {
		m.clockMintAt = now.Add(m.dur("revocations_every_s"))
	}
}
