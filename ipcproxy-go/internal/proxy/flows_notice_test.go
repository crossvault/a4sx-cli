package proxy

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func writeFlowsRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pf.Replace(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func countProxyLogEvent(t *testing.T, stateDir, evName string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "proxy.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		if m, ok := pyjson.LoadsObject([]byte(line)); ok && m["ev"] == evName {
			count++
		}
	}
	return count
}

func readFlowsBadNt(p *Proxy) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.flowsBadNt
}

func connectAttachWatcher(t *testing.T, f *attachFixture) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.ep.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte("GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + f.ep.token +
		"\r\nX-A4sx-Host: " + f.host + "\r\nX-A4sx-Watch-Origin: plugin\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("watch status = %q err=%v", status, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.ep.watcher("s1") == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.ep.watcher("s1") == nil {
		t.Fatal("watcher did not register in time")
	}
	return conn, br
}

func TestFlowsStateNoticeRetriesAfterFailedDelivery_ClaudeAttach(t *testing.T) {
	oldPipeOn := attachPipeOn
	attachPipeOn = func() bool { return false }
	t.Cleanup(func() { attachPipeOn = oldPipeOn })

	clk := newFakeClock()
	f := newAttachFixture(t)
	p := f.p
	p.nowFunc = clk.Now
	p.syncWanted = make(chan struct{}, 1)
	p.sup = newSupervisor()
	p.testSpawnMirror = func(string, string) *Mirror { return nil }
	flowsPath := filepath.Join(t.TempDir(), "flows.json")
	writeFlowsRaw(t, flowsPath, []byte("{broken json"))
	p.flows = NewFlowSource(p, flowsPath, nil)
	p.harnessOn.Store(true)

	// 1. Missing noteSock on mirror-using harness: must NOT mark flowsBadNt.
	p.flowsStateNotice()
	if got := readFlowsBadNt(p); got != "" {
		t.Fatalf("after missing noteSock: flowsBadNt = %q, want empty", got)
	}
	if n := countProxyLogEvent(t, p.State, "flows_notice"); n != 0 {
		t.Fatalf("after missing noteSock: flows_notice count = %d, want 0", n)
	}

	// 2. noteSock set, but no watcher attached yet (Deliver returns false): must NOT mark flowsBadNt.
	p.mu.Lock()
	p.noteSock = "/note/sock"
	p.mu.Unlock()
	p.flowsStateNotice()
	if got := readFlowsBadNt(p); got != "" {
		t.Fatalf("after failed Deliver (no watcher): flowsBadNt = %q, want empty", got)
	}
	if n := countProxyLogEvent(t, p.State, "flows_notice"); n != 0 {
		t.Fatalf("after failed Deliver (no watcher): flows_notice count = %d, want 0", n)
	}

	// 3. Connect watcher -> still inside 5s backoff at +4s, then at +5s CheckFlows delivers broken-rules notice ONCE.
	conn, br := connectAttachWatcher(t, f)
	clk.Advance(4 * time.Second)
	p.CheckFlows()
	if n := countProxyLogEvent(t, p.State, "flows_notice"); n != 0 {
		t.Fatalf("at +4s (inside 5s backoff): flows_notice count = %d, want 0", n)
	}
	clk.Advance(1 * time.Second)
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "invalid" {
		t.Fatalf("after successful Deliver: flowsBadNt = %q, want invalid", got)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("expected flows notice on watcher: %v", err)
	}
	msg, ok := pyjson.LoadsObject([]byte(line))
	if !ok || msg["type"] != "a4sx.notice" || !strings.Contains(pyStr(msg["text"]), FlowsInvalidText) {
		t.Fatalf("unexpected watcher notice: %s", line)
	}
	if n := countProxyLogEvent(t, p.State, "flows_notice"); n != 1 {
		t.Fatalf("after successful Deliver: flows_notice count = %d, want 1", n)
	}

	// 4. Subsequent CheckFlows / flowsStateNotice while same error persists must NOT spam.
	clk.Advance(60 * time.Second)
	p.CheckFlows()
	p.flowsStateNotice()
	if n := countProxyLogEvent(t, p.State, "flows_notice"); n != 1 {
		t.Fatalf("after repeat calls: flows_notice count = %d, want 1", n)
	}
	_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if extra, err := br.ReadString('\n'); err == nil {
		t.Fatalf("unexpected duplicate watcher notice: %s", extra)
	}
}

func TestFlowsStateNoticeUncertainStaysMarked_ClaudeAttachPipe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fail     string
		wantBad  string
		wantLogN int
	}{
		{name: "definite_open_failure_retries", fail: "open", wantBad: "", wantLogN: 0},
		{name: "uncertain_handed_stays_marked", fail: "handed", wantBad: "invalid", wantLogN: 0},
		{name: "success_marks_and_logs", fail: "", wantBad: "invalid", wantLogN: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock()
			f := newPipeFixture(t)
			f.bound(t, boundOpts{perm: "default"})
			f.fp.fail = tc.fail
			p := f.p
			p.mu.Lock()
			p.nowFunc = clk.Now
			p.noteSock = "/note/sock"
			p.mu.Unlock()
			flowsPath := filepath.Join(t.TempDir(), "flows.json")
			writeFlowsRaw(t, flowsPath, []byte("{bad"))
			p.flows = NewFlowSource(p, flowsPath, nil)
			p.harnessOn.Store(true)

			p.flowsStateNotice()
			if got := readFlowsBadNt(p); got != tc.wantBad {
				t.Fatalf("fail=%q: flowsBadNt = %q, want %q", tc.fail, got, tc.wantBad)
			}
			if got := countProxyLogEvent(t, p.State, "flows_notice"); got != tc.wantLogN {
				t.Fatalf("fail=%q: flows_notice count = %d, want %d", tc.fail, got, tc.wantLogN)
			}
			// For definite open failure, recovering the pipe delivers once after the 5s backoff expires.
			if tc.fail == "open" {
				f.fp.mu.Lock()
				f.fp.fail = ""
				f.fp.mu.Unlock()
				clk.Advance(flowsNoticeBackoffInit)
				p.flowsStateNotice()
				p.flowsStateNotice()
				if got := readFlowsBadNt(p); got != "invalid" {
					t.Fatalf("after recovery: flowsBadNt = %q, want invalid", got)
				}
				if got := countProxyLogEvent(t, p.State, "flows_notice"); got != 1 {
					t.Fatalf("after recovery: flows_notice count = %d, want 1", got)
				}
			}
		})
	}
}

func TestFlowsStateNoticeRetriesAfterFailedDelivery_MCPAndAgyAttach(t *testing.T) {
	t.Run("mcp_attach_without_noteSock", func(t *testing.T) {
		clk := newFakeClock()
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{not valid json"))
		f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.nowFunc = clk.Now
		p.noteSock = ""
		p.harnessOn.Store(true)

		// Endpoint temporarily absent -> Deliver fails -> flowsBadNt MUST remain empty.
		p.mu.Lock()
		savedEP := p.mcpAttachEP
		p.mcpAttachEP = nil
		p.mu.Unlock()
		p.flowsStateNotice()
		if got := readFlowsBadNt(p); got != "" {
			t.Fatalf("after failed mcp-attach Deliver: flowsBadNt = %q, want empty", got)
		}
		if ns := savedEP.snapshotNotices(); len(ns) != 0 {
			t.Fatalf("unexpected notices on failed deliver: %v", ns)
		}

		// Endpoint becomes available -> next CheckFlows after 5s backoff delivers ONCE without noteSock.
		p.mu.Lock()
		p.mcpAttachEP = savedEP
		p.mu.Unlock()
		clk.Advance(flowsNoticeBackoffInit)
		p.CheckFlows()
		if got := readFlowsBadNt(p); got != "invalid" {
			t.Fatalf("after mcp-attach Deliver: flowsBadNt = %q, want invalid", got)
		}
		if ns := savedEP.snapshotNotices(); len(ns) != 1 {
			t.Fatalf("after mcp-attach Deliver: notices = %d, want 1", len(ns))
		}
		// Further calls while error persists do NOT spam.
		clk.Advance(60 * time.Second)
		p.CheckFlows()
		p.flowsStateNotice()
		if ns := savedEP.snapshotNotices(); len(ns) != 1 {
			t.Fatalf("after repeat mcp-attach calls: notices = %d, want 1", len(ns))
		}
	})

	t.Run("agy_attach_without_noteSock", func(t *testing.T) {
		clk := newFakeClock()
		f := newAgyFixture(t, false) // initially unbound -> Deliver returns false
		p := f.p
		p.nowFunc = clk.Now
		p.syncWanted = make(chan struct{}, 1)
		p.sup = newSupervisor()
		p.noteSock = ""
		p.harnessOn.Store(true)
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{not valid json"))
		p.flows = NewFlowSource(p, flowsPath, nil)

		// Unbound agy-attach -> Deliver returns false -> flowsBadNt MUST remain empty.
		p.flowsStateNotice()
		if got := readFlowsBadNt(p); got != "" {
			t.Fatalf("after failed agy-attach Deliver: flowsBadNt = %q, want empty", got)
		}
		if ns := f.ep.snapshotNotices(); len(ns) != 0 {
			t.Fatalf("unexpected notices while unbound: %v", ns)
		}

		// Bind conversation -> next CheckFlows after 5s backoff delivers ONCE without noteSock.
		bindTo(t, f.dir, agyTestConvID, agyTestIID, 2)
		clk.Advance(flowsNoticeBackoffInit)
		p.CheckFlows()
		if got := readFlowsBadNt(p); got != "invalid" {
			t.Fatalf("after agy-attach Deliver: flowsBadNt = %q, want invalid", got)
		}
		if ns := f.ep.snapshotNotices(); len(ns) != 1 {
			t.Fatalf("after agy-attach Deliver: notices = %d, want 1", len(ns))
		}
		// Further calls while error persists do NOT spam.
		clk.Advance(60 * time.Second)
		p.CheckFlows()
		p.flowsStateNotice()
		if ns := f.ep.snapshotNotices(); len(ns) != 1 {
			t.Fatalf("after repeat agy-attach calls: notices = %d, want 1", len(ns))
		}
	})
}

func TestFlowsStateNoticeResetsOnFixAndStateChange(t *testing.T) {
	clk := newFakeClock()
	dir := t.TempDir()
	flowsPath := filepath.Join(dir, "flows.json")
	writeFlowsRaw(t, flowsPath, []byte("{invalid-1"))
	f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
	p := f.p
	p.nowFunc = clk.Now
	p.noteSock = ""
	p.harnessOn.Store(true)

	// 1. First broken state ("invalid") -> 1 notice.
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "invalid" {
		t.Fatalf("step 1: flowsBadNt = %q, want invalid", got)
	}
	if ns := f.ep.snapshotNotices(); len(ns) != 1 {
		t.Fatalf("step 1: notices = %d, want 1", len(ns))
	}

	// 2. Fix rules file -> flowsBadNt clears to "".
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
	}, nil)
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "" {
		t.Fatalf("step 2 (fixed): flowsBadNt = %q, want empty", got)
	}
	if ns := f.ep.snapshotNotices(); len(ns) != 1 {
		t.Fatalf("step 2 (fixed): notices = %d, want 1", len(ns))
	}

	// 3. Break again ("invalid") -> delivers a 2nd notice, then deduplicates.
	writeFlowsRaw(t, flowsPath, []byte("{invalid-2"))
	p.CheckFlows()
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "invalid" {
		t.Fatalf("step 3 (re-broken): flowsBadNt = %q, want invalid", got)
	}
	if ns := f.ep.snapshotNotices(); len(ns) != 2 {
		t.Fatalf("step 3 (re-broken): notices = %d, want 2", len(ns))
	}

	// 4. Transition directly from "invalid" to "too_big" -> delivers a 3rd notice, then deduplicates.
	writeFlowsRaw(t, flowsPath, bytes.Repeat([]byte(" "), MaxFlowsBytes+64))
	p.CheckFlows()
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "too_big" {
		t.Fatalf("step 4 (too_big): flowsBadNt = %q, want too_big", got)
	}
	ns := f.ep.snapshotNotices()
	if len(ns) != 3 {
		t.Fatalf("step 4 (too_big): notices = %d, want 3", len(ns))
	}
	lastNotice, _ := ns[2].(pyjson.Obj)
	lastText, _ := lastNotice.Get("text")
	if !strings.Contains(pyStr(lastText), "MiB") {
		t.Fatalf("step 4 (too_big): notice text = %v, want MiB limit message", lastText)
	}

	// 5. Transition "too_big" -> "invalid" while endpoint is temporarily unavailable -> retries after 5s backoff.
	writeFlowsRaw(t, flowsPath, []byte("{invalid-3"))
	p.mu.Lock()
	savedEP := p.mcpAttachEP
	p.mcpAttachEP = nil
	p.mu.Unlock()
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "" {
		t.Fatalf("step 5 (failed state-change deliver): flowsBadNt = %q, want empty", got)
	}
	p.mu.Lock()
	p.mcpAttachEP = savedEP
	p.mu.Unlock()
	clk.Advance(flowsNoticeBackoffInit)
	p.CheckFlows()
	p.CheckFlows()
	if got := readFlowsBadNt(p); got != "invalid" {
		t.Fatalf("step 5 (recovered): flowsBadNt = %q, want invalid", got)
	}
	if ns := savedEP.snapshotNotices(); len(ns) != 4 {
		t.Fatalf("step 5 (recovered): notices = %d, want 4", len(ns))
	}
}

func TestFlowsStateNoticeBackoffScheduleAndResets(t *testing.T) {
	t.Run("exponential_backoff_300s_schedule", func(t *testing.T) {
		clk := newFakeClock()
		t0 := clk.Now()
		f := newPipeFixture(t)
		pipeRetryDelays = nil // testing CheckFlows backoff schedule, not per-delivery pipe retry
		f.bound(t, boundOpts{perm: "default"})
		f.fp.fail = "open"
		var attempts []int
		origSend := attachPipeSend
		attachPipeSend = func(path string, pid int, token func() string, needToken bool, line []byte) error {
			attempts = append(attempts, int(clk.Now().Sub(t0)/time.Second))
			return origSend(path, pid, token, needToken, line)
		}

		p := f.p
		p.mu.Lock()
		p.nowFunc = clk.Now
		p.noteSock = "/note/sock"
		p.mu.Unlock()
		p.syncWanted = make(chan struct{}, 1)
		p.sup = newSupervisor()
		p.testSpawnMirror = func(string, string) *Mirror { return nil }
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{broken-backoff"))
		p.flows = NewFlowSource(p, flowsPath, nil)
		p.harnessOn.Store(true)

		// Tick every 1s for 5 minutes (300 ticks) while delivery keeps failing.
		for sec := 0; sec < 300; sec++ {
			if sec > 0 {
				clk.Advance(time.Second)
			}
			p.CheckFlows()
		}

		want := []int{0, 5, 15, 35, 75, 135, 195, 255}
		if !reflect.DeepEqual(attempts, want) {
			t.Fatalf("backoff attempt schedule (300x 1s ticks) = %v, want %v", attempts, want)
		}
		if got := readFlowsBadNt(p); got != "" {
			t.Fatalf("flowsBadNt after failed backoff run = %q, want empty", got)
		}
	})

	t.Run("instant_reset_on_state_change", func(t *testing.T) {
		clk := newFakeClock()
		t0 := clk.Now()
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{broken-1"))
		f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.mu.Lock()
		p.nowFunc = clk.Now
		p.mcpAttachEP = nil // force definite Deliver failure
		p.mu.Unlock()
		p.harnessOn.Store(true)

		dropsBefore := func() int { return countProxyLogEvent(t, p.State, "drop") }
		// Fail at t=0 (delay=5s) and t=5s (delay=10s -> next retry would be t=15s).
		p.CheckFlows()
		clk.Advance(5 * time.Second)
		p.CheckFlows()
		if got := dropsBefore(); got != 2 {
			t.Fatalf("drops after t=0 and t=5s = %d, want 2", got)
		}

		// At t=6s (inside 10s backoff), state changes invalid -> too_big: must retry immediately!
		clk.Advance(1 * time.Second)
		writeFlowsRaw(t, flowsPath, bytes.Repeat([]byte(" "), MaxFlowsBytes+64))
		p.CheckFlows()
		if got := dropsBefore(); got != 3 {
			t.Fatalf("drops at t=6s after state change = %d, want 3 (immediate retry)", got)
		}
		// Next delay must have reset back to 5s (blocked at +4s -> t=10s, retries at +5s -> t=11s).
		clk.Advance(4 * time.Second)
		p.CheckFlows()
		if got := dropsBefore(); got != 3 {
			t.Fatalf("drops at t=%ds (inside reset 5s backoff) = %d, want 3", int(clk.Now().Sub(t0)/time.Second), got)
		}
		clk.Advance(1 * time.Second)
		p.CheckFlows()
		if got := dropsBefore(); got != 4 {
			t.Fatalf("drops at t=%ds (after reset 5s backoff) = %d, want 4", int(clk.Now().Sub(t0)/time.Second), got)
		}
	})

	t.Run("instant_reset_on_valid_then_broken", func(t *testing.T) {
		clk := newFakeClock()
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{broken-1"))
		f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.mu.Lock()
		p.nowFunc = clk.Now
		p.mcpAttachEP = nil
		p.mu.Unlock()
		p.harnessOn.Store(true)

		// Fail at t=0 (5s) and t=5s (10s -> next retry would be t=15s).
		p.CheckFlows()
		clk.Advance(5 * time.Second)
		p.CheckFlows()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 2 {
			t.Fatalf("drops after 2 failures = %d, want 2", got)
		}

		// At t=6s, rules file becomes valid -> clears backoff.
		clk.Advance(1 * time.Second)
		writeFlowsJSON(t, flowsPath, []map[string]any{
			{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		}, nil)
		p.CheckFlows()

		// At t=7s, rules file breaks again -> must retry immediately with delay reset back to 5s.
		clk.Advance(1 * time.Second)
		writeFlowsRaw(t, flowsPath, []byte("{broken-2"))
		p.CheckFlows()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 3 {
			t.Fatalf("drops at t=7s after valid->broken = %d, want 3 (immediate retry)", got)
		}
		clk.Advance(4 * time.Second)
		p.CheckFlows()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 3 {
			t.Fatalf("drops at t=11s (inside reset 5s backoff) = %d, want 3", got)
		}
		clk.Advance(1 * time.Second)
		p.CheckFlows()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 4 {
			t.Fatalf("drops at t=12s (after reset 5s backoff) = %d, want 4", got)
		}
	})

	t.Run("instant_reset_on_noteSock_appearing", func(t *testing.T) {
		// Case A: non-mirror harness failed while noteSock == ""; noteSock appearing resets backoff immediately.
		clk := newFakeClock()
		flowsPath := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPath, []byte("{broken-sock"))
		f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.mu.Lock()
		p.nowFunc = clk.Now
		p.noteSock = ""
		p.mcpAttachEP = nil
		p.mu.Unlock()
		p.harnessOn.Store(true)

		// Fail at t=0 (5s) and t=5s (10s -> next retry would be t=15s).
		p.flowsStateNotice()
		clk.Advance(5 * time.Second)
		p.flowsStateNotice()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 2 {
			t.Fatalf("Case A drops after 2 failures = %d, want 2", got)
		}

		// At t=6s (inside 10s backoff), noteSock transitions "" -> non-empty: immediate retry + 5s reset.
		clk.Advance(1 * time.Second)
		p.mu.Lock()
		p.noteSock = "/note/sock"
		p.mu.Unlock()
		p.flowsStateNotice()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 3 {
			t.Fatalf("Case A drops at t=6s after noteSock appeared = %d, want 3 (immediate retry)", got)
		}
		clk.Advance(4 * time.Second)
		p.flowsStateNotice()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 3 {
			t.Fatalf("Case A drops at t=10s (inside reset 5s backoff) = %d, want 3", got)
		}
		clk.Advance(1 * time.Second)
		p.flowsStateNotice()
		if got := countProxyLogEvent(t, p.State, "drop"); got != 4 {
			t.Fatalf("Case A drops at t=11s (after reset 5s backoff) = %d, want 4", got)
		}

		// Case B: mirror-using harness (claude-attach) in 10s backoff loses noteSock then noteSock appears again.
		clkB := newFakeClock()
		fB := newPipeFixture(t)
		fB.bound(t, boundOpts{perm: "default"})
		fB.fp.fail = "open"
		pB := fB.p
		pB.mu.Lock()
		pB.nowFunc = clkB.Now
		pB.noteSock = "/note/sock-1"
		pB.mu.Unlock()
		flowsPathB := filepath.Join(t.TempDir(), "flows.json")
		writeFlowsRaw(t, flowsPathB, []byte("{broken-sock-b"))
		pB.flows = NewFlowSource(pB, flowsPathB, nil)
		pB.harnessOn.Store(true)

		// Fail at t=0 (5s) and t=5s (10s -> next retry would be t=15s).
		pB.flowsStateNotice()
		clkB.Advance(5 * time.Second)
		pB.flowsStateNotice()
		if got := countProxyLogEvent(t, pB.State, "drop"); got != 2 {
			t.Fatalf("Case B drops after 2 failures = %d, want 2", got)
		}
		// At t=6s noteSock is empty, then at t=7s noteSock appears -> immediate retry + 5s reset.
		clkB.Advance(1 * time.Second)
		pB.mu.Lock()
		pB.noteSock = ""
		pB.mu.Unlock()
		pB.flowsStateNotice()
		clkB.Advance(1 * time.Second)
		pB.mu.Lock()
		pB.noteSock = "/note/sock-2"
		pB.mu.Unlock()
		pB.flowsStateNotice()
		if got := countProxyLogEvent(t, pB.State, "drop"); got != 3 {
			t.Fatalf("Case B drops at t=7s after noteSock reappeared = %d, want 3 (immediate retry)", got)
		}
		clkB.Advance(4 * time.Second)
		pB.flowsStateNotice()
		if got := countProxyLogEvent(t, pB.State, "drop"); got != 3 {
			t.Fatalf("Case B drops at t=11s (inside reset 5s backoff) = %d, want 3", got)
		}
		clkB.Advance(1 * time.Second)
		pB.flowsStateNotice()
		if got := countProxyLogEvent(t, pB.State, "drop"); got != 4 {
			t.Fatalf("Case B drops at t=12s (after reset 5s backoff) = %d, want 4", got)
		}
	})
}

func TestFlowsStateNoticeConcurrentNoRaceNoLockAcrossDeliver(t *testing.T) {
	// Verify that concurrent CheckFlows / flowsStateNotice calls never race and never hold p.mu
	// across Deliver (Deliver itself acquires p.mu via mcpAttachEndpoint; holding p.mu would deadlock).
	clk := newFakeClock()
	dir := t.TempDir()
	flowsPath := filepath.Join(dir, "flows.json")
	writeFlowsRaw(t, flowsPath, []byte("{broken"))
	f, _ := newFullMCPFixture(t, "claude-desktop", flowsPath)
	p := f.p
	p.nowFunc = clk.Now
	p.noteSock = ""
	p.harnessOn.Store(true)
	savedEP := f.ep

	var wg sync.WaitGroup
	const workers = 8
	const iters = 40
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				switch (id + i) % 3 {
				case 0:
					p.CheckFlows()
				case 1:
					clk.Advance(time.Second)
					p.flowsStateNotice()
				case 2:
					p.mu.Lock()
					if i%2 == 0 {
						p.mcpAttachEP = nil
					} else {
						p.mcpAttachEP = savedEP
					}
					p.mu.Unlock()
					p.flowsStateNotice()
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if i%2 == 0 {
				writeFlowsRaw(t, flowsPath, []byte("{broken-concurrent"))
			} else {
				writeFlowsJSON(t, flowsPath, []map[string]any{
					{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
				}, nil)
			}
			p.CheckFlows()
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()

	// Restore valid endpoint + invalid flows file and verify clean single delivery after storm.
	p.mu.Lock()
	p.mcpAttachEP = savedEP
	p.flowsBadNt = ""
	p.resetFlowsRetryLocked()
	p.mu.Unlock()
	writeFlowsRaw(t, flowsPath, []byte("{broken-final"))
	p.flows.Poll(true)
	before := countProxyLogEvent(t, p.State, "flows_notice")
	p.CheckFlows()
	p.CheckFlows()
	after := countProxyLogEvent(t, p.State, "flows_notice")
	if after-before != 1 {
		t.Fatalf("post-storm flows_notice delta = %d, want 1", after-before)
	}
}
