package orchestrator

import (
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	codexAttachProxyKind = "codex-attach"
	grokAttachProxyKind  = "grok-attach"
)

// ActiveRecoveryHarnesses returns the exact closed allowlist of harnesses currently active
// for orchestrator after-restart recovery.
//
// Symmetry invariant (#3502 r2 C3(d)): every harness in this allowlist MUST BOTH write the
// `stopped` sentinel on `a4sx mesh cell stop` AND have an explicit user start command on
// develop that clears `stopped`:
//   - agy-attach:     `a4sx cell attach --harness agy-attach`
//   - claude-attach:  `a4sx cell attach`
//   - claude-desktop: `a4sx cell attach --harness claude-desktop`
//
// Upcoming v0.12.37 §38.4 / §41.I.3 harnesses (codex-cli in A1, codex-desktop in A2,
// grok-build in A3, cursor in A4) are intentionally NOT enabled here yet; each attach PR
// adds its harness atomically to recovery + `stop.go` sentinel + explicit user start CLI.
func ActiveRecoveryHarnesses() []string {
	return []string{
		cli.AgyAttachHarness,
		cli.CellAttachHarness,
		cli.ClaudeDesktopHarness,
		cli.OpenCodeHarness,
		cli.CursorHarness,
		cli.CodexHarness,
		cli.ChatGPTHarness,
		cli.GrokHarness,
	}
}

// NormalizeBoundHarness validates a harness value from bindings.json against the
// closed allowlist of orchestrator-recoverable harnesses (push-attached agy-attach and
// claude-attach, plus durable pull-inbox mcp-attach harnesses: claude-desktop, opencode,
// cursor, codex, chatgpt, grok, and generic mcp-attach). Unknown or empty names fail closed.
func NormalizeBoundHarness(harness string) (string, bool) {
	switch strings.TrimSpace(harness) {
	case cli.AgyAttachHarness:
		return cli.AgyAttachHarness, true
	case cli.CellAttachHarness:
		return cli.CellAttachHarness, true
	case cli.ClaudeDesktopHarness:
		return cli.ClaudeDesktopHarness, true
	case cli.OpenCodeHarness:
		return cli.OpenCodeHarness, true
	case cli.CursorHarness:
		return cli.CursorHarness, true
	case cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness:
		return cli.CodexHarness, true
	case cli.ChatGPTHarness:
		return cli.ChatGPTHarness, true
	case cli.GrokHarness, cli.GrokBuildHarness:
		return cli.GrokHarness, true
	default:
		return "", false
	}
}

// ResolveBoundProxyKind resolves the runtime proxy_kind for a normalized bound harness.
// When proxyKind is omitted in bindings.json, it defaults deterministically per harness:
//   - agy-attach -> agy-attach (push)
//   - claude-attach -> claude-attach (push)
//   - claude-desktop, opencode, cursor, codex, chatgpt, grok, mcp-attach -> mcp-attach (durable pull-inbox)
//
// Incompatible or unknown explicit proxy_kind values fail closed.
func ResolveBoundProxyKind(harness, proxyKind string) (string, bool) {
	h, ok := NormalizeBoundHarness(harness)
	if !ok {
		return "", false
	}
	pk := strings.TrimSpace(proxyKind)
	if pk == "mcp_attach" {
		pk = cli.MCPAttachHarness
	}
	switch h {
	case cli.AgyAttachHarness:
		if pk == "" || pk == cli.AgyAttachHarness {
			return cli.AgyAttachHarness, true
		}
	case cli.CellAttachHarness:
		if pk == "" || pk == cli.CellAttachHarness {
			return cli.CellAttachHarness, true
		}
	case cli.ClaudeDesktopHarness, cli.OpenCodeHarness, cli.CursorHarness,
		cli.CodexHarness, cli.ChatGPTHarness, cli.GrokHarness:
		if pk == "" || pk == cli.MCPAttachHarness {
			return cli.MCPAttachHarness, true
		}
	}
	return "", false
}

// isSessionAttachedProxyKind reports whether proxyKind is a push-attached proxy
// that MUST NOT be recovered without a live host session in sessions.json (C5: no ghost presence).
func isSessionAttachedProxyKind(proxyKind string) bool {
	switch strings.TrimSpace(proxyKind) {
	case cli.AgyAttachHarness, cli.CellAttachHarness, codexAttachProxyKind, grokAttachProxyKind:
		return true
	default:
		return false
	}
}

func hasLiveSession(sessions *ccattach.Sessions, sid string) bool {
	if sessions == nil || sid == "" {
		return false
	}
	for _, r := range sessions.Regs {
		if ccattach.RegSID(r) == sid && ccattach.Live(ccattach.RegPid(r), ccattach.RegStart(r)) {
			return true
		}
	}
	return false
}

// DiscoverBoundTargets inspects attachDir's bindings.json (defaulting to ccattach.Root()
// when attachDir is empty) and returns deterministic autostart Targets for bound cells
// whose latest binding:
//  1. has a valid session_id and instance_id,
//  2. names an explicitly supported v0.12.37 §38.4 / §41.I.3 harness with a valid proxy_kind,
//  3. explicitly opts in via `"comes_back_after_restart": true` (T7 Option A: legacy or
//     omitted bindings default to false so durable pull-inbox cells never silently recover), and
//  4. for push-attached proxy kinds (agy-attach, claude-attach, codex-attach, grok-attach),
//     has a LIVE host session in sessions.json (C5: never publish ghost presence); durable
//     mcp-attach harnesses (claude-desktop, codex-desktop, cursor, or pull-mode codex-cli /
//     grok-build) recover without a live host session when comes_back_after_restart is true
//     and no `stopped` sentinel is present.
//
// Multiple sessions referencing the same instance_id resolve by highest seq, tie-breaking
// equal seq by highest session_id (identical to attachcmd.latestBound).
// Cells with an explicit `stopped` sentinel are still returned so the Supervisor
// reports them as StatusStoppedByUser and never restarts them.
func DiscoverBoundTargets(attachDir string) []Target {
	dir := strings.TrimSpace(attachDir)
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir == "" {
		return nil
	}
	b := ccattach.ReadBindings(dir)
	if b == nil || len(b.Sessions) == 0 {
		return nil
	}
	sessions := ccattach.ReadSessions(dir)

	type latestBinding struct {
		sid   string
		seq   int
		entry cli.Obj
	}
	latestByIID := make(map[string]latestBinding, len(b.Sessions))
	for _, kv := range b.Sessions {
		sid := kv.K
		if !ccattach.IDRE.MatchString(sid) {
			continue
		}
		entry, ok := kv.V.(cli.Obj)
		if !ok {
			continue
		}
		iid := strings.TrimSpace(cli.GetStr(entry, "instance_id"))
		if !ccattach.IIDRE.MatchString(iid) {
			continue
		}
		seq, _ := getIntField(entry, "seq")
		if prev, exists := latestByIID[iid]; exists {
			if prev.seq > seq || (prev.seq == seq && prev.sid > sid) {
				continue
			}
		}
		latestByIID[iid] = latestBinding{sid: sid, seq: seq, entry: entry}
	}
	if len(latestByIID) == 0 {
		return nil
	}

	iids := make([]string, 0, len(latestByIID))
	for iid := range latestByIID {
		iids = append(iids, iid)
	}
	sort.Strings(iids)

	out := make([]Target, 0, len(iids))
	for _, iid := range iids {
		lb := latestByIID[iid]
		h, ok := NormalizeBoundHarness(cli.GetStr(lb.entry, "harness"))
		if !ok {
			continue
		}
		pk, ok := ResolveBoundProxyKind(h, cli.GetStr(lb.entry, "proxy_kind"))
		if !ok {
			continue
		}
		comesBack, hasFlag := getBoolField(lb.entry, "comes_back_after_restart")
		if !hasFlag || !comesBack {
			continue
		}
		if isSessionAttachedProxyKind(pk) && !hasLiveSession(sessions, lb.sid) {
			continue
		}
		out = append(out, Target{
			InstanceID:   iid,
			CellName:     strings.TrimSpace(cli.GetStr(lb.entry, "cell")),
			Harness:      h,
			ProxyKind:    pk,
			AttachDir:    attachDir,
			Autostart:    true,
			FromBindings: true,
		})
	}
	return out
}

// BoundTargetCurrentSpec re-reads bindings.json for target.InstanceID and returns
// the current canonical (harness, proxyKind, true) ONLY when the latest binding names
// a supported recoverable harness with a valid proxy_kind AND has comes_back_after_restart == true.
func BoundTargetCurrentSpec(target Target) (string, string, bool) {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return "", "", false
	}
	dir := strings.TrimSpace(target.AttachDir)
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir == "" {
		return "", "", false
	}
	b := ccattach.ReadBindings(dir)
	if b == nil || len(b.Sessions) == 0 {
		return "", "", false
	}
	bestSID := ""
	bestSeq := -1
	var bestEntry cli.Obj
	for _, kv := range b.Sessions {
		if !ccattach.IDRE.MatchString(kv.K) {
			continue
		}
		entry, ok := kv.V.(cli.Obj)
		if !ok || strings.TrimSpace(cli.GetStr(entry, "instance_id")) != target.InstanceID {
			continue
		}
		seq, _ := getIntField(entry, "seq")
		if bestSID == "" || seq > bestSeq || (seq == bestSeq && kv.K > bestSID) {
			bestSID = kv.K
			bestSeq = seq
			bestEntry = entry
		}
	}
	if bestSID == "" {
		return "", "", false
	}
	h, ok := NormalizeBoundHarness(cli.GetStr(bestEntry, "harness"))
	if !ok {
		return "", "", false
	}
	pk, ok := ResolveBoundProxyKind(h, cli.GetStr(bestEntry, "proxy_kind"))
	if !ok {
		return "", "", false
	}
	cb, ok := getBoolField(bestEntry, "comes_back_after_restart")
	if !ok || !cb {
		return "", "", false
	}
	return h, pk, true
}

// IsBoundTargetAutostartEnabled re-reads bindings.json for target.InstanceID on each
// supervisor tick (C2) and returns true ONLY when the latest binding is a supported
// harness with comes_back_after_restart == true.
func IsBoundTargetAutostartEnabled(target Target) bool {
	_, _, ok := BoundTargetCurrentSpec(target)
	return ok
}

// ApplyBoundAutostart marks target as bindings-backed (C2: bindings.json is the sole
// source of comes_back_after_restart) and synchronizes its Autostart, Harness, and ProxyKind
// fields from bindings.json (using target.AttachDir when attachDir is empty).
func ApplyBoundAutostart(target *Target, attachDir string) {
	if target == nil {
		return
	}
	if strings.TrimSpace(attachDir) != "" {
		target.AttachDir = attachDir
	}
	target.FromBindings = true
	if curHarness, curProxyKind, ok := BoundTargetCurrentSpec(*target); ok {
		target.Harness = curHarness
		target.ProxyKind = curProxyKind
		target.Autostart = true
	} else {
		target.Autostart = false
	}
}

// HasLiveSessionForTarget acquires attach.lock and verifies whether the latest binding for
// target.InstanceID is still a supported recoverable harness with a live host session in
// sessions.json (C5 + Blocker 1: prevents ghost presence and stale-harness respawn).
func HasLiveSessionForTarget(target Target) bool {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return false
	}
	dir := strings.TrimSpace(target.AttachDir)
	if dir == "" {
		dir = ccattach.Root()
	}
	if dir == "" {
		return false
	}
	lk, err := ccattach.Lock(dir, 2*time.Second)
	if err != nil {
		return false
	}
	defer lk.Unlock()
	b := ccattach.ReadBindings(dir)
	if b == nil || len(b.Sessions) == 0 {
		return false
	}
	bestSID := ""
	bestSeq := -1
	var bestEntry cli.Obj
	for _, kv := range b.Sessions {
		if !ccattach.IDRE.MatchString(kv.K) {
			continue
		}
		entry, ok := kv.V.(cli.Obj)
		if !ok || strings.TrimSpace(cli.GetStr(entry, "instance_id")) != target.InstanceID {
			continue
		}
		seq, _ := getIntField(entry, "seq")
		if bestSID == "" || seq > bestSeq || (seq == bestSeq && kv.K > bestSID) {
			bestSID = kv.K
			bestSeq = seq
			bestEntry = entry
		}
	}
	if bestSID == "" {
		return false
	}
	h, ok := NormalizeBoundHarness(cli.GetStr(bestEntry, "harness"))
	if !ok {
		return false
	}
	if _, ok := ResolveBoundProxyKind(h, cli.GetStr(bestEntry, "proxy_kind")); !ok {
		return false
	}
	return hasLiveSession(ccattach.ReadSessions(dir), bestSID)
}
