package mesh

import (
	"encoding/json"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Per-cell access-rule bits (§26.5), from this cell's point of view.
const (
	GrantOut            int64 = 1  // me -> peer message
	GrantIn             int64 = 2  // peer -> me message (attended / own member)
	GrantInNamed        int64 = 4  // peer -> me message while unattended (other member, R1)
	GrantReplyTo        int64 = 8  // me -> peer reply
	GrantReplyFrom      int64 = 16 // peer -> me reply
	GrantReplyFromNamed int64 = 32 // peer -> me reply while unattended (other member, R1)
	GrantLinkBits             = GrantOut | GrantIn | GrantReplyTo | GrantReplyFrom

	RulesPeersMax = 1000
	RulesValueMax = int64(1) << 31
)

var (
	RulePeerRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ConvIDRe   = regexp.MustCompile(`^[0-9A-Za-z]{16,32}$`)
)

// AccessRules is a validated §26.5 `rules` claim from a member token or registry response.
type AccessRules struct {
	Rev      *big.Int // policy_rev, any size (Python int)
	Attended bool
	Peers    map[string]int64 // 32-hex peer instance suffix (without "ins_") -> bitmask
}

// ParseAccessRules ports mesh_rules_ok: the `rules` claim of our OWN verified list (§26.5), checked: `v` 1, `sub`
// our own instance id, `policy_rev` an int >= 0, `attended` a bool, `peers` {32 hex: int bitmask in [0, 2^31)} for
// at most RulesPeersMax cells, never our own. Any violation gives (nil, false): the caller refuses every pair (fail
// closed). The rollback check (`policy_rev` lower than the last one accepted) is PolicyEngine.ApplyRules'.
func ParseAccessRules(raw map[string]any, ownIID string) (*AccessRules, bool) {
	if raw == nil || !pyEqualsOne(raw["v"]) {
		return nil, false
	}
	if sub, ok := raw["sub"].(string); !ok || sub != ownIID {
		return nil, false
	}
	rev, okRev := pyIntBig(raw["policy_rev"])
	if !okRev || rev.Sign() < 0 {
		return nil, false
	}
	att, okAtt := raw["attended"].(bool)
	if !okAtt {
		return nil, false
	}
	rawPeers, okPeers := raw["peers"].(map[string]any)
	if !okPeers || len(rawPeers) > RulesPeersMax {
		return nil, false
	}
	ownHex := ""
	if len(ownIID) >= 4 {
		ownHex = ownIID[4:]
	}
	peers := make(map[string]int64, len(rawPeers))
	for hexID, v := range rawPeers {
		if !RulePeerRe.MatchString(hexID) || hexID == ownHex {
			return nil, false
		}
		bits, ok := exactInt(v)
		if !ok || bits < 0 || bits >= RulesValueMax {
			return nil, false
		}
		peers[hexID] = bits
	}
	return &AccessRules{Rev: rev, Attended: att, Peers: peers}, true
}

// pyIntBig is a JSON integer of any size, as Python's json gives an int of any size (_mv_int): policy_rev may be
// 2^63 or more and still be accepted, as cli/ipc_proxy.py accepts it. A fraction or exponent (a Python float) or a
// bool is not one.
func pyIntBig(v any) (*big.Int, bool) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			return nil, false
		}
		n, ok := new(big.Int).SetString(s, 10)
		return n, ok
	case int:
		return big.NewInt(int64(x)), true
	case int64:
		return big.NewInt(x), true
	}
	return nil, false
}

// pyEqualsOne is Python's `x == 1` on a JSON value: the number 1 in any spelling (1, 1.0, 1e0) or true.
func pyEqualsOne(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 1
	case float64:
		return x == 1
	case int:
		return x == 1
	case int64:
		return x == 1
	}
	return false
}

// LaunchMode is how the a4sx launcher started this cell (spec mesh-registry v0.7 §26.7), as cli/ipc_proxy.py keeps it
// in MeshMode.launch_mode: both values, or nil when the launcher wrote none (or a malformed one).
type LaunchMode struct {
	PermissionBypass bool
	AutoAllowIPC     bool
}

// LaunchModeMax is the longest --mesh-launch-mode value mesh_parse_launch_mode takes (in characters).
const LaunchModeMax = 64

// ParseLaunchMode ports mesh_parse_launch_mode: `permission_bypass=0|1,auto_allow_ipc=0|1` (both keys exactly once,
// in either order) -> the mode, or (nil, false) when malformed. The launcher passes it via --mesh-launch-mode; a
// malformed value is a config error (EXIT_CONFIG) there, never "attended".
func ParseLaunchMode(v string) (*LaunchMode, bool) {
	if utf8.RuneCountInString(v) > LaunchModeMax {
		return nil, false
	}
	seen := map[string]bool{}
	var lm LaunchMode
	for _, part := range strings.Split(v, ",") {
		k, val, eq := strings.Cut(part, "=")
		if !eq || (k != "permission_bypass" && k != "auto_allow_ipc") || seen[k] || (val != "0" && val != "1") {
			return nil, false
		}
		seen[k] = true
		if k == "permission_bypass" {
			lm.PermissionBypass = val == "1"
		} else {
			lm.AutoAllowIPC = val == "1"
		}
	}
	if len(seen) != 2 {
		return nil, false
	}
	return &lm, true
}

// LaunchModeFromConfig ports MeshMode.__init__'s reading of the mesh config's `launch` object: a dict whose
// permission_bypass and auto_allow_ipc are both JSON booleans gives the mode; anything else gives nil (unattended).
func LaunchModeFromConfig(raw any) *LaunchMode {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	pb, ok1 := m["permission_bypass"].(bool)
	aa, ok2 := m["auto_allow_ipc"].(bool)
	if !ok1 || !ok2 {
		return nil
	}
	return &LaunchMode{PermissionBypass: pb, AutoAllowIPC: aa}
}

// MintValue is the mint body's `launch_mode` (MeshMode.mint_body, §4.4/§26.7): the dict, keys in Python's order.
// A nil mode sends none (the caller leaves `launch_mode` out of the body).
func (lm *LaunchMode) MintValue() pyjson.Obj {
	if lm == nil {
		return nil
	}
	return pyjson.Obj{{K: "permission_bypass", V: lm.PermissionBypass}, {K: "auto_allow_ipc", V: lm.AutoAllowIPC}}
}

// LaunchIsUnattended ports mesh_launch_unattended (§26.7, R1): a cell counts itself unattended unless the launcher
// wrote a launch mode with BOTH values false. No launch mode (nil) counts as unattended.
func LaunchIsUnattended(lm *LaunchMode) bool {
	return !(lm != nil && !lm.PermissionBypass && !lm.AutoAllowIPC)
}

// PeerHex strips the "ins_" prefix from an instance ID when valid (32 lowercase hex chars).
func PeerHex(instanceID string) (string, bool) {
	if !strings.HasPrefix(instanceID, "ins_") {
		return "", false
	}
	h := instanceID[4:]
	if !RulePeerRe.MatchString(h) {
		return "", false
	}
	return h, true
}

// GrantsDecision enforces §26.6 pair decisions under access rules (matching cli/ipc_proxy.py grants_decision).
func GrantsDecision(rules *AccessRules, launch *LaunchMode, peerHex string, senderMbrIsOwn bool, capName, direction string) bool {
	if rules == nil || (capName != "message" && capName != "reply") || (direction != "out" && direction != "in") {
		return false
	}
	bits := rules.Peers[peerHex]
	var need int64
	if direction == "out" {
		if capName == "message" {
			need = GrantOut
		} else {
			need = GrantReplyTo
		}
	} else {
		named := !senderMbrIsOwn && (LaunchIsUnattended(launch) || !rules.Attended)
		if capName == "message" {
			if named {
				need = GrantInNamed
			} else {
				need = GrantIn
			}
		} else {
			if named {
				need = GrantReplyFromNamed
			} else {
				need = GrantReplyFrom
			}
		}
	}
	return (bits & need) != 0
}

// GrantsRefusal returns "" when allowed, or the exact §26.6 refusal reason:
// "rules_unavailable", "unattended", or "not_granted".
func GrantsRefusal(rules *AccessRules, launch *LaunchMode, peerHex string, senderMbrIsOwn bool, capName, direction string) string {
	if rules == nil {
		return "rules_unavailable"
	}
	if GrantsDecision(rules, launch, peerHex, senderMbrIsOwn, capName, direction) {
		return ""
	}
	if direction == "in" {
		bits := rules.Peers[peerHex]
		plain := GrantIn
		if capName != "message" {
			plain = GrantReplyFrom
		}
		if (bits & plain) != 0 {
			return "unattended"
		}
	}
	return "not_granted"
}

// ReachSet captures who can message this cell (In) and whom this cell can message (Out).
type ReachSet struct {
	In  map[string]bool
	Out map[string]bool
}

// ReachDiff lists peers whose inbound/outbound reachability changed between two snapshots.
type ReachDiff struct {
	LostIn    []string
	LostOut   []string
	GainedIn  []string
	GainedOut []string
}

// Empty reports whether no reachability edges changed.
func (d ReachDiff) Empty() bool {
	return len(d.LostIn) == 0 && len(d.LostOut) == 0 && len(d.GainedIn) == 0 && len(d.GainedOut) == 0
}

// PolicyEngine tracks the active mesh policy state (preset vs access-rules) with monotonic revision enforcement.
// A lower rules revision fails closed (clears active rules and sets FailClosed=true) matching C10 conformance.
type PolicyEngine struct {
	OwnMeshID  string
	OwnInsID   string
	OwnMbrID   string
	LaunchMode *LaunchMode // nil: no launch mode from the launcher (counts as unattended, R1)

	Mode       string // "preset" or "rules"
	Preset     string // "open", "own", or "closed"
	Rules      *AccessRules
	HighestRev *big.Int // the highest policy_rev accepted; nil before the first
	FailClosed bool
}

// NewPolicyEngine initializes a PolicyEngine in preset mode (default "closed" until first signed list arrives).
func NewPolicyEngine(meshID, insID, mbrID string, launch *LaunchMode) *PolicyEngine {
	return &PolicyEngine{
		OwnMeshID:  meshID,
		OwnInsID:   insID,
		OwnMbrID:   mbrID,
		LaunchMode: launch,
		Mode:       "preset",
		Preset:     "closed",
	}
}

// ApplyRules installs a validated AccessRules update, failing closed on any revision rollback (rev < HighestRev).
// Returns (accepted, rolledBack).
func (pe *PolicyEngine) ApplyRules(r *AccessRules) (bool, bool) {
	if r == nil || r.Rev == nil {
		pe.Mode = "rules"
		pe.Rules = nil
		pe.FailClosed = true
		return false, false
	}
	if pe.HighestRev != nil && r.Rev.Cmp(pe.HighestRev) < 0 {
		pe.Mode = "rules"
		pe.Rules = nil
		pe.FailClosed = true
		return false, true
	}
	pe.Mode = "rules"
	pe.Rules = r
	pe.HighestRev = new(big.Int).Set(r.Rev)
	pe.FailClosed = false
	return true, false
}

// ApplyPreset updates preset mode ("open", "own", "closed"); unknown values fail closed to "closed".
func (pe *PolicyEngine) ApplyPreset(preset string) {
	pe.Mode = "preset"
	pe.Rules = nil
	pe.FailClosed = false
	switch preset {
	case "open", "own", "closed":
		pe.Preset = preset
	default:
		pe.Preset = "closed"
	}
}

// LinkAllowed reports whether a verified peer (peerMesh, peerIns) may hold an active link (§26.6).
func (pe *PolicyEngine) LinkAllowed(peerMesh, peerIns string) bool {
	if pe.Mode != "rules" {
		if pe.Preset == "closed" || peerMesh != pe.OwnMeshID {
			return false
		}
		return true
	}
	if pe.FailClosed || pe.Rules == nil || peerMesh != pe.OwnMeshID {
		return false
	}
	h, ok := PeerHex(peerIns)
	if !ok {
		return false
	}
	return (pe.Rules.Peers[h] & GrantLinkBits) != 0
}

// CheckMessage returns "" when allowed or the refusal reason ("not_granted", "unattended", "rules_unavailable").
func (pe *PolicyEngine) CheckMessage(peerMesh, peerIns, peerMbr, capName, direction string) string {
	if pe.Mode == "rules" {
		if pe.FailClosed || pe.Rules == nil {
			return "rules_unavailable"
		}
		if peerMesh != pe.OwnMeshID {
			return "not_granted"
		}
		h, ok := PeerHex(peerIns)
		if !ok {
			return "not_granted"
		}
		return GrantsRefusal(pe.Rules, pe.LaunchMode, h, peerMbr != "" && peerMbr == pe.OwnMbrID, capName, direction)
	}
	if pe.Preset == "closed" || peerMesh != pe.OwnMeshID {
		return "not_granted"
	}
	if pe.Preset == "own" && (peerMbr == "" || peerMbr != pe.OwnMbrID) {
		return "not_granted"
	}
	return ""
}

// PeerSummary is the minimal registry peer record needed to compute preset reachability.
type PeerSummary struct {
	MeshID     string
	InstanceID string
	Own        bool
}

// Reach computes the current ReachSet for change notifications (policy_reach_changed).
func (pe *PolicyEngine) Reach(peers []PeerSummary) ReachSet {
	in := map[string]bool{}
	out := map[string]bool{}
	if pe.Mode == "rules" {
		if !pe.FailClosed && pe.Rules != nil {
			for h, b := range pe.Rules.Peers {
				iid := "ins_" + h
				if (b & GrantIn) != 0 {
					in[iid] = true
				}
				if (b & GrantOut) != 0 {
					out[iid] = true
				}
			}
		}
		return ReachSet{In: in, Out: out}
	}
	if pe.Preset != "open" && pe.Preset != "own" {
		return ReachSet{In: in, Out: out}
	}
	for _, p := range peers {
		if p.MeshID == pe.OwnMeshID && p.InstanceID != pe.OwnInsID && (pe.Preset == "open" || p.Own) {
			in[p.InstanceID] = true
			out[p.InstanceID] = true
		}
	}
	return ReachSet{In: in, Out: out}
}

// DiffReach computes sorted lost/gained peer sets between before and after.
func DiffReach(before, after ReachSet) ReachDiff {
	diff := func(a, b map[string]bool) []string {
		var out []string
		for k := range a {
			if !b[k] {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return out
	}
	return ReachDiff{
		LostIn:    diff(before.In, after.In),
		LostOut:   diff(before.Out, after.Out),
		GainedIn:  diff(after.In, before.In),
		GainedOut: diff(after.Out, before.Out),
	}
}

// CurrentRules returns the active validated AccessRules when in rules mode and not failed closed.
func (pe *PolicyEngine) CurrentRules() *AccessRules {
	if pe.Mode != "rules" || pe.FailClosed {
		return nil
	}
	return pe.Rules
}
