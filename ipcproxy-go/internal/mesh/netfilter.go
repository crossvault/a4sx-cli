package mesh

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	teredoPrefix     = netip.MustParsePrefix("2001::/32")
	nat64WellKnown   = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local       = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix  = netip.MustParsePrefix("2002::/16")
	ulaPrefix        = netip.MustParsePrefix("fc00::/7")
	metadataV6Prefix = netip.MustParsePrefix("fd00:ec2::/64")
	rfc1918Prefixes  = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	// SiteExcludedPrefixes is MESH_SITE_EXCLUDED_NETS: overlay address space that is never a `site` (§8.1 rule 5,
	// additive note): the CGNAT block (Tailscale's IPv4) and Tailscale's IPv6 ULA prefix.
	SiteExcludedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	}

	// The one address list of Go and Python (cli/ipc_proxy.py MESH_DIAL_REFUSED_NETS; generated, texts_gen.go).
	dialRefusedPrefixes = parsePrefixes(dialRefusedNets)
	dialExceptPrefixes  = parsePrefixes(dialRefusedExcept)

	pyV4Multicast  = netip.MustParsePrefix("224.0.0.0/4")
	pyV6Multicast  = netip.MustParsePrefix("ff00::/8")
	pyV4Loopback   = netip.MustParsePrefix("127.0.0.0/8")
	pyV4LinkLocal  = netip.MustParsePrefix("169.254.0.0/16")
	pyV6LinkLocal  = netip.MustParsePrefix("fe80::/10")
	pyV6Loopback   = netip.MustParseAddr("::1")
	pyV6Unspecific = netip.MustParseAddr("::")
	pyV4Unspecific = netip.MustParseAddr("0.0.0.0")
)

// The py* predicates are Python's IPv4Address/IPv6Address properties, except that they never look through an
// IPv4-mapped IPv6 address (::ffff:a.b.c.d is an IPv6 address to them), as netip's own do. Newer Pythons look
// through it, which matters for ::ffff:127.0.0.0/104 with allowLoopback only: refused here, let through there.

func parsePrefixes(nets []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(nets))
	for _, n := range nets {
		out = append(out, netip.MustParsePrefix(n))
	}
	return out
}

func inAny(ip netip.Addr, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func dialRefused(ip netip.Addr) bool {
	return inAny(ip, dialRefusedPrefixes) && !inAny(ip, dialExceptPrefixes)
}

func pyIsMulticast(ip netip.Addr) bool {
	if ip.Is4() {
		return pyV4Multicast.Contains(ip)
	}
	return pyV6Multicast.Contains(ip)
}

func pyIsLoopback(ip netip.Addr) bool {
	if ip.Is4() {
		return pyV4Loopback.Contains(ip)
	}
	return ip == pyV6Loopback
}

func pyIsLinkLocal(ip netip.Addr) bool {
	if ip.Is4() {
		return pyV4LinkLocal.Contains(ip)
	}
	return pyV6LinkLocal.Contains(ip)
}

func pyIsUnspecified(ip netip.Addr) bool {
	if ip.Is4() {
		return ip == pyV4Unspecific
	}
	return ip == pyV6Unspecific
}

// PortOK enforces §8.1 port range 1024..65535.
func PortOK(port int) bool { return port >= 1024 && port <= 65535 }

func embeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	if ip.Is4In6() {
		return ip.Unmap(), true
	}
	b := ip.As16()
	// ::/96 IPv4-compatible (excluding :: and ::1)
	allZeroHi := true
	for i := 0; i < 12; i++ {
		if b[i] != 0 {
			allZeroHi = false
			break
		}
	}
	if allZeroHi && (b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	if nat64WellKnown.Contains(ip) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	if nat64Local.Contains(ip) {
		// RFC 6052 /48: bytes 6..7 and 9..10
		return netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}), true
	}
	if sixToFourPrefix.Contains(ip) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

func addrForms(addr string) ([]netip.Addr, bool) {
	if addr == "" || len(addr) > 64 || strings.Contains(addr, "%") {
		return nil, false
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, false
	}
	if ip.Is6() && teredoPrefix.Contains(ip) {
		return nil, false
	}
	forms := []netip.Addr{ip}
	if ip.Is6() {
		if v4, ok := embeddedV4(ip); ok {
			forms = append(forms, v4)
		}
	}
	return forms, true
}

// Dialable enforces §8.1 rules 1-5 for direct/punch candidates: globally reachable non-multicast IP
// (including all embedded IPv4 forms) and port 1024-65535; cloud metadata is always refused.
func Dialable(addr string, port int, allowLoopback bool) bool {
	forms, ok := addrForms(addr)
	if !ok || !PortOK(port) {
		return false
	}
	if allowLoopback {
		allLoop := true
		for _, f := range forms {
			if !pyIsLoopback(f) {
				allLoop = false
				break
			}
		}
		if allLoop {
			return true
		}
	}
	for _, f := range forms {
		if dialRefused(f) {
			return false
		}
	}
	return true
}

// SiteAddrOK enforces §8.1 same-site rule 1: RFC 1918 or fc00::/7 literal + port 1024-65535,
// excluding loopback, link-local, multicast, unspecified, metadata and overlay space (SiteExcludedPrefixes:
// CGNAT and Tailscale's fd7a:115c:a1e0::/48), as mesh_site_addr_ok does.
func SiteAddrOK(addr string, port int, allowLoopback bool) bool {
	forms, ok := addrForms(addr)
	if !ok || len(forms) != 1 || !PortOK(port) {
		return false
	}
	ip := forms[0]
	if allowLoopback && ip.Is4() && pyIsLoopback(ip) && ip.String() != "127.0.0.1" {
		return true
	}
	if pyIsLoopback(ip) || pyIsLinkLocal(ip) || pyIsMulticast(ip) || pyIsUnspecified(ip) || metadataV6Prefix.Contains(ip) {
		return false
	}
	if inAny(ip, SiteExcludedPrefixes) {
		return false
	}
	if ip.Is4() {
		return inAny(ip, rfc1918Prefixes)
	}
	return ulaPrefix.Contains(ip)
}

// Dial budgets (§8.1): MESH_DIAL_PER_ADDR_MIN, MESH_DIAL_TOTAL_MIN and MESH_PUNCH_TOTAL_MIN.
const (
	DialPerAddrMin = 6  // attempts a minute to one addr:port (cold dials)
	DialTotalMin   = 60 // attempts a minute in total (punch retries count)
	PunchTotalMin  = 40 // of the total, at most this many may be punch retries (cold dials keep the rest)
	dialBudgetKeys = 4096
)

// DialBudget ports MeshDialBudget (§8.1 dial budgets): at most Max attempts a minute to one addr:port and Total in
// all; a punch retry (Take with punch=true) counts in the total only (spec v0.3 §8.1 note), and at most PunchTotal of
// the total may be punch retries.
//
// Python takes it in exactly two places, both in MeshMode and both outside this package's scope (Go: #3036's
// mode.go dialSeq): before every cold TLS dial to a candidate (`if not self.budget.take(addr, port)`: skip that
// candidate) and before every punch retry (`self.budget.take(*t, punch=True)`). The mesh mode holds ONE DialBudget
// (NewDialBudget) for all its dials and calls Take at those points.
type DialBudget struct {
	mu         sync.Mutex
	Max        int // per addr:port
	Total      int
	PunchTotal int
	Window     time.Duration
	Now        func() time.Time
	all        []time.Time
	punches    []time.Time
	by         map[string][]time.Time
}

// The zero DialBudget is usable and has Python's defaults: an unset (<= 0) Max, Total, PunchTotal or Window, or a nil
// Now, is taken as DialPerAddrMin, DialTotalMin, PunchTotalMin, 60 s and time.Now when Take runs.

// NewDialBudget creates the budget with Python's defaults (6 per addr:port, 60 in all, 40 punches, a 60 s window).
func NewDialBudget() *DialBudget {
	return &DialBudget{Max: DialPerAddrMin, Total: DialTotalMin, PunchTotal: PunchTotalMin, Window: 60 * time.Second,
		Now: time.Now, by: map[string][]time.Time{}}
}

func dropOlder(list []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(list) && now.Sub(list[i]) >= window {
		i++
	}
	return list[i:]
}

// Take consumes one dial attempt to addr:port (punch: a punch retry); false when over budget (do not dial).
func (b *DialBudget) Take(addr string, port int, punch bool) bool {
	key := addr + "|" + strconv.Itoa(port)
	b.mu.Lock()
	defer b.mu.Unlock()
	maxPer, total, punchTotal, window, clock := b.Max, b.Total, b.PunchTotal, b.Window, b.Now
	if maxPer <= 0 {
		maxPer = DialPerAddrMin
	}
	if total <= 0 {
		total = DialTotalMin
	}
	if punchTotal <= 0 {
		punchTotal = PunchTotalMin
	}
	if window <= 0 {
		window = 60 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	if b.by == nil {
		b.by = map[string][]time.Time{}
	}
	now := clock()
	b.all = dropOlder(b.all, now, window)
	d := dropOlder(b.by[key], now, window)
	b.by[key] = d
	b.punches = dropOlder(b.punches, now, window)
	if len(b.all) >= total || (!punch && len(d) >= maxPer) || (punch && len(b.punches) >= punchTotal) {
		return false
	}
	b.all = append(b.all, now)
	if punch {
		b.punches = append(b.punches, now)
	} else {
		b.by[key] = append(d, now)
	}
	if len(b.by) > dialBudgetKeys {
		for k, v := range b.by {
			if len(v) == 0 {
				delete(b.by, k)
			}
		}
	}
	return true
}
