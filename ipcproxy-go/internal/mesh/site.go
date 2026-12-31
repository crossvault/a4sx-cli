package mesh

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// LAN (`site`) candidates, v0.2 §8.1a and §8.1 rules 1, 2 and 5, as cli/ipc_proxy.py has them.

const (
	MaxSite       = 2  // MESH_MAX_SITE: site candidates published, and taken from one record
	MaxCandidates = 16 // MESH_MAX_CANDIDATES
	SiteV4Floor   = 20 // MESH_SITE_V4_FLOOR: an IPv4 prefix shorter than /20 counts as the own /20
	LanIfMax      = 8  // MESH_LAN_IF_MAX
	PreAuthTLS    = 32 // MESH_PREAUTH_TLS: TLS connections not yet authenticated, in all
	PreAuthPerSrc = 4  // MESH_PREAUTH_PER_SRC: of those, from one source
	RelayLinksMax = 64 // MESH_RELAY_LINKS_MAX: relayed links one proxy holds at once
	preAuthFlushS = 10 // MESH_PREAUTH_FLUSH_S
)

var (
	// MESH_SITE_EXCLUDED: container and VM bridges and their links never count for a site dial.
	siteExcludedIfs = []string{"docker", "br-", "veth", "virbr", "cni", "podman"}
	// MESH_SITE_OVERLAY_IFS: VPN/overlay links are never a `site` (still `direct` when publicly reachable).
	siteOverlayIfs = []string{"tun", "tap", "wg", "tailscale", "zt"}
)

// OwnPrefix is one (interface, own address, attached network) of mesh_own_prefixes.
type OwnPrefix struct {
	Name string
	Own  netip.Addr
	Net  netip.Prefix
}

func hasAnyPrefix(s string, pre []string) bool {
	for _, p := range pre {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func inList(s string, list []string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ifExcluded ports _if_excluded (Linux): loopback, container and VM bridges and their links (a bridge, a bridge
// port, a veth whose iflink differs from its ifindex) never count, unless named in `allowed`.
func ifExcluded(name string, allowed []string) bool {
	if inList(name, allowed) {
		return false
	}
	if name == "lo" || hasAnyPrefix(name, siteExcludedIfs) {
		return true
	}
	base := filepath.Join("/sys/class/net", name)
	if st, err := os.Stat(filepath.Join(base, "bridge")); err == nil && st.IsDir() {
		return true
	}
	if _, err := os.Stat(filepath.Join(base, "brport")); err == nil {
		return true
	}
	a, errA := os.ReadFile(filepath.Join(base, "iflink"))
	b, errB := os.ReadFile(filepath.Join(base, "ifindex"))
	if errA != nil || errB != nil {
		return false
	}
	return strings.TrimSpace(string(a)) != strings.TrimSpace(string(b))
}

// overlayExcluded ports _overlay_excluded: a VPN/overlay link or overlay address space never counts as a site.
func overlayExcluded(name string, ip netip.Addr, allowed []string) bool {
	if inList(name, allowed) {
		return false
	}
	return hasAnyPrefix(name, siteOverlayIfs) || inAny(ip, SiteExcludedPrefixes)
}

// OwnPrefixes ports mesh_own_prefixes: every directly attached prefix that may take a site dial (IPv4 floored at
// /20, IPv6 at /64 without link-local or loopback). macOS has none (as Python, #1933). Windows: none in this build
// (Python's adapter allow-list, #1723, is not ported), so a Windows Go cell takes no LAN dial and publishes no LAN
// address: it fails closed to `direct` and the relay.
func OwnPrefixes(allowed []string) []OwnPrefix {
	if runtime.GOOS != "linux" {
		return nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []OwnPrefix
	for _, it := range ifs {
		addrs, err := it.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			plen, _ := ipn.Mask.Size()
			if ip.Is4() {
				if ifExcluded(it.Name, allowed) {
					continue
				}
				pfx, err := ip.Prefix(max(plen, SiteV4Floor))
				if err != nil {
					continue
				}
				out = append(out, OwnPrefix{Name: it.Name, Own: ip, Net: pfx})
				continue
			}
			if pyIsLinkLocal(ip) || pyIsLoopback(ip) || ifExcluded(it.Name, allowed) {
				continue
			}
			pfx, err := ip.Prefix(max(plen, 64))
			if err != nil {
				continue
			}
			out = append(out, OwnPrefix{Name: it.Name, Own: ip, Net: pfx})
		}
	}
	return out
}

// SitePrefixes ports mesh_site_prefixes / MeshMode.prefixes(site=True): OwnPrefixes without VPN/overlay links and
// addresses. `got` is the own prefixes to filter (OwnPrefixes(allowed), or a test's stand-in).
func SitePrefixes(got []OwnPrefix, allowed []string) []OwnPrefix {
	var out []OwnPrefix
	for _, p := range got {
		if !overlayExcluded(p.Name, p.Own, allowed) {
			out = append(out, p)
		}
	}
	return out
}

// SiteSource ports mesh_site_source: the own address a `site` candidate may be dialled from (§8.1 rules 1 and 5):
// the candidate passes SiteAddrOK and lies inside a prefix attached to one of our own counted interfaces, and is not
// that own address itself.
func SiteSource(addr string, port int, prefixes []OwnPrefix, allowLoopback bool) (netip.Addr, bool) {
	if !SiteAddrOK(addr, port, allowLoopback) {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, p := range prefixes {
		if p.Own.Is4() == ip.Is4() && p.Net.Contains(ip) && ip != p.Own {
			return p.Own, true
		}
	}
	return netip.Addr{}, false
}

// SiteSigOK ports mesh_site_sig_ok (§8.1 rule 2): the candidate's `sig` by the instance key (spkiDER, the key the
// TLS pin just proved) over its mesh, instance, address, port and the record's seq.
func SiteSigOK(cand map[string]any, meshID, instanceID string, seq int64, spkiDER []byte) bool {
	s, ok := cand["sig"].(string)
	if !ok {
		return false
	}
	sig, err := B64UDecode(s)
	if err != nil {
		return false
	}
	addr, okA := cand["addr"].(string)
	port, okP := candPort(cand["port"])
	if !okA || !okP {
		return false
	}
	return VerifyEd25519SPKI(spkiDER, SiteSigInput(meshID, instanceID, addr, port, seq), sig)
}

// candPort is a candidate's port as mesh_port_ok takes it: a JSON integer (never a bool or a float) in 1024-65535.
func candPort(v any) (int, bool) {
	n, ok := exactInt(v)
	if !ok || !PortOK(int(n)) || n != int64(int(n)) {
		return 0, false
	}
	return int(n), true
}

// PreAuth ports MeshPreAuth (§8.2): connections that have not passed the hello yet. At most PerSrc from one source
// (an IPv4 address, an IPv6 /64) and at most Total; a new connection beyond Total evicts the OLDEST one, so idle
// sockets can't keep an honest dialler out.
type PreAuth struct {
	Total, PerSrc int
	mu            sync.Mutex
	seq           uint64
	order         []uint64 // admission order (oldest first)
	conns         map[uint64]*preAuthEnt
}

type preAuthEnt struct {
	src     string
	conn    net.Conn
	evicted bool
}

// PreAuthKey is one admitted connection; Done frees its slot.
type PreAuthKey struct {
	pa  *PreAuth
	key uint64
	ent *preAuthEnt
}

func NewPreAuth(total, perSrc int) *PreAuth {
	return &PreAuth{Total: total, PerSrc: perSrc, conns: map[uint64]*preAuthEnt{}}
}

// PreAuthSource ports MeshPreAuth.source: an IPv4 address (an IPv4-mapped IPv6 one as its IPv4), an IPv6 /64, or
// "local" when the peer address is no IP.
func PreAuthSource(a net.Addr) string {
	var host string
	switch x := a.(type) {
	case *net.TCPAddr:
		host = x.IP.String()
		if x.Zone != "" {
			host += "%" + x.Zone
		}
	case nil:
		return "local"
	default:
		h, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return "local"
		}
		host = h
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "local"
	}
	if ip.Is4In6() {
		return ip.Unmap().String()
	}
	if ip.Is6() {
		p, _ := ip.WithZone("").Prefix(64)
		return p.String()
	}
	return ip.String()
}

// Admit is MeshPreAuth.admit: nil when the source already holds PerSrc connections; else the key, after evicting
// (marking and closing) the oldest connection when Total are held.
func (pa *PreAuth) Admit(src string, c net.Conn) *PreAuthKey {
	var evict *preAuthEnt
	pa.mu.Lock()
	n := 0
	for _, e := range pa.conns {
		if e.src == src {
			n++
		}
	}
	if n >= pa.PerSrc {
		pa.mu.Unlock()
		return nil
	}
	if len(pa.conns) >= pa.Total && len(pa.order) > 0 {
		k := pa.order[0]
		pa.order = pa.order[1:]
		evict = pa.conns[k]
		delete(pa.conns, k)
		if evict != nil {
			evict.evicted = true
		}
	}
	pa.seq++
	ent := &preAuthEnt{src: src, conn: c}
	pa.conns[pa.seq] = ent
	pa.order = append(pa.order, pa.seq)
	key := &PreAuthKey{pa: pa, key: pa.seq, ent: ent}
	pa.mu.Unlock()
	if evict != nil {
		_ = evict.conn.Close()
	}
	return key
}

// Done frees the slot (authenticated, or the handshake ended). It reports false when the connection was evicted
// meanwhile: the caller must not use it (Python's `fired`/evicted check right after authed()).
func (k *PreAuthKey) Done() bool {
	pa := k.pa
	pa.mu.Lock()
	defer pa.mu.Unlock()
	if _, ok := pa.conns[k.key]; ok {
		delete(pa.conns, k.key)
		for i, x := range pa.order {
			if x == k.key {
				pa.order = append(pa.order[:i], pa.order[i+1:]...)
				break
			}
		}
	}
	return !k.ent.evicted
}

// Len is how many connections are held (tests).
func (pa *PreAuth) Len() int {
	pa.mu.Lock()
	defer pa.mu.Unlock()
	return len(pa.conns)
}

// ShutAll ends every connection still in its handshake (stop()).
func (pa *PreAuth) ShutAll() {
	pa.mu.Lock()
	var cs []net.Conn
	for _, e := range pa.conns {
		e.evicted = true
		cs = append(cs, e.conn)
	}
	pa.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
}

// AcceptSrcMax is MESH_ACCEPT_SRC_MAX: the source and network buckets of AcceptRate are LRUs of at most this many.
const AcceptSrcMax = 4096

// AcceptRate ports MeshAcceptRate (P2P phase 1): how many connections a second the direct listener accepts, per
// source (the PreAuthSource key: an IPv4 address, an IPv6 /64), per network (its IPv4 /24, its IPv6 /48, so one host
// rotating through the /64s of its /48 is still one network) and all together, checked before PreAuth. A connection
// is admitted only when all three have a token, and only then is one taken from each. Python's numbers
// (MESH_TIMING, cli/ipc_proxy.py:14604-14606): 30/s burst 60 in all, 3/s burst 10 per source, 10/s burst 20 per
// network.
type AcceptRate struct {
	srcPerS, srcBurst, netPerS, netBurst, perS, burst float64
	MaxSrc                                            int
	Clock                                             func() time.Time
	mu                                                sync.Mutex
	all                                               *rateBucket
	srcs, nets                                        *rateLRU
}

type rateBucket struct {
	tokens float64
	at     time.Time
}

type rateLRU struct {
	order []string // oldest first
	m     map[string]*rateBucket
}

// NewAcceptRate is MeshAcceptRate(per_s, burst, src_per_s, src_burst, net_per_s=, net_burst=).
func NewAcceptRate(perS, burst, srcPerS, srcBurst, netPerS, netBurst float64) *AcceptRate {
	return &AcceptRate{srcPerS: srcPerS, srcBurst: srcBurst, netPerS: netPerS, netBurst: netBurst, perS: perS,
		burst: burst, MaxSrc: AcceptSrcMax, Clock: time.Now,
		srcs: &rateLRU{m: map[string]*rateBucket{}}, nets: &rateLRU{m: map[string]*rateBucket{}}}
}

// AcceptNetwork is MeshAcceptRate.network: the aggregate a PreAuthSource key belongs to (an IPv4 /24, an IPv6 /48;
// "local" and anything else that isn't an address or network stays itself).
func AcceptNetwork(src string) string {
	var p netip.Prefix
	if pf, err := netip.ParsePrefix(src); err == nil {
		p = pf
	} else if a, err := netip.ParseAddr(src); err == nil && a.Zone() == "" {
		p = netip.PrefixFrom(a, a.BitLen())
	} else {
		return src
	}
	bits := 48
	if p.Addr().Is4() {
		bits = 24
	}
	if p.Bits() > bits {
		np, _ := p.Addr().Prefix(bits)
		return np.String()
	}
	return p.Masked().String()
}

func (l *rateLRU) bucket(key string, burst float64, now time.Time, max int) *rateBucket {
	b, ok := l.m[key]
	if !ok {
		b = &rateBucket{tokens: burst, at: now}
		l.m[key] = b
		l.order = append(l.order, key)
		for len(l.m) > max && len(l.order) > 0 {
			delete(l.m, l.order[0])
			l.order = l.order[1:]
		}
		return b
	}
	for i, k := range l.order { // move_to_end
		if k == key {
			l.order = append(append(l.order[:i:i], l.order[i+1:]...), key)
			break
		}
	}
	return b
}

// Admit is MeshAcceptRate.admit: true when one more connection from src may be accepted now.
func (r *AcceptRate) Admit(src string) bool {
	now := r.Clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.all == nil {
		r.all = &rateBucket{tokens: r.burst, at: now}
	}
	type tier struct {
		b           *rateBucket
		perS, burst float64
	}
	got := []tier{
		{r.srcs.bucket(src, r.srcBurst, now, r.MaxSrc), r.srcPerS, r.srcBurst},
		{r.nets.bucket(AcceptNetwork(src), r.netBurst, now, r.MaxSrc), r.netPerS, r.netBurst},
		{r.all, r.perS, r.burst},
	}
	for _, t := range got {
		el := now.Sub(t.b.at).Seconds()
		if el < 0 {
			el = 0
		}
		t.b.tokens = min(t.burst, t.b.tokens+el*t.perS)
		t.b.at = now
	}
	for _, t := range got {
		if t.b.tokens < 1 {
			return false
		}
	}
	for _, t := range got {
		t.b.tokens--
	}
	return true
}
