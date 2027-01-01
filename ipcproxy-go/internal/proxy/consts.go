package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Constants of ipc_proxy.py (same names in CamelCase). The clocks a test may shorten through --config
// `test_timing` are variables (TestTimingKeys).
const (
	V                     = 1
	MaxLine               = 1 << 20
	MaxBody               = 256 * 1024
	LauncherNoticesMax    = 20
	LauncherNoticeMax     = 1500
	LauncherNoticeWaitS   = 600.0
	OverlayMarker         = ".a4sx-overlay"
	HrunMarker            = ".a4sx-hrun"
	SockPathMax           = pf.SockPathMax
	LongestSockName       = "4194304.sock" // a mirror's <pid>.sock; GuardIsolation checks it (bindNoteSock: longer only where it fits)
	ExitConfig            = 2
	ExitGuard             = 3
	FlowPollS             = 1.0
	FlowRetryS            = 1.0  // after a failed read, or while the file is missing: tried again this often
	FlowReadFailS         = 60.0 // it can't be read for this long: every pair is refused from then on
	FlowGoneS             = 5.0  // it is missing for this long: only then nobody is blocked any more
	FlowFullS             = 20.0
	RegScanS              = 1.0
	RegFullScanS          = 5.0
	RegAgainS             = 5.0  // our registry folder is gone and can't be made: the next try
	RegRefusedS           = 60.0 // and so much later when there is one that a start would refuse
	MaxFlowsBytes         = 16 << 20
	LinkLingerS           = 10.0
	DedupWindowS          = 3600.0
	DedupFsyncEvery       = 64
	DedupFsyncS           = 1.0
	DedupCompactRetryS    = 30.0 // dedup.log: after a compaction that failed (a rename refused), next try waits this
	DedupReplaceTries     = 3    // a soft compaction's rename from Add: tries, 10 ms then 20 ms apart
	DedupLogGrowthX       = 4    // while compaction fails: dedup.log stops growing at this many times its threshold
	SeqBlock              = 1000
	SupervisorWaitS       = 120.0
	ProxyLogMax           = 8 << 20
	ProxyLogReopenS       = 5.0 // proxy.log: after two failures in a row, the next try to open and write it waits this
	RcptPerMsg            = 4
	RcptTrackMax          = 2048
	AnnounceEveryS        = 120.0
	OldPeerNoticeS        = 600.0
	MirrorDeliverWaitS    = 15.0
	PendingNoticesMax     = 64
	ZygoteTimeoutS        = 10.0
	ZygoteBackoffMaxS     = 30.0
	SenderHookWaitS       = 4.0
	SenderSeenKeep        = 32
	SenderNoticeMax       = 2000
	SweptKeepMax          = 1024
	HostHoldMax           = 50
	HostCtlLineMax        = 8192
	HostCtlSendS          = 5.0
	NoSenderChecksEnv     = "A4SX_IPC_TEST_NO_SENDER_CHECKS"
	DeliveryTTLDefaultS   = 900
	MeshProto             = "a4sx-mesh/0.1"
	CCRecordVersion       = "2.1.318"
	FromNameMax           = 64
	EnvTag                = "cross-session-message"
	Crockford             = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	NoticePrefix          = "[a4sx ipc-proxy notice] "
	MeshLoopbackEnv       = "A4SX_IPC_TEST_MESH_LOOPBACK"
	NoRelayUpgradeEnv     = "A4SX_IPC_TEST_NO_RELAY_UPGRADE" // Go only: tests leave relay_upgrade out of a hello
	RateWarnedEnv         = "A4SX_IPC_RATE_WARNED"
	LinkSockEnv           = "A4SX_IPC_LINK_SOCK"
	MirrorBackoffStartS   = 1.0
	MirrorReadyTimeoutS   = ZygoteTimeoutS
	DefaultReplyWindowS   = 3600.0
	DefaultReplyCap       = 20
	DefaultLinkQueue      = 256
	DefaultLinkSendTimout = 5.0
)

// The delivery and receipt clocks (--config test_timing may shorten them, tests only).
var (
	DeliverySkewS    = 60.0
	DeliveryTTLMinS  = 30.0
	HostHoldTTLS     = 900.0
	RcptWaitS        = 120.0
	RcptSettleS      = 10.0
	RcptKeepS        = 3600.0
	TestTimingKeys   = []string{"delivery_skew_s", "delivery_ttl_min_s", "host_hold_ttl_s", "rcpt_keep_s", "rcpt_settle_s", "rcpt_wait_s"}
	SSHDExes         = []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session", "/usr/libexec/sshd-session", "/usr/sbin/sshd-session"}
	RateDefaultOrder = []string{"burst", "per_min", "total_burst", "total_per_min"}
	RateDefault      = map[string]int{"burst": 10, "per_min": 60, "total_burst": 20, "total_per_min": 120}
)

// timingVar maps a test_timing key to its clock.
func timingVar(k string) *float64 {
	switch k {
	case "delivery_skew_s":
		return &DeliverySkewS
	case "delivery_ttl_min_s":
		return &DeliveryTTLMinS
	case "host_hold_ttl_s":
		return &HostHoldTTLS
	case "rcpt_wait_s":
		return &RcptWaitS
	case "rcpt_settle_s":
		return &RcptSettleS
	case "rcpt_keep_s":
		return &RcptKeepS
	}
	return nil
}

// timingIsInt: the Python constant is an int (its value stays an int: `type(cur)(v)` only for floats).
func timingIsInt(k string) bool { return k == "delivery_skew_s" || k == "delivery_ttl_min_s" }

// Python regexes. Python's `$` also matches before one final "\n" (re.match + `$`), so each pattern ending in `$`
// allows exactly that here, to accept and refuse the same strings.
var (
	NameRe     = regexp.MustCompile(`\A[a-z0-9][a-z0-9._-]{0,47}\z`) // no line break at the end, as in Python
	ProxyIDRe  = regexp.MustCompile(`\Ap-[A-Za-z0-9_-]{10}\n?\z`)
	AidRe      = regexp.MustCompile(`\AI[A-Za-z0-9_-]{43}\n?\z`)
	IsoRe      = regexp.MustCompile(`\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9]Z\z`)
	NativeIDRe = regexp.MustCompile(`\A[0-9A-Za-z_-]{8,64}\n?\z`)
	MsgIDRe    = regexp.MustCompile(`\A[A-Za-z0-9._:-]{1,96}\n?\z`) // MESH_MSG_ID_RE
	HostHoldID = regexp.MustCompile(`\Ah_[0-9a-f]{16}\n?\z`)
	errLetters = regexp.MustCompile(`\A[A-Za-z]{1,40}\z`)
	actionRe   = regexp.MustCompile(`\A[a-z_]{1,40}\z`)
	recordRe   = regexp.MustCompile(`\A\d+\.json\z`)
)

func nowF() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// mono is time.monotonic() in seconds.
var monoStart = time.Now()

func mono() float64 { return time.Since(monoStart).Seconds() + 1e6 }

func nowMs() int64 { return time.Now().UnixMilli() }

// Marker is the short per-message tag (F8).
func Marker(msgID string) string {
	h := sha256.Sum256([]byte(msgID))
	return hex.EncodeToString(h[:])[:8]
}

// ULID is ulid(): 48 bits of ms time and 80 random bits, Crockford base32, 26 chars.
func ULID() string {
	n := new(big.Int).Lsh(big.NewInt(time.Now().UnixMilli()), 80)
	var r [10]byte
	_, _ = rand.Read(r[:])
	n.Or(n, new(big.Int).SetBytes(r[:]))
	out := make([]byte, 26)
	mask := big.NewInt(31)
	t := new(big.Int)
	for i := 25; i >= 0; i-- {
		out[i] = Crockford[t.And(n, mask).Int64()]
		n.Rsh(n, 5)
	}
	return string(out)
}

// TokenHex is secrets.token_hex(n).
func TokenHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RandBelow is secrets.randbelow(n).
func RandBelow(n int) int {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

// pySlice is s[i:j] in Python: by code points, clamped to the string (never a panic on a short one).
func pySlice(s string, i, j int) string {
	r := []rune(s)
	i, j = min(max(i, 0), len(r)), min(max(j, 0), len(r))
	if i >= j {
		return ""
	}
	return string(r[i:j])
}

// ProxyIDOf is proxy_id_of(aid); aid must be AidRe-valid (every caller checks it first).
func ProxyIDOf(aid string) string { return "p-" + aid[1:11] }

// ShortIDOf is short_id_of(aid); aid must be AidRe-valid.
func ShortIDOf(aid string) string { return aid[1:9] }

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// isPrintable is str.isprintable for one character.
func isPrintable(r rune) bool { return r == ' ' || unicode.IsPrint(r) }

// isAlnum is str.isalnum for one character.
func isAlnum(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }

// die writes "ipc-proxy: msg" to stderr and exits with code.
func die(code int, msg string) {
	fmt.Fprintf(os.Stderr, "ipc-proxy: %s\n", msg)
	os.Exit(code)
}

// crash is what an unexpected OSError does to the Python proxy (a traceback, exit 1): one line and exit 1, never
// the config (2) or guard (3) codes the launcher reads as refusals.
func crash(err error) {
	fmt.Fprintf(os.Stderr, UnexpectedErrText, pf.PyErrName(err), pf.StrError(err))
	os.Exit(1)
}

// Die is die for other packages (the CLI layer).
func Die(code int, msg string) { die(code, msg) }

func pairs(p [][2]string) map[string]string {
	m := make(map[string]string, len(p))
	for _, kv := range p {
		m[kv[0]] = kv[1]
	}
	return m
}

func triples(p [][3]string) map[string][2]string {
	m := make(map[string][2]string, len(p))
	for _, t := range p {
		m[t[0]] = [2]string{t[1], t[2]}
	}
	return m
}

func inList(x string, xs []string) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

// RcptFinal is RCPT_FINAL.
func RcptFinal(s string) bool { return inList(s, RcptFinalList) }

// FmtDur is fmt_dur: 30 s, 5 min, 1 h 30 min.
func FmtDur(s int) string {
	h, rest := s/3600, s%3600
	m, sec := rest/60, rest%60
	out := ""
	add := func(x string) {
		if out != "" {
			out += " "
		}
		out += x
	}
	if h != 0 {
		add(fmt.Sprintf("%d h", h))
	}
	if m != 0 {
		add(fmt.Sprintf("%d min", m))
	}
	if sec != 0 {
		add(fmt.Sprintf("%d s", sec))
	}
	if out == "" {
		return "0 s"
	}
	return out
}

func rateBounds(k string) (int, int) {
	if len(k) >= 5 && k[len(k)-5:] == "burst" {
		return 1, 1000
	}
	return 1, 60000
}

// RateConf is rate_conf: the validated rate limits; a value out of bounds is a config error.
func RateConf(r any) map[string]int {
	out := map[string]int{}
	for k, v := range RateDefault {
		out[k] = v
	}
	if r == nil {
		return out
	}
	m, ok := r.(map[string]any)
	extra := false
	for k := range m {
		if !inList(k, RateDefaultOrder) {
			extra = true
		}
	}
	if !ok || extra {
		die(ExitConfig, fmt.Sprintf(RateKeysText, strings.Join(RateDefaultOrder, ", ")))
	}
	for _, k := range RateDefaultOrder {
		v, has := m[k]
		if !has {
			continue
		}
		lo, hi := rateBounds(k)
		n, isInt := pyjson.Int(v)
		if !isInt || n < int64(lo) || n > int64(hi) {
			die(ExitConfig, fmt.Sprintf(RateRangeText, k, lo, hi))
		}
		out[k] = int(n)
	}
	var bad []string
	for _, k := range []string{"burst", "per_min"} {
		if out[k] > out["total_"+k] {
			bad = append(bad, fmt.Sprintf("%s %d > total_%s %d", k, out[k], k, out["total_"+k]))
		}
	}
	if len(bad) > 0 && os.Getenv(RateWarnedEnv) != "1" {
		fmt.Fprintf(os.Stderr, RateWarnText, strings.Join(bad, "; "))
	}
	return out
}
