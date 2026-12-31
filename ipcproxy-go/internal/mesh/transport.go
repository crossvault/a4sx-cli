package mesh

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	HelloMax      = 8192 // MESH_HELLO_MAX
	HelloSkewS    = 120  // MESH_HELLO_SKEW_S: the dialler's hello timestamp window (its nonce is cached this long)
	RelayUpgradeK = "relay_upgrade"
	// NonceCacheMax is the most hello nonces a NonceCache holds (MeshMode._hello_nonce_fresh: > 65536 drops the oldest).
	NonceCacheMax = 65536
)

// TLSClientInput builds the exact §8.2 dialler-first hello signature input (a4sx-mesh-tls-client/2).
func TLSClientInput(sS256, cS256, nC string, ts int64, sMesh, sIns, cMesh, cIns string) []byte {
	return []byte("a4sx-mesh-tls-client/2\n" + strings.Join([]string{
		sS256, cS256, nC, strconv.FormatInt(ts, 10), sMesh, sIns, cMesh, cIns,
	}, "\n"))
}

// IslandInput builds the exact same-host island mesh handshake input (a4sx-mesh-island/1).
func IslandInput(role, nI, nR, sI, sR, mI, mR, iI, iR string) []byte {
	return []byte("a4sx-mesh-island/1\n" + role + "\n" + strings.Join([]string{
		nI, nR, sI, sR, mI, mR, iI, iR,
	}, "\n"))
}

// EncodeFrame serializes obj as a 4-byte big-endian length-prefixed compact JSON frame.
func EncodeFrame(obj map[string]any) ([]byte, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	if len(body) > FrameMax {
		return nil, &VerifyError{Code: "frame_too_large"}
	}
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)))
	copy(out[4:], body)
	return out, nil
}

// WriteFrame writes one length-prefixed JSON frame to w.
func WriteFrame(w io.Writer, obj map[string]any) error {
	b, err := EncodeFrame(obj)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadFrame reads one length-prefixed JSON object frame capped at limit bytes.
func ReadFrame(r io.Reader, limit int) (map[string]any, error) {
	if limit <= 0 || limit > FrameMax {
		limit = FrameMax
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int64(n) > int64(limit) {
		return nil, &VerifyError{Code: "frame_too_large"}
	}
	if n == 0 { // json.loads(b"") fails in mesh_read_frame: protocol_error, as Python
		return nil, &VerifyError{Code: "protocol_error"}
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	fr, err := jsonObj(buf)
	if err != nil {
		return nil, &VerifyError{Code: "protocol_error"}
	}
	if _, ok := fr["t"].(string); !ok {
		return nil, &VerifyError{Code: "protocol_error"}
	}
	return fr, nil
}

// NonceCache enforces §8.2 hello freshness (MeshMode._hello_nonce_fresh): a timestamp within +/- HelloSkewS and a
// nonce not seen before. Its memory is bounded: entries older than 2*HelloSkewS go first, and it never holds more
// than NonceCacheMax (the oldest is dropped, as Python's OrderedDict.popitem(last=False)).
type NonceCache struct {
	mu    sync.Mutex
	seen  map[string]int64
	order []nonceAt // insertion order, oldest first, from order[head]
	head  int
}

type nonceAt struct {
	nonce string
	at    int64
}

// NewNonceCache constructs an empty NonceCache.
func NewNonceCache() *NonceCache {
	return &NonceCache{seen: map[string]int64{}}
}

// defaultNonces is the cache ServeTLS uses when HandshakeConfig.Nonces is nil, so the replay check never switches off.
var defaultNonces = NewNonceCache()

// CheckAndRecord returns true iff ts is within +/- HelloSkewS of now and nonce has not been seen.
func (nc *NonceCache) CheckAndRecord(nonce string, ts, now int64) bool {
	if now == 0 {
		now = time.Now().Unix()
	}
	// abs(now - ts) > HelloSkewS, written so no int64 overflow can wrap a far-off ts back into the window
	if ts < now-HelloSkewS || ts > now+HelloSkewS {
		return false
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	for nc.head < len(nc.order) && (now-nc.order[nc.head].at > 2*HelloSkewS || len(nc.order)-nc.head > NonceCacheMax) {
		if e := nc.order[nc.head]; nc.seen[e.nonce] == e.at {
			delete(nc.seen, e.nonce)
		}
		nc.order[nc.head] = nonceAt{}
		nc.head++
	}
	if nc.head > 0 && nc.head >= len(nc.order)/2 { // compact now and then: amortised O(1) per hello
		nc.order = append(nc.order[:0:0], nc.order[nc.head:]...)
		nc.head = 0
	}
	if _, dup := nc.seen[nonce]; dup {
		return false
	}
	nc.seen[nonce] = now
	nc.order = append(nc.order, nonceAt{nonce, now})
	return true
}

// Len is the number of nonces held.
func (nc *NonceCache) Len() int {
	nc.mu.Lock()
	defer nc.mu.Unlock()
	return len(nc.seen)
}

// HandshakeConfig holds local node state required for §8.2 mutual TLS 1.3 mesh handshakes.
type HandshakeConfig struct {
	Identity    *Identity
	MeshID      string
	InstanceID  string
	MemberToken string
	LinkTokens  map[string]string
	JWKS        map[string]any
	Issuer      string
	Lists       map[string]*RevocationList
	Nonces      *NonceCache // nil: the package's shared cache (the window and the replay check always run)
	Timeout     time.Duration
	Now         func() int64
	// GateAllow optionally checks access-rule grants after peer verification; returning false sends gate_refused/not_granted.
	GateAllow func(peerMeshID, peerInstanceID string) bool
	// PinnedCheck (DialTLS only) runs on the listener's SPKI right after the pin matched, inside the TLS handshake and
	// before any byte of ours past the ClientHello: dial_tls's `mesh_site_sig_ok(site, ..., spki)` for a LAN
	// candidate (§8.1 rule 2). False fails the dial as pin_mismatch.
	PinnedCheck func(spki []byte) bool
	// NoRelayUpgrade (tests only: A4SX_IPC_TEST_NO_RELAY_UPGRADE with --config) leaves `relay_upgrade` out of our
	// hello, as an older peer's: the conformance cases for a pair where only one end says it.
	NoRelayUpgrade bool
	// testHello (tests only, unexported) sets these keys in our hello last; a nil value removes the key.
	testHello map[string]any
}

func (c *HandshakeConfig) applyTestHello(hello map[string]any) {
	for k, v := range c.testHello {
		if v == nil {
			delete(hello, k)
		} else {
			hello[k] = v
		}
	}
}

// HandshakeResult is an authenticated TLS 1.3 mesh link ready for framed message exchange.
type HandshakeResult struct {
	Conn         *tls.Conn
	Peer         *PeerClaims
	PeerSPKI     []byte
	PeerUpgrades bool
}

func (c *HandshakeConfig) nowUnix() int64 {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().Unix()
}

func (c *HandshakeConfig) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 5 * time.Second
}

// ServeTLS runs the §8.2 listener-side TLS 1.3 dialler-first handshake on raw.
// Sends zero bytes of its own token/mesh/version until the dialler's hello, Ed25519 signature,
// member token, revocations, and optional GateAllow all verify.
//
// Caller contract (Python's _serve_tls checks these in the same function): the caller checks its own side first
// (own_ok: a current own token and list, not revoked, not asleep) and must not call ServeTLS when that fails;
// VerifyPeer covers §4.8 step 8 for the peer.
func ServeTLS(raw net.Conn, cfg HandshakeConfig, expectMesh, expectIns string) (*HandshakeResult, error) {
	deadline := time.Now().Add(cfg.timeout())
	_ = raw.SetDeadline(deadline)

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cfg.Identity.TLSCertificate()},
		// Python's server context: OP_NO_TICKET, num_tickets = 0 ("no resumption is ever used")
		SessionTicketsDisabled: true,
	}
	tc := tls.Server(raw, tlsCfg)
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		return nil, err
	}

	fr, err := readHandshakeFrame(tc, HelloMax)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if tStr, _ := fr["t"].(string); tStr != "hello" {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	if role, _ := fr["role"].(string); role != "client" {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	if v, _ := fr["v"].(string); v != Proto {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}

	spkiStr, _ := fr["spki"].(string)
	spki, err := B64UDecode(spkiStr)
	if err != nil || len(spki) != 44 {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	nCStr, _ := fr["n_c"].(string)
	nCBytes, err := B64UDecode(nCStr)
	if err != nil || len(nCBytes) != 16 {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	sigStr, _ := fr["sig"].(string)
	sig, err := B64UDecode(sigStr)
	if err != nil || len(sig) != 64 {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	ts, okTS := exactInt(fr["ts"])
	if !okTS {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}

	memTok, _ := fr["member_token"].(string)
	linkTok, _ := fr["link_token"].(string)
	now := cfg.nowUnix()
	peer, err := VerifyPeer(VerifyPeerOpts{
		MemberToken: memTok,
		LinkToken:   linkTok,
		PeerSPKIDER: spki,
		OwnMeshID:   cfg.MeshID,
		JWKS:        cfg.JWKS,
		Issuer:      cfg.Issuer,
		Lists:       cfg.Lists,
		NoPin:       true, // _serve_tls: verify_peer(..., spki) with expected=None (the dialler's key is proven by sig)
		Now:         now,
	})
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if expectMesh != "" && (peer.Aud != expectMesh || peer.Sub != expectIns) {
		_ = tc.Close()
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	msg := TLSClientInput(cfg.Identity.S256, SpkiS256(spki), nCStr, ts, cfg.MeshID, cfg.InstanceID, peer.Aud, peer.Sub)
	if !VerifyEd25519SPKI(spki, msg, sig) {
		_ = tc.Close()
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	nonces := cfg.Nonces
	if nonces == nil {
		nonces = defaultNonces
	}
	if !nonces.CheckAndRecord(nCStr, ts, now) {
		_ = tc.Close()
		return nil, &VerifyError{Code: "protocol_error"}
	}
	if cfg.GateAllow != nil && !cfg.GateAllow(peer.Aud, peer.Sub) {
		_ = WriteFrame(tc, map[string]any{"t": "close", "code": "gate_refused", "reason": "not_granted"})
		_ = tc.Close()
		return nil, &VerifyError{Code: "gate_refused"}
	}

	hello := map[string]any{
		"t":            "hello",
		"v":            Proto,
		"role":         "server",
		"member_token": cfg.MemberToken,
	}
	if !cfg.NoRelayUpgrade {
		hello[RelayUpgradeK] = 1
	}
	cfg.applyTestHello(hello)
	if peer.Aud != cfg.MeshID && cfg.LinkTokens != nil {
		if lt := cfg.LinkTokens[peer.Aud]; lt != "" {
			hello["link_token"] = lt
		}
	}
	if err := WriteFrame(tc, hello); err != nil {
		_ = tc.Close()
		return nil, err
	}
	_ = tc.SetDeadline(time.Time{})
	return &HandshakeResult{Conn: tc, Peer: peer, PeerSPKI: spki, PeerUpgrades: pyEqualsOne(fr[RelayUpgradeK])}, nil
}

// DialTLS runs the §8.2 dialler-side TLS 1.3 handshake over raw: pins the server's SPKI to expectedS256
// before sending any hello byte, sends its signed hello, and verifies the server's reply hello.
// An empty or malformed pin is refused before any byte is sent (Python's _record_ok takes only a 43-character pin,
// and dial_tls compares it always): without it the client would send its member token and signed hello to any
// Ed25519 server.
func DialTLS(raw net.Conn, cfg HandshakeConfig, peerMeshID, peerInsID, expectedS256 string) (*HandshakeResult, error) {
	if !validPin(expectedS256) {
		_ = raw.Close()
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	deadline := time.Now().Add(cfg.timeout())
	_ = raw.SetDeadline(deadline)

	var peerSPKI []byte
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // self-signed §2.5 cert verified strictly by SPKI SHA-256 pin below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return &VerifyError{Code: "pin_mismatch"}
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return &VerifyError{Code: "pin_mismatch"}
			}
			spki := cert.RawSubjectPublicKeyInfo
			if _, err := Ed25519RawFromSPKI(spki); err != nil {
				return &VerifyError{Code: "pin_mismatch"}
			}
			if !pinMatches(spki, expectedS256) {
				return &VerifyError{Code: "pin_mismatch"}
			}
			if cfg.PinnedCheck != nil && !cfg.PinnedCheck(spki) {
				return &VerifyError{Code: "pin_mismatch"}
			}
			peerSPKI = append([]byte(nil), spki...)
			return nil
		},
	}
	tc := tls.Client(raw, tlsCfg)
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		return nil, err
	}

	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		_ = tc.Close()
		return nil, err
	}
	nC := B64U(nonceBytes[:])
	ts := cfg.nowUnix()
	msg := TLSClientInput(SpkiS256(peerSPKI), cfg.Identity.S256, nC, ts, peerMeshID, peerInsID, cfg.MeshID, cfg.InstanceID)
	sig := cfg.Identity.Sign(msg)

	hello := map[string]any{
		"t":            "hello",
		"v":            Proto,
		"role":         "client",
		"member_token": cfg.MemberToken,
		"spki":         B64U(cfg.Identity.SPKI),
		"n_c":          nC,
		"ts":           ts,
		"sig":          B64U(sig),
	}
	if !cfg.NoRelayUpgrade {
		hello[RelayUpgradeK] = 1
	}
	cfg.applyTestHello(hello)
	if peerMeshID != cfg.MeshID && cfg.LinkTokens != nil {
		if lt := cfg.LinkTokens[peerMeshID]; lt != "" {
			hello["link_token"] = lt
		}
	}
	if err := WriteFrame(tc, hello); err != nil {
		_ = tc.Close()
		return nil, err
	}

	fr, err := readHandshakeFrame(tc, FrameMax) // dial_tls: mesh_read_frame(tls, deadline), MESH_FRAME_MAX
	if err != nil {
		return dialFail(tc, err)
	}
	if tStr, _ := fr["t"].(string); tStr != "hello" {
		return dialFail(tc, &VerifyError{Code: "protocol_error"})
	}
	if role, _ := fr["role"].(string); role != "server" {
		return dialFail(tc, &VerifyError{Code: "protocol_error"})
	}
	if v, _ := fr["v"].(string); v != Proto {
		return dialFail(tc, &VerifyError{Code: "protocol_error"})
	}
	memTok, _ := fr["member_token"].(string)
	linkTok, _ := fr["link_token"].(string)
	peer, err := VerifyPeer(VerifyPeerOpts{
		MemberToken:  memTok,
		LinkToken:    linkTok,
		PeerSPKIDER:  peerSPKI,
		OwnMeshID:    cfg.MeshID,
		JWKS:         cfg.JWKS,
		Issuer:       cfg.Issuer,
		Lists:        cfg.Lists,
		ExpectedS256: expectedS256,
		Now:          cfg.nowUnix(),
	})
	if err != nil {
		return dialFail(tc, err)
	}
	if peer.Aud != peerMeshID || peer.Sub != peerInsID {
		return dialFail(tc, &VerifyError{Code: "pin_mismatch"})
	}
	_ = tc.SetDeadline(time.Time{})
	return &HandshakeResult{Conn: tc, Peer: peer, PeerSPKI: peerSPKI, PeerUpgrades: pyEqualsOne(fr[RelayUpgradeK])}, nil
}

// dialFail ends a dial after our hello went out, as dial_tls does: a refusal (a VerifyError) other than pin_mismatch
// and gate_refused is said to the listener in a close frame (its code if it is one of MeshCloseCodes, else
// protocol_error; _refuse gives the send 1 s), then the connection is closed.
func dialFail(tc *tls.Conn, err error) (*HandshakeResult, error) {
	var ve *VerifyError
	if errors.As(err, &ve) && ve.Code != "pin_mismatch" && ve.Code != "gate_refused" {
		_ = tc.SetWriteDeadline(time.Now().Add(time.Second))
		_ = WriteFrame(tc, map[string]any{"t": "close", "code": CloseCode(ve.Code)})
	}
	_ = tc.Close()
	return nil, err
}

// validPin reports whether s is a well-formed pop_spki_s256: canonical base64url (no padding) of a 32-byte SHA-256
// (Python's _record_ok takes 43 characters; SpkiS256 never makes another spelling).
func validPin(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// pinMatches is the pin rule of VerifyPeer (ExpectedS256 without NoPin) for the certificate callback, which runs
// before any token is at hand: an empty or malformed pin matches nothing, else the SPKI's SHA-256 must equal it
// (constant time). DialTLS then passes the same pin to VerifyPeer, so both checks hold on every dial.
func pinMatches(spki []byte, expected string) bool {
	return validPin(expected) && subtle.ConstantTimeCompare([]byte(SpkiS256(spki)), []byte(expected)) == 1
}

// readHandshakeFrame is mesh_read_frame: one frame during a handshake, where a peer's close is an error whose code
// is one of MeshCloseCodes (anything else becomes protocol_error), so no peer-chosen text ever becomes ours.
func readHandshakeFrame(r io.Reader, limit int) (map[string]any, error) {
	fr, err := ReadFrame(r, limit)
	if err != nil {
		return nil, err
	}
	if fr["t"] == "close" {
		return nil, &VerifyError{Code: CloseCode(fr["code"])}
	}
	return fr, nil
}

// CloseCode maps a peer's close code to a fixed one: itself if it is in MeshCloseCodes, else protocol_error.
func CloseCode(v any) string {
	if c, ok := v.(string); ok {
		for _, k := range MeshCloseCodes {
			if c == k {
				return c
			}
		}
	}
	return "protocol_error"
}
