// Package mesh implements the a4sx mesh wire cryptography, JWS/JWKS verification,
// revocation list validation, peer verification (§4.4-§4.8), and Ed25519 instance identity (§2.5, §8.8)
// in pure Go stdlib (zero openssl subprocesses, CGO_ENABLED=0).
package mesh

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Proto          = "a4sx-mesh/0.1"
	MemberTyp      = "a4sx-mesh-member+jwt"
	LinkTyp        = "a4sx-mesh-link+jwt"
	RevocationsTyp = "a4sx-mesh-revocations+jwt"
	TokenMaxLifeS  = 600
	ListMaxLifeS   = 900
	SkewS          = 30
	TokenMaxBytes  = 2048
	FrameMax       = 256 * 1024
	RespMax        = 1 << 20
)

var (
	// Ed25519SPKIPrefix is the 12-byte DER SubjectPublicKeyInfo prefix of a raw 32-byte Ed25519 public key.
	Ed25519SPKIPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}
	b64uRe            = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	ObjRe             = regexp.MustCompile(`^(msh|ins|mbr|fed)_[A-Za-z0-9]{1,64}$`)
	revocationKinds   = map[string]bool{"member": true, "instance": true, "key": true, "fed": true, "mesh": true}
	meshStatuses      = map[string]bool{"active": true, "archived": true, "merged": true, "deleted": true}
)

// VerifyError carries the exact §6.3 close code (pin_mismatch, token_malformed, token_signature,
// token_expired, federation_invalid, revocation_stale, mesh_inactive, revoked).
type VerifyError struct {
	Code string
}

func (e *VerifyError) Error() string { return e.Code }

// B64U encodes b as unpadded base64url (RFC 4648 §5).
func B64U(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// B64UDecode strictly decodes unpadded base64url, rejecting invalid alphabet or length % 4 == 1.
func B64UDecode(s string) ([]byte, error) {
	if !b64uRe.MatchString(s) || len(s)%4 == 1 {
		return nil, errors.New("not base64url")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// SpkiS256 returns base64url(SHA-256(spkiDER)): cnf.spki_s256 and pop_spki_s256.
func SpkiS256(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return B64U(sum[:])
}

// Ed25519RawFromSPKI extracts the 32-byte raw Ed25519 public key from a 44-byte DER SPKI.
func Ed25519RawFromSPKI(spkiDER []byte) (ed25519.PublicKey, error) {
	if len(spkiDER) != 44 || !bytes.HasPrefix(spkiDER, Ed25519SPKIPrefix) {
		return nil, errors.New(NotEd25519SPKIText)
	}
	out := make([]byte, ed25519.PublicKeySize)
	copy(out, spkiDER[12:])
	return ed25519.PublicKey(out), nil
}

// VerifyEd25519SPKI verifies an Ed25519 signature against a DER SPKI.
func VerifyEd25519SPKI(spkiDER, msg, sig []byte) bool {
	pub, err := Ed25519RawFromSPKI(spkiDER)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// AidFromSPKI returns the §2.5 mesh aid: "I" + base64url(SHA-256(canonical inception JSON)).
func AidFromSPKI(spkiDER []byte) (string, error) {
	raw, err := Ed25519RawFromSPKI(spkiDER)
	if err != nil {
		return "", err
	}
	// Exact sorted-key compact JSON matching Python json.dumps(inception, sort_keys=True, separators=(",", ":")).
	canon := fmt.Sprintf(`{"b":[],"bt":0,"k":["ed25519:%s"],"nt":[],"v":"a4sx-icp-0"}`, B64U(raw))
	sum := sha256.Sum256([]byte(canon))
	return "I" + B64U(sum[:]), nil
}

// VerifyRS256 checks RSASSA-PKCS1-v1_5 with SHA-256 (RSA >= 2048 bits, odd e >= 3) against one JWK.
func VerifyRS256(jwk map[string]any, signingInput, sig []byte) bool {
	if jwk == nil {
		return false
	}
	if kty, _ := jwk["kty"].(string); kty != "RSA" {
		return false
	}
	if alg, ok := jwk["alg"]; ok && alg != "RS256" {
		return false
	}
	if use, ok := jwk["use"]; ok && use != "sig" {
		return false
	}
	nStr, ok1 := jwk["n"].(string)
	eStr, ok2 := jwk["e"].(string)
	if !ok1 || !ok2 {
		return false
	}
	nBytes, err1 := B64UDecode(nStr)
	eBytes, err2 := B64UDecode(eStr)
	if err1 != nil || err2 != nil || len(nBytes) == 0 || len(eBytes) == 0 {
		return false
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if n.BitLen() < 2048 || !eBig.IsInt64() {
		return false
	}
	e := eBig.Int64()
	if e < 3 || e%2 == 0 || e > (1<<31-1) {
		return false
	}
	k := (n.BitLen() + 7) / 8
	if len(sig) != k {
		return false
	}
	pub := &rsa.PublicKey{N: n, E: int(e)}
	digest := sha256.Sum256(signingInput)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
}

var errJSONTrailing = errors.New("extra data") // json.loads: "Extra data"
var errJSONBadUTF8 = errors.New("invalid UTF-8")
var errJSONSurrogate = errors.New("lone surrogate")

// jsonObj parses b as exactly one JSON object, as strictly as Python's json.loads plus an isinstance(dict) check.
// Like json.loads it takes a lone surrogate escape (Go reads it as U+FFFD): a registry answer whose free text (a
// display name, a message) holds one is used, as Python uses it. Tokens, JWS and revocation lists go through
// jsonObjStrict instead.
func jsonObj(b []byte) (map[string]any, error) {
	// Python's json.loads(bytes) decodes UTF-8 strictly first (UnicodeDecodeError); Go's decoder would turn bad
	// bytes into U+FFFD instead.
	if !utf8.Valid(b) {
		return nil, errJSONBadUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// Python's json.loads raises "Extra data" on anything after the value but JSON whitespace; the decoder skips
	// that same whitespace, so only a clean io.EOF on a second read means nothing else follows.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errJSONTrailing
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// jsonObjStrict is jsonObj for what is signed or checked byte for byte (a JWS header or claims: member and link
// tokens, revocation lists): it also refuses a lone surrogate escape, which Python keeps ('\ud800') but Go can only
// read as U+FFFD, so two different signed values could become one Go value.
func jsonObjStrict(b []byte) (map[string]any, error) {
	m, err := jsonObj(b)
	if err != nil {
		return nil, err
	}
	if hasLoneSurrogate(b) {
		return nil, errJSONSurrogate
	}
	return m, nil
}

// hasLoneSurrogate reports a \uD800-\uDFFF escape in a JSON string that is not a high+low pair. Python keeps such
// a string as is ('\ud800'); Go would read it as U+FFFD, so two different Python values could become one Go value.
// Go can't hold the Python value, so it refuses. b is JSON the decoder has accepted.
func hasLoneSurrogate(b []byte) bool {
	hex4 := func(i int) (rune, bool) {
		if i+4 > len(b) {
			return 0, false
		}
		n, err := strconv.ParseUint(string(b[i:i+4]), 16, 32)
		return rune(n), err == nil
	}
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !inStr {
			inStr = c == '"'
			continue
		}
		switch c {
		case '"':
			inStr = false
		case '\\':
			i++
			if i >= len(b) || b[i] != 'u' {
				continue
			}
			r, ok := hex4(i + 1)
			if !ok {
				return true
			}
			i += 4
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return true
			case r >= 0xD800 && r <= 0xDBFF:
				if i+2 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
					return true
				}
				lo, ok := hex4(i + 3)
				if !ok || lo < 0xDC00 || lo > 0xDFFF {
					return true
				}
				i += 6
			}
		}
	}
	return false
}

func exactInt(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	case int64:
		return x, true
	case int:
		return int64(x), true
	default:
		return 0, false
	}
}

// VerifyJWS implements §4.8 steps 2-4 for one compact RS256 JWS.
func VerifyJWS(token, typ string, jwks map[string]any, issuer string, now, maxLife int64,
	revokedKids map[string]bool, maxBytes int) (map[string]any, error) {
	if now == 0 {
		now = time.Now().Unix()
	}
	if (maxBytes > 0 && len(token) > maxBytes) || strings.Count(token, ".") != 2 {
		return nil, &VerifyError{Code: "token_malformed"}
	}
	parts := strings.Split(token, ".")
	hBytes, err1 := B64UDecode(parts[0])
	cBytes, err2 := B64UDecode(parts[1])
	sig, err3 := B64UDecode(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, &VerifyError{Code: "token_malformed"}
	}
	header, err1 := jsonObjStrict(hBytes)
	claims, err2 := jsonObjStrict(cBytes)
	if err1 != nil || err2 != nil {
		return nil, &VerifyError{Code: "token_malformed"}
	}
	alg, _ := header["alg"].(string)
	htyp, _ := header["typ"].(string)
	kid, okKid := header["kid"].(string)
	if alg != "RS256" || htyp != typ || !okKid {
		return nil, &VerifyError{Code: "token_malformed"}
	}
	var key map[string]any
	if jwks != nil {
		if keys, ok := jwks["keys"].([]any); ok {
			for _, item := range keys {
				if km, ok := item.(map[string]any); ok {
					if k, _ := km["kid"].(string); k == kid {
						key = km
						break
					}
				}
			}
		}
	}
	if key == nil || revokedKids[kid] || !VerifyRS256(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, &VerifyError{Code: "token_signature"}
	}
	iss, _ := claims["iss"].(string)
	iat, okIat := exactInt(claims["iat"])
	exp, okExp := exactInt(claims["exp"])
	if iss != issuer || !okIat || !okExp {
		return nil, &VerifyError{Code: "token_expired"}
	}
	if iat > now+SkewS || exp <= now-SkewS || exp-iat > maxLife || exp < iat {
		return nil, &VerifyError{Code: "token_expired"}
	}
	return claims, nil
}

// RevocationEntry is one entry in a §4.7 revocation list.
type RevocationEntry struct {
	Kind string
	ID   string
	At   int64
}

// RevocationList is the parsed, verified §4.7 revocation list for one mesh.
type RevocationList struct {
	Aud         string
	Seq         int64
	Iat         int64
	Exp         int64
	MeshStatus  string
	Entries     []RevocationEntry
	Feds        map[string]int64
	KidsRevoked []string
	Claims      map[string]any
	// clk is this computer's clocks when the list was stored (Mode.ApplyLists), nil before that.
	clk *clockPair
}

// fresh is _mv_list_fresh: an accepted list that `now` lies within: before its Exp, and not so long before its Iat
// that the clock must have gone back since it was accepted (§4.7: 5 s on top of the skew).
func (l *RevocationList) fresh(now int64) bool {
	return l != nil && l.Exp > now && l.Iat <= now+SkewS+ClockBackS
}

// VerifyRevocationList validates a signed §4.7 revocation list, failing closed as revocation_stale.
func VerifyRevocationList(jws string, jwks map[string]any, issuer, meshID string, lastSeq *int64,
	now int64, revokedKids map[string]bool) (*RevocationList, error) {
	if now == 0 {
		now = time.Now().Unix()
	}
	c, err := VerifyJWS(jws, RevocationsTyp, jwks, issuer, now, ListMaxLifeS, revokedKids, 0)
	if err != nil {
		return nil, &VerifyError{Code: "revocation_stale"}
	}
	dot := strings.IndexByte(jws, '.')
	hBytes, err := B64UDecode(jws[:dot])
	if err != nil {
		return nil, &VerifyError{Code: "revocation_stale"}
	}
	hdr, err := jsonObjStrict(hBytes)
	if err != nil {
		return nil, &VerifyError{Code: "revocation_stale"}
	}
	kid, _ := hdr["kid"].(string)

	var kidsRevoked []string
	if rawKR, exists := c["kids_revoked"]; exists {
		arr, ok := rawKR.([]any)
		if !ok {
			return nil, &VerifyError{Code: "revocation_stale"}
		}
		for _, x := range arr {
			if s, ok := x.(string); ok {
				if s == kid {
					return nil, &VerifyError{Code: "revocation_stale"}
				}
				kidsRevoked = append(kidsRevoked, s)
			}
		}
	}

	aud, _ := c["aud"].(string)
	seq, okSeq := exactInt(c["seq"])
	iat, _ := exactInt(c["iat"]) // VerifyJWS checked it
	exp, okExp := exactInt(c["exp"])
	status, _ := c["mesh_status"].(string)
	rawEntries, okEntries := c["entries"].([]any)
	if aud != meshID || !okSeq || !okExp || (lastSeq != nil && seq < *lastSeq) || exp <= now ||
		!okEntries || !meshStatuses[status] {
		return nil, &VerifyError{Code: "revocation_stale"}
	}

	feds := map[string]int64{}
	if rawFeds, exists := c["feds"]; exists {
		fmap, ok := rawFeds.(map[string]any)
		if !ok {
			return nil, &VerifyError{Code: "revocation_stale"}
		}
		for k, v := range fmap {
			n, ok := exactInt(v)
			if !ok {
				return nil, &VerifyError{Code: "revocation_stale"}
			}
			feds[k] = n
		}
	}

	entries := make([]RevocationEntry, 0, len(rawEntries))
	for _, item := range rawEntries {
		em, ok := item.(map[string]any)
		if !ok {
			return nil, &VerifyError{Code: "revocation_stale"}
		}
		kind, _ := em["kind"].(string)
		id, okID := em["id"].(string)
		at, okAt := exactInt(em["at"])
		if !revocationKinds[kind] || !okID || !okAt {
			return nil, &VerifyError{Code: "revocation_stale"}
		}
		entries = append(entries, RevocationEntry{Kind: kind, ID: id, At: at})
	}

	return &RevocationList{
		Aud:         aud,
		Seq:         seq,
		Iat:         iat,
		Exp:         exp,
		MeshStatus:  status,
		Entries:     entries,
		Feds:        feds,
		KidsRevoked: kidsRevoked,
		Claims:      c,
	}, nil
}

func isRevoked(entries []RevocationEntry, ids map[string]bool, iat int64, kinds map[string]bool) bool {
	for _, e := range entries {
		if ids[e.ID] && iat <= e.At && (kinds == nil || kinds[e.Kind]) {
			return true
		}
	}
	return false
}

// VerifyPeerOpts holds inputs to VerifyPeer (§4.8 steps 1-8).
type VerifyPeerOpts struct {
	MemberToken string
	PeerSPKIDER []byte
	OwnMeshID   string
	JWKS        map[string]any
	Issuer      string
	Lists       map[string]*RevocationList
	// ExpectedS256 is the SPKI pin (Python's expected_spki_s256): the peer's spki_s256 must equal it. An empty
	// pin is a pin that nothing matches (pin_mismatch), never "no pin".
	ExpectedS256 string
	// NoPin is Python's expected_spki_s256=None: only a caller that truly has no pin may set it (the accepting
	// side of a link, a relay accept, a re-verify of an established link's own SPKI). With NoPin set,
	// ExpectedS256 must be empty.
	NoPin     bool
	LinkToken string
	Now       int64
}

// PeerClaims is the verified peer identity recorded on an established mesh link (§4.8 step 9).
type PeerClaims struct {
	Aud   string
	Sub   string
	Mbr   string
	Role  string
	Iat   int64
	Exp   int64
	Aid   string
	Token string
	// Kid is the member token's header kid (verify_peer's info["kid"]): step8 closes the link when a list it
	// checks names it in kids_revoked.
	Kid string
}

// VerifyPeer implements §4.8 steps 1-8 offline, returning PeerClaims or *VerifyError.
func VerifyPeer(opts VerifyPeerOpts) (*PeerClaims, error) {
	now := opts.Now
	if now == 0 {
		now = time.Now().Unix()
	}
	aid, err := AidFromSPKI(opts.PeerSPKIDER)
	if err != nil {
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	s256 := SpkiS256(opts.PeerSPKIDER)
	if opts.NoPin {
		if opts.ExpectedS256 != "" { // both "no pin" and a pin: a caller bug, refused rather than guessed
			return nil, &VerifyError{Code: "pin_mismatch"}
		}
	} else if opts.ExpectedS256 == "" || subtle.ConstantTimeCompare([]byte(s256), []byte(opts.ExpectedS256)) != 1 {
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	kids := map[string]bool{}
	for _, lc := range opts.Lists {
		if lc != nil {
			for _, k := range lc.KidsRevoked {
				kids[k] = true
			}
		}
	}
	c, err := VerifyJWS(opts.MemberToken, MemberTyp, opts.JWKS, opts.Issuer, now, TokenMaxLifeS, kids, TokenMaxBytes)
	if err != nil {
		return nil, err
	}
	aud, _ := c["aud"].(string)
	sub, _ := c["sub"].(string)
	mbr, _ := c["mbr"].(string)
	if aud == "" || sub == "" || mbr == "" {
		return nil, &VerifyError{Code: "token_malformed"}
	}
	cnf, _ := c["cnf"].(map[string]any)
	cnfS256, _ := cnf["spki_s256"].(string)
	cAid, _ := c["aid"].(string)
	if cnfS256 != s256 || cAid != aid {
		return nil, &VerifyError{Code: "pin_mismatch"}
	}
	var link map[string]any
	if aud != opts.OwnMeshID {
		if opts.LinkToken == "" {
			return nil, &VerifyError{Code: "federation_invalid"}
		}
		link, err = VerifyJWS(opts.LinkToken, LinkTyp, opts.JWKS, opts.Issuer, now, TokenMaxLifeS, kids, TokenMaxBytes)
		if err != nil {
			return nil, &VerifyError{Code: "federation_invalid"}
		}
		laud, okLaud := link["aud"].([]any)
		lsub, _ := link["sub"].(string)
		hasOwn, hasAud := false, false
		for _, x := range laud {
			if s, ok := x.(string); ok {
				if s == opts.OwnMeshID {
					hasOwn = true
				}
				if s == aud {
					hasAud = true
				}
			}
		}
		if !okLaud || len(laud) != 2 || !hasOwn || !hasAud || lsub == "" {
			return nil, &VerifyError{Code: "federation_invalid"}
		}
		own := opts.Lists[opts.OwnMeshID]
		if !own.fresh(now) {
			return nil, &VerifyError{Code: "revocation_stale"}
		}
		epoch, okEpoch := exactInt(link["epoch"])
		ownEpoch, exists := own.Feds[lsub]
		if !okEpoch || !exists || ownEpoch != epoch {
			return nil, &VerifyError{Code: "federation_invalid"}
		}
	}
	lst := opts.Lists[aud]
	if !lst.fresh(now) {
		return nil, &VerifyError{Code: "revocation_stale"}
	}
	checkLists := []*RevocationList{lst}
	if link != nil {
		checkLists = append(checkLists, opts.Lists[opts.OwnMeshID])
	}
	for _, lc := range checkLists {
		if lc.MeshStatus != "active" {
			return nil, &VerifyError{Code: "mesh_inactive"}
		}
	}
	ciat, _ := exactInt(c["iat"])
	if isRevoked(lst.Entries, map[string]bool{sub: true, mbr: true}, ciat, map[string]bool{"member": true, "instance": true}) {
		return nil, &VerifyError{Code: "revoked"}
	}
	if link != nil {
		lsub, _ := link["sub"].(string)
		liat, _ := exactInt(link["iat"])
		for _, lc := range checkLists {
			if isRevoked(lc.Entries, map[string]bool{lsub: true}, liat, map[string]bool{"fed": true}) {
				return nil, &VerifyError{Code: "revoked"}
			}
		}
	}
	cexp, _ := exactInt(c["exp"])
	role, _ := c["role"].(string)
	return &PeerClaims{Aud: aud, Sub: sub, Mbr: mbr, Role: role, Iat: ciat, Exp: cexp, Aid: aid, Token: opts.MemberToken,
		Kid: jwsKid(opts.MemberToken)}, nil
}

// jwsKid is `_jws_part(token, 0).get("kid")` for a token VerifyJWS already accepted (its header kid is a string).
func jwsKid(token string) string {
	h, _, _ := strings.Cut(token, ".")
	b, err := B64UDecode(h)
	if err != nil {
		return ""
	}
	hdr, err := jsonObjStrict(b)
	if err != nil {
		return ""
	}
	kid, _ := hdr["kid"].(string)
	return kid
}

// PopInput builds the exact bytes covered by an A4sx-Mesh-PoP signature (§4.3).
func PopInput(method, pathAndQuery string, ts int64, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("a4sx-mesh-pop/1\n" + strings.ToUpper(method) + "\n" + pathAndQuery + "\n" +
		strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]))
}

// SiteSigInput builds the exact bytes covered by a reach:site candidate's sig (§8.1 rule 2).
func SiteSigInput(meshID, instanceID, addr string, port int, seq int64) []byte {
	return []byte(strings.Join([]string{
		"a4sx-mesh-site/1", meshID, instanceID, addr, strconv.Itoa(port), strconv.FormatInt(seq, 10),
	}, "\n"))
}

// OwnOK checks whether this cell's own revocation list and member token are currently valid (§8.5).
// Returns "" when OK, else the §6.3 close code ("revocation_stale", "mesh_inactive", "token_expired", "revoked").
func OwnOK(ownList *RevocationList, ownIID, ownMbr string, ownIat, ownExp, now int64) string {
	if ownExp <= now {
		return "token_expired"
	}
	if !ownList.fresh(now) {
		return "revocation_stale"
	}
	if ownList.MeshStatus != "active" {
		return "mesh_inactive"
	}
	if ownIID != "" && isRevoked(ownList.Entries, map[string]bool{ownIID: true}, ownIat, map[string]bool{"instance": true}) {
		return "revoked"
	}
	if ownMbr != "" && isRevoked(ownList.Entries, map[string]bool{ownMbr: true}, ownIat, map[string]bool{"member": true}) {
		return "revoked"
	}
	return ""
}

// Step8 re-verifies an already-established peer's claims against current revocation lists (§4.8 step 8): MeshMode.step8,
// in its order. Both lists fresh and active, then the token's kid not in either list's kids_revoked
// ("token_signature": a revoked signing key ends the link at once), then the member/instance entries, then expiry.
// (A cross-mesh link's federation re-check is not ported: ApplyLists takes own-mesh lists only, so none comes up.)
func Step8(peer *PeerClaims, ownMeshID string, lists map[string]*RevocationList, now int64) string {
	if peer == nil {
		return "protocol_error"
	}
	own := lists[ownMeshID]
	lst := lists[peer.Aud]
	if !own.fresh(now) || !lst.fresh(now) {
		return "revocation_stale"
	}
	if own.MeshStatus != "active" || lst.MeshStatus != "active" {
		return "mesh_inactive"
	}
	for _, lc := range []*RevocationList{own, lst} {
		for _, k := range lc.KidsRevoked {
			if k == peer.Kid {
				return "token_signature"
			}
		}
	}
	if isRevoked(lst.Entries, map[string]bool{peer.Sub: true, peer.Mbr: true}, peer.Iat, map[string]bool{"member": true, "instance": true}) {
		return "revoked"
	}
	if now >= peer.Exp {
		return "token_expired"
	}
	return ""
}
