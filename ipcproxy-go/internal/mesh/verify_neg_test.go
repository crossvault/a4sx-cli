package mesh

import (
	"strings"
	"testing"
)

// Negative unit tests for the §4.8 verification checks (#3027 round 2b F1, F2): each check has a vector that only
// that check refuses, so removing any one of them fails a test here (not only in the pytest interop).

const negNow = int64(1700000000)
const negIss = "https://registry.example"

func TestVerifyJWSRefusesEachBadClaim(t *testing.T) {
	priv, jwk := makeRSAJWK(t, "k1", 2048)
	priv2, jwk2 := makeRSAJWK(t, "k2", 2048)
	jwks := map[string]any{"keys": []any{jwk, jwk2}}
	hdr := func(alg, kid string) map[string]any { return map[string]any{"alg": alg, "typ": MemberTyp, "kid": kid} }
	claims := func(iat, exp int64) map[string]any {
		return map[string]any{"iss": negIss, "aud": "msh_a", "sub": "ins_a", "iat": iat, "exp": exp}
	}
	verify := func(tok string) error {
		_, err := VerifyJWS(tok, MemberTyp, jwks, negIss, negNow, TokenMaxLifeS, nil, TokenMaxBytes)
		return err
	}
	// The good one passes, at both edges of the ±30 s skew.
	for _, c := range []map[string]any{claims(negNow-5, negNow+300), claims(negNow+SkewS, negNow+300),
		claims(negNow-600, negNow-SkewS+1)} {
		if err := verify(signJWS(t, priv, hdr("RS256", "k1"), c)); err != nil {
			t.Fatalf("good token %v refused: %v", c, err)
		}
	}
	if err := verify(signJWS(t, priv2, hdr("RS256", "k2"), claims(negNow-5, negNow+300))); err != nil {
		t.Fatalf("k2 token refused: %v", err)
	}
	// alg: only RS256 (each still carries a valid RS256 signature, so only the alg check can refuse it).
	for _, alg := range []string{"none", "HS256", "EdDSA", "RS384", "rs256", ""} {
		assertCode(t, verify(signJWS(t, priv, hdr(alg, "k1"), claims(negNow-5, negNow+300))), "token_malformed")
	}
	// typ: another token type is refused.
	assertCode(t, verify(signJWS(t, priv, map[string]any{"alg": "RS256", "typ": LinkTyp, "kid": "k1"},
		claims(negNow-5, negNow+300))), "token_malformed")
	// kid: the key named by kid must be the one that signed; an unknown kid is no key at all.
	assertCode(t, verify(signJWS(t, priv, hdr("RS256", "k2"), claims(negNow-5, negNow+300))), "token_signature")
	assertCode(t, verify(signJWS(t, priv, hdr("RS256", "k9"), claims(negNow-5, negNow+300))), "token_signature")
	assertCode(t, verify(signJWS(t, priv2, hdr("RS256", "k1"), claims(negNow-5, negNow+300))), "token_signature")
	// a revoked kid
	if _, err := VerifyJWS(signJWS(t, priv, hdr("RS256", "k1"), claims(negNow-5, negNow+300)), MemberTyp, jwks, negIss,
		negNow, TokenMaxLifeS, map[string]bool{"k1": true}, 0); err == nil {
		t.Fatal("revoked kid accepted")
	}
	// exp in the past beyond the skew, iat in the future beyond the skew, too long a life, exp before iat.
	for _, c := range []map[string]any{
		claims(negNow-600, negNow-SkewS), claims(negNow-900, negNow-300),
		claims(negNow+SkewS+1, negNow+300),
		claims(negNow-5, negNow-5+TokenMaxLifeS+1),
		claims(negNow+10, negNow+5),
	} {
		assertCode(t, verify(signJWS(t, priv, hdr("RS256", "k1"), c)), "token_expired")
	}
	// iss
	c := claims(negNow-5, negNow+300)
	c["iss"] = "https://other.example"
	assertCode(t, verify(signJWS(t, priv, hdr("RS256", "k1"), c)), "token_expired")
	// a tampered payload under a good signature
	good := signJWS(t, priv, hdr("RS256", "k1"), claims(negNow-5, negNow+300))
	parts := splitJWS(good)
	tampered := parts[0] + "." + B64U([]byte(`{"iss":"`+negIss+`","aud":"msh_b","sub":"ins_a","iat":1699999995,"exp":1700000300}`)) + "." + parts[2]
	assertCode(t, verify(tampered), "token_signature")
}

func splitJWS(s string) [3]string {
	var out [3]string
	i := 0
	start := 0
	for j := 0; j < len(s); j++ {
		if s[j] == '.' {
			out[i] = s[start:j]
			i++
			start = j + 1
		}
	}
	out[2] = s[start:]
	return out
}

// F1: "no pin" is only ever NoPin (Python's expected_spki_s256=None); an empty pin matches nothing.
func TestVerifyPeerEmptyPinIsAMismatch(t *testing.T) {
	priv, jwk := makeRSAJWK(t, "k1", 2048)
	jwks := map[string]any{"keys": []any{jwk}}
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rl, err := VerifyRevocationList(signJWS(t, priv, map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": "k1"},
		map[string]any{"iss": negIss, "aud": "msh_own", "iat": negNow - 10, "exp": negNow + 600, "seq": 1,
			"mesh_status": "active", "entries": []any{}}), jwks, negIss, "msh_own", nil, negNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signJWS(t, priv, map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
		map[string]any{"iss": negIss, "aud": "msh_own", "sub": "ins_1", "mbr": "mbr_1", "aid": id.Aid,
			"cnf": map[string]any{"spki_s256": id.S256}, "iat": negNow - 5, "exp": negNow + 300})
	opts := func(pin string, noPin bool) VerifyPeerOpts {
		return VerifyPeerOpts{MemberToken: tok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own", JWKS: jwks, Issuer: negIss,
			Lists: map[string]*RevocationList{"msh_own": rl}, ExpectedS256: pin, NoPin: noPin, Now: negNow}
	}
	if _, err := VerifyPeer(opts(id.S256, false)); err != nil {
		t.Fatalf("right pin: %v", err)
	}
	if _, err := VerifyPeer(opts("", true)); err != nil {
		t.Fatalf("NoPin: %v", err)
	}
	_, err = VerifyPeer(opts("", false))
	assertCode(t, err, "pin_mismatch")
	other := "A" // a pin one character off (flaky before: the real pin's last character is "A" one time in 64)
	if strings.HasSuffix(id.S256, "A") {
		other = "B"
	}
	_, err = VerifyPeer(opts(id.S256[:len(id.S256)-1]+other, false))
	assertCode(t, err, "pin_mismatch")
	_, err = VerifyPeer(opts(id.S256, true)) // both: a caller bug, refused
	assertCode(t, err, "pin_mismatch")
	_, err = VerifyPeer(VerifyPeerOpts{MemberToken: tok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own", JWKS: jwks,
		Issuer: negIss, Lists: map[string]*RevocationList{"msh_own": rl}, Now: negNow}) // the zero value: no pin given
	assertCode(t, err, "pin_mismatch")
}

// F2: a PoP signature covers method, path and query, ts, nonce and the body: changing any one fails it.
func TestPoPSignatureCoversEveryField(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"name":"c1"}`)
	sig := id.Sign(PopInput("POST", "/meshes/msh_1/register?v=1", negNow, "n1", body))
	if !VerifyEd25519SPKI(id.SPKI, PopInput("post", "/meshes/msh_1/register?v=1", negNow, "n1", body), sig) {
		t.Fatal("the same request (method case aside) failed")
	}
	for name, in := range map[string][]byte{
		"method": PopInput("PUT", "/meshes/msh_1/register?v=1", negNow, "n1", body),
		"path":   PopInput("POST", "/meshes/msh_2/register?v=1", negNow, "n1", body),
		"query":  PopInput("POST", "/meshes/msh_1/register?v=2", negNow, "n1", body),
		"ts":     PopInput("POST", "/meshes/msh_1/register?v=1", negNow+1, "n1", body),
		"nonce":  PopInput("POST", "/meshes/msh_1/register?v=1", negNow, "n2", body),
		"body":   PopInput("POST", "/meshes/msh_1/register?v=1", negNow, "n1", []byte(`{"name":"c2"}`)),
		"nobody": PopInput("POST", "/meshes/msh_1/register?v=1", negNow, "n1", nil),
	} {
		if VerifyEd25519SPKI(id.SPKI, in, sig) {
			t.Errorf("a changed %s still verifies", name)
		}
	}
	other, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if VerifyEd25519SPKI(other.SPKI, PopInput("POST", "/meshes/msh_1/register?v=1", negNow, "n1", body), sig) {
		t.Error("another instance's key verifies the signature")
	}
}
