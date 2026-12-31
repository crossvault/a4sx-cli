package mesh

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
)

func makeRSAJWK(t *testing.T, kid string, bits int) (*rsa.PrivateKey, map[string]any) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	eBytes := big.NewInt(int64(priv.E)).Bytes()
	return priv, map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   B64U(priv.N.Bytes()),
		"e":   B64U(eBytes),
	}
}

func signJWS(t *testing.T, priv *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	si := B64U(hb) + "." + B64U(cb)
	d := sha256.Sum256([]byte(si))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return si + "." + B64U(sig)
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Code != want {
		t.Fatalf("got err=%v, want VerifyError(%q)", err, want)
	}
}

func TestIdentityCreateReloadSignAndSaveInstance(t *testing.T) {
	d := t.TempDir()
	id1, err := LoadOrCreateIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(id1.SPKI) != 44 || len(id1.Aid) != 44 || id1.Aid[0] != 'I' {
		t.Fatalf("unexpected identity: spki=%d aid=%q", len(id1.SPKI), id1.Aid)
	}
	msg := PopInput("post", "/meshes/msh_1/register", 1700000000, "abc", []byte(`{"x":1}`))
	sig := id1.Sign(msg)
	if !VerifyEd25519SPKI(id1.SPKI, msg, sig) {
		t.Fatal("Ed25519 signature failed self-verify")
	}
	if err := id1.SaveInstance("ins_abc123"); err != nil {
		t.Fatal(err)
	}
	id2, err := LoadOrCreateIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	if id2.S256 != id1.S256 || id2.Aid != id1.Aid || id2.InstanceID != "ins_abc123" {
		t.Fatalf("reload mismatch: %+v vs %+v", id2, id1)
	}
	if len(id2.TLSCertificate().Certificate) != 1 {
		t.Fatal("expected TLS certificate")
	}
}

func TestVerifyPeerFullMatrixAndFederation(t *testing.T) {
	now := int64(1700000000)
	iss := "https://sessionexchange.com"
	priv, jwk := makeRSAJWK(t, "k1", 2048)
	jwks := map[string]any{"keys": []any{jwk}}

	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	makeRev := func(meshID, status string, seq int64, entries []any, feds map[string]any, kidsRev []any) *RevocationList {
		jws := signJWS(t, priv,
			map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": "k1"},
			map[string]any{
				"iss": iss, "aud": meshID, "iat": now - 10, "exp": now + 600,
				"seq": seq, "mesh_status": status, "entries": entries, "feds": feds, "kids_revoked": kidsRev,
			},
		)
		rl, err := VerifyRevocationList(jws, jwks, iss, meshID, nil, now, nil)
		if err != nil {
			t.Fatalf("unexpected rev list error: %v", err)
		}
		return rl
	}

	ownRL := makeRev("msh_own", "active", 5, []any{}, map[string]any{"fed_1": 2}, []any{})
	memTok := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_own", "sub": "ins_1", "mbr": "mbr_1", "role": "member",
			"aid": id.Aid, "cnf": map[string]any{"spki_s256": id.S256},
			"iat": now - 5, "exp": now + 300,
		},
	)

	// 1. Happy path same-mesh
	pc, err := VerifyPeer(VerifyPeerOpts{
		MemberToken: memTok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own",
		JWKS: jwks, Issuer: iss, Lists: map[string]*RevocationList{"msh_own": ownRL},
		ExpectedS256: id.S256, Now: now,
	})
	if err != nil || pc.Sub != "ins_1" || pc.Aid != id.Aid {
		t.Fatalf("happy path failed: pc=%+v err=%v", pc, err)
	}

	// 2. Pin mismatch
	_, err = VerifyPeer(VerifyPeerOpts{
		MemberToken: memTok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own",
		JWKS: jwks, Issuer: iss, Lists: map[string]*RevocationList{"msh_own": ownRL},
		ExpectedS256: "wrong", Now: now,
	})
	assertCode(t, err, "pin_mismatch")

	// 3. Revoked instance
	revRL := makeRev("msh_own", "active", 6, []any{map[string]any{"kind": "instance", "id": "ins_1", "at": now}}, map[string]any{}, []any{})
	_, err = VerifyPeer(VerifyPeerOpts{
		MemberToken: memTok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own",
		JWKS: jwks, Issuer: iss, Lists: map[string]*RevocationList{"msh_own": revRL}, NoPin: true, Now: now,
	})
	assertCode(t, err, "revoked")

	// 4. Archived mesh -> mesh_inactive
	archRL := makeRev("msh_own", "archived", 6, []any{}, map[string]any{}, []any{})
	_, err = VerifyPeer(VerifyPeerOpts{
		MemberToken: memTok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own",
		JWKS: jwks, Issuer: iss, Lists: map[string]*RevocationList{"msh_own": archRL}, NoPin: true, Now: now,
	})
	assertCode(t, err, "mesh_inactive")

	// 5. Foreign peer with valid federation link token
	forRL := makeRev("msh_for", "active", 3, []any{}, map[string]any{"fed_1": 2}, []any{})
	forMem := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_for", "sub": "ins_2", "mbr": "mbr_2",
			"aid": id.Aid, "cnf": map[string]any{"spki_s256": id.S256},
			"iat": now - 5, "exp": now + 300,
		},
	)
	linkTok := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": LinkTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": []any{"msh_own", "msh_for"}, "sub": "fed_1", "epoch": 2,
			"iat": now - 5, "exp": now + 300,
		},
	)
	pc, err = VerifyPeer(VerifyPeerOpts{
		MemberToken: forMem, LinkToken: linkTok, PeerSPKIDER: id.SPKI, OwnMeshID: "msh_own",
		JWKS: jwks, Issuer: iss,
		Lists: map[string]*RevocationList{"msh_own": ownRL, "msh_for": forRL}, NoPin: true, Now: now,
	})
	if err != nil || pc.Aud != "msh_for" {
		t.Fatalf("federation happy path failed: pc=%+v err=%v", pc, err)
	}

	// 6. Seq rollback on revocation list fails closed as revocation_stale
	last := int64(10)
	badSeqJWS := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_own", "iat": now - 10, "exp": now + 600,
			"seq": 9, "mesh_status": "active", "entries": []any{}, "feds": map[string]any{}, "kids_revoked": []any{},
		},
	)
	_, err = VerifyRevocationList(badSeqJWS, jwks, iss, "msh_own", &last, now, nil)
	assertCode(t, err, "revocation_stale")
}
