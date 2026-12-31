"""The stdlib mesh token verifier in cli/amdx.py (specs/mesh-registry/v0.1 §4.4–§4.8).

The block between `# === MESH VERIFIER BEGIN ===` and `# === MESH VERIFIER END ===` must run on its own (the
ipc-proxy copies it verbatim), so every test here executes that block alone in a fresh namespace. Tokens are
signed with `cryptography` (a test-only signer); the verifier itself checks RS256 with pow() only. The
vectors follow the spec: the §2.5 canonical inception for the mesh aid, the §4.3 PoP input, the §8.1 site
input (the spec's own example), and every §4.8 step with the close code it must fail with.
"""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import time

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
BLOCK = SRC[SRC.index("# === MESH VERIFIER BEGIN ==="):SRC.index("# === MESH VERIFIER END ===")]
V: dict = {}
exec(compile(BLOCK, "mesh_verifier_block", "exec"), V)   # noqa: S102 — our own source, run in isolation

ISS = "https://registry.example"
MESH, OTHER, FED = "msh_" + "a" * 32, "msh_" + "b" * 32, "fed_" + "f" * 32
NOW = 1_800_000_000


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


@pytest.fixture(scope="module")
def ring():
    keys = {kid: rsa.generate_private_key(public_exponent=65537, key_size=2048) for kid in ("k1", "k2")}
    jwks = {"keys": []}
    for kid, k in keys.items():
        n = k.public_key().public_numbers()
        jwks["keys"].append({"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
                             "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64u(n.e.to_bytes(3, "big"))})
    return keys, jwks


def sign(keys, claims, typ, kid="k1", alg="RS256", header_extra=None):
    h = {"alg": alg, "typ": typ, "kid": kid, **(header_extra or {})}
    si = f"{b64u(json.dumps(h).encode())}.{b64u(json.dumps(claims).encode())}"
    sig = keys[kid].sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()) if kid in keys else b"\0" * 256
    return f"{si}.{b64u(sig)}"


def ed_spki():
    k = ed25519.Ed25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def member_claims(spki, **kw):
    c = {"iss": ISS, "aud": MESH, "sub": "ins_1", "mbr": "mbr_1", "uid_h": "h_x", "role": "member", "mesh_rev": 3,
         "proto": "review", "proto_v": "1", "aid": V["mesh_aid_from_spki"](spki),
         "cnf": {"spki_s256": V["mesh_spki_s256"](spki)}, "iat": NOW - 10, "exp": NOW + 590, "jti": "j"}
    c.update(kw)
    return c


def rlist(keys, mesh=MESH, seq=5, entries=(), feds=None, status="active", kids_revoked=(), iat=NOW - 5, exp=None,
          kid="k1"):
    c = {"iss": ISS, "aud": mesh, "seq": seq, "mesh_status": status, "entries": list(entries), "feds": feds or {},
         "kids_revoked": list(kids_revoked), "iat": iat, "exp": exp if exp is not None else iat + 900}
    return sign(keys, c, V["MESH_REVOCATIONS_TYP"], kid=kid)


def accept(jwks, jws, mesh=MESH, last_seq=None):
    return V["mesh_verify_revocation_list"](jws, jwks, ISS, mesh, last_seq=last_seq, now=NOW)


def verify(jwks, token, spki, lists, **kw):
    return V["mesh_verify_peer"](token, peer_spki_der=spki, own_mesh_id=kw.pop("own", MESH), jwks=jwks, issuer=ISS,
                                 lists=lists, now=NOW, **kw)


def code_of(fn):
    with pytest.raises(V["MeshVerifyError"]) as e:
        fn()
    return e.value.code


# ---- the block itself -----------------------------------------------------------------------------------
def test_the_block_is_stdlib_only_and_self_contained():
    imports = [ln for ln in BLOCK.splitlines() if ln.startswith(("import ", "from "))]
    assert imports and all(ln.split()[1] in ("base64", "hashlib", "hmac", "json", "re", "time") for ln in imports)
    assert "amdx" not in BLOCK and "_http" not in BLOCK and "PROG" not in BLOCK


# ---- spec vectors -----------------------------------------------------------------------------------------
def test_mesh_aid_is_the_hash_of_the_canonical_inception():
    raw = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")   # RFC 8032 test 1
    spki = bytes.fromhex("302a300506032b6570032100") + raw
    canon = ('{"b":[],"bt":0,"k":["ed25519:' + b64u(raw) + '"],"nt":[],"v":"a4sx-icp-0"}').encode()
    want = "I" + b64u(hashlib.sha256(canon).digest())
    assert V["mesh_aid_from_spki"](spki) == want and len(want) == 44
    assert V["mesh_spki_s256"](spki) == b64u(hashlib.sha256(spki).digest())
    with pytest.raises(ValueError):
        V["mesh_aid_from_spki"](spki[:-1])
    with pytest.raises(ValueError):
        V["mesh_aid_from_spki"](b"\x31" + spki[1:])


def test_the_site_signature_input_is_the_spec_example():
    got = V["mesh_site_sig_input"]("msh_…01", "ins_…02", "fd12:3456:789a:1::10", 7443, 42)
    assert got == "a4sx-mesh-site/1\nmsh_…01\nins_…02\nfd12:3456:789a:1::10\n7443\n42".encode()


def test_the_pop_input_follows_section_4_3():
    body = b'{"instance_id":"ins_1"}'
    got = V["mesh_pop_input"]("post", "/meshes/msh_x/credential", 1700000000, "bm9uY2U", body)
    assert got == ("a4sx-mesh-pop/1\nPOST\n/meshes/msh_x/credential\n1700000000\nbm9uY2U\n"
                   + hashlib.sha256(body).hexdigest()).encode()
    assert V["mesh_pop_input"]("GET", "/x", 1, "n").endswith(hashlib.sha256(b"").hexdigest().encode())


# ---- RS256 ---------------------------------------------------------------------------------------------
def test_rs256_accepts_a_real_signature_and_nothing_else(ring):
    keys, jwks = ring
    si = b"header.claims"
    sig = keys["k1"].sign(si, padding.PKCS1v15(), hashes.SHA256())
    k1 = jwks["keys"][0]
    assert V["mesh_rs256_ok"](k1, si, sig)
    assert not V["mesh_rs256_ok"](k1, si + b"x", sig)
    assert not V["mesh_rs256_ok"](jwks["keys"][1], si, sig)
    assert not V["mesh_rs256_ok"](k1, si, sig[:-1])
    assert not V["mesh_rs256_ok"]({**k1, "alg": "RS512"}, si, sig)
    assert not V["mesh_rs256_ok"]({**k1, "kty": "EC"}, si, sig)
    pss = keys["k1"].sign(si, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    assert not V["mesh_rs256_ok"](k1, si, pss)


def test_rs256_refuses_keys_under_2048_bits():
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    n = small.public_key().public_numbers()
    jwk = {"kty": "RSA", "n": b64u(n.n.to_bytes(128, "big")), "e": b64u(n.e.to_bytes(3, "big"))}
    sig = small.sign(b"x", padding.PKCS1v15(), hashes.SHA256())
    assert not V["mesh_rs256_ok"](jwk, b"x", sig)


# ---- §4.8 step by step -----------------------------------------------------------------------------------
def test_a_valid_same_mesh_peer_passes_and_step_9_values_come_back(ring):
    keys, jwks = ring
    _k, spki = ed_spki()
    tok = sign(keys, member_claims(spki), V["MESH_MEMBER_TYP"])
    lists = {MESH: accept(jwks, rlist(keys))}
    got = verify(jwks, tok, spki, lists, expected_spki_s256=V["mesh_spki_s256"](spki))
    assert got == {"aud": MESH, "sub": "ins_1", "mbr": "mbr_1", "role": "member", "exp": NOW + 590,
                   "aid": V["mesh_aid_from_spki"](spki)}


@pytest.mark.parametrize("case,code", [
    ("record_pin", "pin_mismatch"), ("not_ed25519", "pin_mismatch"), ("cnf", "pin_mismatch"), ("aid", "pin_mismatch"),
    ("alg_none", "token_malformed"), ("alg_hs256", "token_malformed"), ("typ_link", "token_malformed"),
    ("garbage", "token_malformed"), ("too_long", "token_malformed"), ("aud_list", "token_malformed"),
    ("unknown_kid", "token_signature"), ("bad_sig", "token_signature"), ("kid_revoked", "token_signature"),
    ("iss", "token_expired"), ("expired", "token_expired"), ("future", "token_expired"), ("too_long_life", "token_expired"),
    ("iat_str", "token_expired"),
    ("no_list", "revocation_stale"), ("archived", "mesh_inactive"),
    ("revoked_sub", "revoked"), ("revoked_mbr", "revoked"),
])
def test_each_step_fails_with_its_close_code(ring, case, code):
    keys, jwks = ring
    _k, spki = ed_spki()
    other_spki = ed_spki()[1]
    claims = member_claims(spki)
    typ, kid, alg, lists_kw, spki_used, expected = V["MESH_MEMBER_TYP"], "k1", "RS256", {}, spki, None
    if case == "record_pin":
        expected = V["mesh_spki_s256"](other_spki)
    elif case == "not_ed25519":
        spki_used = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    elif case == "cnf":
        claims["cnf"] = {"spki_s256": V["mesh_spki_s256"](other_spki)}
    elif case == "aid":
        claims["aid"] = V["mesh_aid_from_spki"](other_spki)
    elif case == "alg_none":
        alg = "none"
    elif case == "alg_hs256":
        alg = "HS256"
    elif case == "typ_link":
        typ = V["MESH_LINK_TYP"]
    elif case == "aud_list":
        claims["aud"] = [MESH]
    elif case == "unknown_kid":
        kid = "k9"
    elif case == "kid_revoked":
        lists_kw = {"kids_revoked": ["k1"], "kid": "k2"}   # lists are signed with a key that isn't revoked
    elif case == "iss":
        claims["iss"] = "https://staging.example"
    elif case == "expired":
        claims.update(iat=NOW - 700, exp=NOW - 100)
    elif case == "future":
        claims.update(iat=NOW + 100, exp=NOW + 600)
    elif case == "too_long_life":
        claims.update(iat=NOW - 10, exp=NOW + 600)
    elif case == "iat_str":
        claims["iat"] = str(claims["iat"])
    elif case == "archived":
        lists_kw = {"status": "archived"}
    elif case == "revoked_sub":
        lists_kw = {"entries": [{"kind": "instance", "id": "ins_1", "at": NOW - 10}]}       # iat == at: revoked
    elif case == "revoked_mbr":
        lists_kw = {"entries": [{"kind": "member", "id": "mbr_1", "at": NOW}]}
    tok = sign(keys, claims, typ, kid=kid, alg=alg)
    if case == "bad_sig":
        h, c, s = tok.split(".")
        tok = f"{h}.{c}.{s[:-4]}AAAA"
    if case == "garbage":
        tok = "not.a.jws!"
    if case == "too_long":
        tok = tok + "." * 0 + "A" * 3000
    lists = {} if case == "no_list" else {MESH: accept(jwks, rlist(keys, **lists_kw), last_seq=None)}
    assert code_of(lambda: verify(jwks, tok, spki_used, lists, expected_spki_s256=expected)) == code


def test_a_token_minted_after_the_revocation_second_is_accepted(ring):
    keys, jwks = ring
    _k, spki = ed_spki()
    tok = sign(keys, member_claims(spki, iat=NOW - 10, exp=NOW + 590), V["MESH_MEMBER_TYP"])
    lists = {MESH: accept(jwks, rlist(keys, entries=[{"kind": "member", "id": "mbr_1", "at": NOW - 11}]))}
    assert verify(jwks, tok, spki, lists)["role"] == "member"      # a role change re-admits with the new role


def test_the_key_from_another_environment_never_verifies(ring):
    keys, jwks = ring
    _k, spki = ed_spki()
    staging = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tok = sign({"k1": staging}, member_claims(spki), V["MESH_MEMBER_TYP"])
    assert code_of(lambda: verify(jwks, tok, spki, {MESH: accept(jwks, rlist(keys))})) == "token_signature"


# ---- revocation lists (§4.7) -------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["seq_back", "expired", "other_mesh", "entry_str_at", "entry_kind", "wrong_typ",
                                 "status", "feds"])
def test_a_list_that_cannot_be_evaluated_fails_closed(ring, bad):
    keys, jwks = ring
    kw: dict = {}
    last = None
    if bad == "seq_back":
        kw, last = {"seq": 4}, 5
    elif bad == "expired":
        kw = {"iat": NOW - 1000, "exp": NOW - 100}
    elif bad == "other_mesh":
        kw = {"mesh": OTHER}
    elif bad == "entry_str_at":
        kw = {"entries": [{"kind": "member", "id": "mbr_1", "at": str(NOW)}]}
    elif bad == "entry_kind":
        kw = {"entries": [{"kind": "person", "id": "x", "at": NOW}]}
    elif bad == "status":
        kw = {"status": "paused"}
    elif bad == "feds":
        kw = {"feds": {FED: "1"}}
    jws = rlist(keys, **kw)
    if bad == "wrong_typ":
        jws = sign(keys, {"iss": ISS, "aud": MESH, "seq": 1, "mesh_status": "active", "entries": [], "iat": NOW,
                          "exp": NOW + 600}, V["MESH_MEMBER_TYP"])
    assert code_of(lambda: accept(jwks, jws, last_seq=last)) == "revocation_stale"


def test_the_same_seq_is_accepted_again(ring):
    keys, jwks = ring
    assert accept(jwks, rlist(keys, seq=5), last_seq=5)["seq"] == 5


# ---- foreign peers (§4.8 step 7) ----------------------------------------------------------------------------
def _foreign(ring, link_kw=None, own_kw=None, partner_kw=None, link=True):
    keys, jwks = ring
    _k, spki = ed_spki()
    tok = sign(keys, member_claims(spki, aud=OTHER), V["MESH_MEMBER_TYP"])
    lc = {"iss": ISS, "aud": sorted([MESH, OTHER]), "sub": FED, "epoch": 2, "protos": {}, "iat": NOW - 5,
          "exp": NOW + 595, "jti": "l"}
    lc.update(link_kw or {})
    ltok = sign(keys, lc, V["MESH_LINK_TYP"]) if link else None
    lists = {MESH: accept(jwks, rlist(keys, **{"feds": {FED: 2}, **(own_kw or {})})),
             OTHER: accept(jwks, rlist(keys, mesh=OTHER, **{"feds": {FED: 2}, **(partner_kw or {})}), mesh=OTHER)}
    return lambda: verify(jwks, tok, spki, lists, link_token=ltok)


def test_a_federated_peer_with_a_current_link_token_passes(ring):
    assert _foreign(ring)()["aud"] == OTHER


@pytest.mark.parametrize("kw,code", [
    ({"link": False}, "federation_invalid"),
    ({"link_kw": {"epoch": 1}}, "federation_invalid"),
    ({"link_kw": {"aud": [MESH, "msh_" + "c" * 32]}}, "federation_invalid"),
    ({"link_kw": {"sub": "fed_" + "0" * 32}}, "federation_invalid"),
    ({"link_kw": {"exp": NOW - 100, "iat": NOW - 700}}, "federation_invalid"),
    ({"own_kw": {"feds": {}}}, "federation_invalid"),
    ({"partner_kw": {"status": "merged"}}, "mesh_inactive"),
    ({"own_kw": {"feds": {FED: 2}, "status": "archived"}}, "mesh_inactive"),
    ({"partner_kw": {"entries": [{"kind": "fed", "id": FED, "at": NOW}]}}, "revoked"),
    ({"own_kw": {"feds": {FED: 2}, "entries": [{"kind": "fed", "id": FED, "at": NOW}]}}, "revoked"),
])
def test_foreign_peer_failures(ring, kw, code):
    assert code_of(_foreign(ring, **kw)) == code


# ---- review follow-ups (#1695) ------------------------------------------------------------------------------
@pytest.mark.parametrize("sub", [["fed_x"], {"a": 1}, 7, None, ""])
def test_a_link_token_with_a_non_string_sub_is_rejected_cleanly(ring, sub):
    assert code_of(_foreign(ring, link_kw={"sub": sub})) == "federation_invalid"


def test_a_list_signed_by_a_kid_it_revokes_is_refused(ring):
    keys, jwks = ring
    assert code_of(lambda: accept(jwks, rlist(keys, kids_revoked=["k1"], kid="k1"))) == "revocation_stale"
    assert accept(jwks, rlist(keys, kids_revoked=["k1"], kid="k2"))["kids_revoked"] == ["k1"]
