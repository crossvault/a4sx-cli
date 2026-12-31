"""The shared vectors of the hybrid post-quantum suite `a4sx-hc-pq1` (spec mesh-registry v0.12 §34.15,
`tests/vectors/human-cell-pq1.json`), checked with pyca `cryptography` >= 50: the standard X-Wing, HPKE-PQ (KEM 0x647a)
and RFC 10073 composite (id-MLDSA65-Ed25519-SHA512) vectors pass; every PQ vector recomputes, opens and verifies as
recorded; every negative (downgrades, one half of a composite signature, wrong suite ids, size limits) is refused at the
step the spec names. The JavaScript side (H3) runs the same file.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519

from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors import human_cell_v1_ref as hc

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-pq1.json").read_text())
NOW = V["now"]
K = V["keys"]
S = V["suite"]
MESH = V["PQ-4"]["mesh_id"]
MEMBER = V["PQ-4"]["member_id"]
HIID = V["PQ-4"]["human_iid"]
CELL = K["cell"]["instance_id"]
RECS = V["PQ-4"]["records"]
MDS = V["mds"]
DAY = 86400


def _dev(name):
    return K[name]["dev"]


def _chain(n=4):
    return pq.verify_chain2(RECS[:n], mesh_id=MESH, member_id=MEMBER, mds=MDS, now=NOW)


# --- the standard vectors -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("i", range(len(V["standard"]["xwing"])))
def test_xwing_keygen_and_combiner_match_the_draft(i):
    """X-Wing (draft-connolly-cfrg-xwing-kem): our seed expansion gives the draft's public key, and pyca's ML-KEM-768 +
    X25519 with the X-Wing combiner gives its shared secret, so pyca's MLKEM768-X25519 halves are X-Wing's."""
    v = V["standard"]["xwing"][i]
    seed = bytes.fromhex(v["seed"])
    assert pq.xwing_pk(seed).hex() == v["pk"]
    e = hashlib.shake_256(seed).digest(96)
    m = mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64])
    x = x25519.X25519PrivateKey.from_private_bytes(e[64:])
    ct = bytes.fromhex(v["ct"])
    ss = hashlib.sha3_256(m.decapsulate(ct[:1088]) + x.exchange(x25519.X25519PublicKey.from_public_bytes(ct[1088:]))
                          + ct[1088:] + hc.x_pk_raw(x) + b"\\.//^\\").digest()
    assert ss.hex() == v["ss"]


def test_pyca_hpke_kem_0x647a_passes_the_hpke_pq_vector():
    c = V["standard"]["hpke_pq"]
    assert (c["kem_id"], c["kdf_id"], c["aead_id"]) == (0x647a, 1, 3)
    sk = pq.xwing_sk(bytes.fromhex(c["skRm"]))
    assert pq.xwing_pk(bytes.fromhex(c["skRm"])).hex() == c["pkRm"]
    suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
    assert hpke.KEM.MLKEM768_X25519.enc_length() == pq.XWING_ENC == 1120
    pt = rust_openssl.hpke._decrypt_with_aad(suite, bytes.fromhex(c["enc"] + c["ct"]), sk, bytes.fromhex(c["info"]),
                                             bytes.fromhex(c["aad"]))
    assert pt.hex() == c["pt"]


def test_pyca_hpke_aes256gcm_passes_the_rfc9180_vector():
    """draft-ietf-hpke-pq has no 0x647a case with AES-256-GCM; the AEAD layer is the same for every KEM, so the
    RFC 9180 X25519 / HKDF-SHA256 / AES-256-GCM base case checks pyca's AES-256-GCM path (PQ-2 checks it with X-Wing)."""
    c = V["standard"]["rfc9180_aes256gcm"]
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    sk = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(c["skRm"]))
    pt = rust_openssl.hpke._decrypt_with_aad(suite, bytes.fromhex(c["enc"] + c["ct"]), sk, bytes.fromhex(c["info"]),
                                             bytes.fromhex(c["aad"]))
    assert pt.hex() == c["pt"]


def test_the_composite_matches_rfc10073():
    c = V["standard"]["composite"]
    pk, sk = base64.b64decode(c["pk"]), base64.b64decode(c["sk"])
    m, ctx = base64.b64decode(c["m"]), base64.b64decode(c["ctx"])
    assert len(pk) == pq.COMP_PK == 1984 and len(base64.b64decode(c["s"])) == pq.COMP_SIG == 3373
    assert pq.CompSK(sk[:32], sk[32:]).pk() == pk                 # private key = ML-DSA seed ‖ Ed25519 seed
    assert pq.comp_verify(pk, base64.b64decode(c["s"]), m, b"")
    assert pq.comp_verify(pk, base64.b64decode(c["sWithContext"]), m, ctx)
    assert not pq.comp_verify(pk, base64.b64decode(c["sWithContext"]), m, b"")
    mine = pq.comp_sign(pq.CompSK(sk[:32], sk[32:]), m, ctx)       # our signer verifies under the RFC's key
    assert pq.comp_verify(pk, mine, m, ctx)


# --- PQ-1 … PQ-8 ----------------------------------------------------------------------------------------------------
def test_pq4_the_chain_and_its_hashes():
    ch = _chain()
    assert ch["suite"] == S == "a4sx-hc-pq1" and ch["head"] == V["PQ-4"]["head"] and ch["seq"] == 3
    assert sorted(ch["live"]) == V["PQ-4"]["live"] == sorted([_dev("d1"), _dev("d3")])
    for i, r in enumerate(RECS):
        assert r["v"] == 2 and r["suite"] == S
        assert hc.sha(pq.chain_sig_input2(r)).hex() == V["PQ-4"]["signing_inputs_sha256"][i]
        assert hc.rec_hash(r) == V["PQ-4"]["prev_of_next"][i]
        assert len(hc.jcs(r)) == V["PQ-4"]["record_bytes"][i] <= pq.RECORD_MAX
        if i:
            assert r["prev"] == V["PQ-4"]["prev_of_next"][i - 1]
    assert HIID == pq.human_iid2(S, MESH, MEMBER, hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(K["d1"]["seal_pk"]))
    for name in ("cell", "d1", "d2", "d3", "d4"):                 # keys recompute from their seeds
        k = K[name]
        assert hc.b64u(pq.CompSK(bytes.fromhex(k["mldsa_seed"]), bytes.fromhex(k["ed_seed"])).pk()) == k["sign_pk"]
        assert hc.b64u(pq.xwing_pk(bytes.fromhex(k["seal_seed"]))) == k["seal_pk"]


def test_pq5_fingerprints():
    F = pq.root_fingerprint2(S, MESH, MEMBER, hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(K["d1"]["seal_pk"]))
    assert F.hex() == V["PQ-5"]["F_hex"] and len(V["PQ-5"]["F_words8"]) == 8
    d3 = next(r for r in RECS if r.get("dev") == V["PQ-5"]["D_dev"] and r["t"] == "add")
    D = pq.device_fingerprint2(S, HIID, V["PQ-5"]["D_dev"], hc.unb64u(K["d3"]["sign_pk"]),
                               hc.unb64u(K["d3"]["seal_pk"]), presence=d3["presence"])      # a decide add: + credential
    assert D.hex() == V["PQ-5"]["D_hex"]


@pytest.mark.parametrize("vid", ["PQ-1", "PQ-2"])
def test_pq1_pq2_cell_to_human_frames_open_on_each_device(vid):
    v = V[vid]
    body = v["body_jcs"].encode()
    hdr = bytes.fromhex(v["hdr_hex"])
    assert hdr.startswith(b"a4sx-mesh-sealed/2\x00" + hc.lp(S) + hc.lp(v["aead"]))
    assert pq.sig_input2(hdr, body).hex() == v["sig_input_hex"]
    assert pq.comp_verify(hc.unb64u(K["cell"]["sign_pk"]), hc.unb64u(v["sig"]), pq.sig_input2(hdr, body), S.encode())
    for fr in v["frames"]:
        assert (fr["v"], fr["suite"], fr["aead"]) == (2, S, v["aead"])
        name = "d1" if fr["rcpt_dev"] == _dev("d1") else "d3"
        info = pq.info2(hdr, fr["rcpt_dev"])
        assert info.hex() == v["info_hex"][fr["rcpt_dev"]] and len(info) == 46
        got = pq.open_frame2(fr, expected_suite=S, my_mesh=MESH, my_iid=HIID, my_dev=fr["rcpt_dev"],
                             my_seal_seed=bytes.fromhex(K[name]["seal_seed"]),
                             sender_pk=hc.unb64u(K["cell"]["sign_pk"]), now=NOW, max_ahead_s=DAY, seen=set())
        assert got == body


def test_pq3_the_decision_opens_and_holds():
    v = V["PQ-3"]
    fr = v["frame"]
    seen: set = set()
    body = pq.open_frame2(fr, expected_suite=S, my_mesh=MESH, my_iid=CELL, my_dev="cell",
                          my_seal_seed=bytes.fromhex(K["cell"]["seal_seed"]), sender_pk=hc.unb64u(K["d3"]["sign_pk"]),
                          now=NOW, max_ahead_s=DAY, seen=seen)
    assert body.decode() == v["body_jcs"]
    b = json.loads(body)
    assert b["v"] == 2 and set(b["presence"]) == {"cred_id", "authenticator_data", "client_data_json", "signature"}
    assert pq.decision_hash(S, fr, b).hex() == v["decision_hash"]               # recomputed, never taken from it
    count = pq.check_decision2(b, fr, hold={"hold_id": v["hold_id"], "item": v["item"], "hold_exp": v["hold_exp"]},
                               chain=_chain(), now=NOW)
    assert count > _chain()["counts"][_dev("d3")]                                # the counter moved forward
    assert (HIID, _dev("d3"), fr["msg_id"]) in seen


def test_pq6_pop_auth_and_cell_keys():
    v = V["PQ-6"]
    p = v["pop"]
    inp = pq.pop_input2(S, p["method"], p["path_and_query"], p["ts"], p["nonce"], p["body"].encode())
    assert inp.decode() == p["input"]
    ver, suite, hiid, dev, ts, nonce, sig = p["header"].split(".")
    assert (ver, suite, hiid, dev, int(ts), nonce) == ("v2", S, HIID, _dev("d1"), p["ts"], p["nonce"])
    assert pq.comp_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(sig), inp, S.encode())
    assert len(p["header"]) == p["header_bytes"] <= 6144                           # §34.15.6: header ≤ 6 KiB
    a = v["auth"]
    ai = pq.auth_input2(S, MESH, HIID, _dev("d1"), hc.unb64u(a["challenge_nonce"]))
    assert ai.hex() == a["input_hex"]
    assert pq.comp_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(a["sig"]), ai, S.encode())
    assert a["message_bytes"] <= 8192                                              # read before auth: 8 KiB
    c = v["cell_keys"]
    inst_pk = hc.unb64u(K["cell"]["instance_pk"])
    e = pq.check_cell_keys2(c["keys"], mesh_id=MESH, instance_id=CELL, inst_pk=inst_pk, pinned=None,
                            keys_ref=c["keys_ref"])
    assert e["suite"] == S and c["keys_bytes"] <= 12288                             # `keys` ≤ 12 KiB
    c1 = next(x for x in c["keys"]["suites"] if x["suite"] == "a4sx-hc-c1")         # the c1 entry is v0.12's
    hc.check_cell_keys({"seal_pk": c1["seal_pk"], "kseq": c1["kseq"], "ksig": c1["ksig"]}, mesh_id=MESH,
                       instance_id=CELL, pinned={"sign_pk": K["cell"]["instance_pk"], "kseq": 3})


def test_pq4_presence_registered_for_every_decide_device():
    ch = _chain()
    for dev, r in ch["live"].items():
        if "decide" in r["caps"]:
            assert r["presence"]["alg"] == -7 and r["presence"]["attestation"]["fmt"] == "packed"
            assert r["presence"]["attestation"]["x5c"]
    d1 = ch["live"][_dev("d1")]["presence"]
    assert (d1["rp_id"], d1["origin"]) == (pq.KEY_ORIGIN_HOST, "https://" + pq.KEY_ORIGIN_HOST)
    assert ch["counts"][_dev("d1")] == 0                      # an authenticator that reports 0: no clone detection
    assert RECS[1]["keystore"] == "secret-service" and RECS[1]["caps"] == ["read"]


def test_pq9_interim_suite_and_the_in_chain_upgrade():
    v = V["PQ-9"]
    ch = pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW)
    # I1: a person pinned at pq1 after the upgrade still accepts their own chain (the floor meets the highest suite)
    pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW,
                     pinned=v["pin_after_upgrade"])
    assert v["records"][0]["suite"] == "a4sx-hc-pqk1" and v["records"][2]["t"] == "upgrade"
    assert ch["suite"] == v["suite_after"] == S
    assert {d: r["suite"] for d, r in ch["live"].items()} == v["live_suites"]
    assert hc.sha(pq.upgrade_old_input(v["records"][2])).hex() == v["upgrade_old_input_sha256"]
    k = v["keys"]
    body = pq.open_frame2(v["frame_pqk1"], expected_suite="a4sx-hc-pqk1", my_mesh=MESH, my_iid=v["human_iid"],
                          my_dev=k["e2"]["dev"], my_seal_seed=bytes.fromhex(k["e2"]["seal_seed"]),
                          sender_pk=hc.unb64u(k["cell_pqk1"]["sign_pk"]), now=NOW, max_ahead_s=DAY, seen=set())
    assert body.decode() == v["body_jcs"] and v["body_max_pqk1"] == pq.body_max("a4sx-hc-pqk1") == 46987


def test_pq10_retiring_c1_breaks_no_pq1_device():
    v = V["PQ-10"]
    e = pq.check_cell_keys2(v["keys"], mesh_id=MESH, instance_id=CELL, inst_pk=hc.unb64u(K["cell"]["instance_pk"]),
                            pinned=v["pinned"], keys_ref=v["keys_ref"])
    assert e["suite"] == S and "a4sx-hc-c1" in v["pinned"]["suites"]


def test_pq7_sizes():
    v = V["PQ-7"]
    assert v["c1"]["body_max"] == pq.body_max("a4sx-hc-c1") == 48108
    assert v["pq1"]["body_max"] == pq.body_max(S) == 43678
    assert v["pq1"]["body_max_at_16KiB"] == pq.body_max(S, 16384) == 6814
    assert (v["pq1"]["enc"], v["pq1"]["sig"], v["pq1"]["sign_pk"], v["pq1"]["seal_pk"]) == (1120, 3373, 1984, 1216)
    assert v["max_frame_bytes"] + v["listen_notice"] <= v["frame_max"]
    assert v["max_frame_fields_bytes"] <= v["frame_fields_reserve"]
    n = v["pq1"]["body_max"]
    over = 4 + pq.COMP_SIG + pq.AEAD_TAG
    assert 1280 + pq.b64u_len(1120) + pq.b64u_len(n + over) <= 65536 < 1280 + pq.b64u_len(1120) + pq.b64u_len(
        n + 1 + over)


@pytest.mark.parametrize("case", V["PQ-8"]["cases"], ids=lambda c: c["expected"])
def test_pq8_selection(case):
    try:
        got = pq.strongest_common(case["sender"], case["recipients"])
    except hc.Refused as e:
        got = "refused:" + e.step
    assert got == case["expected"]


# --- negatives ------------------------------------------------------------------------------------------------------
def _records(neg):
    return RECS[:neg["records_base"]] + neg["records_append"] if "records_base" in neg else neg["records"]


def _pop_check(p, now, seen):
    ver, suite, hiid, dev, ts, nonce, sig = p["header"].split(".")
    ch = _chain()
    if ver != "v2" or suite not in pq.REGISTRY:
        raise hc.Refused("suite_unknown")
    pq.check_suite(suite, ch["suite"])
    if abs(now - int(ts)) > hc.POP_SKEW_S:
        raise hc.Refused("pop_window")
    if (hiid, dev, nonce) in seen:
        raise hc.Refused("pop_replay")
    inp = pq.pop_input2(suite, p["method"], p["path_and_query"], int(ts), nonce, p["body"].encode())
    if not pq.comp_verify(hc.unb64u(ch["live"][dev]["sign_pk"]), hc.unb64u(sig), inp, suite.encode()):
        raise hc.Refused("signature")
    seen.add((hiid, dev, nonce))


@pytest.mark.parametrize("neg", V["negatives"], ids=lambda n: n["id"])
def test_every_negative_is_refused_at_its_step(neg):
    now = neg.get("now", NOW)
    with pytest.raises(hc.Refused) as ei:
        if "frame" in neg:
            name = neg["rcpt"]
            pq.open_frame2(neg["frame"], expected_suite=S, my_mesh=MESH, my_iid=HIID, my_dev=_dev(name),
                           my_seal_seed=bytes.fromhex(K[name]["seal_seed"]), sender_pk=hc.unb64u(K["cell"]["sign_pk"]),
                           now=now, max_ahead_s=DAY, seen=set())
        elif "records" in neg or "records_base" in neg:
            member = neg.get("member_id") or (V["PQ-9"]["member_id"] if neg.get("chain") == "PQ-9" else MEMBER)
            pq.verify_chain2(_records(neg), mesh_id=MESH, member_id=member, pinned=neg.get("pinned"), mds=MDS,
                             now=NOW)
        elif "decision_frame" in neg:
            fr = neg["decision_frame"]
            chain = _chain(neg["chain_len"])
            seen: set = set()
            for _ in range(2 if neg.get("twice") else 1):
                dev = next(r for r in RECS if r.get("dev") == fr["from_dev"] and "sign_pk" in r)
                body = pq.open_frame2(fr, expected_suite=chain["suite"], my_mesh=MESH, my_iid=CELL, my_dev="cell",
                                      my_seal_seed=bytes.fromhex(K["cell"]["seal_seed"]),
                                      sender_pk=hc.unb64u(dev["sign_pk"]), now=now, max_ahead_s=DAY, seen=seen)
                pq.check_decision2(json.loads(body), fr, chain=chain, now=now,
                                   hold={"hold_id": V["PQ-3"]["hold_id"], "item": V["PQ-3"]["item"],
                                         "hold_exp": V["PQ-3"]["hold_exp"]})
        elif "cell_keys" in neg:
            pq.check_cell_keys2(neg["cell_keys"], mesh_id=MESH, instance_id=CELL,
                                inst_pk=hc.unb64u(K["cell"]["instance_pk"]), pinned=neg["pinned"],
                                keys_ref=neg.get("keys_ref"))
        elif "seal" in neg:
            pq.seal2(S, "chacha20poly1305", b"x" * neg["seal"]["body_len"],
                     pq.CompSK(bytes.fromhex(K["cell"]["mldsa_seed"]), bytes.fromhex(K["cell"]["ed_seed"])),
                     hc.unb64u(K["d1"]["seal_pk"]), mesh_id=MESH, from_iid=CELL, from_dev="", to_iid=HIID,
                     msg_id="m", exp=NOW + 900, rcpt_dev=_dev("d1"), frame_max=neg["seal"]["frame_max"])
        elif "pop" in neg:
            _pop_check(neg["pop"], now, set())
        elif "auth" in neg:
            a = neg["auth"]
            ai = pq.auth_input2(S, MESH, HIID, _dev("d1"), hc.unb64u(a["challenge_nonce"]))
            if not pq.comp_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(a["sig"]), ai, S.encode()):
                raise hc.Refused("signature")
        elif "select" in neg:
            pq.strongest_common(neg["select"]["sender"], neg["select"]["recipients"])
        elif "chat_frame" in neg:
            seen: set = set()
            for _ in range(2 if neg.get("twice") else 1):
                raw = _chat_open(neg["chat_frame"], neg["rcpt"], neg["sender"], now, seen)
                if "body_check" in neg:
                    pq.check_chat_body(raw, direction=neg["body_check"], suite=pq.PQK1)
                if neg.get("frame_check"):
                    pq.check_frame_body(raw, pq.PQK1)
        elif "chat_decision" in neg:
            raw = _chat_open(neg["chat_decision"], neg["rcpt"], neg["sender"], now, set())
            chain = pq.verify_chain2(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], mds=MDS, now=NOW)
            pq.check_decision2(json.loads(raw), neg["chat_decision"], hold=V["PQ-23"]["hold"], chain=chain, now=now)
        elif "cell_body" in neg:                      # v0.12.8: a value off its format, refused by the device
            raw = _chat_open(neg["cell_body"], neg["rcpt"], neg["sender"], now, set())
            pq.check_frame_body(raw, pq.PQK1)
            pq.check_padded(raw)
        elif "frame_body" in neg:
            pq.check_frame_body(_chat_open(neg["frame_body"], neg["rcpt"], neg["sender"], now, set()), pq.PQK1)
        elif neg.get("step") == "presentation":
            assert pq.present_text(neg["raw"]) == neg["expected"]
            raise hc.Refused("presentation")
        elif "chat_pad" in neg:
            b = {k: x for k, x in neg["chat_pad"].items() if k != "text_len"}
            pq.pad_msg({**b, "text": "x" * neg["chat_pad"]["text_len"]}, pq.PQK1)
        else:
            pytest.fail(f"unhandled negative {neg['id']}")
    assert ei.value.step == neg["step"], (neg["id"], ei.value.step)


def test_the_negatives_cover_what_the_spec_asks():
    steps = {n["step"] for n in V["negatives"]}
    assert {"suite_downgrade", "suite_unknown", "suite_mixed", "signature", "body_too_large", "frame_too_large",
            "chain_size", "no_common_suite", "bad_key", "bad_enc", "key_reused", "bind", "kseq_rollback",
            "presence_required", "presence_up", "presence_challenge", "presence_unregistered", "presence_binding",
            "presence_counter", "presence_uv", "decide_needs_presence", "upgrade_signature", "upgrade_not_higher",
            "keys_hash", "attestation_none", "attestation_self", "aaguid_not_allowed", "attestation_synced",
            "attestation_chain", "upgrade_caps", "presence_level", "presence_unexpected", "by_cannot_sign",
            "presence_registration", "expired", "attestation_mismatch", "attestation_signature", "replay",
            "bad_frame", "presentation"} <= steps
    # §34.17.7, §34.19.10: the ranges are PQ-1 … PQ-26 and PQ-N1 … PQ-N98 (v0.12.5: PQ-15, PQ-N62 … PQ-N69; v0.12.6:
    # the chat vectors PQ-16 … PQ-26, PQ-N70 … PQ-N84; v0.12.8: PQ-N85 … PQ-N98), ids never reused
    assert [n["id"] for n in V["negatives"]] == [f"PQ-N{i}" for i in range(1, 99)]
    assert all(f"PQ-{i}" in V for i in range(1, 25))
    whats = " ".join(n["what"] for n in V["negatives"])
    assert "ML-DSA-65 half invalid, Ed25519 half valid" in whats and "Ed25519 half invalid, ML-DSA-65 half valid" in whats


def test_a_split_composite_half_is_not_a_signature_on_its_own():
    """Non-separability (RFC 10073): the ML-DSA half of a pq1 signature doesn't verify as a plain ML-DSA-65 signature
    over the same input (it was made with ctx = the composite label), and the Ed25519 half signs M', not the input."""
    v = V["PQ-1"]
    hdr, body = bytes.fromhex(v["hdr_hex"]), v["body_jcs"].encode()
    sig, spk = hc.unb64u(v["sig"]), hc.unb64u(K["cell"]["sign_pk"])
    inp = pq.sig_input2(hdr, body)
    with pytest.raises(Exception):
        mldsa.MLDSA65PublicKey.from_public_bytes(spk[:pq.MLDSA65_PK]).verify(sig[:pq.MLDSA65_SIG], inp)
    assert not hc.ed_verify(spk[pq.MLDSA65_PK:], sig[pq.MLDSA65_SIG:], inp)


def test_pq11_a_c1_device_upgrades_to_read_only():
    ch = pq.verify_chain2(V["PQ-11"]["records"], mesh_id=MESH, member_id=MEMBER, mds=MDS, now=NOW)
    d1 = V["PQ-11"]["records"][-1]["dev"]
    assert ch["live"][d1]["suite"] == "a4sx-hc-pqk1" and ch["live"][d1]["caps"] == ["read"]
    assert ch["suite"] == "a4sx-hc-pqk1" and ch["pq_signatures"] is False     # M2: not labelled quantum-safe


def test_decide_needs_an_mds_snapshot_and_pq_label():
    with pytest.raises(hc.Refused) as ei:
        pq.verify_chain2(RECS, mesh_id=MESH, member_id=MEMBER, mds=None, now=NOW)
    assert ei.value.step == "snapshot_unavailable"
    assert _chain()["pq_signatures"] is True
    assert pq.binding("cli", HIID)[0] == HIID.removeprefix("ins_") + ".hc.a4sx.invalid"


# --- v0.12.1: approval levels (§34.17), reg/2, the leaf OU --------------------------------------------------------
def test_every_registration_is_reg2_and_every_credential_states_its_level():
    """The vectors change of §34.17.7: every registration's challenge is `reg/2` over the suite keys, and every
    `presence` object carries `level` (the attested ones level 2)."""
    for vid in ("PQ-4", "PQ-9", "PQ-12", "PQ-13"):
        h = V[vid]["human_iid"]
        for r in V[vid]["records"]:
            pr = r.get("presence")
            if pr is None:
                continue
            assert pr["level"] in (1, 2, 3), (vid, r["seq"])
            keys = r if "sign_pk" in r else next(x for x in V[vid]["records"] if x.get("dev") == r["dev"]
                                                  and "sign_pk" in x)
            ch = pq.presence_reg_challenge(r["suite"], h, r["dev"], hc.unb64u(keys["sign_pk"]),
                                           hc.unb64u(keys["seal_pk"]))
            cd = json.loads(hc.unb64u(pr["attestation"]["client_data_json"]))
            assert cd["challenge"] == hc.b64u(ch), (vid, r["seq"])
            if pr["attestation"]["fmt"] == "packed":
                assert pr["level"] == 2


def test_the_test_leaves_carry_the_ou():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    for r in (RECS[0], RECS[2]):
        leaf = x509.load_der_x509_certificate(hc.unb64u(r["presence"]["attestation"]["x5c"][0]))
        assert [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)] == \
            ["Authenticator Attestation"]


def test_pq12_a_level_1_phone_passkey():
    v = V["PQ-12"]
    ch = pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW)
    assert ch["head"] == v["head"] and ch["levels"] == v["levels"]
    f2 = v["records"][1]["presence"]
    assert (f2["level"], f2["authenticator"], f2["attestation"]["fmt"]) == (1, "phone", "none")
    ad = hc.unb64u(f2["attestation"]["auth_data"])
    assert ad[32] & pq.BE and ad[32] & pq.BS and ad[32] & pq.UV                   # synced, with UV: accepted at 1
    assert sorted(ch["levels"].values()) == [1, 2, 3]
    assert ch["live"][v["records"][2]["dev"]]["caps"] == ["read"]


def test_pq13_a_read_only_root_and_the_bootstrap():
    v = V["PQ-13"]
    ch = pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW)
    assert ch["head"] == v["head"] and ch["levels"] == v["levels"]
    assert v["records"][0]["caps"] == ["read"] and v["records"][0]["presence"]["level"] == 3
    assert [r["by"] for r in v["records"][1:]] == [v["records"][0]["dev"]] * 2 == [v["records"][0]["dev"]] * len(
        v["bootstrap_seqs"])
    with pytest.raises(hc.Refused) as ei:                                         # the root alone can't decide
        pq.verify_chain2([{**v["records"][0], "caps": ["read", "decide"]}], mesh_id=MESH,
                         member_id=v["member_id"], mds=MDS, now=NOW)
    assert ei.value.step in ("presence_level", "signature")


def test_pq14_a_c1_device_removes_itself_in_a_mixed_chain():
    v = V["PQ-14"]
    ch = pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW)
    assert v["records"][-1]["v"] == 1 and v["records"][-1]["dev"] not in ch["live"]


# --- v0.12.5 ---------------------------------------------------------------------------------------------------------
def test_pq15_a_u2f_only_key_is_level_2():
    """§34.16.1: level 2 accepts `fmt: "fido-u2f"` (WebAuthn §8.6): one P-256 certificate, AAGUID zero, counter 0,
    touch only, the batch named by its ACKI on the snapshot's `allow_acki`, chained to its `roots_acki`."""
    v = V["PQ-15"]
    rec = v["records_append"][0]
    att = rec["presence"]["attestation"]
    assert att["fmt"] == "fido-u2f" and len(att["x5c"]) == 1 and "alg" not in att
    assert rec["presence"]["uv"] is False and rec["presence"]["level"] == 2
    assert v["acki"] in MDS["allow_acki"] and v["acki"] in MDS["roots_acki"]
    assert v["acki"] not in MDS["compromised_acki"]
    ch = pq.verify_chain2(RECS[:v["records_base"]] + v["records_append"], mesh_id=MESH, member_id=MEMBER, mds=MDS,
                          now=NOW)
    assert rec["dev"] in ch["live"] and "decide" in ch["live"][rec["dev"]]["caps"]


def test_the_suite_table_and_the_registry_gate():
    """§34.15.1: pqk1 is the default (and interim), pq1 is specified with vectors but not enabled, c1 is legacy; a
    registry refuses every pq1 record (`suite_pq1_not_yet`) and a new c1 root unless its operator allows it."""
    assert pq.REGISTRY[pq.PQK1]["status"] == "default" and pq.REGISTRY[pq.PQK1]["interim"] is True
    assert pq.REGISTRY[pq.PQ1]["status"] == "specified, not enabled" and pq.REGISTRY[pq.PQ1]["enabled"] is False
    assert pq.REGISTRY[pq.C1]["status"] == "legacy"
    for r in RECS:
        with pytest.raises(hc.Refused) as ei:
            pq.registry_admits(r)
        assert ei.value.step == "suite_pq1_not_yet"
    pq.registry_admits(V["PQ-9"]["records"][0])                      # a pqk1 root
    c1_root = next(n for n in V["negatives"] if n["id"] == "PQ-N9")["records"][0]
    with pytest.raises(hc.Refused) as ei:
        pq.registry_admits(c1_root)
    assert ei.value.step == "suite_legacy_off"
    pq.registry_admits(c1_root, legacy_allowed=True)


@pytest.mark.parametrize("late, ok", [(60, True), (61, False), (120, False)])
def test_the_delivery_skew_is_60_s(late, ok):
    """§34.6.4: sealed frames and decisions allow 60 s of skew past `exp`; the PoP and auth `ts` window stays ±120 s
    (§34.4). PQ-N62 is the 61 s case."""
    assert (hc.DELIVERY_SKEW_S, hc.POP_SKEW_S) == (60, 120)
    fr = V["PQ-1"]["frames"][0]

    def go():
        return pq.open_frame2(fr, expected_suite=S, my_mesh=MESH, my_iid=HIID, my_dev=_dev("d1"),
                              my_seal_seed=bytes.fromhex(K["d1"]["seal_seed"]),
                              sender_pk=hc.unb64u(K["cell"]["sign_pk"]), now=fr["exp"] + late, max_ahead_s=DAY,
                              seen=set())
    if ok:
        go()
    else:
        with pytest.raises(hc.Refused) as ei:
            go()
        assert ei.value.step == "expired"


def test_a_credentialed_upgrade_is_not_registered_again(monkeypatch):
    """§34.17.1: an upgrade that keeps its credential is compared with the stored presence and bound to the new keys
    by `by_presence`; the creation and attestation checks are skipped (they were over the old keys, and the
    certificates may have expired since). PQ-9's upgrade keeps e1's credential: no registration check runs for it."""
    v = V["PQ-9"]
    up = v["records"][2]
    assert up["t"] == "upgrade" and up.get("presence") is not None and "decide" in up["caps"]
    real, seen = pq.check_presence_reg, []

    def spy(r, *a, **kw):
        seen.append((r.get("t"), r["dev"]))
        return real(r, *a, **kw)

    monkeypatch.setattr(pq, "check_presence_reg", spy)
    pq.verify_chain2(v["records"], mesh_id=MESH, member_id=v["member_id"], mds=MDS, now=NOW)
    assert ("upgrade", up["dev"]) not in seen and seen


def test_attestation_certificates_are_checked_at_the_records_at():
    """§34.16.1 check 6: certificates are valid at the registration's signed `at`, not at the verifier's clock; an
    `at` more than the delivery skew ahead of the clock is `record_time_ahead`."""
    rec = V["PQ-15"]["records_append"][0]
    pr = rec["presence"]
    ch = pq.presence_reg_challenge(S, HIID, rec["dev"], hc.unb64u(rec["sign_pk"]), hc.unb64u(rec["seal_pk"]))
    far = NOW + 20 * 365 * 86400                                    # the certificates have expired by then
    assert pq.check_attestation(pr["attestation"], pr, ch, HIID, MDS, far, pq.KEY_ORIGIN_HOST, at=NOW) == 0
    with pytest.raises(hc.Refused) as ei:
        pq.check_attestation(pr["attestation"], pr, ch, HIID, MDS, far, pq.KEY_ORIGIN_HOST, at=far)
    assert ei.value.step == "attestation_chain"
    with pytest.raises(hc.Refused) as ei:
        pq.check_attestation(pr["attestation"], pr, ch, HIID, MDS, NOW, pq.KEY_ORIGIN_HOST, at=NOW + 61)
    assert ei.value.step == "record_time_ahead"



# --- the person's chat (v0.12.6, §34.19): pqk1 msg / ack both ways -------------------------------------------------
CH = V["PQ-16"]
CK = CH["keys"]
K1 = pq.PQK1


def _chat_key(name):
    """For a chat party as the receiver: its iid, its dev, its sealing seed and the sender key it pins."""
    k = CK[name]
    if name.startswith("cell"):
        return k["instance_id"], "cell", bytes.fromhex(k["seal_seed"]), hc.unb64u(k["sign_pk"])
    return CH["human_iid"], k["dev"], bytes.fromhex(k["seal_seed"]), hc.unb64u(k["sign_pk"])


def _chat_open(fr, rcpt, sender, now, seen):
    my_iid, my_dev, seal_seed, _ = _chat_key(rcpt)
    if sender.startswith("cell"):
        spk = hc.unb64u(CK[sender]["sign_pk"])                    # the device's pin of the cell's pqk1 entry
    else:
        chain = pq.verify_chain2(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], mds=MDS, now=NOW)
        spk = hc.unb64u(chain["live"][CK[sender]["dev"]]["sign_pk"])   # the proxy's chain: from_dev live in it
    return pq.open_frame2(fr, expected_suite=K1, my_mesh=MESH, my_iid=my_iid, my_dev=my_dev, my_seal_seed=seal_seed,
                          sender_pk=spk, now=now, max_ahead_s=CH["delivery_limit_s"], seen=seen)


def test_pq16_the_chat_cells_keys_verify_for_a_pqk1_device():
    assert CH["chain"] == "PQ-12" and CH["human_iid"] == V["PQ-12"]["human_iid"]
    assert CK["cellA"]["member_id"] == CH["person_p"] == V["PQ-12"]["member_id"] != CK["cellB"]["member_id"]
    for c in ("cellA", "cellB"):
        k = CK[c]
        ipk = hc.unb64u(k["instance_pk"])
        assert hc.ed_pk_raw(hc.ed_sk(bytes.fromhex(k["instance_seed"]))) == ipk
        e = pq.check_cell_keys2(k["keys"], mesh_id=MESH, instance_id=k["instance_id"], inst_pk=ipk, pinned=None,
                                my_suite=K1, keys_ref=k["keys_ref"])
        assert e["sign_pk"] == k["sign_pk"] and e["seal_pk"] == k["seal_pk"]
        assert len(hc.unb64u(e["sign_pk"])) == 32 and len(hc.unb64u(e["seal_pk"])) == pq.XWING_PK


@pytest.mark.parametrize("vid", ["PQ-17", "PQ-18", "PQ-20"])
def test_person_to_cell_frames_open_and_pass_the_body_check(vid):
    v = V[vid]
    fr = v["frame"]
    assert (fr["v"], fr["suite"], fr["from_iid"], fr["from_dev"], fr["rcpt_dev"]) == (
        2, K1, CH["human_iid"], CK[v["from"]]["dev"], "cell")
    raw = _chat_open(fr, v["to"], v["from"], NOW, set())
    assert raw.decode() == v["body_jcs"] and len(raw) == v["body_len"]
    hdr = pq.hdr2(K1, fr["aead"], MESH, fr["from_iid"], fr["from_dev"], fr["to_iid"], fr["msg_id"], fr["exp"])
    assert hdr.hex() == v["hdr_hex"] and pq.sig_input2(hdr, raw).hex() == v["sig_input_hex"]
    b = pq.check_chat_body(raw, direction="to_cell", suite=K1)
    assert set(b) - {"pad"} == ({"v", "t", "of"} if b["t"] == "ack" else {"v", "t", "text", "conv", "ts"})


def test_pq19_cell_to_person_one_frame_per_live_device():
    v = V["PQ-19"]
    assert len({f["msg_id"] for f in v["frames"]}) == 1 and [f["rcpt_dev"] for f in v["frames"]] == [
        CK[n]["dev"] for n in v["to"]]
    for n, fr in zip(v["to"], v["frames"]):
        raw = _chat_open(fr, n, "cellA", NOW, set())
        assert raw.decode() == v["body_jcs"]
        hdr = pq.hdr2(K1, fr["aead"], MESH, fr["from_iid"], "", fr["to_iid"], fr["msg_id"], fr["exp"])
        assert pq.info2(hdr, fr["rcpt_dev"]).hex() == v["info_hex"][fr["rcpt_dev"]]
    b = pq.check_chat_body(raw, direction="to_device", suite=K1)
    assert b["conv"] == json.loads(V["PQ-17"]["body_jcs"])["conv"] and b["reply"] is True
    assert b["in_reply_to"] == V["PQ-17"]["frame"]["msg_id"]


def test_pq21_the_cells_ack_goes_to_the_sending_device_with_a_status():
    v = V["PQ-21"]
    raw = _chat_open(v["frame"], "f2", "cellA", NOW, set())
    b = pq.check_chat_body(raw, direction="to_device", suite=K1)
    assert (b["of"], b["status"]) == (V["PQ-17"]["frame"]["msg_id"], "inbox") and len(raw) == pq.ACK_SIZE
    assert v["frame"]["rcpt_dev"] == V["PQ-17"]["frame"]["from_dev"]
    with pytest.raises(hc.Refused):                               # a status is only ever on the cell's ack
        pq.check_chat_body(raw, direction="to_cell", suite=K1)


def test_pq17_pq18_own_and_other_persons_cell_differ_only_in_what_the_receiver_knows():
    """The frames are the same kind; the receiver tells own from other by the verified member of the human cell
    (its peer view) against its own member, never by anything in the frame (§34.19.6)."""
    own, other = V["PQ-17"]["expected"], V["PQ-18"]["expected"]
    assert (own["own_person"], own["authority"], own["person_hold"]) == (True, "user", "skip")
    assert (other["own_person"], other["authority"]) == (False, "none")
    for vid in ("PQ-17", "PQ-18"):
        assert set(V[vid]["frame"]) == pq.FRAME2_KEYS        # no body-kind hint in the clear (§34.19.5)


def test_pq22_chat_sizes_and_padding():
    v = V["PQ-22"]
    assert v["chat_cap"] == pq.chat_cap(K1) == pq.body_max(K1, 65536 - 1280)
    assert v["msg_sizes"]["65536"] == [2048, 4096, 16384, v["chat_cap"]]
    assert v["msg_sizes"]["16384"] == pq.msg_sizes(K1, 16384)
    assert v["largest_frame_bytes"] <= v["device_frame_max"] == 65536 - 1280
    for vid in ("PQ-17", "PQ-18", "PQ-19"):
        assert V[vid]["body_len"] in v["msg_sizes"]["65536"]
    for vid in ("PQ-20", "PQ-21"):
        assert V[vid]["body_len"] == v["ack_size"] == v["first_step"] == 2048
    base = {"v": 1, "t": "msg", "conv": pq.ulid(NOW * 1000, bytes(10)), "ts": NOW}
    assert len(pq.pad_msg({**base, "text": "x" * v["largest_text_len"]}, K1)) == v["chat_cap"]
    for n, want in ((1, 2048), (2000, 4096), (5000, 16384), (20000, v["chat_cap"])):
        assert len(pq.pad_msg({**base, "text": "y" * n}, K1)) == want


def test_conv_is_a_ulid():
    for vid in ("PQ-17", "PQ-18", "PQ-19"):
        assert pq.is_ulid(json.loads(V[vid]["body_jcs"])["conv"])
    assert pq.ulid(0, bytes(10)) == "0" * 26 and not pq.is_ulid("8" + "0" * 25)


def test_pq23_every_body_between_a_device_and_a_cell_is_one_of_the_steps():
    """v0.12.6 (§34.6.5): every body between a device and a cell is one of the shared steps, from 2 048 bytes; a
    whole decision too (its hashed pad: 512 without presence; `presence.pad` outside the hash)."""
    v = V["PQ-23"]
    L = v["body_lens"]
    assert L["approval_request"] == L["decision"] == L["decision_result"] == L["withdrawn"] == pq.BODY_MIN == 2048
    assert L["decision_without_presence"] == pq.DECISION_PAD == 512
    chain = pq.verify_chain2(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], mds=MDS, now=NOW)
    for kind, fr in v["frames"].items():
        if kind == "decision":
            raw = _chat_open(fr, "cellA", "f1", NOW, set())
            body = json.loads(raw)
            assert pq.check_decision2(body, fr, hold=v["hold"], chain=chain, now=NOW) > 0
            assert pq.decision_hash(K1, fr, body).hex() == v["decision_hash"]
        else:
            raw = _chat_open(fr, "f1", "cellA", NOW, set())
            pq.check_padded(raw)
        assert raw.decode() == v["bodies"][kind]
    # a decision whose pad misses the minimum is refused at the shape check
    body = json.loads(v["bodies"]["decision"])
    with pytest.raises(hc.Refused) as ei:
        pq.check_decision2({**body, "pad": body["pad"][:-1]}, v["frames"]["decision"], hold=v["hold"], chain=chain,
                           now=NOW)
    assert ei.value.step == "shape"


def test_an_ack_counts_only_for_its_own_msg_and_sender():
    """§34.19.2: an `ack` binds `of` to the frame's verified `from_iid`."""
    fr20 = V["PQ-20"]["frame"]
    b = json.loads(V["PQ-20"]["body_jcs"])
    m19 = V["PQ-19"]["frames"][0]["msg_id"]
    pq.check_ack(b, fr20, {m19: CH["human_iid"]})
    with pytest.raises(hc.Refused):
        pq.check_ack(b, fr20, {m19: "ins_" + "0" * 32})
    with pytest.raises(hc.Refused):
        pq.check_ack(b, fr20, {})


def test_the_wire_wins_pq23_passes_the_frame_layer_pq3_and_pq_n77_dont():
    """§34.6.5: the frame layer drops every body that isn't a padded step before any decision logic. PQ-23 passes it;
    PQ-3 (a decision-layer vector) and PQ-N77 don't, although both decisions verify at the decision layer."""
    chain = pq.verify_chain2(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], mds=MDS, now=NOW)
    pq.check_frame_body(V["PQ-23"]["bodies"]["decision"].encode(), K1)
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(V["PQ-3"]["body_jcs"].encode(), pq.PQ1)
    assert ei.value.step == "bad_frame"
    n77 = next(n for n in V["negatives"] if n["id"] == "PQ-N77")
    raw = _chat_open(n77["frame_body"], "cellA", "f1", NOW, set())
    assert pq.check_decision2(json.loads(raw), n77["frame_body"], hold=V["PQ-23"]["hold"], chain=chain, now=NOW) > 0


def test_pad_content_is_the_decision_layers_for_a_decision_and_the_frame_layers_otherwise():
    """§34.6.5 (who checks what): the frame layer checks length and presence of the pads; a decision's pad content is
    the decision layer's (PQ-N76 passes the frame layer, then `shape`), a msg's or an ack's the frame layer's."""
    n76 = next(n for n in V["negatives"] if n["id"] == "PQ-N76")
    raw = _chat_open(n76["chat_decision"], "cellA", "f1", NOW, set())
    pq.check_frame_body(raw, K1)                                    # length and pads present: passes
    chain = pq.verify_chain2(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], mds=MDS, now=NOW)
    with pytest.raises(hc.Refused) as ei:
        pq.check_decision2(json.loads(raw), n76["chat_decision"], hold=V["PQ-23"]["hold"], chain=chain, now=NOW)
    assert ei.value.step == "shape"
    n77 = next(n for n in V["negatives"] if n["id"] == "PQ-N77")
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(_chat_open(n77["frame_body"], "cellA", "f1", NOW, set()), K1)
    assert ei.value.step == "bad_frame"
    ack = json.loads(V["PQ-20"]["body_jcs"])
    bad = hc.jcs({**ack, "pad": "x" + ack["pad"][1:]})
    assert len(bad) == len(V["PQ-20"]["body_jcs"].encode())
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(bad, K1)
    assert ei.value.step == "bad_frame"


def test_v0127_the_smallest_step_and_every_positive_body_is_on_it():
    """v0.12.7 (SF3): every positive body is on the smallest step that holds it; PQ-N78 (one step too big) isn't."""
    for vid in ("PQ-17", "PQ-18", "PQ-19", "PQ-20", "PQ-21"):
        pq.check_frame_body(V[vid]["body_jcs"].encode(), K1)
    for raw in V["PQ-23"]["bodies"].values():
        pq.check_frame_body(raw.encode(), K1)
    n78 = next(n for n in V["negatives"] if n["id"] == "PQ-N78")
    raw = _chat_open(n78["frame_body"], "cellA", "f2", NOW, set())
    assert len(raw) == 4096
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(raw, K1)
    assert ei.value.step == "bad_frame"


def test_sf12_rgi_tags_and_bad_tags_are_documented():
    assert V["PQ-24"]["cases"][0]["expected"]
    assert "PQ-N79" in {n["id"] for n in V["negatives"]} and "PQ-N80" in {n["id"] for n in V["negatives"]}


def test_sf12_reference_presentation_cases():
    cases = V["PQ-24"]["cases"] + [n for n in V["negatives"] if n["id"] in {"PQ-N79","PQ-N80","PQ-N81","PQ-N82","PQ-N83","PQ-N84"}]
    for c in cases: assert pq.present_text(c["raw"]) == c["expected"]

def test_sf12_mixed_line_case():
    assert pq.present_text("hi there\nline two") == "> hi there\n> line two"


# --- v0.12.8: the frame layer's bodies (§34.6.5) -------------------------------------------------------------------
V128 = [n for n in V["negatives"] if 85 <= int(n["id"].removeprefix("PQ-N")) <= 95]
V128B = [n for n in V["negatives"] if int(n["id"].removeprefix("PQ-N")) in (96, 97)]


@pytest.mark.parametrize("neg", V128B, ids=lambda n: n["id"])
def test_v0128_a_value_off_its_format_passes_the_frame_layer_and_the_device_refuses_it(neg):
    raw = _chat_open(neg["cell_body"], "f1", "cellA", NOW, set())
    assert len(raw) == 2048 and pq.check_frame_body(raw, K1)
    with pytest.raises(hc.Refused) as ei:
        pq.check_padded(raw)
    assert ei.value.step == "bad_body" == neg["step"]


def test_v0128_pq23_item_is_in_the_proxys_formats():
    it = V["PQ-23"]["hold"]["item"]
    assert pq.is_item_id(it["id"]) and pq.is_person(it["sender"]["person"]) and pq.is_hold_id(V["PQ-23"]["hold"]["hold_id"])


@pytest.mark.parametrize("neg", V128, ids=lambda n: n["id"])
def test_v0128_each_new_negative_opens_is_on_its_step_and_is_dropped_at_the_frame_layer(neg):
    """Each v0.12.8 negative opens (the frame and its signature are fine), is exactly 2 048 bytes, and the frame layer
    drops it (`bad_frame`) before any chat, approval or decision logic."""
    raw = _chat_open(neg["frame_body"], neg["rcpt"], neg["sender"], NOW, set())
    assert len(raw) == 2048 == neg["body_len"] and neg["step"] == "bad_frame"
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(raw, K1)
    assert ei.value.step == "bad_frame"


def test_v0128_the_two_pad_body_hides_chosen_text_from_a_last_key_wins_parser():
    n85 = next(n for n in V["negatives"] if n["id"] == "PQ-N85")
    raw = _chat_open(n85["frame_body"], "cellA", "f2", NOW, set())
    assert raw.count(b'"pad":') == 2 and json.loads(raw)["pad"].strip(" ") == ""
    assert hc.jcs(json.loads(raw)) != raw


def _bodies():
    """One positive body of each of the six kinds, as the vectors carry them (all 2 048 bytes, all canonical)."""
    out = {"msg": V["PQ-17"]["body_jcs"], "ack_to_cell": V["PQ-20"]["body_jcs"], "ack_to_device": V["PQ-21"]["body_jcs"]}
    out.update(V["PQ-23"]["bodies"])
    return {k: json.loads(x) for k, x in out.items()}


def _repad(body):
    """`body` with its `pad` (a decision: `presence.pad`) set so JCS is exactly 2 048 bytes again (balanced)."""
    if body.get("t") == "decision" and isinstance(body.get("presence"), dict) and "pad" in body["presence"]:
        base = len(hc.jcs({**body, "presence": {**body["presence"], "pad": ""}}))
        return hc.jcs({**body, "presence": {**body["presence"], "pad": " " * (2048 - base)}})
    if "pad" not in body:
        return hc.jcs(body)
    base = len(hc.jcs({**body, "pad": ""}))
    return hc.jcs({**body, "pad": " " * (2048 - base)})


def _drops(raw):
    with pytest.raises(hc.Refused) as ei:
        pq.check_frame_body(raw, K1)
    assert ei.value.step == "bad_frame"


def test_v0128_every_positive_body_still_passes():
    for name, b in _bodies().items():
        assert pq.check_frame_body(hc.jcs(b), K1) == b, name
        assert _repad(b) == hc.jcs(b), name


@pytest.mark.parametrize("kind", ["msg", "ack_to_cell", "ack_to_device", "approval_request", "decision",
                                  "decision_result", "withdrawn"])
def test_v0128_closed_sets_presence_and_v_for_each_kind(kind):
    b = _bodies()[kind]
    req, opt = pq.BODY_KINDS[b["t"]][1:]
    _drops(_repad({**b, "zz": "x"}))                                  # an unknown key, balanced
    _drops(_repad({**b, "zz": "x", "v": 2 if b["v"] == 1 else 3}))    # ... whatever v says
    _drops(_repad({**b, "v": b["v"] + 1}))                            # an unknown v for a known t
    for k in ("Pad", "T", "pad ", ""):                                # case or a trailing space: unknown keys
        _drops(_repad({**b, k: " "}))
    for k in sorted(req - {"pad", "presence"}):                       # a missing required key, balanced
        _drops(_repad({x: y for x, y in b.items() if x != k}))
    if b["t"] != "decision":
        _drops(_repad({**b, "presence": {"pad": " " * 100}}))         # presence only on a decision
    if b["t"] != "msg":
        for k in ("reply", "in_reply_to"):
            _drops(_repad({**b, k: True if k == "reply" else "A" * 22}))


def test_v0128_nested_objects_are_closed():
    d = _bodies()["decision"]
    _drops(_repad({**d, "presence": {**d["presence"], "zz": "x"}}))
    _drops(_repad({**d, "presence": {x: y for x, y in d["presence"].items() if x != "signature"}}))
    r = _bodies()["approval_request"]
    _drops(_repad({**r, "item": {**r["item"], "zz": "x"}}))
    _drops(_repad({**r, "item": {**r["item"], "sender": {**r["item"]["sender"], "zz": "x"}}}))
    _drops(_repad({**r, "item": {x: y for x, y in r["item"].items() if x != "where"}}))


def test_v0128_optional_fields_are_optional_and_reply_comes_with_in_reply_to():
    m = {x: y for x, y in _bodies()["msg"].items() if x != "pad"}
    for extra in ({}, {"reply": True, "in_reply_to": "A" * 22}):
        pq.check_frame_body(pq.pad_msg({**m, **extra}, K1), K1)
    for extra in ({"reply": True}, {"in_reply_to": "A" * 22}, {"reply": False, "in_reply_to": "A" * 22},
                  {"reply": 1, "in_reply_to": "A" * 22}, {"reply": "true", "in_reply_to": "A" * 22}):
        _drops(pq.pad_msg({**m, **extra}, K1))
    pq.check_chat_body(V["PQ-19"]["body_jcs"].encode(), direction="to_device", suite=K1)   # both
    pq.check_chat_body(V["PQ-17"]["body_jcs"].encode(), direction="to_cell", suite=K1)     # neither


def test_v0128_reason_is_closed_and_only_with_refused():
    w = {x: y for x, y in _bodies()["withdrawn"].items() if x not in ("pad", "item_sha256")}
    r = {x: y for x, y in _bodies()["decision_result"].items() if x != "pad"}
    pq.check_frame_body(pq.padded({**w, "outcome": "refused", "reason": "out_of_reach"}, 2048), K1)
    pq.check_frame_body(pq.padded({**r, "outcome": "refused", "reason": "presence_counter"}, 2048), K1)
    _drops(pq.padded({**w, "outcome": "refused", "reason": "presence_counter"}, 2048))   # another kind's code
    _drops(pq.padded({**r, "outcome": "refused", "reason": "out_of_reach"}, 2048))
    _drops(pq.padded({**r, "outcome": "accepted", "reason": "internal"}, 2048))          # only with refused
    _drops(pq.padded({**w, "outcome": "released", "reason": "out_of_reach"}, 2048))
    _drops(pq.padded({**r, "outcome": "refused", "reason": "anything the cell likes"}, 2048))


def _refused_by_reader(body, step):
    raw = _repad(body)
    b = pq.check_frame_body(raw, K1)                       # the frame layer passes it
    with pytest.raises(hc.Refused) as ei:
        pq.check_formats(b)
    assert ei.value.step == step


def test_v0128_every_value_has_its_format_and_a_broken_one_is_refused():
    for name, b in _bodies().items():
        assert pq.check_formats(b) == b, name
    m, a = _bodies()["msg"], _bodies()["ack_to_device"]
    for bad in ({"conv": "x" * 26}, {"ts": -1}, {"ts": "1"}, {"text": ""}):
        _refused_by_reader({**m, **bad}, "bad_body")
    for bad in ({"of": "short"}, {"status": "read"}):
        _refused_by_reader({**a, **bad}, "bad_body")
    d = _bodies()["decision"]
    for bad in ({"decision": "maybe"}, {"exp": "soon"}, {"chain_seq": -1}, {"mesh_id": "msh_XYZ"},
                {"cell_iid": "ins_" + "0" * 31}, {"chain_head": "A" * 42}, {"item_sha256": "A" * 44},
                {"hold_id": "h_not base64url!!!!!!!"}):
        _refused_by_reader({**d, **bad}, "shape")
    r = _bodies()["approval_request"]
    for bad in ({"where": "Not A Mesh Name"}, {"mode": "yolo"}, {"id": ""}):
        _refused_by_reader({**r, "item": {**r["item"], **bad}}, "bad_body")
    for bad in ({"instance_id": "cell"}, {"name": "Release Bot!"}, {"name": "x" * 65}, {"person": "q"},
                {"person": "h_" + "A" * 15}, {"person": ""}):
        _refused_by_reader({**r, "item": {**r["item"], "sender": {**r["item"]["sender"], **bad}}}, "bad_body")
    for bad in ({"id": "m_" + "8" * 20}, {"id": r["item"]["id"].upper()}, {"where": "msh_" + "0" * 31}):
        _refused_by_reader({**r, "item": {**r["item"], **bad}}, "bad_body")
    pq.check_formats({**r, "item": {**r["item"], "where": "msh_" + "0" * 32}})          # the mesh_id fallback
    pq.check_formats({**r, "item": {**r["item"], "sender": {**r["item"]["sender"], "person": "mbr_" + "0" * 32}}})
    for bad in ("RRRRRRRRRRRRRRRRRRRRRR", "h_" + "R" * 21, "h_" + "R" * 23, "x_" + "R" * 22):
        _refused_by_reader({**r, "hold_id": bad}, "bad_body")
    _refused_by_reader({**_bodies()["withdrawn"], "outcome": "accepted"}, "bad_body")
    _refused_by_reader({**_bodies()["decision_result"], "outcome": "released"}, "bad_body")


def test_v0128_canonical_bytes():
    """Byte equality with JCS(parse(body)): each variant keeps 2 048 bytes (its pad shrunk) and parses to the same
    kind of body, but isn't its own JCS."""
    raw = hc.jcs(_bodies()["msg"])

    def shrink(r, n):
        out = r.replace(b'"pad":"' + b" " * n, b'"pad":"', 1)
        assert len(out) == 2048, len(out)
        return out
    _drops(shrink(raw.replace(b'{"conv"', b'{ "conv"', 1), 1))                     # whitespace outside strings
    _drops(shrink(raw.replace(b'"v":1}', b'"v":1.0}', 1), 2))                      # a number JCS writes as 1
    ts = str(_bodies()["msg"]["ts"]).encode()
    _drops(shrink(raw.replace(b'"ts":' + ts, b'"ts":' + str(2 ** 53).encode(), 1), 16 - len(ts)))  # beyond 2^53 - 1
    _drops(shrink(raw.replace(b'"text":"Please', b'"text":"\\u0050lease', 1), 5))  # an escape JCS doesn't write
    k = raw.index(b'"t":"msg"')
    _drops(shrink(raw[:k] + b'"t":"msg",' + raw[k:], 10))                          # a duplicate key, equal value


def test_v0128_the_45_827_byte_unknown_field_at_the_chat_cap():
    """The measured exposure, at full size: a `msg` at the pqk1 chat cap (46 027) carrying a 45 827-byte unknown field
    passed the v0.12.7 frame layer; v0.12.8 drops it."""
    m = {x: y for x, y in _bodies()["msg"].items() if x != "pad"}
    raw = pq.padded({**m, "zz": "z" * 45827}, pq.chat_cap(K1))
    assert len(raw) == pq.chat_cap(K1) == 46027
    _drops(raw)


def test_v0128_the_chat_cap_bound_per_suite():
    """§34.6.5 "Below the chat cap": the smallest relay frame_max at which the chat cap is still 2 048 bytes."""
    for suite, fm in ((pq.PQ1, 11309), (pq.PQK1, 6897), (pq.C1, 5403)):
        assert pq.chat_cap(suite, fm) >= pq.BODY_MIN > pq.chat_cap(suite, fm - 1)
        assert pq.chat_cap(suite, 16384) > pq.BODY_MIN                 # a clamp to 16 384 never reaches it


def test_v0128_a_lone_surrogate_is_bad_frame_never_an_error():
    """§34.6.5: a body with no UTF-8 (and so no JCS) form is dropped at the frame layer; it never raises (#2745 found
    UnicodeEncodeError escaping the frame layer). PQ-N98 is the shared vector; here also a decision and an ack."""
    n98 = next(n for n in V["negatives"] if n["id"] == "PQ-N98")
    raw = _chat_open(n98["frame_body"], "cellA", "f2", NOW, set())
    assert b"\\ud800" in raw and len(raw) == 2048
    _drops(raw)
    for name in ("ack_to_cell", "decision"):
        body = hc.jcs(_bodies()[name])
        k = body.index(b'"pad":"') + 7
        _drops(body[:k] + b"\\udfff" + body[k + 6:])            # same length, a lone low surrogate in the pad
