"""The shared human-cell vectors (spec mesh-registry v0.12 §34.12, `tests/vectors/human-cell-v1.json`), checked with
pyca `cryptography`: the RFC 9180 base-mode cases our suites use open; every HC vector recomputes or opens exactly as
recorded; every negative is refused at the step the spec names. The JavaScript side (H3) runs the same file.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519

from tests.vectors import human_cell_v1_ref as hc

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-v1.json").read_text(encoding="utf-8"))
NOW = V["now"]
K = V["keys"]
MESH = V["HC-4"]["mesh_id"]
MEMBER = V["HC-4"]["member_id"]
HIID = V["HC-4"]["human_iid"]
CELL = K["cell"]["instance_id"]
RECS = V["HC-4"]["records"]
DAY = 86400


def _dev(name):
    return K[name]["dev"]


def _chain(n=4):
    return hc.verify_chain(RECS[:n], mesh_id=MESH, member_id=MEMBER)


@pytest.mark.parametrize("case", V["rfc9180"], ids=lambda c: c["section"])
def test_pyca_hpke_passes_the_rfc9180_base_vectors(case):
    aead = {1: hpke.AEAD.AES_128_GCM, 3: hpke.AEAD.CHACHA20_POLY1305}[case["aead_id"]]
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, aead)
    sk = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(case["skRm"]))
    assert hc.x_pk_raw(sk).hex() == case["pkRm"]
    pt = rust_openssl.hpke._decrypt_with_aad(suite, bytes.fromhex(case["enc"] + case["ct"]), sk,
                                             bytes.fromhex(case["info"]), bytes.fromhex(case["aad"]))
    assert pt.hex() == case["pt"]


def test_hc4_the_chain_and_its_hashes():
    ch = _chain()
    assert ch["head"] == V["HC-4"]["head"] and ch["seq"] == V["HC-4"]["seq"] == 3
    assert sorted(ch["live"]) == V["HC-4"]["live"] == sorted([_dev("d1"), _dev("d3")])
    for i, r in enumerate(RECS):
        assert hc.chain_sig_input(r).hex() == V["HC-4"]["signing_inputs_hex"][i]
        assert hc.rec_hash(r) == V["HC-4"]["prev_of_next"][i]
        if i:
            assert r["prev"] == V["HC-4"]["prev_of_next"][i - 1]     # prev = SHA-256 of JCS of the FULL record
    assert HIID == hc.human_iid(MESH, MEMBER, hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(K["d1"]["seal_pk"]))


def test_hc5_fingerprints():
    F = hc.root_fingerprint(MESH, MEMBER, hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(K["d1"]["seal_pk"]))
    assert F.hex() == V["HC-5"]["F_hex"]
    bits = int.from_bytes(F, "big")
    assert [(bits >> (256 - 11 * (i + 1))) & 0x7FF for i in range(8)] == V["HC-5"]["F_indices8"]
    assert len(V["HC-5"]["F_words8"]) == 8 and V["bip39_english_sha256"].startswith("2f5eed53")
    D = hc.device_fingerprint(HIID, V["HC-5"]["D_dev"], hc.unb64u(K["d3"]["sign_pk"]), hc.unb64u(K["d3"]["seal_pk"]))
    assert D.hex() == V["HC-5"]["D_hex"]


@pytest.mark.parametrize("vid", ["HC-1", "HC-2"])
def test_hc1_hc2_cell_to_human_frames_open_on_each_device(vid):
    v = V[vid]
    body = v["body_jcs"].encode()
    hdr = bytes.fromhex(v["hdr_hex"])
    assert hc.sig_input(hdr, body).hex() == v["sig_input_hex"]
    assert hc.pt_bytes(body, hc.unb64u(v["sig"])).hex() == v["pt_hex"]
    assert {fr["rcpt_dev"] for fr in v["frames"]} == {_dev("d1"), _dev("d3")}
    for fr in v["frames"]:
        assert fr["suite"] == v["suite"]
        name = "d1" if fr["rcpt_dev"] == _dev("d1") else "d3"
        assert hc.info_bytes(hdr, fr["rcpt_dev"]).hex() == v["info_hex"][fr["rcpt_dev"]]
        got = hc.open_frame(fr, my_mesh=MESH, my_iid=HIID, my_dev=fr["rcpt_dev"],
                            my_sk=bytes.fromhex(K[name]["seal_sk"]), sender_pk=hc.unb64u(K["cell"]["sign_pk"]),
                            now=NOW, max_ahead_s=DAY, seen=set())
        assert got == body
        assert json.loads(got)["item_sha256"] == hc.b64u(hc.sha(hc.jcs(json.loads(got)["item"])))


def test_hc3_the_decision_opens_and_holds():
    v = V["HC-3"]
    fr = v["frame"]
    seen = set()
    body = hc.open_frame(fr, my_mesh=MESH, my_iid=CELL, my_dev="cell", my_sk=bytes.fromhex(K["cell"]["seal_sk"]),
                         sender_pk=hc.unb64u(K["d3"]["sign_pk"]), now=NOW, max_ahead_s=DAY, seen=seen)
    assert body.decode() == v["body_jcs"]
    assert hc.b64u(hc.sha(v["item_jcs"].encode())) == v["item_sha256"] == hc.b64u(hc.sha(hc.jcs(v["item"])))
    hc.check_decision(json.loads(body), fr, hold={"hold_id": v["hold_id"], "item": v["item"],
                                                  "hold_exp": v["hold_exp"]}, chain=_chain(), now=NOW)
    assert (HIID, _dev("d3"), fr["msg_id"]) in seen          # recorded only after every check passed


def test_hc6_pop_auth_and_cell_keys():
    v = V["HC-6"]
    p = v["pop"]
    inp = hc.pop_input(p["method"], p["path_and_query"], p["ts"], p["nonce"], p["body"].encode())
    assert inp.decode() == p["input"]
    hiid, dev, ts, nonce, sig = p["header"].split(".", 1)[1].split(".")
    assert (hiid, dev, int(ts), nonce) == (HIID, _dev("d1"), p["ts"], p["nonce"])
    assert hc.ed_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(sig), inp)
    a = v["auth"]
    ai = hc.auth_input(MESH, HIID, _dev("d1"), hc.unb64u(a["challenge_nonce"]))
    assert ai.hex() == a["input_hex"] and hc.ed_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(a["sig"]), ai)
    c = v["cell_keys"]
    ki = hc.cell_keys_input(MESH, CELL, c["kseq"], hc.unb64u(K["cell"]["sign_pk"]), hc.unb64u(K["cell"]["seal_pk"]))
    assert ki.hex() == c["input_hex"] and hc.ed_verify(hc.unb64u(K["cell"]["sign_pk"]), hc.unb64u(c["ksig"]), ki)


def _pop_check(p, now, seen):
    if abs(now - p["ts"]) > hc.POP_SKEW_S:
        raise hc.Refused("pop_window")
    key = (HIID, _dev("d1"), p["nonce"])
    if key in seen:
        raise hc.Refused("pop_replay")
    inp = hc.pop_input(p["method"], p["path_and_query"], p["ts"], p["nonce"], p["body"].encode())
    if not hc.ed_verify(hc.unb64u(K["d1"]["sign_pk"]), hc.unb64u(p["header"].rsplit(".", 1)[1]), inp):
        raise hc.Refused("signature")
    seen.add(key)


@pytest.mark.parametrize("neg", V["negatives"], ids=lambda n: n["id"])
def test_every_negative_is_refused_at_its_step(neg):
    now = neg.get("now", NOW)
    with pytest.raises(hc.Refused) as ei:
        if "frame" in neg:
            name = neg["rcpt"]
            seen: set = set()
            for _ in range(2 if neg.get("twice") else 1):
                hc.open_frame(neg["frame"], my_mesh=MESH, my_iid=HIID, my_dev=_dev(name),
                              my_sk=bytes.fromhex(K[name]["seal_sk"]), sender_pk=hc.unb64u(K["cell"]["sign_pk"]),
                              now=now, max_ahead_s=DAY, seen=seen)
        elif "records" in neg:
            hc.verify_chain(neg["records"], mesh_id=MESH, member_id=MEMBER, pinned=neg.get("pinned"))
        elif "decision_frame" in neg:
            fr = neg["decision_frame"]
            chain = _chain(neg.get("chain_len", 4))
            seen = set()
            for _ in range(2 if neg.get("twice") else 1):
                # the frame's signer must be a device of the chain the proxy just fetched (§34.9 step 4)
                dev = next((r for r in RECS if r.get("dev") == fr["from_dev"] and "sign_pk" in r), None)
                if dev is None:
                    raise hc.Refused("device_not_live")
                body = hc.open_frame(fr, my_mesh=MESH, my_iid=CELL, my_dev="cell",
                                     my_sk=bytes.fromhex(K["cell"]["seal_sk"]), sender_pk=hc.unb64u(dev["sign_pk"]),
                                     now=now, max_ahead_s=DAY, seen=seen)
                hc.check_decision(json.loads(body), fr, chain=chain, now=now, gate=neg.get("gate"),
                                  hold={"hold_id": V["HC-3"]["hold_id"], "item": V["HC-3"]["item"],
                                        "hold_exp": V["HC-3"]["hold_exp"]})
        elif "cell_keys" in neg:
            hc.check_cell_keys(neg["cell_keys"], mesh_id=MESH, instance_id=CELL, pinned=neg["pinned"])
        elif "pop" in neg:
            seen = set()
            for _ in range(2 if neg.get("twice") else 1):
                _pop_check(neg["pop"], now, seen)
        elif neg["step"] == "strict":
            if not hc.ed_verify(hc.unb64u(neg["sign_pk"]), hc.unb64u(neg["sig"]), bytes.fromhex(neg["msg_hex"])):
                raise hc.Refused("strict")
        else:
            pytest.fail(f"unhandled negative {neg['id']}")
    assert ei.value.step == neg["step"], (neg["id"], ei.value.step)


def test_a_non_strict_verifier_would_accept_hc_n19():
    """Why HC-N19 is a vector: OpenSSL alone accepts the identity key with an all-zero signature; the small-order key
    check of §34.6.2 is what refuses it."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    n19 = next(n for n in V["negatives"] if n["id"] == "HC-N19")
    ed25519.Ed25519PublicKey.from_public_bytes(hc.unb64u(n19["sign_pk"])).verify(
        hc.unb64u(n19["sig"]), bytes.fromhex(n19["msg_hex"]))      # no exception: accepted


def test_the_info_fits_the_rfc9180_minimum():
    """§34.6.3: the context is hashed into `info` (46 bytes), inside the 64 bytes RFC 9180 §7.2.1 asks every
    implementation to take."""
    v = V["HC-1"]
    for info in v["info_hex"].values():
        assert len(bytes.fromhex(info)) == 46 <= 64
