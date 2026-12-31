"""H4 step 1 (spec mesh-registry v0.12 §34.6, §34.15, §34.12): the proxy's sealed frames and signatures.

The proxy's own code (cli/ipc_proxy.py, HumanCellCrypto and the hc_* layouts) against the shared vectors: the standard
RFC 9180 / X-Wing / HPKE-PQ / RFC 10073 cases, every HC and PQ frame opens as recorded, every frame negative is refused
at the step the spec names, tampering and replay are refused, and a frame the proxy seals opens with the reference
construction (and the other way round). Without pyca `cryptography` the human-cell features are refused with a text.
"""
from __future__ import annotations

import base64
import builtins
import hashlib
import importlib.util
from tests._builders import load_python_module
import json
import pathlib
import subprocess
import sys

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

from cryptography.hazmat.bindings._rust import openssl as rust_openssl  # noqa: E402
from cryptography.hazmat.primitives import hpke  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402

from tests.vectors import human_cell_pq1_ref as pq  # noqa: E402
from tests.vectors import human_cell_v1_ref as hc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_human_crypto_h4", cache=False)

V1 = json.loads((ROOT / "tests" / "vectors" / "human-cell-v1.json").read_text())
V2 = json.loads((ROOT / "tests" / "vectors" / "human-cell-pq1.json").read_text())
DAY = 86400
SKEW = ipc.DELIVERY_SKEW_S   # 60 s: the delivery skew of §34.6.4, which the vectors use too (HC-N36, PQ-N62)
C = ipc.hc_crypto()


class Seen(dict):
    """The replay store's interface (HcReplayStore without a file)."""

    def __contains__(self, key):
        return dict.__contains__(self, tuple(key))

    def add(self, key, until):
        self[tuple(key)] = until

    def check_and_add(self, key, until):
        if tuple(key) in self:
            return False
        self[tuple(key)] = until
        return True


def _open1(fr, name, *, now=None, seen=None, my_iid=None, my_dev=None, sender_pk=None, sk=None):
    K = V1["keys"]
    return C.open_frame(fr, expected_suite=ipc.HC_C1, my_mesh=V1["HC-4"]["mesh_id"],
                        my_iid=my_iid or V1["HC-4"]["human_iid"], my_dev=my_dev or K[name]["dev"],
                        seal_sk=sk or bytes.fromhex(K[name]["seal_sk"]),
                        sender_pk=sender_pk or ipc.hc_unb64u(K["cell"]["sign_pk"]), now=now or V1["now"],
                        max_ahead_s=DAY, seen=Seen() if seen is None else seen, skew_s=SKEW)


def _open2(fr, name, *, expected=None, now=None, seen=None, my_iid=None, my_dev=None, sender_pk=None, seed=None,
           keys=None):
    K = keys or V2["keys"]
    return C.open_frame(fr, expected_suite=expected or ipc.HC_PQ1, my_mesh=V2["PQ-4"]["mesh_id"],
                        my_iid=my_iid or V2["PQ-4"]["human_iid"], my_dev=my_dev or K[name]["dev"],
                        seal_sk=seed or bytes.fromhex(K[name]["seal_seed"]),
                        sender_pk=sender_pk or ipc.hc_unb64u(V2["keys"]["cell"]["sign_pk"]), now=now or V2["now"],
                        max_ahead_s=DAY, seen=Seen() if seen is None else seen, skew_s=SKEW)


# --- the standard vectors, through the proxy's own key handling --------------------------------------------------------
@pytest.mark.parametrize("case", V1["rfc9180"], ids=lambda c: c["section"])
def test_rfc9180_base_vectors_of_the_c1_suites(case):
    aead = {1: "x25519-sha256-aes128gcm", 3: "x25519-sha256-chacha20poly1305"}[case["aead_id"]]
    suite = C._hpke(ipc.HC_C1, aead)
    assert C.x_pk(bytes.fromhex(case["skRm"])).hex() == case["pkRm"]
    sk = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(case["skRm"]))
    pt = rust_openssl.hpke._decrypt_with_aad(suite, bytes.fromhex(case["enc"] + case["ct"]), sk,
                                             bytes.fromhex(case["info"]), bytes.fromhex(case["aad"]))
    assert pt.hex() == case["pt"]


def test_rfc9180_aes256gcm_and_the_hpke_pq_vector():
    c = V2["standard"]["rfc9180_aes256gcm"]
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, C.aeads["aes256gcm"])
    pt = rust_openssl.hpke._decrypt_with_aad(suite, bytes.fromhex(c["enc"] + c["ct"]),
                                             x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(c["skRm"])),
                                             bytes.fromhex(c["info"]), bytes.fromhex(c["aad"]))
    assert pt.hex() == c["pt"]
    c = V2["standard"]["hpke_pq"]
    assert (c["kem_id"], c["kdf_id"], c["aead_id"]) == (0x647a, 1, 3)
    assert C.xwing_pk(bytes.fromhex(c["skRm"])).hex() == c["pkRm"]
    pt = rust_openssl.hpke._decrypt_with_aad(C._hpke(ipc.HC_PQ1, "chacha20poly1305"), bytes.fromhex(c["enc"] + c["ct"]),
                                             C.xwing_sk(bytes.fromhex(c["skRm"])), bytes.fromhex(c["info"]),
                                             bytes.fromhex(c["aad"]))
    assert pt.hex() == c["pt"]


@pytest.mark.parametrize("i", range(len(V2["standard"]["xwing"])))
def test_xwing_keys_from_the_seed(i):
    v = V2["standard"]["xwing"][i]
    assert C.xwing_pk(bytes.fromhex(v["seed"])).hex() == v["pk"]
    assert C.xwing_pk_ok(bytes.fromhex(v["pk"]))


def test_the_composite_matches_rfc10073():
    c = V2["standard"]["composite"]
    pk, sk = base64.b64decode(c["pk"]), base64.b64decode(c["sk"])
    m, ctx = base64.b64decode(c["m"]), base64.b64decode(c["ctx"])
    assert C.comp_pk(sk[:32], sk[32:]) == pk
    assert C.comp_verify(pk, base64.b64decode(c["s"]), m, b"")
    assert C.comp_verify(pk, base64.b64decode(c["sWithContext"]), m, ctx)
    assert not C.comp_verify(pk, base64.b64decode(c["sWithContext"]), m, b"")
    mine = C.comp_sign(sk[:32], sk[32:], m, ctx)
    assert C.comp_verify(pk, mine, m, ctx) and pq.comp_verify(pk, mine, m, ctx)      # the reference agrees


def test_rfc8032_strict_ed25519_and_hc_n19():
    n19 = next(n for n in V1["negatives"] if n["id"] == "HC-N19")
    assert not C.ed_verify(ipc.hc_unb64u(n19["sign_pk"]), ipc.hc_unb64u(n19["sig"]), bytes.fromhex(n19["msg_hex"]))
    n11 = next(n for n in V1["negatives"] if n["id"] == "HC-N11")
    r = n11["records"][1]                                    # the add d2 by d1, its signature malleated to S + L
    root_pk = ipc.hc_unb64u(V1["HC-4"]["records"][0]["sign_pk"])
    assert r["sig"] != V1["HC-4"]["records"][1]["sig"]
    assert not C.ed_verify(root_pk, ipc.hc_unb64u(r["sig"]), ipc.hc_chain_sig_input(r))
    good = V1["HC-4"]["records"][1]                                                 # the same record, its real sig
    assert C.ed_verify(root_pk, ipc.hc_unb64u(good["sig"]), ipc.hc_chain_sig_input(good))


# --- HC-1 … HC-3: c1 frames ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("vid", ["HC-1", "HC-2"])
def test_hc1_hc2_open_on_each_device(vid):
    v = V1[vid]
    body = v["body_jcs"].encode()
    hdr = bytes.fromhex(v["hdr_hex"])
    fr0 = v["frames"][0]
    assert ipc.hc_hdr(ipc.HC_C1, v["suite"], fr0["mesh_id"], fr0["from_iid"], fr0["from_dev"], fr0["to_iid"],
                      fr0["msg_id"], fr0["exp"]) == hdr
    assert ipc.hc_sig_input(ipc.HC_C1, hdr, body).hex() == v["sig_input_hex"]
    for fr in v["frames"]:
        name = "d1" if fr["rcpt_dev"] == V1["keys"]["d1"]["dev"] else "d3"
        assert ipc.hc_info(ipc.HC_C1, hdr, fr["rcpt_dev"]).hex() == v["info_hex"][fr["rcpt_dev"]]
        seen = Seen()
        assert _open1(fr, name, seen=seen) == body
        assert (fr["from_iid"], fr["from_dev"], fr["msg_id"]) in seen               # recorded after every check
        assert json.loads(body)["item_sha256"] == ipc.hc_b64u(ipc.hc_sha(ipc.hc_jcs(json.loads(body)["item"])))


def test_hc3_the_decision_frame_opens_at_the_cell():
    v = V1["HC-3"]
    K = V1["keys"]
    body = _open1(v["frame"], "cell", my_iid=K["cell"]["instance_id"], my_dev="cell",
                  sender_pk=ipc.hc_unb64u(K["d3"]["sign_pk"]))
    assert body.decode() == v["body_jcs"]
    assert ipc.hc_b64u(ipc.hc_sha(ipc.hc_jcs(v["item"]))) == v["item_sha256"]


# --- PQ-1 … PQ-3, PQ-9: v2 frames -----------------------------------------------------------------------------------
@pytest.mark.parametrize("vid", ["PQ-1", "PQ-2"])
def test_pq1_pq2_open_on_each_device(vid):
    v = V2[vid]
    body = v["body_jcs"].encode()
    hdr = bytes.fromhex(v["hdr_hex"])
    assert ipc.hc_sig_input(ipc.HC_PQ1, hdr, body).hex() == v["sig_input_hex"]
    assert C.comp_verify(ipc.hc_unb64u(V2["keys"]["cell"]["sign_pk"]), ipc.hc_unb64u(v["sig"]),
                         ipc.hc_sig_input(ipc.HC_PQ1, hdr, body), ipc.HC_PQ1.encode())
    for fr in v["frames"]:
        assert ipc.hc_hdr(ipc.HC_PQ1, fr["aead"], fr["mesh_id"], fr["from_iid"], fr["from_dev"], fr["to_iid"],
                          fr["msg_id"], fr["exp"]) == hdr
        name = "d1" if fr["rcpt_dev"] == V2["keys"]["d1"]["dev"] else "d3"
        assert ipc.hc_info(ipc.HC_PQ1, hdr, fr["rcpt_dev"]).hex() == v["info_hex"][fr["rcpt_dev"]]
        assert _open2(fr, name) == body


def test_pq3_the_decision_frame_opens_at_the_cell():
    v = V2["PQ-3"]
    K = V2["keys"]
    body = _open2(v["frame"], "cell", my_iid=K["cell"]["instance_id"], my_dev="cell",
                  sender_pk=ipc.hc_unb64u(K["d3"]["sign_pk"]))
    assert body.decode() == v["body_jcs"]
    b = json.loads(body)
    assert ipc.hc_decision_hash(ipc.HC_PQ1, v["frame"], b).hex() == v["decision_hash"]


def test_pq9_a_pqk1_frame_opens():
    v = V2["PQ-9"]
    k = v["keys"]
    body = C.open_frame(v["frame_pqk1"], expected_suite=ipc.HC_PQK1, my_mesh=V2["PQ-4"]["mesh_id"],
                        my_iid=v["human_iid"], my_dev=k["e2"]["dev"], seal_sk=bytes.fromhex(k["e2"]["seal_seed"]),
                        sender_pk=ipc.hc_unb64u(k["cell_pqk1"]["sign_pk"]), now=V2["now"], max_ahead_s=DAY,
                        seen=Seen(), skew_s=SKEW)
    assert body.decode() == v["body_jcs"] and ipc.hc_body_max(ipc.HC_PQK1) == v["body_max_pqk1"] == 46987


def test_pq7_sizes_and_pq8_selection():
    v = V2["PQ-7"]
    assert ipc.hc_body_max(ipc.HC_C1) == v["c1"]["body_max"] == 48108
    assert ipc.hc_body_max(ipc.HC_PQ1) == v["pq1"]["body_max"] == 43678
    assert ipc.hc_body_max(ipc.HC_PQ1, 16384) == v["pq1"]["body_max_at_16KiB"] == 6814
    for case in V2["PQ-8"]["cases"]:
        try:
            got = ipc.hc_strongest_common(case["sender"], case["recipients"])
        except ipc.HcRefused as e:
            got = "refused:" + e.step
        assert got == case["expected"]


# --- frame negatives (HC-N1…N10, N34; PQ-N1…N6, N16, N17, N18, N24, N41) ---------------------------------------------
@pytest.mark.parametrize("neg", [n for n in V1["negatives"] if "frame" in n], ids=lambda n: n["id"])
def test_c1_frame_negatives(neg):
    seen = Seen()
    with pytest.raises(ipc.HcRefused) as ei:
        for _ in range(2 if neg.get("twice") else 1):
            _open1(neg["frame"], neg["rcpt"], now=neg.get("now"), seen=seen)
    assert ei.value.step == neg["step"], neg["id"]


@pytest.mark.parametrize("neg", [n for n in V2["negatives"] if "frame" in n or "seal" in n or "select" in n],
                         ids=lambda n: n["id"])
def test_pq_frame_negatives(neg):
    K = V2["keys"]
    with pytest.raises(ipc.HcRefused) as ei:
        if "frame" in neg:
            _open2(neg["frame"], neg["rcpt"], now=neg.get("now"))
        elif "seal" in neg:
            C.seal(ipc.HC_PQ1, "chacha20poly1305", b"x" * neg["seal"]["body_len"],
                   lambda m: C.comp_sign(bytes.fromhex(K["cell"]["mldsa_seed"]), bytes.fromhex(K["cell"]["ed_seed"]),
                                         m, ipc.HC_PQ1.encode()),
                   ipc.hc_unb64u(K["d1"]["seal_pk"]), mesh_id=V2["PQ-4"]["mesh_id"], from_iid=K["cell"]["instance_id"],
                   from_dev="", to_iid=V2["PQ-4"]["human_iid"], msg_id="m", exp=V2["now"] + 900,
                   rcpt_dev=K["d1"]["dev"], frame_max=neg["seal"]["frame_max"])
        else:
            ipc.hc_strongest_common(neg["select"]["sender"], neg["select"]["recipients"])
    assert ei.value.step == neg["step"], neg["id"]


def test_the_composite_needs_both_halves_and_the_suite_context():
    """PQ-N4…N6 as signatures: one half of a valid composite never verifies; ctx is the suite id."""
    v = V2["PQ-1"]
    hdr, body = bytes.fromhex(v["hdr_hex"]), v["body_jcs"].encode()
    sig, spk = ipc.hc_unb64u(v["sig"]), ipc.hc_unb64u(V2["keys"]["cell"]["sign_pk"])
    inp = ipc.hc_sig_input(ipc.HC_PQ1, hdr, body)
    assert C.do_verify(ipc.HC_PQ1, spk, sig, inp)
    assert not C.comp_verify(spk, sig, inp, ipc.HC_C1.encode())
    assert not C.do_verify(ipc.HC_PQ1, spk, sig[:3309] + bytes(64), inp)
    assert not C.do_verify(ipc.HC_PQ1, spk, bytes(3309) + sig[3309:], inp)
    assert not C.ed_verify(spk[1952:], sig[3309:], inp)


# --- the proxy as the sender: what it seals opens with the reference (and with its own open) --------------------------
@pytest.mark.parametrize("suite,aead", [(ipc.HC_C1, "x25519-sha256-chacha20poly1305"),
                                        (ipc.HC_C1, "x25519-sha256-aes128gcm"),
                                        (ipc.HC_PQK1, "chacha20poly1305"), (ipc.HC_PQK1, "aes256gcm"),
                                        (ipc.HC_PQ1, "chacha20poly1305"), (ipc.HC_PQ1, "aes256gcm")])
def test_a_frame_the_proxy_seals_opens_with_the_reference(suite, aead):
    K1, K2 = V1["keys"], V2["keys"]
    mesh, cell, now = V2["PQ-4"]["mesh_id"], K2["cell"]["instance_id"], V2["now"]
    body = ipc.hc_jcs({"v": 1, "t": "msg", "text": "hello ü"})
    if suite == ipc.HC_C1:
        ed_seed = hashlib.sha256(b"h4 test c1 instance").digest()
        spk, sign = C.ed_pk(ed_seed), C.ed_sk(ed_seed).sign
        rcpt_pk, rcpt_sk = ipc.hc_unb64u(K1["d1"]["seal_pk"]), bytes.fromhex(K1["d1"]["seal_sk"])
    elif suite == ipc.HC_PQK1:
        ed_seed = hashlib.sha256(b"h4 test pqk1 cell").digest()
        spk, sign = C.ed_pk(ed_seed), C.ed_sk(ed_seed).sign
        rcpt_pk, rcpt_sk = ipc.hc_unb64u(K2["d1"]["seal_pk"]), bytes.fromhex(K2["d1"]["seal_seed"])
    else:
        ms, es = bytes.fromhex(K2["cell"]["mldsa_seed"]), bytes.fromhex(K2["cell"]["ed_seed"])
        spk = C.comp_pk(ms, es)
        sign = lambda m: C.comp_sign(ms, es, m, suite.encode())   # noqa: E731
        rcpt_pk, rcpt_sk = ipc.hc_unb64u(K2["d1"]["seal_pk"]), bytes.fromhex(K2["d1"]["seal_seed"])
    hiid, dev = "ins_" + "a" * 32, "dev_" + "1" * 16
    fr = C.seal(suite, aead, body, sign, rcpt_pk, mesh_id=mesh, from_iid=cell, from_dev="", to_iid=hiid,
                msg_id="AAAAAAAAAAAAAAAAAAAAAA", exp=now + 600, rcpt_dev=dev)
    kw = dict(my_mesh=mesh, my_iid=hiid, my_dev=dev, sender_pk=spk, now=now, max_ahead_s=DAY, seen=set())
    if suite == ipc.HC_C1:
        assert hc.open_frame(fr, my_sk=rcpt_sk, **kw) == body
    else:
        assert pq.open_frame2(fr, expected_suite=suite, my_seal_seed=rcpt_sk, **kw) == body
    kw["seen"] = Seen()
    assert C.open_frame(fr, expected_suite=suite, seal_sk=rcpt_sk, skew_s=SKEW, **kw) == body


def test_tampering_and_replay_are_refused():
    v = V2["PQ-1"]
    fr = v["frames"][0]
    name = "d1" if fr["rcpt_dev"] == V2["keys"]["d1"]["dev"] else "d3"
    ct = bytearray(ipc.hc_unb64u(fr["ct"]))
    ct[10] ^= 1
    for bad, step in [({**fr, "ct": ipc.hc_b64u(bytes(ct))}, "open"), ({**fr, "exp": fr["exp"] - 1}, "open"),
                      ({**fr, "from_iid": "ins_" + "e" * 32}, "open"), ({**fr, "extra": 1}, "shape"),
                      ({**fr, "aead": "aes128gcm"}, "shape"), ({**fr, "v": 1}, "suite_downgrade"),
                      ({**fr, "enc": fr["enc"] + "AA"}, "bad_enc"), ({**fr, "exp": True}, "shape")]:
        with pytest.raises(ipc.HcRefused) as ei:
            _open2(bad, name)
        assert ei.value.step == step, (bad.keys(), step)
    seen = Seen()
    _open2(fr, name, seen=seen)
    with pytest.raises(ipc.HcRefused) as ei:
        _open2(fr, name, seen=seen)
    assert ei.value.step == "replay"
    # a failed frame never enters the replay store: the genuine one still opens after a tampered copy
    seen2 = Seen()
    with pytest.raises(ipc.HcRefused):
        _open2({**fr, "ct": ipc.hc_b64u(bytes(ct))}, name, seen=seen2)
    assert not seen2 and _open2(fr, name, seen=seen2)


def test_the_replay_store_survives_a_restart_and_fails_closed(tmp_path, monkeypatch):
    import time
    p = tmp_path / "replay.json"
    s = ipc.HcReplayStore(str(p))
    assert s.check_and_add(("ins_a", "dev_b", "m1"), int(time.time()) + 300) is True
    assert s.check_and_add(("ins_a", "dev_b", "m1"), int(time.time()) + 300) is False      # once (S2)
    log = tmp_path / "replay.json.log"                                   # N6: an append-only log next to it
    assert ("ins_a", "dev_b", "m1") in s and oct(log.stat().st_mode & 0o777) == "0o600"
    s2 = ipc.HcReplayStore(str(p))
    assert ("ins_a", "dev_b", "m1") in s2 and ("ins_a", "dev_b", "m2") not in s2
    s2.check_and_add(("ins_a", "dev_b", "m2"), int(time.time()) - 1)                     # ran out: not a replay
    assert ("ins_a", "dev_b", "m2") not in ipc.HcReplayStore(str(p))
    p.write_text("{not json")                                                            # corrupt: fail closed
    s3 = ipc.HcReplayStore(str(p))
    assert ("ins_x", "dev_y", "anything") in s3
    with pytest.raises(ipc.HcRefused) as ei:
        s3.check_and_add(("ins_x", "dev_y", "m3"), int(time.time()) + 60)
    assert ei.value.step == "replay_store"
    monkeypatch.setattr(ipc.HcReplayStore, "OTHER_QUOTA", 1)        # full (v0.12.6: per sender): refuse, never evict
    s4 = ipc.HcReplayStore(None)
    s4.check_and_add(("a", "b", "1"), int(time.time()) + 60)
    with pytest.raises(ipc.HcRefused):
        s4.check_and_add(("a", "b", "2"), int(time.time()) + 60)
    assert ("a", "b", "1") in s4


def test_concurrent_copies_of_one_frame_open_once(monkeypatch):
    """S2: the check and the record are one step, so two threads with the same frame can't both pass."""
    import threading
    monkeypatch.setattr(ipc.time, "time", lambda: float(V2["now"]))           # the vectors' clock
    v = V2["PQ-1"]
    fr = v["frames"][0]
    name = "d1" if fr["rcpt_dev"] == V2["keys"]["d1"]["dev"] else "d3"
    store, out = ipc.HcReplayStore(None), []

    def go():
        try:
            out.append(_open2(fr, name, seen=store))
        except ipc.HcRefused as e:
            out.append(e.step)
    ts = [threading.Thread(daemon=True, target=go) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert sum(1 for x in out if isinstance(x, bytes)) == 1 and out.count("replay") == 5


@pytest.mark.parametrize("suite", [ipc.HC_PQK1, ipc.HC_PQ1, ipc.HC_C1])
def test_every_withdrawn_outcome_has_the_same_length(suite):
    """B2: the relay sees ct lengths; a `withdrawn` frame's length must not tell it the decision."""
    hold = "h_" + "Q" * 22
    bodies = [ipc.hc_withdrawn_body(hold, "released", None, "A" * 43), ipc.hc_withdrawn_body(hold, "released"),
              ipc.hc_withdrawn_body(hold, "denied", None, "B" * 43), ipc.hc_withdrawn_body(hold, "expired"),
              ipc.hc_withdrawn_body(hold, "refused", "out_of_reach"), ipc.hc_withdrawn_body(hold, "refused",
                                                                                         "sender_revoked")]
    assert {len(ipc.hc_jcs(b)) for b in bodies} == {ipc.HC_WITHDRAWN_LEN}
    K = V2["keys"]
    sign = (lambda m: C.comp_sign(bytes.fromhex(K["cell"]["mldsa_seed"]), bytes.fromhex(K["cell"]["ed_seed"]), m,
                                  suite.encode())) if suite == ipc.HC_PQ1 else C.ed_sk(b"\x07" * 32).sign
    rcpt = ipc.hc_unb64u(V1["keys"]["d1"]["seal_pk"] if suite == ipc.HC_C1 else K["d1"]["seal_pk"])
    aead = ipc.HC_SUITES[suite]["aead"][0]
    lens = {len(C.seal(suite, aead, ipc.hc_jcs(b), sign, rcpt, mesh_id="msh_x", from_iid="ins_c", from_dev="",
                       to_iid="ins_h", msg_id="AAAAAAAAAAAAAAAAAAAAAA", exp=1, rcpt_dev="dev_" + "1" * 16)["ct"])
            for b in bodies}
    assert len(lens) == 1


def test_strict_base64url():
    for bad in ("AA==", "A+", "A/", "AB", 5, None):
        with pytest.raises(ipc.HcRefused):
            ipc.hc_unb64u(bad)
    assert ipc.hc_unb64u("AA") == b"\x00"


def test_the_bip39_list_is_the_pinned_one():
    wl = ipc.hc_bip39()
    assert len(wl) == 2048 and wl[0] == "abandon" and wl[-1] == "zoo"
    assert hashlib.sha256(("\n".join(wl) + "\n").encode()).hexdigest() == V1["bip39_english_sha256"]


# --- without cryptography -------------------------------------------------------------------------------------------
def test_without_cryptography_the_features_are_refused_with_the_text(monkeypatch):
    real = builtins.__import__

    def no_crypto(name, *a, **kw):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("no cryptography here")
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    monkeypatch.setattr(ipc, "_HC_CRYPTO", [])
    with pytest.raises(ipc.HcUnavailable) as ei:
        ipc.hc_crypto()
    assert str(ei.value) == ipc.HC_TEXT_NO_CRYPTO
    assert "cryptography" in ipc.HC_TEXT_NO_CRYPTO and "a4sx mesh held" in ipc.HC_TEXT_NO_CRYPTO


def test_the_proxy_still_runs_without_cryptography(tmp_path):
    """The module imports and its capabilities answer with no `cryptography` importable at all."""
    block = tmp_path / "block"
    block.mkdir()
    (block / "cryptography").mkdir()
    (block / "cryptography" / "__init__.py").write_text("raise ImportError('blocked for the test')\n")
    code = ("import sys; sys.path.insert(0, %r); import importlib.util as u; "
            "s = u.spec_from_file_location('p', %r); m = u.module_from_spec(s); s.loader.exec_module(m); "
            "assert 'cryptography' not in sys.modules or sys.modules['cryptography'] is None; "
            "import json; print(json.dumps(m.mesh_capabilities() if hasattr(m, 'mesh_capabilities') else {}))"
            % (str(block), str(ROOT / "cli" / "ipc_proxy.py")))
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_reg2_challenge_is_the_spec_and_2634_reference_layout():
    """§34.17.2: SHA-256("a4sx-human-presence-reg/2" ‖ 0x00 ‖ lp(suite) ‖ lp(human_iid) ‖ lp(dev) ‖ sign_pk ‖ seal_pk),
    as #2634's reference verifier builds it; reg/1 stays until this branch takes #2634's vectors."""
    sp, xp = b"\x01" * 32, b"\x02" * 1216
    want = hashlib.sha256(b"a4sx-human-presence-reg/2\x00" + b"\x00\x0ca4sx-hc-pqk1" + b"\x00\x08ins_abcd"
                          + b"\x00\x14dev_0123456789abcdef" + sp + xp).digest()
    assert ipc.hc_presence_reg_challenge("a4sx-hc-pqk1", "ins_abcd", "dev_0123456789abcdef", sp, xp, b"c", b"p",
                                         version=2) == want
    assert ipc.HC_REG_VERSION == 2
