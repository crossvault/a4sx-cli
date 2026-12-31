"""H4 step 2 (spec mesh-registry v0.12 §34.2, §34.3, §34.5, §34.15.5, §34.16.5): the device chain and the pin.

The proxy's own verifier against the shared vectors (HC-4/5/6, PQ-4/5/6/9/10/11 and every chain, keys and PoP
negative), the FIDO snapshot it loads (a TEST snapshot refused without the staging switch), and HumanCellClient's
fetch, pin, rollback / head checks and the terminal confirmation (all eight words; more in
test_ipc_proxy_me_pin_v0123.py) against a fake registry.
"""
from __future__ import annotations

import copy
from tests._builders import load_python_module
import json
import pathlib
import types

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_human_chain_h4", cache=False)

V1 = json.loads((ROOT / "tests" / "vectors" / "human-cell-v1.json").read_text())
V2 = json.loads((ROOT / "tests" / "vectors" / "human-cell-pq1.json").read_text())
MDS = V2["mds"]
KOH = "key.a4sx.example"                     # the vectors' key origin host
C = ipc.hc_crypto()


def _v1chain(recs=None, pinned=None):
    return C.verify_chain(recs or V1["HC-4"]["records"], mesh_id=V1["HC-4"]["mesh_id"],
                          member_id=V1["HC-4"]["member_id"], key_origin_host=KOH, mds=MDS, now=V1["now"],
                          pinned=pinned)


def _v2chain(recs=None, pinned=None, member=None, mds=MDS, attest_from=0):
    return C.verify_chain(V2["PQ-4"]["records"] if recs is None else recs, mesh_id=V2["PQ-4"]["mesh_id"],
                          member_id=member or V2["PQ-4"]["member_id"], key_origin_host=KOH, mds=mds, now=V2["now"],
                          pinned=pinned, attest_from=attest_from)


# --- HC-4 / PQ-4 / PQ-9 / PQ-11: chains ---------------------------------------------------------------------------
def test_hc4_the_c1_chain():
    v = V1["HC-4"]
    ch = _v1chain()
    assert (ch["human_iid"], ch["seq"], ch["head"], ch["suite"]) == (v["human_iid"], 3, v["head"], ipc.HC_C1)
    assert sorted(ch["live"]) == v["live"] and ch["heads"] == v["prev_of_next"]
    for i, r in enumerate(v["records"]):
        assert ipc.hc_chain_sig_input(r).hex() == v["signing_inputs_hex"][i]
    K = V1["keys"]
    assert ipc.hc_human_iid(ipc.HC_C1, v["mesh_id"], v["member_id"], ipc.hc_unb64u(K["d1"]["sign_pk"]),
                            ipc.hc_unb64u(K["d1"]["seal_pk"])) == v["human_iid"] == "ins_378419eb0e6f2f9332d171a0e2a781df"
    assert v["head"] == "yzQQ9cEBICYteW-iqChq6IPSskdu0CKwUtyMTHTikAw"


def test_pq4_the_pq1_chain_with_attested_presence():
    v = V2["PQ-4"]
    ch = _v2chain()
    assert (ch["human_iid"], ch["seq"], ch["head"], ch["suite"]) == (v["human_iid"], 3, v["head"], ipc.HC_PQ1)
    assert sorted(ch["live"]) == v["live"] and ch["heads"] == v["prev_of_next"] and ch["pq_signatures"] is True
    for i, r in enumerate(v["records"]):
        assert ipc.hc_sha(ipc.hc_chain_sig_input(r)).hex() == v["signing_inputs_sha256"][i]
    d1, d3 = V2["keys"]["d1"]["dev"], V2["keys"]["d3"]["dev"]
    assert ch["counts"][d1] == 0 and ch["counts"][d3] >= 0
    assert C.decide_ok(ch, d3, key_origin_host=KOH, mds=MDS, now=V2["now"]) is None
    assert C.decide_ok(ch, d1, key_origin_host=KOH, mds=MDS, now=V2["now"]) is None
    assert C.decide_ok(ch, d3, key_origin_host=KOH, mds=None, now=V2["now"]) == "attestation_chain"   # no snapshot
    assert C.decide_ok(ch, d3, key_origin_host=None, mds=MDS, now=V2["now"]) == "presence_binding"   # no key origin
    assert C.decide_ok(_v2chain(V2["PQ-4"]["records"][:3]), V2["keys"]["d2"]["dev"], key_origin_host=KOH, mds=MDS,
                       now=V2["now"]) == "device_cannot_decide"
    assert C.decide_ok(ch, V2["keys"]["d2"]["dev"], key_origin_host=KOH, mds=MDS, now=V2["now"]) == "device_not_live"
    # the structure alone (attest_from past the end) needs no snapshot
    assert _v2chain(mds=None, attest_from=4)["head"] == v["head"]


def test_a_c1_decide_device_never_decides():
    ch = _v1chain()
    assert C.decide_ok(ch, V1["keys"]["d1"]["dev"], key_origin_host=KOH, mds=MDS, now=V1["now"]) == "presence_required"


def test_pq9_pqk1_chain_with_an_upgrade_and_pq11():
    v = V2["PQ-9"]
    ch = _v2chain(v["records"], member=v["member_id"])
    assert ch["suite"] == v["suite_after"] == ipc.HC_PQ1 and ch["root_suite"] == ipc.HC_PQK1
    assert {d: r["suite"] for d, r in ch["live"].items()} == v["live_suites"]
    _v2chain(v["records"], member=v["member_id"], pinned=v["pin_after_upgrade"])


def test_pq11_a_c1_device_upgrades_to_read_only():
    ch = _v2chain(V2["PQ-11"]["records"], member=V2["PQ-4"]["member_id"])
    d1 = V2["PQ-11"]["records"][-1]["dev"]
    assert ch["live"][d1]["suite"] == ipc.HC_PQK1 and ch["live"][d1]["caps"] == ["read"]
    assert ch["pq_signatures"] is False


# --- HC-5 / PQ-5: the words --------------------------------------------------------------------------------------
def test_hc5_and_pq5_fingerprints_and_words():
    v, K = V1["HC-5"], V1["keys"]
    F = ipc.hc_root_fingerprint(ipc.HC_C1, V1["HC-4"]["mesh_id"], V1["HC-4"]["member_id"],
                                ipc.hc_unb64u(K["d1"]["sign_pk"]), ipc.hc_unb64u(K["d1"]["seal_pk"]))
    assert F.hex() == v["F_hex"] and ipc.hc_words(F, 8) == v["F_words8"]
    assert " ".join(v["F_words8"]) == "deal adult winter member shove silver chair mimic"
    D = ipc.hc_device_fingerprint(ipc.HC_C1, v["human_iid"], v["D_dev"], ipc.hc_unb64u(K["d3"]["sign_pk"]),
                                  ipc.hc_unb64u(K["d3"]["seal_pk"]))
    assert D.hex() == v["D_hex"] and ipc.hc_words(D, 8) == v["D_words8"]
    v, K = V2["PQ-5"], V2["keys"]
    F = ipc.hc_root_fingerprint(ipc.HC_PQ1, V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"],
                                ipc.hc_unb64u(K["d1"]["sign_pk"]), ipc.hc_unb64u(K["d1"]["seal_pk"]))
    assert F.hex() == v["F_hex"] and ipc.hc_words(F, 8) == v["F_words8"]
    assert " ".join(v["F_words8"]) == "suit local priority champion fury company exhaust wife"
    d3 = next(r for r in V2["PQ-4"]["records"] if r.get("dev") == v["D_dev"] and r["t"] == "add")
    D = ipc.hc_device_fingerprint(ipc.HC_PQ1, V2["PQ-4"]["human_iid"], v["D_dev"], ipc.hc_unb64u(K["d3"]["sign_pk"]),
                                  ipc.hc_unb64u(K["d3"]["seal_pk"]), presence=d3["presence"])
    assert D.hex() == v["D_hex"] and ipc.hc_words(D, 8) == v["D_words8"]


# --- HC-6 / PQ-6 / PQ-10: PoP, auth and a cell's keys --------------------------------------------------------------
def test_hc6_pq6_pop_auth_and_cell_keys():
    K1, K2 = V1["keys"], V2["keys"]
    p = V1["HC-6"]["pop"]
    inp = ipc.hc_pop_input(ipc.HC_C1, p["method"], p["path_and_query"], p["ts"], p["nonce"], p["body"].encode())
    assert inp.decode() == p["input"]
    dev1 = {"dev": K1["d1"]["dev"], "sign_pk": K1["d1"]["sign_pk"]}
    C.verify_pop(p["header"], dev_rec=dev1, dev_suite=ipc.HC_C1, method=p["method"], path_q=p["path_and_query"],
                 body=p["body"].encode(), now=p["ts"], seen=set())
    a = V1["HC-6"]["auth"]
    ai = ipc.hc_auth_input(ipc.HC_C1, V1["HC-4"]["mesh_id"], V1["HC-4"]["human_iid"], K1["d1"]["dev"],
                           ipc.hc_unb64u(a["challenge_nonce"]))
    assert ai.hex() == a["input_hex"] and C.ed_verify(ipc.hc_unb64u(K1["d1"]["sign_pk"]), ipc.hc_unb64u(a["sig"]), ai)
    ck = V1["HC-6"]["cell_keys"]
    ki = ipc.hc_cell_keys_input(ipc.HC_C1, V1["HC-4"]["mesh_id"], K1["cell"]["instance_id"], ck["kseq"],
                                ipc.hc_unb64u(K1["cell"]["sign_pk"]), b"", ipc.hc_unb64u(K1["cell"]["seal_pk"]))
    assert ki.hex() == ck["input_hex"]
    p = V2["PQ-6"]["pop"]
    dev1 = {"dev": K2["d1"]["dev"], "sign_pk": K2["d1"]["sign_pk"]}
    C.verify_pop(p["header"], dev_rec=dev1, dev_suite=ipc.HC_PQ1, method=p["method"], path_q=p["path_and_query"],
                 body=p["body"].encode(), now=p["ts"], seen=set())
    a = V2["PQ-6"]["auth"]
    ai = ipc.hc_auth_input(ipc.HC_PQ1, V2["PQ-4"]["mesh_id"], V2["PQ-4"]["human_iid"], K2["d1"]["dev"],
                           ipc.hc_unb64u(a["challenge_nonce"]))
    assert ai.hex() == a["input_hex"] and C.do_verify(ipc.HC_PQ1, ipc.hc_unb64u(K2["d1"]["sign_pk"]),
                                                      ipc.hc_unb64u(a["sig"]), ai)
    c = V2["PQ-6"]["cell_keys"]
    inst_pk = ipc.hc_unb64u(K2["cell"]["instance_pk"])
    e = C.check_cell_keys(c["keys"], mesh_id=V2["PQ-4"]["mesh_id"], instance_id=K2["cell"]["instance_id"],
                          inst_pk=inst_pk, pinned=None, my_suite=ipc.HC_PQ1, keys_ref=c["keys_ref"])
    assert e["suite"] == ipc.HC_PQ1
    C.check_cell_keys(c["keys"], mesh_id=V2["PQ-4"]["mesh_id"], instance_id=K2["cell"]["instance_id"],
                      inst_pk=inst_pk, pinned=None, my_suite=ipc.HC_C1)
    v = V2["PQ-10"]
    assert C.check_cell_keys(v["keys"], mesh_id=V2["PQ-4"]["mesh_id"], instance_id=K2["cell"]["instance_id"],
                             inst_pk=inst_pk, pinned=v["pinned"], my_suite=ipc.HC_PQ1,
                             keys_ref=v["keys_ref"])["suite"] == ipc.HC_PQ1


# --- every chain / keys / PoP negative --------------------------------------------------------------------------
def _records(neg):
    return V2["PQ-4"]["records"][:neg["records_base"]] + neg["records_append"] if "records_base" in neg \
        else neg["records"]


def _neg_ids(V, kinds):
    return [n for n in V["negatives"] if any(k in n for k in kinds) or n["step"] == "strict"]


@pytest.mark.parametrize("neg", _neg_ids(V1, ("records", "cell_keys", "pop")), ids=lambda n: n["id"])
def test_c1_chain_keys_pop_negatives(neg):
    K = V1["keys"]
    with pytest.raises(ipc.HcRefused) as ei:
        if "records" in neg:
            _v1chain(neg["records"], pinned=neg.get("pinned"))
        elif "cell_keys" in neg:
            C.check_cell_keys(neg["cell_keys"], mesh_id=V1["HC-4"]["mesh_id"], instance_id=K["cell"]["instance_id"],
                              inst_pk=ipc.hc_unb64u(neg["pinned"]["sign_pk"]), pinned=neg["pinned"],
                              my_suite=ipc.HC_C1)
        elif "pop" in neg:
            p, seen = neg["pop"], set()
            for _ in range(2 if neg.get("twice") else 1):
                C.verify_pop(p["header"], dev_rec={"dev": K["d1"]["dev"], "sign_pk": K["d1"]["sign_pk"]},
                             dev_suite=ipc.HC_C1, method=p["method"], path_q=p["path_and_query"],
                             body=p["body"].encode(), now=neg.get("now", V1["now"]), seen=seen)
        else:
            if not C.ed_verify(ipc.hc_unb64u(neg["sign_pk"]), ipc.hc_unb64u(neg["sig"]), bytes.fromhex(neg["msg_hex"])):
                raise ipc.HcRefused("strict")
    assert ei.value.step == neg["step"], neg["id"]


@pytest.mark.parametrize("neg", _neg_ids(V2, ("records", "records_base", "cell_keys", "pop", "auth")),
                         ids=lambda n: n["id"])
def test_pq_chain_keys_pop_negatives(neg):
    K = V2["keys"]
    with pytest.raises(ipc.HcRefused) as ei:
        if "records" in neg or "records_base" in neg:
            member = neg.get("member_id") or (V2["PQ-9"]["member_id"] if neg.get("chain") == "PQ-9"
                                              else V2["PQ-4"]["member_id"])
            _v2chain(_records(neg), pinned=neg.get("pinned"), member=member)
        elif "cell_keys" in neg:
            C.check_cell_keys(neg["cell_keys"], mesh_id=V2["PQ-4"]["mesh_id"], instance_id=K["cell"]["instance_id"],
                              inst_pk=ipc.hc_unb64u(K["cell"]["instance_pk"]), pinned=neg["pinned"],
                              my_suite=ipc.HC_PQ1, keys_ref=neg.get("keys_ref"))
        elif "pop" in neg:
            p = neg["pop"]
            C.verify_pop(p["header"], dev_rec={"dev": K["d1"]["dev"], "sign_pk": K["d1"]["sign_pk"]},
                         dev_suite=ipc.HC_PQ1, method=p["method"], path_q=p["path_and_query"],
                         body=p["body"].encode(), now=neg.get("now", V2["now"]), seen=set())
        else:
            ai = ipc.hc_auth_input(ipc.HC_PQ1, V2["PQ-4"]["mesh_id"], V2["PQ-4"]["human_iid"], K["d1"]["dev"],
                                   ipc.hc_unb64u(neg["auth"]["challenge_nonce"]))
            if not C.do_verify(ipc.HC_PQ1, ipc.hc_unb64u(K["d1"]["sign_pk"]), ipc.hc_unb64u(neg["auth"]["sig"]), ai):
                raise ipc.HcRefused("signature")
    assert ei.value.step == PROXY_STEPS.get(neg["id"], neg["step"]), neg["id"]


#: where the proxy's strict first-sight check names a refusal differently from §34.16.1 (a known deviation, kept
#: visible here): a level-2 key on `compromised_acki` is `aaguid_not_allowed` there (check 5), the proxy's verdict
#: code `aaguid_compromised` here
PROXY_STEPS = {"PQ-N67": "aaguid_compromised"}


def _pin(monkeypatch, p):
    import hashlib
    monkeypatch.setattr(ipc, "HC_MDS_SHA256", hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest())


# --- the FIDO snapshot (§34.16.5): the test snapshot only with the staging switch -----------------------------------
def test_the_test_snapshot_is_refused_without_the_staging_switch(tmp_path, monkeypatch):
    import datetime
    p = tmp_path / "snapshot.json"
    p.write_text(json.dumps(MDS))
    today = datetime.date(2026, 12, 3)
    monkeypatch.delenv(ipc.HC_MDS_ALLOW_TEST_ENV, raising=False)
    assert ipc.HC_MDS_SHA256 == ""                                         # no release snapshot yet
    assert ipc.hc_load_mds(str(p), today) == (None, "unpinned")            # S1: only the pinned hash
    _pin(monkeypatch, p)
    assert ipc.hc_is_test_snapshot(MDS)
    assert ipc.hc_load_mds(str(p), today) == (None, "test_snapshot_refused")
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "0")
    assert ipc.hc_load_mds(str(p), today) == (None, "test_snapshot_refused")
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")
    snap, st = ipc.hc_load_mds(str(p), today)
    assert st == "test_snapshot_allowed" and snap["allow"] == MDS["allow"]
    assert ipc.hc_load_mds(str(p), datetime.date(2027, 1, 2)) == (None, "stale")
    assert ipc.hc_load_mds(str(tmp_path / "none.json"), today) == (None, "unset")
    (tmp_path / "bad.json").write_text("{")
    _pin(monkeypatch, tmp_path / "bad.json")
    assert ipc.hc_load_mds(str(tmp_path / "bad.json"), today) == (None, "unreadable")
    assert ipc.hc_load_mds(str(p), today) == (None, "unpinned")            # another file than the pinned one
    assert ipc.HC_TEST_MDS_KEYS_SHA256 == frozenset({
        "8c6423ca3690ea796688daf676603c08df66857a7c07aa05bda87b58e202d453",
        "a8e638b8a21f670351aace820e154301173b412171fddaf6f9625006e83c2889",
        "84ab4fbe575f9ba52863afd53ed87497c678c0b6f63e3b8bafd2e7e517d8c058",
        "590e5771423903fcc4130ef7e8b33ed859a1f7da17e25174ac9997099aa89051",
        "0ac30beb7208047e6d486005fe2397cf7dc99ed21693d791d2c141bbdd158105"})   # the registry's TEST_MDS_KEYS_SHA256


def test_the_test_snapshot_is_detected_by_source_or_by_a_root_key(tmp_path, monkeypatch):
    import base64
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    monkeypatch.delenv(ipc.HC_MDS_ALLOW_TEST_ENV, raising=False)
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "r")])
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    from cryptography.hazmat.primitives import serialization
    other = base64.urlsafe_b64encode(cert.public_bytes(serialization.Encoding.DER)).decode().rstrip("=")
    real = {**MDS, "source": "FIDO MDS3 BLOB 42", "roots": {a: [other] for a in MDS["roots"]},
            "roots_acki": {a: [other] for a in MDS.get("roots_acki", {})}}
    assert not ipc.hc_is_test_snapshot(real)
    p = tmp_path / "s.json"
    p.write_text(json.dumps(real))
    _pin(monkeypatch, p)
    assert ipc.hc_load_mds(str(p), datetime.date(2026, 12, 3))[1] == "ok"
    for snap in ({**real, "source": "a Test_Snapshot (of ours)"},
                 {**real, "roots": {**real["roots"], "00" * 16: MDS["roots"][MDS["allow"][0]]}}):
        assert ipc.hc_is_test_snapshot(snap)
        p.write_text(json.dumps(snap))
        _pin(monkeypatch, p)
        assert ipc.hc_load_mds(str(p), datetime.date(2026, 12, 3)) == (None, "test_snapshot_refused")


# --- HumanCellClient: fetch, pin, rollback, head, confirmation ----------------------------------------------------
_MP = None


@pytest.fixture(autouse=True)
def _mp(monkeypatch):
    global _MP
    _MP = monkeypatch
    yield


class FakeMesh:
    def __init__(self, tmp_path, recs, member, mesh_id, human_iid):
        self.mesh_id, self.member = mesh_id, member
        self.ident = types.SimpleNamespace(dir=str(tmp_path))
        self.recs = recs
        self.humans = {human_iid: {"instance_id": human_iid, "kind": "human", "member_id": member,
                                   "name": "Ann (person)", "chain_seq": len(recs) - 1, "chain_head": None,
                                   "resumed_at": 0}}
        self.lists, self.said, self.calls = {}, [], []

    def own_mbr(self):
        return self.member

    def say(self, text):
        self.said.append(text)

    def _call(self, method, path, **kw):
        self.calls.append((method, path))
        recs = self.recs
        return 200, {"chain": recs, "seq": len(recs) - 1, "head": ipc.hc_rec_hash(recs[-1]), "resumed_at": 0}


class FakeProxy:
    def __init__(self, mesh):
        self.mesh, self.events, self.agent = mesh, [], "bob"

    def event(self, kind, **kw):
        self.events.append((kind, kw))


def _client(tmp_path, recs, V=V2, mds=None):
    """A client whose release carries the vectors' snapshot (pinned, staging switch on): PQ-4's level-2 devices are
    valid when first seen, so they have chain authority."""
    if mds is None:
        import hashlib
        mds = tmp_path / "mds.json"
        mds.write_text(json.dumps(MDS))
        _MP.setattr(ipc, "HC_MDS_SHA256", hashlib.sha256(mds.read_bytes()).hexdigest())
        _MP.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")
        mds = str(mds)
    m = FakeMesh(tmp_path, recs, V["PQ-4" if V is V2 else "HC-4"]["member_id"],
                 V["PQ-4" if V is V2 else "HC-4"]["mesh_id"], V["PQ-4" if V is V2 else "HC-4"]["human_iid"])
    p = FakeProxy(m)
    hc = ipc.HumanCellClient(p, {"human_key_origin": KOH, "human_mds": mds})
    hc.clock = lambda: V["now"]
    return hc, m, p


def test_first_sight_pins_unconfirmed_then_extends(tmp_path):
    recs = V2["PQ-4"]["records"]
    hc, m, p = _client(tmp_path, recs[:2])
    ch = hc.fetch()
    pin = hc.pins().pin(m.mesh_id, m.member)
    assert pin["seq"] == 1 and pin["confirmed"] is False and pin["human_iid"] == ch["human_iid"]
    assert pin["suite_floor"] == ipc.HC_PQ1 and hc.fresh() is ch
    assert oct((tmp_path / ipc.HC_PIN_FILE).stat().st_mode & 0o777) == "0o600"
    m.recs = recs
    hc.fetch()
    assert hc.pins().pin(m.mesh_id, m.member)["seq"] == 3                   # the pin moved forward
    m.recs = recs[:3]
    with pytest.raises(ipc.HcRefused) as ei:
        hc.fetch()
    assert ei.value.step == "rollback" and any("isn't the one this cell pinned (rollback)" in t for t in m.said)
    assert hc.pins().pin(m.mesh_id, m.member)["seq"] == 3                   # a refused chain changes nothing


def test_a_fork_at_the_pinned_seq_is_refused(tmp_path):
    recs = V2["PQ-4"]["records"]
    hc, m, _p = _client(tmp_path, recs)
    hc.fetch()
    hc.pins().update(m.mesh_id, m.member, head=ipc.hc_rec_hash(recs[2]))      # the pinned head differs at seq 3
    with pytest.raises(ipc.HcRefused) as ei:
        hc.fetch()
    assert ei.value.step == "fork"


def test_another_root_is_a_pin_mismatch_until_forget_pin(tmp_path):
    v = V2["PQ-9"]
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    hc.fetch()
    other = [r for n in V2["negatives"] if n["id"] == "PQ-N9" for r in n["records"]]   # HC-4's c1 root
    m.recs = other
    with pytest.raises(ipc.HcRefused) as ei:
        hc.fetch()
    assert ei.value.step == "suite_downgrade"                                 # the floor is checked first
    assert any("without quantum-safe encryption" in t and "--cell bob --allow-legacy-suite" in t for t in m.said)
    hc.forget_pin()
    with pytest.raises(ipc.HcRefused) as ei:
        hc.fetch()
    assert ei.value.step == "suite_downgrade"                                 # the floor survives forget-pin
    hc.forget_pin(allow_legacy=True)
    m.recs = V1["HC-4"]["records"]
    h = V1["HC-4"]["human_iid"]
    m.humans = {h: {**next(iter(m.humans.values())), "instance_id": h}}
    hc.fetch()                                                                # pinned anew (the person chose it)
    assert hc.pins().pin(m.mesh_id, m.member)["suite"] == ipc.HC_C1 and v["member_id"]


def test_pin_mismatch_with_the_same_suite(tmp_path):
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    hc.fetch()
    pin = hc.pins().pin(m.mesh_id, m.member)
    rp = hc.pins().root_path(m.mesh_id, m.member)                            # the root on disk names another key
    with open(rp, encoding="utf-8") as f:
        root = json.load(f)
    with open(rp, "w", encoding="utf-8") as f:
        json.dump({**root, "root_sign_pk": V2["keys"]["d3"]["sign_pk"]}, f)
    with pytest.raises(ipc.HcRefused) as ei:
        hc.fetch()
    assert ei.value.step == "pin_mismatch" and pin["root_sign_pk"] != V2["keys"]["d3"]["sign_pk"]
    assert any("isn't the one this cell pinned (pin_mismatch)" in t for t in m.said)


def test_the_confirmation_takes_all_eight_words(tmp_path):
    hc, m, p = _client(tmp_path, V2["PQ-4"]["records"])
    words = V2["PQ-5"]["F_words8"]
    got = hc.request({"op": "pin_check"})
    assert got["ok"] and got["confirmed"] is False and "positions" not in got
    assert "words" not in json.dumps(got)                                      # §34.3: the terminal shows none
    ans = [w.upper() + " " for w in words]
    assert hc.request({"op": "pin_confirm", "words": ans}) == {"ok": True, "confirmed": True}
    assert hc.pins().pin(m.mesh_id, m.member)["confirmed"] is True
    assert hc.request({"op": "pin_check"})["confirmed"] is True
    fp = hc.request({"op": "fingerprint"})
    assert fp["full"] == V2["PQ-5"]["F_hex"] and fp["words8"] == words         # every word display: eight words
    assert hc.request({"op": "pin_confirm", "words": ans})["err"] == "no_challenge"   # used once


def test_three_wrong_confirmations_lock_the_pin(tmp_path):
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    words = V2["PQ-5"]["F_words8"]
    for k in range(3):
        got = hc.request({"op": "pin_check"})
        assert got["ok"], got
        ans = list(words)
        ans[k + 5] = "zoo" if ans[k + 5] != "zoo" else "abandon"               # one wrong word, late in the list
        r = hc.request({"op": "pin_confirm", "words": ans})
        assert r["ok"] is False and r["err"] == ("locked" if k == 2 else "mismatch")
        assert r["text"] == ipc.HC_TEXT_PIN_MISMATCH.format(mesh=m.mesh_id)
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "locked"}
    assert hc.fingerprint()["confirmed"] is False and "words8" not in hc.fingerprint()
    hc.request({"op": "forget_pin"})
    got = hc.request({"op": "pin_check"})
    assert got["ok"] and got["confirmed"] is False                           # pinned anew, unlocked


def test_a_challenge_from_another_pin_or_a_short_answer_is_refused(tmp_path, monkeypatch):
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    words = V2["PQ-5"]["F_words8"]
    hc.request({"op": "pin_check"})
    hc.challenge["pin_id"] = "AAAAAAAAAAAAAAAAAAAAAA"                          # a window of another pin
    assert hc.request({"op": "pin_confirm", "words": list(words)})["err"] == "no_challenge"
    assert hc.request({"op": "pin_confirm", "words": "a b c d"})["err"] == "no_challenge"
    hc.request({"op": "pin_check"})
    assert hc.request({"op": "pin_confirm", "words": list(words[:4])})["err"] == "bad_request"   # no sampling
    hc.request({"op": "pin_check"})
    assert hc.request({"op": "pin_confirm", "words": " ".join(words)})["err"] == "bad_request"


def test_paused_follows_the_fresh_revocation_list(tmp_path):
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    hiid = V2["PQ-4"]["human_iid"]
    assert hc.paused(hiid) is None                                            # no fresh list: fail closed
    m.lists[m.mesh_id] = {"exp": V2["now"] + 300, "entries": []}
    assert hc.paused(hiid) is False
    m.lists[m.mesh_id]["entries"] = [{"kind": "instance", "id": hiid, "at": 5}]
    assert hc.paused(hiid) is True
    hc.resumed_at = 6                                                         # a resume after that entry
    assert hc.paused(hiid) is False


def test_without_a_human_cell_or_crypto(tmp_path, monkeypatch):
    hc, m, _p = _client(tmp_path, V2["PQ-4"]["records"])
    m.humans = {}
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "no_human_cell"}
    monkeypatch.setattr(ipc, "_HC_CRYPTO", [])
    monkeypatch.setattr(ipc, "HumanCellCrypto", lambda: (_ for _ in ()).throw(ImportError("x")))
    hc2 = ipc.HumanCellClient(FakeProxy(m), {})
    assert hc2.unavailable == ipc.HC_TEXT_NO_CRYPTO
    assert hc2.request({"op": "pin_check"}) == {"ok": False, "err": "no_crypto", "text": ipc.HC_TEXT_NO_CRYPTO}


def test_the_peer_list_keeps_only_valid_human_views():
    ok = {"instance_id": "ins_" + "a" * 32, "kind": "human", "member_id": "mbr_x", "name": "Ann (person)"}
    assert ipc.hc_human_view_ok(ok)
    for bad in ({**ok, "kind": "agent"}, {**ok, "instance_id": "x"}, {**ok, "member_id": 3}, "x", None):
        assert not ipc.hc_human_view_ok(bad)
    assert copy.deepcopy(ok) == ok


def test_the_snapshot_keeps_compromised_missing_is_empty_and_a_non_list_is_refused(tmp_path, monkeypatch):
    """§34.16.5: `compromised` is a top-level list of AAGUIDs; missing = empty, else refused."""
    import datetime
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")
    today = datetime.date(2026, 12, 3)
    p = tmp_path / "s.json"
    base = {k: v for k, v in MDS.items() if k != "compromised"}
    for d, want in ((base, []), ({**base, "compromised": [MDS["allow"][0].upper()]}, [MDS["allow"][0].lower()])):
        p.write_text(json.dumps(d))
        _pin(monkeypatch, p)
        snap, st = ipc.hc_load_mds(str(p), today)
        assert st == "test_snapshot_allowed" and snap["compromised"] == want
    for bad in ("x" * 32, {"a": 1}, [1], ["ab"], None):
        p.write_text(json.dumps({**base, "compromised": bad}))
        _pin(monkeypatch, p)
        assert ipc.hc_load_mds(str(p), today) == (None, "unreadable")


def test_the_loader_keeps_roots_outside_the_allow_list(tmp_path, monkeypatch):
    """v0.12.2 §34.16.5: `roots` also covers plainly delisted AAGUIDs (R-3), never compromised ones."""
    import datetime
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")
    extra = "ab" * 16
    doc = {**MDS, "allow": MDS["allow"][:1], "roots": {**MDS["roots"], extra: MDS["roots"][MDS["allow"][0]]},
           "compromised": ["cd" * 16]}
    p = tmp_path / "s.json"
    p.write_text(json.dumps(doc))
    _pin(monkeypatch, p)
    snap, st = ipc.hc_load_mds(str(p), datetime.date(2026, 12, 3))
    assert st == "test_snapshot_allowed" and extra in snap["roots"] and MDS["allow"][1] in snap["roots"]
    assert snap["allow"] == MDS["allow"][:1] and snap["compromised"] == ["cd" * 16]
    p.write_text(json.dumps({**doc, "compromised": ["zz" * 16]}))
    _pin(monkeypatch, p)
    assert ipc.hc_load_mds(str(p), datetime.date(2026, 12, 3)) == (None, "unreadable")
