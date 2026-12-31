"""H4 round 2, B1 (spec v0.12.1 §34.17, the review's revision): chain authority by approval level, as the proxy
verifies a chain. Only a device valid at its level when FIRST SEEN signs add / remove / grant (level 2: attested
against this proxy's snapshot then; level 1: binding and a UV registration; level 3: never), except the bootstrap,
which holds only while the chain has never held a level-1/2 device and only for a passkey that came with the root or
with a record that carried by_presence. Upgrades never add a credential. Q6: who gets approval requests.

Chains are built here with the reference construction (tests/vectors/human_cell_pq1_ref.py) over fixed seeds."""
from __future__ import annotations

import hashlib
import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

pytest.importorskip("cryptography.hazmat.primitives.hpke")

import importlib.util  # noqa: E402

from tests.vectors import human_cell_pq1_ref as pq  # noqa: E402
from tests.vectors import human_cell_v1_ref as hcref  # noqa: E402
from tests.vectors.make_human_cell_v1 import seed  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_human_levels_h4", cache=False)

V2 = json.loads((ROOT / "tests" / "vectors" / "human-cell-pq1.json").read_text())
MDS = V2["mds"]
NOW = V2["now"]
MESH, MEMBER = V2["PQ-4"]["mesh_id"], "mbr_" + "e5" * 16
KOH = "key.a4sx.example"
S = ipc.HC_PQK1
C = ipc.hc_crypto()
AAG_KEY = hashlib.sha256(b"aaguid:security-key").digest()[:16]
ATT_KEY = pq.p256_sk(seed("mds:att:key"))
LEAF_KEY = next(r for r in V2["PQ-4"]["records"] if r.get("presence", {}).get("authenticator") == "roaming")[
    "presence"]["attestation"]["x5c"][0]
UP, UV, AT = 0x01, 0x04, 0x40


class Dev:
    def __init__(self, name):
        self.name = name
        self.dev = "dev_" + hashlib.sha256(name.encode()).hexdigest()[:16]
        self.ed = pq.v1.ed_sk(seed(f"lv:{name}.ed"))
        self.spk = pq.v1.ed_pk_raw(self.ed)
        self.xpk = pq.xwing_pk(seed(f"lv:{name}.x"))
        self.psk = pq.p256_sk(seed(f"lv:{name}.p256"))
        self.cred_id = hashlib.sha256(f"cred:{name}".encode()).digest()[:16]
        self.count = 0
        self.cred = None


class Chain:
    def __init__(self, root, level, **kw):
        self.hiid = pq.human_iid2(S, MESH, MEMBER, root.spk, root.xpk)
        r = {"v": 2, "suite": S, "t": "root", "mesh_id": MESH, "member_id": MEMBER, "human_iid": self.hiid, "seq": 0,
             "dev": root.dev, "sign_pk": hcref.b64u(root.spk), "seal_pk": hcref.b64u(root.xpk),
             "caps": ["read", "decide"] if level in (1, 2) else ["read"], "keystore": "webcrypto", "at": NOW - 900}
        self.recs = [self.sign(self.reg(root, r, level, **kw), root)]

    def reg(self, d, r, level, fmt=None, auth=None, uv=True):
        kind = "browser"
        auth = auth or {1: "phone", 2: "roaming", 3: "platform"}[level]
        cred = {"kind": kind, "authenticator": auth, "rp_id": KOH, "origin": "https://" + KOH,
                "cred_id": hcref.b64u(d.cred_id), "alg": -7, "pk": hcref.b64u(pq.p256_pk(d.psk)), "uv": uv,
                "level": level}
        ch = pq.presence_reg_challenge(S, self.hiid, d.dev, d.spk, d.xpk)
        if (fmt or ("packed" if level == 2 else "none")) == "packed":
            att = pq.make_attestation("packed", d.psk, d.cred_id, AAG_KEY, KOH, "https://" + KOH, ch, att_sk=ATT_KEY,
                                      x5c=[hcref.unb64u(LEAF_KEY)])
        else:
            att = pq.make_attestation("none", d.psk, d.cred_id, bytes(16), KOH, "https://" + KOH, ch,
                                      flags=UP | AT | (UV if uv else 0))
        d.cred = cred
        return {**r, "presence": {**cred, "attestation": att}}

    @staticmethod
    def sign(r, d):
        return {**r, "sig": hcref.b64u(d.ed.sign(pq.chain_sig_input2(r)))}

    def by(self, r, signer, flags=UP | UV):
        signer.count += 1
        r = {**r, "by_presence": pq.make_assertion(signer.psk, signer.cred_id, KOH, "https://" + KOH,
                                                   pq.presence_chain_challenge(r), flags=flags, count=signer.count)}
        return self.sign(r, signer)

    def base(self, t, d, signer, **f):
        return {"v": 2, "suite": S, "t": t, "mesh_id": MESH, "human_iid": self.hiid, "seq": len(self.recs),
                "prev": hcref.rec_hash(self.recs[-1]), "dev": d.dev, "by": signer.dev, "at": NOW - 800 + len(self.recs),
                **f}

    def add(self, d, signer, level=None, flags=UP | UV, **kw):
        r = self.base("add", d, signer, sign_pk=hcref.b64u(d.spk), seal_pk=hcref.b64u(d.xpk),
                      caps=["read", "decide"] if level in (1, 2) else ["read"], keystore=kw.pop("keystore", "webcrypto"))
        if level is not None:
            r = self.reg(d, r, level, **kw)
        self.recs.append(self.by(r, signer, flags))
        return self

    def remove(self, d, signer):
        r = self.base("remove", d, signer)
        self.recs.append(self.sign(r, signer) if d is signer else self.by(r, signer))
        return self


def verify(chain, mds=MDS, strict=False, judged=None, pinned=None):
    return C.verify_chain(chain.recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=mds, now=NOW,
                          strict=strict, judged=judged, pinned=pinned)


def void(chain, d, **kw):
    """S-A: the chain stands; what a signer without authority added confers nothing (an inert device)."""
    v = verify(chain, **kw)
    assert d.dev in v["inert"] and v["auth"][d.dev] is False
    return v


def refused(chain, step, **kw):
    with pytest.raises(ipc.HcRefused) as ei:
        verify(chain, **kw)
    assert ei.value.step == step


def test_a_level2_root_valid_at_first_sight_adds_a_level1_phone():
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    v = verify(ch)
    assert v["levels"] == {a.dev: 2, p.dev: 1} and v["auth"] == {a.dev: True, p.dev: True}
    assert C.decide_ok(v, p.dev, key_origin_host=KOH, mds=None, now=NOW) is None     # level 1 needs no snapshot
    assert C.decide_ok(v, a.dev, key_origin_host=KOH, mds=MDS, now=NOW) is None


def test_an_unattested_level2_signer_has_no_authority():
    a, r = Dev("a"), Dev("r")
    ch = Chain(a, 2, fmt="none").add(r, a)                     # level 2 with attestation "none"
    void(ch, r)
    refused(ch, "attestation_none", strict=True)              # the registry's view refuses the root itself
    v = verify(Chain(a, 2, fmt="none"))
    assert v["auth"][a.dev] is False
    assert C.decide_ok(v, a.dev, key_origin_host=KOH, mds=MDS, now=NOW) == "device_cannot_decide"


def test_a_delisted_aaguid_at_first_sight_has_no_authority_and_a_later_delisting_loses_decide():
    a, r = Dev("a"), Dev("r")
    delisted = {**MDS, "allow": [x for x in MDS["allow"] if x != AAG_KEY.hex()]}
    ch = Chain(a, 2).add(r, a)
    v = verify(ch, mds=delisted)                              # N-17: delisted at first sight, past records stand
    assert r.dev not in v["inert"] and v["auth"][a.dev] is False
    refused(ch, "aaguid_not_allowed", mds=delisted, strict=True)
    v = void(ch, r, mds=None)                                 # no snapshot: no level 2, and nothing cached ...
    assert all(x is not None for x in v["judged"].values()) and not [k for k, x in v["judged"].items() if x is False]
    v = verify(ch, judged=v["judged"])                        # ... so it is judged when the snapshot arrives
    assert v["auth"][a.dev] is True and r.dev not in v["inert"]
    root_only = Chain(a, 2)
    root_only.recs = ch.recs[:1]
    first = verify(root_only)                                 # judged valid with the chain at head 0 only
    v = verify(ch, mds=delisted, judged=first["judged"])      # delisted since: r (seq 1) came after, so it's void
    assert v["auth"][a.dev] is False and r.dev in v["inert"]
    v = verify(ch, judged=hc_merge(first["judged"], v["judged"]))   # ... so a snapshot listing it again restores it
    assert v["auth"][a.dev] is True and r.dev not in v["inert"]


def test_level1_needs_uv_on_every_chain_assertion():
    a, p, r = Dev("a"), Dev("p"), Dev("r")
    ok = Chain(a, 1).add(r, a)
    assert verify(ok, mds=None)["auth"][a.dev] is True        # level 1: no attestation, no snapshot
    refused(Chain(a, 1).add(p, a, 1, flags=UP), "presence_uv")
    refused(Chain(a, 1, uv=False), "presence_uv")


def test_level_and_caps_pair():
    a = Dev("a")
    refused(Chain(a, 1, auth="roaming"), "presence_level")
    c = Chain(a, 3)
    root = dict(c.recs[0])
    root["caps"] = ["read", "decide"]
    c.recs = [Chain.sign({k: v for k, v in root.items() if k != "sig"}, a)]
    refused(c, "presence_level")


def test_the_bootstrap_and_its_edges():
    a, p, q, x = Dev("a"), Dev("p"), Dev("q"), Dev("x")
    ch = Chain(a, 3).add(p, a, 1)                              # a level-3 root adds the first deciding phone
    v = verify(ch)
    assert v["auth"] == {a.dev: False, p.dev: True}
    void(Chain(a, 3).add(p, a, 1).add(q, a), q)               # closed once a level-1 device is live
    refused(Chain(a, 3).add(p, a, 1).add(q, a), "by_cannot_sign", strict=True)
    void(Chain(a, 3).add(p, a, 1).remove(p, p).add(q, a), q)  # and stays closed (never held)
    assert verify(Chain(a, 3).add(x, a, 3).add(p, x, 1))["auth"][p.dev] is True   # a by_presence passkey may too
    void(Chain(a, 3).add(x, a).add(p, x, 1), p)               # no passkey: never
    refused(Chain(a, 3, uv=True).add(p, a, 1, flags=UP), "presence_uv")    # the bootstrap signer's UV


def test_a_level3_signer_is_refused_while_a_decider_is_live():
    a, p, x, q = Dev("a"), Dev("p"), Dev("x"), Dev("q")
    void(Chain(a, 2).add(p, a, 1).add(x, a, 3).add(q, x), q)
    refused(Chain(a, 2).add(p, a, 1).add(x, a, 3).add(q, x), "by_cannot_sign", strict=True)
    v = verify(Chain(a, 2).add(x, a, 3).remove(x, x))         # a level-3 device may always remove itself
    assert x.dev not in v["live"]


def test_an_upgrade_never_adds_a_credential():
    """B1: a credential-less (read) pqk1 device upgrading to pq1 can't register a passkey on the way."""
    a, r = Dev("a"), Dev("r")
    ch = Chain(a, 2).add(r, a)
    comp = pq.CompSK(seed("lv:r.mldsa"), seed("lv:r.ed2"))
    nx = pq.xwing_pk(seed("lv:r.x2"))
    up = {"v": 2, "suite": ipc.HC_PQ1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
          "seq": len(ch.recs), "prev": hcref.rec_hash(ch.recs[-1]), "dev": r.dev, "by": r.dev,
          "sign_pk": hcref.b64u(comp.pk()), "seal_pk": hcref.b64u(nx), "caps": ["read"], "keystore": "webcrypto",
          "at": NOW - 10}
    plain = pq.sign_upgrade(up, r.ed, comp)
    ch.recs.append(plain)
    assert verify(ch)["live"][r.dev]["suite"] == ipc.HC_PQ1
    ch.recs[-1] = pq.sign_upgrade({**up, "presence": {"kind": "browser", "authenticator": "platform", "rp_id": KOH,
                                                     "origin": "https://" + KOH, "cred_id": "AAAA", "alg": -7,
                                                     "pk": hcref.b64u(pq.p256_pk(r.psk)), "uv": True, "level": 3}},
                                  r.ed, comp)
    refused(ch, "presence_unexpected")                        # §34.17.4: any credential for a device without one


def test_approval_requests_go_only_to_level_1_2_deciders_above_the_floor():
    a, p, x, k = Dev("a"), Dev("p"), Dev("x"), Dev("k")
    ch = Chain(a, 2).add(p, a, 1).add(x, a, 3).add(k, a, 2, keystore="file")   # a security key on a plain file
    v = verify(ch)
    hc = ipc.HumanCellClient.__new__(ipc.HumanCellClient)
    # never level 3; v0.12.3 S4 (§34.9 step 1): a level-2 security key on a same-user keystore is asked
    assert set(hc.deciders(v, {"suite_floor": S})) == {a.dev, p.dev, k.dev}
    assert hc.deciders(v, {"suite_floor": ipc.HC_PQ1}) == {}                     # never below the pin's floor


def grant(chain, d, signer, level, fmt=None):
    r = chain.base("grant", d, signer, caps=["read", "decide"], keystore="webcrypto")
    r = chain.reg(d, r, level, fmt=fmt)
    chain.recs.append(chain.by(r, signer))
    return chain


def test_b1_prime_a_grant_with_the_same_cred_id_is_a_new_first_sight():
    """The reviewer's reproduction: x at level 3 (fmt none), then a grant to level 2 with the SAME cred_id and fmt none.
    The level-3 verdict must not carry over: x gets no authority, and what x adds is void."""
    a, x, y = Dev("a"), Dev("x"), Dev("y")
    ch = grant(Chain(a, 2).add(x, a, 3), x, a, 2, fmt="none")
    v = verify(ch)
    assert v["levels"][x.dev] == 2 and v["auth"][x.dev] is False
    void(ch.add(y, x), y)
    refused(ch, "attestation_none", strict=True)


def test_b1_prime_an_upgrade_keeping_the_cred_id_is_judged_again():
    """An upgrade that keeps cred_id but registers over new keys with a bad creation is a new first sight."""
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    comp = pq.CompSK(seed("lv:p.mldsa"), seed("lv:p.ed2"))
    nx = pq.xwing_pk(seed("lv:p.x2"))
    up = {"v": 2, "suite": ipc.HC_PQ1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
          "seq": len(ch.recs), "prev": hcref.rec_hash(ch.recs[-1]), "dev": p.dev, "by": p.dev,
          "sign_pk": hcref.b64u(comp.pk()), "seal_pk": hcref.b64u(nx), "caps": ["read", "decide"],
          "keystore": "webcrypto", "at": NOW - 10}
    pres = {**p.cred, "attestation": pq.make_attestation("none", p.psk, p.cred_id, bytes(16), KOH, "https://" + KOH,
                                                         b"\x00" * 32, flags=UP | AT | UV)}   # a wrong challenge
    up = {**up, "presence": pres}
    p.count += 1
    up = {**up, "by_presence": pq.make_assertion(p.psk, p.cred_id, KOH, "https://" + KOH,
                                                 pq.presence_chain_challenge(up), count=p.count)}
    ch.recs.append(pq.sign_upgrade(up, p.ed, comp))
    v = verify(ch)
    assert v["auth"][p.dev] is False                            # the old verdict didn't carry over
    refused(ch, "presence_challenge", strict=True)


def hc_merge(a, b):
    return ipc.hc_merge_verdicts(a, b)


# B5: a real snapshot never lists a compromised AAGUID in `allow` (§34.16.5)
COMPROMISED = {**MDS, "allow": [x for x in MDS["allow"] if x != AAG_KEY.hex()], "compromised": [AAG_KEY.hex()]}


def test_transitive_voiding_after_a_compromise_verdict():
    a, k, p, q = Dev("a"), Dev("k"), Dev("p"), Dev("q")
    ch = Chain(a, 1).add(k, a, 2).add(p, k, 1).add(q, p, 1)    # a phone root; a key k adds p, p adds q
    v = verify(ch)
    assert all(v["auth"][d.dev] for d in (a, k, p, q))
    v = verify(ch, mds=COMPROMISED, judged=v["judged"])
    assert v["auth"][a.dev] is True and v["auth"][k.dev] is False
    assert {p.dev, q.dev} <= v["inert"]                          # all that k conferred, and what that conferred
    assert verify(ch, judged=v["judged"])["auth"][k.dev] is False   # final


def test_one_failing_device_never_refuses_the_chain_and_removals_still_apply():
    a, p, k = Dev("a"), Dev("p"), Dev("k")
    ch = Chain(a, 1).add(k, a, 2, fmt="none").add(p, a, 1)
    ch.remove(p, k)                                              # k has no authority, but a level-2 removal applies
    v = verify(ch)
    assert p.dev not in v["live"] and v["auth"][a.dev] is True and v["auth"][k.dev] is False
    refused(ch, "attestation_none", strict=True)


def test_b3_no_snapshot_never_keeps_level2_authority_and_a_compromise_stays_final_through_the_pin(tmp_path):
    """The reviewer's repro through the real HcPinStore: first pin with the snapshot; a compromise verdict; put and
    reload; then no snapshot. Nothing gives the key its authority back."""
    a, r = Dev("a"), Dev("r")
    ch = Chain(a, 2).add(r, a)
    first = verify(ch)
    assert first["auth"][a.dev] is True
    v = verify(ch, mds=None, judged=first["judged"])            # no snapshot: never True at level 2
    assert v["auth"][a.dev] is False and r.dev in v["inert"]
    store = ipc.HcPinStore(str(tmp_path / "pin.json"))
    store.put(MESH, MEMBER, first)
    bad = verify(ch, mds=COMPROMISED, judged=store.pin(MESH, MEMBER)["judged"])
    assert bad["auth"][a.dev] is False
    store.put(MESH, MEMBER, bad)
    judged = ipc.HcPinStore(str(tmp_path / "pin.json")).pin(MESH, MEMBER)["judged"]
    assert False in judged.values()
    for mds in (None, MDS):
        v = verify(ch, mds=mds, judged=judged)
        assert v["auth"][a.dev] is False and r.dev in v["inert"]


def test_b4_an_inert_devices_upgrade_never_refuses_the_chain():
    """The reviewer's repro: an L2 root adds an L1 phone; the phone upgrades pqk1 -> pq1; no snapshot."""
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    comp = pq.CompSK(seed("lv:p.mldsa"), seed("lv:p.ed3"))
    nx = pq.xwing_pk(seed("lv:p.x3"))
    up = {"v": 2, "suite": ipc.HC_PQ1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
          "seq": len(ch.recs), "prev": hcref.rec_hash(ch.recs[-1]), "dev": p.dev, "by": p.dev,
          "sign_pk": hcref.b64u(comp.pk()), "seal_pk": hcref.b64u(nx), "caps": ["read", "decide"],
          "keystore": "webcrypto", "at": NOW - 10}
    chal = pq.presence_reg_challenge(ipc.HC_PQ1, ch.hiid, p.dev, comp.pk(), nx)
    up["presence"] = {**p.cred, "attestation": pq.make_attestation("none", p.psk, p.cred_id, bytes(16), KOH,
                                                                   "https://" + KOH, chal, flags=UP | AT | UV)}
    p.count += 1
    up["by_presence"] = pq.make_assertion(p.psk, p.cred_id, KOH, "https://" + KOH, pq.presence_chain_challenge(up),
                                          count=p.count)
    ch.recs.append(pq.sign_upgrade(up, p.ed, comp))
    assert verify(ch, strict=True)["auth"][p.dev] is True
    assert verify(ch)["auth"][p.dev] is True
    v = verify(ch, mds=None)                                    # this release: no snapshot
    assert p.dev in v["inert"] and v["live"][p.dev]["suite"] == ipc.HC_PQ1


def test_an_upgrade_must_register_the_same_credential():
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    comp = pq.CompSK(seed("lv:p.mldsa"), seed("lv:p.ed4"))
    nx = pq.xwing_pk(seed("lv:p.x4"))
    up = {"v": 2, "suite": ipc.HC_PQ1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
          "seq": len(ch.recs), "prev": hcref.rec_hash(ch.recs[-1]), "dev": p.dev, "by": p.dev,
          "sign_pk": hcref.b64u(comp.pk()), "seal_pk": hcref.b64u(nx), "caps": ["read", "decide"],
          "keystore": "webcrypto", "at": NOW - 10,
          "presence": {**p.cred, "cred_id": hcref.b64u(b"other-credential"), "attestation": {}}}
    p.count += 1
    up["by_presence"] = pq.make_assertion(p.psk, p.cred_id, KOH, "https://" + KOH, pq.presence_chain_challenge(up),
                                          count=p.count)
    ch.recs.append(pq.sign_upgrade(up, p.ed, comp))
    refused(ch, "presence_unexpected", strict=True)
    refused(ch, "presence_unexpected")


def test_credential_ids_are_1_to_1023_bytes():
    a = Dev("a")
    r = Chain(a, 1).recs[0]
    for n, ok in ((1, True), (1023, True), (1024, False)):
        rr = {**r, "presence": {**r["presence"], "cred_id": hcref.b64u(b"c" * n)}}
        try:
            C.check_presence_reg(rr, S, "ins_x", KOH, None, NOW, attest=False)
            got = True
        except ipc.HcRefused as e:
            got = e.step
        assert got is True if ok else got == "presence_registration"


def _upgrade(ch, d, new_suite=ipc.HC_PQ1, caps=None, presence="same", tag="u"):
    comp = pq.CompSK(seed(f"lv:{d.name}.{tag}.mldsa"), seed(f"lv:{d.name}.{tag}.ed"))
    nx = pq.xwing_pk(seed(f"lv:{d.name}.{tag}.x"))
    old = next(r for r in reversed(ch.recs) if r.get("dev") == d.dev and "sign_pk" in r)
    up = {"v": 2, "suite": new_suite, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
          "seq": len(ch.recs), "prev": hcref.rec_hash(ch.recs[-1]), "dev": d.dev, "by": d.dev,
          "sign_pk": hcref.b64u(comp.pk()), "seal_pk": hcref.b64u(nx), "caps": caps or old["caps"],
          "keystore": "webcrypto", "at": NOW - 10}
    if presence == "same":
        lv = d.cred["level"]
        chal = pq.presence_reg_challenge(new_suite, ch.hiid, d.dev, comp.pk(), nx)
        att = pq.make_attestation("none", d.psk, d.cred_id, bytes(16), KOH, "https://" + KOH, chal,
                                  flags=UP | AT | UV) if lv != 2 else pq.make_attestation(
            "packed", d.psk, d.cred_id, AAG_KEY, KOH, "https://" + KOH, chal, att_sk=ATT_KEY, x5c=[hcref.unb64u(LEAF_KEY)])
        up["presence"] = {**d.cred, "attestation": att}
    if d.cred is not None:
        d.count += 1
        up["by_presence"] = pq.make_assertion(d.psk, d.cred_id, KOH, "https://" + KOH, pq.presence_chain_challenge(up),
                                              count=d.count)
    ch.recs.append(pq.sign_upgrade(up, d.ed, comp))
    return ch


def test_b5_a_compromised_aaguid_off_the_allow_list_is_final():
    a, r = Dev("a"), Dev("r")
    ch = Chain(a, 2).add(r, a)
    first = verify(ch)
    v = verify(ch, mds=COMPROMISED, judged=first["judged"])
    assert v["auth"][a.dev] is False and r.dev in v["inert"] and False in v["judged"].values()
    again = verify(ch, judged=hc_merge(first["judged"], v["judged"]))   # a later snapshot that lists it again
    assert again["auth"][a.dev] is False and r.dev in again["inert"]


def test_b6_a_level2_removal_of_a_lost_root_applies_without_a_snapshot():
    a, k = Dev("a"), Dev("k")
    ch = Chain(a, 1).add(k, a, 2).remove(a, k)                 # the person removes the lost phone with the key
    for mds in (MDS, None):
        v = verify(ch, mds=mds)
        assert a.dev not in v["live"]
    x, y, q = Dev("x"), Dev("y"), Dev("q")
    v = verify(Chain(x, 1).add(y, x, 3).add(q, x).remove(q, y))   # a level-3 signer removes nothing (void)
    assert q.dev in v["live"]


def test_b7_an_inert_devices_junk_upgrade_is_refused_and_lifts_no_floor():
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    junk = {"v": 2, "suite": ipc.HC_PQ1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": ch.hiid,
            "seq": 2, "prev": hcref.rec_hash(ch.recs[-1]), "dev": p.dev, "by": p.dev, "sign_pk": "AAAA",
            "seal_pk": "AAAA", "caps": ["read"], "keystore": "webcrypto", "at": NOW, "sig_old": "AAAA", "sig": "AAAA"}
    bad = Chain(a, 2).add(p, a, 1)
    bad.recs.append({**junk, "prev": hcref.rec_hash(bad.recs[-1])})
    refused(bad, "upgrade_signature", mds=None)
    _upgrade(ch, p)                                            # a valid upgrade of the (inert, no snapshot) phone
    v = verify(ch, mds=None)
    assert p.dev in v["inert"]
    # B9: a structurally valid upgrade lifts the floor, inert or not (inertness depends on the snapshot)
    assert verify(ch, mds=None, pinned={"suite_floor": ipc.HC_PQ1})["suite"] == ipc.HC_PQ1
    assert verify(ch, pinned={"suite_floor": ipc.HC_PQ1})["suite"] == ipc.HC_PQ1


def test_b8_a_c1_device_with_a_presence_field_is_not_credentialed():
    d = types.SimpleNamespace(ed=pq.v1.ed_sk(seed("lv:c1.ed")))
    spk = pq.v1.ed_pk_raw(d.ed)
    xpk = hcref.x_pk_raw(hcref.x_sk(seed("lv:c1.x")))
    hiid = hcref.human_iid(MESH, MEMBER, spk, xpk)
    dev = "dev_" + "c1" * 8
    root = hcref.sign_rec({"v": 1, "t": "root", "mesh_id": MESH, "member_id": MEMBER, "human_iid": hiid, "seq": 0,
                           "dev": dev, "sign_pk": hcref.b64u(spk), "seal_pk": hcref.b64u(xpk),
                           "caps": ["read", "decide"], "at": NOW - 99,
                           "presence": {"kind": "browser", "cred_id": "AAAA"}}, d.ed)
    new = pq.v1.ed_sk(seed("lv:c1.new"))
    up = {"v": 2, "suite": S, "t": "upgrade", "from_suite": ipc.HC_C1, "mesh_id": MESH, "human_iid": hiid, "seq": 1,
          "prev": hcref.rec_hash(root), "dev": dev, "by": dev, "sign_pk": hcref.b64u(pq.v1.ed_pk_raw(new)),
          "seal_pk": hcref.b64u(pq.xwing_pk(seed("lv:c1.x2"))), "caps": ["read"], "keystore": "webcrypto",
          "at": NOW - 9}
    recs = [root, pq.sign_upgrade(up, d.ed, new)]
    v = C.verify_chain(recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=MDS, now=NOW, strict=False)
    assert v["live"][dev]["suite"] == S and v["auth"][dev] is False


def test_s_e_an_upgrade_may_drop_the_credential_to_read():
    a, p = Dev("a"), Dev("p")
    ch = _upgrade(Chain(a, 2).add(p, a, 1), p, caps=["read"], presence=None)
    v = verify(ch, strict=True)
    assert v["levels"][p.dev] == 3 and v["live"][p.dev]["caps"] == ["read"] and v["auth"][p.dev] is False


def test_s_f_a_plain_delisting_keeps_past_authority():
    a, r, s_ = Dev("a"), Dev("r"), Dev("s")
    ch = Chain(a, 2).add(r, a)
    first = verify(ch)                                         # first judged valid with the chain at seq 1
    ch.add(s_, a)                                              # signed after this proxy first saw the chain
    delisted = {**MDS, "allow": [x for x in MDS["allow"] if x != AAG_KEY.hex()]}
    v = verify(ch, mds=delisted, judged=first["judged"])
    assert r.dev not in v["inert"] and s_.dev in v["inert"] and v["auth"][a.dev] is False


def test_s_g_no_key_origin_never_refuses_a_browser_upgrade():
    a = Dev("a")
    ch = _upgrade(Chain(a, 1), a)
    assert verify(ch)["auth"][a.dev] is True
    v = C.verify_chain(ch.recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=None, mds=MDS, now=NOW, strict=False)
    assert v["auth"][a.dev] is False and v["live"][a.dev]["suite"] == ipc.HC_PQ1


def test_b9_a_floor_pinned_with_the_snapshot_holds_without_it():
    """The reviewer's repro: L2 root, L1 phone, the phone upgrades to pq1; pinned with the snapshot (floor pq1), then
    re-checked without it: the chain stands."""
    a, p = Dev("a"), Dev("p")
    ch = _upgrade(Chain(a, 2).add(p, a, 1), p)
    first = verify(ch)
    assert first["suite"] == ipc.HC_PQ1
    pin = {"human_iid": first["human_iid"], "root_sign_pk": first["root"]["sign_pk"],
           "root_seal_pk": first["root"]["seal_pk"], "seq": first["seq"], "head": first["head"],
           "suite_floor": first["suite"]}
    v = verify(ch, mds=None, judged=first["judged"], pinned=pin)
    assert v["suite"] == ipc.HC_PQ1 and p.dev in v["inert"]


def test_s_h_past_authority_covers_everything_signed_while_listed():
    """Pin the root alone; it adds a phone while still listed; then it is delisted: the phone stays."""
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2)
    first = verify(ch)                                         # judged valid at head 0
    ch.add(p, a, 1)
    second = verify(ch, judged=first["judged"])                # still listed: valid at head 1
    judged = hc_merge(first["judged"], second["judged"])
    assert ["T", 1] in judged.values()
    delisted = {**MDS, "allow": [x for x in MDS["allow"] if x != AAG_KEY.hex()]}
    v = verify(ch, mds=delisted, judged=judged)
    assert p.dev not in v["inert"] and v["auth"][p.dev] is True and v["auth"][a.dev] is False


def test_n17_a_root_already_delisted_at_first_sight_keeps_what_it_added_by_then():
    """§34.17.4 R-3: "a proxy that first sees a chain after the root's AAGUID left the list doesn't void everything
    that root added". The records up to the head at first sight keep their effect; later ones confer nothing."""
    a, p, q = Dev("a"), Dev("p"), Dev("q")
    delisted = {**MDS, "allow": [x for x in MDS["allow"] if x != AAG_KEY.hex()]}
    ch = Chain(a, 2).add(p, a, 1)
    first = verify(ch, mds=delisted)
    assert p.dev not in first["inert"] and first["auth"][a.dev] is False
    ch.add(q, a, 1)
    v = verify(ch, mds=delisted, judged=first["judged"])
    assert p.dev not in v["inert"] and q.dev in v["inert"]


def test_n16_a_removal_without_authority_needs_a_well_formed_assertion():
    a, k = Dev("a"), Dev("k")
    ch = Chain(a, 1).add(k, a, 2)
    r = ch.base("remove", a, k)
    r = {**r, "by_presence": {"cred_id": "AAAA", "authenticator_data": "AA", "client_data_json": "AA",
                              "signature": "AA"}}
    ch.recs.append(Chain.sign(r, k))
    refused(ch, "presence_unregistered", mds=None)


FAKE_AAG = hashlib.sha256(b"never-listed").digest()[:16]


class FakeChain(Chain):
    def reg(self, d, r, level, fmt=None, auth=None, uv=True, fake=False):
        if not fake:
            return super().reg(d, r, level, fmt=fmt, auth=auth, uv=uv)
        cred = {"kind": "browser", "authenticator": "roaming", "rp_id": KOH, "origin": "https://" + KOH,
                "cred_id": hcref.b64u(d.cred_id), "alg": -7, "pk": hcref.b64u(pq.p256_pk(d.psk)), "uv": uv,
                "level": 2}
        ch = pq.presence_reg_challenge(S, self.hiid, d.dev, d.spk, d.xpk)
        att = pq.make_attestation("packed", d.psk, d.cred_id, FAKE_AAG, KOH, "https://" + KOH, ch, att_sk=d.psk,
                                  x5c=[b"not a certificate"])
        d.cred = cred
        return {**r, "presence": {**cred, "attestation": att}}


def test_b10_a_made_up_aaguid_gets_no_past_authority():
    """The reviewer's repro: an L1 root adds x "level 2" with garbage x5c and a never-listed AAGUID; x adds y."""
    a, x, y = Dev("a"), Dev("x"), Dev("y")
    ch = FakeChain(a, 1).add(x, a, 2, fake=True).add(y, x, 1)
    v = verify(ch)
    assert v["auth"][x.dev] is False and y.dev in v["inert"] and ["D", 2] not in v["judged"].values()
    refused(ch, "aaguid_not_allowed", strict=True)            # S-I: the spec's code and order, as the registry


def test_b10_a_real_attestation_whose_aaguid_left_the_list_gets_d():
    """`roots` keeps a plainly delisted AAGUID (R-3): its full chain and signature check, then D."""
    a, r = Dev("a"), Dev("r")
    delisted = {**MDS, "allow": [z for z in MDS["allow"] if z != AAG_KEY.hex()]}
    assert AAG_KEY.hex() in delisted["roots"]
    v = verify(Chain(a, 2).add(r, a), mds=delisted)
    assert ["D", 1] in v["judged"].values() and r.dev not in v["inert"]
    gone = {**delisted, "roots": {k: x for k, x in delisted["roots"].items() if k != AAG_KEY.hex()}}
    v = verify(Chain(a, 2).add(r, a), mds=gone)                # no roots kept: no verdict (fail closed)
    assert r.dev in v["inert"] and not v["judged"]


def test_n18_a_certificate_window_failure_keeps_an_earlier_d_or_t():
    a, r = Dev("a"), Dev("r")
    ch = Chain(a, 2).add(r, a)
    first = verify(ch)
    late = C.verify_chain(ch.recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=MDS,
                          now=NOW + 400 * 86400 * 30, strict=False, judged=first["judged"])   # past the leaf's window
    assert r.dev not in late["inert"]
    delisted = {**MDS, "allow": [z for z in MDS["allow"] if z != AAG_KEY.hex()]}
    d = verify(ch, mds=delisted)
    late = C.verify_chain(ch.recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=delisted,
                          now=NOW + 400 * 86400 * 30, strict=False, judged=d["judged"])
    assert r.dev not in late["inert"]


def test_n20_a_damaged_stored_verdict_counts_as_absent():
    assert ipc.hc_merge_verdicts({"k": ["T"], "j": "x", "f": False}, {"k": ["T", 3]}) == {"k": ["T", 3], "f": False}
    a, r = Dev("a"), Dev("r")
    v = verify(Chain(a, 2).add(r, a), judged={"anything": ["T"]})
    assert v["auth"][a.dev] is True


def test_s_i_the_strict_view_raises_the_spec_codes_in_the_spec_order():
    """§34.16.1 step 5 (the allow-list) before 6 (the chain), as the registry: a never-listed AAGUID, and a not-allowed
    one with a broken chain, are `aaguid_not_allowed` in the strict view; non-strict keeps its own order."""
    a, x, y = Dev("a"), Dev("x"), Dev("y")
    ch = FakeChain(a, 1).add(x, a, 2, fake=True)
    refused(ch, "aaguid_not_allowed", strict=True)
    assert verify(ch.add(y, x, 1))["auth"][x.dev] is False
    k = Dev("k")
    delisted = {**MDS, "allow": [z for z in MDS["allow"] if z != AAG_KEY.hex()]}
    broken = Chain(k, 2)
    pr = broken.recs[0]["presence"]
    att = {**pr["attestation"], "sig": hcref.b64u(b"\x30\x06\x02\x01\x01\x02\x01\x01")}
    r0 = {**broken.recs[0], "presence": {**pr, "attestation": att}}
    broken.recs = [Chain.sign({kk: v for kk, v in r0.items() if kk != "sig"}, k)]
    refused(broken, "aaguid_not_allowed", strict=True, mds=delisted)
    refused(broken, "attestation_signature", strict=True)


def _intermediate_chain(not_before, not_after):
    """A test-PKI chain leaf <- intermediate <- the vectors' test root, the intermediate valid only in the window."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    root_key = pq.p256_sk(seed("mds:root"))
    inter_key = pq.p256_sk(seed("lv:intermediate"))
    leaf_key = pq.p256_sk(seed("lv:leaf"))

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    t0 = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    inter = (x509.CertificateBuilder().subject_name(name("lv intermediate")).issuer_name(name("a4sx test MDS root"))
             .public_key(inter_key.public_key()).serial_number(77).not_valid_before(not_before)
             .not_valid_after(not_after).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .sign(root_key, hashes.SHA256()))
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lv leaf"),
                           x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation")])
    leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(name("lv intermediate"))
            .public_key(leaf_key.public_key()).serial_number(78).not_valid_before(t0)
            .not_valid_after(t0 + datetime.timedelta(days=4000))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"),
                                                      b"\x04\x10" + AAG_KEY), critical=False)
            .sign(inter_key, hashes.SHA256()))
    der = serialization.Encoding.DER
    return leaf_key, [leaf.public_bytes(der), inter.public_bytes(der)]


class InterChain(Chain):
    def __init__(self, root, at, window):
        self.window, self.at_ = window, at
        super().__init__(root, 2)
        self.recs[0] = Chain.sign({**{k: v for k, v in self.recs[0].items() if k != "sig"}, "at": at,
                                   "presence": self.recs[0]["presence"]}, root)

    def reg(self, d, r, level, **kw):
        leaf_key, x5c = _intermediate_chain(*self.window)
        cred = {"kind": "browser", "authenticator": "roaming", "rp_id": KOH, "origin": "https://" + KOH,
                "cred_id": hcref.b64u(d.cred_id), "alg": -7, "pk": hcref.b64u(pq.p256_pk(d.psk)), "uv": True,
                "level": 2}
        ch = pq.presence_reg_challenge(S, self.hiid, d.dev, d.spk, d.xpk)
        att = pq.make_attestation("packed", d.psk, d.cred_id, AAG_KEY, KOH, "https://" + KOH, ch, att_sk=leaf_key,
                                  x5c=x5c)
        d.cred = cred
        return {**r, "at": self.at_, "presence": {**cred, "attestation": att}}


def test_s_j_certificates_are_checked_at_the_registrations_at():
    import datetime
    a, p = Dev("a"), Dev("p")
    ch = Chain(a, 2).add(p, a, 1)
    after = int(datetime.datetime(2036, 12, 2, tzinfo=datetime.timezone.utc).timestamp())   # past the test leaf
    v = C.verify_chain(ch.recs, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=MDS, now=after,
                       strict=True)
    assert v["auth"][a.dev] is True and v["auth"][p.dev] is True   # registered while valid, first seen after expiry
    future = Chain(a, 2)
    r0 = {k: v for k, v in future.recs[0].items() if k != "sig"}
    future.recs = [Chain.sign({**r0, "at": NOW + 3600}, a)]
    refused(future, "attestation_chain", strict=True)              # `at` in the future
    tz = datetime.timezone.utc
    inside = (datetime.datetime(2026, 1, 1, tzinfo=tz), datetime.datetime(2027, 1, 1, tzinfo=tz))
    outside = (datetime.datetime(2025, 1, 1, tzinfo=tz), datetime.datetime(2025, 6, 1, tzinfo=tz))
    k = Dev("k")
    assert verify(InterChain(k, NOW - 900, inside), strict=True)["auth"][k.dev] is True
    refused(InterChain(k, NOW - 900, outside), "attestation_chain", strict=True)   # outside the intermediate's window
