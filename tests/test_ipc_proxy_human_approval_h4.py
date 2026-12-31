"""H4 steps 3-5 (spec mesh-registry v0.12 §34.9, §34.16, §34.7): approval requests and signed decisions.

The decision vectors (HC-3, PQ-3 and every decision negative) against the proxy's own checks, then end to end: two
real proxies (alice sends, bob holds for its person with PersonHold), bob's HumanCellClient talking to a fake
registry and relay that stand in for the human cell's server side, and fake devices made from the vectors' keys that
open the approval request and answer with a signed, sealed decision. Delivered, declined, replayed, expired, from a
wrong or read-only device, after a rollback, unconfirmed, paused, stale, without the staging switch for the test
snapshot, refused at release (G3), and late; and the terminal path with no `cryptography` at all.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import time
import types

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the person hold is Linux only")

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as d2130  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from tests.vectors import human_cell_pq1_ref as pq  # noqa: E402
from tests.vectors import human_cell_v1_ref as hcref  # noqa: E402
from tests.vectors.make_human_cell_v1 import seed  # noqa: E402

ipc, wait_for = d2130.ipc, d2130.wait_for
clean_store, short_tmp, reg, pair = d2130.clean_store, d2130.short_tmp, d2130.reg, d2130.pair   # fixtures

ROOT = pathlib.Path(__file__).resolve().parents[1]
V1 = json.loads((ROOT / "tests" / "vectors" / "human-cell-v1.json").read_text())
V2 = json.loads((ROOT / "tests" / "vectors" / "human-cell-pq1.json").read_text())
K = V2["keys"]
S = ipc.HC_PQ1
MESH, MEMBER, HIID = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"], V2["PQ-4"]["human_iid"]
RECS = V2["PQ-4"]["records"]
KOH = "key.a4sx.example"
C = ipc.hc_crypto()
DAY = 86400


class Seen(dict):
    def __contains__(self, key):
        return dict.__contains__(self, tuple(key))

    def add(self, key, until):
        self[tuple(key)] = until

    def check_and_add(self, key, until):
        if tuple(key) in self:
            return False
        self[tuple(key)] = until
        return True


def _gate(g, now):
    """The proxy's gate before a decision frame is opened (HumanCellClient.gate), from a vector's `gate`."""
    g = {"paused": False, "confirmed": True, "fetched_at": now, **(g or {})}
    if g["paused"]:
        raise ipc.HcRefused("paused")
    if not g["confirmed"]:
        raise ipc.HcRefused("unconfirmed")
    if now - g["fetched_at"] > ipc.HC_CHAIN_FRESH_S:
        raise ipc.HcRefused("stale_chain")


def _decide_vector(V, neg_or_v, *, fr, chain, now, hold, seen, suite, cell_seal):
    dev = chain["live"].get(fr["from_dev"])
    if dev is None:
        raise ipc.HcRefused("device_not_live")
    body = C.open_frame(fr, expected_suite=dev.get("suite") or suite, my_mesh=MESH, my_iid=K["cell"]["instance_id"],
                        my_dev="cell", seal_sk=cell_seal, sender_pk=ipc.hc_unb64u(dev["sign_pk"]), now=now,
                        max_ahead_s=DAY, seen=seen, skew_s=120)
    return C.check_decision(json.loads(body), fr, hold=hold, chain=chain, now=now, skew_s=120, key_origin_host=KOH,
                            mds=V2["mds"])


# --- the decision vectors -------------------------------------------------------------------------------------------
def test_hc3_passes_step_5_and_is_refused_for_presence():
    """§34.16: a c1 decision no longer counts; HC-3 is a wire-format vector (it passes §34.9 step 5 first)."""
    v = V1["HC-3"]
    chain = C.verify_chain(V1["HC-4"]["records"], mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=None,
                           now=V1["now"])
    with pytest.raises(ipc.HcRefused) as ei:
        _decide_vector(V1, v, fr=v["frame"], chain=chain, now=V1["now"], seen=Seen(), suite=ipc.HC_C1,
                       cell_seal=bytes.fromhex(V1["keys"]["cell"]["seal_sk"]),
                       hold={"hold_id": v["hold_id"], "item": v["item"], "hold_exp": v["hold_exp"]})
    assert ei.value.step == "presence_required"


def test_pq3_the_decision_is_accepted_and_the_counter_moves():
    v = V2["PQ-3"]
    chain = C.verify_chain(RECS, mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH, mds=V2["mds"], now=V2["now"])
    seen = Seen()
    count = _decide_vector(V2, v, fr=v["frame"], chain=chain, now=V2["now"], seen=seen, suite=S,
                           cell_seal=bytes.fromhex(K["cell"]["seal_seed"]),
                           hold={"hold_id": v["hold_id"], "item": v["item"], "hold_exp": v["hold_exp"]})
    assert count > chain["counts"][K["d3"]["dev"]]
    assert (HIID, K["d3"]["dev"], v["frame"]["msg_id"]) in seen
    with pytest.raises(ipc.HcRefused) as ei:                 # the same assertion count again: a clone
        C.check_decision(json.loads(V2["PQ-3"]["body_jcs"]), v["frame"], chain=chain, now=V2["now"], skew_s=120,
                         key_origin_host=KOH, mds=V2["mds"], last_count=count,
                         hold={"hold_id": v["hold_id"], "item": v["item"], "hold_exp": v["hold_exp"]})
    assert ei.value.step == "presence_counter"


@pytest.mark.parametrize("neg", [n for V in (V1, V2) for n in V["negatives"] if "decision_frame" in n],
                         ids=lambda n: n["id"])
def test_every_decision_negative(neg):
    c1 = neg["id"].startswith("HC-")
    V = V1 if c1 else V2
    recs = V["HC-4" if c1 else "PQ-4"]["records"]
    chain = C.verify_chain(recs[:neg["chain_len"]], mesh_id=MESH, member_id=MEMBER, key_origin_host=KOH,
                           mds=V2["mds"], now=V["now"])
    v = V["HC-3" if c1 else "PQ-3"]
    hold = {"hold_id": v["hold_id"], "item": v["item"], "hold_exp": v["hold_exp"]}
    now = neg.get("now", V["now"])
    seen = Seen()
    with pytest.raises(ipc.HcRefused) as ei:
        _gate(neg.get("gate"), now)
        for i in range(2 if neg.get("twice") else 1):
            try:
                _decide_vector(V, neg, fr=neg["decision_frame"], chain=chain, now=now, hold=hold, seen=seen,
                               suite=ipc.HC_C1 if c1 else S,
                               cell_seal=bytes.fromhex(V["keys"]["cell"]["seal_sk" if c1 else "seal_seed"]))
            except ipc.HcRefused as e:
                if not (c1 and e.step == "presence_required" and neg.get("twice") and i == 0):
                    raise                                    # a c1 decision passes step 5, then fails presence
    assert ei.value.step == neg["step"], neg["id"]


# --- end to end: a fake human-cell server side and fake devices from the vectors' keys --------------------------------
class FakeConn:
    """A relay post connection (§34.7): every frame goes to the hub, answered delivered / offline per device."""

    def __init__(self, hub, to, on_text, on_close):
        self.hub, self.to, self.on_text, self.on_close = hub, to, on_text, on_close

    def send_json(self, fr):
        assert fr["to_iid"] == self.to and fr["from_dev"] == "" and len(json.dumps(fr)) <= 65536
        on = fr["rcpt_dev"] in self.hub.online
        if on:                                                          # the hub hands it to that device only
            self.hub.frames.append(fr)
        self.on_text(self, {"t": "delivered" if on else "offline", "msg_id": fr["msg_id"], "rcpt_dev": fr["rcpt_dev"]})
        return True

    def close(self, code=1000, reason=""):
        pass


class FakeHumanMesh:
    """What HumanCellClient asks of its MeshMode: the registry routes of §34.2 / §34.15.5 and the relay's op=post."""

    def __init__(self, tmp):
        self.mesh_id, self.member, self.iid = MESH, MEMBER, "ins_" + "c4" * 16
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"h4 e2e instance").digest())
        der = sk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.inst_pk = sk.public_key().public_bytes_raw()
        self.ident = types.SimpleNamespace(dir=str(tmp), spki=der, sign=sk.sign)
        self.humans = {HIID: {"instance_id": HIID, "kind": "human", "member_id": MEMBER, "name": "Ann (person)",
                              "chain_seq": 3, "chain_head": V2["PQ-4"]["head"], "resumed_at": 0}}
        self.lists = {MESH: {"exp": time.time() + 900, "entries": []}}
        self.token, self.relay_conn, self.said = "mt", types.SimpleNamespace(sent=[]), []
        self.relay_conn.send_json = lambda o: self.relay_conn.sent.append(o) or True
        self.recs, self.up, self.frames, self.online, self.keys = list(RECS), True, [], {K["d1"]["dev"], K["d3"]["dev"]}, None
        self.posts_refused = None

    def own_mbr(self):
        return self.member

    def say(self, text):
        self.said.append(text)

    def mesh_label(self):
        return "lab"

    def delivery(self, local=True):
        return {"ttl_s": 900}

    def _call(self, method, path, body=None, timeout=None, headers=None):
        if not self.up:
            e = ipc.MeshError("unreachable")
            e.status, e.details = 0, {}
            raise e
        if method == "GET" and path == f"/meshes/{MESH}/human/{HIID}/chain":
            return 200, {"chain": self.recs, "seq": len(self.recs) - 1, "head": ipc.hc_rec_hash(self.recs[-1]),
                         "resumed_at": 0}
        if method == "PUT" and path == f"/meshes/{MESH}/cells/self/keys":
            hcx = pq                                                 # the reference check of the vectors accepts it
            hcx.check_cell_keys2(body["keys"], mesh_id=MESH, instance_id=self.iid, pinned=None, my_suite=S,
                                inst_pk=self.inst_pk)
            self.keys = body["keys"]
            return 200, {"keys_ref": {"hash": hcx.keys_hash(body["keys"]), "kseq": body["keys"]["kseq"]}}
        raise AssertionError((method, path))

    def _relay_ws(self, query, local=None, on_text=None, on_close=None):
        assert query == f"op=post&to={HIID}"
        if self.posts_refused:
            e = ipc.MeshError(self.posts_refused)
            e.status, e.details = 409, {}
            raise e
        return FakeConn(self, HIID, on_text, on_close)


class Device:
    """A person's device from the vectors (d1, d3 of PQ-4): opens what the cell sealed to it, signs decisions with
    its composite key and its presence credential (the vectors' P-256 seed), seals them to the cell's pq1 key."""

    def __init__(self, fm, name):
        self.fm, self.name, self.dev = fm, name, K[name]["dev"]
        self.cred = next((r["presence"] for r in RECS if r.get("dev") == self.dev and r.get("presence")), None)
        self.count = 1000

    def cell_entry(self):
        return next(e for e in self.fm.keys["suites"] if e["suite"] == S)

    def inbox(self):
        out = []
        for fr in self.fm.frames:
            if fr["rcpt_dev"] == self.dev:
                out.append(json.loads(pq.open_frame2(
                    fr, expected_suite=S, my_mesh=MESH, my_iid=HIID, my_dev=self.dev,
                    my_seal_seed=bytes.fromhex(K[self.name]["seal_seed"]),
                    sender_pk=hcref.unb64u(self.cell_entry()["sign_pk"]), now=int(time.time()), max_ahead_s=DAY,
                    seen=set())))
        return out

    def decision(self, req, decision="deliver", exp=None, frame_exp=None, hold_id=None, item=None, chain_seq=3,
                 count=None, msg_id=None, pad=0, aead="aes256gcm", ppad=None):
        now = int(time.time())
        item = req["item"] if item is None else item
        body = {"v": 2, "t": "decision", "mesh_id": MESH, "cell_iid": self.fm.iid,
                "hold_id": hold_id or req["hold_id"], "item_sha256": hcref.b64u(hcref.sha(hcref.jcs(item))),
                "decision": decision, "exp": exp if exp is not None else now + 300, "chain_seq": chain_seq,
                "chain_head": ipc.hc_rec_hash(RECS[chain_seq])}
        body["pad"] = ""                                               # v0.12.1 §34.6.5: to exactly 512 bytes
        body["pad"] = " " * (ipc.HC_DECISION_LEN - len(hcref.jcs(body)) + pad)
        msg_id = msg_id or hcref.b64u(os.urandom(16))
        fexp = frame_exp if frame_exp is not None else body["exp"]
        meta = {"mesh_id": MESH, "from_iid": HIID, "from_dev": self.dev, "msg_id": msg_id}
        if count is None:
            self.count += 1
            count = self.count
        body["presence"] = pq.make_assertion(pq.p256_sk(seed(f"pq1:{self.name}.p256")),
                                             hcref.unb64u(self.cred["cred_id"]), self.cred["rp_id"],
                                             self.cred["origin"], pq.decision_hash(S, meta, body), count=count)
        body = pq.pad_presence(body, S)                                # v0.12.6 §34.6.5: the whole decision a step
        if ppad is False:                                              # a padless whole decision (off-step)
            del body["presence"]["pad"]
        elif ppad is not None:
            body["presence"]["pad"] = ppad(body["presence"]["pad"])
        return pq.seal2(S, aead, hcref.jcs(body), pq.CompSK(bytes.fromhex(K[self.name]["mldsa_seed"]),
                                                                  bytes.fromhex(K[self.name]["ed_seed"])),
                        hcref.unb64u(self.cell_entry()["seal_pk"]), mesh_id=MESH, from_iid=HIID, from_dev=self.dev,
                        to_iid=self.fm.iid, msg_id=msg_id, exp=fexp, rcpt_dev="cell")


@pytest.fixture
def human(pair, monkeypatch, tmp_path):
    """alice and bob; bob holds for its person (PersonHold) and asks the person's human cell (HumanCellClient)."""
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")             # the vectors' snapshot: staging only
    monkeypatch.setattr(ipc, "HC_WITHDRAWN_DELAY_S", 0.0)          # N-6's fixed delay: none in these tests
    mds = tmp_path / "snapshot.json"
    mds.write_text(json.dumps(V2["mds"]))
    monkeypatch.setattr(ipc, "HC_MDS_SHA256", hashlib.sha256(mds.read_bytes()).hexdigest())   # this release's (S1)
    a, b = pair()
    path = os.path.join(b.p.rt, "hold-h4.sock")
    b.p.host_hold = ipc.PersonHold(b.p, path)
    b.p.host_hold.start()
    kd = tmp_path / "keys"
    kd.mkdir(mode=0o700)
    fm = FakeHumanMesh(kd)
    hc = ipc.HumanCellClient(b.p, {"human_cell": True, "human_key_origin": KOH, "human_mds": str(mds)})
    hc._mesh = fm
    b.p.human = hc
    words = V2["PQ-5"]["F_words8"]
    assert hc.request({"op": "pin_check"})["ok"]
    assert hc.request({"op": "pin_confirm", "words": list(words)})["ok"]
    return types.SimpleNamespace(a=a, b=b, hc=hc, fm=fm, d1=Device(fm, "d1"), d3=Device(fm, "d3"), path=path)


def _held_request(h, text):
    h.a.send("bob", text)
    assert wait_for(lambda: len(h.b.p.host_hold.held) == 1)
    h.hc.tick()                                                     # publish keys, seal, post (normally its thread)
    reqs = wait_for(lambda: [r for r in h.d3.inbox() if r["t"] == "approval_request" and text in r["item"]["text"]])
    assert reqs, h.b.events("human_request_waits")
    return reqs[0]


def _refused(h):
    return [e.get("reason") for e in h.b.events("decision_refused")]


def _frame_refused(h):
    return [e.get("reason") for e in h.b.events("frame_refused")]


def test_approval_request_then_a_signed_deliver(human):
    h = human
    req = _held_request(h, "h4 body one")
    assert h.fm.keys is not None and {e["suite"] for e in h.fm.keys["suites"]} == {S, ipc.HC_PQK1, ipc.HC_C1}
    assert req["item_sha256"] == hcref.b64u(hcref.sha(hcref.jcs(req["item"])))      # the device recomputes it
    assert req["item"]["sender"]["name"] == "alice" and req["item"]["where"] == "lab"
    assert (req["chain_seq"], req["chain_head"]) == (3, V2["PQ-4"]["head"]) and req["hold_id"].startswith("h_")
    assert len(hcref.unb64u(req["hold_id"][2:])) == 16 and req["hold_exp"] <= int(time.time()) + 900
    assert {f["rcpt_dev"] for f in h.fm.frames} == {K["d1"]["dev"], K["d3"]["dev"]}   # one frame per live device
    assert len({f["msg_id"] for f in h.fm.frames}) == 1 and all(f["suite"] == S for f in h.fm.frames)
    assert h.d1.inbox()[0] == req
    time.sleep(0.5)
    assert h.b.got("h4 body one") == []
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: h.b.got("h4 body one")), _refused(h)
    assert wait_for(lambda: [n for n in h.a.notices() if "held message was approved" in n])
    assert h.b.p.host_hold.held == {}
    h.hc.tick()
    wd = [r for r in h.d3.inbox() if r["t"] == "withdrawn"]
    assert wd == [ipc.hc_withdrawn_body(req["hold_id"], "released", None, req["item_sha256"])]
    assert len(hcref.jcs(wd[0])) == ipc.HC_WITHDRAWN_LEN == 2048
    assert [r for r in h.d1.inbox() if r["t"] == "withdrawn"] == wd


def test_a_signed_decline(human):
    h = human
    req = _held_request(h, "h4 body two")
    h.hc.on_frame(HIID, h.d3.decision(req, "decline"))
    assert wait_for(lambda: [n for n in h.a.notices() if "message was declined" in n])
    time.sleep(0.5)
    assert h.b.got("h4 body two") == [] and h.b.p.host_hold.held == {}


def test_replay_expired_wrong_device_and_tampered_decisions_change_nothing(human):
    h = human
    req = _held_request(h, "h4 body three")
    now = int(time.time())
    fr = h.d3.decision(req, exp=now - 200)                              # expired (past the skew)
    h.hc.on_frame(HIID, fr)
    fr2 = h.d3.decision(req, exp=now + 600, frame_exp=now + 300)        # past its frame's exp
    h.hc.on_frame(HIID, fr2)
    other = Device(h.fm, "d4")                                          # not in the chain
    other.cred = h.d3.cred
    h.hc.on_frame(HIID, other.decision(req))
    h.hc.on_frame(HIID, h.d3.decision(req, item={**req["item"], "text": "something else"}))
    h.hc.on_frame(HIID, h.d3.decision(req, hold_id="h_" + "A" * 22))
    h.hc.on_frame(HIID, h.d3.decision(req, chain_seq=3, count=1))       # the counter went back: a clone
    bad = h.d3.decision(req)
    bad = {**bad, "ct": bad["ct"][:-4] + ("AAAA" if bad["ct"][-4:] != "AAAA" else "BBBB")}
    h.hc.on_frame(HIID, bad)
    h.hc.on_frame("ins_" + "e" * 32, h.d3.decision(req))                 # not from our person's human cell
    assert wait_for(lambda: len(_refused(h)) >= 8)
    assert _refused(h) == ["expired", "exp_cap", "device_not_live", "item_sha256", "hold_id", "presence_counter",
                           "open", "sender"]
    assert len(h.b.p.host_hold.held) == 1 and h.b.got("h4 body three") == []
    good = h.d3.decision(req, "decline")
    h.hc.on_frame(HIID, good)
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    h.hc.on_frame(HIID, good)                                           # the same frame again
    assert wait_for(lambda: _refused(h)[-1:] == ["replay"])


def test_a_read_only_or_removed_device_cant_decide(human):
    h = human
    req = _held_request(h, "h4 body four")
    d2 = Device(h.fm, "d2")
    d2.cred = h.d3.cred
    h.hc.on_frame(HIID, d2.decision(req))                               # removed in the chain (seq 3)
    h.fm.recs = RECS[:3]
    h.hc.forget_pin()                                                   # pinned anew at seq 2 (d2 live, read)
    words = V2["PQ-5"]["F_words8"]
    assert h.hc.request({"op": "pin_check"})["ok"]
    assert h.hc.request({"op": "pin_confirm", "words": list(words)})["ok"]
    h.hc.on_frame(HIID, d2.decision(req, chain_seq=2))
    assert wait_for(lambda: len(_refused(h)) >= 2)
    assert _refused(h) == ["device_not_live", "device_cannot_decide"]
    assert len(h.b.p.host_hold.held) == 1


class SetBack:
    """The `time` module with its wall clock `back` seconds behind."""
    back = 0

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return time.time() - self.back


@pytest.mark.parametrize("back,why", [(0, "paused"), (300, "stale_list"), (600, "stale_list")])
def test_a_decision_needs_a_list_in_force(human, monkeypatch, back, why):
    """With this computer's clock set back the held list isn't in force, so the message stays held (mesh-registry 4.7)."""
    h, clock = human, SetBack()
    monkeypatch.setattr(ipc, "time", clock)
    monkeypatch.setattr(ipc, "_mv_time", clock)
    h.hc.clock = clock.time
    req = _held_request(h, "h4 body clock")
    now = int(time.time())
    held = {"iat": now, "exp": now + 900, "seq": 1, "entries": [], "_clk": ipc.mesh_clocks()[:2]}
    if not back:                                                        # (signed too far ahead for a clock behind)
        held.update(seq=2, entries=[{"kind": "instance", "id": HIID, "at": now}])
    h.fm.lists = {MESH: held}
    clock.back = back
    h.hc.on_frame(HIID, h.d3.decision(req, exp=now + 300))
    assert wait_for(lambda: _refused(h) or h.b.got("h4 body clock"))
    assert _refused(h) == [why]
    assert h.b.got("h4 body clock") == [] and len(h.b.p.host_hold.held) == 1


def test_a_rolled_back_chain_or_a_stale_one_fails_closed(human):
    h = human
    req = _held_request(h, "h4 body five")
    h.fm.recs = RECS[:3]                                                # the server serves an older chain
    h.hc.on_frame(HIID, h.d3.decision(req))
    h.fm.recs, h.fm.up = list(RECS), False                              # the registry unreachable: no fresh chain
    h.hc.on_frame(HIID, h.d3.decision(req))
    h.fm.up = True
    h.fm.lists = {}                                                     # no fresh revocation list
    h.hc.on_frame(HIID, h.d3.decision(req))
    h.fm.lists = {MESH: {"exp": time.time() + 900, "entries": [{"kind": "instance", "id": HIID, "at": 1}]}}
    h.hc.on_frame(HIID, h.d3.decision(req))                             # the human cell is paused
    assert wait_for(lambda: len(_refused(h)) >= 4)
    assert _refused(h) == ["rollback", "stale_chain", "stale_list", "paused"]
    assert len(h.b.p.host_hold.held) == 1 and h.b.got("h4 body five") == []
    assert any("isn't the one this cell pinned (rollback)" in t for t in h.fm.said)


def test_an_unconfirmed_pin_seals_nothing_and_decides_nothing(human):
    h = human
    h.hc.pins().update(MESH, MEMBER, confirmed=False)
    h.a.send("bob", "h4 body six")
    assert wait_for(lambda: len(h.b.p.host_hold.held) == 1)
    h.hc.tick()
    assert h.fm.frames == [] and h.fm.relay_conn.sent == [{"t": "want", "to": HIID}]
    assert any("hasn't confirmed your person check" in t for t in h.fm.said)
    hid = next(iter(h.b.p.host_hold.held))
    rec = h.hc.requests[hid]
    fake_req = {"hold_id": rec["hold_id"], "item": rec["item"]}
    h.hc.on_frame(HIID, h.d3.decision(fake_req))
    assert wait_for(lambda: _refused(h)) == ["unconfirmed"] and len(h.b.p.host_hold.held) == 1


def test_without_the_staging_switch_the_test_snapshot_gives_no_decide(human, monkeypatch):
    h = human
    req = _held_request(h, "h4 body seven")
    monkeypatch.delenv(ipc.HC_MDS_ALLOW_TEST_ENV)
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: _refused(h)) == ["device_cannot_decide"]   # no snapshot: a level-2 device has no say
    assert len(h.b.p.host_hold.held) == 1


def test_a_refused_release_never_delivers(human):
    """G3 (PR #2621's rule): the hold's deliver re-checks the sender; a signed deliver it refuses delivers nothing."""
    h = human
    req = _held_request(h, "h4 body eight")
    h.b.p.host_hold._allowed_now = lambda held: False                   # the rules no longer let it in
    h.b.p.host_hold._not_allowed_now = lambda held: "rules"             # (#2621's form of the same re-check)
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    time.sleep(0.5)
    assert h.b.got("h4 body eight") == []
    assert [e["err"] for e in h.b.events("decision_not_executed")] in (["refused"], ["refused_rules"])
    h.hc.tick()
    assert [(r["outcome"], r.get("reason")) for r in h.d3.inbox() if r["t"] == "withdrawn"] == [
        ("refused", "out_of_reach")]                                    # never shown as the person's "no"
    assert wait_for(lambda: [n for n in h.a.notices() if "your held message was approved on " in n and "but when it was released" in n])


def test_a_late_decision_gets_the_real_outcome(human):
    h = human
    req = _held_request(h, "h4 body nine")
    hid = next(iter(h.b.p.host_hold.held))
    with h.b.p.host_hold.lock:
        h.b.p.host_hold.held[hid]["until"] = time.monotonic() - 1
    h.b.p.host_hold.tick()                                              # expired undecided
    h.hc.tick()
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: _refused(h)) == ["hold_id"]
    h.hc.tick()
    assert [r["outcome"] for r in h.d3.inbox() if r["t"] == "withdrawn"] == ["expired", "expired"]
    assert h.b.got("h4 body nine") == []


def test_an_offline_person_gets_it_when_a_device_comes_online(human):
    h = human
    h.fm.posts_refused = "human_offline"
    h.a.send("bob", "h4 body ten")
    assert wait_for(lambda: len(h.b.p.host_hold.held) == 1)
    h.hc.tick()
    assert h.fm.frames == [] and {"t": "want", "to": HIID} in h.fm.relay_conn.sent
    h.fm.posts_refused = None
    h.fm.online = {K["d3"]["dev"]}
    h.hc.tick()                                                         # d3 got it, d1 still offline: it waits
    assert [f["rcpt_dev"] for f in h.fm.frames] == [K["d3"]["dev"]] and h.hc.backlog
    h.fm.online.add(K["d1"]["dev"])
    h.hc.tick()                                                         # resealed for d1 only, then nothing waits
    assert [f["rcpt_dev"] for f in h.fm.frames] == [K["d3"]["dev"], K["d1"]["dev"]] and not h.hc.backlog
    assert h.fm.relay_conn.sent[-1] == {"t": "unwant", "to": HIID}


def test_the_terminal_still_decides_next_to_the_human_cell(human):
    h = human
    req = _held_request(h, "h4 body eleven")
    items = d2130.wait_for(lambda: h.b.p.host_hold.items())
    assert h.b.p.host_hold.deliver(items[0]["id"]) is None
    assert wait_for(lambda: h.b.got("h4 body eleven"))
    h.hc.tick()
    assert [r for r in h.d3.inbox() if r["t"] == "withdrawn"] == [ipc.hc_withdrawn_body(req["hold_id"], "released")]


def test_without_cryptography_the_terminal_path_works_and_the_text_is_said(pair, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    monkeypatch.setattr(ipc, "_HC_CRYPTO", [])
    monkeypatch.setattr(ipc, "HumanCellCrypto", lambda: (_ for _ in ()).throw(ImportError("no cryptography")))
    a, b = pair()
    b.p.host_hold = ipc.PersonHold(b.p, os.path.join(b.p.rt, "hold-nc.sock"))
    b.p.host_hold.start()
    b.p.human = ipc.HumanCellClient(b.p, {"human_cell": True})
    assert b.p.human.unavailable == ipc.HC_TEXT_NO_CRYPTO
    assert b.p.human.request({"op": "pin_check"})["text"] == ipc.HC_TEXT_NO_CRYPTO
    a.send("bob", "h4 body twelve")
    assert wait_for(lambda: len(b.p.host_hold.held) == 1)
    b.p.human.tick()
    hid = next(iter(b.p.host_hold.held))
    assert b.p.host_hold.deliver(hid) is None
    assert wait_for(lambda: b.got("h4 body twelve"))


def test_run_flags_and_capability():
    assert ipc.mesh_capabilities()["human_cell"] is True
    assert ipc.HC_HOLD_OPS == ("pin_check", "pin_confirm", "forget_pin", "fingerprint", "cell_words")


def test_a_decision_padded_to_another_length_is_refused(human):
    h = human
    req = _held_request(h, "h4 body pad")
    h.hc.on_frame(HIID, h.d3.decision(req, pad=1))
    assert wait_for(lambda: _refused(h)) == ["shape"] and len(h.b.p.host_hold.held) == 1


def test_v0126_every_body_on_the_approval_path_is_a_step(human):
    """v0.12.6 §34.6.5: the request the proxy seals is the smallest step (2 048 here), its pad spaces outside the item
    hash; the device's whole decision is a step too, and a `presence.pad` holding anything but spaces is `shape`."""
    h = human
    req = _held_request(h, "h4 v0126 steps")
    raw = [ipc.hc_jcs(r) for r in h.d3.inbox() if r["t"] == "approval_request"]
    assert {len(b) for b in raw} == {2048} and not req["pad"].strip(" ")
    assert req["item_sha256"] == hcref.b64u(hcref.sha(hcref.jcs(req["item"])))
    h.hc.on_frame(HIID, h.d3.decision(req, ppad=lambda p: p[:-1] + "x"))
    assert wait_for(lambda: _refused(h)) == ["shape"] and len(h.b.p.host_hold.held) == 1


@pytest.mark.parametrize("ppad", [False, lambda p: p + " ", lambda p: p[:-1]], ids=["padless", "one_more", "one_less"])
def test_v0126_an_off_step_decision_is_dropped_at_the_frame_layer(human, monkeypatch, ppad):
    """The wire wins. A decision frame whose opened body isn't exactly a step is dropped at intake
    (`bad_frame`, §34.6.5): it never reaches check_decision, gets no `decision_result`, decides nothing; the next good
    decision still works."""
    h = human
    req = _held_request(h, "h4 v0126 off-step")
    seen = []
    real = h.hc.c.check_decision
    monkeypatch.setattr(h.hc.c, "check_decision", lambda *a, **k: seen.append(1) or real(*a, **k))
    bad = h.d3.decision(req, ppad=ppad)
    with pytest.raises(ipc.HcRefused) as ei:
        h.hc.decide(HIID, bad)
    assert ei.value.step == "bad_frame" and seen == [] and len(h.b.p.host_hold.held) == 1
    h.hc.on_frame(HIID, h.d3.decision(req, ppad=ppad))
    assert wait_for(lambda: _frame_refused(h)) == ["bad_frame"] and seen == [] and not h.hc.results
    assert _refused(h) == []                                        # a neutral event: it may be no decision
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: h.b.p.host_hold.held == {}) and seen == [1]


def test_v0126_the_request_is_padded_to_a_step_of_the_devices_own_suite(human):
    """Per-suite padding: past 16 384 the request lands on the chat cap of the frame's suite (d3 is pq1: 42 718),
    never on another suite's (pqk1 46 027, c1 47 148)."""
    h = human
    caps = {s: ipc.hc_chat_cap(s) for s in (ipc.HC_C1, ipc.HC_PQ1, ipc.HC_PQK1)}
    assert len(set(caps.values())) == 3
    req = _held_request(h, "h4 v0126 suite " + "s" * 20000)
    assert len(ipc.hc_jcs(req)) == caps[S] == 42718 and not req["pad"].strip(" ")


def test_v0126_frame_max_at_a_16384_relay(human):
    """The relay's real `frame_max` reaches the request builder, the frame layer and check_decision: at 16 384 the
    steps are 2 048 / 4 096 / the cap (pq1 5 854; pqk1 9 163), so a request past 4 096 lands on that cap.

    v0.12.7: the decision itself rides on the SMALLEST step that holds it, so it stays 2 048 even at this relay. This
    test used to pad the decision to the cap and expect acceptance, which is exactly PQ-N78's defect; both halves are
    pinned now."""
    h = human
    h.fm.relay_frame_max = 16384
    assert h.hc.frame_max() == 16384
    assert ipc.hc_body_steps(ipc.HC_PQK1, 16384) == [2048, 4096, 9163]
    cap = ipc.hc_chat_cap(S, 16384)
    assert ipc.hc_body_steps(S, 16384) == [2048, 4096, cap] and cap not in ipc.hc_body_steps(S)
    req = _held_request(h, "h4 v0126 16k " + "k" * 4500)
    assert len(ipc.hc_jcs(req)) == cap        # the REQUEST lands on the cap: the real frame_max reached the builder
    # a decision padded to that cap instead of to its own step is one step too far: dropped at the frame layer
    h.hc.on_frame(HIID, h.d3.decision(req, ppad=lambda p: p + " " * (cap - 2048)))
    assert wait_for(lambda: _frame_refused(h) == ["bad_frame"]), (_refused(h), _frame_refused(h))
    assert h.b.p.host_hold.held != {} and _refused(h) == []        # hold still open, and no `decision_result`
    h.hc.on_frame(HIID, h.d3.decision(req))                        # the same decision on its smallest step: accepted
    assert wait_for(lambda: h.b.p.host_hold.held == {}), (_refused(h), _frame_refused(h))
    assert _refused(h) == [] and _frame_refused(h) == ["bad_frame"]


def test_every_person_hold_receipt_has_the_same_length():
    """B2′ (H4-b): the receipt a person hold sends its sender is padded to 256 bytes of its JSON."""
    import threading
    sent = []
    link = types.SimpleNamespace(alive=True, peer="alice", send=lambda fr: sent.append(fr) or True)
    me = types.SimpleNamespace(lock=threading.RLock(), links={}, outcome=lambda *a, **k: None,
                               event=lambda *a, **k: None)
    for status, detail in (("held", "person"), ("released", None), ("denied", None), ("expired", "person"),
                           ("refused", "out_of_reach"), ("released", "uncertain"), ("expired", "person_stop")):
        ent = {"mid": "m_" + "7" * 20, "link": link, "name": "alice", "said": set()}
        assert ipc.Proxy.send_rcpt(me, ent, status, detail, pad=True)
    lens = {len(json.dumps(fr, separators=(",", ":")).encode()) for fr in sent}
    assert lens == {ipc.RCPT_PAD_LEN} and all(set(fr["pad"]) <= {" "} for fr in sent)


def test_withdrawn_carries_the_item_hash_only_to_devices_that_had_the_request(human):
    """S-B: a device that never got the request (here d1, offline then) gets a `withdrawn` without the hash, of the
    same length."""
    h = human
    h.fm.online = {K["d3"]["dev"]}
    req = _held_request(h, "h4 body sb")
    h.fm.online.add(K["d1"]["dev"])
    with h.hc.lock:
        h.hc.backlog.clear()                                           # d1 never gets the request
    h.hc.on_frame(HIID, h.d3.decision(req, "decline"))
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    h.hc.tick()
    w3 = [r for r in h.d3.inbox() if r["t"] == "withdrawn"]
    w1 = [r for r in h.d1.inbox() if r["t"] == "withdrawn"]
    assert w3[0]["item_sha256"] == req["item_sha256"] and "item_sha256" not in w1[0]
    assert len(hcref.jcs(w1[0])) == len(hcref.jcs(w3[0])) == ipc.HC_WITHDRAWN_LEN


@pytest.mark.parametrize("reads", [True, False])
def test_rcpt_person_both_ways(reads):
    """§28.1 with the review's decision: a sender announcing rcpt_person gets the details; an older one gets a plain
    (padded) `refused` for a G3 refusal and nothing for an uncertain hand-over."""
    import threading
    said, rows = [], []
    p = types.SimpleNamespace(lock=threading.RLock(), routes={"aid_x": {"caps": frozenset(
        {"rcpt", ipc.RCPT_PERSON_CAP} if reads else {"rcpt"})}},
        send_rcpt=lambda ent, st, det=None, **kw: said.append((st, det, kw)),
        outcome=lambda *a: rows.append(a))
    ph = ipc.PersonHold.__new__(ipc.PersonHold)
    ph.p = p
    h = {"ent": {"mid": "m"}, "fr": {"from": {"aid": "aid_x"}}, "name": "alice",
         "link": types.SimpleNamespace(peer="alice"), "mid": "m"}
    ph._say(h, "refused")
    ph._uncertain(h)
    if reads:
        assert said == [("refused", "out_of_reach", {"pad": True}), ("released", "uncertain", {"pad": True})]
    else:
        assert said == [("refused", None, {"pad": True})] and rows[-1][4:] == ("released", "uncertain")
    assert ipc.RCPT_PERSON_CAP == "rcpt_person"


def test_a_replayed_person_hold_receipt_stays_padded():
    """N-10/N-14: both replay paths pad a person hold's receipt again."""
    import threading
    sent = []
    link = types.SimpleNamespace(alive=True, peer="alice", send=lambda fr: sent.append(fr) or True, mesh_link=True)
    ent = {"mid": "m_" + "7" * 20, "link": types.SimpleNamespace(peer="alice"), "last": ("released", "uncertain"),
           "pad": True, "t": __import__("time").monotonic(), "sent_on": None}
    me = types.SimpleNamespace(lock=threading.RLock(), native_in={"n": ent}, host_hold=None,
                               event=lambda *a, **k: None)
    assert ipc.Proxy.replay_rcpt_for(me, link, ent["mid"])
    ent["sent_on"] = None
    assert ipc.Proxy.replay_rcpts(me, link) == 1
    assert [len(json.dumps(fr, separators=(",", ":")).encode()) for fr in sent] == [ipc.RCPT_PAD_LEN] * 2
