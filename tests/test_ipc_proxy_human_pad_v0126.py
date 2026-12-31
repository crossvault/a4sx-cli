"""v0.12.6 §34.6.5 (spec mesh-registry, Draft): the shared padding steps on the approval path, at the proxy.

Every body between a device and a cell is exactly 2 048, 4 096 or 16 384 bytes of JCS, or the chat cap (46 027 for
pqk1 at `frame_max` 65 536), the smallest that holds it: `withdrawn` and `decision_result` exactly 2 048 (they were
512), an `approval_request` the smallest step, a whole `decision` too through `presence.pad` (outside the decision
hash; the hashed `pad` still makes it 512 without `presence`). `pad` and `presence.pad` are spaces only (PQ-N76).

v0.12.7 (§34.6.5 "the wire wins", "the smallest step that holds it"): the frame layer is the only place a body's
length is decided, and it decides it before any decision, approval or chat logic sees the body — a body off the steps,
on a step that is not the smallest one holding it (PQ-N78), without its pads (PQ-N75, PQ-N77) or with an unknown `t`
is dropped there (`bad_frame`), never by the handler that didn't want it.

The proxy's own code against the merged, errata-corrected vectors (PQ-22, PQ-23, PQ-N70 … PQ-N78 of
human-cell-pq1.json): what it builds is byte for byte what the vectors carry, it opens and accepts PQ-23's decision,
and refuses every negative it meets, each with the step the vector itself carries.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import pathlib
import re

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_human_pad_v0126", cache=False)

V = json.loads((ROOT / "tests" / "vectors" / "human-cell-pq1.json").read_text())
NOW = V["now"]
CH = V["PQ-16"]
CK = CH["keys"]
MESH = CH["mesh_id"]
KOH = "key.a4sx.example"                     # the vectors' key origin host
C = ipc.hc_crypto()
NEG = {n["id"]: n for n in V["negatives"]}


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


def _chain():
    return C.verify_chain(V["PQ-12"]["records"], mesh_id=MESH, member_id=CH["person_p"], key_origin_host=KOH,
                          mds=V["mds"], now=NOW)


def _open_at_cell(fr, sender, now=NOW, seen=None, cell="cellA"):
    """A device's frame at a cell, as its proxy opens it: from_dev live in the fresh chain, the cell's pqk1 seal seed."""
    dev = _chain()["live"][CK[sender]["dev"]]
    return C.open_frame(fr, expected_suite=dev["suite"], my_mesh=MESH, my_iid=CK[cell]["instance_id"],
                        my_dev="cell", seal_sk=bytes.fromhex(CK[cell]["seal_seed"]),
                        sender_pk=ipc.hc_unb64u(dev["sign_pk"]), now=now, max_ahead_s=CH["delivery_limit_s"],
                        seen=Seen() if seen is None else seen, skew_s=ipc.DELIVERY_SKEW_S)


def _decide(fr, body):
    v = V["PQ-23"]
    return C.check_decision(body, fr, hold=v["hold"], chain=_chain(), now=NOW, skew_s=ipc.DELIVERY_SKEW_S,
                            key_origin_host=KOH, mds=V["mds"])


# --- the steps ------------------------------------------------------------------------------------------------------
def test_the_constants_follow_v0126():
    assert ipc.HC_BODY_STEPS == (2048, 4096, 16384)
    assert ipc.HC_WITHDRAWN_LEN == ipc.HC_RESULT_LEN == 2048 and ipc.HC_DECISION_LEN == 512
    assert ipc.RCPT_PAD_LEN == 256                       # proxy to proxy: unchanged


def test_pq22_the_steps_and_the_chat_cap():
    v = V["PQ-22"]
    assert ipc.hc_chat_cap(ipc.HC_PQK1) == v["chat_cap"] == 46027
    assert ipc.hc_body_max(ipc.HC_PQK1) == v["body_cap_proxy_frame"]
    assert ipc.hc_body_steps(ipc.HC_PQK1) == v["msg_sizes"]["65536"] == [2048, 4096, 16384, 46027]
    assert ipc.hc_body_steps(ipc.HC_PQK1, 16384) == v["msg_sizes"]["16384"]
    # the vectors carry the first step and the ack size: the proxy's own constants are read against them, not retyped
    assert ipc.HC_BODY_STEPS[0] == v["first_step"] and ipc.HC_WITHDRAWN_LEN == ipc.HC_RESULT_LEN == v["ack_size"]


def test_pad_step_is_the_smallest_step_and_refuses_over_the_cap():
    base = {"v": 1, "t": "msg", "conv": "01M8WK6T009ERZYRVX594NK63E", "ts": NOW}
    for n, want in ((1, 2048), (2000, 4096), (5000, 16384), (20000, 46027), (V["PQ-22"]["largest_text_len"], 46027)):
        raw = ipc.hc_pad_step({**base, "text": "y" * n}, ipc.HC_PQK1)
        assert len(raw) == want and not json.loads(raw)["pad"].strip(" ")
    n = NEG["PQ-N72"]["chat_pad"]                      # PQ-N72: one byte over the chat cap, the sender refuses
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_pad_step({**{k: x for k, x in n.items() if k != "text_len"}, "text": "x" * n["text_len"]}, ipc.HC_PQK1)
    assert ei.value.step == NEG["PQ-N72"]["step"] == "body_too_large"


# --- PQ-23: the approval path ---------------------------------------------------------------------------------------
def test_pq23_what_the_proxy_sends_is_the_vectors_bodies_byte_for_byte():
    v = V["PQ-23"]
    req = {k: x for k, x in json.loads(v["bodies"]["approval_request"]).items() if k != "pad"}
    assert req["item_sha256"] == ipc.hc_b64u(ipc.hc_sha(ipc.hc_jcs(v["hold"]["item"])))   # the pad is outside it
    assert ipc.hc_pad_step(req, ipc.HC_PQK1).decode() == v["bodies"]["approval_request"]
    r = json.loads(v["bodies"]["decision_result"])
    assert ipc.hc_jcs(ipc.hc_result_body(r["of"], r["outcome"], r.get("reason"))).decode() == v["bodies"][
        "decision_result"]
    w = json.loads(v["bodies"]["withdrawn"])
    assert ipc.hc_jcs(ipc.hc_withdrawn_body(w["hold_id"], w["outcome"], w.get("reason"), w.get("item_sha256"))
                      ).decode() == v["bodies"]["withdrawn"]
    assert {k: len(b) for k, b in v["bodies"].items()} == {k: 2048 for k in v["bodies"]}


def test_pq23_the_padded_decision_opens_and_is_accepted():
    v = V["PQ-23"]
    fr = v["frames"]["decision"]
    raw = _open_at_cell(fr, "f1")
    assert raw.decode() == v["bodies"]["decision"] and len(raw) == v["body_lens"]["decision"] == 2048
    body = json.loads(raw)
    assert len(ipc.hc_jcs({k: x for k, x in body.items() if k != "presence"})) == ipc.HC_DECISION_LEN
    assert ipc.hc_decision_hash(ipc.HC_PQK1, fr, body).hex() == v["decision_hash"]
    assert _decide(fr, body) > 0


PRESENCE_PADS = {"x_first": lambda p: "x" + p[1:], "x_last": lambda p: p[:-1] + "x", "tab": lambda p: "\t" + p[1:],
                 "nbsp": lambda p: "\u00a0" + p[1:], "one_more": lambda p: p + " ", "one_less": lambda p: p[:-1],
                 "not_a_string": lambda p: 7}


@pytest.mark.parametrize("change", sorted(PRESENCE_PADS))
def test_a_presence_pad_that_is_not_spaces_or_not_a_step_is_shape(change):
    v = V["PQ-23"]
    body = json.loads(v["bodies"]["decision"])
    new = PRESENCE_PADS[change](body["presence"]["pad"])
    with pytest.raises(ipc.HcRefused) as ei:
        _decide(v["frames"]["decision"], {**body, "presence": {**body["presence"], "pad": new}})
    assert ei.value.step == "shape"


def test_the_hashed_pad_stays_strict():
    v = V["PQ-23"]
    body = json.loads(v["bodies"]["decision"])
    for bad in ("x" + body["pad"][1:], body["pad"][:-1]):
        with pytest.raises(ipc.HcRefused) as ei:
            _decide(v["frames"]["decision"], {**body, "pad": bad})
        assert ei.value.step == "shape"


def test_pq_n76_one_x_in_presence_pad_is_refused_shape():
    n = NEG["PQ-N76"]
    raw = _open_at_cell(n["chat_decision"], n["sender"])   # the frame opens; the body check refuses it
    body = json.loads(raw)
    assert "x" in body["presence"]["pad"] and len(raw) == 2048
    with pytest.raises(ipc.HcRefused) as ei:
        _decide(n["chat_decision"], body)
    assert ei.value.step == n["step"] == "shape"


# --- the device frames of the chat vectors, at the proxy's frame checks (§34.6.4) ------------------------------------
@pytest.mark.parametrize("vid", ["PQ-17", "PQ-18", "PQ-20"])
def test_a_device_frame_to_a_cell_opens_at_its_proxy(vid):
    v = V[vid]
    raw = _open_at_cell(v["frame"], v["from"], cell=v["to"])
    assert raw.decode() == v["body_jcs"] and len(raw) in ipc.hc_body_steps(ipc.HC_PQK1)


@pytest.mark.parametrize("nid", ["PQ-N70", "PQ-N71", "PQ-N73"])
def test_the_frame_negatives_at_the_proxy(nid):
    n = NEG[nid]
    seen = Seen()
    with pytest.raises(ipc.HcRefused) as ei:
        for _ in range(2 if n.get("twice") else 1):
            _open_at_cell(n["chat_frame"], n["sender"], now=n.get("now", NOW), seen=seen)
    assert ei.value.step == n["step"]


# --- the frame layer (the wire wins) --------------------------------------------------------------
def test_pq23_passes_the_frame_layer_step_check():
    raw = _open_at_cell(V["PQ-23"]["frames"]["decision"], "f1")
    ipc.hc_check_step(raw, json.loads(raw), ipc.HC_PQK1)
    for vid in ("PQ-17", "PQ-20"):                    # a device's msg and ack: steps too
        raw = V[vid]["body_jcs"].encode()
        ipc.hc_check_step(raw, json.loads(raw), ipc.HC_PQK1)


def _off(raw_or_body):
    b = raw_or_body if isinstance(raw_or_body, dict) else json.loads(raw_or_body)
    raw = ipc.hc_jcs(b)
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(raw, b, ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"


def test_a_padless_or_off_step_body_is_dropped_at_the_frame_layer():
    d = json.loads(V["PQ-23"]["bodies"]["decision"])
    _off({**d, "presence": {k: x for k, x in d["presence"].items() if k != "pad"}})      # padless whole decision
    _off({**d, "presence": {**d["presence"], "pad": d["presence"]["pad"] + " "}})       # one byte over a step
    _off(V["PQ-3"]["body_jcs"])                       # PQ-3 stays a decision-layer vector; on the wire it's off-step
    ack = json.loads(V["PQ-20"]["body_jcs"])
    _off({**ack, "pad": ack["pad"] + " " * 2048})     # an ack is 2 048 only, even on the next step
    _off({**ack, "pad": "x" + ack["pad"][1:]})        # a pad outside a decision: spaces only


def test_pq_n77_a_padless_decision_frame_is_dropped_at_the_frame_layer():
    """PQ-N77: PQ-23's decision without `presence.pad`, re-sealed. It opens, and the decision itself would
    verify; the frame layer drops it first (`bad_frame`)."""
    n = NEG["PQ-N77"]
    raw = _open_at_cell(n["frame_body"], n["sender"], cell=n["rcpt"])
    body = json.loads(raw)
    assert "pad" not in body["presence"]
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(raw, body, ipc.hc_frame_suite(n["frame_body"]))
    assert ei.value.step == n["step"] == "bad_frame"
    assert _decide(n["frame_body"], body) > 0         # the decision layer alone would take it (PQ-3's leniency)


@pytest.mark.parametrize("nid", ["PQ-N75", "PQ-N78"])
def test_the_frame_layer_negatives_of_v0127_at_the_proxy(nid):
    """PQ-N75 (an unpadded `msg`) and PQ-N78 (PQ-17's `msg` padded one step too far) both open and are then dropped
    at the frame layer. The expected step is the vector's own: before the v0.12.7 errata PQ-N75 said `bad_body`."""
    n = NEG[nid]
    fr = n.get("frame_body") or n["chat_frame"]
    raw = _open_at_cell(fr, n["sender"], cell=n["rcpt"])
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(raw, json.loads(raw), ipc.hc_frame_suite(fr))
    assert ei.value.step == n["step"] == "bad_frame"


def test_pq_n78_is_on_a_step_but_not_the_smallest_one_that_holds_it():
    """The point of PQ-N78: membership in the steps is not enough, so the check cannot be `len(raw) in steps`."""
    n = NEG["PQ-N78"]
    raw = _open_at_cell(n["frame_body"], n["sender"], cell=n["rcpt"])
    b = json.loads(raw)
    assert len(raw) == 4096 and len(raw) in ipc.hc_body_steps(ipc.HC_PQK1)      # a real step, and the wrong one
    assert ipc.hc_smallest_step(b, ipc.HC_PQK1) == 2048
    assert not b["pad"].strip(" ")                                             # the pad itself is blameless


def test_an_unknown_body_kind_is_dropped_at_the_frame_layer():
    """§34.6.5: "Unknown `t` values are dropped (`bad_frame`)". Same length, pads intact: only the kind differs, and
    it is the frame layer's. Which of §34.6.5's kinds a direction may carry stays the handler's (`not_a_decision`)."""
    good = V["PQ-17"]["body_jcs"].encode()
    ipc.hc_check_step(good, json.loads(good), ipc.HC_PQK1)
    zzz = ipc.hc_pad_step({**{k: x for k, x in json.loads(good).items() if k != "pad"}, "t": "zzz"}, ipc.HC_PQK1)
    assert len(zzz) == len(good)
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(zzz, json.loads(zzz), ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"
    for kind in sorted(ipc.HC_BODY_KINDS - {"decision"}):   # every other kind of the table passes on its own step
        b = ipc.hc_pad_step({"v": 1, "t": kind}, ipc.HC_PQK1)
        ipc.hc_check_step(b, json.loads(b), ipc.HC_PQK1)


def test_v0128_a_balanced_duplicate_pad_key_is_dropped_at_the_frame_layer():
    """v0.12.8 (the review's ruling on #2743's duplicate-`pad` finding): the frame layer compared the body's LENGTH with
    the step, so a balanced duplicate key rode past it — JSON keeps the last `pad` (spaces, so the content check
    passed), while the first carried chosen bytes of the same total length. At a 2 048-byte `msg` that is 1 903 bytes
    of attacker-chosen content delivered to the proxy, signed by a modified sender. The bytes must now BE the
    canonical form: `raw == JCS(parse(raw))`."""
    good = V["PQ-17"]["body_jcs"].encode()
    m = re.search(rb'"pad":"( *)"', good)
    take = len(m.group(1)) - len(b',"pad":""')
    tamp = good[:1] + b'"pad":"' + b"A" * take + b'",' + good[1:m.start()] + b'"pad":""' + good[m.end():]
    assert len(tamp) == len(good) == 2048 and take > 1900          # same length, and a lot of room
    assert json.loads(tamp)["pad"] == "" and b"A" * take in tamp   # the parse is clean; the wire is not
    assert ipc.hc_smallest_step(json.loads(tamp), ipc.HC_PQK1) == 2048   # a length check alone would pass it
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(tamp, json.loads(tamp), ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"


@pytest.mark.parametrize("what", ["reordered", "extra_space", "escaped"])
def test_v0128_every_other_non_canonical_form_is_dropped_too(what):
    """The same rule covers key order, whitespace and escaping, not just a duplicate key."""
    b = json.loads(V["PQ-17"]["body_jcs"])
    if what == "reordered":
        raw = json.dumps({k: b[k] for k in reversed(list(b))}, separators=(",", ":")).encode()
    elif what == "extra_space":
        raw = ipc.hc_jcs(b).replace(b'{"', b'{ "', 1)
    else:
        raw = ipc.hc_jcs(b).replace(b'"t":"msg"', b'"t":"\\u006dsg"', 1)
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(raw, json.loads(raw), ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"


def test_every_vector_body_is_already_canonical():
    """The rule costs no legitimate body: every positive body the vectors carry is its own canonical form, PQ-18's
    non-ASCII text included."""
    bodies = [(vid, V[vid]["body_jcs"]) for vid in V
              if isinstance(V.get(vid), dict) and "body_jcs" in V[vid]]
    bodies += [("PQ-23." + k, raw) for k, raw in V["PQ-23"]["bodies"].items()]
    assert len(bodies) >= 13
    for name, raw in bodies:
        assert ipc.hc_jcs(json.loads(raw)) == raw.encode(), name


def test_v0128_v_is_checked_per_kind_at_the_frame_layer():
    """v0.12.8: `v` is the frame layer's, with the expected version per kind — §34.6.5 keeps `v: 1` for every body
    EXCEPT the `decision`, which is `v: 2` with a `presence` (§34.9, §34.16.3). A flat `v == 1` here would drop every
    decision and break the whole approval path, so both halves are pinned."""
    # half one: every non-decision kind wants exactly 1 (a `v: 2` withdrawn / decision_result / ack, a `v: 3` msg)
    for kind in sorted(ipc.HC_BODY_KINDS - {"decision"}):
        ok = ipc.hc_pad_step({"v": 1, "t": kind}, ipc.HC_PQK1)
        ipc.hc_check_step(ok, json.loads(ok), ipc.HC_PQK1)
        for bad_v in (2, 3, 0, "1", True, None):
            raw = ipc.hc_pad_step({"v": bad_v, "t": kind}, ipc.HC_PQK1)
            with pytest.raises(ipc.HcRefused) as ei:
                ipc.hc_check_step(raw, json.loads(raw), ipc.HC_PQK1)
            assert ei.value.step == "bad_frame", (kind, bad_v)
    # half two: the decision wants exactly 2 — the real one passes, the same body at v: 1 does not
    d = V["PQ-23"]["bodies"]["decision"].encode()
    body = json.loads(d)
    assert body["v"] == 2
    ipc.hc_check_step(d, body, ipc.HC_PQK1)
    one = ipc.hc_jcs({**body, "v": 1})
    assert len(one) == len(d)                      # same length: only the version differs
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(one, json.loads(one), ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"


def test_the_pad_content_layers_are_the_ones_v0128_names():
    """msg / ack pad content is the FRAME layer's (`bad_frame`); a decision's is the DECISION layer's (`shape`)."""
    ack = json.loads(V["PQ-20"]["body_jcs"])
    raw = ipc.hc_jcs({**ack, "pad": "x" + ack["pad"][1:]})
    with pytest.raises(ipc.HcRefused) as ei:
        ipc.hc_check_step(raw, json.loads(raw), ipc.HC_PQK1)
    assert ei.value.step == "bad_frame"
    n = NEG["PQ-N76"]                                  # a decision's non-space pad passes the frame layer ...
    d = _open_at_cell(n["chat_decision"], n["sender"])
    ipc.hc_check_step(d, json.loads(d), ipc.hc_frame_suite(n["chat_decision"]))
    with pytest.raises(ipc.HcRefused) as ei:           # ... and is the decision layer's `shape`
        _decide(n["chat_decision"], json.loads(d))
    assert ei.value.step == n["step"] == "shape"


def test_a_decision_must_carry_both_pads_on_the_wire():
    """A decision without its hashed `pad` is `bad_frame` even at a step's length (the room moved to `presence.pad`)."""
    d = json.loads(V["PQ-23"]["bodies"]["decision"])
    pp = d["presence"]["pad"] + " " * (len(',"pad":""') + len(d["pad"]))
    b = {**{k: x for k, x in d.items() if k != "pad"}, "presence": {**d["presence"], "pad": pp}}
    assert len(ipc.hc_jcs(b)) == 2048
    _off(b)
