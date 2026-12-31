"""H4 follow-up for v0.12.2 (spec mesh-registry v0.12 §34.6.5, §34.9; a gap review, G2 and G7).

G2: after a decision from a device is processed, the holding proxy answers THAT device with one sealed
`decision_result` ({v, t, of, outcome: accepted | refused, reason?, pad}), padded like `withdrawn` so the relay can't
tell accepted from refused by length, once per decision, and only to a device that is an authoritative decider.

G7: a decider added to the person's chain while a hold is within its own exp gets the pending approval request through
the initial fan-out (same rules: level 1/2, not below the pin's suite floor, on a same-user keystore only a level-2
device with a `roaming` credential, v0.12.3 S4), and a device that already got it doesn't get it again.

End to end on the H4 harness (two real proxies, bob's HumanCellClient, the fake registry and relay, vector devices).
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import time
import types

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the person hold is Linux only")

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_human_approval_h4 as h4  # noqa: E402

from tests.vectors import human_cell_v1_ref as hcref  # noqa: E402

ipc, wait_for = h4.ipc, h4.wait_for
clean_store, short_tmp, reg, pair, human = h4.clean_store, h4.short_tmp, h4.reg, h4.pair, h4.human   # fixtures
K, S, HIID, MESH, MEMBER = h4.K, h4.S, h4.HIID, h4.MESH, h4.MEMBER
D1, D3 = K["d1"]["dev"], K["d3"]["dev"]
NEW = "dev_" + "0a1b2c3d4e5f6071"


def _results(dev):
    return [r for r in dev.inbox() if r["t"] == "decision_result"]


def _frames_to(h, dev, t):
    return [f for f in h.fm.frames if f["rcpt_dev"] == dev.dev and json.loads(_open(dev, f))["t"] == t]


def _open(dev, fr):
    return h4.pq.open_frame2(fr, expected_suite=S, my_mesh=MESH, my_iid=HIID, my_dev=dev.dev,
                             my_seal_seed=bytes.fromhex(K[dev.name]["seal_seed"]),
                             sender_pk=hcref.unb64u(dev.cell_entry()["sign_pk"]), now=int(time.time()),
                             max_ahead_s=h4.DAY, seen=set())


def _due(h):
    """The backed-off `decision_result` retries are due now (the test doesn't wait 15 s)."""
    with h.hc.lock:
        for e in h.hc.results:
            e["next"] = 0.0


# --- G2: decision_result --------------------------------------------------------------------------------------------

def test_the_body_is_padded_and_its_outcome_and_reason_are_a_fixed_enum():
    of = hcref.b64u(os.urandom(16))
    acc = ipc.hc_result_body(of, "accepted")
    assert acc == {"v": 1, "t": "decision_result", "of": of, "outcome": "accepted", "pad": acc["pad"]}
    assert len(ipc.hc_jcs(acc)) == ipc.HC_RESULT_LEN == 2048 and not acc["pad"].strip(" ")
    for reason in ipc.HC_RESULT_REASONS:
        b = ipc.hc_result_body(of, "refused", reason)
        assert (b["outcome"], b["reason"]) == ("refused", reason) and len(ipc.hc_jcs(b)) == ipc.HC_RESULT_LEN
    for bad in (("accepted", "expired"), ("refused", None), ("refused", "made_up"), ("released", None)):
        with pytest.raises(ipc.HcRefused):
            ipc.hc_result_body(of, *bad)
    # the tab's presence text (§34.15.10) is keyed on presence_*: every §34.16.3 code is in the enum
    assert {"presence_required", "presence_unregistered", "presence_binding", "presence_client_data",
            "presence_challenge", "presence_up", "presence_uv", "presence_signature",
            "presence_counter"} <= ipc.HC_RESULT_REASONS


def test_an_accepted_decision_gets_one_accepted_result_on_its_device_only(human):
    h = human
    req = h4._held_request(h, "g2 accepted")
    fr = h.d3.decision(req)
    h.hc.on_frame(HIID, fr)
    assert wait_for(lambda: h.b.got("g2 accepted")), h4._refused(h)
    h.hc.tick()
    res = _results(h.d3)
    assert res == [ipc.hc_result_body(fr["msg_id"], "accepted")] and "reason" not in res[0]
    assert _results(h.d1) == []                                         # only the device whose decision it was
    h.hc.tick()
    assert len(_results(h.d3)) == 1


def test_real_refusals_each_get_their_reason(human):
    h = human
    req = h4._held_request(h, "g2 refused")
    now = int(time.time())
    sent = {
        "expired": h.d3.decision(req, exp=now - 200, frame_exp=now + 300),   # the frame good, the decision not
        "exp_cap": h.d3.decision(req, exp=now + 600, frame_exp=now + 300),
        "item_sha256": h.d3.decision(req, item={**req["item"], "text": "something else"}),
        "hold_id": h.d3.decision(req, hold_id="h_" + "A" * 22),
        "presence_counter": h.d3.decision(req, count=1),
    }
    for fr in sent.values():
        h.hc.on_frame(HIID, fr)
    assert wait_for(lambda: len(h4._refused(h)) >= len(sent))
    h.hc.tick()
    got = {r["of"]: (r["outcome"], r.get("reason")) for r in _results(h.d3)}
    assert got == {fr["msg_id"]: ("refused", why) for why, fr in sent.items()}
    assert len(h.b.p.host_hold.held) == 1                               # nothing was decided


def test_a_frame_that_doesnt_open_gets_no_result(human):
    """Refused before the frame is authenticated (here its own exp passed): nothing is told to the claimed device."""
    h = human
    req = h4._held_request(h, "g2 unopened")
    h.hc.on_frame(HIID, h.d3.decision(req, exp=int(time.time()) - 200))
    assert wait_for(lambda: h4._refused(h)) == ["expired"]
    h.hc.tick()
    assert _results(h.d3) == [] and h.hc.results == []


def test_every_reason_of_the_enum_reaches_the_device_and_every_frame_has_the_same_length(human, monkeypatch):
    """Each refusal reason (forced at the decision check), an unknown step (sent as `internal`), an exception, and
    then an accepted decision: every result sealed to d3 has the same frame length (padding)."""
    h = human
    req = h4._held_request(h, "g2 every reason")
    real = h.hc.c.check_decision
    want = {}
    for reason in sorted(ipc.HC_RESULT_REASONS) + ["not_in_the_enum", "boom"]:
        def fake(*a, _r=reason, **kw):
            if _r == "boom":
                raise RuntimeError("x")
            raise ipc.HcRefused(_r)
        monkeypatch.setattr(h.hc.c, "check_decision", fake)
        fr = h.d3.decision(req)
        h.hc.on_frame(HIID, fr)
        want[fr["msg_id"]] = ("refused", reason if reason in ipc.HC_RESULT_REASONS else "internal")
    monkeypatch.setattr(h.hc.c, "check_decision", real)
    ok = h.d3.decision(req)
    h.hc.on_frame(HIID, ok)
    want[ok["msg_id"]] = ("accepted", None)
    assert wait_for(lambda: h.b.got("g2 every reason")), h4._refused(h)
    h.hc.tick()
    res = _results(h.d3)
    assert {r["of"]: (r["outcome"], r.get("reason")) for r in res} == want and len(res) == len(want)
    assert {len(ipc.hc_jcs(r)) for r in res} == {ipc.HC_RESULT_LEN}
    frames = _frames_to(h, h.d3, "decision_result")
    assert len(frames) == len(want)
    assert len({len(json.dumps(f, separators=(",", ":"))) for f in frames}) == 1    # accepted == refused on the wire
    assert len({len(f["ct"]) for f in frames}) == 1


def test_accepted_and_refused_frames_have_the_same_length(human):
    h = human
    req = h4._held_request(h, "g2 lengths")
    h.hc.on_frame(HIID, h.d3.decision(req, hold_id="h_" + "B" * 22))     # refused: hold_id
    h.hc.on_frame(HIID, h.d3.decision(req, count=1))                     # refused: presence_counter
    h.hc.on_frame(HIID, h.d3.decision(req, "decline"))                   # accepted
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    h.hc.tick()
    frames = _frames_to(h, h.d3, "decision_result")
    outcomes = sorted(json.loads(_open(h.d3, f))["outcome"] for f in frames)
    assert outcomes == ["accepted", "refused", "refused"]
    assert len({len(json.dumps(f, separators=(",", ":"))) for f in frames}) == 1


def test_no_double_send(human):
    h = human
    req = h4._held_request(h, "g2 once")
    h.fm.online = {D1}                                                   # d3 offline when its result goes out
    fr = h.d3.decision(req, hold_id="h_" + "C" * 22)
    h.hc.on_frame(HIID, fr)
    h.hc.on_frame(HIID, fr)                                              # the same frame again: a replay, no result
    assert wait_for(lambda: h4._refused(h) == ["hold_id", "replay"])
    h.hc.tick()
    assert _results(h.d3) == [] and len(h.hc.results) == 1               # waits for d3, nothing sent yet
    h.fm.online = {D1, D3}
    _due(h)
    h.hc.tick()
    _due(h)
    h.hc.tick()
    res = _results(h.d3)
    assert [(r["of"], r["reason"]) for r in res] == [(fr["msg_id"], "hold_id")]
    h.hc.queue_result({"opened": True, "dev": D3, "of": fr["msg_id"], "ch": h.hc.fetch(),   # the same decision
                       "pin": h.hc.pins().pin(MESH, MEMBER)}, "accepted")                  # again: never
    h.hc.tick()
    assert len(_results(h.d3)) == 1 and h.hc.results == []


def test_a_device_that_cant_decide_gets_no_result(human, monkeypatch):
    h = human
    req = h4._held_request(h, "g2 no decider")
    monkeypatch.delenv(ipc.HC_MDS_ALLOW_TEST_ENV)                        # no snapshot: d3 (level 2) can't decide
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: h4._refused(h)) == ["device_cannot_decide"]
    h.hc.tick()
    assert _results(h.d3) == [] and h.hc.results == []


def test_a_device_no_longer_a_decider_when_its_result_goes_out_gets_nothing(human, monkeypatch):
    h = human
    req = h4._held_request(h, "g2 demoted")
    h.fm.online = {D1}
    h.hc.on_frame(HIID, h.d3.decision(req, hold_id="h_" + "D" * 22))
    assert wait_for(lambda: h4._refused(h) == ["hold_id"])
    h.hc.tick()                                                          # d3 offline: the result waits
    assert len(h.hc.results) == 1
    real = h.hc.fetch

    def demoted():
        ch = real()
        return {**ch, "levels": {**ch["levels"], D3: 3}}
    monkeypatch.setattr(h.hc, "fetch", demoted)
    h.hc.fetched_at = float("-inf")                                      # the chain is fetched again (not fresh)
    h.fm.online = {D1, D3}
    _due(h)
    h.hc.tick()
    assert _results(h.d3) == [] and h.hc.results == []
    assert [e["why"] for e in h.b.events("decision_result_dropped")] == ["not_a_decider"]


# --- G7: a decider added while a hold is live -----------------------------------------------------------------------

def _with_new_device(h, monkeypatch, *, level=1, suite=None, keystore="webcrypto", base="d1"):
    """The person's chain gains NEW (`base`'s keys and credential under another dev id) as the registry would serve it
    once verified."""
    real = h.hc.fetch

    def fetch():
        ch = real()
        rec = {**ch["live"][K[base]["dev"]], "dev": NEW, "keystore": keystore, "suite": suite or S,
               "caps": ["read", "decide"] if level in (1, 2) else ["read"]}
        return {**ch, "live": {**ch["live"], NEW: rec}, "levels": {**ch["levels"], NEW: level},
                "auth": {**ch["auth"], NEW: level in (1, 2)}}
    monkeypatch.setattr(h.hc, "fetch", fetch)
    dev = h4.Device(h.fm, base)
    dev.dev = NEW
    h.fm.online = {D1, D3, NEW}
    h.fm.lists = {MESH: {"exp": time.time() + 4 * 3600, "entries": []}}   # the list stays fresh past the hold
    return dev


def _hold(h, text):
    req = h4._held_request(h, text)
    hid = next(iter(h.b.p.host_hold.held))
    rec = h.hc.requests[hid]
    left = rec["hold_exp"] - h.b.p.host_hold.held[hid]["at"]
    assert ipc.HOST_HOLD_TTL_S == 900 and left in (899, 900)   # a 15-minute hold: (t + 900) - t in floats, cut to int
    return req, rec


def _at(h, t):
    h.hc.clock = lambda: t
    h.hc.on_notice({"t": "human_online", "instance": HIID})              # a device came online: look again


def test_g7_a_decider_added_at_minute_14_gets_the_pending_request_once(human, monkeypatch):
    h = human
    req, rec = _hold(h, "g7 minute 14")
    before = {d: len([f for f in h.fm.frames if f["rcpt_dev"] == d]) for d in (D1, D3)}
    new = _with_new_device(h, monkeypatch, level=1)
    _at(h, rec["hold_exp"] - 60)                                          # minute 14 of the hold's own exp
    h.hc.tick()
    assert [r for r in new.inbox() if r["t"] == "approval_request"] == [req]   # the same request, same msg_id
    assert {f["msg_id"] for f in h.fm.frames if f["rcpt_dev"] == NEW} == {h.fm.frames[0]["msg_id"]}
    assert {d: len([f for f in h.fm.frames if f["rcpt_dev"] == d]) for d in (D1, D3)} == before   # no re-send
    assert NEW in rec["sent"] and not h.hc.backlog
    _at(h, rec["hold_exp"] - 50)
    h.hc.tick()
    assert len([f for f in h.fm.frames if f["rcpt_dev"] == NEW]) == 1     # never twice


def test_g7_a_level2_decider_gets_it_too(human, monkeypatch):
    h = human
    req, rec = _hold(h, "g7 level 2")
    new = _with_new_device(h, monkeypatch, level=2)
    _at(h, rec["hold_exp"] - 300)
    h.hc.tick()
    assert [r for r in new.inbox() if r["t"] == "approval_request"] == [req]


def test_g7_a_decider_added_at_minute_16_gets_nothing(human, monkeypatch):
    h = human
    _req, rec = _hold(h, "g7 minute 16")
    n = len(h.fm.frames)
    _with_new_device(h, monkeypatch, level=1)
    _at(h, rec["hold_exp"] + 60)                                          # minute 16: past the hold's own exp
    h.hc.tick()
    assert [f for f in h.fm.frames[n:] if f["rcpt_dev"] == NEW] == [] and NEW not in rec["sent"]


@pytest.mark.parametrize("kw", [{"level": 3}, {"level": 1, "suite": ipc.HC_PQK1}, {"level": 2, "keystore": "file"},
                                {"level": 1, "keystore": "secret-service"}],
                         ids=["level3", "below_floor", "same_user_file", "same_user_secret_service"])
def test_g7_none_to_a_level3_a_below_floor_or_a_same_user_device(human, monkeypatch, kw):
    h = human
    _req, rec = _hold(h, "g7 none " + "-".join(map(str, kw.values())))
    assert h.hc.pins().pin(MESH, MEMBER)["suite_floor"] == ipc.HC_PQ1
    n = len(h.fm.frames)
    _with_new_device(h, monkeypatch, **kw)
    _at(h, rec["hold_exp"] - 60)
    h.hc.tick()
    assert [f for f in h.fm.frames[n:] if f["rcpt_dev"] == NEW] == [] and NEW not in rec["sent"]


def test_g7_none_for_a_decided_hold(human, monkeypatch):
    h = human
    h.b.p.host_hold.deliver = lambda hid, **kw: "not_now"                       # approved, delivery waits (Claude away)
    req, rec = _hold(h, "g7 decided")
    h.hc.on_frame(HIID, h.d3.decision(req))
    assert wait_for(lambda: rec.get("approved") == "deliver")
    n = len(h.fm.frames)
    _with_new_device(h, monkeypatch, level=1)
    _at(h, rec["hold_exp"] - 60)
    h.hc.tick()
    assert [f for f in h.fm.frames[n:] if f["rcpt_dev"] == NEW] == []


def test_g7_an_offline_new_decider_waits_and_gets_it_when_online(human, monkeypatch):
    h = human
    req, rec = _hold(h, "g7 offline")
    new = _with_new_device(h, monkeypatch, level=1)
    h.fm.online = {D1, D3}
    _at(h, rec["hold_exp"] - 120)
    h.hc.tick()
    assert new.inbox() == [] and rec["hid"] in h.hc.backlog               # waits like the first fan-out
    h.fm.online.add(NEW)
    h.hc.tick()
    assert [r for r in new.inbox() if r["t"] == "approval_request"] == [req] and not h.hc.backlog


# --- #2664 review: bounded msg_id, a worker that never dies, the result after execute, retries -----------------------

LONG_IDS = ["m" * 2100, "\u0001" * 350,   # v0.12.6: neither fits a 2 048-byte decision_result
            "A" * 21, "A" * 23, "A" * 21 + "="]


@pytest.mark.parametrize("decision", ["refused", "decline"])
@pytest.mark.parametrize("mid", LONG_IDS, ids=["long", "escapes", "short", "long23", "padded"])
def test_a_msg_id_other_than_22_b64u_is_refused_at_the_precheck(human, decision, mid):
    """B1/B2: a long or escape-heavy msg_id (and any other shape) is `shape` at the precheck, on the refused and on the
    accepted path: no result, nothing decided, and the next good decision still works."""
    h = human
    req = h4._held_request(h, "g2 msgid " + decision)
    kw = {"hold_id": "h_" + "E" * 22} if decision == "refused" else {}
    h.hc.on_frame(HIID, h.d3.decision(req, "decline", msg_id=mid, **kw))
    assert wait_for(lambda: h4._refused(h)) == ["shape"]
    rec = next(iter(h.hc.requests.values()))
    assert rec["decided"] is None and len(h.b.p.host_hold.held) == 1
    h.hc.tick()
    assert _results(h.d3) == [] and h.hc.results == []
    ok = h.d3.decision(req, "decline")
    h.hc.on_frame(HIID, ok)
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    h.hc.tick()
    assert [(r["of"], r["outcome"]) for r in _results(h.d3)] == [(ok["msg_id"], "accepted")]


def test_queue_result_never_raises_and_marks_nothing_when_the_body_cant_be_built(human):
    h = human
    ctx = {"opened": True, "dev": D3, "ch": h.hc.fetch(), "pin": h.hc.pins().pin(MESH, MEMBER)}
    for of in LONG_IDS[:2]:
        h.hc.queue_result({**ctx, "of": of}, "refused", "presence_registration")
        h.hc.queue_result({**ctx, "of": of}, "accepted")
    h.hc.queue_result({"opened": True}, "accepted")                      # even a broken context: an event, no raise
    assert h.hc.results == [] and not h.hc.answered
    assert [e["why"] for e in h.b.events("decision_result_dropped")] == ["too_long"] * 4 + ["internal"]


def test_an_accepted_decline_runs_even_when_its_result_cant_be_built(human, monkeypatch):
    """B2: the result is queued only after execute(), and its failure never stops the decline."""
    h = human
    req = h4._held_request(h, "g2 b2 decline")
    monkeypatch.setattr(ipc, "hc_result_body", lambda *a, **k: (_ for _ in ()).throw(ipc.HcRefused("shape")))
    h.hc.on_frame(HIID, h.d3.decision(req, "decline"))
    assert wait_for(lambda: h.b.p.host_hold.held == {})
    assert wait_for(lambda: [n for n in h.a.notices() if "message was declined" in n])
    assert h4._refused(h) == [] and h.hc.results == [] and not h.hc.answered
    h.hc.tick()
    assert [r["outcome"] for r in h.d3.inbox() if r["t"] == "withdrawn"] == ["denied"]


def test_the_decision_worker_survives_an_exception(human, monkeypatch):
    h = human
    req = h4._held_request(h, "g2 worker")
    real, calls = h.hc.on_frame, []

    def flaky(*a):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("one bad frame")
        return real(*a)
    monkeypatch.setattr(h.hc, "on_frame", flaky)
    h.hc.on_notice({"t": "sealed", "from_instance": HIID, "frame": h.d3.decision(req, hold_id="h_" + "F" * 22)})
    h.hc.on_notice({"t": "sealed", "from_instance": HIID, "frame": h.d3.decision(req, "decline")})
    assert wait_for(lambda: h.b.p.host_hold.held == {})                  # the second frame was still handled
    assert [e["error"] for e in h.b.events("decision_worker_error")] == ["RuntimeError"]
    assert h.hc._fworker.is_alive()


def test_the_reason_enum_is_exactly_what_a_decision_can_raise():
    """Every HcRefused step reachable from check_decision (and what it calls on the crypto object), less the device
    steps (those devices get no result) and `aaguid_unknown` (raised only with safe=True, never at decision time)."""
    import ast
    tree = ast.parse((pathlib.Path(ipc.__file__)).read_text())
    cls = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "HumanCellCrypto")
    fns = {f.name: f for f in cls.body if isinstance(f, ast.FunctionDef)}
    steps, todo, done = set(), ["check_decision"], set()
    while todo:
        f = todo.pop()
        if f in done or f not in fns:
            continue
        done.add(f)
        for x in ast.walk(fns[f]):
            if isinstance(x, ast.Call) and getattr(x.func, "id", None) == "HcRefused" and x.args:
                a = x.args[0]
                for v in ([a.body, a.orelse] if isinstance(a, ast.IfExp) else [a]):
                    if isinstance(v, ast.Constant):
                        steps.add(v.value)
            if isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) \
                    and isinstance(x.func.value, ast.Name) and x.func.value.id == "self":
                todo.append(x.func.attr)
    assert {"check_assertion", "check_presence_reg", "check_attestation", "check_creation", "level_of"} <= done
    reachable = steps - {"device_cannot_decide", "device_not_live", "aaguid_unknown"}
    assert ipc.HC_RESULT_REASONS == reachable | {"internal"}


def test_a_refused_or_unanswered_post_is_retried_with_backoff_until_delivered_once(human, monkeypatch):
    h = human
    req = h4._held_request(h, "g2 retry")
    fr = h.d3.decision(req, hold_id="h_" + "G" * 22)
    h.hc.on_frame(HIID, fr)
    assert wait_for(lambda: h4._refused(h) == ["hold_id"])
    gaps = []
    for why in ("human_offline", "peer_not_found", None, None):          # refused posts, then offline (no answer
        h.fm.posts_refused = why                                         # for d3 counts the same way)
        h.fm.online = {D1} if why is None else {D1, D3}
        _due(h)
        t = time.monotonic()
        h.hc.tick()
        assert len(h.hc.results) == 1 and _results(h.d3) == []
        gaps.append(round(h.hc.results[0]["next"] - t))
    assert gaps == [15, 30, 60, 60]                                      # 15 s -> 60 s
    h.fm.posts_refused, h.fm.online = None, {D1, D3}
    _due(h)
    h.hc.tick()
    _due(h)
    h.hc.tick()
    assert [r["of"] for r in _results(h.d3)] == [fr["msg_id"]] and h.hc.results == []


def test_a_retry_fetches_the_chain_before_it_seals(human, monkeypatch):
    h = human
    req = h4._held_request(h, "g2 fresh")
    h.fm.online = {D1}
    h.hc.on_frame(HIID, h.d3.decision(req, hold_id="h_" + "H" * 22))
    assert wait_for(lambda: h4._refused(h) == ["hold_id"])
    h.hc.tick()
    gets = []
    real = h.fm._call
    monkeypatch.setattr(h.fm, "_call", lambda m, p, **kw: gets.append(p) or real(m, p, **kw))
    h.fm.online = {D1, D3}
    _due(h)
    h.hc.tick()
    assert len(_results(h.d3)) == 1                                       # §34.9 step 1: never on an older chain,
    assert gets == [f"/meshes/{MESH}/human/{HIID}/chain"]                # even one fetched seconds ago


# --- the stated end of a hold doesn't depend on how long the machine has been up ------------------------------------------

def _stated_ttl(t, ttl):
    """`hold_exp` - `at` as on_held states it, for a hold taken at the monotonic time `t` for `ttl` seconds."""
    held = {"id": "x", "t": t, "until": t + ttl, "at": 1_800_000_000}
    hc = types.SimpleNamespace(c=object(), lock=threading.Lock(), requests={}, backlog=set(), wake=lambda: None,
                               item_of=lambda h: {},
                               p=types.SimpleNamespace(host_hold=types.SimpleNamespace(lock=threading.Lock(),
                                                                                       held={"x": held})))
    ipc.HumanCellClient.on_held(hc, "x")
    return hc.requests["x"]["hold_exp"] - held["at"]


def test_hold_exp_is_900_s_at_every_uptime():
    # just below a power of two, (t + 900.0) - t comes out as 899.9999... for about one t in four
    ts = [base - 0.1 - i * 0.013717421 for base in (1024, 2048, 4096, 8192, 2 ** 17, 2 ** 20, 2 ** 25) for i in range(400)]
    assert any(int((t + 900.0) - t) == 899 for t in ts)                    # the times do hit the rounding
    assert {_stated_ttl(t, ipc.HOST_HOLD_TTL_S) for t in ts} == {900}


def test_hold_exp_never_states_a_later_end_than_the_hold_has():
    # a hold cut short by its message's delivery time limit: whole seconds, rounded down
    assert [_stated_ttl(1500.25, ttl) for ttl in (123.7, 123.999, 0.4, 0.0)] == [123, 123, 0, 0]
