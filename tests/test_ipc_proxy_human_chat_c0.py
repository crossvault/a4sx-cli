"""Chat slice C0 (full-chat client design, 2026-12-04): refactor and scaffolding for the person's chat in the
ipc-proxy's human-cell client, with no behaviour and no wire change.

- HumanCellClient is split into HcSession (chain, pin, keys, replay store, sealing, posting, frame intake) and the
  approvals on top of it.
- A queue for opened chat frames of its own: a full chat queue never touches the decisions' queue.
- HcReplayStore: C0's unsee() and chat quota are gone in C1 (v0.12.6: no unseeing, per-sender quotas; see
  test_ipc_proxy_human_chat_c1.py).
- post(keep=True): one kept-open op=post connection, shared, reconnected, with a fallback to one connection per post.
- fresh_or_fetch(): the chain fetched within N s, else now (chat only; a decision still fetches now).
- `human_chat`: C1 turns it on behind the opt-in; without `run --human-chat` a `msg` / `ack` is still refused
  `not_a_decision`.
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
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))


def _load_ipc():
    return load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_chat_c0", cache=False)


ipc = _load_ipc()
HIID = "ins_" + "ab" * 16


class Events:
    def __init__(self):
        self.got = []

    def event(self, kind, **kw):
        self.got.append((kind, kw))

    def of(self, kind):
        return [kw for k, kw in self.got if k == kind]


def _session(mesh=None, cls=None):
    p = Events()
    p.mesh = mesh
    return (cls or ipc.HcSession)(p, {}), p


# --- the split ---------------------------------------------------------------------------------------------------------

def test_the_client_is_the_session_plus_the_approvals():
    assert issubclass(ipc.HumanCellClient, ipc.HcSession)
    session = {"fetch", "fresh", "fresh_or_fetch", "paused", "pins", "pin_check", "pin_confirm", "forget_pin",
               "fingerprint", "request", "cell_keys", "keys_doc", "publish_keys", "seal_all", "post", "on_notice",
               "queue_chat", "gate", "replay", "set_want", "tick_keys"}
    approvals = {"item_of", "on_held", "on_gone", "queue_withdrawn", "send_round", "deciders", "on_frame",
                 "queue_result", "decide", "execute", "retry_approved", "pending"}
    assert all(n in vars(ipc.HcSession) for n in session)
    assert not any(hasattr(ipc.HcSession, n) for n in approvals)
    assert all(n in vars(ipc.HumanCellClient) for n in approvals)
    hs, _p = _session()
    assert not hasattr(hs, "requests") and not hasattr(hs, "refan_at")
    hc, _p = _session(cls=ipc.HumanCellClient)
    assert (hc.requests, hc.backlog, hc.outbox, hc.ended, hc.results, hc.refan_at) == ({}, set(), [], {}, [], 0.0)
    assert hc.frames.maxsize == ipc.HC_FRAME_QUEUE == 32 and hc.chat_frames.maxsize == ipc.HC_CHAT_QUEUE
    assert hc.frames is not hc.chat_frames


def test_a_device_online_notice_still_looks_for_new_deciders():
    mesh = types.SimpleNamespace(mesh_id="msh_x", own_mbr=lambda: "mbr_1",
                                 humans={HIID: {"instance_id": HIID, "member_id": "mbr_1"}})
    hc, _p = _session(mesh, cls=ipc.HumanCellClient)
    hc.refan_at = 1e12
    hc.on_notice({"t": "human_online", "instance": HIID})
    assert hc.refan_at == 0.0 and hc.ev.is_set()
    hs, _p = _session(mesh)
    hs.on_notice({"t": "human_online", "instance": HIID})                # the session alone: only a wake
    assert hs.ev.is_set()


# --- human_chat scaffolding ------------------------------------------------------------------------------------------

def test_chat_is_behind_the_experimental_opt_in_and_advertised(monkeypatch):
    """C1 (v0.12.6 §34.19.1): chat is built; it runs only with `run --human-chat` AND A4SX_EXPERIMENTAL=humanchat,
    and `mesh-capabilities` lists `human_chat` where the suite primitives are here."""
    assert ipc.HC_CAP_HUMAN_CHAT == "human_chat" and ipc.HC_CHAT_READY is True
    for v in (None, "", "humancell", "humanchatx"):
        env = {} if v is None else {"A4SX_EXPERIMENTAL": v}
        assert ipc.hc_chat_enabled(env) is False
    assert ipc.hc_chat_enabled({"A4SX_EXPERIMENTAL": "humancell, HumanChat ,x"}) is True
    assert ipc.mesh_capabilities()[ipc.HC_CAP_HUMAN_CHAT] is True
    monkeypatch.setattr(ipc, "HC_CHAT_READY", False)
    assert ipc.hc_chat_enabled({"A4SX_EXPERIMENTAL": "humanchat"}) is False
    assert ipc.mesh_capabilities()[ipc.HC_CAP_HUMAN_CHAT] is False


# --- the replay store: one store, per-sender quotas, no eviction and no unseeing (v0.12.6 §34.19.5) -----------------

def test_there_is_no_unseeing_and_no_chat_quota_apart():
    """The spec: no key is ever removed before its exp + skew, for any reason (C0's unsee() and CHAT_MAX are gone)."""
    assert not hasattr(ipc.HcReplayStore, "unsee") and not hasattr(ipc.HcReplayStore, "CHAT_MAX")


def test_the_store_file_is_one_list_and_c0_files_load(tmp_path):
    p = tmp_path / "replay.json"
    until = int(time.time()) + 300
    s = ipc.HcReplayStore(str(p))
    s.check_and_add(("ins_a", "dev_b", "m1"), until)
    assert (tmp_path / "replay.json.log").read_text() == json.dumps(["ins_a", "dev_b", "m1", until]) + "\n"   # N6
    s._compact()
    assert json.loads(p.read_text()) == {"v": 1, "seen": [["ins_a", "dev_b", "m1", until]]}   # as before C0
    (tmp_path / "replay.json.log").unlink()
    p.write_text(json.dumps({"v": 1, "seen": [["x", "y", "z", until]], "chat": [["x", "y", "c", until]]}))
    s2 = ipc.HcReplayStore(str(p))                                          # C0's chat rows are keys like any other
    assert ("x", "y", "z") in s2 and ("x", "y", "c") in s2
    p.write_text(json.dumps({"v": 1, "seen": [], "chat": [["x", "y"]]}))   # a bad row: fail closed
    assert ("q", "q", "q") in ipc.HcReplayStore(str(p))


# --- fresh_or_fetch ----------------------------------------------------------------------------------------------------

def _fetching(monkeypatch, cls=None):
    mesh = types.SimpleNamespace(mesh_id="msh_x", own_mbr=lambda: "mbr_1",
                                 humans={HIID: {"instance_id": HIID, "member_id": "mbr_1"}})
    hs, _p = _session(mesh, cls)
    calls = []

    def fetch():
        calls.append(1)
        with hs.lock:
            hs.chain, hs.fetched_at, hs.chain_of = {"human_iid": HIID, "n": len(calls)}, time.monotonic(), HIID
        return hs.chain
    monkeypatch.setattr(hs, "fetch", fetch)
    return hs, calls


def test_fresh_or_fetch_takes_a_chain_fetched_within_n_seconds(monkeypatch):
    hs, calls = _fetching(monkeypatch)
    assert hs.fresh_or_fetch()["n"] == 1 and calls == [1]                # nothing yet: fetched
    assert hs.fresh_or_fetch()["n"] == 1 and calls == [1]                # within 60 s: kept
    assert hs.fresh_or_fetch(max_age_s=5)["n"] == 1 and calls == [1]
    hs.fetched_at = time.monotonic() - 10
    assert hs.fresh_or_fetch(max_age_s=5)["n"] == 2                      # older than N: fetched again
    hs.fetched_at = time.monotonic() - ipc.HC_CHAIN_FRESH_S - 1
    assert hs.fresh_or_fetch()["n"] == 3
    hs.chain_of = "ins_" + "cd" * 16                                     # another human cell's chain: never
    assert hs.fresh_or_fetch()["n"] == 4 and len(calls) == 4


def test_fresh_or_fetch_raises_what_fetch_raises(monkeypatch):
    hs, _calls = _fetching(monkeypatch)

    def down():
        e = ipc.MeshError("unreachable")
        e.status, e.details = 0, {}
        raise e
    monkeypatch.setattr(hs, "fetch", down)
    with pytest.raises(ipc.MeshError):
        hs.fresh_or_fetch()


def test_a_decision_still_fetches_the_chain_now(monkeypatch):
    hc, calls = _fetching(monkeypatch, cls=ipc.HumanCellClient)
    hc.fresh_or_fetch()
    assert calls == [1] and hc.fresh() is not None

    def down():
        calls.append(1)
        e = ipc.MeshError("unreachable")
        e.status, e.details = 0, {}
        raise e
    monkeypatch.setattr(hc, "fetch", down)
    with pytest.raises(ipc.HcRefused) as ei:                             # gate(): fetched NOW, fresh or not
        hc.gate(HIID)
    assert ei.value.step == "stale_chain" and calls == [1, 1]


# --- the kept post connection ------------------------------------------------------------------------------------------

class Conn:
    def __init__(self, hub, on_text, on_close):
        self.hub, self.on_text, self.on_close = hub, on_text, on_close
        self.alive, self.closed_with, self.sent = True, None, []
        self.fail_after = None   # this many frames are taken, then the connection is gone (no close seen yet)

    def send_json(self, fr):
        if not self.alive:
            return False
        if self.fail_after is not None and len(self.sent) >= self.fail_after:
            self.alive = False
            return False
        self.sent.append(fr)
        ans = {"t": "delivered" if fr["rcpt_dev"] in self.hub.online else "offline", "msg_id": fr["msg_id"],
               "rcpt_dev": fr["rcpt_dev"]}
        if self.hub.later is not None:
            self.hub.later.append((self, ans))
        else:
            self.on_text(self, ans)
        return True

    def close(self, code=1000, reason=""):
        self.alive, self.closed_with = False, (code, reason)

    def relay_closes(self, code=4001):
        self.alive = False
        self.on_close(self)


class Hub:
    def __init__(self):
        self.conns, self.online, self.later, self.refuse, self.queries = [], {"d1", "d2"}, None, None, []

    def _relay_ws(self, query, local=None, on_text=None, on_close=None):
        self.queries.append(query)
        if self.refuse:
            e = ipc.MeshError(self.refuse)
            e.status, e.details = 409, {}
            raise e
        c = Conn(self, on_text, on_close)
        self.conns.append(c)
        return c

    def answer_all(self, order=reversed):
        later, self.later = self.later, []
        for c, ans in order(later):
            c.on_text(c, ans)


def _fr(mid, dev):
    return {"msg_id": mid, "rcpt_dev": dev, "to_iid": HIID}


def test_kept_posts_share_one_connection(monkeypatch):
    hub = Hub()
    hs, p = _session(hub)
    assert hs.post(HIID, [_fr("m1", "d1"), _fr("m1", "d3")], keep=True) == {("m1", "d1"): "delivered",
                                                                             ("m1", "d3"): "offline"}
    assert hs.post(HIID, [_fr("m2", "d2")], keep=True) == {("m2", "d2"): "delivered"}
    assert hub.queries == [f"op=post&to={HIID}"] and len(hub.conns) == 1 and hub.conns[0].alive
    assert [e["frames"] for e in p.of("human_posted")] == [2, 1]
    hs.stop()                                                            # stop closes it
    assert hub.conns[0].closed_with == (1000, "leaving")


def test_without_keep_one_connection_per_post_as_before():
    hub = Hub()
    hs, p = _session(hub)
    assert hs.post(HIID, [_fr("m1", "d1")]) == {("m1", "d1"): "delivered"}
    assert hs.post(HIID, [_fr("m2", "d1")]) == {("m2", "d1"): "delivered"}
    assert len(hub.conns) == 2 and all(c.closed_with == (1000, "leaving") for c in hub.conns)
    assert hs._pkept is None


def test_a_relay_close_reconnects_on_the_next_post():
    hub = Hub()
    hs, _p = _session(hub)
    hs.post(HIID, [_fr("m1", "d1")], keep=True)
    hub.conns[0].relay_closes(4001)                                     # relay_idle
    assert hs.post(HIID, [_fr("m2", "d1")], keep=True) == {("m2", "d1"): "delivered"}
    assert len(hub.conns) == 2 and hub.conns[1].alive


def test_a_dead_kept_connection_falls_back_to_one_of_its_own():
    hub = Hub()
    hs, p = _session(hub)
    hs.post(HIID, [_fr("m1", "d1")], keep=True)
    hub.conns[0].alive = False                                           # gone, and no close seen yet
    assert hs.post(HIID, [_fr("m2", "d1"), _fr("m2", "d2")], keep=True) == {("m2", "d1"): "delivered",
                                                                             ("m2", "d2"): "delivered"}
    assert len(hub.conns) == 2 and hub.conns[1].closed_with == (1000, "leaving")   # the old one-shot path
    assert hs._pkept is None and hub.conns[0].closed_with is not None
    hs.post(HIID, [_fr("m3", "d1")], keep=True)                         # and the next one is kept again
    assert len(hub.conns) == 3 and hs._pkept.conn is hub.conns[2]


def test_a_refused_kept_connection_is_nothing_delivered():
    hub = Hub()
    hub.refuse = "human_offline"
    hs, p = _session(hub)
    assert hs.post(HIID, [_fr("m1", "d1")], keep=True) == {}
    assert [e["code"] for e in p.of("human_post_refused")] == ["human_offline"] and hs._pkept is None
    hub.refuse = None
    assert hs.post(HIID, [_fr("m1", "d1")], keep=True) == {("m1", "d1"): "delivered"}


def test_a_close_while_waiting_returns_what_came(monkeypatch):
    monkeypatch.setattr(ipc, "HC_POST_WAIT_S", 5.0)
    hub = Hub()
    hub.later = []
    hs, _p = _session(hub)
    out = []
    t = threading.Thread(daemon=True, target=lambda: out.append(hs.post(HIID, [_fr("m1", "d1")], keep=True)))
    t.start()
    assert _until(lambda: hub.later)
    t0 = time.monotonic()
    hub.conns[0].relay_closes(4003)
    t.join(5)
    assert out == [{("m1", "d1"): "unknown"}] and time.monotonic() - t0 < 2   # queued, then closed: not known


def _until(f, t=5.0):
    end = time.monotonic() + t
    while time.monotonic() < end:
        v = f()
        if v:
            return v
        time.sleep(0.01)
    return f()


def test_concurrent_posts_get_their_own_answers_over_one_connection():
    hub = Hub()
    hub.later = []
    hs, _p = _session(hub)
    n, out = 6, {}

    def go(i):
        frs = [_fr(f"m{i}", "d1"), _fr(f"m{i}", "d3"), _fr("same", "d2")]   # one key in every post
        out[i] = hs.post(HIID, frs, keep=True)
    ts = [threading.Thread(daemon=True, target=go, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    assert _until(lambda: len(hub.later) == 3 * n)
    hub.answer_all()                                                     # out of order
    for t in ts:
        t.join(5)
    assert len(hub.conns) == 1
    for i in range(n):
        assert out[i] == {(f"m{i}", "d1"): "delivered", (f"m{i}", "d3"): "offline", ("same", "d2"): "delivered"}
    assert hs._pkept.wait == {}                                          # nobody left waiting


def test_an_idle_kept_connection_is_closed_and_another_cell_gets_its_own(monkeypatch):
    hub = Hub()
    hs, _p = _session(hub)
    hs.post(HIID, [_fr("m1", "d1")], keep=True)
    kp = hs._pkept
    hs.post_idle()
    assert hs._pkept is kp and kp.conn.alive                             # used just now: kept
    kp.used -= ipc.HC_POST_KEEP_S + 1
    kp.wait[("x", "y")] = [{"want": {("x", "y")}, "got": {}, "done": threading.Event()}]
    hs.post_idle()
    assert hs._pkept is kp                                               # a post still waits on it: kept
    kp.wait.clear()
    hs.post_idle()
    assert hs._pkept is None and kp.conn.closed_with == (1000, "leaving")
    other = "ins_" + "cd" * 16
    hs.post(HIID, [_fr("m2", "d1")], keep=True)
    first = hs._pkept
    hs.post(other, [_fr("m3", "d1")], keep=True)
    assert hub.queries[-1] == f"op=post&to={other}" and first.conn.closed_with is not None
    assert hs._pkept.human_iid == other


def test_a_kept_connection_unused_too_long_is_replaced_on_the_next_post():
    hub = Hub()
    hs, _p = _session(hub)
    hs.post(HIID, [_fr("m1", "d1")], keep=True)
    hs._pkept.used -= ipc.HC_POST_KEEP_S + 1
    hs.post(HIID, [_fr("m2", "d1")], keep=True)
    assert len(hub.conns) == 2 and hub.conns[0].closed_with is not None and hub.conns[1].alive


# --- the chat queue apart from the decisions' queue (end to end with H4's fixtures) -------------------------------------

try:   # H4's fake human-cell server, devices and fixtures (they skip themselves without HPKE)
    import test_ipc_proxy_human_approval_h4 as h4  # noqa: E402
    clean_store, short_tmp, reg, pair, human = h4.clean_store, h4.short_tmp, h4.reg, h4.pair, h4.human   # fixtures
except pytest.skip.Exception:
    h4 = None
e2e = pytest.mark.skipif(h4 is None or not sys.platform.startswith("linux"),
                         reason="the person hold is Linux only, with pyca cryptography's HPKE")


def _raw(h, body):
    """A device's sealed body, padded to its step as a real device sends it (v0.12.6 §34.6.5). An unpadded body is now
    dropped at the frame layer ("the wire wins", PQ-N75), so it could never reach the handlers these tests are about."""
    from tests.vectors import human_cell_v1_ref as hcref
    K, S = h4.K, h4.S
    sk = h4.pq.CompSK(bytes.fromhex(K["d3"]["mldsa_seed"]), bytes.fromhex(K["d3"]["ed_seed"]))
    return h4.pq.seal2(S, "chacha20poly1305", h4.ipc.hc_pad_step(body, S), sk,
                       hcref.unb64u(h.d3.cell_entry()["seal_pk"]),
                       mesh_id=h4.MESH, from_iid=h4.HIID, from_dev=K["d3"]["dev"], to_iid=h.fm.iid,
                       msg_id=hcref.b64u(os.urandom(16)), exp=int(time.time()) + 300, rcpt_dev="cell")


@e2e
def test_msg_and_ack_from_a_device_are_still_not_a_decision(human):
    h = human
    h4._held_request(h, "c0 msg refused")
    for body in ({"v": 1, "t": "msg", "text": "hello"}, {"v": 1, "t": "ack", "of": "A" * 22}):
        with pytest.raises(h4.ipc.HcRefused) as ei:
            h.hc.decide(h4.HIID, _raw(h, body))
        assert ei.value.step == "not_a_decision"
    assert h.hc.chat_frames.qsize() == 0 and h.hc._cworker is None


# --- review nits (#2736): the worker survives post_idle, partial sends, frames queued behind a close ----------------

def test_an_error_in_post_idle_never_ends_the_worker(monkeypatch):
    hs, p = _session(Hub())
    ticks, calls = [], []

    def bad_idle():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("post_idle")
    monkeypatch.setattr(hs, "post_idle", bad_idle)
    monkeypatch.setattr(hs, "tick", lambda: ticks.append(1))
    t = threading.Thread(target=hs._loop, daemon=True)
    t.start()
    hs.wake()
    assert _until(lambda: p.of("human_tick_error"))
    assert [e["error"] for e in p.of("human_tick_error")] == ["RuntimeError"] and ticks == []
    hs.wake()
    assert _until(lambda: ticks) and t.is_alive()                         # the next round runs
    hs.stop()
    t.join(5)
    assert not t.is_alive()


def test_a_partial_send_failure_resends_only_what_wasnt_queued():
    hub = Hub()
    hs, p = _session(hub)
    hs.post(HIID, [_fr("m0", "d1")], keep=True)
    kept = hub.conns[0]
    kept.fail_after = len(kept.sent) + 1                                 # one more frame, then gone
    frs = [_fr("m1", "d1"), _fr("m1", "d3"), _fr("m1", "d2")]
    assert hs.post(HIID, frs, keep=True) == {("m1", "d1"): "delivered", ("m1", "d3"): "offline",
                                             ("m1", "d2"): "delivered"}  # merged
    assert [f["rcpt_dev"] for f in kept.sent] == ["d1", "d1"]           # m0, then m1 to d1 only
    assert len(hub.conns) == 2 and [f["rcpt_dev"] for f in hub.conns[1].sent] == ["d3", "d2"]   # never d1 again
    assert hub.conns[1].closed_with == (1000, "leaving") and hs._pkept is None
    assert kept.closed_with is not None


def test_a_frame_queued_then_unanswered_before_the_failure_is_unknown(monkeypatch):
    monkeypatch.setattr(ipc, "HC_POST_WAIT_S", 0.2)
    hub = Hub()
    hub.later = []                                                       # queued, never answered
    hs, _p = _session(hub)
    hs._post_kept(HIID).conn.fail_after = 1
    got = hs.post(HIID, [_fr("m1", "d1"), _fr("m1", "d2")], keep=True)
    assert got == {("m1", "d1"): "unknown"}                             # d2 went over its own connection...
    hub.answer_all()                                                     # ...whose answer comes too late here
    assert [f["rcpt_dev"] for f in hub.conns[1].sent] == ["d2"]


def test_frames_queued_behind_a_close_are_unknown_never_offline(monkeypatch):
    monkeypatch.setattr(ipc, "HC_POST_WAIT_S", 5.0)
    hub = Hub()
    hub.later = []
    hs, _p = _session(hub)
    out = []
    frs = [_fr("m1", "d1"), _fr("m1", "d3")]
    t = threading.Thread(daemon=True, target=lambda: out.append(hs.post(HIID, frs, keep=True)))
    t.start()
    assert _until(lambda: len(hub.later) == 2)
    c, ans = hub.later.pop(0)
    c.on_text(c, ans)                                                    # d1 answered, then the relay closes
    hub.conns[0].relay_closes(4003)
    t.join(5)
    assert out == [{("m1", "d1"): "delivered", ("m1", "d3"): "unknown"}]
    assert hs._pkept is not None and hs._pkept.closed
    hub.later = None
    assert hs.post(HIID, [_fr("m2", "d1")], keep=True) == {("m2", "d1"): "delivered"}   # a new connection
    assert len(hub.conns) == 2


def test_without_keep_a_missing_answer_stays_missing_as_before(monkeypatch):
    monkeypatch.setattr(ipc, "HC_POST_WAIT_S", 0.2)
    hub = Hub()
    hub.later = []
    hs, _p = _session(hub)
    assert hs.post(HIID, [_fr("m1", "d1")]) == {}                        # the approvals' path: unchanged
