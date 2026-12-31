"""After a registry outage every peer re-linked
within seconds and drained its backlog at once; the receiver's SHARED limit (total_burst 20, 120/min) refused part of
the burst with `rate_limited`, and the senders took that refusal as final: 7 messages and 19 echoes lost.

(a) the queue drain: paced against a fair share of the receiver's shared limit too (drain_pacing), a short random wait
    before a drain that follows an outage (drain_soon), and a `rate_limited` refusal BEFORE handover (a `nack`) of a
    drained message is queued again with the retry backoff inside its delivery time limit (spec v0.12.10). A rate
    limit after handover (a `rcpt`), and a live send's refusal, stay final.

Every wait here runs on a fake clock: no real sleeps."""
from __future__ import annotations

import random
import threading
import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import FakeLink, _stub, ipc
from tests.test_ipc_proxy_delivery_queue import _Mesh

RCV = "rcv"
RCV_AID = "I" + "r" * 43


class Clock:
    def __init__(self):
        self.mono, self.wall = 5000.0, 1_800_000_000.0

    def step(self, s):
        self.mono += s
        self.wall += s


@pytest.fixture
def clk(monkeypatch):
    c = Clock()
    monkeypatch.setattr(ipc.time, "monotonic", lambda: c.mono)
    monkeypatch.setattr(ipc.time, "time", lambda: c.wall)
    return c


class _SyncThread:
    """queue_tick's drain thread, run at once on the caller's thread: one deterministic schedule."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None, **_kw):
        self.target, self.args, self.kwargs = target, args, kwargs or {}

    def start(self):
        self.target(*self.args, **self.kwargs)


class _Threading(types.ModuleType):
    def __init__(self):
        super().__init__("threading")

    def __getattr__(self, k):
        return _SyncThread if k == "Thread" else getattr(threading, k)


@pytest.fixture
def sync_threads(monkeypatch):
    monkeypatch.setattr(ipc, "threading", _Threading())


class Receiver:
    """The receiving proxy's gates as on_msg runs them: the per-link bucket, then the shared one; a refusal is a
    `nack rate_limited` before handover, anything else is handed over and confirmed."""

    def __init__(self, rate=None):
        r = dict(ipc.RATE_DEFAULT, **(rate or {}))
        self.rate = r
        self.total = ipc.Bucket(r["total_burst"], r["total_per_min"])
        self.links = {}
        self.got, self.refused, self.at = [], 0, []

    def take(self, peer):
        b = self.links.setdefault(peer, ipc.Bucket(self.rate["burst"], self.rate["per_min"]))
        return b.take() and self.total.take()


def _sender(tmp_path, i, recv, clk, peers=1, ttl_s=900):
    p, said = _stub(tmp_path / f"s{i}")
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(ttl_s=ttl_s)
    p.by_name[RCV] = RCV_AID
    for k in range(1, peers):                       # the other cells this sender has a route to
        p.by_name[f"peer{k}"] = "I" + "p" * 42 + str(k % 10)
    p.cell_aid = lambda name: RCV_AID if name == RCV else None
    link = FakeLink("ins_" + f"{i:032d}")

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p._keep_copy(mid, name, RCV_AID, body, exp_ms)
        if recv.take(link.peer):
            recv.got.append(mid)
            recv.at.append((clk.mono, i))
            p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": mid, "status": "inbox"})
        else:
            recv.refused += 1
            p.on_frame(link, {"v": 1, "op": "nack", "msg_id": mid, "reason": "rate_limited"})
        return None
    p._send_out = send_out
    return p, said, link


def _lost(p, said):
    bad = [r for r in p.deliveries if r["status"] in ("refused", "dropped", "expired", "lost")]
    told = [t for _n, t in said if "NOT delivered" in t or "not delivered" in t.lower()]
    return bad, told


def test_a_reconnect_burst_of_many_peers_to_one_receiver_drops_nothing(tmp_path, clk, sync_threads, monkeypatch):
    """N = 40 peers (far above the receiver's shared burst of 20), each with a backlog for one receiver, re-link
    together after an outage. Every message is delivered or still queued inside its time limit; none is refused
    and dropped."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(7).uniform)
    n, backlog = 40, 4
    recv = Receiver()
    cells = [_sender(tmp_path, i, recv, clk, peers=n) for i in range(n)]
    for i, (p, _said, _l) in enumerate(cells):
        for k in range(backlog):
            assert p.queue_offline(RCV, RCV_AID, f"m{i}-{k}", f"M{i:02d}{k}")
    clk.step(30)
    for p, _s, _l in cells:                         # the outage ends: every route comes up in the same instant
        p.drain_soon(RCV)
    t0 = clk.mono
    while clk.mono - t0 < 600 and len(recv.got) < n * backlog:
        clk.step(0.3)                               # the main loop's tick
        for p, _s, _l in cells:
            p.queue_tick()
    assert recv.refused > 0                         # the burst did meet the shared limit
    assert sorted(recv.got) == sorted(f"M{i:02d}{k}" for i in range(n) for k in range(backlog))
    assert len(set(recv.got)) == len(recv.got)      # never twice
    for p, said, _l in cells:
        assert _lost(p, said) == ([], []), p.deliveries[-5:]
        assert not p.queues.get(RCV) and p.queue_bytes == 0
    assert clk.mono - t0 < 900                      # well inside the delivery time limit


def test_a_burst_that_outlasts_the_time_limit_is_still_queued_until_it_expires_never_refused(tmp_path, clk,
                                                                                            sync_threads, monkeypatch):
    """Whatever isn't through yet stays queued inside its TTL: at any moment each message is delivered or queued."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(3).uniform)
    recv = Receiver(rate={"total_burst": 2, "total_per_min": 2})     # a receiver far slower than the backlog
    cells = [_sender(tmp_path, i, recv, clk, peers=1) for i in range(30)]
    for i, (p, _s, _l) in enumerate(cells):
        p.queue_offline(RCV, RCV_AID, "x", f"M{i:02d}")
        p.drain_soon(RCV)
    for _ in range(200):                            # 60 s
        clk.step(0.3)
        for p, _s, _l in cells:
            p.queue_tick()
        for i, (p, said, _l) in enumerate(cells):
            queued = [q["mid"] for q in p.queues.get(RCV) or ()]
            assert (f"M{i:02d}" in recv.got) != (f"M{i:02d}" in queued)
            assert _lost(p, said) == ([], [])
    assert recv.refused > 0 and 0 < len(recv.got) < 30


def test_a_pre_handover_rate_limited_requeues_a_drained_message_with_the_backoff(tmp_path, clk):
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh()
    p.by_name[RCV] = RCV_AID
    p.cell_aid = lambda name: RCV_AID
    for i in range(3):
        p.queue_offline(RCV, RCV_AID, f"m{i}", f"M{i}")
    n0 = len(said)
    link = FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p._keep_copy(mid, name, RCV_AID, body, exp_ms)
        p.on_frame(link, {"v": 1, "op": "nack", "msg_id": mid, "reason": "rate_limited"})
        return None
    p._send_out = send_out
    p.drain_queue(RCV)
    assert sent == ["M0"] and [q["mid"] for q in p.queues[RCV]] == ["M0", "M1", "M2"]
    assert len(said) == n0                          # no "not delivered": it waits again, first
    head = p.queues[RCV][0]
    assert head["tries"] == 1 and head["next_try"] == pytest.approx(clk.mono + 2.0)
    assert [e for e in p.deliveries if e["msg_id"] == "M0"][-1]["status"] == "queued"
    p.drain_queue(RCV)
    assert sent == ["M0"]                           # its retry isn't due yet
    clk.step(2.0)
    p.drain_queue(RCV)
    assert sent == ["M0", "M0"]
    assert p.queues[RCV][0]["tries"] == 2 and p.queues[RCV][0]["next_try"] == pytest.approx(clk.mono + 4.0)
    p.queues[RCV][0]["exp"] = clk.wall * 1000 - 1    # past its time limit: the ordinary expiry, said once
    p.queue_tick()
    assert [r for r in p.deliveries if r["msg_id"] == "M0" and r.get("reason") == "queue_ttl"]


def test_a_rate_limit_after_handover_and_a_live_sends_refusal_stay_final(tmp_path, clk):
    """The pre/post-handover line: a `nack` is a refusal before handover; a `rcpt` (status dropped, detail
    rate_limit) comes after Claude Code got it, so it is final. A live send (not from the queue) keeps today's
    behaviour too: its `rate_limited` is reported, never resent."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh()
    p.by_name[RCV] = RCV_AID
    p.cell_aid = lambda name: RCV_AID
    p.queue_offline(RCV, RCV_AID, "m0", "M0")
    link = FakeLink("ins_" + "b" * 32)

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p._keep_copy(mid, name, RCV_AID, body, exp_ms)
        p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": mid, "status": "dropped", "detail": "rate_limit"})
        return None
    p._send_out = send_out
    p.drain_queue(RCV)
    assert not p.queues.get(RCV)                    # after handover: not queued again
    assert [r for r in p.deliveries if r["msg_id"] == "M0" and r["status"] == "dropped"]
    # a live send: refused before handover, but not from the queue: reported as before
    p.track_sent("L1", RCV, link, True)
    with p.lock:
        p.outbox["L1"] = (RCV, link.peer)
    p._keep_copy("L1", RCV, RCV_AID, "live", None)
    p.on_frame(link, {"v": 1, "op": "nack", "msg_id": "L1", "reason": "rate_limited"})
    assert not p.queues.get(RCV)
    assert [r for r in p.deliveries if r["msg_id"] == "L1" and r.get("reason") == "rate_limited"]
    assert [t for _n, t in said if ipc.marker("L1") in t and "NOT delivered" in t]


def test_a_rate_limited_drained_message_whose_drain_stopped_waiting_is_queued_again(tmp_path, clk):
    """The drain's wait for the answer ran out first (DELIVERY_DRAIN_ACK_S): the copy says it came from the queue,
    so the late `rate_limited` still queues it again (requeue_sent), never drops it. Review S2: its backoff goes on
    from its own retries (not 2 s again), and nothing is said: "isn't ready" / "was offline" would be untrue."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh()
    p.by_name[RCV] = RCV_AID
    p.cell_aid = lambda name: RCV_AID
    link = FakeLink("ins_" + "b" * 32)
    p.first_t["D1"] = (int(clk.wall * 1000), 3)     # as drain_queue marks it: its place, 3 retries so far
    p.track_sent("D1", RCV, link, True)
    with p.lock:
        p.outbox["D1"] = (RCV, link.peer)
    p._keep_copy("D1", RCV, RCV_AID, "drained", int(clk.wall * 1000) + 900_000)
    n0 = len(said)
    p.on_frame(link, {"v": 1, "op": "nack", "msg_id": "D1", "reason": "rate_limited"})
    assert [q["mid"] for q in p.queues[RCV]] == ["D1"]
    head = p.queues[RCV][0]
    assert head["tries"] == 4 and head["next_try"] == pytest.approx(clk.mono + 16.0)
    assert len(said) == n0                          # nothing told: it is queued, not lost
    assert not [r for r in p.deliveries if r["msg_id"] == "D1" and r["status"] in ("refused", "dropped")]


def test_a_rate_limited_answer_after_not_confirmed_is_queued_again_without_a_wrong_correction(tmp_path, clk):
    """The late path (late_final): the link dropped after the send, the harness was told "not confirmed", then the
    receiver's `rate_limited` comes over the replacing link: queued again, and no "was offline or restarting"."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh()
    p.by_name[RCV] = RCV_AID
    p.cell_aid = lambda name: RCV_AID
    l1, l2 = FakeLink("ins_" + "b" * 32), FakeLink("ins_" + "b" * 32)
    p.first_t["D2"] = (int(clk.wall * 1000), 1)
    p.track_sent("D2", RCV, l1, True)
    with p.lock:
        p.outbox["D2"] = (RCV, l1.peer)
    p._keep_copy("D2", RCV, RCV_AID, "drained", int(clk.wall * 1000) + 900_000)
    l1.alive = False
    p.sweep_link(l1)
    n0 = len(said)
    p.on_frame(l2, {"v": 1, "op": "nack", "msg_id": "D2", "reason": "rate_limited"})
    assert [q["mid"] for q in p.queues[RCV]] == ["D2"] and p.queues[RCV][0]["tries"] == 2
    assert not [t for _n, t in said[n0:] if any(w in t for w in ("offline or restarting", "a4sx can't reach", "isn't ready"))]


def _drain_times(tmp_path, clk, peers, backlog):
    recv = Receiver(rate={"burst": 1000, "per_min": 60000, "total_burst": 1000, "total_per_min": 60000})
    p, _said, _l = _sender(tmp_path, 0, recv, clk, peers=peers)
    for k in range(backlog):
        p.queue_offline(RCV, RCV_AID, f"m{k}", f"M{k}")
    t0 = clk.mono
    p.drain_queue(RCV)
    for _ in range(400):
        clk.step(0.3)
        p.queue_tick()
    return [round(t - t0, 1) for t, _i in recv.at]


def test_the_drain_paces_below_the_per_link_limit_whatever_the_route_count(tmp_path, clk, sync_threads):
    """5 at once, then one per 1.1 s (under the per-link limit, capped by the shared one), with one route or forty:
    a sender can't know how many others share the receiver's limit, so it never slows down by a guess (review B1).
    A crowded receiver's refusals are queued again instead (the burst test above)."""
    def paced(times, burst, gap):                   # token k (after the burst) is due at (k - burst + 1) * gap;
        return all((k - burst + 1) * gap - 0.06 <= t <= (k - burst + 1) * gap + 0.31   # the 0.3 s tick picks it up
                   for k, t in enumerate(times) if k >= burst) and times[:burst] == [0.0] * burst
    one = _drain_times(tmp_path / "one", clk, peers=1, backlog=8)
    assert len(one) == 8 and paced(one, 5, 1.1), one
    many = _drain_times(tmp_path / "many", clk, peers=40, backlog=8)
    assert many == one, many
    burst, per_min = ipc.Proxy.drain_pacing(types.SimpleNamespace(rate=dict(ipc.RATE_DEFAULT, total_burst=3,
                                                                            total_per_min=30)))
    assert burst == 3 and per_min == pytest.approx(30 / 1.1)   # the shared limit caps it where it is lower


@pytest.mark.parametrize("mesh,n", [({"ttl_s": 900, "offline": "queue", "queue_max": 200}, 200),
                                    ({"ttl_s": 60, "offline": "drop"}, 20)])
def test_a_quiet_receivers_backlog_drains_whole_inside_its_time_limit_with_many_routes(tmp_path, clk, sync_threads,
                                                                                       monkeypatch, mesh, n):
    """Review B1: with 40 routes and an idle receiver (no refusal at all) a full backlog, 200 at a 900 s limit or the
    built-in 20 at 60 s, arrives whole after a 10 s absence: nothing expires that develop's pace delivers."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(2).uniform)
    recv = Receiver()
    p, said, _l = _sender(tmp_path, 0, recv, clk, peers=40)
    p.mesh = _Mesh(**mesh)
    for k in range(n):
        assert p.queue_offline(RCV, RCV_AID, f"m{k}", f"M{k:03d}")
    assert len(p.queues[RCV]) == n
    clk.step(10)                                    # the cell was away 10 s
    p.drain_soon(RCV)
    for _ in range(4000):
        clk.step(0.3)
        p.queue_tick()
        if len(recv.got) == n:
            break
    assert recv.refused == 0 and len(recv.got) == n, (len(recv.got), recv.refused)
    assert _lost(p, said) == ([], [])


def test_a_queue_that_expires_whole_leaves_no_pace_behind(tmp_path, clk, sync_threads):
    recv = Receiver(rate={"burst": 2, "per_min": 1, "total_burst": 2, "total_per_min": 1})
    p, _said, _l = _sender(tmp_path, 0, recv, clk)
    for k in range(3):
        p.queue_offline(RCV, RCV_AID, f"m{k}", f"M{k}")
    p.drain_queue(RCV)
    assert RCV in p.drain_pace and p.queues[RCV]                # paced: the rest waits
    for q in p.queues[RCV]:
        q["exp"] = clk.wall * 1000 - 1
    p.queue_tick()
    assert RCV not in p.queues and RCV not in p.drain_pace


def test_a_drain_after_an_outage_waits_a_random_moment_first(tmp_path, clk, sync_threads, monkeypatch):
    waits = iter([2.4, 0.7])
    monkeypatch.setattr(ipc.random, "uniform", lambda lo, hi: next(waits))
    recv = Receiver()
    p, _said, _l = _sender(tmp_path, 0, recv, clk)
    p.queue_offline(RCV, RCV_AID, "m0", "M0")
    p.drain_soon(RCV)                               # the route came up: nothing goes at once
    assert recv.got == [] and p.queues[RCV][0]["next_try"] == pytest.approx(clk.mono + 2.4)
    p.drain_soon(RCV)                               # a repeated announcement doesn't push it out again
    assert p.queues[RCV][0]["next_try"] == pytest.approx(clk.mono + 2.4)
    for _ in range(7):
        clk.step(0.3)
        p.queue_tick()
    assert recv.got == []                           # 2.1 s: not yet
    clk.step(0.3)
    p.queue_tick()
    assert recv.got == ["M0"]                       # queue_tick started it once due
    spread = set()
    for seed in range(20):                          # cells come back spread over the window, not in lockstep
        monkeypatch.setattr(ipc.random, "uniform", random.Random(seed).uniform)
        q, _s, _l = _sender(tmp_path / f"j{seed}", seed + 1, recv, clk)
        q.queue_offline(RCV, RCV_AID, "x", f"J{seed}")
        q.drain_soon(RCV)
        w = q.queues[RCV][0]["next_try"] - clk.mono
        assert 0.0 <= w <= ipc.DELIVERY_DRAIN_JITTER_S
        spread.add(round(w, 2))
    assert len(spread) > 10


def test_a_route_that_comes_back_hands_its_backlog_to_drain_soon(tmp_path, clk, monkeypatch):
    """on_announce's route event (#2130 Phase 3: it is back) goes through drain_soon, never straight to a drain."""
    import inspect
    src = inspect.getsource(ipc.Proxy.on_announce) + inspect.getsource(ipc.Proxy._take_announce)
    assert "self.drain_soon(name)" in src and "target=self.drain_queue" not in src
