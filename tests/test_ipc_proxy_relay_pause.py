"""ipc-proxy: a relay's `429 rate_limited` pauses every relayed dial of this proxy.

The relay's allowance for dials is one per cell, not one per peer, and a refused try uses it up as well (§14). So one
refusal pauses them all, and a new message doesn't end the pause. The Go proxy does the same (relayRateLimitUntil,
internal/mesh/mode.go).

No sockets and no waiting: the proxy's clock, its timers and its dial threads are the test's own.
"""
from __future__ import annotations

import pathlib
import random
import sys
import threading
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import clean_store, ipc, nodes, reg  # noqa: E402,F401

PEERS = 11


class Clock:
    """time and threading for ipc_proxy: monotonic() stands still between steps, a Timer runs when its time has come, a
    Thread runs at once, in place."""

    def __init__(self):
        self.now, self.timers = 1000.0, []
        clock = self

        class Timer:
            def __init__(self, wait, fn, args=()):
                self.at, self.fn, self.args, self.daemon = clock.now + wait, fn, args, True

            def start(self):
                clock.timers.append(self)

        class Thread:
            def __init__(self, target=None, args=(), daemon=None):
                self.start = lambda: target(*args)
        self.time = types.SimpleNamespace(**{**vars(time), "monotonic": lambda: self.now, "sleep": self.step})
        self.threading = types.SimpleNamespace(**{**vars(threading), "Timer": Timer, "Thread": Thread})

    def step(self, s):
        self.now += s
        due = [t for t in self.timers if t.at <= self.now]
        self.timers = [t for t in self.timers if t.at > self.now]
        for t in due:
            t.fn(*t.args)


class Relay:
    """As the server's limit: `allow` dials per 60 s, a refused one counts too; the wait is until one is free again."""

    def __init__(self, clock, allow=3):
        self.clock, self.allow, self.calls, self.hits, self.refuse = clock, allow, [], [], None

    def dial(self, query, **kw):
        assert query.startswith("op=dial&to=")
        now = self.clock.now
        self.calls.append((now, query[len("op=dial&to="):]))
        self.hits = [t for t in self.hits if now - t < 60.0]
        ok = len(self.hits) < self.allow
        wait = 0 if ok else 60.0 - (now - self.hits[-self.allow])
        self.hits.append(now)
        if self.refuse is None and ok:
            return types.SimpleNamespace(close=lambda *a: None)
        code, status, details, ra = self.refuse or ("rate_limited", 429, {"retry_after_s": int(wait) + 1}, None)
        e = ipc.MeshError(code)
        e.status, e.details, e.retry_after = status, details, ra
        raise e


@pytest.fixture
def cell(nodes, monkeypatch):
    clock = Clock()
    m = nodes("alice", listen=False, start=False, timing={"backoff_start_s": 1.0, "backoff_max_s": 60.0})
    monkeypatch.setattr(ipc, "time", clock.time)
    monkeypatch.setattr(ipc, "threading", clock.threading)
    monkeypatch.setattr(ipc, "random", random.Random(7))
    m.iid = "ins_" + "0" * 32                       # the lower id: this end dials
    m.own_ok, m.relay_claim, m.write_peer_view = (lambda: None), (lambda: {"v": 1, "port": None}), (lambda: None)
    m.prune_peers = m.punch_wanted = m.other_way_now = lambda *a: False
    m.host.queues = {}
    relay = Relay(clock)
    m._relay_ws = relay.dial

    def up(rec, *a, **kw):
        link = types.SimpleNamespace(alive=True, path="relay", kind="relay")
        m.direct[rec["instance_id"]] = link
        m.host.queues.pop(rec["aid"], None)
        return link
    m.dial_tls = up
    for i in range(PEERS):
        iid = f"ins_{i + 1:032d}"
        m.peers[iid] = {"instance_id": iid, "mesh_id": m.mesh_id, "aid": f"aid{i}", "name": f"p{i}",
                        "candidates": [{"kind": "relay"}]}

    def message(i):
        m.host.queues.setdefault(f"aid{i}", []).append({"aid": f"aid{i}"})
        m.relay_demand(f"aid{i}")

    def run(seconds, every=6.0):
        """The proxy's tick, and a new message for each peer without a link every `every` s."""
        end, nxt = clock.now + seconds, clock.now
        while clock.now < end and len(m.direct) < PEERS:
            if every and clock.now >= nxt:
                nxt = clock.now + every
                for i, rec in enumerate(list(m.peers.values())):
                    if rec["instance_id"] not in m.direct:
                        message(i)
            m.dial_wanted()
            clock.step(0.25)
    yield types.SimpleNamespace(m=m, clock=clock, relay=relay, message=message, run=run,
                                rec=lambda i: m.peers[f"ins_{i + 1:032d}"])
    m.direct.clear()


def test_every_link_comes_up_though_the_relay_allows_few(cell):
    cell.run(900)
    assert len(cell.m.direct) == PEERS, (len(cell.m.direct), len(cell.relay.calls))
    assert len(cell.relay.calls) <= 2 * PEERS


def test_refused_dials_stay_few(cell):
    """A relay that refuses for an hour, with messages coming all the time: a call or two a minute, not thousands."""
    cell.relay.refuse = ("rate_limited", 429, {}, None)
    cell.run(3600)
    assert not cell.m.direct and 10 <= len(cell.relay.calls) <= 75
    waits = [b[0] - a[0] for a, b in zip(cell.relay.calls, cell.relay.calls[1:])]
    assert 15 <= waits[0] < 17 and 30 <= waits[1] < 32 and all(60 <= w < 62 for w in waits[2:])


def test_a_message_does_not_end_the_pause(cell):
    cell.relay.refuse = ("rate_limited", 429, {"retry_after_s": 40}, None)
    cell.message(0)
    assert len(cell.relay.calls) == 1
    held = cell.m.backoff[cell.rec(0)["instance_id"]] = (5, cell.clock.now + 60)
    for _ in range(6):                               # one for the same peer and one for another, every 6 s
        cell.clock.step(6.0)
        cell.message(0)
        cell.message(1)
        assert cell.m.backoff[cell.rec(0)["instance_id"]] == held
        cell.m.fresh_peers([cell.rec(0)["instance_id"]])
        assert cell.m.backoff[cell.rec(0)["instance_id"]] == held
        cell.m.dial_wanted()
        assert cell.m._relay_dial(cell.rec(2), cell.rec(2)["instance_id"], False) is None
    assert len(cell.relay.calls) == 1
    cell.relay.refuse = None
    cell.clock.step(30.0)                            # at its end the waiting peers are dialled by themselves
    assert len(cell.m.direct) == 2 and len(cell.relay.calls) == 3


@pytest.mark.parametrize("details,header,low,high", [
    ({}, None, 15, 15), ({"retry_after_s": 0}, None, 15, 15), ({"retry_after_s": -5}, None, 15, 15),
    ({"retry_after_s": "soon"}, None, 15, 15), ({"retry_after_s": True}, None, 15, 15),
    ({"retry_after_s": [9]}, None, 15, 15), ({"retry_after_s": float("nan")}, None, 15, 15), (None, None, 15, 15),
    ({"retry_after_s": 40}, None, 40, 60), ({"retry_after_s": "soon"}, 40.0, 40, 60),
    ({"retry_after_s": 10 ** 400}, None, 300, 300), ({"retry_after_s": float("inf")}, None, 300, 300)])
def test_the_relays_wait_is_kept_within_bounds(cell, details, header, low, high):
    cell.relay.refuse = ("rate_limited", 429, details, header)
    cell.message(0)
    assert low <= cell.m.relay_pause_until - cell.clock.now <= high


def test_refusals_of_dials_already_under_way_are_one_pause(cell):
    e = ipc.MeshError("rate_limited")
    e.details = {}
    for _ in range(PEERS):
        cell.m._relay_pause(e)
    assert cell.m.relay_pause_until - cell.clock.now == 15 and cell.m.relay_pauses == 1
    e.details = {"retry_after_s": 100}               # one of them names a longer wait: that one counts
    cell.m._relay_pause(e)
    until = cell.m.relay_pause_until
    assert 100 <= until - cell.clock.now <= 150 and cell.m.relay_pauses == 1
    e.details = {}
    cell.m._relay_pause(e)
    assert cell.m.relay_pause_until == until
    cell.message(0)
    held = cell.m.backoff[cell.rec(0)["instance_id"]] = (5, cell.clock.now + 60)
    cell.clock.step(16.0)                            # the first timer comes: the longer pause stands
    assert not cell.relay.calls and cell.m.backoff[cell.rec(0)["instance_id"]] == held


def test_a_dial_that_works_starts_the_steps_over(cell):
    cell.relay.refuse = ("rate_limited", 429, {}, None)
    cell.message(0)
    cell.relay.refuse = None
    cell.clock.step(16.0)
    assert len(cell.m.direct) == 1 and cell.m.relay_pauses == 0


@pytest.mark.parametrize("code,status,pauses", [("http_429", 429, True), ("relay_peer_quota", 429, False),
                                                ("relay_link_limit", 429, False), ("relay_declined", 409, False)])
def test_only_a_rate_limit_pauses_the_others(cell, code, status, pauses):
    """A refusal about one peer, or the link cap (with its own back-off), says nothing about the other peers."""
    cell.relay.refuse = (code, status, {}, None)
    cell.message(0)
    assert cell.m.relay_paused() is pauses


def test_the_other_ways_go_on_during_the_pause(cell):
    cell.relay.refuse = ("rate_limited", 429, {}, None)
    cell.message(0)
    cell.m.punch_wanted = lambda rec: True
    cell.m.host.queues["aid1"] = [{"aid": "aid1"}]
    assert cell.m.relay_first(cell.rec(1)) is False    # the punch isn't held up by a relay that takes no dial now
    cell.m.dial_wanted = lambda: None
    cell.clock.step(16.0)
    assert cell.m.relay_first(cell.rec(1)) is True


def test_the_headers_wait_is_read_where_the_answers_own_is_no_number(monkeypatch):
    head = (b'HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 40\r\n'
            b'Content-Length: %d\r\n\r\n')
    body = b'{"error": {"code": "rate_limited", "message": "x", "details": {"retry_after_s": "soon"}}}'
    sock = types.SimpleNamespace(settimeout=lambda s: None, sendall=lambda b: None, close=lambda: None,
                                 recv=lambda n, left=[head % len(body) + body]: left.pop() if left else b"")
    monkeypatch.setattr(ipc.socket, "create_connection", lambda *a, **k: sock)
    reg = types.SimpleNamespace(scheme="http", host="relay.test", port=80, ctx=None)
    with pytest.raises(ipc.MeshError) as e:
        ipc.mesh_ws_connect(reg, "/x", {}, 5.0)
    assert ipc.MeshMode._relay_retry_after(e.value) == 40.0
