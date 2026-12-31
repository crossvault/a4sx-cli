"""A message waits for a cell that gives no link: it declines (it blocks this cell both ways), it is off while its record is
still in the list, or it has just restarted and everybody dials it. What does that do to the links with all other cells?

The proxy's clock, timers and dial threads are the test's own (test_ipc_proxy_relay_pause.py). The relay counts
dials per pair, per target and per cell; a refused try counts too. `today`: one code, `rate_limited`, for all of them. `says-which`: the limit of a pair or a target has a code of its
own, any 429 with another name (here `relay_peer_busy`)."""
from __future__ import annotations

import pathlib
import sys
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import clean_store, ipc, nodes, reg  # noqa: E402,F401
from test_ipc_proxy_relay_pause import cell  # noqa: E402,F401

SERVER = {"today": "rate_limited", "says-which": "relay_peer_busy"}


class LiveRelay:
    def __init__(self, clock, no_link, word="relay_declined", server="today", others=0, pair=6, tgt=12, inst=30):
        self.clock, self.no_link, self.word, self.peer_code = clock, set(no_link), word, SERVER[server]
        self.others = others                # dials a minute by other cells to each of `no_link`
        self.pair, self.tgt, self.inst = pair, tgt, inst
        self.calls, self.limited, self.hits = [], 0, {}

    def _over(self, key, cap):
        now = self.clock.now
        h = self.hits[key] = [t for t in self.hits.get(key, []) if now - t < 60.0]
        wait = 60.0 - (now - h[-cap]) if len(h) >= cap else None
        h.append(now)
        return wait

    def dial(self, query, **kw):
        to = query[len("op=dial&to="):]
        self.calls.append((self.clock.now, to))
        wait = self._over("inst", self.inst)
        if wait is not None:
            self.limited += 1
            raise self._err("rate_limited", 429, {"retry_after_s": int(wait) + 1})
        wait = self._over(to, self.pair)
        if wait is None and to in self.no_link and self.others >= self.tgt:
            wait = 60.0 / self.others       # the target's allowance is used up by the others all the time
        if wait is not None:
            self.limited += 1
            raise self._err(self.peer_code, 429, {"retry_after_s": int(wait) + 1})
        if to in self.no_link:
            raise self._err(self.word, 409, {})
        return types.SimpleNamespace(close=lambda *a: None)

    @staticmethod
    def _err(code, status, details):
        e = ipc.MeshError(code)
        e.status, e.details, e.retry_after = status, details, None
        return e


def _run(cell, seconds, step=0.25, every=None, who=()):  # noqa: F811
    """`seconds` of the proxy's life; with `every`, a new message for each of `who` every `every` s. -> seconds paused"""
    paused, end, nxt = 0.0, cell.clock.now + seconds, cell.clock.now
    while cell.clock.now < end:
        if every and cell.clock.now >= nxt:
            nxt += every
            for i in who:
                cell.message(i)
        cell.m.dial_wanted()
        paused += step if cell.m.relay_paused() else 0
        cell.clock.step(step)
    return paused


def _waiting(cell, n, **kw):  # noqa: F811
    r = LiveRelay(cell.clock, [cell.rec(i)["instance_id"] for i in range(n)], **kw)
    cell.m._relay_ws = r.dial
    for i in range(n):
        cell.message(i)
    return r


@pytest.fixture(params=list(SERVER))
def server(request):
    return request.param


@pytest.mark.parametrize("word", ["relay_declined", "relay_peer_offline"], ids=["declines", "is-off"])
@pytest.mark.parametrize("n", [1, 2], ids=["one-cell", "two-cells"])
def test_a_waiting_message_does_not_stop_the_other_links(cell, server, n, word):  # noqa: F811
    r = _waiting(cell, n, word=word, server=server)
    paused = _run(cell, 1800)
    print(f"\nRESULT server {server}: {n} x {word}, 30 min: {len(r.calls)} dials, {r.limited} refused by a limit, "
          f"no new link to anyone for {paused:.0f} of 1800 s = {100 * paused / 1800:.0f} %", flush=True)
    assert paused == 0


def test_a_cell_everybody_dials(cell):  # noqa: F811
    """A cell restarts and all its partners dial it: the relay's limit for that one target is used up by others. Needs a server
    that says which limit it was; with one word for all of them this cell can't know."""
    server = "says-which"
    r = _waiting(cell, 1, word="relay_peer_offline", server=server, others=15)
    paused = _run(cell, 600)
    print(f"\nRESULT server {server}: one cell that all dial, 10 min: {len(r.calls)} dials, no new link to anyone for "
          f"{paused:.0f} of 600 s = {100 * paused / 600:.0f} %", flush=True)
    assert paused == 0


def test_a_free_cell_is_linked_at_once(cell, server):  # noqa: F811
    r = _waiting(cell, 2, server=server)
    waits = []
    for i in range(2, 11):                       # nine free cells, a first message for one of them every 47 s
        _run(cell, 47)
        t0 = cell.clock.now
        cell.message(i)
        for _ in range(2000):
            if cell.rec(i)["instance_id"] in cell.m.direct:
                break
            cell.m.dial_wanted()
            cell.clock.step(0.25)
        waits.append(round(cell.clock.now - t0, 1))
    print(f"\nRESULT server {server}: seconds until a free cell is linked: {waits}", flush=True)
    assert max(waits) <= 5


def test_many_messages_for_a_cell_that_declines(cell, server):  # noqa: F811
    r = _waiting(cell, 1, server=server)
    paused = _run(cell, 1800, every=10, who=(0,))
    print(f"\nRESULT server {server}: a new message every 10 s, 30 min: {len(r.calls)} dials, {r.limited} refused by a "
          f"limit, paused {paused:.0f} s", flush=True)
    assert paused == 0


@pytest.mark.parametrize("word", ["relay_declined", "relay_peer_offline"], ids=["declines", "is-off"])
def test_it_heals_by_itself(cell, server, word):  # noqa: F811
    r = _waiting(cell, 1, word=word, server=server)
    _run(cell, 1200)
    r.no_link.clear()
    t0 = cell.clock.now
    for _ in range(4000):
        if cell.rec(0)["instance_id"] in cell.m.direct:
            break
        cell.m.dial_wanted()
        cell.clock.step(0.25)
    print(f"\nRESULT server {server}: {word} ends after 20 min: linked {cell.clock.now - t0:.0f} s later", flush=True)
    assert cell.clock.now - t0 <= 65
