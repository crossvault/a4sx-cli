"""The registry side of a 10-minute outage:

(b) the peers re-linked only at their next publish, 78-150 s after the registry was back: a successful mint did not
    reset the publish backoff that grew while the registry was away. Now the first token after an outage publishes the
    record in the same control tick.
(c) a registry that gives no answer at all (status 0: connection refused) was asked once a second per cell, for the
    mint and for the JWKS: the warming gate closes only on 502/503/504. Now repeated status 0 closes it too: full
    jitter from 1 s doubling to a 60 s cap, reset by any answer, a server's Retry-After still honoured, and one
    immediate probe on the network change the proxy does observe (a resume after a freeze or sleep).

Client-internal timing: no wire frame or field changes. Everything runs on a fake clock: no real sleeps."""
from __future__ import annotations

import random

import pytest

from tests.test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg  # noqa: F401

REAL = dict(ipc.MESH_TIMING)        # the spec's own timing (publish 150 s, token refresh 300 s, backoff 1..60 s)


class Clock:
    def __init__(self):
        self.mono, self.wall = 10_000.0, None


@pytest.fixture
def clk(monkeypatch):
    import time as _t
    c = Clock()
    c.wall = _t.time()
    base = c.mono
    monkeypatch.setattr(ipc.time, "monotonic", lambda: c.mono)
    monkeypatch.setattr(ipc.time, "time", lambda: c.wall + (c.mono - base))
    return c


class Outage:
    """The cell's registry calls, with a switch that stops the registry (every request answers status 0, as a
    connection refused does) and a log of every request that went out."""

    def __init__(self, m, clk):
        self.m, self.clk, self.down, self.calls = m, clk, False, []
        self.real = m.reg.request
        m.reg.request = self.request

    def request(self, method, path, **kw):
        if self.down:
            self.calls.append((self.clk.mono, method, path, 0))
            return 0, None
        st, r = self.real(method, path, **kw)
        self.calls.append((self.clk.mono, method, path, st))
        return st, r

    def tick(self, seconds):
        """_control_loop: control_tick once a second (its MeshError / any error is logged and the loop goes on)."""
        for _ in range(int(seconds)):
            try:
                self.m.control_tick()
            except Exception:   # noqa: BLE001 — exactly what _control_loop does
                pass
            self.clk.mono += 1.0

    def ok_at(self, method, suffix, since):
        return [t for t, me, p, st in self.calls if me == method and p.split("?")[0].endswith(suffix)
                and 200 <= st < 300 and t >= since]

    def down_calls(self, since, until):
        return [c for c in self.calls if c[3] == 0 and since <= c[0] < until]


def _cell(nodes, clk, **timing):  # noqa: F811
    m = nodes("alice", start=False, listen=False, timing={**REAL, **timing})
    m.register()
    m.mint()
    o = Outage(m, clk)
    o.tick(3)                                       # its first record goes out
    assert o.ok_at("PUT", "/peers/self", 0)
    return m, o


# ---- (b) fast re-link ------------------------------------------------------------------------------------------------
def test_the_first_token_after_an_outage_publishes_at_once_not_after_the_backoff(nodes, clk, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ipc.random, "uniform", random.Random(5).uniform)
    m, o = _cell(nodes, clk)
    o.down = True
    o.tick(601)                                     # 10 minutes: past the record's ttl (600 s), publishes failing
    for _ in range(200):                            # the registry comes back just after a failed publish
        if [c for c in o.calls if c[1] == "PUT" and c[0] >= clk.mono - 1]:
            break
        o.tick(1)
    assert m.publish_error is not None and m.next_publish - clk.mono >= 75.0   # the scale run: re-link 78-150 s
    o.down = False
    back = clk.mono
    o.tick(120)
    mint = o.ok_at("POST", "/credential", back)
    assert mint, o.calls[-10:]
    put = o.ok_at("PUT", "/peers/self", mint[0])
    assert put and put[0] - mint[0] <= 1.0, (mint[0] - back, [p - mint[0] for p in put])
    assert m.publish_error is None and m.publish_backoff == 0.0
    assert m.host.ev("publish_reset")


def test_an_ordinary_token_refresh_leaves_the_publish_schedule_alone(nodes, clk):  # noqa: F811
    m, o = _cell(nodes, clk)
    nxt = m.next_publish
    m.mint()                                        # a refresh with no failure before it
    assert m.next_publish == nxt and not m.host.ev("publish_reset")


def test_the_reset_after_an_outage_keeps_a_429s_retry_after(nodes, clk):  # noqa: F811
    """Review N5: the registry asked for a wait (429 on the publish): the first token after an outage leaves it."""
    m, o = _cell(nodes, clk)
    e = ipc.MeshError("rate_limited", "x")
    e.status, e.details = 429, {"retry_after_s": 120}
    m._publish_failed(e)
    nxt = m.next_publish
    m.mint_failed_code = "unreachable"
    m.mint()
    assert m.next_publish == nxt and not m.host.ev("publish_reset")


# ---- (c) back off on repeated status 0 -------------------------------------------------------------------------------
def test_the_gate_backs_off_on_repeated_no_answer_with_full_jitter_and_resets_on_any_answer():
    t = [0.0]
    hi = ipc.MeshWarmGate(1.0, 30.0, clock=lambda: t[0], rand=lambda lo, h: h, unreach_start_s=1.0,
                          unreach_max_s=60.0)
    assert hi.note(0, None) is False and hi.admit() and not hi.waiting()   # one alone: no news (a flaky network)
    waits = []
    for _ in range(9):
        hi.note(0, None)
        waits.append(hi.remaining())
        t[0] += hi.remaining()
        assert hi.admit() and not hi.admit()        # the one probe; the others wait for its answer
    assert waits == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0]
    assert hi.last == "unreachable" and not hi.active()   # never mistaken for a registry that is starting up
    e = ipc.mesh_warming_refusal(hi)
    assert e.code == "unreachable" and e.status == 0 and e.gated
    hi.note(200, None)                              # any answer opens it for every call
    assert hi.admit() and not hi.waiting() and hi.remaining() == 0.0 and hi.usteps == 0
    hi.note(0, None)
    hi.note(0, None)
    assert hi.remaining() == 1.0                    # and the curve starts over
    hi.note(403, None, envelope=False)              # an answer without the envelope: reachable, the backoff ends
    assert not hi.waiting() and hi.admit()
    spread = set()
    for seed in range(20):                          # full jitter: cells at the cap spread over 0..60 s
        g = ipc.MeshWarmGate(clock=lambda: t[0], rand=random.Random(seed).uniform)
        for _ in range(9):
            g.note(0, None)
            t[0] += g.remaining()
            g.admit()
        g.note(0, None)
        assert 0.0 <= g.remaining() <= 60.0
        spread.add(round(g.remaining(), 1))
    assert len(spread) > 15


def test_a_retry_after_and_a_relays_unreadable_answer_keep_their_own_meaning():
    t = [0.0]
    g = ipc.MeshWarmGate(1.0, 30.0, clock=lambda: t[0], rand=lambda lo, h: lo, unreach_start_s=1.0,
                         unreach_max_s=60.0)
    for _ in range(4):
        g.note(0, None)
    g.note(503, "warming", 40.0)                    # the server's Retry-After sets the wait (x1.0 here)
    assert g.active() and g.remaining() == pytest.approx(40.0) and g.usteps == 0
    assert not g.kick()                             # a network change never cuts a server's Retry-After short
    g2 = ipc.MeshWarmGate(clock=lambda: t[0])
    for _ in range(5):
        g2.note(0, "bad_answer")                    # a relay that answered something unreadable: as before
    assert g2.admit() and g2.usteps == 0
    g3 = ipc.MeshWarmGate(clock=lambda: t[0])
    g3.note(0, None)
    g3.note(0, "bad_answer")                        # review N4: something answered in between: not "2 in a row"
    g3.note(0, None)
    assert g3.usteps == 0 and g3.admit()


def test_a_resume_lets_one_probe_out_at_once(nodes, clk):  # noqa: F811
    m, o = _cell(nodes, clk)
    g = m.warm
    for _ in range(8):
        g.note(0, None)
    assert g.waiting() and g.remaining() > 0
    o.down = True
    n0 = len(o.calls)
    m.on_resume((clk.mono, clk.mono, clk.mono), (120.0, 120.0, 120.0))
    assert len(o.calls) == n0 + 1 and o.calls[-1][1:3] == ("POST", f"/meshes/{MESH}/credential")   # ONE probe
    assert g.waiting()                              # it gave no answer either: the backoff goes on
    o.tick(1)
    assert len(o.calls) == n0 + 1


def test_a_stopped_registry_is_asked_about_once_a_minute_per_cell_and_a_success_resets(nodes, clk,  # noqa: F811
                                                                                       monkeypatch):
    """The acceptance run: the registry stops for 40 minutes. After the ramp (its first failing calls come when the
    record's heartbeat and the token's refresh are due, then 1, 2, 4 ... 60 s) the cell's registry calls of every
    kind together (mint, JWKS, publish, link tokens) are paced by one probe per wait: full jitter, random 0..60 s,
    so one per 30 s on average (measured: 2.1 per minute), never more than 60 s apart (this
    curve, as is). The contrast with status 0 as "no news" (before): test_before_status_0_was_asked_every_tick."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(11).uniform)
    m, o = _cell(nodes, clk)
    o.down = True
    t_down = clk.mono
    o.tick(40 * 60)
    ramp_end = t_down + 600                         # refresh due at 300 s, then 1+2+4+...+32 s
    late = o.down_calls(ramp_end, clk.mono)
    minutes = (clk.mono - ramp_end) / 60
    assert len(late) / minutes <= 2.5, (len(late), minutes)    # mean <= 2.5/min per cell (measured 2.1)
    jwks = [c for c in late if c[2].endswith("jwks.json")]
    assert len(jwks) / minutes <= 2.5               # the JWKS is on the same curve, not once a tick
    gaps = [b[0] - a[0] for a, b in zip(late, late[1:])]
    assert max(gaps) <= 61.0                        # never longer than the cap (+ the 1 s tick)
    assert m.warm.usteps >= 7 and m.warm.last == "unreachable"
    o.down = False                                  # the registry is back: the next probe succeeds
    back = clk.mono
    o.tick(62)
    mint = o.ok_at("POST", "/credential", back)
    assert mint and mint[0] - back <= 61.0
    assert m.warm.usteps == 0 and m.warm.unreach == 0 and not m.warm.waiting()   # the success reset it
    m.warm.note(0, None)                            # down again: the curve starts over at 1 s, not at 60 s
    m.warm.note(0, None)
    assert m.warm.usteps == 1 and m.warm.remaining() <= 1.0


def test_before_status_0_was_asked_every_tick(nodes, clk, monkeypatch):  # noqa: F811
    """The contrast, on the same fake clock: with status 0 as "no news" (the gate never closes for it, as before this
    change) the stopped registry is asked dozens of times a minute per cell after the same ramp, 30x and more what
    the backoff above allows."""
    monkeypatch.setattr(ipc, "MESH_UNREACHABLE_AFTER", 10 ** 9)
    m, o = _cell(nodes, clk)
    o.down = True
    t_down = clk.mono
    o.tick(15 * 60)
    ramp_end = t_down + 600
    late = o.down_calls(ramp_end, clk.mono)
    minutes = (clk.mono - ramp_end) / 60
    assert len(late) / minutes >= 60, (len(late), minutes)


def test_a_registry_that_was_warming_and_then_goes_dark_is_on_the_same_curve(nodes, clk, monkeypatch):  # noqa: F811
    """Review S1: a 503 warming (or a 502 from nginx) first, then no answer at all for 10 minutes (the host or the
    network went away). The status 0 moves the gate to "unreachable": the JWKS loses its warming exemption, mint and
    JWKS together stay on the 1..60 s curve, and a kick works once the Retry-After has passed (never before)."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(4).uniform)
    m, o = _cell(nodes, clk)
    g = m.warm
    g.note(503, "warming", 5.0)
    assert g.active()
    o.down = True
    t_down = clk.mono
    o.tick(20 * 60)
    ramp_end = t_down + 600
    late = o.down_calls(ramp_end, clk.mono)
    minutes = (clk.mono - ramp_end) / 60
    assert len(late) / minutes <= 2.5, (len(late), minutes, sorted({c[2] for c in late}))
    assert not g.active() and g.unreachable_closed()
    assert g.kick() and g.admit()                   # the Retry-After is long over: the one probe goes
    g2 = ipc.MeshWarmGate(clock=lambda: clk.mono, rand=lambda lo, h: lo)
    g2.note(503, "warming", 100.0)
    g2.note(0, None)                                # dark during the server's wait: one alone says nothing,
    assert g2.active()
    g2.note(0, None)                                # two in a row move it to "unreachable"
    assert not g2.active() and not g2.kick() and g2.waiting()   # its Retry-After still stands
    clk.mono += 100.0
    assert g2.kick() and g2.admit()


#: develop's own MeshWarmGate (origin/develop, frozen in tests/ipc_warm_gate_develop.py) in this same
#: harness, seeds 0..4: the probes in 600 s. This branch must never probe more (delta reviews D1, E1, F1: earlier takes
#: gave 804 for (503, 0), 892-900 for (503, 0, 0), 791-813 for (503, 0, 0, bad_answer)). The random test below
#: searches for the next such shape.
DEVELOP_PROBES = {
    (503, 0): [73, 91, 81, 77, 77],                       # this branch: the same
    (503, 0, 0): [103, 133, 118, 109, 115],               # this branch: 42-55
    (503, 0, 0, 0): [133, 173, 157, 142, 149],            # 32-45
    (503, 503, 0, 0): [73, 90, 81, 77, 77],               # 40-54
    (503, 0, 0, "bad_answer"): [133, 173, 157, 142, 149],   # F1 (a relay's unreadable answer)
    (503, 0, 0, "403_bare"): [133, 173, 157, 142, 149],     # F1 (a 403 without the envelope)
    "mix": [237, 281, 280, 281, 410],                     # 83-189   (503 503 0 0 0 200, random, seeded)
    "mix2": [892, 860, 898, 883, 875],                    # 691-808  (503 0 200 200)
    "mix3": [676, 835, 599, 767, 904],                    # 36-122   (503 0 0 0 0 0 200)
}
MIXES = {"mix": (503, 503, 0, 0, 0, 200), "mix2": (503, 0, 200, 200), "mix3": (503, 0, 0, 0, 0, 0, 200)}
DEVELOP_GATE_SHA = "997108a6f9e65b8d246816f7f7ef389e15d8f51f6110d72a411598f723770c0c"


def _answer(g, a, branch):
    """One registry answer, fed the way the proxy feeds it: `_call` / the relay dial (note), or the JWKS fetch."""
    if a == 503:
        g.note(503, "warming")                              # warming, no Retry-After
    elif isinstance(a, tuple):
        g.note(503, "warming", float(a[1]))                 # ("ra", R): warming with a Retry-After of R s
    elif a == 0:
        g.note(0, None)                                     # no answer at all
    elif a == 200:
        g.note(200, None)
    elif a == "bad_answer":
        g.note(0, "bad_answer", envelope=False)             # a relay's unreadable answer
    elif a == "403_bare":
        g.note(403, None, envelope=False)                   # a 403 without the JSON envelope
    elif a == "own_503":
        g.note(503, "limit_check_unavailable", envelope=True)   # one call's own 503
    elif a == "jwks":                                       # the JWKS answered (not 5xx): the probe is free again
        if branch:
            g.reached()
        g.done()
    elif a == "jwks_0":                                     # the JWKS got no answer at all
        if branch:
            g.unreachable()
        else:
            g.done()
    elif a == 502:
        g.note(502, None, envelope=False)                   # the registry process is down (nginx)
    elif a == "503_bare":
        g.note(503, None, envelope=False)                   # a maintenance page: no envelope
    elif a == 429:
        g.note(429, "rate_limited", envelope=True)          # one call's own rate limit (an answer)
    elif a == "relay_unreach":
        g.note(0, "unreachable", envelope=False)            # a relay dial that got no answer


def _run(gate_cls, seed, seq, branch):
    """Probes every 0.5 s while the gate lets them, 600 s, fake clock; probe k gets answer seq[k % len(seq)]."""
    t = [0.0]
    kw = {"unreach_start_s": 1.0, "unreach_max_s": 60.0} if branch else {}
    g = gate_cls(1.0, 30.0, clock=lambda: t[0], rand=random.Random(seed).uniform, **kw)
    n = 0
    while t[0] < 600:
        if g.admit():
            _answer(g, seq[n % len(seq)], branch)
            n += 1
        t[0] += 0.5
    return n


def _develop_gate():
    import hashlib
    import importlib
    import pathlib as _p
    src = (_p.Path(__file__).parent / "ipc_warm_gate_develop.py").read_text()
    body = src.split("# ---- develop, verbatim", 1)[1].split("\n", 1)[1].split("# ---- end of the verbatim")[0]
    assert hashlib.sha256(body.encode()).hexdigest() == DEVELOP_GATE_SHA   # the frozen copy is develop's, unchanged
    return importlib.import_module("tests.ipc_warm_gate_develop").MeshWarmGate


def _probes(seed, pattern):
    mix = random.Random(1000 + seed)
    seq = [mix.choice(MIXES[pattern]) for _ in range(1200)] if isinstance(pattern, str) else list(pattern)
    return _run(ipc.MeshWarmGate, seed, seq, True)


@pytest.mark.parametrize("pattern", list(DEVELOP_PROBES), ids=str)
def test_warming_and_no_answer_mixed_never_probe_more_than_develop(pattern):
    got = [_probes(seed, pattern) for seed in range(5)]
    assert all(g <= d for g, d in zip(got, DEVELOP_PROBES[pattern])), (got, DEVELOP_PROBES[pattern])


ALPHABET = (503, "ra", 0, 200, "bad_answer", "403_bare", "own_503", "jwks", "jwks_0", 502, "503_bare", 429,
            "relay_unreach")
RNG_SEEDS = 10   # the gate's jitter: each sequence is compared as the mean over this many random sources (review n1)


def _random_answers(seed):
    """Runs of random answers, random lengths (1 to 40, long runs included), mixed: what a crash loop, a flapping
    load balancer, a warm-up with Retry-After and a network that comes and goes look like, in any order."""
    r = random.Random(seed)
    seq = []
    while len(seq) < r.choice((8, 40, 200, 600)):
        a = r.choice(ALPHABET)
        if a == "ra":
            a = ("ra", r.choice((1, 5, 10, 30, 60, 120, 300)))
        seq += [a] * r.choice((1, 1, 1, 2, 3, 5, 10, 40))
    return seq


def _means(dev_cls, seed, seq):
    """(branch, develop): the mean probes over RNG_SEEDS random sources for the gates' jitter, the same for both."""
    rs = [seed * 100 + k for k in range(RNG_SEEDS)]
    return (sum(_run(ipc.MeshWarmGate, r, seq, True) for r in rs) / RNG_SEEDS,
            sum(_run(dev_cls, r, seq, False) for r in rs) / RNG_SEEDS)


def _worse(b, d):
    return b > d + 0.5


def _shortest(dev_cls, seed, seq):
    """Greedy shrink of a failing sequence (drop one answer at a time while it still fails): what the report shows."""
    def fails(s):
        return bool(s) and _worse(*_means(dev_cls, seed, s))
    i = 0
    while i < len(seq):
        cut = seq[:i] + seq[i + 1:]
        if fails(cut):
            seq = cut
        else:
            i += 1
    return seq


def test_any_mix_of_registry_answers_never_probes_more_than_develop():
    """200 random answer sequences over the whole alphabet (warming with and without Retry-After, 502, a 503 without
    the envelope, no answer, a relay that got none, success, a 429, a relay's unreadable answer, a 403 without the
    envelope, one call's own 503, the JWKS answering or not): on average over RNG_SEEDS random sources for the
    gates' jitter, the branch's gate never probes more than develop's (+0.5). Review n1: one source alone would turn
    red on a harmless change to where the gate draws its randomness."""
    dev = _develop_gate()
    worst, bad = 0.0, []
    for seed in range(200):
        seq = _random_answers(seed)
        b, d = _means(dev, seed, seq)
        worst = max(worst, b / max(d, 1))
        if _worse(b, d):
            bad.append((seed, b, d))
    if bad:
        seed, b, d = min(bad, key=lambda x: len(_random_answers(x[0])))
        short = _shortest(dev, seed, _random_answers(seed))
        pytest.fail(f"{len(bad)} seeds probe more than develop; e.g. seed {seed}: {b} vs {d}; shortest failing "
                    f"answer cycle: {short}")


def test_a_registry_that_went_dark_while_warming_still_counts_as_just_restarted():
    """`recent()` holds a shrunk peer list after a registry restart (_peers_shrink): warming, then no answer, then
    up again is still a restart."""
    t = [0.0]
    for zeros in (1, 2):
        g = ipc.MeshWarmGate(clock=lambda: t[0], rand=lambda lo, h: lo)
        g.note(503, "warming", 5.0)
        for _ in range(zeros):
            g.note(0, None)
        t[0] += 10.0
        g.note(200, None)
        assert g.recent(300) and not g.waiting(), zeros


def test_an_answer_never_cuts_a_servers_retry_after_short():
    """Delta review D2: Retry-After 100 s, then the registry goes dark (two status 0: "unreachable"), then a relay's
    unreadable answer (or a 403 without the envelope) 1 s later: no probe before the 100 s are over."""
    for late in ((0, "bad_answer"), (403, None)):
        t = [0.0]
        g = ipc.MeshWarmGate(clock=lambda: t[0], rand=lambda lo, h: lo)
        g.note(503, "warming", 100.0)
        g.note(0, None)
        g.note(0, None)
        assert g.unreachable_closed()
        t[0] += 1.0
        g.note(late[0], late[1], envelope=False)
        while t[0] < 99.5:
            assert g.waiting() and not g.admit(), (late, t[0])
            t[0] += 0.5
        t[0] = 100.0
        assert g.admit(), late
