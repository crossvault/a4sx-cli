"""A registry over its concurrency cap on held
long-polls (per IP, per account) answers `revocations?wait` and `peers?wait` with `429 rate_limited`. The proxy slept a
fixed 5 s and asked again, ignoring Retry-After, and a refused cell went up to 525 s without a fresh revocation list
(spec v0.12 §4.7: <= 60 s). Now:

(a) from a long-poll 429 until the long-poll is answered again, the own list is fetched with `wait=0` (never held, so
    under no concurrency cap) once it is 20 s + random 0..5 s old: at most one ANSWERED per 30 s, each cut after 8 s
    in all, verified like any answer. A refused one (the `mt` rate books still apply: #2842 review S1) goes again
    after 2..4 s (growing after four in a row, never before its Retry-After); one the warming gate held back counts
    for nothing; a resume looks at once, and the list ages by the wall clock too (a suspend);
(b) a long-poll 429 waits the server's Retry-After (stretched x1.0..1.5) and the full-jitter curve the warming gate
    uses (mesh_full_jitter: 5 s doubling to 30 s), never below poll_floor_s; an answer resets it; when it goes again
    it is held no longer than the next wait=0 fetch is due;
(c) the same for `peers?wait`, without (a).

Everything runs on a fake clock and a seeded random source: no real sleeps (one real socket test of the request
deadline: 0.3 s). The loops are driven one turn at a time (MeshMode._revocations_step / _peers_step return the wait
the loop would sleep)."""
from __future__ import annotations

import random
import socket
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg  # noqa: F401
from tests.test_ipc_proxy_registry_outage import REAL, clk  # noqa: F401
from tests._servers import Listener

LIMIT = 60.0          # §4.7: a revoked subject is refused within 60 s
CUT_HOLD_S = 10.0     # a loopback TLS server holds the connection this long where a test asserts the cut ended it
LISTS_REUSE_S = 240.0  # the fake re-asks the real registry for the signed lists at most this often (fake time)
EVERY = 30.0          # one ANSWERED wait=0 fetch at most per 30 s
AGE = 20.0            # ... once the list is 20 s (+ 0..5 s) old
MIN_GAP = 2.0         # any two wait=0 fetches (a refused one's retry): at least 2 s apart


def _rl(ra=None, header=None):
    err = {"code": "rate_limited", "message": "too many held polls"}
    if ra is not None:
        err["details"] = {"retry_after_s": ra}
    return 429, {"error": err}, header


class Registry:
    """The cell's registry calls. A long-poll (`wait` > 0) on `route` gets the next scripted answer:
    200 (held up to its `wait` or `hold`, then the registry's real signed list or peer list), ("429",), ("429", R)
    with details.retry_after_s R, ("429h", R) with only the Retry-After header, 500, 502, 503 (warming, no
    Retry-After) or 0 (cut after a while). A `wait=0` revocations fetch while the long-poll is refused (`fallbacks`)
    is never under the cap: the registry's real answer after `lat` s, unless `refuse(rng)` says ("429", R or None),
    ("500",) or ("0",): then that refusal, after `rlat` s (a status 0 after the 8 s deadline). Every call is logged
    as (clock when answered, route, wait, status). `spans`: (from, to) while the registry was failing (500, 502, 503,
    no answer; a cut poll from the moment it went out) until its next 200 or 429: the registry was away, and §4.7
    bounds only a proxy that can reach it."""

    def __init__(self, m, clk, answers, route="revocations", rng=None, hold=25.0, lat=0.0,  # noqa: F811
                 refuse=None, rlat=0.5):
        self.m, self.clk, self.answers, self.route = m, clk, answers, route
        self.rng, self.hold, self.lat, self.refuse, self.rlat = rng or random.Random(0), hold, lat, refuse, rlat
        self.calls, self.n, self.fallback_ages, self.fallbacks, self.fb = [], 0, [], [], []
        self.spans, self.fail_since, self.deadlines = [], None, []
        self.cache, self.real_calls = None, 0
        self.real = m.reg.request
        self.tl = m.reg.__dict__.setdefault("_tl", threading.local())
        m.reg.request = self.request

    def _lists(self, method, path, **kw):
        """The registry's real signed lists (wait=0), fetched again at most every LISTS_REUSE_S of fake time: the
        same JWS verifies until its exp (iat + 900 s) and the seq doesn't move here. Each real fetch is a loopback
        HTTP round trip, ~2 ms on Linux and far more on Windows (#2842 follow-up: any-mix took over 2 min there)."""
        c = self.cache
        if c is not None and self.clk.mono - c[0] < LISTS_REUSE_S:
            return c[1], c[2]
        self.real_calls += 1
        u = urlsplit(path)
        st, r = self.real(method, f"{u.path}?federated=1&wait=0", **kw)
        if st == 200:
            self.cache = (self.clk.mono, st, r)
        return st, r

    def _answer(self):
        a = self.answers(self.n) if callable(self.answers) else self.answers[min(self.n, len(self.answers) - 1)]
        self.n += 1
        return a

    def _fallback(self, method, path, **kw):
        m = self.m
        age = self.clk.mono - (m.list_mono if m.list_mono is not None else float("-inf"))
        self.fallback_ages.append(age)
        self.fallbacks.append(self.clk.mono)
        self.deadlines.append(kw.get("deadline"))
        rf = self.refuse(self.rng) if self.refuse is not None else None
        if rf is None:
            self.clk.mono += self.lat
            st, r = self._lists(method, path, **kw)
        elif rf[0] == "0":
            self.clk.mono += kw.get("deadline") or 8.0
            st, r = 0, None
        else:
            self.clk.mono += self.rlat
            st, r = (_rl(rf[1])[:2] if rf[0] == "429" else (500, {"error": {"code": "internal", "message": "x"}}))
        self.fb.append({"t": self.fallbacks[-1], "age": age, "ok": rf is None, "ra": rf[1] if rf and len(rf) > 1
                        else None, "st": st})
        self.calls.append((self.clk.mono, "revocations", 0, st))
        return st, r

    def request(self, method, path, **kw):
        u = urlsplit(path)
        q = parse_qs(u.query)
        wait = int(q.get("wait", ["0"])[0])
        route = u.path.rsplit("/", 1)[-1]
        self.tl.ra = None
        if route == "revocations" and wait == 0 and "deadline" in kw:   # only the fallback fetch carries one
            return self._fallback(method, path, **kw)
        if route != self.route or wait == 0:
            if route == "revocations":
                st, r = self._lists(method, path, **kw)
            else:
                self.real_calls += 1
                st, r = self.real(method, path.replace(f"wait={wait}", "wait=0"), **kw)
            self.calls.append((self.clk.mono, route, wait, st))
            return st, r
        a = self._answer()
        if a in (500, 502, 503, 0):
            self.fail_since = self.clk.mono if self.fail_since is None else self.fail_since
        elif self.fail_since is not None:
            self.spans.append((self.fail_since, self.clk.mono))
            self.fail_since = None
        if a == 200:
            self.clk.mono += self.rng.uniform(0.0, min(self.hold, wait)) if self.hold else 0.0
            if route == "revocations":
                st, r = self._lists(method, path, **kw)                       # the list as it is now, signed
            else:
                self.real_calls += 1
                st, r = self.real(method, f"{u.path}?federated=1&wait=0", **kw)
        elif isinstance(a, tuple) and a[0] in ("429", "429h"):
            ra = a[1] if len(a) > 1 else None
            st, r, _hdr = _rl(ra) if a[0] == "429" else _rl(None)
            if a[0] == "429h":
                self.tl.ra = ipc.mesh_retry_after(ra)
        elif a == 0:
            self.clk.mono += self.rng.uniform(0.0, wait + 15.0)                 # a held poll that was cut
            st, r = 0, None
        elif a == 503:
            st, r = 503, {"error": {"code": "warming", "message": "starting"}}
        elif a == 502:
            st, r = 502, None
        else:
            st, r = int(a), {"error": {"code": "internal", "message": "x"}}
        self.calls.append((self.clk.mono, route, wait, st))
        return st, r

    def polls(self, since=0.0):
        """(clock, status) of every long-poll on the route (the clock when it was answered)."""
        return [(t, st) for t, r, w, st in self.calls if r == self.route and w > 0 and t >= since]

    def waits(self):
        return [w for t, r, w, st in self.calls if r == self.route and w > 0]

    def zero(self, route="revocations"):
        return [t for t, r, w, st in self.calls if r == route and w == 0]

    def answered(self):
        return [f["t"] for f in self.fb if f["ok"]]


def _cell(nodes, clk, timing=None, name="alice"):  # noqa: F811
    m = nodes(name, start=False, listen=False, timing={**REAL, **(timing or {})})
    m.register()
    m.mint()
    m.poll_revocations(wait=0)
    assert m.list_mono == clk.mono
    return m


def _refresh(m):
    """The control loop's token refresh (not driven here otherwise): a new member token before the old one runs out."""
    c = m.token_claims
    if c is not None and ipc.time.time() >= c["exp"] - m.timing["token_margin_s"]:
        m.mint()


def _watch(m, fresh):
    """`fresh` collects the clock of every own list accepted (one turn may take two: a fetch, then a long-poll)."""
    apply = m.apply_lists

    def watched(lists):
        before = m.list_mono
        apply(lists)
        if m.list_mono != before:
            fresh.append(m.list_mono)
    m.apply_lists = watched


def drive(m, clk, seconds, step, fresh=None):  # noqa: F811
    """Run one loop on the fake clock for `seconds`: each turn, then its wait. `fresh` collects the clock of every
    own list accepted. A turn that neither waits nor moves the clock three times in a row is a spin: it fails."""
    end, idle = clk.mono + seconds, 0
    if fresh is not None:
        _watch(m, fresh)
    while clk.mono < end:
        t0 = clk.mono
        _refresh(m)
        w = step()
        assert w is not None and w >= 0.0
        idle = idle + 1 if (w < 1e-3 and clk.mono == t0) else 0
        assert idle < 3, ("the loop spins", w)
        clk.mono += w


def gaps(fresh, start, end):
    pts = [start] + [t for t in fresh if start < t <= end] + [end]
    return [b - a for a, b in zip(pts, pts[1:])]


def _spaced(ts, every=EVERY):
    return all(b - a >= every - 1e-9 for a, b in zip(ts, ts[1:]))


# ---- (a) the wait=0 fetch: the fresh-list bound and its own rate -----------------------------------------------------
@pytest.mark.parametrize("ra", [None, 5, 20, 120, 300], ids=lambda r: f"retry_after={r}")
def test_continuous_429s_keep_a_fresh_list_every_60s_with_one_fetch_per_30s(nodes, clk, monkeypatch, ra):  # noqa: F811
    """Ten minutes of 429s on every revocations long-poll (the 200-cell run: up to 525 s without a fresh list), the
    wait=0 fetch answered: the gap between fresh lists stays <= 30 s + the fetch's own time, the answered fetches are
    at least 30 s apart, and the first goes once the list is 20..25 s old (never sooner)."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(7).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429", ra)] if ra else [("429",)], lat=1.5)
    start, fresh = clk.mono, []
    drive(m, clk, 600, m._revocations_step, fresh)
    g = gaps(fresh, start, clk.mono)
    assert max(g) <= EVERY + 1.5 + 1e-6, max(g)                 # 30 s + the fetch's own time
    fb = o.fallbacks
    assert _spaced(fb) and len(fb) == m.rev_fallbacks and 18 <= len(fb) <= 600 / EVERY + 1, len(fb)
    assert min(o.fallback_ages) >= AGE - 1e-9 and AGE <= o.fallback_ages[0] <= AGE + 5.0 + 1e-9
    assert set(o.deadlines) == {8.0}                            # each cut after 8 s in all (review S2)
    assert m.host.ev("revocations_fallback")


def test_the_first_fetch_age_is_jittered_so_cells_dont_stay_in_phase(nodes, clk, monkeypatch):  # noqa: F811
    """Review N1: the list age that makes the fetch due is 20 s + random 0..5 s, drawn per fetch."""
    ages = []
    for seed in range(8):
        monkeypatch.setattr(ipc.random, "uniform", random.Random(seed).uniform)
        m = _cell(nodes, clk, name=f"j{seed}")
        o = Registry(m, clk, [("429",)])
        drive(m, clk, 40, m._revocations_step)
        ages.append(round(o.fallback_ages[0], 2))
        o.m.reg.request = o.real
    assert all(AGE <= a <= AGE + 5.0 for a in ages) and len(set(ages)) >= 6, ages


@pytest.mark.parametrize("fails", ["429", "500", "0"])
def test_a_refused_fetch_goes_again_soon_but_never_as_a_storm(nodes, clk, monkeypatch, fails):  # noqa: F811
    """Review S1: the wait=0 fetch itself refused or unanswered for ten minutes (the `mt` rate book of a shared IP):
    asked again after 2..8 s for the first four in a row (so one refusal costs seconds, not 30 s), then growing, so
    never more than one per 2 s and far fewer than the 2..8 s pace would give (~110 in 10 min)."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(2).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)], refuse=lambda r: (fails, None))
    drive(m, clk, 600, m._revocations_step)
    fb = o.fallbacks
    d = [b - a for a, b in zip(fb, fb[1:])]
    assert min(d) >= MIN_GAP and len(fb) <= 50, (len(fb), [round(x, 1) for x in d[:8]])
    if fails != "0":   # no answer at all twice closes the warming gate (#2832): then the gate's curve paces it
        assert all(x <= 8.0 + 0.5 + 1e-6 for x in d[:4])          # the first four: 2..8 s (+ the refusal's own time)
    assert m.rev_fb_refused == len(fb)
    print(f"\nrefused ({fails}) for 10 min: {len(fb)} fetches, closest {min(d):.1f} s apart")


@pytest.mark.parametrize("ra", [5, 20, 120])
def test_a_refused_fetch_waits_its_retry_after(nodes, clk, monkeypatch, ra):  # noqa: F811
    """A refused wait=0 fetch's Retry-After is honoured (spec §6, §14.1), even past the bound: then the bound is
    the server's to keep."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(4).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)], refuse=lambda r: ("429", ra), rlat=0.0)
    drive(m, clk, 600, m._revocations_step)
    d = [b - a for a, b in zip(o.fallbacks, o.fallbacks[1:])]
    assert d and min(d) >= ra and max(d) <= max(1.5 * ra, 30.0) + 1e-6, (ra, d[:5])


def test_a_fetch_the_warming_gate_holds_back_counts_for_nothing(nodes, clk):  # noqa: F811
    """Review N3: nothing went out, so it neither uses up the 30 s slot nor counts as refused: it goes as soon as the
    gate opens."""
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)])
    clk.mono += 26
    assert m._revocations_step() == 0.0                          # the 429
    m.warm.note(503, "warming", 10.0)                            # the registry starts up (gate closed ~10..15 s)
    w = m._revocations_step()
    assert m.rev_fallbacks == 0 and m.rev_fb_refused == 0 and not o.fallbacks and w >= 1.0
    clk.mono += m.warm.remaining()
    m.warm.note(200, None)
    m._revocations_step()
    assert m.rev_fallbacks == 1 and len(o.fallbacks) == 1 and m.list_mono == clk.mono


def test_after_a_suspend_the_list_ages_by_the_wall_clock_and_a_resume_wakes_the_loop(nodes, clk):  # noqa: F811
    """Review N2: the monotonic clock stands still in a suspend; the wall clock doesn't. A list fetched 10 s before a
    100 s suspend is 110 s old: the next turn fetches at once (not 20 s of monotonic time later), and the resume
    ends the loop's sleep."""
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)])
    clk.mono += 10
    m._revocations_step()                                        # the 429
    m._revocations_step()                                        # list 10 s old: the fetch is due in 10..15 s
    assert not o.fallbacks
    clk.wall += 100.0                                            # suspended: only the wall clock moved
    m.rev_wake = False
    m._resume_registry()
    assert m.rev_wake is True                                    # the loop's sleep ends now (_sleep's wake)
    o2 = len(o.fallbacks)
    m.list_mono, m.list_at = clk.mono - 10, ipc.time.time() - 110   # the resume's own fetch refused (as if)
    m._revocations_step()
    assert len(o.fallbacks) == o2 + 1 and m.rev_wake is False


def test_the_request_deadline_cuts_a_registry_that_never_answers():
    """Review S2: `timeout` is per socket operation (http.client); `deadline` holds for the whole request."""
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    held = []
    threading.Thread(target=lambda: held.append(srv.accept()), daemon=True).start()
    try:
        r = ipc.MeshRegistry(f"http://127.0.0.1:{srv.getsockname()[1]}")
        t0 = time.monotonic()
        st, body = r.request("GET", "/x", timeout=30.0, deadline=0.3)
        assert (st, body) == (0, None) and time.monotonic() - t0 < 5.0
    finally:
        srv.close()
        for c, _a in held:
            c.close()


def test_the_long_poll_after_a_429_is_held_no_longer_than_the_next_fetch_is_due(nodes, clk, monkeypatch):  # noqa: F811
    """A long-poll that goes again while the list is aging asks the registry to hold it only until the next wait=0
    fetch is due (an accepted poll's answer, at its end, is a fresh list), never the full 25 s."""
    monkeypatch.setattr(ipc.random, "uniform", lambda lo, hi: lo)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",), 200, ("429",)], hold=0)
    m._revocations_step()                                        # 429 at age 0: backoff 5 s, fetch due at age 20
    clk.mono += m._revocations_step()
    m._revocations_step()                                        # the long-poll again, at age 5
    assert o.waits()[:2] == [25, 15], o.waits()


def test_before_a_429_kept_the_list_from_arriving_for_minutes(nodes, clk, monkeypatch):  # noqa: F811
    """The contrast: without the wait=0 fetch (revocations_fallback_s past the run) continuous 429s leave the list
    to age until the near-expiry fetch (the 200-cell run: 525 s)."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(7).uniform)
    m = _cell(nodes, clk, {"revocations_fallback_s": 10 ** 6})
    Registry(m, clk, [("429",)])
    start, fresh = clk.mono, []
    drive(m, clk, 600, m._revocations_step, fresh)
    assert max(gaps(fresh, start, clk.mono)) > 500


def test_the_fallback_answer_is_verified_like_a_long_poll_answer(nodes, clk, monkeypatch, reg):  # noqa: F811
    """A wait=0 answer whose list doesn't verify (signed by a key the JWKS doesn't have) is refused: it neither
    counts as fresh nor ends a pause; one that verifies does, exactly like a long-poll's."""
    m = _cell(nodes, clk)
    Registry(m, clk, [("429",)])
    real = m.reg.request

    def forged(method, path, **kw):
        st, r = real(method, path, **kw)
        if "revocations" in path and "wait=0" in path and isinstance(r, dict):
            r = dict(r, lists=[x[:-8] + "AAAAAAAA" for x in r["lists"]])
        return st, r
    m.reg.request = forged
    t_ok = m.list_mono
    clk.mono += 31
    m._revocations_step()                                        # the 429
    m._revocations_step()                                        # the wait=0 fetch: a list that doesn't verify
    assert m.rev_fallbacks == 1 and m.list_mono == t_ok and m.host.ev("revocation_list_refused")
    m.reg.request = real
    clk.mono += 31
    m._revocations_step()                                        # the wait=0 fetch, verified (30 s after the last)
    assert m.rev_fallbacks == 2 and m.list_mono == clk.mono


# ---- (b) Retry-After and the curve -----------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["429", "429h"], ids=["details", "header"])
@pytest.mark.parametrize("ra", [20, 45, 120])
def test_a_retry_after_holds_the_long_poll_back_at_least_that_long(nodes, clk, monkeypatch, ra, kind):  # noqa: F811
    for seed in range(5):
        monkeypatch.setattr(ipc.random, "uniform", random.Random(seed).uniform)
        m = _cell(nodes, clk, name=f"c{seed}")
        o = Registry(m, clk, [(kind, ra)])
        drive(m, clk, 600, m._revocations_step)
        ts = [t for t, _ in o.polls()]
        assert len(ts) >= 3 and all(b - a >= ra for a, b in zip(ts, ts[1:])), (seed, ra, ts[:6])
        assert all(b - a <= max(ra * 1.5, 30.0) + 1e-6 for a, b in zip(ts, ts[1:]))
        o.m.reg.request = o.real


def test_without_a_retry_after_the_wait_grows_on_the_full_jitter_curve(nodes, clk, monkeypatch):  # noqa: F811
    """At the top of each random range: 5, 10, 20, 30, 30 s (never below poll_floor_s 5 s); full jitter spreads cells
    over the range; one answer starts the curve over."""
    monkeypatch.setattr(ipc.random, "uniform", lambda lo, hi: hi)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)] * 6 + [200] + [("429",)] * 3, hold=0)
    drive(m, clk, 200, m._revocations_step)
    ts = [t for t, _ in o.polls()]
    assert [round(b - a, 6) for a, b in zip(ts, ts[1:6])] == [5.0, 10.0, 20.0, 30.0, 30.0]
    after = [round(b - a, 6) for a, b in zip(ts[6:], ts[7:10])]
    assert after[0] == 5.0 and after[1:] == [5.0, 10.0]           # the 200 answered at once (floor), then from 5 s
    spread = set()
    for seed in range(20):
        b = ipc.MeshPollBackoff(5.0, 30.0, 5.0, clock=lambda: 0.0, rand=random.Random(seed).uniform)
        w = [b.refused() for _ in range(6)]
        assert all(5.0 <= x <= 30.0 for x in w)
        spread.add(round(w[-1], 1))
    assert len(spread) > 15


def test_the_curve_is_the_warming_gates_own():
    """Reuse, not a copy: MeshPollBackoff and MeshWarmGate draw the same full-jitter range for the same step."""
    seen = []
    rand = lambda lo, hi: seen.append((lo, hi)) or hi  # noqa: E731
    g = ipc.MeshWarmGate(5.0, 30.0, clock=lambda: 0.0, rand=rand)
    b = ipc.MeshPollBackoff(5.0, 30.0, 0.0, clock=lambda: 0.0, rand=rand)
    for _ in range(5):
        g.until = 0.0
        assert g.warming() == b.refused()
    assert seen[0::2] == seen[1::2]


# ---- (c) peers -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("ra", [None, 20])
def test_peers_429s_back_off_the_same_way_without_a_wait0_fetch(nodes, clk, monkeypatch, ra):  # noqa: F811
    monkeypatch.setattr(ipc.random, "uniform", random.Random(3).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429", ra)] if ra else [("429",)], route="peers")
    drive(m, clk, 600, m._peers_step)
    ts = [t for t, _ in o.polls()]
    d = [b - a for a, b in zip(ts, ts[1:])]
    assert min(d) >= (ra or 5.0) and max(d) <= max(1.5 * (ra or 0), 30.0) + 1e-6
    assert len(ts) <= 600 / 5.0 / 2, len(ts)                     # before: one every 5 s (120); now ~1 per 15 s
    assert not o.zero("peers") and not o.zero("revocations") and m.rev_fallbacks == 0


# ---- no 429: as before -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("route", ["revocations", "peers"])
def test_without_429s_the_long_poll_rearms_at_once_after_an_answer(nodes, clk, route):  # noqa: F811
    m = _cell(nodes, clk)
    o = Registry(m, clk, [200], route=route, rng=random.Random(1), hold=25.0)
    step = m._revocations_step if route == "revocations" else m._peers_step
    starts, ends = [], []
    for _ in range(40):
        starts.append(clk.mono)
        w = step()
        ends.append(clk.mono)
        if ends[-1] - starts[-1] >= 5.0:
            assert w == 0.0                                       # held >= poll_floor_s: the next poll goes now
        else:
            assert w == pytest.approx(5.0 - (ends[-1] - starts[-1]))   # a registry that didn't hold: the floor
        clk.mono += w
    assert len(o.polls()) == 40 and not o.zero(route)
    assert m.rev_backoff.steps == 0 and m.peers_backoff.steps == 0


# ---- any mix ---------------------------------------------------------------------------------------------------------
ALPHABET = (200, "429", "429ra", 500, 502, 503, 0)


def _random_answers(seed):
    """Runs of random answers, random lengths (1 to 80: long refusal stretches included), any order."""
    r = random.Random(seed)
    seq = []
    while len(seq) < 400:
        a = r.choice(ALPHABET)
        if a == "429":
            a = ("429",)
        elif a == "429ra":
            a = ("429", r.choice((1, 5, 20, 45, 120, 300)))
        seq += [a] * r.choice((1, 1, 2, 3, 5, 10, 40, 80))
    return seq


def _one(nodes, clk, monkeypatch, seed):  # noqa: F811
    monkeypatch.setattr(ipc.random, "uniform", random.Random(10_000 + seed).uniform)
    m = _cell(nodes, clk, name=f"r{seed}")
    seq = _random_answers(seed)
    o = Registry(m, clk, seq, rng=random.Random(seed), lat=random.Random(seed).uniform(0.0, 3.0))
    start, fresh = clk.mono, []
    end, idle = clk.mono + 1800, 0
    _watch(m, fresh)
    while clk.mono < end:
        t0 = clk.mono
        _refresh(m)
        w = m._revocations_step()
        assert w is not None and w >= 0.0
        idle = idle + 1 if (w < 1e-3 and clk.mono == t0) else 0
        assert idle < 3, (seed, "spin", w)
        clk.mono += w
    o.m.reg.request = o.real
    spans = o.spans + ([(o.fail_since, clk.mono)] if o.fail_since is not None else [])
    return m, o, start, [t for t in fresh if t > start], spans, seq


def test_any_mix_of_long_poll_answers_keeps_both_bounds(nodes, clk, monkeypatch):  # noqa: F811
    """80 random answer sequences over {200, 429, 429 with Retry-After 1..300 s, 500, 502, 503, status 0}, 30 minutes
    each: the answered wait=0 fetches are never closer than 30 s, never for a list younger than 20 s, every gap between
    fresh lists is <= 60 s, not counting the time the registry was failing (a 500, 502, 503 or no answer at all
    until its next 200 or 429: away, where §4.7's fail-closed bound takes over)."""
    worst, held, fallbacks, bad, rl, spacing, raw, reals = 0.0, 0, 0, [], 0, float("inf"), 0.0, 0
    for seed in range(80):
        m, o, start, fresh, closed, seq = _one(nodes, clk, monkeypatch, seed)
        fb = o.fallbacks
        if not _spaced(fb) or (o.fallback_ages and min(o.fallback_ages) < AGE - 1e-9):
            bad.append((seed, "fallback", fb[:5], o.fallback_ages[:5]))
        fallbacks += m.rev_fallbacks
        reals += o.real_calls
        rl += sum(1 for _t, st in o.polls() if st == 429)
        spacing = min([spacing] + [b - a for a, b in zip(fb, fb[1:])])
        pts = [start] + fresh + [clk.mono]
        for a, b in zip(pts, pts[1:]):
            excused = sum(max(0.0, min(b, y) - max(a, x)) for x, y in closed)
            if excused:
                held += 1
            worst, raw = max(worst, b - a - excused), max(raw, b - a)
            if b - a - excused > LIMIT:
                bad.append((seed, "gap", round(a - start, 1), round(b - a, 1), round(excused, 1)))
    assert not bad, bad[:5]
    assert worst <= LIMIT
    print(f"\n80 seeds x 30 min: long-poll 429s {rl}; wait=0 fetches {fallbacks}, closest pair {spacing:.1f} s; "
          f"worst gap {worst:.1f} s outside the registry's failing time (raw {raw:.1f} s); gaps that overlap "
          f"failing time {held}; real registry round trips through the fake {reals}")


# ---- the fetch refused at random (review S1) -------------------------------------------------------------------------
def _bound_holds(k, ra_max):
    """When the docstring's arithmetic promises <= 60 s: k <= 2 refusals in a row, each at most 1 s, waits of 2..8 s
    (no Retry-After, or one <= 5 s: 1.5 R <= 8)."""
    return (ra_max is None or ra_max <= 5) and k <= 2


def test_fetches_refused_at_random_keep_the_bound_and_a_bounded_rate(nodes, clk, monkeypatch):  # noqa: F811
    """40 seeds x 20 min per refusal rate (10/20/30 %; half the runs' refusals without a Retry-After, the rest with
    1, 2 or 5 s): long-polls answered 429 (now and then 200 or a 429 with a Retry-After), the wait=0 fetch refused
    at random (429 or 500).
    Every gap between fresh lists whose refusals the arithmetic covers (_bound_holds) is <= 60 s; any two fetches
    are >= 2 s apart, answered ones >= 30 s."""
    stats = {"gaps": 0, "covered": 0, "worst_covered": 0.0, "beyond": 0, "worst_beyond": 0.0, "fetches": 0,
             "refused": 0, "min_gap": float("inf")}
    bad, n = [], 0
    for p in (0.1, 0.2, 0.3):
        for seed in range(40):
            ra = None if seed % 2 == 0 else (1, 2, 5)[(seed // 2) % 3]
            n += 1
            monkeypatch.setattr(ipc.random, "uniform", random.Random(n).uniform)
            m = _cell(nodes, clk, name=f"x{n}")
            lp = random.Random(1000 + n)
            answers = [lp.choice([("429",)] * 6 + [("429", 20), 200]) for _ in range(2000)]

            def refuse(r, p=p, ra=ra):
                if r.random() >= p:
                    return None
                return ("429", ra) if r.random() < 0.7 else ("500",)
            o = Registry(m, clk, answers, rng=random.Random(n), lat=random.Random(n).uniform(0.0, 3.0),
                         refuse=refuse, rlat=random.Random(-n).uniform(0.0, 1.0))
            start, fresh = clk.mono, []
            drive(m, clk, 1200, m._revocations_step, fresh)
            o.m.reg.request = o.real
            fb = o.fb
            d = [b["t"] - a["t"] for a, b in zip(fb, fb[1:])]
            ok_t = o.answered()
            if (d and min(d) < MIN_GAP - 1e-9) or not _spaced(ok_t):
                bad.append((n, "rate", min(d), [round(b - a, 1) for a, b in zip(ok_t, ok_t[1:])][:5]))
            stats["fetches"] += len(fb)
            stats["refused"] += sum(1 for f in fb if not f["ok"])
            stats["min_gap"] = min([stats["min_gap"]] + d)
            pts = [start] + [t for t in fresh if t > start] + [clk.mono]
            for a, b in zip(pts, pts[1:]):
                inside = [f for f in fb if a <= f["t"] < b and not f["ok"]]
                ras = [f["ra"] for f in inside if f["ra"] is not None]
                stats["gaps"] += 1
                if _bound_holds(len(inside), max(ras) if ras else None):
                    stats["covered"] += 1
                    stats["worst_covered"] = max(stats["worst_covered"], b - a)
                    if b - a > LIMIT:
                        bad.append((n, p, ra, "gap", round(b - a, 1), len(inside), ras,
                                    [(round(t - a, 1), r, w, st) for t, r, w, st in o.calls if a <= t <= b]))
                else:
                    stats["beyond"] += 1
                    stats["worst_beyond"] = max(stats["worst_beyond"], b - a)
    assert not bad, "\n".join(map(str, bad[:5]))
    assert stats["worst_covered"] <= LIMIT and stats["refused"] > 1000
    print(f"\nrefused at random, {n} runs x 20 min: {stats}")


def test_the_first_retries_spread_over_2_to_8_s():
    """Review n3: cells behind one NAT refused at once don't all come back in one 2-s window."""
    w = [ipc.mesh_rev_retry_wait(random.Random(seed).uniform, 1) for seed in range(200)]
    assert min(w) >= 2.0 and max(w) <= 8.0 and max(w) - min(w) > 5.0
    assert sum(1 for x in w if x > 5.0) > 50
    assert all(2.0 <= ipc.mesh_rev_retry_wait(random.Random(k).uniform, 4) <= 8.0 for k in range(50))
    assert max(ipc.mesh_rev_retry_wait(random.Random(k).uniform, 12) for k in range(200)) > 20.0


# ---- review B1, n1, n2, n4 of #2842: the request deadline ------------------------------------------------------------
def _cert_in_process(crt, key):
    """A throwaway self-signed P-256 certificate for 127.0.0.1 made now with `cryptography` (False when it isn't
    importable). Nothing is embedded in the tree: the key exists only in this test's tmp_path."""
    try:
        import datetime
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        return False
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k.public_key()), critical=False)
            .sign(k, hashes.SHA256()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return True


def _cert(tmp_path):
    """A certificate and key for a loopback TLS server, made at test time into tmp_path: in-process with
    `cryptography` (a dependency of the collector), else with `openssl` on PATH; skipped only without both."""
    import shutil
    import subprocess
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    if _cert_in_process(crt, key):
        return str(crt), str(key)
    if not shutil.which("openssl"):
        pytest.skip("neither the cryptography package nor openssl: no test certificate")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    return str(crt), str(key)


class RawTls:
    """A loopback TLS server that records every raw byte the client sends (TLS records, or anything else). After
    the handshake it reads slowly (`drip` s per 16 KiB) or not at all (`read=False`: it then holds the connection
    `hold` s), and never answers. A test that asserts a cut holds it CUT_HOLD_S, so a cut that wakes nothing shows as
    a failure, never as a pass when the server lets go (#2846, Win11)."""

    def __init__(self, tmp_path, drip=0.004, read=True, handshake=True, hold=3.0, answer=None):
        import ssl
        crt, key = _cert(tmp_path)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(crt, key)
        self.crt, self.drip, self.read, self.handshake, self.hold = crt, drip, read, handshake, hold
        self.answer = answer   # bytes sent (inside TLS) once the request's headers are in; then it holds
        self.raw, self.done, self.hs_at, self.hs_len = bytearray(), threading.Event(), None, 0
        self.srv = Listener()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        import ssl
        try:
            c, _a = self.srv.accept()
        except OSError:
            return
        c.settimeout(5.0)
        try:
            if self.handshake:
                inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                obj = self.ctx.wrap_bio(inc, out, server_side=True)
                while True:
                    try:
                        obj.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        c.sendall(out.read())
                        d = c.recv(65536)
                        if not d:
                            return
                        self.raw += d
                        inc.write(d)
                c.sendall(out.read())
                self.hs_at, self.hs_len = time.monotonic(), len(self.raw)
                if self.answer is not None:
                    got = b""
                    while b"\r\n\r\n" not in got:
                        d = c.recv(65536)
                        if not d:
                            return
                        inc.write(d)
                        try:
                            got += obj.read(65536)
                        except ssl.SSLWantReadError:
                            pass
                    obj.write(self.answer)
                    c.sendall(out.read())
                    time.sleep(self.hold)
                    return
            while self.read:
                d = c.recv(16384)
                if not d:
                    break
                self.raw += d
                time.sleep(self.drip)
            if not self.read:
                time.sleep(self.hold)
        except OSError:
            pass
        finally:
            self.done.set()
            c.close()

    @property
    def app_records(self):
        """Application-data records (type 23) the client sent after the handshake."""
        raw, i, n = bytes(self.raw), self.hs_len, 0
        while i + 5 <= len(raw):
            n += raw[i] == 23
            i += 5 + int.from_bytes(raw[i + 3:i + 5], "big")
        return n

    def registry(self):
        import ssl
        r = ipc.MeshRegistry(f"https://127.0.0.1:{self.port}")
        r.ctx = ssl.create_default_context(cafile=self.crt)
        return r

    def close(self):
        self.srv.close()


def _tls_records_only(raw):
    """Every byte the client sent is inside a TLS record (a cut may end the last one early): no plaintext."""
    i = 0
    while i < len(raw):
        head = raw[i:i + 5]
        if len(head) < 5:                                            # a record header cut short
            return head[0] in (20, 21, 22, 23)
        typ, major, ln = head[0], head[1], int.from_bytes(head[3:5], "big")
        if typ not in (20, 21, 22, 23) or major != 3 or ln > 16384 + 2048:
            return False
        i += 5 + ln
    return True


def test_a_deadline_mid_request_never_puts_the_request_on_the_wire_in_cleartext(tmp_path, monkeypatch):
    """Review B1: the request goes out exactly inside the window between "the timer fired" and "the connection is
    cut", by events, not by sleeps (delta review S3: no dependence on how long the handshake or the scheduler take).
    The cut (ipc.mesh_cut_socket, on every platform: the win32 abortive close too) and the base shutdown (the old
    SSLSocket.shutdown path, so the B1 regression stays red) each say the cut started, then wait (at most 10 s)
    until the request has been sent; the request (putrequest) waits (at most 10 s) until the cut started. Before,
    the timer called SSLSocket.shutdown, which drops TLS first (`_sslobj = None`): the request line and headers, the
    bearer among them, went out in cleartext. Now the timer cuts a plain duplicate of the TCP socket under TLS: only
    TLS records reach the server. Review n6: the handshake must have finished and the request must have gone out (an
    application-data record), else it retries with a longer deadline; on a host where that never happens it skips
    (never on Linux, where that would mean the test broke: it fails)."""
    import http.client
    real_shut, real_put, real_cut = socket.socket.shutdown, http.client.HTTPConnection.putrequest, ipc.mesh_cut_socket
    real_send = http.client.HTTPConnection.send
    for deadline in (0.3, 0.8, 2.0):
        cut_started, sent, handed = threading.Event(), threading.Event(), []

        def slow_shut(sock, how, cut_started=cut_started, sent=sent):
            cut_started.set()
            sent.wait(10.0)
            return real_shut(sock, how)

        def slow_cut(sock, cut_started=cut_started, sent=sent, handed=handed):
            handed.append(type(sock))   # delta review S5: the plain duplicate, never the TLS socket; on the timer's
            assert type(sock) is socket.socket   # thread an assert alone fails nothing, so it is checked below too
            cut_started.set()
            sent.wait(10.0)
            return real_cut(sock)

        def slow_put(self, *a, cut_started=cut_started, **kw):
            cut_started.wait(10.0)
            return real_put(self, *a, **kw)

        def send(self, data, sent=sent):
            try:
                return real_send(self, data)
            finally:
                sent.set()
        monkeypatch.setattr(socket.socket, "shutdown", slow_shut)
        monkeypatch.setattr(ipc, "mesh_cut_socket", slow_cut)
        monkeypatch.setattr(http.client.HTTPConnection, "putrequest", slow_put)
        monkeypatch.setattr(http.client.HTTPConnection, "send", send)
        srv = RawTls(tmp_path)
        try:
            r = srv.registry()
            st, body = r.request("POST", "/x", body={"pad": "A" * 100_000}, bearer="SECRET-BEARER-TOKEN",
                                 timeout=30.0, deadline=deadline)
            cut = r.take_cut()
            srv.done.wait(10)
        finally:
            monkeypatch.undo()
            srv.close()
        assert all(t is socket.socket for t in handed), handed   # S5: a TLS socket handed to the cut is caught
        raw = bytes(srv.raw)
        assert b"SECRET-BEARER" not in raw and b"Authorization" not in raw and b"AAAAAAAAAAAAAAAA" not in raw
        assert _tls_records_only(raw)
        if srv.hs_at is not None and srv.app_records > 0:            # the race was really run
            assert (st, body) == (0, None) and cut and handed   # S5: the cut went through mesh_cut_socket
            return
    if sys.platform.startswith("linux"):
        pytest.fail("no handshake-then-request inside the window on Linux: the test no longer tests anything")
    pytest.skip("the TLS handshake never finished inside the deadline on this host: nothing was tested")


def test_a_deadline_mid_read_raises_nothing_and_the_loop_survives_any_error(tmp_path, nodes, clk,  # noqa: F811
                                                                           monkeypatch):
    """Review B1: the cut lands while the answer is awaited: status 0, no exception. And whatever one call raises
    (a ValueError from a socket closed under a read, anything), the revocations loop logs it and goes on."""
    srv = RawTls(tmp_path, read=False, hold=CUT_HOLD_S)
    try:
        r = srv.registry()
        t0 = time.monotonic()
        assert r.request("GET", "/x", bearer="t", timeout=30.0, deadline=0.3) == (0, None)
        assert time.monotonic() - t0 < 3.0 and r.take_cut()
    finally:
        srv.close()
    import http.client

    def boom(self):
        raise ValueError("I/O operation on closed file")
    srv2 = RawTls(tmp_path)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(http.client.HTTPConnection, "getresponse", boom)
            assert srv2.registry().request("GET", "/x", timeout=30.0, deadline=5.0) == (0, None)
    finally:
        srv2.close()
    m = _cell(nodes, clk)
    calls = []

    def step():
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("I/O operation on closed file")
        m.stopped = True
        return 0.0
    m._revocations_step = step
    m._sleep = lambda s, wake=None: None
    m._revocations_loop()                                            # returns: it did not die on the first error
    assert len(calls) == 2 and m.host.ev("revocations_loop_error")


def test_the_deadline_covers_the_tls_handshake(tmp_path):
    """Review n1: a server that accepts and then trickles one byte of a TLS record every 0.1 s keeps every socket
    operation under its own timeout; the deadline still cuts the whole request at 0.3 s (before: up to the
    timeout once for the connect and again for each handshake read)."""
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    stop = threading.Event()

    def trickle():
        try:
            c, _a = srv.accept()
        except OSError:
            return
        try:
            for b in b"\x16\x03\x03\x40\x00" + b"\x02" * 60:
                if stop.is_set():
                    break
                c.sendall(bytes([b]))
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            c.close()
    threading.Thread(target=trickle, daemon=True).start()
    try:
        import ssl
        r = ipc.MeshRegistry(f"https://127.0.0.1:{srv.getsockname()[1]}")
        r.ctx = ssl._create_unverified_context()
        t0 = time.monotonic()
        assert r.request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None)   # only the timer can end it
        assert time.monotonic() - t0 < 2.0 and r.take_cut()
    finally:
        stop.set()
        srv.close()


def test_a_timer_that_cant_start_fails_the_request_before_anything_is_sent(tmp_path, monkeypatch):
    """Review n4: Timer.start() raising RuntimeError (no thread to be had) fails the call closed: status 0, nothing
    sent past the TCP connect."""
    def no_thread(self):
        raise RuntimeError("can't start new thread")
    srv = RawTls(tmp_path)
    try:
        r = srv.registry()
        monkeypatch.setattr(threading.Timer, "start", no_thread)
        assert r.request("GET", "/x", bearer="SECRET", timeout=30.0, deadline=5.0) == (0, None)
        monkeypatch.undo()
        srv.done.wait(10)
        assert srv.raw == b"" and r.take_cut()
    finally:
        srv.close()


def test_a_fetch_cut_at_its_deadline_never_closes_the_warming_gate(nodes, clk):  # noqa: F811
    """Review n2: two fetches in a row cut at their deadline are slow answers, not "no answer at all": the gate stays
    open for every other registry call; each counts as a refused fetch (its 2..8 s retry)."""
    m = _cell(nodes, clk)
    Registry(m, clk, [("429",)])

    def cut(method, path, **kw):
        m.reg._tl.cut = True
        return 0, None
    m.reg.request = cut
    m.rev_backoff.refused()
    for _ in range(3):
        m.rev_fb_retry_at = 0.0
        m.rev_fb_ok = (float("-inf"), float("-inf"))
        clk.mono += 31
        assert m._revocations_fallback() is True
    assert m.warm.unreach == 0 and not m.warm.waiting() and m.rev_fb_refused == 3


def test_without_a_duplicate_socket_the_request_keeps_its_per_operation_timeouts(tmp_path, monkeypatch):
    """Review n7: dup() failing: no timer at all (the per-operation timeouts only, each held to the deadline), and a
    failure then is no "no answer" for the warming gate (take_cut); no timer thread is left behind (review n5:
    cancel + join)."""
    def no_dup(self):
        raise OSError("no dup here")
    srv = RawTls(tmp_path, read=False)
    try:
        r = srv.registry()
        monkeypatch.setattr(socket.socket, "dup", no_dup)
        t0 = time.monotonic()
        assert r.request("GET", "/x", timeout=30.0, deadline=0.2) == (0, None)
        assert time.monotonic() - t0 < 3.0 and r.take_cut()          # each operation held to 0.2 s, not 30 s
    finally:
        monkeypatch.undo()
        srv.close()
    srv2 = RawTls(tmp_path, read=False)
    try:
        # #3208: snapshot live Timers before the request so an unrelated daemon Timer from another test on the same
        # xdist worker cannot trip the assertion while still verifying this request leaks zero Timers.
        before_timers = {id(t) for t in threading.enumerate() if isinstance(t, threading.Timer)}
        assert srv2.registry().request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None)
        assert not [t for t in threading.enumerate()
                    if isinstance(t, threading.Timer) and t.is_alive() and id(t) not in before_timers]
    finally:
        srv2.close()


# ---- review S4, n8 of #2842: an error in a loop turn -----------------------------------------------------------
def test_a_list_this_proxy_fails_on_never_breaks_the_30s_spacing(nodes, clk, monkeypatch):  # noqa: F811
    """Review S4: every list applied raises (a client bug on a signed list), the long-poll refused, ten minutes: the
    wait=0 fetch is still spaced 30 s (before: the loop caught it, slept 5 s and fetched again, ~10/min), and the
    loop's own error backoff (5 s doubling to 60 s) and its log (once per doubling) stay bounded."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(9).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [("429",)])

    def broken(lists):
        raise RuntimeError("a list this proxy can't handle")
    m.apply_lists = broken
    drive(m, clk, 600, m._revocations_turn)
    ok = o.answered()
    assert _spaced(ok) and len(ok) <= 600 / EVERY + 1, [round(b - a, 1) for a, b in zip(ok, ok[1:])]
    errs = m.host.ev("revocations_loop_error")              # one per failing fetch: as rare as the fetches
    assert 1 <= len(errs) <= len(ok) and all(e["count"] == 1 for e in errs)


@pytest.mark.parametrize("route", ["revocations", "peers"])
def test_a_loop_turn_that_keeps_raising_backs_off_to_60s_and_a_clean_turn_resets(nodes, clk, monkeypatch,  # noqa: F811
                                                                               route):
    """Review S4: a long-poll answered at once whose handling raises every time: the loop backs off on its own curve
    (full jitter 5 s doubling to 60 s), not every 5 s (120 in 10 min), logs once per doubling, and one clean turn
    starts the curve over."""
    monkeypatch.setattr(ipc.random, "uniform", random.Random(5).uniform)
    m = _cell(nodes, clk)
    o = Registry(m, clk, [200], route=route, hold=0)
    if route == "revocations":
        real = m.apply_lists
        m.apply_lists = lambda lists: (_ for _ in ()).throw(RuntimeError("boom"))
        turn, errs, kind = m._revocations_turn, m.rev_errs, "revocations_loop_error"
    else:
        real = m.poll_peers

        def bad(*a, **kw):
            real(*a, **kw)
            raise RuntimeError("boom")
        m.poll_peers = bad
        turn, errs, kind = m._peers_turn, m.peers_errs, "peers_loop_error"
    drive(m, clk, 600, turn)
    n = len(o.polls())
    assert 10 <= n <= 30, n                                          # mean ~30 s at the cap
    ev = m.host.ev(kind)
    assert [e["count"] for e in ev] == [2 ** k for k in range(len(ev))] and len(ev) <= 6
    assert errs.steps == n
    if route == "revocations":
        m.apply_lists = real
    else:
        m.poll_peers = real
    clk.mono += errs.remaining()
    turn()
    assert errs.steps == 0


def test_a_timer_already_firing_finishes_before_its_socket_is_closed(tmp_path, monkeypatch):
    """Review n5: the request ends (here its own 0.4 s read timeout) while the deadline's timer is already firing
    (slowed 0.3 s): cancel() can't stop it, so the request waits for it (join) before closing the duplicate socket,
    and the timer never shuts a closed descriptor or one whose number was reused meanwhile."""
    real, seen = ipc.mesh_shut_socket, []

    def slow(mc):
        time.sleep(0.3)
        seen.append(mc.dup.fileno())
        return real(mc)
    monkeypatch.setattr(ipc, "mesh_shut_socket", slow)
    srv = RawTls(tmp_path, read=False)
    try:
        assert srv.registry().request("GET", "/x", timeout=0.4, deadline=0.3) == (0, None)
        assert seen and seen[0] != -1                                 # still open when the timer shut it
    finally:
        srv.close()


class _Recording:
    """A TLS context stand-in: wraps like the real one and records each TLS socket's per-operation timeout."""

    def __init__(self, ctx):
        self.ctx, self.timeouts = ctx, []

    def wrap_socket(self, sock, *a, **kw):
        t = self.ctx.wrap_socket(sock, *a, **kw)
        self.timeouts.append(t.gettimeout())
        return t


def test_with_the_deadline_timer_armed_tls_is_held_to_the_deadline_plus_the_grace(tmp_path, monkeypatch):
    """#2842 follow-up (Win11): the socket kept a per-operation timeout as long as the deadline, so it
    raced the timer and, at Windows' 15.6 ms ticks, sometimes won: a plain timeout, take_cut() False. Now each
    operation is held to the time left + MESH_CUT_GRACE_S: longer than the deadline (the timer cuts first), never the
    caller's whole timeout (a cut that wakes nothing still ends near the deadline: #2846)."""
    srv = RawTls(tmp_path, read=False, hold=CUT_HOLD_S)
    try:
        r = srv.registry()
        r.ctx = _Recording(r.ctx)
        assert r.request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None) and r.take_cut()
        # (+1e-6: Win11's clock tick and the float sum put it 1e-9 over: 1.300000001)
        assert len(r.ctx.timeouts) == 1 and 0.3 < r.ctx.timeouts[0] <= 0.3 + ipc.MESH_CUT_GRACE_S + 1e-6
    finally:
        srv.close()


def test_a_late_deadline_timer_still_ends_the_request_as_a_cut(tmp_path, monkeypatch):
    """The race itself, made to lose by construction: the timer fires 0.25 s after the deadline. Before, the
    deadline-long socket timeout ended the read first and cancel() stopped the timer: take_cut() False, so a
    timed-out fetch could count toward the warming gate (what Win11 showed at its 15.6 ms ticks). Now only the
    timer can end it."""
    class Late(threading.Timer):
        def __init__(self, interval, *a, **kw):
            super().__init__(interval + 0.25, *a, **kw)
    monkeypatch.setattr(ipc.threading, "Timer", Late)
    srv2 = RawTls(tmp_path, read=False, hold=CUT_HOLD_S)
    try:
        r2 = srv2.registry()
        t0 = time.monotonic()
        assert r2.request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None)
        assert time.monotonic() - t0 < 3.0 and r2.take_cut()        # ended by the (late) timer: a cut
    finally:
        srv2.close()


def test_without_a_duplicate_socket_tls_is_held_to_the_deadline(tmp_path, monkeypatch):
    """n7's path stays as it was: no timer, so every operation (the TLS ones too) is held to the deadline."""
    def no_dup(self):
        raise OSError("no dup here")
    srv = RawTls(tmp_path, read=False)
    try:
        r = srv.registry()
        r.ctx = _Recording(r.ctx)
        monkeypatch.setattr(socket.socket, "dup", no_dup)
        assert r.request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None)
        assert r.ctx.timeouts == [0.3]
    finally:
        monkeypatch.undo()
        srv.close()


def test_without_openssl_the_tls_tests_make_their_certificate_in_process(tmp_path, monkeypatch):
    """#2842 follow-up: native Windows has no `openssl` on PATH; the loopback TLS tests then make a throwaway
    certificate in-process with `cryptography` (into tmp_path only) instead of skipping, and it verifies for
    127.0.0.1. Nothing is embedded in the tree."""
    import shutil
    import subprocess
    pytest.importorskip("cryptography")
    monkeypatch.setattr(shutil, "which", lambda name, *a, **kw: None)

    def no_process(*a, **kw):
        raise AssertionError("no openssl here")
    monkeypatch.setattr(subprocess, "run", no_process)
    try:
        crt, key = _cert(tmp_path)
    except pytest.skip.Exception:
        pytest.fail("no in-process certificate: the TLS tests would skip without openssl")
    assert crt.startswith(str(tmp_path)) and key.startswith(str(tmp_path))
    assert open(crt).read().startswith("-----BEGIN CERTIFICATE-----")
    srv = RawTls(tmp_path, read=False, hold=CUT_HOLD_S)
    try:
        r = srv.registry()
        assert r.request("GET", "/x", timeout=30.0, deadline=0.3) == (0, None) and r.take_cut()
        assert srv.hs_at is not None                                  # the handshake verified and finished
    finally:
        srv.close()


def test_a_peers_backoff_about_to_end_still_waits_at_least_50_ms(nodes, clk):  # noqa: F811
    """As the revocations loop: a backoff with a few ms left never returns a ms-long wait (a coarse clock, as
    Windows' 15.6 ms one before Python 3.13, would turn that into a run of tiny sleeps): at least 50 ms."""
    m = _cell(nodes, clk)
    Registry(m, clk, [("429",)], route="peers")
    assert m._peers_step() >= 5.0                                     # the 429: its backoff
    clk.mono = m.peers_backoff.until - 0.001
    assert m._peers_step() == pytest.approx(ipc.MESH_REV_DUE_SLACK_S)


def test_a_cut_that_wakes_nothing_still_ends_the_request_near_the_deadline(tmp_path, monkeypatch):
    """#2846 (Win11: a shutdown wakes no blocked recv): with the cut made a no-op, a read the server never answers
    ends by its per-operation hold, the time left + MESH_CUT_GRACE_S, not at the caller's timeout (6 s here, 30 s on
    Win11 before); the timer did fire, so it still counts as a cut."""
    monkeypatch.setattr(ipc, "mesh_cut_socket", lambda sock: False)
    srv = RawTls(tmp_path, read=False, hold=CUT_HOLD_S)
    try:
        r = srv.registry()
        t0 = time.monotonic()
        assert r.request("GET", "/x", timeout=6.0, deadline=0.3) == (0, None)
        took = time.monotonic() - t0
        assert took <= 0.3 + ipc.MESH_CUT_GRACE_S + 0.7 and r.take_cut(), took
    finally:
        srv.close()


def test_on_windows_the_cut_is_an_abortive_close_of_the_duplicate(monkeypatch):
    """#2846: on win32 a shutdown wakes nothing; the cut sets SO_LINGER (1, 0) on the duplicate and closes it (a
    reset: the blocked call fails with WSAECONNABORTED)."""
    import struct

    class Dup:
        def __init__(self):
            self.calls = []

        def setsockopt(self, *a):
            self.calls.append(("setsockopt",) + a)

        def close(self):
            self.calls.append(("close",))
    d = Dup()
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    assert ipc.mesh_cut_socket(d) is True
    assert d.calls == [("setsockopt", socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0)), ("close",)]


def test_elsewhere_the_cut_is_a_shutdown_that_leaves_the_duplicate_open(monkeypatch):
    """#2846: off win32 the cut is the base-class shutdown of the duplicate (it wakes a blocked recv there); the
    duplicate stays open (the request's `finally` closes it) and the peer sees the connection end. The platform is
    set explicitly, so a Windows host runs this branch too (there it checks the peer side of the shutdown only)."""
    monkeypatch.setattr(ipc.sys, "platform", "linux")
    a, b = socket.socketpair()
    try:
        dup = a.dup()
        assert ipc.mesh_cut_socket(dup) is False and dup.fileno() != -1   # shut, not closed
        b.settimeout(2.0)
        assert b.recv(16) == b""                                          # the peer sees the connection end
        dup.close()
    finally:
        a.close()
        b.close()


def test_the_cut_and_the_request_close_the_duplicate_once(monkeypatch):
    """#2846: the timer's abortive close (win32) and the request's `finally` never both close the duplicate (no
    descriptor or handle closed twice, nor one reused meanwhile): one flag, under one lock."""
    class Dup:
        closes = 0

        def setsockopt(self, *a):
            pass

        def close(self):
            Dup.closes += 1
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    mc = ipc.MeshCut(Dup())
    mc.fire()
    mc.close()
    mc.fire()
    assert Dup.closes == 1 and mc.fired == [True] and mc.closed


def test_each_step_after_the_request_is_held_to_the_time_left(tmp_path, monkeypatch):
    """#2846 review nit: the hold is set again before getresponse and before the body read, each to the time left to
    the deadline + MESH_CUT_GRACE_S (not the value set before the request went out). The request is slowed 1 s
    (putrequest), the server answers the headers of a keep-alive response and then holds the body: three holds on
    the TLS socket after the handshake, each shorter than the one before by about the time spent."""
    import http.client
    import ssl
    seen, wrapped = [], []
    real_set, real_put = ssl.SSLSocket.settimeout, http.client.HTTPConnection.putrequest

    def rec(self, value):
        if wrapped:
            seen.append((time.monotonic(), value))
        return real_set(self, value)

    def slow_put(self, *a, **kw):
        time.sleep(1.0)
        return real_put(self, *a, **kw)
    monkeypatch.setattr(ssl.SSLSocket, "settimeout", rec)
    monkeypatch.setattr(http.client.HTTPConnection, "putrequest", slow_put)
    srv = RawTls(tmp_path, hold=CUT_HOLD_S,
                 answer=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
    try:
        r = srv.registry()

        class Mark(_Recording):
            def wrap_socket(self, sock, *a, **kw):
                t = super().wrap_socket(sock, *a, **kw)
                wrapped.append(True)
                return t
        r.ctx = Mark(r.ctx)
        t0 = time.monotonic()
        st, body = r.request("GET", "/x", timeout=30.0, deadline=3.0)   # cut mid-body: no answer (the status
        assert body is None and st in (0, 200) and r.take_cut()         # line had come: a bad answer upstream)
        assert time.monotonic() - t0 <= 3.0 + ipc.MESH_CUT_GRACE_S + 0.7
    finally:
        srv.close()
    assert len(seen) == 3, seen                                   # before the request, getresponse, the body read
    (t1, v1), (t2, v2), (_t3, v3) = seen
    assert v1 <= 3.0 + ipc.MESH_CUT_GRACE_S + 1e-6
    assert v2 <= v1 - 0.9 and v3 <= v2 + 1e-6                      # the 1 s spent sending is taken off
