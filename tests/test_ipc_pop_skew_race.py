"""A registry clock jump refuses several of a cell's calls at once with 401 pop_invalid (#3041's PoP clock offset).
Only the first refused call takes the new offset and decides; every other one finds the offset moved since its own
PoP was signed and retries once with the current one instead of recording a false own sign-in failure
(auth_error pop_invalid, the "this cell's own sign-in to the registry is failing" notice). At most one retry per
call, and a retry that is refused again records exactly as before.

Deterministic: every first try is signed with the old offset (a barrier holds all N until each has signed), and
the refusals are answered one after another (each waits until the previous call went on), never with sleeps."""
from __future__ import annotations

import email.utils
import http.server
import threading
import time
import types

import pytest

from tests.test_client_resilience_fixes import _make_mode, ipc  # noqa: F401
from tests.test_cli_mesh_registry import MESH

AHEAD = 600   # the registry's clock jumped this far ahead of ours (bounded: > notice threshold, < the 1 h cap)
WAIT = 10     # a safety net only: no test waits this long when it passes


def _signed_ok(signed):
    return abs(signed - AHEAD) <= 5


class _RaceReg:
    """A registry fake whose first try of each call is held until all N signed with the old offset, then refused in
    turn; a retry signed with the new offset is let in unless `refuse_retry` names the caller."""

    def __init__(self, n, refuse_retry=()):
        self.clock_offset_s = 0
        self.barrier = threading.Barrier(n)
        self.turn = [threading.Event() for _ in range(n + 1)]
        self.turn[0].set()
        self.refuse_retry = set(refuse_retry)
        self.lock = threading.Lock()
        self.calls = {k: [] for k in range(n)}
        self.tl = threading.local()

    def request(self, method, path, **kw):
        who = kw["headers"]["X-Who"]
        signed = self.clock_offset_s
        with self.lock:
            self.calls[who].append(signed)
            first = len(self.calls[who]) == 1
        self.tl.date = time.time() + AHEAD
        if first:
            self.barrier.wait(WAIT)                 # every call in flight, all signed with the old offset
            assert self.turn[who].wait(WAIT)        # ... and refused one after another
            return 401, {"error": {"code": "pop_invalid", "message": "timestamp skew"}}
        self.turn[who + 1].set()                    # this call went on: the next refusal may be answered
        if _signed_ok(signed) and who not in self.refuse_retry:
            return 200, {"ok": who}
        return 401, {"error": {"code": "pop_invalid", "message": "timestamp skew"}}

    def take_server_date(self):
        d, self.tl.date = getattr(self.tl, "date", None), None
        return d


def _race(ipc, n, call, turn):
    """Run call(k) for k in 0..n-1 at once; each one's end lets the next refusal go too (a call that raised)."""
    results = [None] * n

    def run(k):
        try:
            results[k] = ("ok", call(k))
        except ipc.MeshError as e:
            results[k] = ("err", e)
        finally:
            turn[k + 1].set()
    ths = [threading.Thread(target=run, args=(k,), daemon=True) for k in range(n)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(WAIT * 3)
        assert not t.is_alive()
    return results


def _behind_events(m):
    return [kw for ev, kw in m.host.events if ev == "mesh_clock_skew" and kw.get("code") == "behind"]


def _no_false_signin_failure(ipc, m):
    assert m.auth_error is None and m.auth_error_count == 0
    assert m.local_fault() is None
    assert not [k for k, _ in m.host.notices if k == "mesh-auth-failed"]
    assert not [s for s in m.said if "own sign-in to the registry is failing" in s]


@pytest.mark.parametrize("n", [2, 3])
def test_concurrent_pop_invalid_at_a_clock_jump_one_offset_change_others_retry_once(ipc, n):
    reg = _RaceReg(n)
    m = _make_mode(ipc, reg)
    res = _race(ipc, n, lambda k: m._call("GET", f"/meshes/{MESH}/peers", headers={"X-Who": k}), reg.turn)
    assert [r[0] for r in res] == ["ok"] * n, res
    assert [r[1] for r in res] == [(200, {"ok": k}) for k in range(n)]
    assert len(_behind_events(m)) == 1                       # exactly one offset change: the first call's
    assert abs(m.clock_offset_s - AHEAD) <= 1 and reg.clock_offset_s == m.clock_offset_s
    assert abs(m.server_ahead_s - AHEAD) <= 1                # kept from every answer, for the age of a copied command
    for k in range(n):                                       # each: the old offset, then one retry with the new one
        assert len(reg.calls[k]) == 2 and reg.calls[k][0] == 0 and _signed_ok(reg.calls[k][1]), reg.calls
    assert len([k for k, _ in m.host.notices if k == "mesh-clock-skew"]) == 1
    _no_false_signin_failure(ipc, m)


def test_a_racing_call_refused_again_after_its_retry_records_as_before(ipc):
    reg = _RaceReg(2, refuse_retry={1})
    m = _make_mode(ipc, reg)
    res = _race(ipc, 2, lambda k: m._call("GET", f"/meshes/{MESH}/peers", headers={"X-Who": k}), reg.turn)
    assert res[0] == ("ok", (200, {"ok": 0}))
    assert res[1][0] == "err" and res[1][1].code == "pop_invalid" and res[1][1].status == 401
    assert len(reg.calls[1]) == 2 and _signed_ok(reg.calls[1][1])    # one retry, with the current offset
    assert len(_behind_events(m)) == 1
    # the offset already aligns with the registry's Date: this refusal has another cause (#3041 n1), recorded so
    assert m.auth_error == "pop_invalid" and m.local_fault() == "mesh_auth_failed"
    assert any(k == "mesh-auth-failed" and "pop_invalid" in t for k, t in m.host.notices)


def test_a_call_retries_at_most_once_even_when_the_offset_keeps_moving(ipc):
    class _MovingReg:   # another call moves the offset after every request of this one
        def __init__(self):
            self.clock_offset_s = 0
            self.signed = []

        def request(self, method, path, **kw):
            self.signed.append(self.clock_offset_s)
            self.clock_offset_s += 100
            return 401, {"error": {"code": "pop_invalid", "message": "timestamp skew"}}

        def take_server_date(self):
            return time.time()

    reg = _MovingReg()
    m = _make_mode(ipc, reg)
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers")
    assert ei.value.code == "pop_invalid"
    assert reg.signed == [0, 100]                            # the first try and exactly one retry
    assert m.auth_error == "pop_invalid"   # the retry signed 100 s off: inside the registry's ±120 s, not the clock


def test_a_call_whose_offset_did_not_move_still_lets_the_skew_handler_decide(ipc):
    """No other call moved the offset: _handle_pop_clock_skew decides as before (here: no skew, no retry)."""
    class _Reg:
        clock_offset_s = 0

        def __init__(self):
            self.n = 0

        def request(self, method, path, **kw):
            self.n += 1
            return 401, {"error": {"code": "pop_invalid", "message": "bad sig"}}

        def take_server_date(self):
            return time.time()

    reg = _Reg()
    m = _make_mode(ipc, reg)
    with pytest.raises(ipc.MeshError):
        m._call("GET", f"/meshes/{MESH}/peers")
    assert reg.n == 1 and m.auth_error == "pop_invalid"


# --- the real MeshRegistry: the offset each PoP was signed with comes from the request itself ---------------------
def test_real_registry_three_calls_at_a_clock_jump(ipc):
    n = 3
    server_now = int(time.time()) + AHEAD
    turn = [threading.Event() for _ in range(n + 1)]
    turn[0].set()
    barrier = threading.Barrier(n)
    seen = {k: [] for k in range(n)}
    lock = threading.Lock()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            who = int(self.headers["X-Who"])
            ts = int(self.headers.get("A4sx-Mesh-PoP", "").split(".")[2])
            with lock:
                seen[who].append(ts)
                first = len(seen[who]) == 1
            if first:
                barrier.wait(WAIT)
                assert turn[who].wait(WAIT)
            else:
                turn[who + 1].set()
            ok = abs(ts - server_now) <= 120
            body = b'{"ok":true}' if ok else b'{"error":{"code":"pop_invalid","message":"timestamp skew"}}'
            self.send_response_only(200 if ok else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Date", email.utils.formatdate(server_now, usegmt=True))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        m = _make_mode(ipc, ipc.MeshRegistry(f"http://127.0.0.1:{srv.server_port}"))
        res = _race(ipc, n, lambda k: m._call("GET", f"/meshes/{MESH}/peers", headers={"X-Who": str(k)},
                                              timeout=WAIT), turn)
        assert [r[0] for r in res] == ["ok"] * n, res
        assert len(_behind_events(m)) == 1
        for k in range(n):
            assert len(seen[k]) == 2 and abs(seen[k][1] - server_now) <= 5, seen
        _no_false_signin_failure(ipc, m)
    finally:
        srv.shutdown()
        srv.server_close()


def test_real_registry_request_resets_the_signed_offset_of_an_earlier_request(ipc):
    """A PoP request whose offset was never taken (its transport failed), then one without a PoP on the same thread:
    the second answers None, never the first one's offset."""
    reg = ipc.MeshRegistry("http://127.0.0.1:9")
    reg.clock_offset_s = 420
    m = _make_mode(ipc, reg)
    assert reg.request("GET", "/x", pop=(m.ident, m.iid), timeout=2)[0] == 0
    assert reg.request("GET", "/x", timeout=2)[0] == 0
    assert reg.take_pop_offset() is None


def test_real_registry_take_pop_offset(ipc):
    reg = ipc.MeshRegistry("http://127.0.0.1:9")   # nothing listens: status 0, but the PoP was signed first
    reg.clock_offset_s = 420
    m = _make_mode(ipc, reg)
    assert reg.request("GET", "/x", pop=(m.ident, m.iid), timeout=2)[0] == 0
    assert reg.take_pop_offset() == 420 and reg.take_pop_offset() is None
    reg.request("GET", "/x", timeout=2)
    assert reg.take_pop_offset() is None


# --- the relay (_relay_ws signs its own PoP) ---------------------------------------------------------------------
def _relay_mode(ipc, monkeypatch, connect):
    m = _make_mode(ipc, types.SimpleNamespace(clock_offset_s=0))
    m.relay_claim = lambda: {"port": None}

    class _Conn:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            return "started"
    monkeypatch.setattr(ipc, "mesh_ws_connect", connect)
    monkeypatch.setattr(ipc, "MeshRelayConn", _Conn)
    return m


def _refusal(ipc):
    e = ipc.MeshError("pop_invalid", "timestamp skew")
    e.status, e.server_date = 401, time.time() + AHEAD
    return e


@pytest.mark.parametrize("n", [2, 3])
def test_relay_concurrent_pop_invalid_at_a_clock_jump(ipc, monkeypatch, n):
    turn = [threading.Event() for _ in range(n + 1)]
    turn[0].set()
    barrier = threading.Barrier(n)
    seen = {k: [] for k in range(n)}
    who_of = threading.local()

    def connect(reg, path, hdr, timeout, port=None):
        who = who_of.k
        signed = int(hdr["A4sx-Mesh-PoP"].split(".")[2]) - int(time.time())
        seen[who].append(signed)
        if len(seen[who]) == 1:
            barrier.wait(WAIT)
            assert turn[who].wait(WAIT)
            raise _refusal(ipc)
        turn[who + 1].set()
        if _signed_ok(signed):
            return object(), b""
        raise _refusal(ipc)

    m = _relay_mode(ipc, monkeypatch, connect)

    def call(k):
        who_of.k = k
        return m._relay_ws("op=listen")
    res = _race(ipc, n, call, turn)
    assert res == [("ok", "started")] * n
    assert len(_behind_events(m)) == 1
    for k in range(n):
        assert len(seen[k]) == 2 and abs(seen[k][0]) <= 1 and _signed_ok(seen[k][1]), seen
    _no_false_signin_failure(ipc, m)


def test_relay_retries_at_most_once_even_when_the_offset_keeps_moving(ipc, monkeypatch):
    signed = []

    def connect(reg, path, hdr, timeout, port=None):
        signed.append(m.clock_offset_s)
        m.clock_offset_s += 100   # another call moves it after every dial of this one
        e = ipc.MeshError("pop_invalid", "bad sig")
        e.status, e.server_date = 401, time.time()
        raise e
    m = _relay_mode(ipc, monkeypatch, connect)
    with pytest.raises(ipc.MeshError) as ei:
        m._relay_ws("op=listen")
    assert ei.value.code == "pop_invalid"
    assert signed == [0, 100]                                # the first dial and exactly one retry
    assert m.auth_error == "pop_invalid"   # the retry signed 100 s off: inside the registry's ±120 s, not the clock


# --- both refusals at the very same moment: the lock in _pop_skew_retry decides ---------------------------------
class _ProbeLock:
    """The mode's skew lock, telling when a second call has to wait for it."""

    def __init__(self, contended):
        self.lock, self.contended = threading.RLock(), contended

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.contended.set()
            self.lock.acquire()
        return self

    def __exit__(self, *a):
        self.lock.release()


def test_two_refusals_arriving_together_one_takes_the_offset_the_other_retries(ipc):
    """No turn-taking: both 401s are answered at once. The first call into _handle_pop_clock_skew holds there until
    the other call has either reached the handler too (no lock: it saw the offset unmoved) or waits for the lock."""
    n = 2
    reg = _RaceReg(n)
    for ev in reg.turn:
        ev.set()                                          # the barrier only: the refusals arrive together
    m = _make_mode(ipc, reg)
    other_went_on = threading.Event()
    m._pop_skew_lock = _ProbeLock(other_went_on)
    orig, inside, lock = m._handle_pop_clock_skew, [], threading.Lock()

    def handler(server_date):
        with lock:
            inside.append(threading.get_ident())
            first = len(inside) == 1
        if first:
            assert other_went_on.wait(WAIT)
        else:
            other_went_on.set()
        return orig(server_date)
    m._handle_pop_clock_skew = handler
    res = _race(ipc, n, lambda k: m._call("GET", f"/meshes/{MESH}/peers", headers={"X-Who": k}), reg.turn)
    assert [r[0] for r in res] == ["ok"] * n, res
    assert len(inside) == 1 and len(_behind_events(m)) == 1
    for k in range(n):
        assert len(reg.calls[k]) == 2 and reg.calls[k][0] == 0 and _signed_ok(reg.calls[k][1]), reg.calls
    _no_false_signin_failure(ipc, m)


# --- N1: a retry refused because the clock moved again goes through the normal decision, still no 3rd try -------
def test_a_retry_refused_after_the_clock_moved_again_is_the_clock_not_the_sign_in(ipc):
    """Two registry nodes whose clocks differ (a load balancer): the first answer says +600 s, the retry's says 0."""
    class _FlipReg:
        def __init__(self):
            self.clock_offset_s, self.signed, self.dates = 0, [], [time.time() + AHEAD, time.time()]

        def request(self, method, path, **kw):
            self.signed.append(self.clock_offset_s)
            self._date = self.dates[len(self.signed) - 1]
            return 401, {"error": {"code": "pop_invalid", "message": "timestamp skew"}}

        def take_server_date(self):
            return self._date

    reg = _FlipReg()
    m = _make_mode(ipc, reg)
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers")
    assert ei.value.code == "pop_invalid" and abs(ei.value.clock_skew_s) <= 1
    assert len(reg.signed) == 2 and reg.signed[0] == 0 and _signed_ok(reg.signed[1])   # at most one retry
    codes = [kw.get("code") for ev, kw in m.host.events if ev == "mesh_clock_skew"]
    assert codes == ["behind", "cleared"]               # the second Date went through _handle_pop_clock_skew
    assert m.clock_offset_s == 0 and reg.clock_offset_s == 0
    assert m.auth_error == "clock_skew" and m.local_fault() == "clock_skew"
    assert not [k for k, _ in m.host.notices if k == "mesh-auth-failed"]


def test_relay_retry_refused_after_the_clock_moved_again_is_the_clock_not_the_sign_in(ipc, monkeypatch):
    dates = [time.time() + AHEAD, time.time()]
    signed = []

    def connect(reg, path, hdr, timeout, port=None):
        signed.append(int(hdr["A4sx-Mesh-PoP"].split(".")[2]) - int(time.time()))
        e = ipc.MeshError("pop_invalid", "timestamp skew")
        e.status, e.server_date = 401, dates[len(signed) - 1]
        raise e
    m = _relay_mode(ipc, monkeypatch, connect)
    with pytest.raises(ipc.MeshError):
        m._relay_ws("op=listen")
    assert len(signed) == 2 and abs(signed[0]) <= 1 and _signed_ok(signed[1])
    codes = [kw.get("code") for ev, kw in m.host.events if ev == "mesh_clock_skew"]
    assert codes == ["behind", "cleared"]
    assert m.auth_error == "clock_skew"
    assert not [k for k, _ in m.host.notices if k == "mesh-auth-failed"]


# --- D1: inside the registry's ±120 s PoP window a refused retry is a real failure, never the clock's -------------
def test_a_retry_signed_100_s_off_and_refused_is_a_sign_in_failure_with_its_notice(ipc):
    """The retry is signed +600 s, the Date now says +500 s: 100 s off passes the registry's ±120 s (§4.3), so the
    refusal has another cause: recorded as pop_invalid, the sign-in-failing notice shown, never hidden as clock."""
    class _Reg:
        def __init__(self):
            self.clock_offset_s, self.signed, self.dates = 0, [], [time.time() + AHEAD, time.time() + AHEAD - 100]

        def request(self, method, path, **kw):
            self.signed.append(self.clock_offset_s)
            self._date = self.dates[len(self.signed) - 1]
            return 401, {"error": {"code": "pop_invalid", "message": "bad sig"}}

        def take_server_date(self):
            return self._date

    reg = _Reg()
    m = _make_mode(ipc, reg)
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers")
    assert ei.value.code == "pop_invalid" and getattr(ei.value, "clock_skew_s", None) is None
    assert len(reg.signed) == 2 and _signed_ok(reg.signed[1])                       # one retry, no third try
    assert m.auth_error == "pop_invalid" and m.local_fault() == "mesh_auth_failed"
    assert any(k == "mesh-auth-failed" and "pop_invalid" in t for k, t in m.host.notices)


# --- D2: two second refusals at the same moment: one handler call, one notice ------------------------------------
def test_two_retries_refused_together_after_the_clock_moved_again_one_handler_call_one_notice(ipc):
    """Both first tries are refused in turn (+600 s); both retries are refused at once with a Date of +1500 s. Only
    one of them may re-measure (_handle_pop_clock_skew under the lock); the other finds the offset already fitting."""
    n, again = 2, AHEAD + 900

    class _Reg(_RaceReg):
        def __init__(self):
            super().__init__(n)
            self.barrier2 = threading.Barrier(n)

        def request(self, method, path, **kw):
            who = kw["headers"]["X-Who"]
            if len(self.calls[who]) == 0:
                return super().request(method, path, **kw)
            with self.lock:
                self.calls[who].append(self.clock_offset_s)
            self.turn[who + 1].set()
            self.barrier2.wait(WAIT)                             # both retries in flight, refused together
            self.tl.date = time.time() + again
            return 401, {"error": {"code": "pop_invalid", "message": "timestamp skew"}}

    reg = _Reg()
    m = _make_mode(ipc, reg)
    other_went_on, armed = threading.Event(), threading.Event()

    class _ArmedProbe(_ProbeLock):
        def __enter__(self):
            if not self.lock.acquire(blocking=False):
                if armed.is_set():
                    self.contended.set()
                self.lock.acquire()
            return self
    m._pop_skew_lock = _ArmedProbe(other_went_on)
    orig, second, lock = m._handle_pop_clock_skew, [], threading.Lock()

    def handler(server_date):
        if server_date - time.time() > AHEAD + 300:              # a second refusal's Date
            armed.set()
            with lock:
                second.append(threading.get_ident())
                first = len(second) == 1
            if first:
                assert other_went_on.wait(WAIT)
            else:
                other_went_on.set()
        return orig(server_date)
    m._handle_pop_clock_skew = handler
    res = _race(ipc, n, lambda k: m._call("GET", f"/meshes/{MESH}/peers", headers={"X-Who": k}), reg.turn)
    assert [r[0] for r in res] == ["err"] * n, res
    for k in range(n):
        assert len(reg.calls[k]) == 2 and reg.calls[k][0] == 0 and _signed_ok(reg.calls[k][1]), reg.calls
    assert len(second) == 1                                      # one re-measure for the two second refusals
    skew = [kw.get("offset_s") for ev, kw in m.host.events if ev == "mesh_clock_skew"]
    assert len(skew) == 2 and abs(skew[1] - again) <= 1          # the first jump, then the one re-measure
    assert len([k for k, _ in m.host.notices if k == "mesh-clock-skew"]) == 2   # one notice per jump
    assert m.auth_error == "clock_skew"                          # signed 900 s off: outside ±120 s, the clock's
    assert not [k for k, _ in m.host.notices if k == "mesh-auth-failed"]
