"""Tests for cli/ipc_proxy.py Proxy._flows_state_notice delivery-confirmed marking and exponential backoff.

Mirrors PR #3772 in ipcproxy-go:
- Empty note_sock does not mark flows_bad_noticed; appearance delivers once and deduplicates.
- Definite delivery failure clears flows_bad_noticed and backs off 5s -> 10s -> 20s -> 40s -> 60s cap.
- Uncertain delivery failure keeps flows_bad_noticed set so notices are not spammed.
- Backoff resets immediately on state change, valid -> broken recovery, or note_sock appearing.
- Proxy.lock is never held across deliver(), and stale in-flight failures cannot clobber newer state.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from tests._builders import load_python_module
from tests._ipc_proxy_threads import stop_proxy_threads

ROOT = Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_flows_notice", cache=False)

ME = "I" + "m" * 43
_STUBS: list = []


@pytest.fixture(autouse=True)
def _stop_stub_loops():
    yield
    while _STUBS:
        left = stop_proxy_threads(_STUBS.pop())
        assert not left, f"stub proxy loops still running: {[t.name for t in left]}"


class FakeClock:
    def __init__(self, start: float = 10_000.0):
        self._lock = threading.Lock()
        self._now = float(start)

    def now(self) -> float:
        with self._lock:
            return self._now

    def advance(self, dt: float) -> float:
        with self._lock:
            self._now += float(dt)
            return self._now


def _make_proxy(tmp_path: Path, *, harness: str | None = None, note_sock: str | None = "/run/note.sock",
                clock: FakeClock | None = None):
    p = object.__new__(ipc.Proxy)
    _STUBS.append(p)
    p.id, p.aid, p.agent, p.island = ipc.proxy_id_of(ME), ME, "me", "isl"
    p.lock, p.log_lock, p.log_fh = threading.RLock(), threading.Lock(), None
    p.state = str(tmp_path)
    p.events = []
    p.event = lambda kind, **kw: p.events.append((kind, kw))
    p.links, p.dialing, p.routes, p.by_name, p.mirrors = {}, set(), {}, {}, {}
    p.conf = {"harness": harness} if harness else {}
    p.rate = ipc.rate_conf(None)
    p.harness_present = True
    p.note_sock = note_sock
    p.note_ino = None
    p.sender_dir = None
    p.flows_bad_noticed = None
    p._blocks_said, p._blocks_written = set(), None
    p._flows_bad_seq = 0
    p._flows_retry_state = None
    p._flows_retry_delay = 0.0
    p._flows_retry_at = None
    p._flows_retry_had_sock = False
    p._flows_now_fn = clock.now if clock is not None else None
    p.sync_mirrors = lambda: None
    p.seq_lock, p.seq_next, p.seq_hi = threading.Lock(), 0, -1
    p.sync_lock, p.sync_again, p.sync_wanted, p.sync_retry_at = threading.Lock(), False, threading.Event(), None
    p.zygote, p.zygote_fails, p.zygote_next = None, 0, 0.0
    p.mirror_fails, p.drain_queued, p.windows, p._flows_polled_at = {}, False, {}, float("-inf")
    p.pending_notices = []
    p.mdeliv, p.mdeliv_rid = {}, 0
    p.sup_abandon_lock = threading.Lock()
    p.sessions, p.sockdir = str(tmp_path / "sessions"), str(tmp_path / "socks")
    p._mine_keys = p._live_keys = None
    p.links_dirty = False
    tmp_path.mkdir(parents=True, exist_ok=True)
    flows_path = tmp_path / "flows.json"
    flows_path.write_text(json.dumps({"version": 1, "rev": 1, "flows": []}), encoding="utf-8")
    p.flows = ipc.FlowSource(p, path=str(flows_path))
    return p, flows_path


def _count_events(p, kind: str) -> int:
    return sum(1 for k, _ in p.events if k == kind)


def _wait_grok_queue(p, timeout: float = 5.0):
    q = getattr(p, "_grok_notice_q", None)
    if q is None:
        return
    end = time.monotonic() + timeout
    while q.unfinished_tasks > 0 and time.monotonic() < end:
        time.sleep(0.005)
    assert q.unfinished_tasks == 0, "grok notice worker did not settle"


def test_empty_note_sock_not_marked_then_delivers_once_when_bound(tmp_path):
    clk = FakeClock(10_000.0)
    p, _ = _make_proxy(tmp_path, note_sock="", clock=clk)
    p.flows.state = "invalid"
    sent = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        sent.append((label, sock, mode, text, nid))
        return True

    p.deliver = deliver

    # Repeated ticks while note_sock is empty or None must not deliver or mark noticed.
    for sock_val in ("", None, ""):
        p.note_sock = sock_val
        p._flows_state_notice()
        clk.advance(1.0)
    assert sent == []
    assert p.flows_bad_noticed is None
    assert _count_events(p, "flows_notice") == 0

    # Once note_sock appears, notice is immediately delivered once and deduplicated.
    p.note_sock = "/run/note.sock"
    p._flows_state_notice()
    assert len(sent) == 1
    assert sent[0][1] == "/run/note.sock"
    assert "not a valid flows document" in sent[0][3]
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 1

    # Subsequent calls (even far later) must not spam.
    for _ in range(5):
        clk.advance(60.0)
        p._flows_state_notice()
    assert len(sent) == 1
    assert _count_events(p, "flows_notice") == 1


def test_definite_failure_backoff_schedule_over_300_ticks(tmp_path):
    base = 10_000.0
    clk = FakeClock(base)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)
    p.flows.state = "invalid"

    attempt_offsets: list[int] = []
    should_succeed = False

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        attempt_offsets.append(int(round(clk.now() - base)))
        return should_succeed

    p.deliver = deliver

    # 300 1s ticks (t = base + 0 .. base + 299) under persistent definite failure.
    for tick in range(300):
        if tick > 0:
            clk.advance(1.0)
        p._flows_state_notice()
        assert p.flows_bad_noticed is None

    # Exact 5s -> 10s -> 20s -> 40s -> 60s (cap) schedule: 8 attempts, NOT 300.
    assert attempt_offsets == [0, 5, 15, 35, 75, 135, 195, 255]
    assert len(attempt_offsets) == 8
    assert _count_events(p, "flows_notice") == 0

    # Delivery recovers: still inside 60s cap until tick 315 (255 + 60).
    should_succeed = True
    for _ in range(15):   # advance from tick 299 to tick 314
        clk.advance(1.0)
        p._flows_state_notice()
    assert len(attempt_offsets) == 8
    assert p.flows_bad_noticed is None
    assert _count_events(p, "flows_notice") == 0

    # At tick 315 backoff expires: delivers once and stops.
    clk.advance(1.0)
    p._flows_state_notice()
    assert attempt_offsets == [0, 5, 15, 35, 75, 135, 195, 255, 315]
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 1

    clk.advance(120.0)
    p._flows_state_notice()
    assert len(attempt_offsets) == 9
    assert _count_events(p, "flows_notice") == 1


def test_uncertain_failure_stays_marked_and_does_not_retry(tmp_path):
    clk = FakeClock(5_000.0)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)
    p.flows.state = "invalid"
    calls = 0

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        nonlocal calls
        calls += 1
        if info is not None:
            info["uncertain"] = True
        return False

    p.deliver = deliver

    p._flows_state_notice()
    assert calls == 1
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 0

    # Even after advancing well past max backoff, uncertain delivery is never spammed.
    for _ in range(5):
        clk.advance(60.0)
        p._flows_state_notice()
    assert calls == 1
    assert p.flows_bad_noticed == "invalid"

    # Once the flows file becomes valid and breaks again, a fresh delivery runs.
    p.flows.state = "ok"
    p._flows_state_notice()
    assert p.flows_bad_noticed is None

    p.deliver = lambda *a, **kw: True
    p.flows.state = "invalid"
    p._flows_state_notice()
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 1


def test_backoff_resets_immediately_on_state_change(tmp_path):
    base = 20_000.0
    clk = FakeClock(base)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)
    p.flows.state = "invalid"
    attempts: list[tuple[int, str]] = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        attempts.append((int(round(clk.now() - base)), p.flows.state))
        return False

    p.deliver = deliver

    # Fail at t=0 (5s) and t=5 (10s -> next retry would be t=15).
    p._flows_state_notice()
    clk.advance(5.0)
    p._flows_state_notice()
    assert attempts == [(0, "invalid"), (5, "invalid")]

    # At t=6 (inside 10s backoff), broken state changes to "too_big": immediate retry + delay resets to 5s.
    clk.advance(1.0)
    p.flows.state = "too_big"
    p._flows_state_notice()
    assert attempts == [(0, "invalid"), (5, "invalid"), (6, "too_big")]

    # Next retry for "too_big" uses fresh 5s delay (blocked at t=10, fires at t=11).
    clk.advance(4.0)
    p._flows_state_notice()
    assert len(attempts) == 3
    clk.advance(1.0)
    p._flows_state_notice()
    assert attempts == [(0, "invalid"), (5, "invalid"), (6, "too_big"), (11, "too_big")]


def test_backoff_resets_immediately_on_valid_then_broken_again(tmp_path):
    base = 30_000.0
    clk = FakeClock(base)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)
    p.flows.state = "invalid"
    attempts: list[int] = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        attempts.append(int(round(clk.now() - base)))
        return False

    p.deliver = deliver

    # Fail at t=0 (5s) and t=5 (10s -> next retry would be t=15).
    p._flows_state_notice()
    clk.advance(5.0)
    p._flows_state_notice()
    assert attempts == [0, 5]

    # At t=6 file becomes valid; at t=7 it breaks again -> immediate retry + delay resets to 5s.
    clk.advance(1.0)
    p.flows.state = "ok"
    p._flows_state_notice()
    clk.advance(1.0)
    p.flows.state = "invalid"
    p._flows_state_notice()
    assert attempts == [0, 5, 7]

    # Next delay is back to 5s (blocked at t=11, fires at t=12).
    clk.advance(4.0)
    p._flows_state_notice()
    assert attempts == [0, 5, 7]
    clk.advance(1.0)
    p._flows_state_notice()
    assert attempts == [0, 5, 7, 12]


def test_backoff_resets_immediately_when_note_sock_appears(tmp_path):
    # Case A: in 10s backoff, note_sock clears then appears again -> immediate retry + 5s reset.
    base = 40_000.0
    clk = FakeClock(base)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note-1.sock", clock=clk)
    p.flows.state = "invalid"
    attempts: list[tuple[int, str]] = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        attempts.append((int(round(clk.now() - base)), sock))
        return False

    p.deliver = deliver

    # Fail at t=0 (5s) and t=5 (10s -> next retry would be t=15).
    p._flows_state_notice()
    clk.advance(5.0)
    p._flows_state_notice()
    assert attempts == [(0, "/run/note-1.sock"), (5, "/run/note-1.sock")]

    # At t=6 note_sock becomes empty; at t=7 note_sock appears -> immediate retry + fresh 5s delay.
    clk.advance(1.0)
    p.note_sock = ""
    p._flows_state_notice()
    assert len(attempts) == 2

    clk.advance(1.0)
    p.note_sock = "/run/note-2.sock"
    p._flows_state_notice()
    assert attempts == [(0, "/run/note-1.sock"), (5, "/run/note-1.sock"), (7, "/run/note-2.sock")]

    clk.advance(4.0)
    p._flows_state_notice()
    assert len(attempts) == 3
    clk.advance(1.0)
    p._flows_state_notice()
    assert attempts == [
        (0, "/run/note-1.sock"),
        (5, "/run/note-1.sock"),
        (7, "/run/note-2.sock"),
        (12, "/run/note-2.sock"),
    ]

    # Case B: quiet_notice fails with empty note_sock (10s backoff), then note_sock appears -> immediate retry.
    clk_b = FakeClock(base)
    pb, _ = _make_proxy(tmp_path / "b", note_sock="", clock=clk_b)
    (tmp_path / "b").mkdir(exist_ok=True)
    pb.sender_dir = str(tmp_path / "b" / "sn")   # non-existent dir -> quiet_notice returns False
    pb.flows.state = "invalid"
    b_deliver: list[tuple[int, str]] = []
    pb.deliver = lambda label, sock, mode, text, nid, info=None, **kw: (
        b_deliver.append((int(round(clk_b.now() - base)), sock)),
        True,
    )[1]

    pb._flows_state_notice()        # t=0: quiet_notice fails, no note_sock -> 5s backoff
    clk_b.advance(5.0)
    pb._flows_state_notice()        # t=5: quiet_notice fails, no note_sock -> 10s backoff (until t=15)
    assert b_deliver == []
    assert pb.flows_bad_noticed is None

    clk_b.advance(1.0)              # t=6 (inside 10s backoff): note_sock appears -> immediate retry & deliver!
    pb.note_sock = "/run/note-b.sock"
    pb._flows_state_notice()
    assert b_deliver == [(6, "/run/note-b.sock")]
    assert pb.flows_bad_noticed == "invalid"
    assert _count_events(pb, "flows_notice") == 1


def test_turn_notice_harness_retries_after_definite_failure_and_respects_uncertain(tmp_path):
    # claude-attach is in NOTICE_TURN_HARNESSES and has no sender_dir spool.
    base = 50_000.0
    clk = FakeClock(base)
    p, _ = _make_proxy(tmp_path, harness="claude-attach", note_sock="", clock=clk)
    p.flows.state = "invalid"
    attempts: list[int] = []
    mode = {"result": False, "uncertain": False}

    def deliver(label, sock, dmode, text, nid, info=None, **kw):
        attempts.append(int(round(clk.now() - base)))
        if mode["uncertain"] and info is not None:
            info["uncertain"] = True
        return mode["result"]

    p.deliver = deliver

    # Empty note_sock: not marked, nothing delivered.
    p._flows_state_notice()
    assert attempts == []
    assert p.flows_bad_noticed is None

    # note_sock appears, first attempt fails definitely -> cleared + 5s backoff.
    p.note_sock = "/run/note.sock"
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0]
    assert p.flows_bad_noticed is None

    # Inside 5s backoff at +4s: skipped.
    clk.advance(4.0)
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0]

    # At +5s watcher is ready -> succeeds once and stays marked.
    mode["result"] = True
    clk.advance(1.0)
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0, 5]
    assert p.flows_bad_noticed == "invalid"

    clk.advance(60.0)
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0, 5]

    # Reset via valid state, then test uncertain delivery stays marked.
    p.flows.state = "ok"
    p._flows_state_notice()
    mode["result"] = False
    mode["uncertain"] = True
    p.flows.state = "too_big"
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0, 5, 65]
    assert p.flows_bad_noticed == "too_big"

    clk.advance(120.0)
    p._flows_state_notice()
    _wait_grok_queue(p)
    assert attempts == [0, 5, 65]


def test_check_flows_disk_roundtrip_and_lock_not_held_across_deliver(tmp_path):
    base = 60_000.0
    clk = FakeClock(base)
    p, flows_path = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)

    deliver_ok = False
    lock_free_observed: list[bool] = []
    sent: list[str] = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        # Verify p.lock is NOT held during deliver() by acquiring it from another thread.
        acquired = []

        def probe():
            got = p.lock.acquire(blocking=False)
            if got:
                p.lock.release()
            acquired.append(got)

        t = threading.Thread(daemon=True, target=probe)
        t.start()
        t.join(2.0)
        lock_free_observed.append(acquired == [True])
        if deliver_ok:
            sent.append(text)
        return deliver_ok

    p.deliver = deliver

    # Write broken flows.json -> check_flows() attempts and fails -> 5s backoff.
    flows_path.write_text("{broken json", encoding="utf-8")
    p.check_flows()
    assert lock_free_observed == [True]
    assert sent == []
    assert p.flows_bad_noticed is None

    # Recover deliver; still inside 5s backoff at +4s, succeeds at +5s.
    deliver_ok = True
    clk.advance(4.0)
    p.check_flows()
    assert sent == []
    clk.advance(1.0)
    p.check_flows()
    assert len(sent) == 1
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 1

    # Write valid flows.json -> clears noticed; break again -> immediate delivery without backoff.
    flows_path.write_text(json.dumps({"version": 1, "rev": 2, "flows": []}), encoding="utf-8")
    p.flows.poll(force=True)
    p._flows_state_notice()
    assert p.flows_bad_noticed is None

    flows_path.write_text("{broken again", encoding="utf-8")
    p.flows.poll(force=True)
    p._flows_state_notice()
    assert len(sent) == 2
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 2


def test_stale_inflight_failure_cannot_clobber_newer_delivery(tmp_path):
    clk = FakeClock(70_000.0)
    p, _ = _make_proxy(tmp_path, note_sock="/run/note.sock", clock=clk)
    p.flows.state = "invalid"

    entered = threading.Event()
    release = threading.Event()
    calls = 0

    def slow_fail_then_succeed(label, sock, mode, text, nid, info=None, **kw):
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            release.wait(5.0)
            return False
        return True

    p.deliver = slow_fail_then_succeed

    t1 = threading.Thread(daemon=True, target=p._flows_state_notice)
    t1.start()
    assert entered.wait(5.0)

    # While t1's deliver() is still in flight, flows becomes valid then invalid again and succeeds.
    p.flows.state = "ok"
    p._flows_state_notice()
    p.flows.state = "invalid"
    p._flows_state_notice()
    assert p.flows_bad_noticed == "invalid"
    assert _count_events(p, "flows_notice") == 1

    # Now let t1's stale failure complete: it must NOT clear flows_bad_noticed or set backoff.
    release.set()
    t1.join(5.0)
    assert p.flows_bad_noticed == "invalid"
    assert p._flows_retry_at is None
    assert p._flows_retry_delay == 0.0
