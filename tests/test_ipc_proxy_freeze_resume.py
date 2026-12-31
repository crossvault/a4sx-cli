"""ipc-proxy mesh mode across a freeze of the whole computer (the cell wake hook's client must-haves, 2026-11-30).

A VM paused or restored, or a cloud sandbox frozen between turns, may stop the monotonic clock that every proxy
timer runs on: after it, the cell would wait up to publish_s (150 s) to say it's back, and a link the far end gave up
long ago would still take messages ("may not have arrived"). The clock watch sees the jump on any of the three clocks
and resumes at once: links silent since the freeze are closed (senders queue and the dial starts), then a fresh
member token, the revocation lists, a publish, the peers.
"""
from __future__ import annotations

import json
import os
import pathlib
import signal
import subprocess
import sys
import textwrap
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import FAST, MESH, clean_store, ipc, link_between, nodes, reg, rec_of, wait_for  # noqa: E402,F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
WATCH = {"clock_watch_s": 0.05, "freeze_gap_s": 5.0, "publish_s": 150.0}


class FakeClocks:
    """mesh_clocks with chosen clocks pushed forward: `wall` alone (a clock step, or a VM restore before the
    monotonic clock is seen to have moved) or `wall` and `boot` (a suspend); the monotonic clock never moves here."""

    def __init__(self, real):
        self.real, self.wall, self.boot = real, 0.0, 0.0
        self._cond = threading.Condition()
        self.watch_calls = 0

    def __call__(self):
        w, b, m = self.real()
        res = (w + self.wall, b + self.boot, m)
        if sys._getframe(1).f_code.co_name == "_clock_watch_loop":
            with self._cond:
                self.watch_calls += 1
                self._cond.notify_all()
        return res

    def wait_watch_calls(self, n: int, timeout: float = 5.0) -> bool:
        with self._cond:
            return self._cond.wait_for(lambda: self.watch_calls >= n, timeout=timeout)


def _calls(reg, suffix, method=None):
    return len([c for c in reg.calls if c[1].endswith(suffix) and (method is None or c[0] == method)])


QUIET = dict(WATCH, ping_s=60.0, resume_probe_s=0.5)   # nothing crosses a link on its own, as across a real freeze


def _pair(nodes, timing=QUIET):
    a, b = nodes("alice", timing=timing), nodes("bob", timing=timing)
    la = link_between(a, b)
    assert la is not None
    b.timing["freeze_gap_s"] = 1e9   # the clocks are one module's: only alice's watch looks (bob's close would race)
    return a, b, la


def test_the_timings_are_the_specs():
    t = ipc.MESH_TIMING
    assert (t["clock_watch_s"], t["freeze_gap_s"], t["resume_min_s"], t["resume_probe_s"]) == (1.0, 30.0, 60.0, 5.0)
    assert ipc.MESH_CLOCK_NAMES == ("wall", "boot", "monotonic")
    w, b, m = ipc.mesh_clocks()
    assert abs(w - time.time()) < 1 and m <= time.monotonic()


def test_no_freeze_no_resume(nodes):
    a = nodes("alice", timing=WATCH)
    time.sleep(1.0)
    assert not a.host.ev("mesh_resumed")


def test_a_suspend_closes_silent_links_and_resumes_at_once(nodes, reg, monkeypatch):
    fake = FakeClocks(ipc.mesh_clocks)
    monkeypatch.setattr(ipc, "mesh_clocks", fake)
    a, b, first = _pair(nodes)
    rec_of(reg, a)
    token = a.token
    mints, revs = len(reg.mints), _calls(reg, "/revocations")
    seq = reg.records[(MESH, a.iid)]["seq"]
    fake.wall += 3600.0
    fake.boot += 3600.0                                    # an hour suspended; the monotonic clock never moved
    ev = wait_for(lambda: a.host.ev("mesh_resumed"), timeout=5)
    assert ev and ev[0]["gap_s"] >= 3599 and ev[0]["closed"] == 1 and ev[0]["probed"] == 0, ev
    # (b) the link nobody spoke on since the freeze is closed at once, never left to take messages
    assert not first.alive
    assert wait_for(lambda: any(e["code"] == "keepalive_timeout" and e["peer"] == b.iid for e in a.host.ev("mesh_link_down")), timeout=5)
    # (a) re-minted, revocation lists fetched, the record published: well before publish_s (150 s)
    assert wait_for(lambda: len(reg.mints) > mints, timeout=5) and a.token != token
    assert wait_for(lambda: _calls(reg, "/revocations") > revs, timeout=5)
    assert wait_for(lambda: reg.records[(MESH, a.iid)]["seq"] != seq, timeout=5), reg.calls[-20:]
    again = wait_for(lambda: (a.direct.get(b.iid) if a.direct.get(b.iid) not in (None, first) else None), timeout=15)
    assert again is not None and again.alive


def test_a_wall_clock_jump_alone_probes_and_keeps_a_live_link(nodes, reg, monkeypatch):
    """A clock step and a VM restore look the same here: the link is asked, not closed."""
    fake = FakeClocks(ipc.mesh_clocks)
    monkeypatch.setattr(ipc, "mesh_clocks", fake)
    a, b, la = _pair(nodes)
    mints = len(reg.mints)
    fake.wall += 3600.0
    ev = wait_for(lambda: a.host.ev("mesh_resumed"), timeout=5)
    assert ev and ev[0]["clock"] == "wall" and ev[0]["closed"] == 0 and ev[0]["probed"] == 1, ev
    assert wait_for(lambda: len(reg.mints) > mints, timeout=5)
    time.sleep(1.5)                                        # past resume_probe_s: bob answered the ping
    assert la.alive and a.direct.get(b.iid) is la and not a.host.ev("mesh_link_down")


def test_a_probed_link_that_doesnt_answer_closes(nodes, monkeypatch):
    fake = FakeClocks(ipc.mesh_clocks)
    monkeypatch.setattr(ipc, "mesh_clocks", fake)
    a, b, la = _pair(nodes)
    orig = b.on_link_frame
    b.on_link_frame = lambda link, fr: None if fr["t"] == "ping" else orig(link, fr)   # gone deaf (far end gave up)
    fake.wall += 3600.0
    assert wait_for(lambda: any(e["code"] == "keepalive_timeout" for e in a.host.ev("mesh_link_down")), timeout=5)
    assert not la.alive


def test_a_link_that_spoke_after_the_freeze_is_kept(nodes):
    a, b, la = _pair(nodes)
    before = ipc.mesh_clocks()
    la.rx_clk = (before[0], before[1] + 101, before[2])   # a frame read after the boot clock jumped
    a.on_resume(before, [100.0, 100.0, 0.0])
    assert la.alive and a.direct.get(b.iid) is la
    assert a.host.ev("mesh_resumed")[-1]["closed"] == 0 and a.host.ev("mesh_resumed")[-1]["probed"] == 1


def test_a_link_silent_since_before_the_freeze_is_closed(nodes):
    a, b, la = _pair(nodes)
    before = ipc.mesh_clocks()
    la.rx_clk = (before[0], before[1] - 1, before[2])
    a.on_resume(before, [0.0, 0.0, 1000.0])                # SIGSTOP, a cgroup freeze: the monotonic clock ran
    assert not la.alive and a.host.ev("mesh_resumed")[-1]["closed"] == 1
    assert (f"{b.iid}:keepalive_timeout", ipc.MESH_NOTICES["keepalive_timeout"]) in a.host.local


def test_a_short_freeze_probes_instead_of_closing(nodes):
    """Shorter than the far end's give-up time (pong_misses x ping_s): the link may well be up."""
    a, b, la = _pair(nodes)
    before = ipc.mesh_clocks()
    la.rx_clk = (before[0], before[1] - 1, before[2] - 1)
    a.on_resume(before, [0.0, 0.0, 150.0])                 # 150 s < 3 x 60 s
    assert la.alive and a.host.ev("mesh_resumed")[-1]["probed"] == 1


def test_a_link_on_this_host_froze_with_us_and_is_only_probed(nodes):
    a, b, la = _pair(nodes)
    la.path = "island"
    before = ipc.mesh_clocks()
    la.rx_clk = (before[0], before[1] - 1, before[2] - 1)
    a.on_resume(before, [0.0, 0.0, 1000.0])
    assert la.alive and a.host.ev("mesh_resumed")[-1]["closed"] == 0


def test_a_link_that_came_up_after_the_freeze_is_not_silent(nodes):
    a, b, la = _pair(nodes)
    assert la.rx_clk is not None                           # stamped when it came up, before any frame


def test_a_resume_mints_even_when_no_timer_says_so(nodes, reg):
    a = nodes("alice", timing=WATCH)
    assert not a._mint_due(time.monotonic())
    n = len(reg.mints)
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert len(reg.mints) == n + 1


def test_a_resume_after_the_membership_ended_stops_mesh_mode(nodes, reg):
    a = nodes("alice", timing=WATCH)
    reg.auth_missing.add("credential")
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert a.stopped and [e for e in a.host.ev("mint_failed") if e["code"] == "auth_missing"]


def test_a_failing_step_is_an_event_and_the_rest_still_runs(nodes, reg):
    a = nodes("alice", timing=WATCH)

    def broken(wait=None):
        raise ipc.MeshError("unavailable", "registry down")

    def buggy(wait=None):
        raise KeyError("x")
    a.poll_revocations = broken
    n = _calls(reg, "/peers")
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert [e for e in a.host.ev("mesh_resume_step_failed") if e["step"] == "revocations"]
    assert _calls(reg, "/peers") > n
    a.poll_revocations, a.poll_peers = buggy, buggy
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert {"step": "peers", "code": "KeyError"} in a.host.ev("mesh_resume_step_failed")


def test_the_relay_listen_is_dialled_again_after_the_fresh_token(nodes, reg):
    a = nodes("alice", timing=WATCH)
    closed = []
    n = len(reg.mints)

    class Conn:
        def close(self, code, reason):
            closed.append((code, reason, len(reg.mints)))
    a.relay_conn = Conn()
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert closed == [(1000, "leaving", n + 1)]


def test_one_resume_a_minute_at_most(nodes, reg, monkeypatch):
    fake = FakeClocks(ipc.mesh_clocks)
    monkeypatch.setattr(ipc, "mesh_clocks", fake)
    a = nodes("alice", timing=dict(WATCH, resume_min_s=60.0))
    resume_done = threading.Event()
    calls_at_done = [0]
    orig_resume = a.on_resume

    def tracked_resume(*args, **kwargs):
        try:
            return orig_resume(*args, **kwargs)
        finally:
            calls_at_done[0] = fake.watch_calls
            resume_done.set()

    a.on_resume = tracked_resume
    assert fake.wait_watch_calls(1, timeout=5.0), "clock watch thread never sampled baseline"
    fake.wall += 100.0
    assert wait_for(lambda: a.host.ev("mesh_resumed"), timeout=5)
    assert resume_done.wait(timeout=5.0), "on_resume registry steps did not complete"
    assert fake.wait_watch_calls(calls_at_done[0] + 1, timeout=5.0), "clock watch did not re-baseline after resume"
    n = len(reg.mints)
    fake.wall += 100.0
    assert wait_for(lambda: a.host.ev("mesh_resume_skipped"), timeout=5)
    assert len(a.host.ev("mesh_resumed")) == 1 and len(reg.mints) == n


def test_an_older_peers_answer_never_steps_the_cursor_back(nodes):
    a = nodes("alice", timing=WATCH)
    cur = a.peers_cursor
    a.peers_applied = a.peers_polls + 5                    # a later poll's answer is already in
    a.poll_peers(wait=0)
    assert a.host.ev("peers_answer_superseded") and a.peers_cursor == cur


def test_a_slow_control_tick_never_looks_like_a_freeze(nodes):
    """The watch has a thread of its own: a registry call that hangs the control loop for longer than freeze_gap_s
    is not a freeze."""
    a = nodes("alice", timing=dict(WATCH, freeze_gap_s=0.5))
    orig = a.control_tick
    tick_done = threading.Event()

    def slow_tick():
        try:
            time.sleep(0.8)
            return orig()
        finally:
            tick_done.set()

    a.control_tick = slow_tick
    assert tick_done.wait(timeout=10.0), "slow control_tick did not complete"
    assert not a.host.ev("mesh_resumed")


# ---- a real SIGSTOP / SIGCONT of a proxy (the monotonic clock runs on: the jump shows there) ----------------------
CHILD = textwrap.dedent("""
    import json, sys, threading, time
    sys.path.insert(0, sys.argv[1])
    from test_ipc_proxy_mesh import StubHost, ipc
    mc = json.loads(sys.argv[2])
    host = StubHost("alice")
    out = threading.Lock()
    def event(kind, **kw):
        with out:
            sys.stdout.write(json.dumps([kind, {k: v for k, v in kw.items() if isinstance(v, (str, int, float))}]) + "\\n")
            sys.stdout.flush()
    host.event = event
    m = ipc.MeshMode(host, mc)
    host.mesh = m
    m.start()
    m.started.wait(15)
    print(json.dumps(["iid", {"iid": m.iid}]), flush=True)
    while True:
        time.sleep(1)
""")


def test_sigstop_and_sigcont_resume_the_proxy(nodes, reg, tmp_path):
    script = tmp_path / "child.py"
    script.write_text(CHILD)
    timing = dict(FAST, **dict(WATCH, freeze_gap_s=1.5, ping_s=0.3))
    mc = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
          "key_root": str(tmp_path / "keys" / "alice"), "agent": "alice", "listen": ("127.0.0.1", 0),
          "allow_loopback": True, "relay": False, "timing": timing}
    py_path = str(ROOT) + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else "")
    env = dict(os.environ, XDG_CONFIG_HOME=str(tmp_path / "xdg-config"), PYTHONPATH=py_path)
    p = subprocess.Popen([sys.executable, str(script), str(ROOT / "tests"), json.dumps(mc)], stdout=subprocess.PIPE,
                         text=True, env=env)
    lines, lock = [], threading.Lock()

    def read():
        for line in p.stdout:
            try:
                with lock:
                    lines.append(json.loads(line))
            except ValueError:
                pass
    threading.Thread(target=read, daemon=True).start()

    def seen(kind):
        with lock:
            return [kw for k, kw in lines if k == kind]
    try:
        iid = wait_for(lambda: seen("iid"), timeout=20)
        assert iid, lines
        iid = iid[0]["iid"]
        b = nodes("bob", timing=dict(WATCH, ping_s=0.3))
        assert wait_for(lambda: b.direct.get(iid), timeout=15), b.host.events[-10:]
        first = b.direct[iid]
        mints = len(reg.mints)
        p.send_signal(signal.SIGSTOP)
        # bob gives the frozen peer up (three missed pings)
        assert wait_for(lambda: not first.alive, timeout=10)
        time.sleep(2.5)                                    # well past freeze_gap_s (1.5 s)
        p.send_signal(signal.SIGCONT)
        ev = wait_for(lambda: seen("mesh_resumed"), timeout=10)
        assert ev and ev[0]["gap_s"] >= 1, lines[-20:]
        assert wait_for(lambda: len(reg.mints) > mints, timeout=10)
        again = wait_for(lambda: (b.direct.get(iid) if b.direct.get(iid) not in (None, first) else None), timeout=15)
        assert again is not None and again.alive
    finally:
        p.send_signal(signal.SIGCONT)
        p.kill()
        p.wait(5)


def test_a_real_freeze_soon_after_another_still_resumes(nodes, reg, monkeypatch):
    """#2555 re-review A: a Bot cell whose turns are shorter than resume_min_s is frozen again and again; each
    freeze of the boot or monotonic clock resumes. Only wall-clock jumps are limited."""
    fake = FakeClocks(ipc.mesh_clocks)
    monkeypatch.setattr(ipc, "mesh_clocks", fake)
    a = nodes("alice", timing=dict(WATCH, resume_min_s=60.0))
    resume_cond = threading.Condition()
    resumes_done = [0]
    calls_at_done = [0]
    orig_resume = a.on_resume

    def tracked_resume(*args, **kwargs):
        try:
            return orig_resume(*args, **kwargs)
        finally:
            with resume_cond:
                calls_at_done[0] = fake.watch_calls
                resumes_done[0] += 1
                resume_cond.notify_all()

    a.on_resume = tracked_resume
    assert fake.wait_watch_calls(1, timeout=5.0), "clock watch thread never sampled baseline"
    for i in range(2):
        fake.wall += 100.0
        fake.boot += 100.0
        assert wait_for(lambda: len(a.host.ev("mesh_resumed")) == i + 1, timeout=5), a.host.events[-10:]
        with resume_cond:
            assert resume_cond.wait_for(lambda: resumes_done[0] >= i + 1, timeout=5.0), f"resume {i + 1} did not complete"
            target_calls = calls_at_done[0] + 1
        assert fake.wait_watch_calls(target_calls, timeout=5.0), f"clock watch did not re-baseline after resume {i + 1}"
    assert not a.host.ev("mesh_resume_skipped")


def test_the_probe_is_taken_up_by_the_links_own_thread(nodes):
    a, b, la = _pair(nodes)
    a.on_resume(ipc.mesh_clocks(), [100.0, 0.0, 0.0])
    assert wait_for(lambda: getattr(la, "probe_at", 1) is None, timeout=3)   # link_tick applied it
    time.sleep(1.0)
    assert la.alive and la.unanswered == 0                 # bob's pong cleared it
