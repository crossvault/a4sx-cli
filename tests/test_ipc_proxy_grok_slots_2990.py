"""#2990: a Grok bridge's slot (one of GROK_BRIDGES_MAX) is given back on EVERY way a bridge turn ends, exactly once,
and the cap (GROK_TURN_MAX_S) is a watchdog of the bridge's own that ends our own child and frees the slot even while
the turn's thread is stuck. On the Windows work copy every close() raised AttributeError (no os.killpg, no
signal.SIGKILL there) before the slot was released, so four turns took every slot for good (`grok_refused:busy` for
hours with no bridge child left). Part 2: dedup.log's compaction renamed over the file the proxy itself still had
open, which Windows refuses (PermissionError), and add() raised that into the frame (`bad_frame:PermissionError`)."""
from __future__ import annotations

import json
import os
import sys
import threading
import time

import pytest

from tests.test_ipc_proxy_grok_g1 import SID, ipc
from tests.test_ipc_proxy_grok_g3 import _proxy_with

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")

#: a stand-in `grok agent --leader stdio`; FAKE_MODE picks how its turn ends
FAKE = r'''#!/usr/bin/env python3
import json, os, sys, time
mode = os.environ.get("FAKE_MODE", "end")
def out(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    m = json.loads(line)
    i, meth = m.get("id"), m.get("method")
    if meth == "initialize":
        if mode == "noinit":
            out({"jsonrpc": "2.0", "id": i, "error": {"code": -1, "message": "no"}})
        else:
            out({"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": 2 if mode == "v2" else 1}})
    elif meth == "session/load":
        if mode == "noload":
            out({"jsonrpc": "2.0", "id": i, "error": {"code": -1, "message": "no"}})
            continue
        out({"jsonrpc": "2.0", "id": i, "result": {}})
        if mode in ("deaf", "deaf_gc"):   # never reads again: a long prompt fills the pipe and its writer blocks
            if mode == "deaf_gc":   # a process of its own (a leader, a shim's grok) that inherited its stdin
                import subprocess
                gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
                open(os.environ["FAKE_GC_PID"], "w").write(str(gc.pid))
            time.sleep(60)
    elif meth == "session/prompt":
        sid, pid = m["params"]["sessionId"], (m["params"].get("_meta") or {}).get("promptId")
        if mode == "prompt_error":
            out({"jsonrpc": "2.0", "id": i, "error": {"code": -1, "message": "no"}})
            continue
        if mode == "answer_first":
            out({"jsonrpc": "2.0", "id": i, "result": {"stopReason": "end_turn"}})
            continue
        if mode != "silent":
            out({"jsonrpc": "2.0", "method": "_x.ai/queue/changed", "params": {"sessionId": sid,
                 "entries": [{"promptId": pid}]}})
        if mode == "end":
            out({"jsonrpc": "2.0", "id": i, "result": {"stopReason": "end_turn"}})
        elif mode == "die":
            sys.exit(3)
if mode in ("hang_eof", "deaf", "deaf_gc"):   # stdin's end doesn't end it: only a kill does
    time.sleep(60)
'''

CAP = 1.5   # the test cap (GROK_TURN_MAX_S): the real one is 1800 s


def _free():
    """How many slots are free now (taken and given back at once)."""
    n = 0
    while ipc._GROK_SLOTS.acquire(blocking=False):
        n += 1
    for _ in range(n):
        ipc._GROK_SLOTS.release()
    return n


def _until(cond, s=10.0):
    end = time.monotonic() + s
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


@pytest.fixture(autouse=True)
def _slots_back(monkeypatch):
    """Every test starts and ends with all slots free and no bridge alive; the count never goes past the maximum."""
    assert _free() == ipc.GROK_BRIDGES_MAX
    yield
    for b in list(ipc._GROK_LIVE):
        b.close()
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX), "a bridge slot was never given back"
    assert ipc._GROK_SLOTS._value == ipc.GROK_BRIDGES_MAX          # never released twice (BoundedSemaphore)
    assert _until(lambda: ipc._GROK_STUCK[0] == 0, 5)               # no stuck write left behind


@pytest.fixture
def grok(tmp_path, monkeypatch):
    exe = tmp_path / "grok"
    exe.write_text(FAKE)
    exe.chmod(0o755)
    p, home, events = _proxy_with(str(exe))
    return str(exe), str(home), p, events


def _inject(exe, home, mode, monkeypatch, text="hello", accept_s=2.0):
    monkeypatch.setenv("FAKE_MODE", mode)
    try:
        return ipc.grok_inject(exe, home, SID, "/w", text, accept_s=accept_s)
    except Exception as e:   # noqa: BLE001 — the outcome is what the test compares
        return e


def _raise_on_initialize(monkeypatch):
    real = ipc._GrokBridge.send

    def send(self, method, params):
        if method == "initialize":
            raise RuntimeError("boom")
        return real(self, method, params)
    monkeypatch.setattr(ipc._GrokBridge, "send", send)


# path -> (FAKE_MODE, setup, what grok_inject gives, does it need the cap to end)
PATHS = {
    "normal_end": ("end", None, "queued", False),
    "answered_before_echo": ("answer_first", None, "answered:end_turn", False),
    "exception_before_prompt": ("end", _raise_on_initialize, RuntimeError, False),
    "initialize_refused": ("noinit", None, ipc.GrokRefused, False),
    "protocol_refused": ("v2", None, ipc.GrokRefused, False),
    "session_load_refused": ("noload", None, ipc.GrokRefused, False),
    "prompt_error": ("prompt_error", None, ipc.GrokUncertain, False),
    "child_death": ("die", None, "queued", False),
    "not_confirmed_then_cap": ("silent", None, ipc.GrokUncertain, True),
    "turn_never_ends_cap": ("hang", None, "queued", True),
    "turn_never_ends_cap_ignores_eof": ("hang_eof", None, "queued", True),
}


@pytest.mark.parametrize("path", sorted(PATHS))
def test_every_way_a_bridge_turn_ends_frees_its_slot(grok, monkeypatch, path):
    exe, home, _p, _events = grok
    mode, setup, want, capped = PATHS[path]
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    if setup is not None:
        setup(monkeypatch)
    got = _inject(exe, home, mode, monkeypatch, accept_s=0.5 if mode == "silent" else 2.0)
    if isinstance(want, str):
        assert got == want
    else:
        assert isinstance(got, want)
    bridges = list(ipc._GROK_LIVE)
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX, CAP + 8 if capped else 8)
    assert ipc._GROK_LIVE == set()
    for b in bridges:
        assert b.p.poll() is not None                                 # our child is gone with its slot


def test_a_bridge_that_cant_start_frees_its_slot(tmp_path):
    with pytest.raises(OSError):
        ipc._GrokBridge(str(tmp_path / "no-such-grok"), str(tmp_path))
    assert _free() == ipc.GROK_BRIDGES_MAX


def test_a_watchdog_that_cant_start_frees_the_slot_and_the_child(grok, monkeypatch):
    exe, home, _p, _e = grok

    class NoTimer(threading.Timer):
        def start(self):
            raise RuntimeError("can't start new thread")
    started = []
    real_popen = ipc.subprocess.Popen
    monkeypatch.setattr(ipc.subprocess, "Popen", lambda *a, **k: started.append(real_popen(*a, **k)) or started[-1])
    monkeypatch.setattr(ipc.threading, "Timer", NoTimer)
    monkeypatch.setenv("FAKE_MODE", "hang_eof")
    with pytest.raises(RuntimeError):
        ipc._GrokBridge(exe, home)
    assert _free() == ipc.GROK_BRIDGES_MAX
    assert started and started[0].poll() is not None


def test_closing_every_live_bridge_frees_every_slot(grok, monkeypatch):
    """_GROK_LIVE closed bridge by bridge (the tests' cleanup; a proxy that exits takes its slots with it)."""
    exe, home, _p, _e = grok
    for _ in range(ipc.GROK_BRIDGES_MAX):
        assert _inject(exe, home, "hang", monkeypatch) == "queued"
    assert _free() == 0
    for b in list(ipc._GROK_LIVE):
        b.close()
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX)


def test_a_turn_stuck_on_a_read_is_ended_by_the_watchdog_at_the_cap(grok, monkeypatch):
    """The turn's own loop never comes back (a read that blocks): the cap still ends our child and frees the slot."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    stuck = threading.Event()
    real = ipc._GrokBridge.wait

    def wait(self, want_id, deadline, seen=None):
        if seen is None and want_id > 2:   # the keeper's wait for the turn's end: blocks, never sees the deadline
            stuck.wait(60)
            return None
        return real(self, want_id, deadline, seen)
    monkeypatch.setattr(ipc._GrokBridge, "wait", wait)
    t0 = time.monotonic()
    assert _inject(exe, home, "hang_eof", monkeypatch) == "queued"
    b = next(iter(ipc._GROK_LIVE))
    assert _free() == ipc.GROK_BRIDGES_MAX - 1
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX, CAP + 8)
    assert time.monotonic() - t0 >= CAP - 0.2                       # at the cap, not before
    assert b.p.poll() is not None                                    # by ending our own child
    stuck.set()


def test_a_writer_stuck_on_a_full_pipe_is_freed_by_the_watchdog(grok, monkeypatch):
    """The child stops reading: the prompt's write blocks in the caller's thread, where no loop checks a time."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    box = []
    t = threading.Thread(target=lambda: box.append(_inject(exe, home, "deaf", monkeypatch, text="x" * (4 << 20))),
                         daemon=True)
    t.start()
    t.join(CAP + 10)
    assert not t.is_alive()
    assert isinstance(box[0], ipc.GrokUncertain) and box[0].kind == "broken"   # written in part: never sent twice
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX)


def test_a_process_of_the_childs_holding_its_stdin_never_keeps_the_slot(grok, monkeypatch, tmp_path):
    """Review of #2996 (the BLOCK): our child started a process that inherited its stdin, so killing our child
    breaks no pipe. The watchdog still frees the slot at the cap, and on POSIX the prompt's writer is let go too."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    gc_pid = tmp_path / "gc.pid"
    monkeypatch.setenv("FAKE_GC_PID", str(gc_pid))
    box = []
    t0 = time.monotonic()
    t = threading.Thread(target=lambda: box.append(_inject(exe, home, "deaf_gc", monkeypatch, text="x" * (4 << 20))),
                         daemon=True)
    t.start()
    try:
        assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX, CAP + 8)
        assert time.monotonic() - t0 < CAP + 8
        t.join(5)
        assert not t.is_alive()                                       # the writer is let go
        assert isinstance(box[0], ipc.GrokUncertain) and box[0].kind == "broken"
        assert _until(gc_pid.exists, 1) and os.kill(int(gc_pid.read_text()), 0) is None   # it still holds the pipe
    finally:
        if gc_pid.exists():
            try:
                os.kill(int(gc_pid.read_text()), 9)   # the test's own grandchild, by its exact pid
            except ProcessLookupError:
                pass


def test_the_watchdog_frees_the_slot_while_a_writer_holds_the_pipe(grok, monkeypatch, tmp_path):
    """The reviewer's probe: send() from another thread into a child that never reads and whose stdin a process of
    its own holds; the bridge's slot is free at the cap."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    gc_pid = tmp_path / "gc.pid"
    monkeypatch.setenv("FAKE_GC_PID", str(gc_pid))
    monkeypatch.setenv("FAKE_MODE", "deaf_gc")
    b = ipc._GrokBridge(exe, home)
    b.send("initialize", {})
    b.send("session/load", {})
    res = []

    def w():
        try:
            b.send("session/prompt", {"t": "x" * (4 << 20)})
            res.append("written")
        except Exception as e:   # noqa: BLE001
            res.append(type(e).__name__)
    threading.Thread(target=w, daemon=True).start()
    try:
        assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX, CAP + 8)
        assert b.p.poll() is not None
        assert _until(lambda: res == ["BrokenPipeError"], 3)
    finally:
        if _until(gc_pid.exists, 3):
            try:
                os.kill(int(gc_pid.read_text()), 9)
            except ProcessLookupError:
                pass


def test_four_hung_turns_refuse_a_fifth_until_the_cap_frees_them(grok, monkeypatch):
    exe, _home, p, events = grok
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP + 1.0)
    monkeypatch.setenv("FAKE_MODE", "hang")
    for i in range(ipc.GROK_BRIDGES_MAX):
        assert p.deliver("bob", None, "message", f"m{i}", f"H{i}") is True
    assert p.deliver("bob", None, "message", "one too many", "H8") is False
    assert ("drop", {"reason": "grok_refused:busy", "msg_id": "H8"}) in events
    assert _until(lambda: _free() == ipc.GROK_BRIDGES_MAX, CAP + 10)
    assert p.deliver("bob", None, "message", "after the cap", "H9") is True


def test_a_bridge_closed_many_times_from_many_threads_frees_its_slot_once(grok, monkeypatch):
    exe, home, _p, _e = grok
    monkeypatch.setenv("FAKE_MODE", "hang")
    b = ipc._GrokBridge(exe, home)
    assert _free() == ipc.GROK_BRIDGES_MAX - 1
    errs = []

    def close(force):
        try:
            b.close(force=force)
        except Exception as e:   # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(daemon=True, target=close, args=(i % 2 == 0,)) for i in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(15)
    b.close()
    assert errs == []
    assert ipc._GROK_SLOTS._value == ipc.GROK_BRIDGES_MAX and b.p.poll() is not None


def test_on_windows_close_ends_our_own_child_by_its_handle_and_frees_the_slot(grok, monkeypatch):
    """The Windows work copy: no os.killpg, no signal.SIGKILL. close() raised AttributeError there before the slot
    was released; now it ends the child it started (Popen.terminate / kill: TerminateProcess on its handle)."""
    exe, home, _p, _e = grok
    monkeypatch.setenv("FAKE_MODE", "hang_eof")
    b = ipc._GrokBridge(exe, home)
    ended = []
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.delattr(ipc.os, "killpg")
    monkeypatch.delattr(ipc.signal, "SIGKILL")
    real_term = b.p.terminate
    monkeypatch.setattr(b.p, "terminate", lambda: (ended.append("terminate"), real_term()))
    b.close()
    assert ended == ["terminate"] and b.p.poll() is not None
    assert _free() == ipc.GROK_BRIDGES_MAX


def test_a_close_that_raises_still_frees_the_slot(grok, monkeypatch):
    exe, home, _p, _e = grok
    monkeypatch.setenv("FAKE_MODE", "hang_eof")
    b = ipc._GrokBridge(exe, home)

    def broken(self, hard):
        raise AttributeError("no killpg here")
    monkeypatch.setattr(ipc._GrokBridge, "_end", broken)
    with pytest.raises(AttributeError):
        b.close()
    assert _free() == ipc.GROK_BRIDGES_MAX
    b.p.kill()   # our own child, by its handle
    b.p.wait(5)


# ---- part 2: dedup.log's compaction on Windows -------------------------------------------------------------------

def _dedup_near_compaction(tmp_path):
    """A dedup.log one add() short of its compaction: the lines of ids taken and given back (refused deliveries,
    as the 521 `grok_refused:busy` were), nothing kept."""
    d = ipc.Dedup(str(tmp_path))
    for i in range(1030):
        d._append({"m": f"z{i}", "d": 1})
    return d


def test_compaction_closes_our_own_handle_before_the_rename(tmp_path, monkeypatch):
    """Windows refuses to rename over a file that is open without FILE_SHARE_DELETE (every Python open): our own
    append handle must be closed before the rename, or it fails every time."""
    d = ipc.Dedup(str(tmp_path))
    seen = []
    real = ipc.os.replace

    def replace(src, dst):
        if dst == d.path:
            seen.append(d.fh is None or d.fh.closed)
        return real(src, dst)
    monkeypatch.setattr(ipc.os, "replace", replace)
    for i in range(1100):
        d.add(f"a{i}")
        d.remove(f"a{i}")
    assert seen and all(seen)
    assert d.add("new")
    d._sync()
    assert "new" in ipc.Dedup(str(tmp_path))


@pytest.mark.parametrize("fails", [1, 2, 99])
def test_a_rename_refused_never_fails_the_message(tmp_path, monkeypatch, fails):
    """A sharing violation (another process holds dedup.log): DEDUP_REPLACE_TRIES quick tries under the lock, and if
    they all fail the message is still taken, the log is still appended to, and the next try waits
    DEDUP_COMPACT_RETRY_S."""
    d = _dedup_near_compaction(tmp_path)
    n = []
    real = ipc.os.replace

    def replace(src, dst):
        n.append(1)
        if len(n) <= fails:
            raise PermissionError(13, "The process cannot access the file because it is being used by another process")
        return real(src, dst)
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc._pf_os, "replace", replace)
    slept = []
    monkeypatch.setattr(ipc.time, "sleep", slept.append)
    assert d.add("the-message") is True                             # never raises into the frame
    assert "the-message" in d
    tries = ipc.DEDUP_REPLACE_TRIES
    compacted = fails < tries
    assert len(n) == min(fails + 1, tries)
    assert sum(slept) < 0.1                                           # never long under the lock every link takes
    assert (d.lines == len(d.seen)) is compacted
    assert not [x for x in os.listdir(tmp_path) if x.endswith(".tmp")]
    if not compacted:
        assert d.add("next") is True and len(n) == tries                # no new try before DEDUP_COMPACT_RETRY_S
        for i in range(10):   # still past the compaction's threshold with the ids kept since
            d._append({"m": f"w{i}", "d": 1})
        monkeypatch.setattr(ipc.time, "monotonic", lambda: d.compact_at + 1)
        d.add("later")
        assert len(n) == 2 * tries
    d.tick()
    d._sync()
    monkeypatch.setattr(ipc._pf_os, "replace", real)
    again = ipc.Dedup(str(tmp_path))                                  # nothing taken was lost
    assert "the-message" in again and (compacted or "next" in again)


def test_dedup_log_lines_stay_parseable_after_a_failed_compaction(tmp_path, monkeypatch):
    d = _dedup_near_compaction(tmp_path)
    monkeypatch.setattr(ipc, "pf_replace", lambda s, t: (_ for _ in ()).throw(PermissionError(13, "busy")))
    d.add("y1")
    d.add("y2")
    d._sync()
    rows = [json.loads(x) for x in open(d.path, encoding="utf-8")]
    assert {"y1", "y2"} <= {r["m"] for r in rows if not r.get("d")}


def test_a_log_write_that_fails_never_fails_the_message(tmp_path, monkeypatch):
    """A full disk, or a handle gone: the id is taken (in memory), add() doesn't raise, the log is used again later."""
    d = ipc.Dedup(str(tmp_path))

    class Full:
        closed = False

        def write(self, _):
            raise OSError(28, "No space left on device")

        def close(self):
            self.closed = True
    d.fh = Full()
    assert d.add("a") is True and "a" in d and d.add("a") is False
    assert d.fh is None
    assert d.add("b") is True                                        # reopened
    d._sync()
    assert "b" in ipc.Dedup(str(tmp_path))


def test_an_add_that_fails_is_never_recorded(tmp_path, monkeypatch):
    d = ipc.Dedup(str(tmp_path))
    monkeypatch.setattr(d, "_append", lambda rec: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        d.add("m1")
    assert "m1" not in d                                              # a resend is not a "duplicate"


def test_while_compaction_keeps_failing_dedup_log_stops_growing(tmp_path, monkeypatch):
    d = _dedup_near_compaction(tmp_path)
    monkeypatch.setattr(ipc.os, "replace", lambda s, t: (_ for _ in ()).throw(PermissionError(13, "busy")))
    monkeypatch.setattr(ipc.time, "sleep", lambda s: None)
    for i in range(6000):   # each a refused delivery: taken, then given back
        assert d.add(f"r{i}") is True
        d.remove(f"r{i}")
    assert d.compact_failing
    # the cap, the last taken id that still went in and its removal (always written, S2)
    assert d.lines <= ipc.DEDUP_LOG_GROWTH_X * (4 * 1 + 1024) + 2
    at = d.lines
    for i in range(1000):   # past the cap a refused delivery adds no line at all (its id never went in)
        assert d.add(f"s{i}") is True
        d.remove(f"s{i}")
    assert d.lines == at and not d.unlogged
    assert d.add("kept") is True and "kept" in d and d.add("kept") is False   # in memory all the same


# ---- #2996 review, round 2 ----------------------------------------------------------------------------------------

class _StuckPipe:
    """A Windows stdin whose write never returns until the test lets it (a process of the child's holds the pipe)."""

    def __init__(self):
        self.entered = threading.Event()
        self.go = threading.Event()
        self.closed = []
        self.lock = threading.Lock()   # BufferedWriter's: held by a write, waited on by close()

    def write(self, data):
        with self.lock:
            self.entered.set()
            self.go.wait(30)

    def flush(self):
        pass

    def close(self):
        if not self.lock.acquire(timeout=5):   # what a real close does while a write is stuck: it waits
            self.closed.append("hung")
            return
        self.lock.release()
        self.closed.append(1)


def _win_bridge(exe, home, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "hang_eof")
    b = ipc._GrokBridge(exe, home)
    b.p.stdin, real = _StuckPipe(), b.p.stdin
    real.close()
    return b


def test_windows_stuck_writes_let_the_caller_go_and_are_bounded(grok, monkeypatch):
    """S1: on Windows the write is a thread of its own. The caller (a link's frame thread) gets BrokenPipeError at the
    close; a write still stuck counts, and at GROK_BRIDGES_MAX of them no new bridge starts (busy) until they end."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    bridges, errs, callers = [], [], []
    for _ in range(ipc.GROK_BRIDGES_MAX):
        b = _win_bridge(exe, home, monkeypatch)
        bridges.append(b)

        def w(b=b):
            try:
                b.send("session/prompt", {"t": "x"})
            except Exception as e:   # noqa: BLE001
                errs.append(type(e).__name__)
        t = threading.Thread(target=w, daemon=True)
        t.start()
        callers.append(t)
    for b in bridges:
        assert b.p.stdin.entered.wait(5)
    for b in bridges:
        b.close(force=True)                                           # the watchdog
    for t in callers:
        t.join(3)
        assert not t.is_alive()                                       # the caller is let go
    assert errs == ["BrokenPipeError"] * ipc.GROK_BRIDGES_MAX
    assert _free() == ipc.GROK_BRIDGES_MAX and ipc._GROK_STUCK[0] == ipc.GROK_BRIDGES_MAX
    with pytest.raises(ipc.GrokRefused) as e:
        ipc._GrokBridge(exe, home)
    assert e.value.kind == "busy" and _free() == ipc.GROK_BRIDGES_MAX
    for b in bridges:
        b.p.stdin.go.set()                                            # the holding process ended
    assert _until(lambda: ipc._GROK_STUCK[0] == 0, 5)
    b = ipc._GrokBridge(exe, home)
    b.close()


def test_a_windows_write_that_ends_in_time_is_not_counted(grok, monkeypatch):
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    b = _win_bridge(exe, home, monkeypatch)
    b.p.stdin.go.set()
    assert b.send("initialize", {}) == 1
    b.close()
    assert ipc._GROK_STUCK[0] == 0


def test_no_close_after_the_watchdog_touches_a_stuck_writers_stdin(grok, monkeypatch):
    """N4, B1: a stuck write (Windows) holds stdin's lock, which close() waits on. Neither the watchdog's close nor
    the caller's polite close after it touches stdin; a first polite close (nothing stuck) does."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    b = _win_bridge(exe, home, monkeypatch)
    errs = []

    def w():
        try:
            b.send("session/prompt", {"t": "x"})
        except Exception as e:   # noqa: BLE001
            errs.append(type(e).__name__)
    t = threading.Thread(target=w, daemon=True)
    t.start()
    assert b.p.stdin.entered.wait(5)
    b.close(force=True)
    t.join(3)
    t0 = time.monotonic()
    b.close()                                                         # grok_inject's finally, after the watchdog
    assert time.monotonic() - t0 < 1 and b.p.stdin.closed == [] and errs == ["BrokenPipeError"]
    assert b.p.poll() is not None and _free() == ipc.GROK_BRIDGES_MAX
    with pytest.raises(BrokenPipeError):                              # nothing more goes into a closed bridge
        b.send("x", {})
    b.p.stdin.go.set()
    q = _win_bridge(exe, home, monkeypatch)
    q.p.stdin.go.set()
    q.close()
    assert q.p.stdin.closed == [1]


def test_on_windows_the_caller_of_a_stuck_delivery_returns_at_the_cap(grok, monkeypatch, tmp_path):
    """B1 at grok_inject's level, a real blocking pipe (Windows has no non-blocking one) held by a process of the
    child's: the watchdog fires, and the caller (a link's frame thread) returns, uncertain."""
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "grok_leader_why", lambda home: None)
    monkeypatch.setattr(ipc, "GROK_TURN_MAX_S", CAP)
    gc_pid = tmp_path / "gc.pid"
    monkeypatch.setenv("FAKE_GC_PID", str(gc_pid))
    box = []
    t = threading.Thread(target=lambda: box.append(_inject(exe, home, "deaf_gc", monkeypatch, text="x" * (4 << 20))),
                         daemon=True)
    t.start()
    try:
        t.join(CAP + 8)
        assert not t.is_alive()                                       # the caller returned
        assert isinstance(box[0], ipc.GrokUncertain) and box[0].kind == "broken"
        assert _free() == ipc.GROK_BRIDGES_MAX and ipc._GROK_STUCK[0] == 1   # its write is still stuck, counted
    finally:
        if _until(gc_pid.exists, 3):
            try:
                os.kill(int(gc_pid.read_text()), 9)   # the test's own grandchild: the pipe breaks, the write ends
            except ProcessLookupError:
                pass
    assert _until(lambda: ipc._GROK_STUCK[0] == 0, 5)


def test_two_stuck_writes_on_one_bridge_count_and_uncount_each(grok, monkeypatch):
    exe, home, _p, _e = grok
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    b = _win_bridge(exe, home, monkeypatch)
    entered_count = 0
    count_lock = threading.Lock()

    def _blocked_write(data):
        nonlocal entered_count
        with count_lock:
            entered_count += 1
        b.p.stdin.go.wait(30)

    b.p.stdin.write = _blocked_write                                  # two writers at once (no lock between them)
    ts = [threading.Thread(target=lambda: pytest.raises(BrokenPipeError, b.send, "x", {}), daemon=True)
          for _ in range(2)]
    for t in ts:
        t.start()
    assert _until(lambda: entered_count == 2, 5)
    b.close(force=True)
    for t in ts:
        t.join(3)
    assert ipc._GROK_STUCK[0] == 2
    b.p.stdin.go.set()
    assert _until(lambda: ipc._GROK_STUCK[0] == 0, 5)


def test_a_removal_is_written_even_while_the_log_has_stopped_growing(tmp_path):
    """S2: taken (its line written), then not delivered while compaction keeps failing and the log is at its cap:
    the removal is written all the same, so after a restart a resend isn't taken for a duplicate."""
    d = ipc.Dedup(str(tmp_path))
    d.compact_failing, d.compact_at = True, time.monotonic() + 3600
    cap = ipc.DEDUP_LOG_GROWTH_X * (4 * 1 + 1024)
    d.lines = cap                                                     # one more taken id still goes in
    assert d.add("x") is True
    d.remove("x")
    d._sync()
    assert "x" not in ipc.Dedup(str(tmp_path))


def test_an_add_that_fails_after_its_line_writes_a_removal(tmp_path, monkeypatch):
    """N1: the line went in, then add() failed: a removal follows it, so a restart doesn't take the id either."""
    d = _dedup_near_compaction(tmp_path)
    monkeypatch.setattr(d, "_compact", lambda soft=False: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        d.add("y")
    assert "y" not in d
    d._sync()
    assert "y" not in ipc.Dedup(str(tmp_path))


def test_a_failed_write_that_still_reaches_the_file_gets_its_removal(tmp_path):
    """Round 3 (M4a): a write that raised may still reach the file (the text buffer, flushed at the close). Its id
    is not `unlogged`, so remove() writes the removal, and after a restart the id is not taken."""
    d = ipc.Dedup(str(tmp_path))
    real = d.fh

    class Leaky:
        """Its write raises, but the line went into its buffer: the close flushes it to the file."""
        closed = False

        def __init__(self):
            self.buf = []

        def write(self, line):
            self.buf.append(line)
            raise OSError(28, "No space left on device")

        def close(self):
            for line in self.buf:
                real.write(line)
            real.close()
            self.closed = True
    d.fh = Leaky()
    assert d.add("z") is True
    assert "z" not in d.unlogged
    d.remove("z")
    d._sync()
    rows = [json.loads(x) for x in open(d.path, encoding="utf-8")]
    assert {"m": "z", "d": 1} in rows and any(r.get("m") == "z" and not r.get("d") for r in rows)
    assert "z" not in ipc.Dedup(str(tmp_path))                        # the restart doesn't take it
