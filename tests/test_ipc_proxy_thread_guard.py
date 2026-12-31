"""tests/_ipc_proxy_threads.py: a Proxy's endless loops are found by name, threads that ran before are not counted,
and `stop_proxy_threads` / `stop_person_hold` end and join them (the leak behind the 0.823.0 cut's grok_slots_2990
timeout). The autouse guard in tests/conftest.py uses `proxy_loop_threads(exclude=<threads before the test>)`."""
from __future__ import annotations

import os
import pathlib
import queue
import tempfile
import threading

import pytest

from tests._builders import load_python_module
from tests._ipc_proxy_threads import (accept_polls_stopped, proxy_loop_threads, stop_person_hold,
                                      stop_proxy_threads)

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_thread_guard", cache=False)


@pytest.fixture
def short_dir():
    d = tempfile.mkdtemp(prefix="ptg", dir="/tmp")
    yield d
    for n in os.listdir(d):
        try:
            os.unlink(os.path.join(d, n))
        except OSError:
            pass
    os.rmdir(d)


def _bare_proxy(sockdir):
    """Just enough of a Proxy for its supervisor, syncer and notice-socket loops."""
    p = object.__new__(ipc.Proxy)
    p.events = []
    p.event = lambda kind, **kw: p.events.append(kind)
    p.sup_q, p.sup_abandon_lock = queue.Queue(), threading.Lock()
    p.sync_wanted, p.sync_mirrors = threading.Event(), lambda: None
    p.sockdir, p.note_sock, p.note_ino = sockdir, None, None
    return p


def _start_loops(p):
    p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
    p.sup_thread.start()
    threading.Thread(target=p._syncer, daemon=True).start()
    p._bind_note_sock()
    assert p.note_sock


def _loops(exclude=()):
    return sorted(d.split(": ", 1)[1].split(" ")[0] for _, d in proxy_loop_threads(exclude=exclude))


@pytest.mark.skipif(os.name != "posix", reason="a unix notice socket")
def test_the_loops_are_found_and_stopped_and_older_threads_are_not_counted(short_dir):
    start = set(threading.enumerate())                        # whatever an earlier test of this worker left
    older = _bare_proxy(short_dir)
    _start_loops(older)
    before = set(threading.enumerate())                       # the guard's snapshot at the test's start
    p = _bare_proxy(short_dir)
    _start_loops(p)
    assert threading.current_thread() in before
    assert _loops(exclude=before) == ["_supervisor", "_syncer", "drain"]   # only the new proxy's
    assert stop_proxy_threads(p) == []                        # ended and joined
    assert _loops(exclude=before) == []
    assert len(_loops(exclude=start)) == 3                    # the older proxy's are untouched
    assert stop_proxy_threads(older) == [] and _loops(exclude=start) == []
    assert stop_proxy_threads(p) == []                        # twice is fine
    assert p.events == [] and older.events == []              # no supervisor_error / sync_error on the way out


@pytest.mark.skipif(os.name != "posix", reason="a unix socket")
@pytest.mark.parametrize("own_expire", [False, True])
def test_a_person_holds_accept_loop_is_stopped_even_after_its_own_expire_all(short_dir, own_expire):
    start = set(threading.enumerate())
    p = _bare_proxy(short_dir)
    p.harnesses = lambda: []
    h = ipc.PersonHold(p, os.path.join(short_dir, "hold.sock"))
    if own_expire:
        accept_polls_stopped(h)
    h.start()
    assert _loops(exclude=start) == ["_accept"]
    if own_expire:   # its own close() alone would leave accept() blocked for good
        h.expire_all()
    assert stop_person_hold(h) == []
    assert _loops(exclude=start) == []
