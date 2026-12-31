"""CLI 1.0.3: a session record that can't be read just now, and which session of a claude-attach cell counts as running.

The lookup of the inbox stops at the newest bound session when its record can't be read. What an earlier lookup said about
another session is no answer then: the session seen last counts, and only while its process runs. The Go proxy has the same
tests (ipcproxy-go/internal/proxy/unread_presence_test.go).
"""
from __future__ import annotations

import os
import subprocess
import sys
import types

import pytest

from tests.test_ipc_proxy_unread import P, held, host, put


def child():
    return subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)


def end(c):
    c.stdin.close()
    c.wait(10)


@pytest.fixture
def cell(tmp_path, monkeypatch):
    """A claude-attach cell; its bound sessions are `regs`, newest first; no inbox can be used now (as in plan mode)."""
    p = host(tmp_path)
    p.conf, p.session_last, p.regs = {"harness": P.ATTACH_HARNESS}, None, []
    p.attach_ep = types.SimpleNamespace(dir=str(tmp_path), iid="i1", newest=lambda: None)
    for name, f in {"attach_pipe_on": lambda: True, "pf_is_pipe_path": lambda x: x == "pipe",
                    "_attach_regs": lambda d: (None, list(p.regs)), "pf_start_matches": lambda a, b: a == b,
                    "attach_resolve": lambda d, pid, start: (f"s{pid}", {"instance_id": "i1"}),
                    "attach_cc_sessions_dir": lambda c: str(tmp_path), "attach_cc_inbound": lambda *a: None,
                    "attach_inbound_verdict": lambda i: None, "attach_read_mode": lambda *a: None,
                    "attach_pipe_class": lambda *a: None}.items():
        monkeypatch.setattr(P, name, f)
    monkeypatch.setattr(P, "ATTACH_PIPE_CACHE_S", 0.0)

    def session(pid):
        """`pid` is bound to this cell from now on, as its newest session."""
        start = P.proc_start(pid)
        put(tmp_path / f"{pid}.json", {"pid": pid, "cwd": "/x", "procStart": start, "procStartFt": start,
                                       "sessionId": f"s{pid}", "messagingSocketPath": "pipe",
                                       "peerProtocol": next(iter(P.ATTACH_PIPE_PEER_PROTOCOLS))})
        p.regs.insert(0, {"host_pid": pid, "proc_start": start, "seq": len(p.regs) + 1})
        return tmp_path / f"{pid}.json", (pid, start)
    p.session = session
    return p


def now(p):
    return p._session_now(p._attach_record())


@pytest.mark.parametrize("seen_last", [False, True])
def test_an_ended_session_doesnt_count_as_running_while_the_newest_record_cant_be_read(cell, seen_last):
    c = child()
    try:
        _, first = cell.session(c.pid)
        assert now(cell) == first              # it runs, though no inbox can be used
        cell.session_last = first if seen_last else None
    finally:
        end(c)
    path, newest = cell.session(os.getpid())
    with held(path):
        assert now(cell) is None
        assert now(cell) is None
    assert now(cell) == newest


def test_a_session_that_runs_still_counts_while_its_record_cant_be_read(cell):
    path, me = cell.session(os.getpid())
    assert now(cell) == me
    cell.session_last = me
    cell._rec_cache.clear()
    with held(path):
        assert now(cell) == me


def test_a_session_that_ends_during_the_look_doesnt_count(cell, monkeypatch):
    """Its record can't be read, and its process ends right after the look that still found it alive."""
    c = child()
    try:
        path, first = cell.session(c.pid)
        assert now(cell) == first
        cell.session_last = first
        cell._rec_cache.clear()
        with held(path):
            h = cell._attach_record()
            end(c)
            assert h is None and cell._session_now(h) is None
    finally:
        end(c)


def test_a_record_that_was_half_written_is_read_again_behind_the_same_stat(tmp_path):
    """Broken content says "none" (it isn't unread), but it isn't kept either: the whole one may come behind that stat."""
    p, path = host(tmp_path), tmp_path / "1.json"
    whole = '{"pid": 1, "cwd": "/x", "name": "bob"}'
    put(path, whole[:-1] + " ")
    st = os.stat(path)
    assert p._record_read(str(path)) is None
    put(path, whole)
    os.utime(path, ns=(st.st_mtime_ns, st.st_mtime_ns))
    again = os.stat(path)
    assert (again.st_ino, again.st_mtime_ns, again.st_size) == (st.st_ino, st.st_mtime_ns, st.st_size)
    assert p._record_read(str(path))["name"] == "bob"
