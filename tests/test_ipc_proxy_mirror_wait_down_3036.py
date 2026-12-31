"""#3036 review, C10: a delivery handed to a mirror waits for its answer (MIRROR_DELIVER_WAIT_S, 15 s). A mirror that
goes down or is removed meanwhile wakes that wait at once, never after 15 s with `harness_unreachable:mirror_timeout`.

#3123 review B1: once handed over, the mirror may already have written the line, so a MESSAGE ends as the timeout
does, only at once (False, `uncertain`, never sent twice: #2177). A proxy-authored NOTICE (#3123 review D1: the
real link-down notice, mesh_link_notice -> mesh_local_notice, and control frames such as the native receipt) is
delivered by the proxy itself instead: a second copy of a notice is harmless, a lost one is not.

The fake mirror behaves as a real one towards the proxy: its report stream runs on the proxy's real reader thread,
and stopping it (closing its control channel) ends that stream (EOF), as the mirror exits. Every step is ordered by
events, never by sleeps.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time

import pytest

from tests.test_ipc_proxy_delivery_2130 import _stub, ipc
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test
from tests._servers import Listener

#: well under MIRROR_DELIVER_WAIT_S: a wait that was not woken fails this
WOKEN_WITHIN_S = 1.0


class _Proc:
    """A mirror handle with no process. `stop` closes the control channel: the mirror exits, so its report stream
    (`rfile`, read by the proxy's reader) reaches EOF, as MirrorHandle / PopenMirror's does. `answer` sends a report
    line while the mirror lives."""

    def __init__(self):
        self.dead, self.eof = threading.Event(), threading.Event()
        self._lines, self._more = [], threading.Condition()

    @property
    def rfile(self):
        def lines():
            while True:
                with self._more:
                    self._more.wait_for(lambda: self._lines or self.eof.is_set(), 30)
                    if self._lines:
                        line = self._lines.pop(0)
                    else:
                        return
                yield line
        return lines()

    def answer(self, ev):
        with self._more:
            if not self.eof.is_set():
                self._lines.append(json.dumps(ev) + "\n")
                self._more.notify_all()

    def exit(self):   # the mirror process ends (stopped, or on its own)
        with self._more:
            self.eof.set()
            self._more.notify_all()

    def poll(self):
        return 0 if self.dead.is_set() else None

    def stop(self):
        self.exit()

    def wait(self, timeout):
        return self.dead.wait(timeout)

    def terminate(self):
        self.exit()


class _Inbox:
    """Claude Code's inbox: a real unix socket; each connection's line is one copy."""

    def __init__(self):
        self.dir = a4t_tmp.short_tmp()
        self.path = os.path.join(self.dir, "in.sock")
        self.srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        self.srv.listen(8)
        self.copies, self.lock = [], threading.Lock()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = c.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                with self.lock:
                    self.copies.append(buf)
            # closed: the writer's recv() returns, as Claude Code closes the connection

    def close(self):
        self.srv.close()
        for f in (lambda: os.unlink(self.path), lambda: os.rmdir(self.dir)):
            try:
                f()
            except OSError:
                pass


@pytest.fixture
def inbox():
    i = _Inbox()
    yield i
    i.close()


def _setup(tmp_path, monkeypatch, writes=False):
    """A proxy with bob's mirror up (its reader running). The mirror takes deliveries (`handed`); with `writes` it
    really writes the line into the inbox (`in_inbox`) and is then removed before it can report: its answer is never
    sent (the mirror exits once its control channel closes)."""
    p, _said = _stub(tmp_path)
    evs = []
    p.event = lambda kind, **kw: evs.append((kind, kw))
    p.request_sync = lambda: None
    m = {"proc": _Proc(), "sock": "/m.sock", "pid": 4242, "deliver": True, "wlock": threading.Lock()}
    m["handed"], m["in_inbox"], m["rid"] = threading.Event(), threading.Event(), []

    def chan_write(proc, data, timeout):
        req = json.loads(data)
        m["rid"].append(req["rid"])
        if writes:
            def mirror_deliver():
                ipc.inbox_send(req["path"], req["line"].encode() + b"\n")
                m["in_inbox"].set()
                proc.eof.wait(30)   # its {"ok": true} would follow, but the mirror is stopped first: never sent
            threading.Thread(target=mirror_deliver, daemon=True).start()
        m["handed"].set()
    monkeypatch.setattr(ipc, "_chan_write", chan_write)
    with p.lock:
        p.mirrors["bob"] = m
    m["reader"] = threading.Thread(target=p._mirror_reader, args=("bob", m), daemon=True)
    m["reader"].start()
    return p, m, evs


def _in_thread(fn, *a, **kw):
    out, done = {}, threading.Event()

    def run():
        t0 = time.monotonic()
        out["ok"] = fn(*a, **kw)
        out["took"] = time.monotonic() - t0
        done.set()
    threading.Thread(target=run, daemon=True).start()
    return out, done


def _ended_at_once(out, done):
    assert done.wait(ipc.MIRROR_DELIVER_WAIT_S + 5)
    assert out["took"] < WOKEN_WITHIN_S, out


def _dropped_as_uncertain(out, evs, info):
    assert out["ok"] is False   # handed over: never written a second time
    assert info.get("uncertain") is True
    assert ("drop", {"reason": "harness_unreachable:mirror_down", "msg_id": "M1"}) in evs
    assert not any(k == "drop" and "mirror_timeout" in kw.get("reason", "") for k, kw in evs)


def test_a_mirror_removed_while_a_message_waits_on_it_ends_the_wait_at_once(tmp_path, monkeypatch):
    """The C10 race: MeshMode removes the mirror (its own policy handling) while a delivery waits on it."""
    p, m, evs = _setup(tmp_path, monkeypatch)
    info = {}
    out, done = _in_thread(p._deliver_via_mirror, m, "/inbox", "{}", "M1", info=info)
    assert m["handed"].wait(5)
    threading.Thread(target=p._drop_mirror, args=("bob",), daemon=True).start()
    _ended_at_once(out, done)
    _dropped_as_uncertain(out, evs, info)
    assert "bob" not in p.mirrors and not p.mdeliv


def test_a_mirror_that_dies_while_a_message_waits_on_it_ends_the_wait_at_once(tmp_path, monkeypatch):
    """The mirror's own end: its report stream reaches EOF, the reader's cleanup wakes the wait."""
    p, m, evs = _setup(tmp_path, monkeypatch)
    info = {}
    out, done = _in_thread(p._deliver_via_mirror, m, "/inbox", "{}", "M1", info=info)
    assert m["handed"].wait(5)
    m["proc"].exit()
    _ended_at_once(out, done)
    _dropped_as_uncertain(out, evs, info)
    assert ("mirror_lost", {"name": "bob", "pid": 4242}) in evs


@pytest.mark.parametrize("notice", [False, True])
def test_a_mirror_already_gone_is_never_handed_a_delivery(tmp_path, monkeypatch, notice):
    """Nothing was written: None (the caller delivers itself), message or notice."""
    p, m, evs = _setup(tmp_path, monkeypatch)
    p._drop_mirror("bob")
    info = {}
    assert p._deliver_via_mirror(m, "/inbox", "{}", "M1", info=info, notice=notice) is None
    assert not m["handed"].is_set() and "uncertain" not in info and not p.mdeliv
    assert ("mirror_deliver_unavailable", {"msg_id": "M1", "error": "mirror_down"}) in evs


def test_an_answer_that_came_before_the_mirror_went_is_kept(tmp_path, monkeypatch):
    """#3123 review N1: the mirror's answer is recorded under the lock, so a wake that comes right after it (the
    mirror goes) never throws an `ok` already in hand away. The wake runs the moment _mirror_delivered lets go of the
    lock, and the waiter finishes before _mirror_delivered goes on: an answer recorded only after the lock would be
    too late (the waiter would see none)."""
    p, m, evs = _setup(tmp_path, monkeypatch)
    inner, waiter_done = p.lock, threading.Event()
    answering = {}

    class HookLock:
        def acquire(self, *a, **kw):
            return inner.acquire(*a, **kw)

        def release(self):
            inner.release()
            if answering.pop("t", None) is threading.current_thread():   # the first release in _mirror_delivered
                p._mirror_gone(m)
                assert waiter_done.wait(5)

        __enter__ = acquire

        def __exit__(self, *exc):
            self.release()
    p.lock = HookLock()
    info = {}
    out, done = _in_thread(p._deliver_via_mirror, m, "/inbox", "{}", "M1", info=info)
    threading.Thread(target=lambda: done.wait(10) and waiter_done.set(), daemon=True).start()
    assert m["handed"].wait(5)

    def answer():
        answering["t"] = threading.current_thread()
        p._mirror_delivered({"rid": m["rid"][0], "ok": True})
    t = threading.Thread(target=answer, daemon=True)
    t.start()
    t.join(10)
    assert done.wait(5)
    assert out["ok"] is True and "uncertain" not in info
    assert not any(k == "drop" for k, _kw in evs)


def test_a_message_the_mirror_wrote_before_it_was_removed_is_never_written_twice(tmp_path, monkeypatch, inbox):
    """#3123 review B1 (the reviewer's probe): the mirror wrote the line into a real inbox and waits for Claude
    Code's close when MeshMode removes it. The proxy never writes it again: one copy, False and `uncertain`."""
    p, m, evs = _setup(tmp_path, monkeypatch, writes=True)
    p.harness = lambda pid=None: {"pid": os.getpid(), "messagingSocketPath": inbox.path}
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    info = {}
    out, done = _in_thread(p.deliver, "bob", m["sock"], "auto", "hello", "M1", info=info)
    assert m["in_inbox"].wait(5)
    p._drop_mirror("bob")
    _ended_at_once(out, done)
    _dropped_as_uncertain(out, evs, info)
    assert len(inbox.copies) == 1 and b"hello" in inbox.copies[0]


def _link_notice_setup(tmp_path, monkeypatch, inbox_path, wrote):
    """The real C10 path: bob's link closes, mesh_link_notice says so through mesh_local_notice, from bob's mirror."""
    from tests.test_ipc_proxy_delivery_2130 import FakeLink
    p, m, evs = _setup(tmp_path, monkeypatch, writes=wrote)
    p.harness = lambda pid=None: {"pid": os.getpid(), "messagingSocketPath": inbox_path}
    p.harness_present = True
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    link = FakeLink("ins_" + "b" * 32)
    link.entry = {"name": "bob"}
    return p, m, evs, link


@pytest.mark.parametrize("wrote", [False, True])
def test_the_link_down_notice_handed_to_a_mirror_that_is_removed_still_reaches_the_harness(tmp_path, monkeypatch,
                                                                                         inbox, wrote):
    """#3123 review D1: C10's notice is a text notice (mesh_link_notice -> mesh_local_notice -> deliver, no control
    frame). Handed to bob's mirror, which MeshMode removes meanwhile: the proxy writes it itself, at once. A mirror
    that had written it already leaves a second copy: harmless for a notice, never 0."""
    p, m, evs, link = _link_notice_setup(tmp_path, monkeypatch, inbox.path, wrote)
    out, done = _in_thread(p.mesh_link_notice, link, "token_expired")
    assert (m["in_inbox"] if wrote else m["handed"]).wait(5)
    p._drop_mirror("bob")
    _ended_at_once(out, done)
    text = ipc.MESH_NOTICES["token_expired"].encode()
    assert len(inbox.copies) == (2 if wrote else 1) and all(text in c for c in inbox.copies)
    assert any(k == "mesh_notice" and kw["key"] == f"{link.peer}:token_expired" for k, kw in evs)
    assert any(k == "mirror_deliver_unavailable" and kw["error"] == "mirror_down" for k, kw in evs)
    assert f"{link.peer}:token_expired" in p.mesh_noticed   # said: muted for its 10 minutes


def test_a_link_down_notice_that_reached_nobody_is_not_muted_for_10_minutes(tmp_path, monkeypatch):
    """#3123 review D1: mesh_local_notice counts a notice as said only once it was delivered; one that reached no
    inbox (the mirror went, and the proxy's own write failed too) is said again the next time."""
    missing = os.path.join(a4t_tmp.short_tmp(), "none.sock")
    p, m, evs, link = _link_notice_setup(tmp_path, monkeypatch, missing, False)
    out, done = _in_thread(p.mesh_link_notice, link, "token_expired")
    assert m["handed"].wait(5)
    p._drop_mirror("bob")
    _ended_at_once(out, done)
    assert not any(k == "mesh_notice" for k, _kw in evs)
    assert f"{link.peer}:token_expired" not in p.mesh_noticed
    os.rmdir(os.path.dirname(missing))


@pytest.mark.parametrize("wrote", [False, True])
def test_a_native_receipt_handed_to_a_mirror_that_is_removed_still_reaches_the_harness(tmp_path, monkeypatch, inbox,
                                                                                      wrote):
    """A control frame (the native receipt's peer_message_status, as native_receipt builds it) counts as a notice."""
    p, m, evs = _setup(tmp_path, monkeypatch, writes=wrote)
    p.harness = lambda pid=None: {"pid": os.getpid(), "messagingSocketPath": inbox.path}
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    ctl = {"msgV": 1, "msg_id": "c-1", "type": "control", "action": "peer_message_status", "status": "delivered",
           "orig_msg_id": "n-1"}
    info = {}
    out, done = _in_thread(p.deliver, "bob (receipt)", m["sock"], "prompting", None, "N1", info=info, ctl=ctl)
    assert (m["in_inbox"] if wrote else m["handed"]).wait(5)
    p._drop_mirror("bob")
    _ended_at_once(out, done)
    assert out["ok"] is True and "uncertain" not in info   # #3123 review N2
    assert len(inbox.copies) == (2 if wrote else 1) and all(b"peer_message_status" in c for c in inbox.copies)
    assert ("mirror_deliver_unavailable", {"msg_id": "N1", "error": "mirror_down"}) in evs


def _two_sessions(p, paths, kind=None):
    """AHP phase 4: two live sessions of the cell (the host attached one), each with its own inbox."""
    recs = [{"pid": 7001 + i, "messagingSocketPath": path, **({"harness": kind} if kind else {})}
            for i, path in enumerate(paths)]
    p.attached = {recs[1]["pid"]: True}
    p.harnesses = lambda: list(recs)
    p.harness = lambda pid=None: next((r for r in recs if pid is None or r["pid"] == pid), None)
    return recs


def test_a_link_down_notice_to_two_sessions_reaches_both_when_the_mirror_goes(tmp_path, monkeypatch, inbox):
    """#3123 review N3: a notice of the cell goes to every session (HARNESS_ALL), each its own deliver(); `notice`
    holds for each. The first is handed to bob's mirror, which is removed: the proxy writes it itself; the second
    finds no mirror and goes direct. One copy in each session's inbox, never 0 in the first."""
    other = _Inbox()
    try:
        p, m, evs, link = _link_notice_setup(tmp_path, monkeypatch, inbox.path, False)
        _two_sessions(p, [inbox.path, other.path])
        out, done = _in_thread(p.mesh_link_notice, link, "token_expired")
        assert m["handed"].wait(5)
        p._drop_mirror("bob")
        _ended_at_once(out, done)
        assert len(inbox.copies) == 1 and len(other.copies) == 1
        assert f"{link.peer}:token_expired" in p.mesh_noticed
    finally:
        other.close()


@pytest.mark.parametrize("sessions", [1, 2])
def test_a_notice_that_may_be_in_the_session_stays_muted(tmp_path, monkeypatch, sessions):
    """#3123 review N1: a notice whose delivery ended uncertain (here a Grok session's: it may be in the session) is
    said: muted for its 10 minutes, so a flapping link never repeats it once per flap. With two sessions, both
    uncertain, the uncertainty carries through the HARNESS_ALL fan-out."""
    p, m, evs, link = _link_notice_setup(tmp_path, monkeypatch, "/nonexistent", False)
    if sessions == 2:
        _two_sessions(p, ["/a", "/b"], kind="grok")
    else:
        p.harness = lambda pid=None: {"pid": 7001, "messagingSocketPath": "/a", "harness": "grok"}
    calls = []

    def grok(h, *a, info=None, **kw):
        calls.append(h["pid"])
        if info is not None:
            info["uncertain"] = True
        return False
    p._deliver_grok = grok
    p.mesh_link_notice(link, "token_expired")
    assert len(calls) == sessions
    assert not any(k == "mesh_notice" for k, _kw in evs)
    assert f"{link.peer}:token_expired" in p.mesh_noticed
