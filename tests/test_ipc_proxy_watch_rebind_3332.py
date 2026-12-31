"""#3332: AttachHandler._watch must detach & stop delivery BEFORE writing its a4sx.ctl line.

Port of Go's deterministic TestAttachWatchLeavesBeforeItsControlLine (ipcproxy-go/internal/proxy/attach_test.go):
when a watch ends with `rebound`, `unbound`, or `replaced`, it stops taking messages and leaves the endpoint's
active watcher map BEFORE its control line goes out. A peer delivery arriving in the window between leaving and
the control write takes the normal no-watcher path (never written to the departing watcher), and once the new
session's watcher attaches, the message delivers cleanly to the new watcher.
"""
from __future__ import annotations

import json
import socket
import sys
import threading

import pytest

from tests.test_cc_attach_proxy import (  # noqa: F401
    IID,
    OTHER_IID,
    SID,
    SID2,
    attach,
    binds,
    bound_here,
    me,
    open_watch,
    read_line,
    regs,
    relayed,
    start,
    wait,
)
from tests.test_cc_attach_proxy import ipc

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")


class _CtlSpySock:
    """Wraps a watcher's server-side socket to inspect endpoint/watcher state right at the ctl write."""

    def __init__(self, sock, ep, w):
        self._sock = sock
        self._ep = ep
        self._w = w
        self.saw_ctl = False
        self.in_map = None
        self.deliver_ok = None
        self.writes = []

    def send(self, data, *args, **kwargs):
        self.writes.append(bytes(data))
        if b'"a4sx.ctl"' in data:
            with self._ep.lock:
                self.in_map = self._w in self._ep.watchers.values()
            # self._w.lock is held by AttachWatcher._write on this thread
            self.saw_ctl = True
            self.deliver_ok = not self._w.leaving
        return self._sock.send(data, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._sock, name)


@pytest.mark.parametrize("reason", ["rebound", "unbound"])
def test_attach_watch_leaves_before_its_control_line(attach, monkeypatch, reason):
    """Deterministic port of Go's TestAttachWatchLeavesBeforeItsControlLine, plus redelivery to the new watcher."""
    monkeypatch.setattr(ipc, "ATTACH_RECHECK_S", 0.05)
    monkeypatch.setattr(ipc, "attach_pipe_on", lambda: False)
    ep = start(attach)
    bound_here(attach.d, sid=SID, iid=IID)

    st_code, sock, buf = open_watch(ep)
    assert st_code == 200
    try:
        assert wait(lambda: ep.watcher(SID) is not None), "initial watcher did not attach"
        w = ep.watcher(SID)
        spy = _CtlSpySock(w.sock, ep, w)
        with w.lock:
            w.sock = spy

        forced = []
        hook_entered = threading.Event()
        release_hook = threading.Event()

        def on_watch_end():
            hook_entered.set()
            release_hook.wait(timeout=5.0)
            # Forced delivery right between detach_watcher and send_ctl: must NOT go to departing watcher.
            ok = attach.p.deliver("bob", None, "direct", relayed("late", "bob"), "01ABE.L2")
            forced.append(ok)

        monkeypatch.setattr(ipc, "_ATTACH_WATCH_END_HOOK", on_watch_end)

        if reason == "rebound":
            # Rebind this cell to a different session (SID2) -> old watcher ends with a4sx.ctl rebound.
            binds(attach.d, {SID2: {"instance_id": IID, "seq": 5}}, seq=5)
        else:
            # Unbind completely -> old watcher ends with a4sx.ctl unbound.
            binds(attach.d, {}, seq=5)

        assert hook_entered.wait(timeout=5.0), "watch did not reach end hook after binding change"

        # While blocked right before the ctl write, a direct deliver() must fail closed (no watcher / not_ready).
        ok_blocked = attach.p.deliver("bob", None, "direct", relayed("during-rebind", "bob"), "01ABE.L1")
        assert ok_blocked is False
        assert any(kind == "drop" and kw.get("msg_id") == "01ABE.L1" and kw.get("reason") == "no_harness"
                   for kind, kw in attach.ev), attach.ev

        release_hook.set()

        # Departing watcher receives ONLY the a4sx.ctl line, never any peer message, then EOF.
        line, rest = read_line(sock, buf)
        assert line == {"type": "a4sx.ctl", "code": reason}, line
        eof_line, _ = read_line(sock, rest)
        assert eof_line is None, f"unexpected trailing line on departing watcher: {eof_line!r}"
    finally:
        sock.close()

    assert forced == [False], "delivery between detach and ctl write must not succeed"
    assert spy.saw_ctl is True
    assert spy.in_map is False, "watcher was still in endpoint map at ctl write"
    assert spy.deliver_ok is False, "watcher was still accepting deliveries at ctl write"
    assert all(b'"a4sx.peer_message"' not in chunk for chunk in spy.writes)

    # Restore hook before attaching the new session's watcher.
    monkeypatch.setattr(ipc, "_ATTACH_WATCH_END_HOOK", lambda: None)

    # Now bind SID2 to our process and attach the new session's watcher: retry delivers cleanly.
    pid, st = me()
    regs(attach.d, {"host_pid": pid, "proc_start": st, "session_id": SID2, "seq": 6}, seq=6)
    binds(attach.d, {SID2: {"instance_id": IID, "seq": 7}}, seq=7)
    st_code2, sock2, buf2 = open_watch(ep)
    assert st_code2 == 200
    try:
        assert wait(lambda: ep.watcher(SID2) is not None), "new session watcher did not attach"
        assert attach.p.deliver("bob", None, "direct", relayed("during-rebind", "bob"), "01ABE.L1") is True
        delivered, _ = read_line(sock2, buf2)
        assert delivered is not None
        assert delivered["type"] == "a4sx.peer_message"
        assert delivered["from"] == "bob"
        assert "during-rebind" in delivered["body"]
    finally:
        sock2.close()


def test_attach_watch_replaced_stops_delivery_before_ctl_line(attach, monkeypatch):
    """When a second watch replaces an existing watch for the same session, old stops delivery before `replaced` ctl."""
    monkeypatch.setattr(ipc, "ATTACH_RECHECK_S", 0.05)
    monkeypatch.setattr(ipc, "attach_pipe_on", lambda: False)
    ep = start(attach)
    bound_here(attach.d, sid=SID, iid=IID)

    st_code1, sock1, buf1 = open_watch(ep)
    assert st_code1 == 200
    try:
        assert wait(lambda: ep.watcher(SID) is not None)
        w1 = ep.watcher(SID)
        spy = _CtlSpySock(w1.sock, ep, w1)
        with w1.lock:
            w1.sock = spy

        st_code2, sock2, buf2 = open_watch(ep)
        assert st_code2 == 200
        try:
            line, rest = read_line(sock1, buf1)
            assert line == {"type": "a4sx.ctl", "code": "replaced"}, line
            assert spy.saw_ctl is True
            assert spy.in_map is False
            assert spy.deliver_ok is False
            # w1 must refuse direct send() even if a caller held a reference to it.
            assert w1.send(b'{"type":"a4sx.peer_message"}\n') == (False, False)
        finally:
            sock2.close()
    finally:
        sock1.close()


def test_a_message_after_the_watch_stopped_waits_for_the_next_one(attach):
    """A watch that closes its sending side (its session is another cell) gets no more messages: such a message isn't
    delivered, and the cell's own session gets it once it is attached."""
    ep = start(attach)
    bound_here(attach.d, sid=SID, iid=IID)
    code, sock, buf = open_watch(ep)
    assert code == 200 and wait(lambda: ep.watcher(SID) is not None)
    try:
        assert attach.p.deliver("bob", None, "direct", relayed("before", "bob"), "01ABF.L1") is True
        sock.shutdown(socket.SHUT_WR)
        assert wait(lambda: ep.watcher(SID) is None)
        assert attach.p.deliver("bob", None, "direct", relayed("after", "bob"), "01ABF.L2") is False
        line, rest = read_line(sock, buf)
        assert "before" in line["body"]
        assert read_line(sock, rest)[0] is None
    finally:
        sock.close()
    pid, st = me()
    regs(attach.d, {"host_pid": pid, "proc_start": st, "session_id": SID2, "seq": 6}, seq=6)
    binds(attach.d, {SID2: {"instance_id": IID, "seq": 7}}, seq=7)
    code, sock, buf = open_watch(ep)
    try:
        assert code == 200 and wait(lambda: ep.watcher(SID2) is not None)
        assert attach.p.deliver("bob", None, "direct", relayed("after", "bob"), "01ABF.L2") is True
        assert "after" in read_line(sock, buf)[0]["body"]
    finally:
        sock.close()
