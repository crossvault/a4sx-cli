"""#3123 follow-up: waking a gone mirror's waiting deliveries (_mirror_gone) runs before the mirror's process is
reaped (reader) or stopped (_drop_mirror). An error in it must never skip either: the reader still reaps its process
(no zombie left behind) and _drop_mirror still stops it. The error is logged as the reader's existing
`drop` / `mirror_error:<class>` event."""
import os
import subprocess
import sys
import threading

import pytest

from tests.test_ipc_proxy_scale import ipc, stub

pytestmark = pytest.mark.skipif(os.name == "nt", reason="waitpid zombie check is POSIX")


class _Proc:
    """A mirror handle around a real child process that has already exited: until reaped, it is a zombie."""

    def __init__(self):
        self.popen = subprocess.Popen([sys.executable, "-c", "pass"])
        self.dead = threading.Event()
        self.rfile = []          # the report stream is at EOF: the mirror is gone
        self.reaped = self.stopped = 0

    def reap(self):
        self.reaped += 1
        self.popen.wait(10)

    def stop(self):
        self.stopped += 1

    def wait(self, timeout):
        return True

    def terminate(self):
        pass


def _boom(m):
    raise RuntimeError("injected")


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    p = stub(tmp_path)
    p.request_sync = lambda: None
    monkeypatch.setattr(p, "_mirror_gone", _boom, raising=False)
    return p


def test_an_error_while_waking_deliveries_never_skips_the_reap(proxy):
    m = {"proc": _Proc(), "pid": 1}
    proxy.mirrors["bob"] = m
    proxy._mirror_reader("bob", m)
    assert m["proc"].reaped == 1
    with pytest.raises(ChildProcessError):      # reaped: no zombie is left for this pid
        os.waitpid(m["proc"].popen.pid, os.WNOHANG)
    assert ("drop", {"reason": "mirror_error:RuntimeError", "name": "bob"}) in proxy.events
    assert "bob" not in proxy.mirrors and any(k == "mirror_lost" for k, _ in proxy.events)


def test_an_error_while_waking_deliveries_never_skips_the_stop(proxy):
    m = {"proc": _Proc(), "pid": 1}
    proxy.mirrors["bob"] = m
    proxy._drop_mirror("bob")
    m["proc"].reap()
    assert m["proc"].stopped == 1
    assert ("drop", {"reason": "mirror_error:RuntimeError", "name": "bob"}) in proxy.events
    assert any(k == "mirror_down" for k, _ in proxy.events)


def test_a_proxy_without_pending_deliveries_marks_the_mirror_gone(tmp_path):
    p = stub(tmp_path)
    del p.mdeliv                                 # a bare Proxy: _mirror_gone must not raise on it
    m = {"proc": _Proc(), "pid": 1}
    p._mirror_gone(m)
    m["proc"].reap()
    assert m["gone"] is True
