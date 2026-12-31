"""tests/_servers.py: a closed listener leaves no thread in accept(), a stuck server's shutdown() ends with an error."""
import http.server
import socket
import threading
import time

import pytest

from tests import _servers
from tests._servers import Listener


def _accepting(srv):
    """A thread inside srv.accept(), and what it got."""
    got = []

    def run():
        try:
            got.append(srv.accept()[0])
        except OSError as e:
            got.append(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    end = time.monotonic() + 10
    while not srv._inside and time.monotonic() < end:
        time.sleep(0.005)
    time.sleep(0.05)                          # past the counter, inside the system call
    return t, got


@pytest.mark.parametrize("wake", ["shutdown", "connect"])
def test_close_ends_the_thread_inside_accept_first(monkeypatch, wake):
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    t, got = _accepting(srv)
    if wake == "connect":                     # macOS, Windows: shutdown() on a listener is refused
        def refused(how):
            raise OSError("not connected")
        monkeypatch.setattr(srv, "shutdown", refused)
    srv.close()
    t.join(5)
    assert not t.is_alive() and srv.fileno() == -1
    assert isinstance(got[0], OSError)        # never a connection, not even close()'s own
    with pytest.raises(OSError):
        srv.accept()


def test_a_listener_nobody_can_wake_stays_open_and_says_so(monkeypatch):
    monkeypatch.setattr(_servers, "LIMIT_S", 0.2)
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    t, _got = _accepting(srv)
    with monkeypatch.context() as mp:
        mp.setattr(srv, "_wake", lambda: None)
        with pytest.raises(AssertionError, match="still inside accept"):
            srv.close()
    assert srv.fileno() >= 0
    srv.close()
    t.join(5)
    assert not t.is_alive()


def test_shutdown_of_a_stuck_server_fails_instead_of_waiting_forever(monkeypatch):
    monkeypatch.setattr(_servers, "LIMIT_S", 0.3)
    entered = threading.Event()
    go = threading.Event()

    class Stuck(http.server.HTTPServer):
        def get_request(self):
            entered.set()
            go.wait(20)                       # as an accept() whose connection another thread took
            raise OSError("nothing there")
    srv = Stuck(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    with socket.create_connection(srv.server_address, 5):
        assert entered.wait(5)
        with pytest.raises(AssertionError, match="serve_forever didn't end"):
            srv.shutdown()
    go.set()
    t.join(5)
    assert not t.is_alive()
    srv.shutdown()                            # one that ended: no wait, no error
    srv.server_close()
