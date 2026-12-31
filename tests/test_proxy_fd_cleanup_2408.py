"""#2408: verify shared test proxy teardown closes sockets/links and bounds open fds."""
from __future__ import annotations

import os
import socket
import sys
from types import SimpleNamespace

import pytest

from tests.conftest import stop_test_proxy


def _open_fd_count() -> int:
    if os.path.isdir("/proc/self/fd"):
        return len(os.listdir("/proc/self/fd"))
    return 0


def test_stop_test_proxy_closes_sockets_links_and_mesh():
    stopped = []
    s1, s2 = socket.socketpair()
    l1, l2 = socket.socketpair()
    fake = SimpleNamespace(
        mesh=SimpleNamespace(stop=lambda: stopped.append("mesh")),
        mirrors=[],
        links={"p1": SimpleNamespace(close=lambda: (stopped.append("link"), l1.close()))},
        note_sock=s1,
        zygote=None,
    )
    try:
        stop_test_proxy(fake)
        assert stopped == ["mesh", "link"]
        assert s1.fileno() == -1
        assert l1.fileno() == -1
    finally:
        s2.close()
        l2.close()


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="/proc/self/fd required")
def test_repeated_proxy_teardown_does_not_leak_fds():
    before = _open_fd_count()
    for _ in range(25):
        a, b = socket.socketpair()
        fake = SimpleNamespace(mesh=None, mirrors=[], links={"p": SimpleNamespace(close=b.close)},
                               note_sock=a, zygote=None)
        stop_test_proxy(fake)
    after = _open_fd_count()
    assert after - before <= 2, f"fd leak detected: before={before} after={after}"
