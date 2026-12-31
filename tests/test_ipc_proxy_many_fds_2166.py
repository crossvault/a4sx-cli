"""#2166: a proxy whose process has file descriptors numbered 1024 and above still pairs and delivers.

select() refuses any fd of 1024 or more ("filedescriptor out of range in select()"), so every new mesh link's I/O
loop ended at once (closed as `leaving`) and two proxies never paired. The I/O loops now wait with pf_wait (poll()).
"""
from __future__ import annotations

import os
import select
import socket

import pytest

resource = pytest.importorskip("resource")   # POSIX only (Windows keeps select(): sockets, 512)

from tests.test_ipc_proxy_delivery_2130 import ipc, pair, reg, short_tmp, clean_store, wait_for  # noqa: F401


@pytest.fixture
def high_fds():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1400
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip("the hard fd limit is too low to test fds above 1024")
    if soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    held = []
    try:
        while True:   # fill the low numbers, so what opens next is numbered 1024 and up
            try:
                r, w = os.pipe()
            except OSError:
                pytest.skip("couldn't open enough fds here")
            held += [r, w]
            if w >= 1100:
                break
        yield
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_pf_wait_takes_fds_select_refuses(high_fds):
    a, b = socket.socketpair()
    try:
        assert a.fileno() >= 1024
        with pytest.raises(ValueError):
            select.select([a], [], [], 0)
        assert ipc.pf_wait([a], [b], 0.05) == ([], [b])
        b.send(b"x")
        assert ipc.pf_wait([a], [], 0.5)[0] == [a]
        b.close()
        assert ipc.pf_wait([a], [], 0.5)[0] == [a]          # a hang-up counts as ready, as with select()
    finally:
        a.close()
        if b.fileno() >= 0:
            b.close()
    with pytest.raises(ValueError):
        ipc.pf_wait([-1], [], 0)


def test_two_proxies_with_fds_above_1024_pair_and_deliver(high_fds, pair):
    a, b = pair()                                            # pairing itself fails if a link's I/O loop dies
    a.send("bob", "hello from a busy process")
    assert wait_for(lambda: b.got("hello from a busy process"), timeout=20)
    assert not a.events("mesh_link_down")
