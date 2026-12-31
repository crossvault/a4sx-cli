"""Cell self-update S1d-1, H1 of the review: the boundary lock (update-boundary.lock) never stands between a
mesh message and its harness: with the switch off no lock is taken (none is even created); with it on (S1d-2) every
hand-over takes it, and any error fails open. Two real proxies on a real mesh link (the #2130 pair,
tests/test_ipc_proxy_delivery_2130.py), the receiver with its real update hook: a lock path that can't be opened (a
planted directory) fails open, and a release that fails never turns a message already handed over into a bad frame."""
from __future__ import annotations

import json
import os

import pytest
from tests import test_ipc_proxy_delivery_2130 as d2130
from tests.test_ipc_proxy_delivery_2130 import clean_store, pair, reg, short_tmp, wait_for  # noqa: F401  (fixtures)

ipc = d2130.ipc


def _hooked(cell):
    """The receiver's update hook, as its run() starts it (a private runtime dir, as the launcher makes it)."""
    os.chmod(cell.p.rt, 0o700)
    cell.p.start_update_hook()
    assert cell.p.update_hook is not None
    return cell.p.update_hook


def _delivered(a, b, body):
    assert wait_for(lambda: b.got(body)), body
    assert wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "inbox"])
    assert not [e for e in a.events("outcome") if e.get("detail") == "bad_frame"]
    assert len(b.got(body)) == 1


@pytest.mark.parametrize("switch", [False, True])
def test_h1_a_lock_path_that_cant_be_opened_never_stops_delivery(pair, monkeypatch, switch):  # noqa: F811
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", switch)
    a, b = pair()
    h = _hooked(b)
    lock = os.path.join(h.state, ipc.SU_BOUNDARY_LOCK)
    os.mkdir(lock)                                       # the reviewer's repro: a directory where the lock goes
    held = None
    if switch:                                           # even a request past staging: fail open, as nothing can lock
        held = ipc.SuLock(h.state, ipc.SU_REQUEST_LOCK).__enter__()   # its launcher runs it (no sweep ends it)
        ipc.pf_write_private(os.path.join(h.state, ipc.SU_PENDING_FILE),
                             json.dumps({"req_id": "r1", "state": "waiting", "source": "cli"}).encode())
    try:
        a.send("bob", "through the planted dir")
        _delivered(a, b, "through the planted dir")
    finally:
        if held is not None:
            held.__exit__()
    assert os.path.isdir(lock)


@pytest.mark.parametrize("switch", [False, True])
def test_h1_off_no_lock_file_is_ever_created_and_on_every_hand_over_takes_it(pair, monkeypatch, switch):  # noqa: F811
    """S1d-2 (the #3182 carry-over): with the switch on, every hand-over takes the boundary lock, nothing pending
    included (no unlocked read of the pending state decides it); with it off, none is ever made."""
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", switch)
    a, b = pair()
    h = _hooked(b)
    calls = []
    real = ipc.pf_open_regular
    monkeypatch.setattr(ipc, "pf_open_regular", lambda path, *x, **k: calls.append(path) or real(path, *x, **k))
    a.send("bob", "nothing pending here")
    _delivered(a, b, "nothing pending here")
    assert os.path.lexists(os.path.join(h.state, ipc.SU_BOUNDARY_LOCK)) is switch
    assert bool([c for c in calls if c.endswith(ipc.SU_BOUNDARY_LOCK)]) is switch


def test_h1_a_release_that_fails_never_makes_a_handed_message_a_bad_frame(pair, monkeypatch):  # noqa: F811
    a, b = pair()
    h = _hooked(b)

    class Bad:
        def release(self):
            raise OSError("EIO on close")
    monkeypatch.setattr(h, "hand_lock", lambda: Bad())
    a.send("bob", "released badly")
    _delivered(a, b, "released badly")
