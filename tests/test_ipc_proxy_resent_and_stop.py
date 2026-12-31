"""CLI 1.0.8, the security reading of the resend and the drain at the stop:
A. a message that went out twice is "may not have arrived" at its time limit, never "not delivered, send it again" (the
   receiver may have the first copy and, restarted, no receipt of it to replay);
C. an id taken right before an orderly stop is still known after it;
D. without its session nothing goes to a cell that is offline: the stop doesn't wait for it (what waits for a cell that is
   online: tests/test_ipc_proxy_unsent.py).
"""
from __future__ import annotations

import os
import time

import pytest

from tests.test_ipc_proxy_delivery_2130 import ipc
from tests.test_ipc_proxy_delivery_queue import _qstub
from tests.test_ipc_proxy_resend_unconfirmed import AID, PEER, _drop_link, _lost_said, _make_mesh_link, _setup_route


def _ended(p, mid):
    return [(r["status"], r.get("reason")) for r in p.deliveries
            if r["msg_id"] == mid and r["status"] in ("lost", "expired", "dropped", "refused")]


@pytest.mark.parametrize("race", [False, True], ids=["link_drop", "reconnect_race"])
def test_a_resent_message_past_its_time_limit_is_lost_never_expired(tmp_path, monkeypatch, race):
    monkeypatch.delenv("A4SX_RESEND_UNCONFIRMED", raising=False)
    recv, _ = _qstub(tmp_path / "recv")
    recv.dedup.add("M-ttl")
    recv.dedup.tick()
    recv.dedup._drop_fh()
    recv.dedup = ipc.Dedup(recv.state)   # restarted with the same folder: the id is known, the receipt is gone
    back = _make_mesh_link("ins_" + "a" * 32)

    monkeypatch.setattr(ipc, "DELIVERY_DRAIN_ACK_S", 0.05)
    p, said = _qstub(tmp_path / "send")
    l1, l2 = _make_mesh_link(), _make_mesh_link()
    _setup_route(p, l1)
    p._send_out("bob", "hello", "M-ttl")
    if race:   # the pair's other link is there already
        l1.alive = False
        _setup_route(p, l2)
        p.sweep_link(l1)
    else:
        _drop_link(p, l1)
        _setup_route(p, l2)
    p.queues["bob"][0].pop("next_try", None)   # its backoff is over
    p.drain_queue("bob")
    assert [f["msg_id"] for f in l2.sent if f.get("op") == "msg"] == ["M-ttl"]
    assert recv.dedup.add("M-ttl") is False   # dropped as known
    recv.replay_rcpt_for(back, "M-ttl")
    assert back.sent == []                    # and no receipt

    p.dstate["M-ttl"]["t"] -= p.dstate["M-ttl"]["wait"] + 1
    p.sweep_deliveries()
    assert _ended(p, "M-ttl") == [("lost", "link_down")]
    assert len(_lost_said(said)) == 1 and not [t for _n, t in said if "not delivered" in t]
    assert "M-ttl" in p.swept   # a receipt that comes later still corrects it


@pytest.mark.parametrize("stop", [False, True])
def test_a_resent_message_that_ends_in_the_queue_is_lost(tmp_path, stop):
    p, said = _qstub(tmp_path)
    item = {"mid": "M-q", "resent_once": True, "ttl": 900, "exp": 0}
    if stop:
        p.queues["bob"] = [item]
        p._fail_queued_on_stop()
    else:
        p._queue_expired("bob", item)
    assert _ended(p, "M-q") == [("lost", "proxy_stopping" if stop else "link_down")]
    assert len(_lost_said(said)) == 1 == len(said)


def test_the_stop_doesnt_wait_for_an_offline_cell_without_a_session(tmp_path):
    p, _said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 2.0
    p.mesh.dial_wanted = lambda: None
    p.cells["bob"] = {"aid": AID, "t": time.monotonic(), "ident": ("msh_" + "a" * 32, PEER, "mbr_1")}
    assert p.queue_offline("bob", AID, "x", "M-gone")
    assert p.harness() is None and p.harness_present   # the session has ended, and nobody has noticed yet
    t0 = time.monotonic()
    p.stay_to_send()
    p._drain_before_stop()
    assert time.monotonic() - t0 < 0.5
    assert len(p.queues["bob"]) == 1   # still there to be reported


class _Exited(BaseException):
    pass


def _on_disk(p):
    with open(os.path.join(p.state, "dedup.log"), encoding="utf-8") as f:
        return f.read()


def test_the_stop_writes_the_taken_ids(tmp_path, monkeypatch):
    p, _said = _qstub(tmp_path)
    p.mesh = None
    for attr, val in (("mirrors", {}), ("reg", None), ("harness_present", False), ("note_sock", None),
                      ("listen_path", None)):
        setattr(p, attr, val)
    seen = []

    def gone(code):   # what the disk holds at the exit: os._exit writes nothing more
        seen.append(_on_disk(p))
        raise _Exited
    monkeypatch.setattr(ipc.os, "_exit", gone)
    p.dedup.add("M-taken")
    with pytest.raises(_Exited):
        p.shutdown()
    assert "M-taken" in seen[0]


def test_the_drain_writes_the_taken_ids(tmp_path):
    p, _said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 0.12
    p.dstate["M-wait"] = {"to": "bob", "peer": PEER, "link": None, "state": "sent", "caps": True, "t": time.monotonic()}
    p.dedup.add("M-in-drain")
    p._drain_before_stop()
    assert "M-in-drain" in _on_disk(p)
