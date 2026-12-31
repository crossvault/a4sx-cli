"""C11 delivery time limit (TTL) and drop: a message the receiver didn't confirm within the mesh's limit is
`expired` at the sender (told once, with its tag), and the receiver's proxy refuses it if it still arrives late
(dropped, never delivered). Conformance plan §3 C11, §2.4 (the test-only time knob); spec.md A §6.5 (`msg_expiry`,
DELIVERY_SKEW_S), A §6.2 (the sender's wait: ttl + 2 x skew + 5 s), A §6.1 (`DELIVERY_TEXTS`), B §6.

The real minimum limit is 30 s plus 60 s of clock allowance, so these cases need the `test_timing` object of the
--config test mode (conformance plan §2.4): a proxy that doesn't take it is skipped, never waited on for minutes."""
from __future__ import annotations

import signal
import time

import pytest

from ._proc import FAST, wait_for

TT = {"test_timing": {"delivery_ttl_min_s": 1, "delivery_skew_s": 0}}
EXPIRED_1S = "expired after 1 s: «bob» didn't confirm your message within mesh «lab»'s delivery time limit"


def _needs_knob(*cells):
    for c in cells:
        if not wait_for(lambda: c.events("test_timing"), timeout=1):   # logged before `start`
            if c.impl == "go":     # the Go proxy implements the knob from day one (conformance plan §2.4)
                pytest.fail("the Go proxy must take `test_timing` in --config and log the `test_timing` event")
            pytest.skip(f"{c.impl} proxy doesn't take `test_timing` in --config (conformance plan §2.4)")


def _ttl_pair(net, impls, ttl=1):
    net.reg.delivery[net.mesh_id] = {"v": 1, "ttl_s": ttl, "offline": "drop"}
    net.open()
    slow_ping = {"timing": {**FAST, "ping_s": 20.0}}      # the link outlives a frozen peer for the whole case
    a = net.cell("alice", impls[0], extra_conf=TT, mesh_extra=slow_ping)
    b = net.cell("bob", impls[1], extra_conf=TT, mesh_extra=slow_ping)
    _needs_knob(a, b)
    net.linked(a, b)
    return a, b


def test_an_unconfirmed_message_expires_at_the_sender_and_a_late_arrival_is_refused(net, impls):
    a, b = _ttl_pair(net, impls)
    b.proc.send_signal(signal.SIGSTOP)                 # bob's proxy takes nothing in and answers nothing
    try:
        a.send("bob", "secret words for a frozen bob")
        sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
        assert sent
        mid = sent[-1]["msg_id"]
        told = wait_for(lambda: [n for n in a.notices_for(mid) if EXPIRED_1S in n], timeout=20)
        assert told, a.cc.notices()
        assert "secret words" not in told[0] and "`a4sx mesh peers lab`" in told[0]
        assert wait_for(lambda: a.outcomes(msg_id=mid, status="expired", reason="ttl"))
    finally:
        b.proc.send_signal(signal.SIGCONT)
    # bob wakes up and reads the frame now: past its own limit, so it is dropped, never shown to bob's Claude
    assert wait_for(lambda: [e for e in b.events("drop") if e.get("reason") == "expired"], timeout=20)
    assert wait_for(lambda: b.outcomes(status="expired", reason="ttl"))
    time.sleep(1.0)
    assert b.cc.got("secret words") == []
    assert len([n for n in a.notices_for(mid) if "expired after" in n]) == 1     # said once, not again for "late"


def test_within_the_limit_a_message_is_delivered_and_confirmed(net, impls):
    a, b = _ttl_pair(net, impls, ttl=30)
    a.send("bob", "in time")
    assert wait_for(lambda: b.cc.got("in time"))
    sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
    assert wait_for(lambda: a.outcomes(msg_id=sent[-1]["msg_id"], status="inbox"))
    time.sleep(1.5)
    assert not a.notices_for(sent[-1]["msg_id"])       # delivered in time: silence
