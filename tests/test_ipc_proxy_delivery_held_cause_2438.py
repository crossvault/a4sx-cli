"""#2438: on the receiver two `held` receipts race for one message: the one the inbound hint predicts (with its cause,
`setting` / `mode_mismatch`) and Claude Code's own `peer_message_status` held (no cause). `send_rcpt` says each status
once, so whichever came first used to decide what the sender was told. Now both carry the hint's cause: the sender
gets held/setting (the crossSessionInbound text), never the generic held, whichever comes first.

Unit tests on a proxy that isn't started (the #2130 stub as the #3183 receiver), with Claude Code's own held delivered
inside the hand-over, before the predicted one (spec mesh-registry §28.1, §28.3, §28.4).
"""
from __future__ import annotations

import time

import pytest
from tests import test_ipc_proxy_delivery_2130 as d2130
from tests import test_ipc_proxy_delivery_local_error_3183 as l3183
from tests.test_ipc_proxy_delivery_2130 import clean_store  # noqa: F401  (fixture)

ipc = d2130.ipc


def _cc_held_first(p):
    """The hand-over, during which Claude Code's own held (no cause) for the native id reaches the proxy."""
    def deliver(label, sock, mode, text, mid, native_id=None, info=None):
        p.handed.append(mid)
        p.on_harness_control("bob", {"type": "control", "action": "peer_message_status", "status": "held",
                                     "orig_msg_id": native_id})
        return True
    p.deliver = deliver


@pytest.mark.parametrize("hint,cause,needle", [
    ("hold", "setting", "crossSessionInbound: hold"),
    ("bypass", "mode_mismatch", "different permission mode"),
    ("accept", None, "holds it for its person's approval")])   # nothing predicted: Claude Code's own, as it is
def test_claude_codes_own_held_first_still_carries_the_hints_cause(tmp_path, hint, cause, needle):
    p = l3183._receiver(tmp_path)
    p.inbound_hint = hint
    _cc_held_first(p)
    link = l3183.Link()
    p.on_frame(link, l3183._frame(rcpt=True))
    assert p.handed == [l3183.MID]
    assert l3183._answers(link) == [("rcpt", "held", cause)]   # one held: the predicted one after it is not said
    assert needle in ipc.rcpt_text("alice", "held", link.sent[0].get("detail"))   # what the sender then says


def test_the_predicted_held_first_is_unchanged(tmp_path):
    p = l3183._receiver(tmp_path)
    p.inbound_hint = "hold"
    nids = []
    p.deliver = lambda *a, native_id=None, **k: nids.append(native_id) or True
    link = l3183.Link()
    p.on_frame(link, l3183._frame(rcpt=True))
    p.on_harness_control("bob", {"type": "control", "action": "peer_message_status", "status": "held",
                                 "orig_msg_id": nids[0]})     # Claude Code's own, after: not said again
    p.on_harness_control("bob", {"type": "control", "action": "peer_message_status", "status": "expired",
                                 "orig_msg_id": nids[0]})     # a final one keeps no hold cause
    assert l3183._answers(link) == [("rcpt", "held", "setting"), ("rcpt", "expired", None)]


def test_a_harness_dropped_keeps_its_own_detail(tmp_path):
    p, _ = d2130._stub(tmp_path)
    link = d2130.FakeLink("p-bob")
    p.native_in["n-1"] = {"mid": "M9", "link": link, "name": "bob", "t": time.monotonic(), "said": set(),
                          "cause": "setting"}
    p.on_harness_control("bob", {"type": "control", "action": "peer_message_status", "status": "dropped",
                                 "drop_reason": "queue-full", "orig_msg_id": "n-1"})
    assert [(f["status"], f.get("detail")) for f in link.sent] == [("dropped", "queue_full")]
