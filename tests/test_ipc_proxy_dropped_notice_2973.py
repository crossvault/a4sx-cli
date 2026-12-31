"""#2973: the sender's "dropped" (and "inbox_uncertain") notice no longer names Claude Code for every harness.

The receiver may run Grok, Codex, agy, OpenCode or Claude Code, and nothing the sending proxy knows about the peer
names its harness reliably (no harness field in the hello, the announcement or a receipt), so the texts are neutral:
"{p}'s agent session". A receipt's peer-supplied fields never reach the text: only the fixed {why} map does.
"""
from __future__ import annotations

import pytest

from tests.test_ipc_proxy_delivery_2130 import ROOT, FakeLink, _stub, ipc
from tests.test_ipc_proxy_delivery_2130 import clean_store  # noqa: F401  (fixture)

NOTICE = "[a4sx ipc-proxy notice]"
PEER = "grok-vm-01"

DROPPED = ("Not delivered: grok-vm-01's agent session dropped your message at its inbox ({why}), so it did not reach "
           "grok-vm-01's agent and won't. Wait a minute, then send it again once if it still matters.")
UNCERTAIN = ("grok-vm-01's a4sx handed your message to its agent session, which didn't confirm taking it, so it most "
             "likely arrived. Don't resend it; if it matters, ask grok-vm-01 whether it got it.")
#: Exactly as printed
LATE_DROPPED = ("[a4sx ipc-proxy notice] Correction: your message to grok-vm-01, reported as not confirmed, was not "
                "delivered after all: grok-vm-01's agent session dropped it at its inbox, so it did not reach "
                "grok-vm-01's agent. Send it again once if it still matters.")
#: #2973 widened: not even the hold texts name Claude Code any more; the sender can't
#: know the receiver's harness (tests/test_ipc_proxy_rcpt_no_harness_2973.py guards every harness name)
CC_ONLY = set()


@pytest.mark.parametrize("detail,why", [
    ("rate_limit", "its rate limit"), ("duplicate", "a duplicate"), ("queue_full", "its queue is full"),
    ("relay_loop", "a relay loop"), ("bad_frame", "its proxy couldn't read it"),
    (None, "a rate limit, a duplicate or a full queue")])
def test_the_dropped_text_is_neutral_for_every_reason(detail, why):
    assert ipc.rcpt_text(PEER, "dropped", detail) == DROPPED.format(why=why)


@pytest.mark.parametrize("raw", ["Grok", "Claude Code", "Codex", "<script>", "grok build 0.9 (evil)"])
def test_a_peer_supplied_detail_never_becomes_the_harness_or_the_reason(raw):
    t = ipc.rcpt_text(PEER, "dropped", raw)
    assert t == DROPPED.format(why="a rate limit, a duplicate or a full queue")
    assert raw not in t


def test_no_sender_notice_names_claude_code_except_its_own_hold():
    named = {k for k, v in ipc.RCPT_TEXTS.items() if "Claude Code" in v}
    assert named == CC_ONLY, named
    assert not [v for v in ipc.Proxy.LATE_WHY.values() if "Claude Code" in v]
    assert not [v for v in ipc.RCPT_DROP_WHY.values() if "Claude Code" in v]


def test_the_dropped_texts_take_only_the_peer_name_and_the_fixed_reason():
    import string
    fields = {f for _, f, _, _ in string.Formatter().parse(ipc.RCPT_TEXTS["dropped"]) if f}
    assert fields == {"p", "why"}
    assert {f for _, f, _, _ in string.Formatter().parse(ipc.RCPT_TEXTS["inbox_uncertain"]) if f} == {"p"}
    assert {f for _, f, _, _ in string.Formatter().parse(ipc.Proxy.LATE_WHY["dropped"]) if f} == {"p"}
    assert {f for _, f, _, _ in string.Formatter().parse(ipc.RCPT_TEXTS["late_dropped"]) if f} == {"p", "why"}


def test_a_dropped_receipt_from_a_grok_cell_is_told_neutrally(tmp_path):
    p, said = _stub(tmp_path)
    link = FakeLink("p-grok")
    p.track_sent("M1", PEER, link, True)
    # a receipt carrying extra peer-made fields: none of them is read into the notice
    p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "dropped", "detail": "bad_frame",
                      "harness": "Claude Code", "agent": "Grok Build"})
    assert len(said) == 1 and said[0][0] == PEER
    text = said[0][1]
    assert text.startswith(f"{NOTICE} {DROPPED.format(why='its proxy couldn' + chr(39) + 't read it')}\n")
    assert "Claude Code" not in text and "Grok Build" not in text


def test_an_uncertain_hand_over_is_told_neutrally(tmp_path):
    p, said = _stub(tmp_path)
    link = FakeLink("p-grok")
    p.track_sent("M2", PEER, link, True)
    p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": "M2", "status": "inbox", "detail": "uncertain"})
    assert len(said) == 1 and said[0][1].startswith(f"{NOTICE} {UNCERTAIN}\n")


def test_a_late_drop_after_not_confirmed_is_told_neutrally(tmp_path):
    p, said = _stub(tmp_path)
    p.deliver = lambda *a, **k: True
    link = FakeLink("ins_" + "g" * 32)
    p.track_sent("M3", PEER, link, True)
    link.alive = False
    p.sweep_link(link)
    n = len(said)
    again = FakeLink("ins_" + "g" * 32)
    p.on_frame(again, {"v": 1, "op": "rcpt", "msg_id": "M3", "status": "dropped", "detail": "rate_limit"})
    assert len(said) == n + 1 and said[-1][1].startswith(f"{LATE_DROPPED}\n")


def test_a_late_denial_keeps_the_late_refused_text(tmp_path):
    """Only a late drop got the review's new sentence; a late denial still says not to resend."""
    p, said = _stub(tmp_path)
    p.deliver = lambda *a, **k: True
    link = FakeLink("ins_" + "h" * 32)
    p.track_sent("M4", PEER, link, True)
    link.alive = False
    p.sweep_link(link)
    p.on_frame(FakeLink("ins_" + "h" * 32), {"v": 1, "op": "rcpt", "msg_id": "M4", "status": "denied"})
    assert said[-1][1].startswith(f"{NOTICE} " + ipc.RCPT_TEXTS["late_refused"].format(
        p=PEER, why=f"it was declined on {PEER}'s side") + "\n")


def test_no_pending_marker_is_left_for_these_texts():
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    assert "PENDING cell01" not in src
    assert src.count("tester-approved (cell01, 2026-12-11), verbatim — a4sx msg b9fb8a0d") == 4
