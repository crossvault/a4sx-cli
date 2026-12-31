"""Parity & backward-compatibility tests for G3 Part B Step 2B (`pull_only` capability & sender notice)."""

from __future__ import annotations

import json
import pathlib
import shutil
import time
import weakref

import pytest

from tests import _short_tmp as a4t_tmp
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_pull_only_step2b", cache=False)


class FakeLink:
    mesh_link = False

    def __init__(self, peer: str):
        self.peer = peer
        self.alive = True
        self.sent: list[dict] = []
        self.entry = None

    def send(self, fr: dict) -> bool:
        self.sent.append(fr)
        return True

    def take(self) -> bool:
        return True


def _make_proxy(name: str, *, pull_only: bool = False, flows: list[dict] | None = None):
    d = pathlib.Path(a4t_tmp.short_tmp())
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), name, None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    conf = {
        "proxy_id": f"p-{name}",
        "agent": name,
        "state_dir": str(d / "state"),
        "config_dir": str(d / "cfg"),
        "runtime_dir": str(d / "run"),
        "links": [],
        "flows": flows if flows is not None else [{"from": "*", "to": "*", "mode": "direct"}],
    }
    if pull_only:
        conf["harness"] = "mcp-attach"
    p = ipc.Proxy(conf)
    weakref.finalize(p, shutil.rmtree, str(d), True)
    said: list[tuple[str, str]] = []
    p._say_from = lambda target, text, nid: said.append((target, text)) or True
    p.native_receipt = lambda *a, **k: None
    p.harness_present = True
    return p, said


def test_live_capability_advertisement_and_acceptance():
    pull_p, _ = _make_proxy("desk-pull", pull_only=True)
    wake_p, _ = _make_proxy("wake-cell", pull_only=False)

    l_pull = FakeLink("p-peer")
    pull_p._announce_now(l_pull, "announce")
    ann_pull = json.loads(l_pull.sent[0]["ann"])
    assert "pull_only" in ann_pull["caps"]

    l_wake = FakeLink("p-peer")
    wake_p._announce_now(l_wake, "announce")
    ann_wake = json.loads(l_wake.sent[0]["ann"])
    assert "pull_only" not in ann_wake["caps"]

    # Sender accepts pull_only cap in route.
    sender, _ = _make_proxy("sender", pull_only=False)
    sender.homes["desk-pull"] = "p-desk-pull"
    link_to_pull = FakeLink("p-desk-pull")
    sender.links["p-desk-pull"] = link_to_pull
    sender.on_frame(link_to_pull, l_pull.sent[0])
    rt = sender.routes[pull_p.aid]
    assert "pull_only" in rt["caps"]


def test_sync_send_notice_every_time_and_no_duplicate_async():
    sender, said = _make_proxy(
        "sender",
        pull_only=False,
        flows=[{"from": "sender", "to": "desk-cell", "mode": "direct"}],
    )
    peer_aid = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    link = FakeLink("p-desk")
    sender.links["p-desk"] = link
    sender.routes[peer_aid] = {
        "name": "desk-cell",
        "origin": "p-desk",
        "slots": {"s1": {"launch": "L-desk", "seq": 1, "epoch": 1}},
        "link": link,
        "caps": frozenset({"rcpt", "ttl", "pull_only"}),
    }
    sender.by_name["desk-cell"] = peer_aid

    want = "[a4sx ipc-proxy notice] Sent to \u00abdesk-cell\u00bb. That cell only looks when its person asks it to."
    for idx in range(3):
        mid = f"01SYNC{idx:02d}.{sender.launch}"
        answers: list[tuple[str, bool]] = []
        sender.send_answers[mid] = answers
        try:
            sender._send_out("desk-cell", f"turn {idx}", mid)
        finally:
            sender.send_answers.pop(mid, None)
        assert answers == [(want, False)], f"send {idx} must return non-failed notice every time: {answers}"
        # Matching inbox/pull_only rcpt arrives -> ZERO duplicate async notice!
        sender.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": mid, "status": "inbox", "detail": "pull_only"})
    assert said == [], f"expected zero duplicate async notices, got {said}"


def test_refused_message_never_says_delivered():
    sender, said = _make_proxy("sender", flows=[{"from": "sender", "to": "desk-cell", "mode": "direct"}])
    peer_aid = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    link = FakeLink("p-desk")
    sender.links["p-desk"] = link
    sender.routes[peer_aid] = {
        "name": "desk-cell",
        "origin": "p-desk",
        "slots": {"s1": {"launch": "L-desk", "seq": 1, "epoch": 1}},
        "link": link,
        "caps": frozenset({"rcpt", "ttl", "pull_only"}),
    }
    sender.by_name["desk-cell"] = peer_aid
    for idx, reason in enumerate(("rate_limited", "denied", "expired")):
        mid = f"01REFUSED{idx:02d}.{sender.launch}"
        answers: list[tuple[str, bool]] = []
        sender.send_answers[mid] = answers
        try:
            sender._send_out("desk-cell", f"turn {idx}", mid)
        finally:
            sender.send_answers.pop(mid, None)
        sender.on_frame(link, {"v": 1, "op": "nack", "reason": reason, "msg_id": mid})
        assert len(answers) == 1 and "Sent to " in answers[0][0] and "Delivered" not in answers[0][0], answers
        assert len(said) == idx + 1 and "was NOT delivered" in said[idx][1] and "Delivered" not in said[idx][1], said


def test_async_notice_once_per_cell_per_proxy_run():
    sender, said = _make_proxy("sender", pull_only=False)
    link_a = FakeLink("p-a")
    link_b = FakeLink("p-b")
    sender.track_sent("M1", "pull-a", link_a, True)
    sender.track_sent("M2", "pull-a", link_a, True)
    sender.track_sent("M3", "pull-b", link_b, True)

    sender.on_frame(link_a, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "inbox", "detail": "pull_only"})
    sender.on_frame(link_a, {"v": 1, "op": "rcpt", "msg_id": "M2", "status": "inbox", "detail": "pull_only"})
    sender.on_frame(link_b, {"v": 1, "op": "rcpt", "msg_id": "M3", "status": "inbox", "detail": "pull_only"})

    assert len(said) == 2, said
    assert said[0][0] == "pull-a"
    assert said[0][1].startswith(
        "[a4sx ipc-proxy notice] Delivered to \u00abpull-a\u00bb, but that cell only looks when its person asks it to."
    )
    assert said[1][0] == "pull-b"
    assert said[1][1].startswith(
        "[a4sx ipc-proxy notice] Delivered to \u00abpull-b\u00bb, but that cell only looks when its person asks it to."
    )


def test_backward_compat_both_directions():
    # Direction 1: New sender -> old receiver (no pull_only cap, plain inbox rcpt) -> zero bogus notice.
    sender, said = _make_proxy(
        "new-sender",
        pull_only=False,
        flows=[{"from": "new-sender", "to": "old-peer", "mode": "direct"}],
    )
    old_aid = "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
    link_old = FakeLink("p-old")
    sender.links["p-old"] = link_old
    sender.routes[old_aid] = {
        "name": "old-peer",
        "origin": "p-old",
        "slots": {"s1": {"launch": "L-old", "seq": 1, "epoch": 1}},
        "link": link_old,
        "caps": frozenset({"rcpt", "ttl"}),
    }
    sender.by_name["old-peer"] = old_aid
    answers: list[tuple[str, bool]] = []
    sender.send_answers["M-OLD"] = answers
    try:
        sender._send_out("old-peer", "hi old", "M-OLD")
    finally:
        sender.send_answers.pop("M-OLD", None)
    assert answers == []
    sender.on_frame(link_old, {"v": 1, "op": "rcpt", "msg_id": "M-OLD", "status": "inbox"})
    assert said == []

    # Direction 2: Old sender (unknown cap/detail ignored) -> new pull_only receiver.
    recv, _ = _make_proxy(
        "new-pull-recv",
        pull_only=True,
        flows=[{"from": "old-sender", "to": "new-pull-recv", "mode": "direct"}],
    )
    link_to_old = FakeLink("p-old-sender")
    recv.homes["old-sender"] = "p-old-sender"
    recv.routes["IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"] = {
        "name": "old-sender",
        "origin": "p-old-sender",
        "slots": {"s1": {"launch": "L-old", "seq": 1, "epoch": 1}},
        "link": link_to_old,
        "caps": frozenset({"rcpt", "ttl"}),
    }
    recv.by_name["old-sender"] = "IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
    recv.harness = lambda: {"pid": 1, "status": "idle"}
    recv.ensure_mirror = lambda _name: {"sock": "/tmp/fake.sock"}
    recv.deliver = lambda *a, **k: True
    recv.drop_mirror = lambda _name: None

    recv.on_frame(
        link_to_old,
        {
            "v": 1,
            "op": "msg",
            "msg_id": "M-FROM-OLD",
            "origin_proxy": "p-old-sender",
            "to": {"aid": recv.aid, "slot": "s1", "launch": recv.launch, "name": recv.agent},
            "from": {"aid": "IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", "slot": "s1", "launch": "L-old", "name": "old-sender"},
            "body": "hello new",
            "rcpt": True,
            "hop": {"ttl": 16, "count": 1, "path": ["p-old-sender"]},
        },
    )
    assert len(link_to_old.sent) == 1
    rcpt = link_to_old.sent[0]
    assert rcpt["op"] == "rcpt" and rcpt["status"] == "inbox" and rcpt["detail"] == "pull_only"
    # Old sender drops unknown detail -> treats inbox as silent delivery with zero error.
    old_details = tuple(d for d in ipc.RCPT_DETAILS if d != "pull_only")
    old_detail = rcpt["detail"] if rcpt["detail"] in old_details else None
    assert old_detail is None
    assert ipc.rcpt_text(recv.agent, "inbox", old_detail) is None


@pytest.mark.parametrize("answer, want, failed", [
    ({"op": "rcpt", "status": "inbox", "detail": "pull_only"}, "Delivered to", False),
    ({"op": "nack", "reason": "denied"}, "was NOT delivered", True),
    (None, "Sent to", False),
])
def test_the_answer_of_the_send_tool_says_delivered_only_with_a_receipt(monkeypatch, answer, want, failed):
    """AttachEndpoint.send as the tools call it (Go: honest_send_refusal_test.go)."""
    monkeypatch.setattr(ipc, "SEND_TOOL_WAIT_S", 0.2)
    sender, _said = _make_proxy("sender", flows=[{"from": "sender", "to": "desk-cell", "mode": "direct"}])
    link = FakeLink("p-desk")
    sender.links["p-desk"] = link
    aid = "I" + "B" * 43
    sender.routes[aid] = {"name": "desk-cell", "origin": "p-desk", "slots": {"s1": {"launch": "L-desk", "seq": 1, "epoch": 1}},
                          "link": link, "caps": frozenset({"rcpt", "ttl", "pull_only"})}
    sender.by_name["desk-cell"] = aid
    sender.want_mirror = lambda name: True
    sender.session_proven = lambda *a: None
    ep = ipc.AttachEndpoint.__new__(ipc.AttachEndpoint)
    ep.proxy = sender
    real = sender._send_out

    def send_out(to, text, mid):
        real(to, text, mid)
        if answer:
            sender.on_frame(link, {"v": 1, "msg_id": mid, **answer})
    sender._send_out = send_out
    status, said = ep.send("desk-cell", "hello", notices=True)
    text = (said.get("notice") or {}).get("text", "")
    assert status == 200 and want in text and said["ok"] is not failed, said
    assert ("Delivered" in text) is (want == "Delivered to"), said
