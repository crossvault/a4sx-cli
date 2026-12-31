"""The ACP slash backstop's refusal is TERMINAL. A mesh prompt the cell's runner refuses
because it would start a slash command is answered `nack bad_body` (§8.2a: the message body was refused), never
`offline` `not_ready`: the sender never queues it again, never retries it, and its notice says the body was refused.
Other ACP refusals (genuinely not ready) stay `offline` `not_ready`.

Runner side in-process (_AcpHost.send_turn), the receiving proxy as the #3183 stub (on_msg, no network), and the
sending proxy's queue as the #2130 queue stub (drain_queue, on_frame), so no real cell and no CLI subprocess."""
from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from tests import test_ipc_proxy_delivery_local_error_3183 as l3183
from tests.test_ipc_proxy_delivery_2130 import FakeLink
from tests.test_ipc_proxy_delivery_queue import _qstub
from tests.test_local_mode_p2_launch import amdx  # noqa: F401
from tests._servers import Listener

ipc = l3183.ipc


# ---- the runner: the slash backstop says bad_body (both OpenCode generations), the other refusals don't -----------
@pytest.mark.parametrize("gen", [1, 2])
@pytest.mark.parametrize("text", ["/goal x", "  /init", "\ufeff/compact"])
def test_the_runner_refuses_a_slash_prompt_as_bad_body(tmp_path, gen, text):
    host = amdx._AcpHost(amdx._OpenCodeDriver(gen=gen), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn(text, src="mesh")
    assert str(e.value) == "bad_body"
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn("hello", src="mesh")
    assert str(e.value) == "no_session"     # not a slash prompt: the usual not-ready answer, never bad_body


@pytest.mark.parametrize("drv", ["opencode1", "opencode2", "agy"])
def test_a_stopping_host_with_a_session_answers_a_slash_prompt_bad_body(tmp_path, drv):
    """Pinned (review): with a session, a stopping host refuses mesh text that starts a command as
    bad_body (the slash check runs before "stopping", for OpenCode and agy alike); other text gets "stopping"."""
    d = {"opencode1": lambda: amdx._OpenCodeDriver(), "opencode2": lambda: amdx._OpenCodeDriver(gen=2),
         "agy": lambda: amdx.ACP_DRIVERS["agy"]}[drv]()
    host = amdx._AcpHost(d, "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    host.session_id = "sess-1"
    host.stopping.set()
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn("/goal x", src="mesh")
    assert str(e.value) == "bad_body"
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn("hello", src="mesh")
    assert str(e.value) == "stopping"
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn("/goal mine", src="person")   # the person's own command: never the backstop
    assert str(e.value) == "stopping"


def test_the_slash_rule_and_the_trim_names_other_prs_use():
    """#3255's _acp_slash_for delegates its OpenCode case to _opencode_slash_for, and its _agy_slash names
    _OPENCODE1_TRIM: both names stay (a merge without one would raise NameError on every agy mesh turn)."""
    assert amdx._opencode_slash_for(amdx._OpenCodeDriver(gen=2), "/goal x")
    assert amdx._opencode_slash_for(amdx._OpenCodeDriver(), "/goal x")
    assert not amdx._opencode_slash_for(amdx._OpenCodeDriver(gen=2), "> /goal x")
    assert not amdx._opencode_slash_for(amdx.ACP_DRIVERS["agy"], "/goal x")
    assert amdx._OPENCODE1_TRIM == amdx._JS_TRIM and "\ufeff" in amdx._OPENCODE1_TRIM


# ---- the receiving proxy: the runner's bad_body becomes nack bad_body; other refusals stay not_ready ---------------
def _runner_answering(tmp_path, kind):
    """A runner control socket that answers every request with the error `kind` (as _AcpHost's control channel)."""
    path = str(tmp_path / "acp.sock")
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                c.recv(65536)
                c.sendall((json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "x",
                                                                              "data": {"kind": kind}}}) + "\n").encode())
    threading.Thread(target=loop, daemon=True).start()
    return path, srv


@pytest.mark.parametrize("kind,flag", [("bad_body", True), ("refused", False), ("no_session", False)])
def test_deliver_acp_marks_only_the_runners_body_refusal(tmp_path, monkeypatch, kind, flag):
    """#3255's mechanism, the same lines: _deliver_acp sets info["nack"] = "bad_body" (ACP_KINDS keeps the word)."""
    path, srv = _runner_answering(tmp_path, kind)

    def plain_open(p_, timeout):   # the test's socket isn't in a private runtime folder: connect without that check
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(timeout)
        c.connect(p_)
        return c
    monkeypatch.setattr(ipc, "_acp_open", plain_open)
    try:
        p, _said = l3183.d2130._stub(tmp_path)
        info = {}
        ok = p._deliver_acp({"harness": "opencode", "acpSock": path, "sessionId": "ses_1"}, "bob", None, "prompting",
                            "hello", "M1", info=info)
        assert ok is False and (info.get("nack") == "bad_body") is flag
    finally:
        srv.close()


@pytest.mark.parametrize("bad,want", [(True, ("nack", "bad_body", None)), (False, ("nack", "offline", "not_ready"))])
def test_the_receiver_answers_bad_body(tmp_path, bad, want):
    p = l3183._receiver(tmp_path)

    def deliver(label, sock, mode, text, mid, native_id=None, info=None):
        if bad:
            info["nack"] = "bad_body"
        return False
    p.deliver = deliver
    link = l3183.Link()
    p.on_msg(link, l3183._frame())
    assert l3183._answers(link) == [want]
    assert l3183.MID not in p.dedup          # given back either way (#3255's on_msg); bad_body tells the sender not to


# ---- the sending proxy: bad_body is never queued again, never retried, and the notice says why ----------------------
def test_a_slash_prompt_refusal_is_never_requeued_by_the_sender(tmp_path):
    """Drive the sender's queue; the receiver answers bad_body; the queue stays empty, nothing is sent
    again later, and the notice reads "the message body was refused"."""
    p, said = _qstub(tmp_path)
    p.queue_offline("bob", "I" + "b" * 43, "m0", "M0")
    link = FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p.on_frame(link, {"v": 1, "op": "nack", "msg_id": mid, "reason": "bad_body"})
        return None
    p._send_out = send_out
    p.by_name["bob"] = "I" + "b" * 43
    p.cell_aid = lambda name: "I" + "b" * 43
    p.drain_queue("bob")
    assert sent == ["M0"]
    assert not p.queues.get("bob")                                  # not queued again
    assert "M0" not in p.outbox
    notices = [t for _n, t in said if "M0" in t or "the message body was refused" in t]
    assert any("the message body was refused" in t for t in notices)
    for _ in range(3):                                              # no retries over time
        for q in p.queues.get("bob") or []:
            q["next_try"] = 0
        p.drain_queue("bob")
        time.sleep(0.05)
    assert sent == ["M0"]
    assert ipc.NOTICE_REASONS["bad_body"] == "the message body was refused"
