"""A peer message whose ACP turn FAILED (the agent answered
session/prompt with an error once the prompt line went out, e.g. the router answered 400) is `uncertain`, never
`offline` `not_ready`: the sender hears `rcpt inbox uncertain` (or nothing to resend), never sends it again, so a
failing turn never repeats (46 model calls in 20 min before). The cell's window says it once:
ACP_TEXT_TURN_FAILED. A refusal BEFORE the write stays not_ready. Shared by every ACP cell (agy, OpenCode)."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import threading

import pytest

from tests import test_ipc_proxy_delivery_local_error_3183 as l3183
from tests.test_cli_agy_cells import _host, _lines, _wait, fake_agy  # noqa: F401  (fake_agy: the fixture)
from tests.test_local_mode_p2_launch import amdx  # noqa: F401
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test
from tests._servers import Listener

ipc = l3183.ipc


def _line(peer):
    return amdx.ACP_TEXT_TURN_FAILED.format(peer=peer)


def test_the_window_text_is_the_approved_one():
    assert amdx.ACP_TEXT_TURN_FAILED == ("a4sx: a message from \u00ab{peer}\u00bb reached this cell, but its turn "
                                         "failed, so it wasn't answered.")


@pytest.mark.parametrize("name", ["bob", "a" * 41, "b" * 42, "c" * 80, "\u00e9" * 50])
def test_a_long_peer_name_is_shown_as_34_and_a_hash(name):
    got = amdx._acp_peer_shown(name)
    if len(name) <= 41:
        assert got == name
    else:
        assert got == name[:34] + "\u2026" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:6]


def test_a_peer_name_loses_its_control_characters():
    assert amdx._acp_peer_shown("bo\x1b[2Jb\u2028") == "bo[2Jb"


# ---- the runner (agy's fake, the code every ACP cell shares): through the control socket as the proxy calls it ------
def _prompts(out, word):
    return [m for m in _lines(out / "in.jsonl") if m.get("method") == "session/prompt"
            and word in json.dumps(m.get("params"))]


def test_a_failed_turn_is_uncertain_said_once_and_never_run_again(fake_agy, tmp_path):  # noqa: F811
    host, sdir = _host(fake_agy, tmp_path)
    out = fake_agy[1]
    try:
        host.start()
        host.handshake(str(tmp_path))
        host.serve()
        info = {}
        with pytest.raises(ipc.AcpCellUncertain):
            ipc.acp_cell_inject(host.sock, "ERR_NOW from the mesh", info=info, peer="bob")
        assert info.get("uncertain") is True               # the proxy's uncertain path: rcpt inbox uncertain, id kept
        assert _wait(lambda: _line("bob") in host.out.text)
        assert host.out.text.count(_line("bob")) == 1
        assert len(_prompts(out, "ERR_NOW")) == 1          # one model turn, nothing in the cell runs it again
        assert not host.busy() and not host.prompts
        assert ipc.acp_cell_inject(host.sock, "hello again", peer="bob") == "turn"   # a good turn: unchanged
        assert _wait(lambda: not host.busy())
        assert host.out.text.count(_line("bob")) == 1      # no line for a turn that worked
    finally:
        host.stop()
        os.rmdir(sdir)


def test_a_failed_turn_without_a_peer_name_says_nothing(fake_agy, tmp_path):  # noqa: F811
    """A proxy notice (no sender) and the person's own line: uncertain too, but no window line."""
    host, sdir = _host(fake_agy, tmp_path)
    try:
        host.start()
        host.handshake(str(tmp_path))
        for src in ("mesh", "person"):
            with pytest.raises(amdx._AcpTurnError) as e:
                host.send_turn("ERR_NOW", src=src)
            assert e.value.kind == "uncertain"
        assert "reached this cell, but its turn failed" not in host.out.text
    finally:
        host.stop()
        os.rmdir(sdir)


def test_a_refusal_before_the_write_stays_refused_and_silent(fake_agy, tmp_path):  # noqa: F811
    host, sdir = _host(fake_agy, tmp_path)
    out = fake_agy[1]
    try:
        host.start()
        host.handshake(str(tmp_path))
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn("ERR_NOW", gone=lambda: True, src="mesh", peer="bob")
        assert e.value.kind == "refused"                   # nothing went out: the proxy says not_ready, as before
        assert _prompts(out, "ERR_NOW") == [] and _line("bob") not in host.out.text
    finally:
        host.stop()
        os.rmdir(sdir)


# ---- the receiving proxy: both ACP kinds; the sender's name goes to the runner ------------------------------------
def _runner(tmp_path, answer):
    path = str(tmp_path / "acp.sock")
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)
    got = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                got.append(json.loads(c.recv(65536).split(b"\n", 1)[0]))
                c.sendall((json.dumps({"jsonrpc": "2.0", "id": 1, **answer}) + "\n").encode())
    threading.Thread(target=loop, daemon=True).start()
    return path, srv, got


def _plain_open(p_, timeout):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(timeout)
    c.connect(p_)
    return c


@pytest.mark.parametrize("harness", ["agy", "opencode"])
@pytest.mark.parametrize("answer,ok,uncertain", [
    ({"error": {"code": -32000, "message": "x", "data": {"kind": "uncertain"}}}, False, True),   # the failed turn
    ({"error": {"code": -32000, "message": "x", "data": {"kind": "refused"}}}, False, False),    # before the write
    ({"result": {"how": "turn"}}, True, False),                                                  # delivered
])
def test_deliver_acp_by_the_runners_answer(tmp_path, monkeypatch, harness, answer, ok, uncertain):
    path, srv, got = _runner(tmp_path, answer)
    monkeypatch.setattr(ipc, "_acp_open", _plain_open)
    try:
        p, _said = l3183.d2130._stub(tmp_path)
        info = {"peer": "bob"}
        assert p._deliver_acp({"harness": harness, "acpSock": path, "sessionId": "s1"}, "bob (mesh)", None,
                              "prompting", "hello", "M1", info=info) is ok
        assert bool(info.get("uncertain")) is uncertain and "nack" not in info
        assert got[0]["params"]["from"] == "bob"           # the verified name, not the label
    finally:
        srv.close()


def test_a_notice_sends_no_sender_name(tmp_path, monkeypatch):
    path, srv, got = _runner(tmp_path, {"result": {"how": "turn"}})
    monkeypatch.setattr(ipc, "_acp_open", _plain_open)
    try:
        assert ipc.acp_cell_inject(path, "notice") == "turn" and "from" not in got[0]["params"]
    finally:
        srv.close()


@pytest.mark.parametrize("rcpt", [False, True])
def test_the_receiver_never_refuses_a_failed_turn_and_never_hands_it_twice(tmp_path, rcpt):
    p = l3183._receiver(tmp_path)
    seen = []

    def deliver(label, sock, mode, text, mid, native_id=None, info=None):
        seen.append((mid, info.get("peer")))
        info["uncertain"] = True                           # what _deliver_acp does on the runner's "uncertain"
        return False
    p.deliver = deliver
    link = l3183.Link()
    p.on_msg(link, l3183._frame(rcpt=rcpt))
    p.on_msg(link, l3183._frame(rcpt=rcpt))                # the same id again: never a second turn
    assert seen == [(l3183.MID, "bob")]
    answers = l3183._answers(link)
    assert not any(a[0] == "nack" for a in answers)        # never offline / not_ready: the sender doesn't resend
    if rcpt:
        assert ("rcpt", "inbox", "uncertain") in answers


# ---- review: B1 (OpenCode 2 doesn't steer), S1 (written, not "about to write"), N1, N7 -----------------
from tests import test_cli_opencode_cells as occ  # noqa: E402
from tests.test_cli_opencode_cells import _answer_at_once, _subreaper_restored, fake_oc  # noqa: E402,F401


def _oc2_host(fake, tmp_path):
    exe, out = fake
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    sdir = a4t_tmp.short_tmp()
    drv = amdx._OpenCodeDriver(gen=2)
    env = drv.child_env({"PATH": os.environ["PATH"]}, str(home), "proxy-secret", "", port=4242, model="claude-x")
    env.update({"FAKE_OUT": str(out), "FAKE_ONE_PROMPT": "1"})
    m = occ._mesh(tmp_path)
    host = amdx._AcpHost(drv, str(exe), env, str(home), os.path.join(sdir, "s"), drv.mcp_servers(m),
                         out=occ._Screen(), ask_in=object())
    return host, sdir, m["seen"]


def test_opencode2_doesnt_steer():
    assert amdx._OpenCodeDriver(gen=2).steers is False
    assert amdx._OpenCodeDriver().steers is True and getattr(amdx.ACP_DRIVERS["agy"], "steers", True) is True


def test_b1_a_message_while_opencode2_is_busy_is_refused_before_the_write_and_runs_on_retry(fake_oc, tmp_path):  # noqa: F811
    host, sdir, seen = _oc2_host(fake_oc, tmp_path)
    out = fake_oc[1]
    try:
        host.start()
        amdx._opencode_open(host, seen, str(tmp_path))
        assert host.send_turn("SLOW first", src="mesh", peer="bob") == "turn" and host.busy()
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn("SECOND from carol", src="mesh", peer="carol")
        assert e.value.kind == "refused"                   # the proxy says offline not_ready: the sender retries
        assert _prompts(out, "SECOND") == [] and _lines(out / "rejected.jsonl") == []   # never written
        assert "reached this cell, but its turn failed" not in host.out.text
        host.cancel()
        assert _wait(lambda: not host.busy())
        assert host.send_turn("SECOND from carol", src="mesh", peer="carol") == "turn"   # the retry runs
        assert len(_prompts(out, "SECOND")) == 1
    finally:
        occ._stop(host, sdir)


def test_b1_the_fakes_rejection_is_what_a_steer_would_meet(fake_oc, tmp_path):  # noqa: F811
    """Without the check (a driver that claims to steer), 2.6.1's reject is answered at once: the fake models it."""
    host, sdir, seen = _oc2_host(fake_oc, tmp_path)
    host.drv.steers = True
    try:
        host.start()
        amdx._opencode_open(host, seen, str(tmp_path))
        assert host.send_turn("SLOW first", src="mesh") == "turn"
        with pytest.raises(amdx._AcpTurnError):
            host.send_turn("SECOND", src="mesh")
        assert len(_lines(fake_oc[1] / "rejected.jsonl")) == 1
    finally:
        occ._stop(host, sdir)


@pytest.mark.parametrize("exc", [BrokenPipeError(32, "Broken pipe"), ValueError("I/O operation on closed file")])
def test_s1_a_write_that_fails_is_refused_and_silent(fake_agy, tmp_path, exc):  # noqa: F811
    host, sdir = _host(fake_agy, tmp_path)
    try:
        host.start()
        host.handshake(str(tmp_path))
        real = host._write

        def failing(msg):
            if msg.get("method") == "session/prompt":
                raise exc
            return real(msg)
        host._write = failing
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn("ERR_NOW", src="mesh", peer="bob")
        assert e.value.kind == "refused"                   # never written: not_ready, the sender may send it again
        assert _line("bob") not in host.out.text
        host._write = real
        with pytest.raises(amdx._AcpTurnError) as e:       # written, then the error answer: uncertain, said
            host.send_turn("ERR_NOW", src="mesh", peer="bob")
        assert e.value.kind == "uncertain" and _wait(lambda: _line("bob") in host.out.text)
    finally:
        host.stop()
        os.rmdir(sdir)


def test_n1_no_line_while_the_cell_stops(fake_agy, tmp_path):  # noqa: F811
    host, sdir = _host(fake_agy, tmp_path)
    try:
        host.start()
        host.handshake(str(tmp_path))
        real = host._write

        def then_stop(msg):
            real(msg)
            if msg.get("method") == "session/prompt":
                host.stopping.set()                        # stop() began after the prompt went out
        host._write = then_stop
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn("ERR_NOW", src="mesh", peer="bob")
        assert e.value.kind == "uncertain"
        import time as _t
        _t.sleep(0.3)
        assert "reached this cell, but its turn failed" not in host.out.text
    finally:
        host.stop()
        os.rmdir(sdir)


def test_n7_a_timeout_is_uncertain_and_never_said(fake_agy, tmp_path):  # noqa: F811
    host, sdir = _host(fake_agy, tmp_path)
    try:
        host.start()
        host.handshake(str(tmp_path))
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn("MUTE and slow", wait=0.5, src="mesh", peer="bob")   # taken, nothing shown in time
        assert e.value.kind == "uncertain"
        assert "reached this cell, but its turn failed" not in host.out.text
    finally:
        host.stop()
        os.rmdir(sdir)
