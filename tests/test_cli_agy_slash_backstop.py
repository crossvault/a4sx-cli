"""Tests for extending the ACP slash-command backstop to `agy` cells (`_AgyDriver` and `_AgyOwnDriver`)."""
from __future__ import annotations

import os
import pathlib
import sys
import types

import pytest

from tests.test_cli_agy_cells import FAKE_AGY, _Screen, _lines, _wait, amdx, env  # noqa: F401
from tests.test_cli_agy_cells_own import FAKE_OWN
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test


def _make_fake(tmp_path: pathlib.Path, script: str, name: str = "fake_agy.py") -> tuple[str, pathlib.Path]:
    out = tmp_path / f"out_{name}"
    out.mkdir(exist_ok=True)
    exe = tmp_path / name
    exe.write_text("#!" + sys.executable + "\n" + script, encoding="utf-8")
    exe.chmod(0o755)
    return str(exe), out


def _prompts_sent(out_dir: pathlib.Path) -> list[str]:
    return [
        m["params"]["prompt"][0]["text"]
        for m in _lines(out_dir / "in.jsonl")
        if m.get("method") == "session/prompt"
    ]


@pytest.mark.parametrize("text", [
    "/goal ship it",
    "/plan /grill-me refactor",
    "/compact",
    "/my-custom-skill",
    "   /browser open http://localhost",
    "\n\t/model",
    "\ufeff/clear",
    "\u00a0/usage",
])
def test_agy_slash_detects_leading_slash_and_unicode_trim(text):
    assert amdx._agy_slash(text) is True


@pytest.mark.parametrize("text", [
    "",
    "   ",
    "Message from «peer»:\n> /goal ship it",
    "Notice from «peer»: /compact",
    "plain text with /slash inside",
    None,
])
def test_agy_slash_allows_non_leading_slash_and_proxy_framed_messages(text):
    assert amdx._agy_slash(text) is False


def test_acp_slash_for_dispatches_agy_own_and_opencode_only():
    assert amdx._acp_slash_for(amdx._AgyDriver(), "/goal x") is True
    assert amdx._acp_slash_for(amdx._AgyOwnDriver("/tmp/logs"), "/plan x") is True
    assert amdx._acp_slash_for(amdx._OpenCodeDriver(), "/init") is True
    assert amdx._acp_slash_for(types.SimpleNamespace(name="other"), "/goal x") is False
    assert amdx._acp_slash_for(amdx._AgyDriver(), "Message from «peer»:\n> /goal x") is False


def _start_agy_host(amdx, tmp_path: pathlib.Path, *, own: bool):
    sdir = pathlib.Path(a4t_tmp.short_tmp())
    sock = str(sdir / "acp.sock")
    home = tmp_path / ("own_home" if own else "router_home")
    home.mkdir(exist_ok=True)
    if own:
        logs = tmp_path / "own_logs"
        logs.mkdir(exist_ok=True)
        tok = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        tok.parent.mkdir(parents=True, exist_ok=True)
        tok.write_text("fake-tok", encoding="utf-8")
        exe, out = _make_fake(tmp_path, FAKE_OWN, "fake_agy_own.py")
        drv = amdx._AgyOwnDriver(str(logs))
        cenv = {**os.environ, "HOME": str(home), "FAKE_OUT": str(out)}
    else:
        exe, out = _make_fake(tmp_path, FAKE_AGY, "fake_agy_router.py")
        drv = amdx._AgyDriver()
        cenv = {**os.environ, "HOME": str(home), "FAKE_OUT": str(out), "GEMINI_API_KEY": "fake-key"}
    host = amdx._AcpHost(drv, exe, cenv, str(home), sock, None, out=_Screen())
    host.start()
    host.handshake(str(tmp_path))
    host.turns_open.set()
    return host, out, sdir


@pytest.mark.parametrize("own", [False, True])
@pytest.mark.parametrize("bad", ["/goal do work", "  /plan x", "\ufeff/compact", "/custom-skill"])
def test_agy_host_refuses_mesh_slash_prompts_and_sends_nothing(tmp_path, own, bad):
    host, out, sdir = _start_agy_host(amdx, tmp_path, own=own)
    try:
        assert host.recap is None  # agy currently sets no recap wrapper
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn(bad, src="mesh")
        assert e.value.kind == "bad_body"
        assert _prompts_sent(out) == []
    finally:
        host.stop()
        import shutil
        shutil.rmtree(sdir, ignore_errors=True)


@pytest.mark.parametrize("own", [False, True])
def test_agy_host_allows_person_slash_and_proxy_framed_mesh_prompts(tmp_path, own):
    host, out, sdir = _start_agy_host(amdx, tmp_path, own=own)
    try:
        assert host.send_turn("/compact", src="person") == "turn"
        assert _wait(lambda: not host.busy())
        framed = "Message from «peer»:\n> /goal do work"
        assert host.send_turn(framed, src="mesh") == "turn"
        assert _wait(lambda: not host.busy())
        assert _prompts_sent(out) == ["/compact", framed]
    finally:
        host.stop()
        import shutil
        shutil.rmtree(sdir, ignore_errors=True)


def test_agy_host_refuses_recap_prefix_that_starts_with_slash(tmp_path):
    """If agy ever gets a recap/prefix wrapper whose output starts with `/`, send_turn refuses it too."""
    class _SlashRecap:
        def wrap_first_turn(self, text: str) -> str:
            return "/goal " + text
        def __getattr__(self, _name):
            return lambda *a, **k: None

    host, out, sdir = _start_agy_host(amdx, tmp_path, own=False)
    try:
        host.recap = _SlashRecap()
        for src in ("person", "mesh"):
            with pytest.raises(amdx._AcpTurnError) as e:
                host.send_turn("hello", src=src)
            assert e.value.kind == "bad_body"
        assert _prompts_sent(out) == []
    finally:
        host.stop()
        import shutil
        shutil.rmtree(sdir, ignore_errors=True)


def test_agy_slash_backstop_surfaces_nack_bad_body_and_sender_never_requeues(tmp_path, monkeypatch):
    """End-to-end check:
    1. Real `_AcpHost` (`_AgyDriver`) refuses a `/`-starting prompt over its UNIX control socket with `kind="bad_body"`.
    2. Receiver `ipc_proxy._deliver_acp` records `info["nack"] = "bad_body"` (never falling into `offline` / `not_ready`),
       and receiver `on_msg` sends `{"op": "nack", "reason": "bad_body", "msg_id": ...}` with no `detail`.
    3. Sender `ipc_proxy.Proxy.on_frame` handles that `nack` as terminal: outbox is cleared, queue stays empty
       (never requeued, no retry), and the sender's notice text reads `"the message body was refused"`."""
    import shutil
    from tests.test_cli_agy_cells import ipc

    host, out, sdir = _start_agy_host(amdx, tmp_path, own=False)
    try:
        host.serve()
        # 1. Direct control-socket inject with a leading-slash prompt returns AcpCellRefused("bad_body")
        with pytest.raises(ipc.AcpCellRefused) as exc_info:
            ipc.acp_cell_inject(host.sock, "/goal bypass")
        assert exc_info.value.kind == "bad_body"
        assert _prompts_sent(out) == []

        # 2. Drive REAL receiver Proxy.on_msg -> _on_msg_hand -> deliver -> _deliver_acp -> elif info.get("nack"):
        #    Must emit exact wire frame {"v": V, "op": "nack", "reason": "bad_body", "msg_id": ...} with NO "detail",
        #    and must NOT fall through to offline/not_ready (kills any mutant removing the `elif info.get("nack"):` arm).
        import threading
        rx = ipc.Proxy.__new__(ipc.Proxy)
        rx.lock = threading.RLock()
        rx.agent = "agy-cell"
        rx.conf = {"harness": "agy"}
        rx.events = []
        rx.event = lambda *a, **kw: rx.events.append((a, kw))
        rx.outcome = lambda *a, **kw: None
        rx.routes = {"sender-aid": {"name": "sender-cell", "origin": "sender-aid"}}
        rx.home_ok = lambda link, name, aid: True
        rx._me = lambda link: ("agy-aid", "agy-cell")
        rx.dedup = ipc.Dedup(str(tmp_path))
        rx.msg_expiry = lambda link, fr: None
        rx.flows = types.SimpleNamespace(poll=lambda: None)
        rx.grants_mesh = lambda aid: None
        rx.may_send = lambda sender, target, consume=False: True
        rx.inbound = types.SimpleNamespace(take=lambda: True)
        rx.harness = lambda to=None: {"harness": "agy", "acpSock": host.sock, "sessionId": host.session_id}
        rx.ensure_mirror = lambda name: {"sock": None}
        rx.want_mirror = lambda name: True
        rx.drop_mirror = lambda name: None
        rx.native_in = {}
        rx.sender_class = lambda link: ("other", None)
        # Simulate a prompt that would reach _deliver_acp starting with `/` (defence in depth if framing ever omitted)
        monkeypatch.setattr(ipc, "grok_prompt_text", lambda *_a, **_kw: "/goal bypass")

        sent_frames = []
        rx_link = types.SimpleNamespace(
            peer="sender-aid",
            entry={"name": "sender-cell"},
            take=lambda: True,
            send=lambda f: sent_frames.append(f),
        )
        wire_msg = {
            "v": ipc.V,
            "op": "msg",
            "msg_id": "msg-slash-1",
            "from": {"aid": "sender-aid", "name": "sender-cell"},
            "to": {"aid": "agy-aid", "name": "agy-cell"},
            "hop": {"count": 1, "path": ["sender-aid"]},
            "origin_proxy": "sender-aid",
            "body": "/goal bypass",
        }
        rx.on_msg(rx_link, wire_msg)
        assert _prompts_sent(out) == []
        assert sent_frames == [{"v": ipc.V, "op": "nack", "reason": "bad_body", "msg_id": "msg-slash-1"}]
        assert "detail" not in sent_frames[0]
        assert rx.dedup.add("msg-slash-1") is True  # unsee() released the id on refusal

        # 3. Verify sender proxy handling of the exact wire nack("bad_body") frame:
        #    outbox cleared, queue stays empty, requeue_sent NEVER called, notice text == "the message body was refused"
        import threading
        tx = ipc.Proxy.__new__(ipc.Proxy)
        tx.lock = threading.RLock()
        tx.outbox = {"msg-slash-1": ("origin-sess", "peer-agy")}
        tx.dstate = {"msg-slash-1": {"t": 0.0}}
        tx.swept = {}
        tx.drain_waits = {}
        tx.sent_copy = {"msg-slash-1": {"q": True}}  # even if drained from queue, bad_body MUST NOT retry
        tx.q = []
        tx.events = []
        tx.event = lambda *a, **kw: tx.events.append((a, kw))
        requeued = []
        tx.requeue_sent = lambda *a, **kw: (requeued.append((a, kw)), True)[1]
        tx.drain_answer = lambda *a, **kw: False
        notified = []
        tx.notify_sender = lambda sess, reason, mid: notified.append((sess, reason, mid, ipc.NOTICE_REASONS.get(reason)))
        tx.late_final = lambda *a, **kw: False

        fake_link = types.SimpleNamespace(peer="peer-agy")
        nack_frame = sent_frames[0]
        tx.on_frame(fake_link, nack_frame)

        assert "msg-slash-1" not in tx.outbox
        assert requeued == []
        assert tx.q == []
        assert notified == [("origin-sess", "bad_body", "msg-slash-1", "the message body was refused")]
    finally:
        host.stop()
        shutil.rmtree(sdir, ignore_errors=True)
