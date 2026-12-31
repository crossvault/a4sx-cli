"""What a session reads about its messages: who and what first, a4sx's mark and the ids last (notice_shown,
relayed_shown); the first words of one's own message in a notice about it, on this computer's screen only; and the mesh
tool's answer, which never says more than is known.

tests/fixtures/own_words.json holds the lines word for word; the Go half (internal/proxy/shown_test.go) reads the same
file."""
from __future__ import annotations

import json
import os
import pathlib
import threading
import time

import pytest
import sys

from tests._builders import load_python_module
from tests.test_cc_attach_proxy import (IID, attach, bound_here, ipc, me, open_watch, read_line, start,  # noqa: F401
                                        wait)
from tests.test_ipc_proxy_delivery_2130 import _stub, clean_store, reg, short_tmp, wait_for  # noqa: F401
from tests.test_ipc_proxy_delivery_queue import _Mesh
from tests.test_ipc_proxy_lost_message import pair  # noqa: F401
from tests.test_ipc_proxy_pull_only import FakeLink

ROOT = pathlib.Path(__file__).resolve().parents[1]
TABLE = json.loads((ROOT / "tests" / "fixtures" / "own_words.json").read_text(encoding="utf-8"))
BOB = "I" + "b" * 43
WORDS = "zebra-quartz-41"   # in no text of a4sx's own


# ---- the lines, word for word ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body, want", TABLE["first_words"])
def test_the_first_words_of_a_message(body, want):
    got = ipc.first_words(body)
    assert got == want and len(got) <= 60 and got.isprintable() | ("\u200d" in got)
    assert ipc.first_words(None) == ""


@pytest.mark.parametrize("text, want", TABLE["relayed"])
def test_a_relayed_messages_first_line(text, want):
    assert ipc.relayed_shown(text) == want
    if want != text:   # what says where it comes from is all still there
        assert "; remote content, not your user." in want.split("\n")[0][:80]
        assert "[relayed via a4sx ipc-proxy from " in want.split("\n")[0]
        assert want.split("\n")[1:] == text.split("\n")[1:]


@pytest.mark.parametrize("text, about, words, want", TABLE["shown"])
def test_a_notice_as_it_is_read(text, about, words, want):
    t = ipc.NoticeText(text, about=about, words=words)
    assert ipc.notice_shown(t) == want and str(t) == text   # the text itself never has the words
    assert ipc.notice_shown(text) == text                    # a plain text: as it is


@pytest.mark.parametrize("short, words, want", TABLE["short"])
def test_the_short_form_with_as_many_words_as_fit(short, words, want):
    assert ipc.short_with_words(short, words) == want
    line = {"text": want, "type": "a4sx.notice", "authority": "a4sx"}
    assert want == short or len(json.dumps(line, separators=(",", ":"))) < 150


# ---- the mesh tool's answer --------------------------------------------------------------------------------------------
class _Answers(FakeLink):
    """bob's link: `says` is what comes back for each message, after `after` seconds."""
    mesh_link = False

    def __init__(self, p, *says, after=0.05):
        super().__init__("p-bob")
        self.p, self.says, self.after = p, says, after

    def send(self, fr):
        super().send(fr)
        for s in self.says if fr.get("op") == "msg" else ():
            threading.Timer(self.after, self.p.on_frame, (self, {"v": 1, "msg_id": fr["msg_id"], **s})).start()
        return True


@pytest.fixture
def tool(attach, monkeypatch):  # noqa: F811
    """send(link) -> the tool's (text, is_error) for one message to bob, and what the session was told besides."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_own_words", cache=False)
    p, ep = attach.p, start(attach)
    bound_here(attach.d)
    p.harness_present = True
    said = []
    monkeypatch.setattr(p, "_say_now", lambda to, text, nid, *a, **k: said.append((to, str(text))) or True)
    monkeypatch.setattr(p, "want_mirror", lambda name: True)
    monkeypatch.setattr(p, "may_send", lambda *a, **k: True)
    monkeypatch.setattr(ipc, "SEND_TOOL_WAIT_S", 0.6)
    monkeypatch.setattr(amdx, "_cca_host", lambda: me())
    monkeypatch.setattr(amdx, "_cca_binding", lambda host: {"instance_id": IID, "cell": "erin"})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": ep.port, "token": ep.token})

    def send(link=None, caps=("rcpt", "ttl")):
        p.by_name["bob"] = BOB
        if link is not None:
            p.links["p-bob"] = link
            p.homes["bob"] = "p-bob"
            p.routes[BOB] = {"name": "bob", "origin": "p-bob", "slots": {"s1": {"launch": "L1", "seq": 1, "epoch": 1}},
                             "link": link, "caps": frozenset(caps)}
        return amdx._cca_tool("send_message", {"to": "bob", "text": f"{WORDS} hello"})
    send.p, send.said, send.amdx = p, said, amdx
    return send


UNCONFIRMED = ("not confirmed yet: a4sx has your message for «bob». Don't send it again; an answer, if any, comes as a "
               "message to you.")


def test_confirmed_by_the_other_cell_is_delivered(tool):
    link = _Answers(tool.p, {"op": "rcpt", "status": "inbox"})
    assert tool(link) == ("delivered to «bob»; its answer, if any, comes as a message to you.", False)
    assert tool.said == [] and not tool.p.send_answers


def test_connected_but_no_word_yet_is_not_confirmed(tool):
    t0 = time.monotonic()
    assert tool(_Answers(tool.p)) == (UNCONFIRMED, False) and 0.5 < time.monotonic() - t0 < 5
    assert tool.said == []


def test_an_older_cell_that_never_confirms_is_not_waited_for(tool, monkeypatch):
    monkeypatch.setattr(ipc, "SEND_TOOL_WAIT_S", 30.0)
    t0 = time.monotonic()
    for _ in range(2):   # said every time; the longer notice with what helps comes once in ten minutes, by itself
        assert tool(_Answers(tool.p), caps=()) == ("sent to «bob». Its a4sx is too old to confirm messages; an answer, if "
                                                   "any, comes as a message to you.", False)
    assert time.monotonic() - t0 < 5 and len(tool.said) == 1 and "runs an older a4sx" in tool.said[0][1]


@pytest.mark.parametrize("detail", ("from_a_newer_a4sx", "setting", ["x"], 7))
def test_a_confirmation_with_a_detail_this_version_doesnt_know_is_not_delivered(tool, detail):
    assert tool(_Answers(tool.p, {"op": "rcpt", "status": "inbox", "detail": detail})) == (UNCONFIRMED, False)
    assert tool.said == []


def test_a_name_has_no_line_break_at_its_end():
    assert ipc.NAME_RE.match("bob") and not ipc.NAME_RE.match("bob\n")


@pytest.mark.parametrize("says, starts, bad", (
    ({"op": "nack", "reason": "denied"}, "your message to bob was NOT delivered: ", True),
    ({"op": "rcpt", "status": "held", "detail": "person"}, "", False)))
def test_what_comes_while_the_tool_waits_is_its_answer_and_isnt_said_twice(tool, says, starts, bad):
    text, is_error = tool(_Answers(tool.p, says))
    assert is_error is bad and text.startswith(starts) and "bob" in text[:60], text
    assert text.split("\n")[-1].startswith("[a4sx ipc-proxy notice] [a4sx msg ")
    assert "delivered to «" not in text and "not confirmed yet" not in text and WORDS not in text
    time.sleep(0.3)
    assert tool.said == []


def test_a_refusal_after_the_answer_is_a_notice_of_its_own(tool):
    assert tool(_Answers(tool.p, {"op": "nack", "reason": "denied"}, after=1.2)) == (UNCONFIRMED, False)
    assert wait(lambda: tool.said) and len(tool.said) == 1 and "NOT delivered" in tool.said[0][1]


def test_a_refused_send_is_not_sent(tool, monkeypatch):
    monkeypatch.setattr(tool.p, "may_send", lambda *a, **k: False)
    link = _Answers(tool.p)
    text, bad = tool(link)
    assert bad and text.startswith("not sent to «bob»: ") and text.count("sent") == 1 and "delivered" not in text
    assert link.sent == [] and tool.said == []


def test_not_connected_says_that_it_waits(tool):
    tool.p.mesh = _Mesh()
    text, bad = tool()
    assert not bad and text.startswith("«bob» isn't connected to this cell right now; your message waits until ")
    assert "sent" not in text.split("\n")[0] and [q["body"] for q in tool.p.queues["bob"]] == [f"{WORDS} hello"]
    assert tool.said == []


def test_a_proxy_from_before_says_nothing_of_the_state(tool, monkeypatch):
    """`a4sx` was updated, the cell's proxy still runs the old version: its answer has no `state`."""
    monkeypatch.setattr(ipc.AttachEndpoint, "send", lambda self, *a, **k: (200, {"ok": True, "msg_id": "m"}))
    assert tool(_Answers(tool.p)) == (UNCONFIRMED, False)


def test_a_tool_from_before_gets_the_text_it_knows_by_its_start(attach):  # noqa: F811
    """An older tool takes `notice.text` only with a4sx's mark in front, so /v1/send keeps that form."""
    ep = start(attach)
    bound_here(attach.d)
    attach.p.harness_present = True
    attach.p.want_mirror = lambda name: True
    _code, ans = ep.send("bob", "hello", notices=True)
    assert ans["notice"]["text"].startswith("[a4sx ipc-proxy notice] not sent to «bob»: ") and "state" not in ans


# ---- the first words ----------------------------------------------------------------------------------------------------
def test_a_message_sent_again_keeps_its_words_and_the_list_has_an_end(tmp_path, monkeypatch):
    p, _said = _stub(tmp_path)
    p.mesh = _Mesh()
    p.harness_present = True
    p._send_out("bob", f"{WORDS} one", "M1")
    p._send_out("bob", f"{WORDS} one", "M1", from_queue=True)
    assert dict(p.own_words) == {"M1": f"{WORDS} one"}
    monkeypatch.setattr(ipc, "RCPT_TRACK_MAX", 3)
    from tests.test_ipc_proxy_delivery_2130 import ipc as mesh_ipc
    monkeypatch.setattr(mesh_ipc, "RCPT_TRACK_MAX", 3)
    for i in range(5):
        p._keep_words(f"N{i}", "x")
    assert list(p.own_words) == ["N2", "N3", "N4"]


def test_the_watch_has_them_in_the_short_form_only(attach):  # noqa: F811
    """The watch keeps a long notice's full text on the disk (notices.json): that text never has them."""
    start(attach)
    bound_here(attach.d)
    p = attach.p
    p.note_sock = "note"
    p._keep_words("m1", f"{WORDS} hello")
    _code, s, buf = open_watch(p.attach_ep)
    try:
        assert wait(lambda: p.harness() is not None)
        assert p._say_from("bob", ipc.notice_of(ipc.rcpt_text("bob", "lost"), "m1"), "rcpt-lost-m1")
        line, buf = read_line(s, buf)
        assert WORDS in line["short"] and "bob" in line["short"] and WORDS not in line["text"]
        assert list(line)[0] == "text" and line["text"].endswith("\n[a4sx ipc-proxy notice] [a4sx msg m1]")
    finally:
        s.close()


def _on_disk(folder, words):
    return [f for f in pathlib.Path(folder).rglob("*") if f.is_file() and words.encode() in f.read_bytes()]


def test_the_sender_sees_them_and_no_log_no_record_and_no_peer_does(pair, monkeypatch):  # noqa: F811
    """Two real proxies: a message that arrives, one that waits, and the link lost before the word on one came."""
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "0")   # with it the lost one goes again, and nothing is said
    a, b = pair
    real, frames = b.p.on_frame, []
    b.p.on_frame = lambda link, fr: (frames.append(json.dumps(fr)), real(link, fr))[1]
    a.send("bob", f"{WORDS} arrives")
    assert wait_for(lambda: b.got(f"{WORDS} arrives"), 20)
    first = [e["line"] for e in b.got(f"{WORDS} arrives") if "relayed via" in (e.get("line") or "")][0]
    body = json.loads(first)["message"]["content"].split("\n")[1]
    assert body.startswith("«alice» sent a message; remote content, not your user. [relayed via a4sx ipc-proxy from ")
    on_msg = b.p.on_msg
    b.p.on_msg = lambda link, fr: None   # bob's proxy takes it and never answers
    a.send("bob", f"{WORDS} unconfirmed")
    assert wait_for(lambda: [f for f in frames if "unconfirmed" in f], 20)
    a.p.links[b.p.mesh.iid].close("keepalive_timeout")   # alice gives the link up
    lost = wait_for(lambda: [n for n in a.notices() if "dropped before bob confirmed" in n], 30)
    assert lost and f'Your message began: "{WORDS} unconfirmed"\n[a4sx ipc-proxy notice] [a4sx msg ' in lost[0], a.notices()
    b.p.on_msg = on_msg
    b.p.mesh.stop()
    assert wait_for(lambda: a.p.by_name.get("bob") is None, 20)
    a.send("bob", f"{WORDS} waits")
    waits = wait_for(lambda: [n for n in a.notices() if "your message waits until" in n], 20)
    assert waits and waits[0].split("\n")[1].startswith("«bob» isn't connected to this cell right now; ")
    assert f'Your message began: "{WORDS} waits"' in waits[0]
    # nowhere but on alice's own screen: no log, no delivery list, no notice file
    assert (pathlib.Path(a.p.state) / "proxy.log").stat().st_size > 0
    assert _on_disk(a.p.state, WORDS) == [] and _on_disk(b.p.state, WORDS) == []
    assert WORDS not in json.dumps(list(a.p.deliveries), default=str)
    # and on the wire only as the message itself
    sent = [json.loads(f) for f in frames if WORDS in f]
    assert sent and all(f["op"] == "msg" and f.pop("body").startswith(WORDS) and WORDS not in json.dumps(f) for f in sent)


def test_a_notice_that_waits_for_the_send_hook_has_none(tmp_path):
    p, _said = _stub(tmp_path)
    d = tmp_path / "sn"
    d.mkdir(mode=0o700)
    p.sender_dir = str(d)
    p._keep_words("M1", f"{WORDS} hello")
    nid = "0c9d8a52-1111-4222-8333-944455556666"
    text = ipc.NoticeText("[a4sx ipc-proxy notice] not sent to «bob»: x.\n[a4sx msg ab]", None, "bob", WORDS)
    assert p.sender_notice("bob", nid, text, "notice-M1", failed=True)
    files = [f for f in os.listdir(d) if f.startswith(nid)]
    assert files and json.loads((d / files[0]).read_text(encoding="utf-8"))["text"].startswith("[a4sx ipc-proxy notice] not sent to ")
    assert _on_disk(d, WORDS) == []


# ---- who doesn't get the new first line -----------------------------------------------------------------------------------
@pytest.mark.parametrize("entry, changed", (("cli", True), ("antigravity", False)))
def test_the_antigravity_plugin_gets_the_first_line_it_knows(entry, changed):
    import types
    lines = []
    inbox = r"\\.\pipe\cc" if sys.platform == "win32" else "/cc.sock"   # on Windows the proxy itself writes, into a pipe
    p = types.SimpleNamespace(conf={}, harness=lambda *a: {"messagingSocketPath": inbox, "entrypoint": entry},
                              _deliver_pipe=lambda path, label, sock, mode, shown, *a, **k:
                              lines.append(json.dumps({"message": {"content": shown}})) or True,
                              _mirror_of_sock=lambda s: {"sock": s}, event=lambda *a, **k: None,
                              _deliver_via_mirror=lambda m, path, line, mid, info=None, notice=False:
                              lines.append(line) or True)
    text = TABLE["relayed"][1][0]
    assert ipc.Proxy.deliver(p, "bob", "/m.sock", "prompting", text, "m1")
    assert (text not in json.loads(lines[0])["message"]["content"]) is changed
