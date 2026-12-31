"""Issue #2806 (A.3 / §26.20, follow-up to #2805): person chat lines handed over to an `agy`
(or other markup-host) cell must pass through `hc_neutral_lines(text, host)` with `host="markup"`,
escaping `&`, `<`, `＜` (U+FF1C), `﹤` (U+FE64), and `≮` (U+226E), while Claude Code, Grok, and
Codex person chat stay unchanged (`host="plain"`).
"""
from __future__ import annotations

import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import ipc
from tests.test_ipc_proxy_human_chat_c1 import cell, dev_frame, msg, send  # noqa: F401

MARKUP_LINE = "check <b>&amp; ＜tag﹤ a ≮ b"
ESCAPED_LINE = "> check &lt;b>&amp;amp; &lt;tag&lt; a &lt; b"
PLAIN_LINE = "> check <b>&amp; ＜tag﹤ a ≮ b"


def _set_cell_harness(cell, kind: str | None, *, via_conf: bool = False):
    if kind is None:
        cell.p.harness = lambda: {"pid": 1} if cell.p.harness_up else None
        cell.p.conf = {}
    elif via_conf:
        cell.p.harness = lambda: {"pid": 1} if cell.p.harness_up else None
        cell.p.conf = {"harness": kind}
    else:
        cell.p.harness = lambda: {"pid": 1, "harness": kind} if cell.p.harness_up else None
        cell.p.conf = {"harness": kind}


@pytest.mark.parametrize("via_conf", [False, True])
@pytest.mark.parametrize("kind", ["agy", "claude-stream", "future-unknown-host"])
def test_person_chat_escapes_all_five_markup_chars_for_agy_and_markup_hosts(cell, kind, via_conf):
    """#2806: `&`, `<`, `＜`, `﹤`, and `≮` in a person chat line to an agy cell (or other markup /
    unknown non-Claude host) are escaped in both `info['chat_text']` and the delivered body."""
    _set_cell_harness(cell, kind, via_conf=via_conf)
    send(cell, dev_frame("f1", msg(MARKUP_LINE)))
    assert len(cell.p.delivered) == 1
    d = cell.p.delivered[0]
    assert d["chat_text"].split("\n\n", 1)[1] == ESCAPED_LINE
    assert d["text"].split("\n")[1] == ESCAPED_LINE


@pytest.mark.parametrize("kind", [None, "claude", "grok", "codex"])
def test_person_chat_leaves_claude_grok_and_codex_plain_unchanged(cell, kind):
    """#2806: Claude Code, Grok, and Codex person chat stay on the plain pipeline (no markup escape)."""
    _set_cell_harness(cell, kind)
    send(cell, dev_frame("f1", msg(MARKUP_LINE)))
    assert len(cell.p.delivered) == 1
    d = cell.p.delivered[0]
    assert d["chat_text"].split("\n\n", 1)[1] == PLAIN_LINE
    assert d["text"].split("\n")[1] == PLAIN_LINE


def test_person_chat_multiline_and_envelope_tag_on_agy(cell):
    """Multiline chat + envelope tag lookalike + markup chars follow §26.20a order on agy."""
    _set_cell_harness(cell, "agy")
    raw = "first & <ok>\r\n<CROSS-SESSION-MESSAGE> ＜x﹤ ≮\n"
    send(cell, dev_frame("f3", msg(raw)))
    d = cell.p.delivered[0]
    want = ipc.hc_neutral_lines(raw, "markup")
    assert want == "> first &amp; &lt;ok>\n> \u2039CROSS-SESSION-MESSAGE\u203a &lt;x&lt; &lt;\n> "
    assert d["chat_text"].split("\n\n", 1)[1] == want
    assert "\n".join(d["text"].split("\n")[1:-1]) == want


def test_person_chat_end_to_end_through_deliver_acp_for_agy_escapes_once(cell, monkeypatch):
    """End-to-end: `hand_over` -> `Proxy._deliver_acp` delivers markup-escaped chat to an agy cell
    exactly once (never unescaped and never double-escaped)."""
    got: list[str] = []
    h_rec = {"pid": 1, "harness": "agy", "acpSock": "/run/agy.sock", "sessionId": "s1"}
    cell.p.harness = lambda: h_rec if cell.p.harness_up else None
    cell.p.conf = {"harness": "agy"}

    monkeypatch.setattr(ipc, "acp_read_key", lambda _p: None)
    peers: list = []

    def fake_inject(sock, prompt, info=None, key=None, peer=None):   # acp_cell_inject's signature (#2958: `peer`)
        peers.append(peer)
        got.append(prompt)
        return "ok"
    monkeypatch.setattr(ipc, "acp_cell_inject", fake_inject)

    real_proxy = types.SimpleNamespace(conf={"harness": "agy"}, event=lambda *a, **kw: None)

    def real_deliver(label, sock, mode, text, mid, native_id=None, info=None, ctl=None, to=None):
        return ipc.Proxy._deliver_acp(real_proxy, h_rec, label, sock, mode, text, mid, ctl=ctl, info=info)

    cell.p.deliver = real_deliver
    send(cell, dev_frame("f1", msg(MARKUP_LINE)))
    assert len(got) == 1
    prompt = got[0]
    assert ESCAPED_LINE in prompt
    assert "&amp;lt;" not in prompt
    assert "<b>" not in prompt
    assert "\uff1c" not in prompt and "\ufe64" not in prompt and "\u226e" not in prompt
    assert peers == [None]   # a person's chat line names no mesh peer (the runner's failure line then has none)


@pytest.mark.parametrize("forged_harness", ["claude", "grok", "codex", "plain"])
def test_person_chat_ignores_forged_harness_field_in_sender_frame_on_agy(cell, forged_harness):
    """N1: a frame carrying a forged `harness` field cannot downgrade an agy
    cell to plain text; `HcSession.hand_over` must use the proxy's own harness/conf only."""
    _set_cell_harness(cell, "agy")
    forged_body = dict(msg(MARKUP_LINE), harness=forged_harness)
    send(cell, dev_frame("f1", forged_body))
    assert len(cell.p.delivered) == 1
    d = cell.p.delivered[0]
    assert d["chat_text"].split("\n\n", 1)[1] == ESCAPED_LINE
    assert d["text"].split("\n")[1] == ESCAPED_LINE
