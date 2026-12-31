"""The short forms of the notices about a cell's own sends (SHORT_NOTICES), for the message watch's short lines.
tests/fixtures/short_notices.json holds the lines word for word; the Go half (internal/proxy/short_notice_test.go) reads
the same file."""
from __future__ import annotations

import json
import pathlib
import time

import pytest

from tests.test_cc_attach_hooks_mcp import amdx
from tests.test_cc_attach_proxy import attach, bound_here, open_watch, read_line, start, wait  # noqa: F401
from tests.test_ipc_proxy_pull_only import FakeLink, _make_proxy, ipc

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "short_notices.json").read_text(encoding="utf-8"))
NAMES, ROWS = FIXTURE["names"], FIXTURE["notices"]
POINTER = amdx.CCA_TEXT_DETAILS_DIAG
NO_SHORT_FORM = {"released_uncertain", "inbox_uncertain", "inbox_pull_only", "sent_pull_only", "inbox_cant_answer"}


def _full(row):
    """The full text of the row's notice, with its short form."""
    if row["kind"] == "delivery":
        p = type("P", (), {"mesh": None})()
        return ipc.Proxy.delivery_text(p, row["key"], NAMES[row["name"]], row["ttl_s"], until=row["until"], n=50,
                                       why="w")
    t = ipc.RCPT_TEXTS[row["key"]].format(p=NAMES[row["name"]], why="w", held="h")
    return ipc.NoticeText(t, ipc.short_notice(ipc.RCPT_SHORT.get(row["key"]), NAMES[row["name"]]))


@pytest.fixture
def kept(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cca_dir", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path))
    return lambda: [r["text"] for r in amdx._cca_notices_kept()]


def test_the_table_has_every_notice_and_only_three_have_no_short_form():
    for kind, texts in (("delivery", ipc.DELIVERY_TEXTS), ("rcpt", ipc.RCPT_TEXTS)):
        for name in ("short", "longest"):
            assert {r["key"] for r in ROWS if r["kind"] == kind and r["name"] == name} == set(texts)
    assert set(ipc.DELIVERY_SHORT) == set(ipc.DELIVERY_TEXTS)
    assert set(ipc.RCPT_TEXTS) - set(ipc.RCPT_SHORT) == NO_SHORT_FORM and set(ipc.RCPT_SHORT) <= set(ipc.RCPT_TEXTS)
    assert set(ipc.DELIVERY_SHORT.values()) | set(ipc.RCPT_SHORT.values()) == set(ipc.SHORT_NOTICES)
    assert {r["key"] for r in ROWS if r["name"] in ("short", "longest") and r["short"] is None} == NO_SHORT_FORM
    assert len(NAMES["longest"]) == 64


@pytest.mark.parametrize("row", ROWS, ids=lambda r: f"{r['kind']}-{r['key']}-{r['name']}-{r['ttl_s']}")
def test_every_line_is_short_and_word_for_word(kept, row):
    full = _full(row)
    assert full.short == row["short"]
    line = {"type": "a4sx.notice", "authority": "a4sx", "to": "me", "text": "x" * 150 + str(full)}
    if full.short:
        line["short"] = full.short
    got = amdx._cca_notice_line(line)
    assert got == {"type": "a4sx.notice", "authority": "a4sx", "text": row["short"] or POINTER}
    assert amdx._cca_line_len(got) < 150 and kept() == [line["text"]]
    if row["short"]:
        assert "\n" not in got["text"] and got["text"].count("«") == got["text"].count("»") == 1
        assert ipc.env_tag_neutral(ipc.hc_normalise(got["text"])) == got["text"]


def test_waiting_and_not_delivered_are_told_apart():
    said = {f: ipc.short_notice(f, "bob", "14:05", 7200) for f in ipc.SHORT_NOTICES}
    assert len(set(said.values())) == len(said)
    for key, form in ipc.DELIVERY_SHORT.items():
        if key == "name_local":   # it is about where messages go, not about one message
            continue
        waits = key.startswith(("queued", "requeued", "wak")) and key != "wake_expired"
        waits = waits or key == "wake_failed"
        assert ("waits until" in said[form]) is waits and said[form].startswith("Not delivered") is not waits, key


def test_a_name_is_cut_between_characters_only():
    assert ipc._name_parts("a👩🏽\u200d💻🇩🇪🇫🇷x\u0301b") == ["a", "👩🏽\u200d💻", "🇩🇪", "🇫🇷", "x\u0301", "b"]
    cut = 0
    for r in ROWS:
        if r["name"] not in ("emoji_name", "marks") or "…" not in (r["short"] or ""):
            continue
        head, tail = r["short"].split("«")[1].split("»")[0].split("…")
        whole, h, t = (ipc._name_parts(x) for x in (NAMES[r["name"]], head, tail))
        assert h == whole[:len(h)] and t == whole[len(whole) - len(t):] and h and t
        cut += 1
    assert cut >= 4


def test_a_line_that_fits_stays_whole_and_never_shows_the_short_form(kept):
    line = {"type": "a4sx.notice", "authority": "a4sx", "to": "me", "text": "hi"}
    assert amdx._cca_notice_line(dict(line, short="S")) == line and kept() == []


@pytest.mark.parametrize("short", (None, "", 7, ["x"], "two\nlines", "x" * 100, "é" * 30))
def test_a_short_form_the_watch_cannot_use_leaves_the_pointer(kept, short):
    line = {"type": "a4sx.notice", "authority": "a4sx", "to": "me", "text": "n" * 200}
    assert amdx._cca_notice_line(dict(line, short=short))["text"] == POINTER
    assert amdx._cca_notice_line(line)["text"] == POINTER   # an older proxy: no short form


# ---- each notice carries its short form to the watch ------------------------------------------------------------------
def _sent(p, link, mid, **more):
    p.dstate[mid] = {"to": "bob", "peer": "p-bob", "link": link, "t": time.monotonic(), "state": "sent", "caps": True,
                     "said": set(), "wait": 60.0, "ttl": None, **more}


@pytest.mark.parametrize("status, detail, form", (
    ("held", "person", "held"), ("denied", None, "not_delivered"), ("expired", "ttl", "not_delivered"),
    ("dropped", "rate_limit", "not_delivered"), ("released", None, "approved"), ("released", "uncertain", None)))
def test_a_receipt_has_its_short_form(status, detail, form):
    p, said = _make_proxy("alice")
    link = FakeLink("p-bob")
    _sent(p, link, "M1")
    p.on_rcpt(link, {"msg_id": "M1", "status": status, **({"detail": detail} if detail else {})})
    assert [t.short for _to, t in said] == [ipc.short_notice(form, "bob")]


@pytest.mark.parametrize("kw, form", (
    ({"reason": "rate_limited"}, "not_delivered"), ({"status": "denied"}, "not_delivered"),
    ({"status": "dropped"}, "not_delivered"), ({"status": "held", "detail": "person"}, "held"),
    ({"status": "inbox"}, "arrived"), ({"status": "released"}, "arrived"),
    ({"status": "inbox", "detail": "uncertain"}, None)))
def test_a_correction_has_its_short_form(kw, form):
    p, said = _make_proxy("alice")
    link = FakeLink("p-bob")
    p.swept_add("M1", {"to": "bob", "peer": "p-bob"})
    assert p.late_final(link, "M1", **kw) and [t.short for _to, t in said] == [ipc.short_notice(form, "bob")]


def test_a_refusal_and_a_lost_link_have_their_short_form():
    p, said = _make_proxy("alice")
    p.notify_sender("bob", "unknown_sender", "M1")
    link = FakeLink("p-bob")
    _sent(p, link, "M2")
    p.sweep_link(link)
    assert [t.short for _to, t in said] == [ipc.short_notice(f, "bob") for f in ("not_delivered", "not_confirmed")]


def test_the_short_form_reaches_the_watch(attach):  # noqa: F811
    start(attach)
    bound_here(attach.d)
    p = attach.p
    p.note_sock = "note"
    _code, s, buf = open_watch(p.attach_ep)
    try:
        assert wait(lambda: p.harness() is not None)
        for text in (ipc.rcpt_text("bob", "lost"), ipc.rcpt_text("bob", "inbox", "pull_only")):
            assert p._say_from("bob", ipc.notice_of(text, "m1"), "n1")
            line, buf = read_line(s, buf)
            assert line["text"] == f"{text}\n[a4sx ipc-proxy notice] [a4sx msg m1]"
            assert line.get("short") == getattr(text, "short", None)
    finally:
        s.close()


@pytest.mark.parametrize("code, unconfirmed, form", (
    ("gate_refused", False, "not_delivered"), ("leaving", True, "not_confirmed"), ("protocol_error", False, None)))
def test_a_closed_links_notice_has_a_short_form_where_it_tells_of_a_message(code, unconfirmed, form):
    p, _said = _make_proxy("alice")
    link, notes = FakeLink("p-bob"), []
    if unconfirmed:
        _sent(p, link, "M1", caps=False)
    p.mesh_local_notice = lambda key, text, *a, **k: notes.append(text)
    p.mesh_link_notice(link, code)
    want = ipc.short_notice(form, "p-bob")
    assert [getattr(t, "short", None) for t in notes] == [want] and (want is None) is (form is None)
