"""A stored yes (reduced isolation, "send without asking") counts for the MEANING of its question, not for its exact
characters: CONSENT_QUESTIONS holds a number per question and the wordings with that meaning. In doubt it asks again."""
from __future__ import annotations

import json
import os
import pathlib
import types

import pytest

from tests._builders import load_python_module

CLI = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_cli_consent_meaning", cache=False)
CELL = {"name": "bob", "mesh_id": "m_1", "instance_id": "ins_" + "a" * 32, "base": "https://x.test"}
SEND = {"codex-send": ("_codex_auto_send", "CODEX_TEXT_AUTO_SEND_ASK"),
        "grok-send": ("_grok_auto_send", "GROK_TEXT_AUTO_SEND_ASK"),
        "agy-send": ("_agy_auto_send", "AGY_TEXT_AUTO_SEND_ASK")}


def _modes(m, monkeypatch, folder="/none", ref="env:MY_KEY"):
    """{question id: a function that sets that kind of start}."""
    def mode(grok=False, browser=False, codex=False, agy=False, own=None, oc=False, up=None, win=False):
        def go():
            for n, v in (("_GROK_LAUNCH", grok), ("_BROWSER_LAUNCH", browser), ("_CODEX_CELL", codex),
                         ("_AGY_CELL", agy), ("_AGY_OWN", own), ("_OPENCODE_CELL", oc), ("_OPENCODE_UPSTREAM_REF", up)):
                monkeypatch.setattr(m, n, [v])
            monkeypatch.setattr(m, "pf_win", lambda: win)
        return go
    return {"claude": mode(), "grok": mode(grok=True), "browser": mode(browser=True), "codex": mode(codex=True),
            "agy": mode(agy=True), "agy-own": mode(agy=True, own=folder), "opencode": mode(oc=True),
            "opencode-upstream": mode(oc=True, up=ref)}


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    um = os.umask(0o022)
    yield lambda: pathlib.Path(amdx._cell_consent_path())
    os.umask(um)


def _save(m):
    m._cell_consent_save(CELL, [], m._cell_consent_router(None))


def _covers(m) -> bool:
    return m._cell_consent_covers(CELL, [])


def _edit(path: pathlib.Path, change) -> None:
    body = json.loads(path.read_text())
    (rec,) = body["cells"].values()
    change(rec)
    path.write_text(json.dumps(body))


# --- nobody changes a question without deciding ------------------------------------------------------------------

def test_every_question_has_its_todays_wording_listed(monkeypatch):
    """Failed after you changed a question? It asks for exactly the same: add the new hash to its wordings. It asks
    for more or for something else (another thing the agent can read, another risk, a longer time), or you aren't sure:
    raise its number and leave only the new hash."""
    seen = {}
    for qid, go in _modes(amdx, monkeypatch).items():
        with monkeypatch.context():
            go()
            got, wording, _ = amdx._cell_consent_question()
            assert got == qid
            seen[qid] = amdx._consent_wording(wording)
    for qid, (_, text) in SEND.items():
        seen[qid] = amdx._consent_wording(getattr(amdx, text))
    assert set(seen) == set(amdx.CONSENT_QUESTIONS)
    for qid, h in seen.items():
        n, wordings = amdx.CONSENT_QUESTIONS[qid]
        assert isinstance(n, int) and n >= 1 and h in wordings, f"{qid}: its wording is {h} now, see this test's text"


def test_no_wording_belongs_to_two_questions():
    every = [h for _, hs in amdx.CONSENT_QUESTIONS.values() for h in hs]
    assert len(every) == len(set(every))


# --- what counts -------------------------------------------------------------------------------------------------

def _reworded(monkeypatch, *, meaning=1, listed=True):
    """The Claude question gets another wording; `listed`: somebody decided about it, with this number."""
    old = amdx.CONSENT_QUESTIONS["claude"][1]
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_ASK", amdx.MESH_TEXT_CELL_CONSENT_ASK + ",")
    if listed:
        new = amdx._consent_wording(amdx._cell_consent_question()[1])
        monkeypatch.setitem(amdx.CONSENT_QUESTIONS, "claude", (meaning, (*old, new) if meaning == 1 else (new,)))


@pytest.mark.parametrize("older", [False, True])   # stored by this a4sx, or by one that knew no `q`
def test_a_corrected_comma_keeps_the_yes_and_a_new_meaning_asks_again(store, monkeypatch, older):
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    if older:
        _edit(store(), lambda r: r.pop("q"))
    assert _covers(amdx)
    with monkeypatch.context() as mp:
        _reworded(mp)
        assert _covers(amdx)
    with monkeypatch.context() as mp:
        _reworded(mp, meaning=2)
        assert not _covers(amdx)
        assert amdx.MESH_TEXT_CELL_CONSENT_STALE_TEXT in amdx._cell_consent_no_tty_text(CELL, [])
    with monkeypatch.context() as mp:   # nobody decided: as before, only the very same text counts
        _reworded(mp, listed=False)
        assert not _covers(amdx)
        _save(amdx)   # and a yes to that text counts for that text
        assert _covers(amdx) and "q" not in next(iter(json.loads(store().read_text())["cells"].values()))
    assert not _covers(amdx)


def test_a_yes_never_counts_for_another_question(monkeypatch):
    asks = []
    for go in _modes(amdx, monkeypatch).values():   # (the store itself can't be read as on Windows here)
        go()
        asks.append((amdx._cell_consent_question(), amdx._cell_consent_text_id()))
    asks += [((qid, getattr(amdx, text), None), getattr(amdx, fn + "_text_id")()) for qid, (fn, text) in SEND.items()]
    assert len(asks) == len(amdx.CONSENT_QUESTIONS)
    for given, text in asks:
        for rec in ({"text": text}, {"text": text, **amdx._consent_q(given, text)}):   # an older a4sx's, and today's
            for asked, now in asks:
                assert amdx._consent_counts(rec, asked, now) is (asked == given), (given[0], asked[0], rec)


def test_a_yes_never_counts_for_another_folder_or_key_reference(store, monkeypatch, tmp_path):
    for qid, kw, other in (("agy-own", {"folder": str(tmp_path / "a")}, {"folder": str(tmp_path / "b")}),
                           ("opencode-upstream", {"ref": "env:ONE"}, {"ref": "env:TWO"})):
        _modes(amdx, monkeypatch, **kw)[qid]()
        _save(amdx)
        assert _covers(amdx)
        assert next(iter(kw.values())) not in store().read_text()   # only its hash is stored
        _modes(amdx, monkeypatch, **other)[qid]()
        assert not _covers(amdx)


def test_the_folder_is_compared_as_the_system_compares_paths(store, monkeypatch, tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    _modes(amdx, monkeypatch, folder=str(tmp_path / "link"))["agy-own"]()
    _save(amdx)
    _modes(amdx, monkeypatch, folder=str(tmp_path / "real") + os.sep)["agy-own"]()
    assert _covers(amdx)


@pytest.mark.parametrize("qid", ["claude", "codex-send"])
def test_a_hash_replaced_without_a_new_number_asks_again(monkeypatch, qid):
    """Somebody changes a question, puts the new hash in the old one's place and forgets the number."""
    _modes(amdx, monkeypatch)["claude"]()
    question = amdx._cell_consent_question() if qid == "claude" else (qid, getattr(amdx, SEND[qid][1]), None)
    old = amdx._consent_wording(question[1])
    for rec in ({"text": old, **amdx._consent_q(question, old)}, {"text": old}):
        with monkeypatch.context() as mp:
            assert amdx._consent_counts(rec, question, old)
            changed = (qid, question[1] + " It can read more.", None)
            new = amdx._consent_wording(changed[1])
            mp.setitem(amdx.CONSENT_QUESTIONS, qid, (1, (new,)))
            assert not amdx._consent_counts(rec, changed, new)
            mp.setitem(amdx.CONSENT_QUESTIONS, qid, (1, (old, new)))      # listed: decided to be the same
            assert amdx._consent_counts(rec, changed, new)


def test_a_raised_number_ends_every_older_yes_whatever_is_listed(store, monkeypatch):
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    n, hs = amdx.CONSENT_QUESTIONS["claude"]
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, "claude", (n + 1, hs))    # the text is the same, the hash still listed
    for older in (False, True):
        if older:
            _edit(store(), lambda r: r.pop("q"))
        assert not _covers(amdx)
        said = amdx._cell_consent_no_tty_text(CELL, [])                   # and it isn't called edited
        assert amdx.MESH_TEXT_CELL_CONSENT_STALE_TEXT in said
        assert amdx.MESH_TEXT_CELL_CONSENT_EDITED_NO_TTY.format(cell="bob") not in said


def test_an_edited_question_is_called_edited(store, monkeypatch):
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    _edit(store(), lambda r: r["q"].update(id="codex"))
    assert amdx.MESH_TEXT_CELL_CONSENT_EDITED_NO_TTY.format(cell="bob") in amdx._cell_consent_no_tty_text(CELL, [])


def test_a_corrected_question_is_no_changed_question(store, monkeypatch):
    """The list of what the agent can read changed, and the wording was corrected: only the list is named."""
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    _reworded(monkeypatch)
    monkeypatch.setattr(amdx, "_cell_consent_covers", lambda *a, **k: False)
    said = amdx._cell_consent_no_tty_text(CELL, [])
    assert amdx.MESH_TEXT_CELL_CONSENT_STALE_LIST in said and amdx.MESH_TEXT_CELL_CONSENT_STALE_TEXT not in said


@pytest.mark.parametrize("field", ["text", "fp"])
def test_a_text_no_file_can_hold_is_no_yes_and_no_traceback(store, monkeypatch, field):
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    for q in (True, False):
        if not q:
            _edit(store(), lambda r: r.pop("q"))
        _edit(store(), lambda r: r.update({field: "\ud800"}))
        assert not _covers(amdx) and amdx._cell_consent_no_tty_text(CELL, [])
    for qid, (fn, text) in SEND.items():
        question, now = (qid, getattr(amdx, text), None), getattr(amdx, fn + "_text_id")()
        assert not amdx._consent_counts({"text": now, **amdx._consent_q(question, now), field: "\ud800"}, question, now)


def test_the_question_names_the_claude_login_and_its_wording_is_covered(monkeypatch):
    _modes(amdx, monkeypatch)["agy-own"]()
    before, text_id = amdx._consent_wording(amdx._cell_consent_question()[1]), amdx._cell_consent_text_id()
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_CLAUDE", amdx.MESH_TEXT_CELL_CONSENT_CLAUDE + "and more; ")
    assert amdx._consent_wording(amdx._cell_consent_question()[1]) != before
    assert amdx._cell_consent_text_id() == text_id      # what older records hold stays as it was


def test_agy_approve_takes_only_a_yes_that_counts(store, monkeypatch):
    now, question = amdx._agy_auto_send_text_id(), amdx._agy_auto_send_question()
    good, key = {"text": now, **amdx._consent_q(question, now)}, amdx._cell_consent_key(CELL)
    for rec, want in ((good, True), ({"text": now}, True), ({"text": "0" * 16}, False), ({**good, "text": "0" * 16}, False),
                      (None, False)):
        monkeypatch.setattr(amdx, "_agy_auto_send_read", lambda r=rec: {key: r})
        assert amdx._agy_auto_send_stored(CELL) is want
    n, hs = amdx.CONSENT_QUESTIONS["agy-send"]
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, "agy-send", (n + 1, hs))
    monkeypatch.setattr(amdx, "_agy_auto_send_read", lambda: {key: good})
    assert not amdx._agy_auto_send_stored(CELL)


@pytest.mark.parametrize("change", [
    lambda r: r["q"].update(meaning=True), lambda r: r["q"].update(meaning=1.0), lambda r: r["q"].update(wording="0" * 16),
    lambda r: r["q"].update(wording=[]), lambda r: r["q"].update(id=None), lambda r: r["q"].update(var=[]),
    lambda r: r["q"].pop("wording"), lambda r: r["q"].update(meaning=[[1]]),
    lambda r: r["q"].update(meaning=2), lambda r: r["q"].update(id="codex"), lambda r: r["q"].update(var="0" * 32),
    lambda r: r["q"].update(sum="0" * 32), lambda r: r["q"].update(more=1), lambda r: r["q"].pop("var"),
    lambda r: r.update(q=None), lambda r: r.update(q=[]), lambda r: r.update(q="1"), lambda r: r.update(text=None),
    lambda r: r.update(text="0" * 16), lambda r: r.update(fp="0" * 64), lambda r: r.update(fp=None),
    lambda r: r.pop("fp"), lambda r: r.update(router=None), lambda r: r.update(items=["0" * 32])])
def test_an_edited_or_unclear_record_is_no_yes(store, monkeypatch, change):
    _modes(amdx, monkeypatch)["claude"]()
    _save(amdx)
    _edit(store(), change)
    assert not _covers(amdx)
    assert amdx._cell_consent_no_tty_text(CELL, [])   # and it can be said, without a traceback


def test_an_older_yes_must_name_its_folder_or_key_reference(monkeypatch):
    """An older a4sx stored the hash of the whole question, folder or reference included. A record that holds the
    hash of the bare wording says nothing about which one was meant."""
    modes = _modes(amdx, monkeypatch)
    for qid in ("agy-own", "opencode-upstream"):
        modes[qid]()
        question, now = amdx._cell_consent_question(), amdx._cell_consent_text_id()
        bare = amdx._consent_wording(question[1])
        assert bare in amdx.CONSENT_QUESTIONS[qid][1] and bare != now
        assert amdx._consent_counts({"text": now}, question, now)
        assert not amdx._consent_counts({"text": bare}, question, now)


@pytest.mark.parametrize("table", ["as it is", "replaced", "added"])
def test_an_older_yes_ends_when_a_part_its_text_never_covered_changes(monkeypatch, table):
    _modes(amdx, monkeypatch)["agy-own"]()
    rec = {"text": amdx._cell_consent_text_id()}
    ok = lambda: amdx._consent_counts(rec, amdx._cell_consent_question(), amdx._cell_consent_text_id())   # noqa: E731
    assert ok()
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_CLAUDE", amdx.MESH_TEXT_CELL_CONSENT_CLAUDE + "and more; ")
    new, old = amdx._consent_wording(amdx._cell_consent_question()[1]), amdx.CONSENT_QUESTIONS["agy-own"][1]
    if table != "as it is":
        monkeypatch.setitem(amdx.CONSENT_QUESTIONS, "agy-own", (1, (new,) if table == "replaced" else (*old, new)))
    assert amdx._cell_consent_text_id() == rec["text"] and not ok()


@pytest.mark.parametrize("qid", [q for q in amdx.CONSENT_QUESTIONS if q not in SEND])
def test_the_question_shown_is_the_one_recorded(monkeypatch, capsys, tmp_path, qid):
    _modes(amdx, monkeypatch, folder=str(tmp_path))[qid]()
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    monkeypatch.setattr(amdx, "_cell_consent_claude", lambda: amdx.MESH_TEXT_CELL_CONSENT_CLAUDE)
    amdx._cell_consent_ask(CELL, [], None)
    want = amdx._cell_consent_question()[1].split("\0")[0].format(
        cell="bob", list=amdx.MESH_TEXT_CELL_CONSENT_LIST_NONE, router="", home=amdx._tilde(str(tmp_path)),
        claude=amdx.MESH_TEXT_CELL_CONSENT_CLAUDE, ref="env:MY_KEY")
    assert want in capsys.readouterr().err


def test_a_key_reference_no_file_can_hold_is_no_traceback(monkeypatch):
    _modes(amdx, monkeypatch, ref="env:A\ud800")["opencode-upstream"]()
    assert amdx._consent_q(amdx._cell_consent_question(), "0" * 16)


@pytest.mark.parametrize("qid", SEND)
def test_the_sum_ties_the_question_to_its_own_record(monkeypatch, qid):
    """These records have no fingerprint of their own: an edited text or number shows in the sum alone."""
    text = getattr(amdx, SEND[qid][1])
    question, now = (qid, text, None), getattr(amdx, SEND[qid][0] + "_text_id")()
    rec = {"text": now, **amdx._consent_q(question, now)}
    assert amdx._consent_counts(rec, question, now)
    assert not amdx._consent_counts({**rec, "text": "0" * 16}, question, now)
    n, hs = amdx.CONSENT_QUESTIONS[qid]
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, qid, (n + 1, hs))
    assert not amdx._consent_counts(rec, question, now)
    assert not amdx._consent_counts({**rec, "q": {**rec["q"], "meaning": n + 1}}, question, now)
    changed = (qid, text + ",", None)      # a wording no longer listed, edited into the one that is
    new = amdx._consent_wording(changed[1])
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, qid, (n, (new,)))
    assert not amdx._consent_counts({**rec, "q": {**rec["q"], "wording": new}}, changed, now)


@pytest.mark.parametrize("qid", SEND)
def test_send_without_asking_follows_the_same_rule(store, monkeypatch, qid):
    fn, text = SEND[qid]
    a, asked = types.SimpleNamespace(), []
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    monkeypatch.setattr("builtins.input", lambda *_: asked.append(1) or "y")
    ask = lambda: getattr(amdx, fn)(a, CELL, "bob")   # noqa: E731
    assert ask() and ask() and len(asked) == 1
    old = getattr(amdx, text)
    monkeypatch.setattr(amdx, text, old + ",")
    new = amdx._consent_wording(old + ",")
    n, hs = amdx.CONSENT_QUESTIONS[qid]
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, qid, (n, (*hs, new)))
    assert ask() and len(asked) == 1        # the same meaning
    monkeypatch.setitem(amdx.CONSENT_QUESTIONS, qid, (n + 1, (new,)))
    monkeypatch.setattr("builtins.input", lambda *_: asked.append(1) or "n")
    assert not ask() and len(asked) == 2    # another one: asked again, and a no is a no
    monkeypatch.setattr("builtins.input", lambda *_: asked.append(1) or "y")
    assert ask() and ask() and len(asked) == 3   # and its yes is remembered with the new number


# --- back and forth between versions -----------------------------------------------------------------------------

def _older(monkeypatch):
    """This a4sx reading and writing as the one before CONSENT_QUESTIONS did: it compares `text` and `fp` only, and
    stores no `q`."""
    m = load_python_module(CLI, "amdx_cli_consent_meaning_older", cache=False)
    monkeypatch.setattr(m, "_in_a4sx_harness", lambda: False)
    m._consent_counts = lambda rec, _q, text_id: isinstance(rec, dict) and rec.get("text") == text_id
    m._consent_q = lambda *_a: {}
    return m


def test_new_old_new(store, monkeypatch):
    old = _older(monkeypatch)
    for m in (amdx, old):
        _modes(m, monkeypatch)["claude"]()
    _save(amdx)
    assert _covers(old)                     # the older one reads what the new one wrote
    other = {**CELL, "instance_id": "ins_" + "b" * 32}
    old._cell_consent_save(other, [], old._cell_consent_router(None))
    assert _covers(amdx) and "q" in json.loads(store().read_text())["cells"][amdx._cell_consent_key(CELL)]
    _save(old)                              # it asked for this cell again: no `q` any more
    assert "q" not in json.loads(store().read_text())["cells"][amdx._cell_consent_key(CELL)]
    assert _covers(amdx) and amdx._cell_consent_covers(other, [])
    old._cell_consent_forget(CELL)          # a yes taken back there is gone here
    assert not _covers(amdx)


def test_a_yes_an_older_a4sx_took_for_another_meaning_doesnt_count(store, monkeypatch):
    old = _older(monkeypatch)
    for m in (amdx, old):
        _modes(m, monkeypatch)["claude"]()
    _reworded(monkeypatch, meaning=2)
    _save(amdx)
    assert _covers(amdx) and not _covers(old)
    _save(old)                              # back on the older one: its question, its yes
    assert not _covers(amdx)
