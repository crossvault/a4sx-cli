"""H4 (spec v0.12 §34.3): `a4sx mesh me pin | forget-pin | fingerprint` — the person confirms the cell's pin of their
human cell by typing all eight words (v0.12.3), over the same socket and caller checks as `mesh held`; and the
launch passes --human-cell only with A4SX_EXPERIMENTAL=humancell. The proxy side is in
test_ipc_proxy_human_chain_h4.py and test_ipc_proxy_me_pin_v0123.py."""
from __future__ import annotations

import json
import pathlib
import sys
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_mesh_me_pin_h4", cache=False)

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only for now")


@pytest.fixture
def cell(tmp_path, monkeypatch):
    kd = tmp_path / "k"
    kd.mkdir(mode=0o700)
    (kd / "hold.json").write_text(json.dumps({"v": 1, "pid": 4242, "sock": str(tmp_path / "h.sock")}))
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: {"label": "shop", "key_dir": str(kd), "proxy_pid": 4242})
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    asked = []

    def ask(answers):
        def _ask(sock, req, pid=None):
            asked.append(req)
            a = answers[req["op"]]
            return a.pop(0) if isinstance(a, list) else a
        monkeypatch.setattr(amdx, "_hold_ask", _ask)
    return types.SimpleNamespace(asked=asked, ask=ask)


def _args(action, **kw):
    return types.SimpleNamespace(action=action, cell=None, json=False, allow_legacy_suite=False, full=False, **kw)


EXP = 1_800_000_000
W8 = "suit local priority champion fury company exhaust wife"


def test_pin_asks_all_eight_words_and_confirms(cell, monkeypatch, capsys):
    cell.ask({"pin_check": {"ok": True, "confirmed": False, "expires_at": EXP, "key_origin": "key.a4sx.example"},
              "pin_confirm": {"ok": True, "confirmed": True}})
    prompts = []
    monkeypatch.setattr("builtins.input", lambda p: prompts.append(p) or W8)
    assert amdx.cmd_mesh_me(_args("pin")) == 0
    hhmm = time.strftime("%H:%M", time.localtime(EXP))
    assert prompts == [f"Type the eight words from your You tab by {hhmm}. "]   # §34.3 verbatim
    assert cell.asked == [{"op": "pin_check"}, {"op": "pin_confirm", "words": W8.split()}]
    out = capsys.readouterr().out
    assert amdx.ME_PIN_TEXT_KEY_ORIGIN.format(host="key.a4sx.example") in out   # the host next to the prompt
    assert amdx.ME_PIN_TEXT_OK.format(cell="shop") in out
    assert not any(w in out for w in W8.split())                                # the terminal shows no words


def test_fewer_or_more_than_eight_words_are_asked_again_not_sent(cell, monkeypatch, capsys):
    cell.ask({"pin_check": {"ok": True, "confirmed": False, "expires_at": EXP},
              "pin_confirm": {"ok": True, "confirmed": True}})
    answers = iter(["suit local priority champion", W8 + " extra", W8])
    monkeypatch.setattr("builtins.input", lambda p: next(answers))
    assert amdx.cmd_mesh_me(_args("pin")) == 0
    assert [r["op"] for r in cell.asked] == ["pin_check", "pin_confirm"]        # no sample ever reaches the proxy
    out = capsys.readouterr().out
    assert amdx.ME_PIN_TEXT_EIGHT.format(n=4) in out and amdx.ME_PIN_TEXT_EIGHT.format(n=9) in out
    assert "That was 4 words, not eight; type all eight, in the tab's order." in out     # the review's text
    assert not any(w in out for w in W8.split())                # nothing about which words were right


def test_an_expired_window_discards_the_words_and_asks_by_the_new_time(cell, monkeypatch, capsys):
    cell.ask({"pin_check": {"ok": True, "confirmed": False, "expires_at": EXP},
              "pin_confirm": [{"ok": False, "err": "window_expired", "expires_at": EXP + 3600},
                              {"ok": True, "confirmed": True}]})
    prompts = []
    monkeypatch.setattr("builtins.input", lambda p: prompts.append(p) or W8)
    assert amdx.cmd_mesh_me(_args("pin")) == 0
    assert prompts[1] == "Type the eight words from your You tab by %s. " % time.strftime(
        "%H:%M", time.localtime(EXP + 3600))
    assert amdx.ME_PIN_TEXT_WINDOW.format(cell="shop") in capsys.readouterr().out


def test_an_expired_window_over_a_changed_root_is_refused(cell, monkeypatch):
    cell.ask({"pin_check": {"ok": True, "confirmed": False, "expires_at": EXP},
              "pin_confirm": {"ok": False, "err": "pin_mismatch"}})
    monkeypatch.setattr("builtins.input", lambda p: W8)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert "refused your You cell's chain (pin_mismatch)" in str(ei.value)


def test_end_of_input_changes_nothing(cell, monkeypatch):
    cell.ask({"pin_check": {"ok": True, "confirmed": False, "expires_at": EXP}})
    monkeypatch.setattr("builtins.input", lambda p: (_ for _ in ()).throw(EOFError()))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert str(ei.value) == f"{amdx.PROG}: Nothing was changed." and cell.asked == [{"op": "pin_check"}]


def test_a_wrong_word_says_the_spec_text_and_a_lock_says_so(cell, monkeypatch):
    mismatch = ("The person check of «msh_x» doesn't match what this cell pinned. Don't continue; ask your person to "
                "compare the words in the You tab.")
    cell.ask({"pin_check": [{"ok": True, "confirmed": False, "expires_at": EXP}, {"ok": False, "err": "locked"}],
              "pin_confirm": {"ok": False, "err": "mismatch", "text": mismatch}})
    monkeypatch.setattr("builtins.input", lambda p: "a b c d e f g h")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert str(ei.value) == f"{amdx.PROG}: " + mismatch
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert "Three wrong tries within an hour" in str(ei.value)


@pytest.mark.parametrize("err,needle", [("not_human_cell", "isn't set up for your You cell: it was started with neither"),
                                        ("no_human_cell", "sees no You cell of yours"),
                                        ("rollback", "refused your You cell's chain (rollback)"),
                                        ("from_cell", "a cell's agent can't decide"),
                                        ("unreachable", "couldn't check your You cell right now")])
def test_refusals(cell, err, needle):
    cell.ask({"pin_check": {"ok": False, "err": err}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert needle in str(ei.value)


def test_forget_pin_and_fingerprint(cell, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda p: "yes")
    cell.ask({"forget_pin": {"ok": True},
              "fingerprint": [{"ok": True, "confirmed": True, "words8": W8.split(),
                               "full": "ab" * 32}, {"ok": True, "confirmed": False, "full": "cd" * 32}]})
    a = _args("forget-pin")
    a.allow_legacy_suite = True
    assert amdx.cmd_mesh_me(a) == 0
    assert cell.asked[-1] == {"op": "forget_pin", "allow_legacy": True}
    a = _args("fingerprint")
    a.full = True
    assert amdx.cmd_mesh_me(a) == 0
    out = capsys.readouterr().out
    assert f"{W8} (confirmed)" in out and "Full check: abab abab" in out
    assert amdx.cmd_mesh_me(_args("fingerprint")) == 0
    assert "not confirmed yet" in capsys.readouterr().out


@pytest.mark.parametrize("extra,said", [
    ({}, None), ({"dropped": 0}, None), ({"arriving": 0}, None), ({"dropped": 0, "arriving": 0}, None),
    ({"dropped": True}, None), ({"dropped": "2"}, None),
    ({"dropped": 1}, "1 message from your You tab was still waiting"),
    ({"dropped": 3}, "3 messages from your You tab were still waiting"), ({"dropped": 10000}, None),
    ({"arriving": 1}, "1 message was already on its way"), ({"arriving": 9999}, "9999 messages were already on their way"),
    ({"arriving": 10000}, None), ({"arriving": 2.0}, None)])
def test_forget_pin_says_how_many_lines_were_dropped(cell, capsys, extra, said):
    cell.ask({"forget_pin": {"ok": True, **extra}})
    assert amdx.cmd_mesh_me(_args("forget-pin")) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "forgot its pin" in lines[0] and len(lines) == (2 if said else 1)
    assert said is None or lines[1].startswith(said)


def test_only_in_a_terminal_of_your_own(cell, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: True)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args("pin"))
    assert "a cell's agent can't decide" in str(ei.value)


def test_the_launch_flag_needs_the_experiment(monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personhold")
    assert amdx._human_cell_experimental() is False
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personhold, HumanCell")
    assert amdx._human_cell_experimental() is True


def test_forget_pin_with_the_legacy_suite_needs_a_typed_yes(cell, monkeypatch, capsys):
    cell.ask({"forget_pin": {"ok": True}})
    a = _args("forget-pin")
    a.allow_legacy_suite = True
    for typed in ("y", "YES please", ""):
        monkeypatch.setattr("builtins.input", lambda p, t=typed: t)
        assert amdx.cmd_mesh_me(a) == 1
    monkeypatch.setattr("builtins.input", lambda p: (_ for _ in ()).throw(EOFError()))
    assert amdx.cmd_mesh_me(a) == 1
    assert cell.asked == [] and capsys.readouterr().out.count("Nothing was changed.") == 4
    monkeypatch.setattr("builtins.input", lambda p: " Yes ")
    assert amdx.cmd_mesh_me(a) == 0 and cell.asked == [{"op": "forget_pin", "allow_legacy": True}]
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "yes")
    assert amdx.cmd_mesh_me(_args("forget-pin")) == 0                            # no flag: no question, floor kept
    assert asked == [] and cell.asked[-1] == {"op": "forget_pin", "allow_legacy": False}
