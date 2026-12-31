"""Mesh dashboard M1, S5: `a4sx mesh me [--json]`, one read of GET /me/mesh/overview with the person's sign-in."""
from __future__ import annotations

import argparse
import json
import time

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

NOW = time.time()
ISO = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - 300))
OVERVIEW = {
    "v": 1, "at": ISO,
    "needs_you": {"confirmations": [{"intent_id": "x"}], "requests": [{"mesh_id": "msh_a", "mesh_name": "lab",
                                                                         "count": 2}],
                  "cells_waiting": [], "claims": 0, "wake_off": [{"instance_id": "ins_b", "name": "bot",
                                                                  "reason": "auth"},
                                                                 {"instance_id": "ins_e", "name": "odd",
                                                                  "reason": "new_code"},
                                                                 {"instance_id": "ins_f", "name": "mine",
                                                                  "reason": "off_by_owner"},
                                                                 {"instance_id": "ins_g", "name": "old",
                                                                  "reason": "owner"},
                                                                 {"instance_id": "ins_h", "name": "meshy",
                                                                  "reason": "mesh_off"}]},
    "cells": [{"instance_id": "ins_a", "name": "reviewer", "mesh_id": "msh_a", "mesh_name": "lab", "kind": "claude",
               "state": "online", "held": {"n": 3, "oldest_at": ISO}},
              {"instance_id": "ins_b", "name": "bot", "mesh_id": "msh_a", "mesh_name": "lab", "kind": "grok",
               "state": "dormant", "last_seen": ISO},
              {"instance_id": "ins_c", "name": "many", "mesh_id": None, "mesh_name": None, "kind": None,
               "state": "offline", "held": {"n": 99, "oldest_at": ISO}},
              {"instance_id": "ins_d", "name": "zero", "mesh_id": "msh_a", "mesh_name": "lab", "state": "idle",
               "held": {"n": 0, "oldest_at": ISO}}],
    "activity": [{"at": ISO, "kind": "cell_created", "mesh_id": "msh_a", "mesh_name": "lab", "instance_id": "ins_a",
                  "actor": "you"}],
    "warnings": [], "truncated": False}


def _serve(monkeypatch, st, body):
    calls = []
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "https://a4sx.example")
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "ge_sess_x")
    monkeypatch.setattr(amdx, "_mesh_signin_ended", lambda base, s: False)

    def http(method, base, path, token=None, timeout=None, **kw):
        calls.append((method, path))
        return st, body
    monkeypatch.setattr(amdx, "_http", http)
    return calls


def _a(**kw):
    return argparse.Namespace(**dict({"json": False}, **kw))


def test_the_overview_in_four_sections(monkeypatch, capsys):
    calls = _serve(monkeypatch, 200, OVERVIEW)
    assert amdx.cmd_mesh_me(_a()) == 0
    out = capsys.readouterr().out
    assert calls == [("GET", "/me/mesh/overview")]
    for head in amdx.MESH_TEXT_ME_HEADS.values():
        assert head in out
    assert "1 confirmation(s) waiting" in out and "mesh «lab»: 2 join request(s)" in out
    assert "«bot»: waking is off (its wake secret was refused)" in out     # the console's own phrases (#2569)
    assert "«odd»: waking is off (waking turned itself off)" in out
    assert "«mine»: waking is off (you turned waking off)" in out          # T4 review 12-02
    assert "«old»: waking is off (you turned waking off)" in out           # a server before 12-02: `owner`
    assert "«meshy»: waking is off (waking is off for this mesh)" in out
    assert "«reviewer» in mesh «lab»: 3 held, the oldest since" in out and "«many» in standalone: 99+ held" in out   # §32.1: 99 = "99 or more"
    assert "«reviewer» in mesh «lab»: 3 held" in out and "3+ held" not in out
    assert "«zero»" in out and "«zero» in mesh «lab»: 0 held" not in out      # never a "0" count
    assert "«bot» (Grok) in mesh «lab»: asleep, wakes on a message, last seen" in out
    assert "«reviewer» was added to «lab» (by you)" in out


def test_nothing_held_says_so(monkeypatch, capsys):
    _serve(monkeypatch, 200, dict(OVERVIEW, cells=[dict(c, held=None) for c in OVERVIEW["cells"]]))
    amdx.cmd_mesh_me(_a())
    assert amdx.MESH_TEXT_ME_INBOX_NONE in capsys.readouterr().out


def test_json_is_the_answer_as_is(monkeypatch, capsys):
    _serve(monkeypatch, 200, OVERVIEW)
    assert amdx.cmd_mesh_me(_a(json=True)) == 0
    assert json.loads(capsys.readouterr().out) == OVERVIEW


@pytest.mark.parametrize("st,body", [(404, {"error": {"code": "not_found"}}), (200, {"v": 2})])
def test_a_server_without_it_says_so(monkeypatch, capsys, st, body):
    _serve(monkeypatch, st, body)
    assert amdx.cmd_mesh_me(_a()) == 0
    assert amdx.MESH_TEXT_ME_OFF in capsys.readouterr().out


def test_signed_out_asks_nothing(monkeypatch):
    monkeypatch.setattr(amdx, "_have_token", lambda: False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_me(_a())
    assert "needs your sign-in" in str(e.value)


def test_names_from_the_server_are_shown_safely(monkeypatch, capsys):
    evil = dict(OVERVIEW, cells=[dict(OVERVIEW["cells"][0], name="a\x1b[31mb\nc")])
    _serve(monkeypatch, 200, evil)
    amdx.cmd_mesh_me(_a())
    out = capsys.readouterr().out
    assert "\x1b" not in out and "a\nc" not in out


def test_inside_a_cell_it_is_refused_like_every_sign_in_command():
    assert amdx._mesh_session_blocks(argparse.Namespace(cmd="mesh", mesh_cmd="me"))


def test_activity_and_warnings_say_what_the_console_says(monkeypatch, capsys):
    o = dict(OVERVIEW, activity=[{"at": ISO, "kind": "cell_woken", "mesh_id": "msh_a", "instance_id": "ins_b",
                                  "actor": "system", "result": "timeout"},
                                 {"at": ISO, "kind": "brand_new", "mesh_id": "msh_a", "actor": "admin"}],
             warnings=[{"code": "relay_links_high", "at_limit": True}, {"code": "plan_full", "limit_of": "cells"},
                       {"code": "unknown_code"}])
    _serve(monkeypatch, 200, o)
    amdx.cmd_mesh_me(_a())
    out = capsys.readouterr().out
    assert "«bot» didn't wake (by a4sx)" in out and "Something changed in «lab» (by an admin)" in out
    assert "Relay links are near your limit. Limit reached." in out and "Your mesh plan is full (cells)." in out
    assert "unknown_code" not in out


@pytest.mark.parametrize("bad", [{"cells": "x"}, {"cells": [{"kind": ["x"], "state": {"a": 1}, "mesh_id": ["m"]}]},
                                 {"activity": [{"kind": {"x": 1}, "mesh_id": [1]}]}, {"warnings": [{"code": ["x"]}]},
                                 {"needs_you": {"claims": True, "requests": "x", "wake_off": [{"reason": [1]}]}},
                                 {"cells": [{"name": None, "held": {"n": True}}]}])
def test_a_malformed_overview_never_crashes(monkeypatch, capsys, bad):
    """#2570 review N4/N5."""
    _serve(monkeypatch, 200, dict({"v": 1}, **bad))
    assert amdx.cmd_mesh_me(_a()) == 0
    out = capsys.readouterr().out
    assert "«»" not in out and "1 held" not in out


@pytest.mark.parametrize("name", [None, "", ["x"]])
def test_a_held_cell_without_a_name_reads_a_cell(monkeypatch, capsys, name):
    """#2572 review: the held line says "a cell", as every other row."""
    o = dict(OVERVIEW, cells=[dict(OVERVIEW["cells"][0], name=name)])
    _serve(monkeypatch, 200, o)
    amdx.cmd_mesh_me(_a())
    out = capsys.readouterr().out
    assert "a cell in mesh «lab»: 3 held" in out and "«»" not in out and "?" not in out.split("Inbox")[1][:80]


def test_unknown_and_unreported_harnesses_follow_spec_38_1(monkeypatch, capsys):
    """v0.12.23 §38.1: known harnesses use their friendly label, unknown harnesses display as given (sanitized),
    none reported reads `generic`, and a human cell shows no harness."""
    o = dict(OVERVIEW, cells=[
        {"instance_id": "ins_1", "name": "alpha", "mesh_id": "msh_a", "mesh_name": "lab",
         "harness": "agy", "kind": "claude", "state": "online"},
        {"instance_id": "ins_2", "name": "beta", "mesh_id": "msh_a", "mesh_name": "lab",
         "harness": "my-custom-harness", "state": "online"},
        {"instance_id": "ins_3", "name": "gamma", "mesh_id": "msh_a", "mesh_name": "lab",
         "harness": None, "state": "offline"},
        {"instance_id": "ins_4", "name": "delta", "mesh_id": "msh_a", "mesh_name": "lab",
         "cell_kind": "human", "harness": None, "state": "online"},
        {"instance_id": "ins_5", "name": "eps", "mesh_id": "msh_a", "mesh_name": "lab",
         "harness": "agy\x1b[31m", "state": "online"},
    ])
    _serve(monkeypatch, 200, o)
    assert amdx.cmd_mesh_me(_a()) == 0
    out = capsys.readouterr().out
    assert "«alpha» (agy) in mesh «lab»: online" in out
    assert "«beta» (my-custom-harness) in mesh «lab»: online" in out
    assert "«gamma» (generic) in mesh «lab»: offline" in out
    assert "«delta» in mesh «lab»: online" in out
    assert "«delta» (generic)" not in out
    assert "\x1b" not in out
