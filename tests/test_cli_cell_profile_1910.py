"""CLI 0.27.0 (#1910, #1909 P1; closes #1908): a cell's launch profile is set from the CLI, `--profile` on a cell's
start asks to set it (never silently dropped), `--explain` and `mesh cells --json` show the profile's source, its
X-Fleet-Operator, the router and the route, and Claude Code's `--model` follows the model the route serves.

decisions on #1909: cell-profile-assignment A (a fixed assignment; --profile asks to change it),
cell-model-from-route A.
"""
from __future__ import annotations

import json
import types

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _empty_xdg, _launch, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import (MINT, PROFILE, ROUTER, _cell_ns, _mint_route, _mints,  # noqa: F401
                                                _reply, run)
from tests.test_cli_0192_cell_messages import STORED, _signed_in

PATCH = rf"/me/mesh/cells/{IID}"
HIGH = {**PROFILE, "id": "high", "name": "High effort", "model": "claude-opus-4.8[1m]",
        "headers": {"X-Fleet-Operator": "high-effort-main"}}
ROUTE_HIGH = {"operator": "high-effort-main", "model": "claude-fable-5-2", "effort": "high"}
PROFILES = (200, {"profiles": {"work": {"name": "Work"}, "high": {"name": "High effort"}}, "default": "work"})
RENEWED = (" To find out which profile the cell has, a4sx renewed the cell's model key; a copy of the cell running "
           "elsewhere reconnects by itself.")


class _Tty:
    def isatty(self):
        return True


@pytest.fixture
def tty(monkeypatch):
    """A terminal: `answers` are what the person types at each question (recorded in `asked`)."""
    state = types.SimpleNamespace(answers=[], asked=[])
    monkeypatch.setattr(amdx.sys, "stdin", _Tty())

    def ask(prompt=""):
        state.asked.append(prompt)
        return state.answers.pop(0)
    monkeypatch.setattr("builtins.input", ask)
    return state


def _patches(reg):
    return [c for c in reg.calls if c.method == "PATCH"]


def _assigning_server(reg, after=HIGH, route=ROUTE_HIGH):
    """A mint that names «Work» until the PATCH sets «high», then names it (with the route)."""
    state = {"pid": "work"}

    def mint(req):
        if req.auth is None:
            return 401, {"error": {"code": "auth_missing", "message": "Sign in"}}
        if state["pid"] == "high":
            return 201, _reply(after, route=route, profile_source="assigned")
        return 201, _reply(profile_source="assigned")

    def patch(req):
        state["pid"] = req.body["launch_profile_id"]
        return 200, {"instance_id": IID, "launch_profile_id": state["pid"],
                     "launch_profile": {"id": "high", "name": "High effort", "default": False, "fallback": False}}
    reg.on("POST", MINT, mint)
    reg.on("PATCH", PATCH, patch)
    reg.on("GET", "/library/profiles", PROFILES)
    return state


# =====================================================================================================
# 1. launch --cell NAME --profile P
# =====================================================================================================
def test_without_a_terminal_profile_refuses_with_the_command_that_sets_it(run, tmp_path):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    e = _launch(_cell_ns(tmp_path, reg, profile="high"))
    assert str(e) == ("a4sx: --cell: the cell «reviewer» starts with its own launch profile «Work», not «high»: a cell "
                      "always uses the profile set for it, and changing that needs your answer on a terminal. Set it "
                      "for every start with `a4sx mesh cell profile reviewer high`, then start the cell without "
                      "--profile. Nothing was started." + RENEWED)
    assert "argv" not in reg.seen and _patches(reg) == []


@pytest.mark.parametrize("given", ["work", "Work"])
def test_profile_naming_the_cells_own_one_just_starts(run, tmp_path, capsys, given):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, profile=given)) == 0
    out = out_of(capsys)
    assert "--profile" not in out and "argv" in reg.seen and _patches(reg) == []


def test_yes_sets_the_profile_for_every_start_mints_again_and_starts_with_it(run, tmp_path, capsys, monkeypatch, tty):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    tty.answers = ["y"]
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, profile="high")) == 0
    assert tty.asked == ["Set the launch profile of the cell «reviewer» to «High effort» for every start? It is «Work» "
                         "now. [y/N] "]
    (p,) = _patches(reg)
    assert p.body == {"launch_profile_id": "high"} and p.auth == f"Bearer {STORED}"   # the sign-in, never a key
    assert len(_mints(reg)) == 2                                    # the second mint names the new profile
    out = out_of(capsys)
    assert ("a4sx: --cell: the cell «reviewer» now starts with the launch profile «High effort», this time and every "
            "time.") in out
    assert dict(reg.seen["proxy"]["inject"]).get("X-Fleet-Operator") == "high-effort-main"
    argv = reg.seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-fable-5-2"     # the route's model, not the profile's
    assert ("a4sx: --cell: the launch profile «High effort» names the model claude-opus-4.8[1m], but its route "
            "«high-effort-main» serves claude-fable-5-2, so Claude Code starts with --model claude-fable-5-2 (its "
            "context window and compaction follow that model).") in out


def test_no_starts_with_the_current_profile_and_says_so(run, tmp_path, capsys, monkeypatch, tty):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    tty.answers = ["n"]
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, profile="high")) == 0
    assert _patches(reg) == [] and len(_mints(reg)) == 1
    assert ("a4sx: --cell: the cell «reviewer» starts with its current launch profile «Work». To change it for every "
            "start: `a4sx mesh cell profile reviewer high`.") in out_of(capsys)
    assert dict(reg.seen["proxy"]["inject"]).get("X-Fleet-Operator") == "laptop"


def test_without_a_sign_in_this_start_uses_it_refuses_and_names_the_command(run, tmp_path, tty):
    reg = run                                    # the env session only: in reduced isolation a cell then uses none
    _store_cell()
    _assigning_server(reg)
    e = _launch(_cell_ns(tmp_path, reg, profile="high"))
    assert str(e) == ("a4sx: --cell: the cell «reviewer» starts with its own launch profile «Work», not «high», and "
                      "changing that needs your a4sx sign-in, which this start doesn't use. Set it on a host where you "
                      "are signed in, or in the mesh console (Cells): `a4sx mesh cell profile reviewer high`. Then "
                      "start the cell without --profile. Nothing was started." + RENEWED)
    assert tty.asked == [] and _patches(reg) == []


def test_an_unknown_profile_is_refused_by_name(run, tmp_path, monkeypatch, tty):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    e = _launch(_cell_ns(tmp_path, reg, profile="nope"))
    assert str(e) == ("a4sx: --cell: there is no launch profile named «nope» in your account, so nothing was started. "
                      "`a4sx profiles` lists yours; without --profile the cell starts with its own, «Work»." + RENEWED)
    assert tty.asked == [] and _patches(reg) == []


def test_a_refused_change_stops_the_start_with_the_reason(run, tmp_path, monkeypatch, tty):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    reg.on("PATCH", PATCH, (404, {"error": {"code": "instance_not_found", "message": "x"}}))
    tty.answers = ["yes"]
    e = _launch(_cell_ns(tmp_path, reg, profile="high"))
    assert str(e) == ("a4sx: --cell: the server doesn't list the cell «reviewer» as one of yours (it was removed, or "
                      "it belongs to another account), so nothing was changed. The cell wasn't started." + RENEWED)
    assert "argv" not in reg.seen


def _g1_current(reg, pid="work", name="Work"):
    reg.on("GET", r"/me/mesh/cells", (200, {"machines": [], "cells": [
        {"instance_id": IID, "name": "reviewer", "mesh_id": MESH, "status": "active", "launch_profile_id": pid,
         "launch_profile": {"id": pid, "name": name, "default": True, "fallback": False}}]}))


def test_with_a_sign_in_every_refusal_comes_before_the_mint(run, tmp_path, monkeypatch):
    """Review F2: no terminal / an unknown profile are known from the G1 row and the profile list: nothing mints, so a
    running copy of the cell keeps its key."""
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    _g1_current(reg)
    e = _launch(_cell_ns(tmp_path, reg, profile="high"))
    assert "changing that needs your answer on a terminal" in str(e) and RENEWED not in str(e)
    e = _launch(_cell_ns(tmp_path, reg, profile="nope"))
    assert str(e).startswith("a4sx: --cell: there is no launch profile named «nope»") and RENEWED not in str(e)
    assert _mints(reg) == [] and _patches(reg) == []


def test_with_a_sign_in_yes_sets_it_before_the_one_mint(run, tmp_path, capsys, monkeypatch, tty):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    _g1_current(reg)
    tty.answers = ["y"]
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, profile="High effort")) == 0
    assert len(_patches(reg)) == 1 and len(_mints(reg)) == 1           # set first, then the one mint
    assert dict(reg.seen["proxy"]["inject"]).get("X-Fleet-Operator") == "high-effort-main"


def test_with_a_sign_in_the_current_profile_just_starts_with_one_mint(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    _g1_current(reg)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, profile="Work")) == 0
    assert len(_mints(reg)) == 1 and _patches(reg) == []


@pytest.mark.parametrize("exc", [KeyboardInterrupt, EOFError])
def test_ctrl_c_or_end_of_input_at_the_question_stops_with_nothing_started(run, tmp_path, monkeypatch, tty, exc):
    """Review F3: not a "no"."""
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _assigning_server(reg)
    _g1_current(reg)

    def boom(prompt=""):
        raise exc
    monkeypatch.setattr("builtins.input", boom)
    e = _launch(_cell_ns(tmp_path, reg, profile="high"))
    assert str(e) == "a4sx: --cell: stopped at the question. Nothing was started or changed."
    assert _mints(reg) == [] and _patches(reg) == [] and "argv" not in reg.seen


def test_the_fix_command_names_the_mesh_when_two_stored_cells_share_the_name(run, tmp_path):
    """Review F4."""
    from tests.test_cli_mesh_registry import OTHER
    reg = run
    _store_cell()
    _store_cell(mesh=OTHER, iid="ins_" + "8" * 32, key="ge_read_" + "o" * 52, mesh_name="other-ring")
    _mint_route(reg, (201, _reply()))
    e = _launch(_cell_ns(tmp_path, reg, profile="high", mesh=MESH))
    assert f"`a4sx mesh cell profile reviewer high --mesh {MESH}`" in str(e)


# =====================================================================================================
# 2. The model from the route
# =====================================================================================================
def test_without_route_info_the_launch_is_exactly_as_before(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))                    # an older server: no `route`
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    argv = reg.seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-4-1" and "serves" not in out_of(capsys)


@pytest.mark.parametrize("route", [{"operator": "laptop", "model": None, "effort": "high"},
                                   {"operator": "laptop", "model": "bad model; rm", "effort": "high"},
                                   {"operator": "laptop", "model": "m", "effort": "ludicrous"}, "nope", None])
def test_a_route_without_a_usable_model_changes_nothing(run, tmp_path, capsys, route):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(route=route)))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    argv = reg.seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-4-1" and "serves" not in out_of(capsys)


def test_the_routes_model_replaces_a_profile_flag_model_too(run, tmp_path, capsys):
    reg = run
    _store_cell()
    prof = {**PROFILE, "model": None, "flags": ["--model", "claude-opus-4.8[1m]", "--verbose"]}
    _mint_route(reg, (201, _reply(prof, route={"operator": "laptop", "model": "claude-opus-5-5", "effort": None})))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    argv = reg.seen["argv"]
    assert argv.count("--model") == 1 and argv[argv.index("--model") + 1] == "claude-opus-5-5"
    assert "names the model claude-opus-4.8[1m], but its route «laptop» serves claude-opus-5-5" in out_of(capsys)


def test_an_explicit_model_wins_and_the_mismatch_is_said(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(route=ROUTE_HIGH)))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, model="claude-opus-4-8")) == 0
    argv = reg.seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-4-8"
    assert ("a4sx: --cell: the route «high-effort-main» serves claude-fable-5-2, but Claude Code starts with --model "
            "claude-opus-4-8 (from --model), so its context window and compaction may not match what is served.") \
        in out_of(capsys)


def test_a_profile_on_the_persons_own_key_ignores_the_route(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-own-provider-key-for-tests")
    own = {**PROFILE, "base_url": ROUTER, "upstream": "https://api.anthropic.com", "use_router": False}
    _mint_route(reg, (201, _reply(own, route=ROUTE_HIGH)))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    argv = reg.seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-4-1"


# =====================================================================================================
# 3. #1908: the reduced-isolation block's command keeps --profile and --explain
# =====================================================================================================
def test_the_block_command_keeps_profile_and_explain(run, tmp_path, monkeypatch):
    reg = run
    _mint_route(reg, (201, _reply()))
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False, profile="high-effort",
                               explain=True)))
    assert "\n  a4sx launch --cell - --profile high-effort --explain --mesh-reduced-isolation\n" in msg
    assert _mints(reg) == []


def test_kept_flags_quote_the_profile():
    a = types.SimpleNamespace(upstream=None, local_login=False, router_tenant=None, profile="my profile",
                              explain=False)
    assert amdx._cell_kept_flags(a) == " --profile 'my profile'"


# =====================================================================================================
# 4. --explain for a cell (nothing is minted)
# =====================================================================================================
def _g1(reg, **row):
    base = {"instance_id": IID, "name": "reviewer", "mesh_id": MESH, "status": "active",
            "launch_profile_id": "high",
            "launch_profile": {"id": "high", "name": "High effort", "default": False, "fallback": False},
            "profile_source": "assigned", "operator": "high-effort-main", "router": ROUTER, "route": ROUTE_HIGH}
    base.update(row)
    reg.on("GET", r"/me/mesh/cells", (200, {"machines": [], "cells": [base], "next_cursor": None}))


def test_explain_shows_the_profile_source_operator_router_and_route(run, tmp_path, capsys, monkeypatch):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    _g1(reg)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, explain=True, profile="work")) == 0
    out = out_of(capsys)
    assert (f"cell «reviewer» (its next start, from {reg.base}):\n"
            "  launch profile: «High effort» (set for this cell)\n"
            "  X-Fleet-Operator: high-effort-main\n"
            f"  router: {ROUTER}\n"
            "  route: serves claude-fable-5-2 at high effort\n"
            "  --profile work: not applied by --explain; `a4sx mesh cell profile reviewer work` sets it for every "
            "start") in out
    assert _mints(reg) == [] and _patches(reg) == []


@pytest.mark.parametrize("row,lines", [
    ({"profile_source": "default", "operator": None, "route": None},
     ["  launch profile: «High effort» (your default profile, which the cell follows)",
      "  X-Fleet-Operator: none (the router's default route)",
      "  route: unknown (your workspace's routing table doesn't say), so Claude Code starts with the profile's model"]),
    ({"profile_source": "fallback", "route": {"operator": "x", "model": None, "effort": None}},
     ["  launch profile: «High effort» (your default profile: the cell's own profile was deleted)",
      "  route: the route doesn't fix one model, so Claude Code starts with the profile's model"]),
    ({"router": None, "route": None}, ["  router: none (the profile runs on your own provider key)"]),
    ({"launch_profile": None, "route": {"operator": None, "model": "m-1", "effort": None}},
     ["  launch profile: none, so the cell starts with the defaults", "  route: serves m-1 (the route sets no effort)"]),
])
def test_explain_lines(run, tmp_path, capsys, monkeypatch, row, lines):
    reg = run
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    _g1(reg, **row)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, explain=True)) == 0
    out = out_of(capsys).splitlines()
    assert all(line in out for line in lines), out


def test_explain_without_a_sign_in_says_where_to_look(run, tmp_path, capsys, monkeypatch):
    reg = run
    _store_cell()
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, explain=True)) == 0
    assert ("cell «reviewer»: its launch profile and route are read with your a4sx sign-in, which isn't saved on this "
            "host. `a4sx mesh cells --json` on a host where you are signed in shows them.") in out_of(capsys)
    assert _mints(reg) == []


# =====================================================================================================
# 5. a4sx mesh cell profile <cell> <profile> | --clear
# =====================================================================================================
def _ns(**kw):
    base = dict(name="reviewer", profile=None, clear=False, mesh=None, config=None)
    base.update(kw)
    return types.SimpleNamespace(**base)


def _patch_ok(reg, row):
    seen: list = []

    def fn(req):
        seen.append(req.body)
        return 200, {"instance_id": IID, "launch_profile_id": req.body["launch_profile_id"], "launch_profile": row}
    reg.on("PATCH", PATCH, fn)
    reg.on("GET", "/library/profiles", PROFILES)
    return seen


def test_cell_profile_sets_it_by_name_with_the_sign_in(reg, capsys):
    _store_cell()
    seen = _patch_ok(reg, {"id": "high", "name": "High effort", "default": False, "fallback": False})
    assert amdx.cmd_mesh_cell_profile(_ns(profile="High effort")) == 0
    assert seen == [{"launch_profile_id": "high"}]
    assert _patches(reg)[0].auth == f"Bearer {SESSION}"
    assert out_of(capsys) == "The cell «reviewer» starts with the launch profile «High effort» from its next start.\n"


def test_cell_profile_clear_follows_the_default(reg, capsys):
    _store_cell()
    seen = _patch_ok(reg, {"id": "work", "name": "Work", "default": True, "fallback": False})
    assert amdx.cmd_mesh_cell_profile(_ns(clear=True)) == 0
    assert seen == [{"launch_profile_id": None}]
    assert out_of(capsys) == "The cell «reviewer» follows your default launch profile from its next start (now «Work»).\n"
    _patch_ok(reg, None)
    assert amdx.cmd_mesh_cell_profile(_ns(clear=True)) == 0
    assert out_of(capsys) == ("The cell «reviewer» follows your default launch profile from its next start. You have "
                              "none now, so it starts with the defaults.\n")


def test_cell_profile_finds_a_cell_not_stored_here_on_the_server(reg, capsys):
    reg.on("GET", r"/me/mesh/cells", (200, {"machines": [], "cells": [
        {"instance_id": IID, "name": "elsewhere", "mesh_id": MESH, "status": "active"}]}))
    seen = _patch_ok(reg, {"id": "high", "name": "High effort", "default": False, "fallback": False})
    assert amdx.cmd_mesh_cell_profile(_ns(name="elsewhere", profile="high")) == 0
    assert seen == [{"launch_profile_id": "high"}]
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(name="nowhere", profile="high"))
    assert str(e.value) == ("a4sx: there is no cell named «nowhere» in your account, so nothing was changed. `a4sx mesh "
                            "cells` lists the cells stored here; the mesh console (Cells) lists all of them.")


@pytest.mark.parametrize("answer,text", [
    ((400, {"error": {"code": "launch_profile_not_found", "message": "x"}}),
     "a4sx: there is no launch profile named «high» in your account, so nothing was changed. `a4sx profiles` lists "
     "yours."),
    ((429, {"error": {"code": "rate_limited", "message": "x"}}),
     "a4sx: too many changes in the last minute, so nothing was changed. Wait a minute and run the command again."),
    ((403, {"error": {"code": "scope_denied", "message": "x"}}),
     "a4sx: the server refused the change (scope_denied), so nothing was changed. Run the command again; if it keeps "
     "failing, set the profile in the mesh console (Cells)."),
])
def test_cell_profile_refusals_say_what_why_and_the_fix(reg, answer, text):
    _store_cell()
    reg.on("GET", "/library/profiles", PROFILES)
    reg.on("PATCH", PATCH, answer)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(profile="high"))
    assert str(e.value) == text and "HTTP" not in str(e.value)


def test_cell_profile_on_a_server_without_it(reg, monkeypatch):
    _store_cell()
    reg.on("GET", "/library/profiles", PROFILES)
    monkeypatch.setattr(amdx, "_mesh_signin_ended", lambda base, session: False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(profile="high"))                    # the PATCH: the unknown-route 404
    assert str(e.value) == (f"a4sx: {reg.base} doesn't offer launch profiles for cells yet, so nothing was "
                            "changed. Until it does, cells start with your default launch profile.")


def test_cell_profile_bad_name_and_an_unreadable_list_say_nothing_was_changed(reg):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(name="Bad Name", profile="high"))
    assert str(e.value) == ("a4sx: «Bad Name» is not a cell name, so nothing was changed. `a4sx mesh cells` lists "
                            "this host's cells.")
    reg.on("GET", r"/me/mesh/cells", (500, {"error": {"code": "internal_error", "message": "x"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(name="elsewhere", profile="high"))
    assert str(e.value) == ("a4sx: couldn't read your cells from the server (internal_error), so nothing was changed. "
                            "Run the command again, or set the profile in the mesh console (Cells).")
    assert "refused the change" not in str(e.value) and _patches(reg) == []


def test_cell_profile_an_ended_sign_in_is_said_without_an_http_code(reg, monkeypatch):
    _store_cell()
    reg.on("GET", "/library/profiles", PROFILES)
    monkeypatch.setattr(amdx, "_mesh_signin_ended", lambda base, session: True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_profile(_ns(profile="high"))
    assert str(e.value) == (f"a4sx: your a4sx sign-in at {reg.base} has expired or was revoked, so the server didn't "
                            "take the change and nothing was changed. Sign in again with `a4sx login` (or set a fresh "
                            "A4SX_SESSION), then run the command again.")
    assert "HTTP" not in str(e.value)


def test_cell_profile_needs_a_profile_or_clear_not_both(reg):
    for kw in ({}, {"profile": "high", "clear": True}):
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_cell_profile(_ns(**kw))
        assert str(e.value) == ("a4sx: give a launch profile or --clear, not both: `a4sx mesh cell profile <cell> "
                                "<profile>` or `a4sx mesh cell profile <cell> --clear`. Nothing was changed.")
    assert reg.calls == []


def test_the_parser_has_the_command(monkeypatch):
    got: list = []
    monkeypatch.setattr(amdx, "cmd_mesh_cell_profile", lambda a: got.append(a) or 0)
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "mesh", "cell", "profile", "reviewer", "high", "--mesh", MESH])
    try:
        amdx.main()
    except SystemExit as e:
        assert e.code in (0, None)
    (a,) = got
    assert (a.name, a.profile, a.clear, a.mesh) == ("reviewer", "high", False, MESH)


# =====================================================================================================
# 6. mesh cells --json
# =====================================================================================================
def test_cells_json_carries_the_profile_name_source_operator_router_and_route(reg, capsys):
    _store_cell()
    _g1(reg)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring", "traffic_policy": "own"}))
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=True, refresh=False, config=None)) == 0
    (c,) = json.loads(capsys.readouterr().out)["cells"]
    assert {k: c[k] for k in ("profile", "launch_profile", "profile_source", "operator", "router", "route_model",
                              "route_effort")} == {
        "profile": "high", "launch_profile": "High effort", "profile_source": "assigned",
        "operator": "high-effort-main", "router": ROUTER, "route_model": "claude-fable-5-2", "route_effort": "high"}
