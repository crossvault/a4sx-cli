"""CLI 0.59.101: a launch looks for Claude Code only for a harness a4sx starts as Claude Code.

The owner's Grok Bot cell could not start on a computer with no Claude Code installed (a4sx 0.59.96, Grok Build
1.0.92): `_cell_launch_prechecks` resolved the claude program and version-gated it with no harness condition, while
the ipc-proxy preflight had one — the same condition spelled out in two places, and one of them drifted. The
prechecks are reached from every path that starts a cell, so claiming the cell first did not get past it either.

One predicate now, `_harness_needs_claude` over the HARNESS_PROGRAM table, read by every Claude-Code lookup on a
launch path. These tests pin:

- the predicate and the table (a harness missing from it brings its own program: the safe default);
- the drift guard: every `_claude_resolve` / `_claude_cmd` / `_claude_version` / `_ipc_version_check` call on a launch
  path sits under that predicate, and the set of functions in the CLI that look Claude Code up at all is the known
  one (a new check somewhere else fails here);
- a grok, codex and browser cell start getting past the prechecks with nothing claude-shaped resolvable at all, on
  each of the four paths that reach them (a claim, a pasted code, a stored cell, a cell that starts here);
- the control: a claude-code cell is still refused, with Claude Code's install message, on each of those paths.
"""
from __future__ import annotations

import ast
import pathlib
import re

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (CARD, _launch, _launch_ns, _no_argv_codes, _store_cell,  # noqa: F401
                                            _empty_xdg, launcher)
from tests.test_cli_mesh_cell_claim import _approved, _claim_server, _host_name, _nothing_stored  # noqa: F401
from tests.test_cli_0211_claude_path_precheck import REAL_PRECHECKS, clean_claude_env, pre  # noqa: F401

LOCATE = "/meshes/cells/locate"
IID = "ins_" + "5" * 32
KID = "mky_" + "a" * 32
HERE = f"/meshes/{MESH}/cells/{IID}/start-here"
MISSING = "Claude Code isn't installed here, or a4sx can't find it"
PAST = "past-the-prechecks"


# ---- 1. the predicate and its table --------------------------------------------------------------------------------
@pytest.mark.parametrize("harness,needs", [
    ("claude-code", True), (None, True),            # the default harness is Claude Code
    ("grok", False), ("codex", False), (amdx.BROWSER_HARNESS, False), (amdx.AGY_HARNESS, False),
    ("aider", False), ("", True)])                  # unknown: its own program (refused earlier anyway); "": the default
def test_the_predicate(harness, needs):
    assert amdx._harness_needs_claude(harness) is needs


def test_the_table_holds_every_harness_a_launch_knows():
    """The table is the one place harnesses are listed for this question: a harness a4sx can start (it has env rules,
    a person-hold row or a launch refusal of its own) has a row here, so adding one cannot miss this check silently."""
    assert set(amdx.HARNESS_PROGRAM) == {"claude-code", "grok", "codex", amdx.BROWSER_HARNESS, amdx.AGY_HARNESS,
                                         amdx.OPENCODE_HARNESS}
    for known in set(amdx.HARNESS_ENV_ALLOW) | set(amdx.PERSON_HOLD_HARNESSES) | set(amdx.HARNESS_ENV_DEFAULTS):
        assert known in amdx.HARNESS_PROGRAM, known
    assert [h for h, p in amdx.HARNESS_PROGRAM.items() if p == "claude"] == ["claude-code"]


# ---- 2. the drift guard: one predicate, and no other Claude-Code lookup on a launch path ---------------------------
LOOKUPS = {"_claude_resolve", "_claude_cmd", "_claude_version", "_ipc_version_check"}
GUARD = "_harness_needs_claude"
#: every function in the CLI that looks Claude Code up, and why it may. A new one fails this test on purpose: if it is
#: on a launch path it belongs under the predicate (the defect this file is about), and if it isn't, say so here.
KNOWN_LOOKUPS = {
    # the lookup itself, and the helpers that are the lookup
    "_claude_cmd": {"_claude_resolve"},
    "_claude_version": {"_claude_resolve"},
    "_claude_host_version": {"_claude_version"},        # `claude --version` of a path already resolved, for status
    # launch paths: each call under _harness_needs_claude
    "_cell_launch_prechecks": {"_claude_resolve", "_claude_version", "_ipc_version_check"},
    "_ipc_preflight": {"_claude_resolve", "_claude_version", "_ipc_version_check"},
    "_cmd_launch": {"_claude_cmd"},   # #2833: the launch's body (cmd_launch is its wrapper and looks nothing up)
    # a claude-code-only path (it exits for any other harness before this line)
    "_launch_local_login": {"_claude_cmd"},
    "_local_login_overlay_check": {"_claude_version"},  # the version of the resolved program, for its own refusal
    # host-wide conveniences, no cell launch: `agent-host status`'s claude_seen, `a4sx doctor`-style reports
    "claude_seen": {"_claude_resolve"},
    # `cell deploy` (#2871): `--version` of deploy's own staged copy, by its full path (signer- and hash-checked
    # before it is run), never a PATH lookup
    "_deploy_claude_version": {"_claude_version"},
    # `plugin install claude-code` (§41.I, CLI 0.59.185): registers the plugin with the claude it finds, no launch
    "_cc_plugin_register": {"_claude_resolve"},
    # `A4SX_EXPERIMENTAL=personprompts`: called only from `_ipc_person_prompts` after excluding non-claude-code
    "_ipc_prompts_version": {"_claude_version"},
}
GUARDED = ("_cell_launch_prechecks", "_ipc_preflight", "_cmd_launch")


def _tree():
    return ast.parse(pathlib.Path(amdx.__file__).read_text())


def _lookup_calls(node, guard: str = GUARD) -> list[tuple[str, bool]]:
    """(callee, guarded) for every Claude-Code lookup inside `node`; guarded: lexically inside an `if` or a
    conditional expression whose test calls `guard` (either branch: the test is what must go through it)."""
    found: list[tuple[str, bool]] = []

    def visit(n, guarded: bool) -> None:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in LOOKUPS:
            found.append((n.func.id, guarded))
        if isinstance(n, (ast.If, ast.IfExp)):
            inner = guarded or guard in {x.id for x in ast.walk(n.test) if isinstance(x, ast.Name)}
            visit(n.test, guarded)
            body = n.body if isinstance(n.body, list) else [n.body]
            orelse = n.orelse if isinstance(n.orelse, list) else [n.orelse]
            for child in body + orelse:
                visit(child, inner)
            return
        for child in ast.iter_child_nodes(n):
            visit(child, guarded)

    visit(node, False)
    return found


def _functions() -> dict:
    out = {}
    for n in ast.walk(_tree()):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls = _lookup_calls(n)
            if calls:
                out.setdefault(n.name, []).extend(calls)
    return out


def test_every_claude_code_lookup_in_the_cli_is_a_known_one():
    """The defect class: a new launch-path check that resolves Claude Code without the predicate. Any function that
    looks it up and isn't listed above (with a reason) fails here."""
    got = {name: {c for c, _g in calls} for name, calls in _functions().items()}
    assert got == KNOWN_LOOKUPS, sorted(set(got) ^ set(KNOWN_LOOKUPS))


@pytest.mark.parametrize("fn", GUARDED)
def test_a_launch_path_looks_claude_code_up_only_under_the_predicate(fn):
    calls = _functions()[fn]
    assert calls, fn
    assert [c for c, g in calls if not g] == [], f"{fn}: not under {GUARD}(): {[c for c, g in calls if not g]}"


def test_the_harness_condition_is_not_spelled_out_anywhere_else():
    """The root cause: `harness in ("grok", "codex", BROWSER_HARNESS)` in two places, one of them drifted. The tuple
    lives in no check any more — only HARNESS_PROGRAM names harnesses for this question.

    0.59.104: the literal match below is blind to a *longer* tuple — the agy cells added a fourth
    spelling, `harness in ("grok", "codex", BROWSER_HARNESS, AGY_HARNESS)`, and this assert passed with two of them in
    the tree (only the AST guard above caught them, and only inside the three GUARDED functions). So match the shape
    instead: any membership test (`in` or `not in`) on a harness variable whose tuple, list or set names a harness,
    however long or reordered."""
    src = pathlib.Path(amdx.__file__).read_text()
    assert 'in ("grok", "codex", BROWSER_HARNESS)' not in src
    spelled = re.findall(r'harness\w* (?:not )?in [(\[{][^)\]}]*(?:"grok"|"codex"|BROWSER_HARNESS|AGY_HARNESS)', src)
    assert spelled == [], spelled
    assert src.count("def _harness_needs_claude") == 1


# ---- 3. a cell that brings its own program starts with no Claude Code at all ---------------------------------------
@pytest.fixture(autouse=True)
def _no_launch_flags_left():
    """The module's per-launch harness flags are a launch's own: never left for the next test."""
    for flag in (amdx._GROK_LAUNCH, amdx._BROWSER_LAUNCH, amdx._CODEX_CELL, amdx._AGY_CELL):
        flag[0] = False
    yield
    for flag in (amdx._GROK_LAUNCH, amdx._BROWSER_LAUNCH, amdx._CODEX_CELL, amdx._AGY_CELL):
        flag[0] = False


@pytest.fixture
def nothing_claude(pre, monkeypatch):
    """`pre` (the real prechecks, a proxy with every capability), but with no Claude Code resolvable at all: no
    A4SX_CLAUDE, an empty PATH and a home with nothing installed (`clean_claude_env`), and the resolver itself
    answering "not found" and recording every call. The launch stops right after the prechecks."""
    reg = pre
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    asked: list = []

    def resolve(cfg):
        asked.append(cfg)
        return None, amdx._harness_missing_text("claude-code")
    monkeypatch.setattr(amdx, "_claude_resolve", resolve)
    monkeypatch.setattr(amdx, "_claude_known_paths", lambda: [])
    monkeypatch.setattr(amdx, "_codex_preflight", lambda: "/nonexistent/codex")   # its own program, its own preflight

    def stop_after(a, cfg, again, stored=None, key=None):
        REAL_PRECHECKS(a, cfg, again, stored=stored, key=key)
        raise SystemExit(PAST)
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", stop_after)
    reg.asked_for_claude = asked
    return reg


def _site(reg, site: str, tmp_path, monkeypatch) -> dict:
    """One of the four paths that reach the prechecks, as launch kwargs."""
    if site == "claim":
        _claim_server(reg, (200, _approved()))
        return {"cell": None, "new_cell": True, "yes": True}
    if site == "code":
        return {"cell": "-"}
    if site == "stored":
        _store_cell()
        return {"cell": "reviewer"}
    assert site == "here"           # not stored here, signed in: the server is asked where it runs, then re-keys it
    reg.on("POST", LOCATE, (200, {"mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID, "name": "reviewer",
                                  "status": "active", "running": False, "os": "linux", "client_version": "0.47.3",
                                  "last_seen_at": "2026-11-20T10:00:00Z", "last_seen_age_s": 4000, "key_id": KID}))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    reg.on("POST", HERE, (200, {"status": "ok", "token": "ge_read_" + "n" * 52, "token_type": "library",
                                "token_id": "rtk_new", "scopes": ["mesh:join"], "meshes": [MESH], "cells": [IID],
                                "mesh_id": MESH, "instance_id": IID, "name": "reviewer",
                                "expires_at": "2027-02-01T00:00:00Z", "pending": False}))
    return {"cell": "reviewer"}


SITES = ["claim", "code", "stored", "here"]
HARNESSES = [("grok", "grok"), ("codex", "codex"), (amdx.BROWSER_HARNESS, "browser")]


@pytest.mark.parametrize("site", SITES)
@pytest.mark.parametrize("harness,flag", HARNESSES, ids=[h for h, _f in HARNESSES])
def test_its_own_program_gets_past_the_prechecks_with_no_claude_code_anywhere(
        nothing_claude, tmp_path, monkeypatch, site, harness, flag):
    """The a user's run: `A4SX_EXPERIMENTAL=grok a4sx launch --harness grok --new-cell …` on a computer with no Claude
    Code. The prechecks must not look for it, on any of the four paths."""
    reg = nothing_claude
    monkeypatch.setenv("A4SX_EXPERIMENTAL", flag)
    kw = _site(reg, site, tmp_path, monkeypatch)
    e = _launch(_launch_ns(tmp_path, harness=harness, **kw))
    if harness == amdx.BROWSER_HARNESS and site == "claim":
        # a browser cell takes no --new-cell (a claimed cell is an agent cell): refused for its own reason, and still
        # never for a missing Claude Code
        assert MISSING not in str(e) and "takes no --new-cell" in str(e)
    else:
        assert str(e) == PAST, str(e)
    assert reg.asked_for_claude == []           # nothing even asked where Claude Code is


@pytest.mark.parametrize("site", SITES)
def test_a_claude_code_cell_is_still_refused_with_the_install_message(nothing_claude, tmp_path, monkeypatch, site):
    """The control, on the same four paths: for the harness a4sx does start as Claude Code, a missing Claude Code is
    still what stops the launch — before a claim, before a code is read, before a stored cell's key is used."""
    reg = nothing_claude
    kw = _site(reg, site, tmp_path, monkeypatch)
    e = _launch(_launch_ns(tmp_path, harness=None, **kw))
    assert MISSING in str(e) and str(e) != PAST
    assert reg.asked_for_claude != []
