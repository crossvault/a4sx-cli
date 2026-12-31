"""A refusal about a missing yes (reduced isolation) names the whole command of THIS start: `--harness` (OpenCode, Grok,
Codex, agy, a browser cell), `--mesh` when another mesh has a cell of the same name, `--upstream` when this start had it.

Before: every such text said `a4sx launch --cell oc`. That starts Claude Code, asks Claude Code's question, and its yes
replaces the OpenCode yes (one yes per cell), so the next OpenCode start without a terminal is refused again."""
from __future__ import annotations

import json
import os
import re
import shlex
import sys

import pytest

from tests.test_cli_isolation_consent_2118 import _no_tty, _not_under_a_harness, _tty, cell  # noqa: F401
from tests.test_cli_mesh_cell_first import IID as FIRST
from tests.test_cli_mesh_cell_first import _store_cell
from tests.test_cli_mesh_registry import MESH, OTHER, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_cell_launch_profile import run  # noqa: F401

UP = "https://llm.example"
#: harness -> the first words of its own question
ASKS = {None: "MESH_TEXT_CELL_CONSENT_ASK", "opencode": "MESH_TEXT_CELL_CONSENT_ASK_OPENCODE",
        "grok": "MESH_TEXT_CELL_CONSENT_ASK_GROK", "codex": "MESH_TEXT_CELL_CONSENT_ASK_CODEX",
        "agy": "MESH_TEXT_CELL_CONSENT_ASK_AGY"}


@pytest.fixture
def starts(cell, monkeypatch):
    """Whole command lines through main(), up to the ipc-proxy preflight, which records the program and stops. The
    programs themselves aren't needed: their own checks are answered here."""
    seen: list = []

    def stop(a, cfg, rp, cp, flags=None, harness="claude-code"):
        seen.append(harness)
        raise SystemExit("stop-at-ipc-preflight")
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)
    monkeypatch.setattr(amdx, "_opencode_platform_ok", lambda: True)
    for f in ("_opencode_preflight", "_codex_preflight", "_agy_preflight", "_agy_flag_refusals", "_grok_flag_refusals",
              "_codex_flag_refusals"):
        monkeypatch.setattr(amdx, f, lambda *a, **k: None)
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "grok,codex,agy")
    monkeypatch.setenv("A4SX_OPENCODE_KEY_REF", "env:MY_KEY")
    monkeypatch.setattr(amdx, "_START_KEPT", [""], raising=False)
    for flag in ("_GROK_LAUNCH", "_CODEX_CELL", "_AGY_CELL", "_OPENCODE_CELL", "_BROWSER_LAUNCH"):
        monkeypatch.setattr(amdx, flag, [False])
    monkeypatch.setattr(amdx, "_OPENCODE_UPSTREAM_REF", [None])
    monkeypatch.setattr(amdx, "_AGY_OWN", [None])

    def go(*argv):
        monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
        with pytest.raises(SystemExit) as e:
            amdx.main()
        return str(e.value)
    return go, seen


def _printed(text: str) -> list[str]:
    """The arguments of the one start command in `text`, as a shell splits them."""
    cmds = re.findall(r"Run `a4sx (launch [^`]*)` once in a terminal", text)
    assert len(cmds) == 1, text
    return shlex.split(cmds[0])


@pytest.mark.parametrize("harness", [None, "opencode", "grok", "codex", "agy"])
def test_the_printed_command_starts_that_program_and_asks_its_question(starts, monkeypatch, capsys, harness):
    go, seen = starts
    argv = ["launch", *(["--harness", harness] if harness else []), "--cell", "reviewer"]
    _no_tty(monkeypatch)
    cmd = _printed(go(*argv))
    assert seen == []                                                     # refused: nothing started
    asked = _tty(monkeypatch, ["y"])
    capsys.readouterr()
    assert go(*cmd) == "stop-at-ipc-preflight"                            # run again exactly as printed
    assert seen == [harness or "claude-code"] and len(asked) == 1
    want = getattr(amdx, ASKS[harness]).split("{cell}")[1].split("{")[0]
    assert want.strip() and want in out_of(capsys)
    _no_tty(monkeypatch)                                                  # the loop: the yes counts for this program
    assert go(*argv) == "stop-at-ipc-preflight" and seen == [harness or "claude-code"] * 2


def test_another_program_of_the_cell_never_gets_the_printed_command_wrong(starts, monkeypatch):
    """The report: an OpenCode yes, then a Claude Code start's yes over it, then OpenCode without a terminal."""
    go, seen = starts
    oc = ["launch", "--harness", "opencode", "--cell", "reviewer"]
    _tty(monkeypatch, ["y", "y"])
    go(*oc)
    go("launch", "--cell", "reviewer")
    _no_tty(monkeypatch)
    text = go(*oc)
    assert amdx.MESH_TEXT_CELL_CONSENT_STALE_TEXT in text
    assert _printed(text) == ["launch", "--cell", "reviewer", "--harness", "opencode"]


@pytest.mark.parametrize("harness", [None, "opencode"])
def test_two_cells_of_one_name_the_mesh_is_named(starts, monkeypatch, harness):
    go, seen = starts
    _store_cell(mesh=OTHER, iid="ins_" + "8" * 32)
    argv = ["launch", *(["--harness", harness] if harness else []), "--cell", "reviewer", "--mesh", MESH]
    _no_tty(monkeypatch)
    cmd = _printed(go(*argv))
    assert cmd[:5] == ["launch", "--cell", "reviewer", "--mesh", MESH]
    _tty(monkeypatch, ["y"])
    assert go(*cmd) == "stop-at-ipc-preflight" and seen == [harness or "claude-code"]


def test_a_cell_whose_mesh_cant_be_told_names_none(host):
    """A sidecar that can't be read: never `--mesh standalone` for a mesh's cell."""
    _store_cell()
    cell = {"name": "reviewer", "mesh_id": None}
    assert amdx._start_hint("`a4sx launch --cell reviewer`", cell) == "`a4sx launch --cell reviewer`"
    p = amdx._mesh_standalone_key_path("reviewer")
    amdx._mesh_store_key(str(p), "ge_read_" + "e" * 52, {"v": 1, "name": "reviewer"}, amdx._state_home())
    assert amdx._start_hint("`a4sx launch --cell reviewer`", cell) == "`a4sx launch --cell reviewer --mesh standalone`"


def test_the_endpoint_and_the_model_of_this_start_are_kept(starts, monkeypatch):
    """With --upstream OpenCode's question names the endpoint's key: a yes given without it wouldn't count."""
    go, seen = starts
    argv = ["launch", "--harness", "opencode", "--cell", "reviewer", "--upstream", UP, "--model", "claude-x"]
    _no_tty(monkeypatch)
    cmd = _printed(go(*argv))
    assert cmd == ["launch", "--cell", "reviewer", "--harness", "opencode", "--model", "claude-x", "--upstream", UP]
    _tty(monkeypatch, ["y"])
    go(*cmd)
    _no_tty(monkeypatch)
    assert go(*argv) == "stop-at-ipc-preflight" and seen == ["opencode"] * 2


@pytest.mark.parametrize("url", ["https://me:pw-123@llm.example", "https://llm.example/t/pw-123", "https://llm.example/?key=pw-123",
                                 "https://llm.example/#pw-123"])
def test_an_address_that_may_hold_a_secret_is_never_repeated(starts, monkeypatch, url):
    go, seen = starts
    _no_tty(monkeypatch)
    text = go("launch", "--harness", "opencode", "--cell", "reviewer", "--upstream", url, "--model", "claude-x")
    assert "pw-123" not in text and "me:" not in text
    assert f"--upstream {amdx.UPSTREAM_CMD_PLACEHOLDER}`" in text


@pytest.mark.parametrize("win,shown", [(True, "'D:\\my agy\\it''s'"), (False, "'D:\\my agy\\it'\"'\"'s'")])
def test_agys_own_sign_in_folder_is_kept_and_quoted_for_the_persons_shell(monkeypatch, win, shown):
    monkeypatch.setattr(amdx, "pf_win", lambda: win)
    a = type("A", (), {"harness": "agy", "agy_auth": amdx.AGY_OWN_AUTH, "agy_signin_home": "D:\\my agy\\it's"})
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    assert amdx._start_kept_flags(a) == f" --agy-auth own-signin --agy-signin-home {shown}"


def test_a_value_that_would_break_the_hint_is_never_repeated(monkeypatch):
    monkeypatch.setattr(amdx, "_AGY_CELL", [False])
    for up in ("https://a`b.example", "https://a\x1b[31m.example"):
        a = type("A", (), {"upstream": up})
        assert amdx._start_kept_flags(a) == f" --upstream {amdx.UPSTREAM_CMD_PLACEHOLDER}"


def test_a_new_cells_block_names_the_program_too(starts, monkeypatch):
    """No cell stored, no terminal: the block with the one command (--mesh-reduced-isolation)."""
    go, seen = starts
    _no_tty(monkeypatch)
    text = go("launch", "--harness", "opencode", "--cell", "-", "--upstream", UP, "--model", "claude-x")
    assert f"  a4sx launch --cell - --harness opencode --model claude-x --upstream {UP} --mesh-reduced-isolation\n" in text


def test_the_next_start_without_these_flags_forgets_them(starts, monkeypatch):
    go, seen = starts
    _no_tty(monkeypatch)
    go("launch", "--harness", "opencode", "--cell", "reviewer", "--upstream", UP, "--model", "claude-x")
    assert _printed(go("launch", "--cell", "reviewer")) == ["launch", "--cell", "reviewer"]


def test_the_restart_list_names_every_program_and_the_mesh(host, monkeypatch):
    _store_cell("oc")
    _store_cell("oc", mesh=OTHER, iid="ins_" + "8" * 32)
    _store_cell("ag", iid="ins_" + "9" * 32)
    kinds = {1: "opencode", 2: "agy", 3: None}
    monkeypatch.setattr(amdx, "_CELLS_STOP_HARNESS", {})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: [
        {"name": "oc", "proxy_pid": 1, "why": None, "instance_id": "ins_" + "8" * 32},
        {"name": "ag", "proxy_pid": 2, "launcher_pid": 2, "why": None, "instance_id": "ins_" + "9" * 32},
        {"name": "oc", "proxy_pid": 3, "why": None, "instance_id": FIRST}])
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": ["ipc_proxy", "--mesh-tier", "reduced",
                                                                   *(["--harness-kind", kinds[pid]] if kinds[pid] else [])]})
    monkeypatch.setattr(amdx, "_login_cell_off_mesh", lambda r: False)
    names = amdx._login_cells_that_stop()
    assert amdx._cells_restart_cmds(names) == (f"`a4sx launch --cell oc --mesh {OTHER} --harness opencode`, "
                                               "`a4sx launch --cell ag --harness agy`, "
                                               f"`a4sx launch --cell oc --mesh {MESH}`")


@pytest.mark.parametrize("own, home, more", [
    (True, "/home/me/my agy", " --agy-auth own-signin --agy-signin-home '/home/me/my agy'"), (True, None, " --agy-auth own-signin --agy-signin-home <folder>"),
    (False, "/home/me/agy", ""),                                         # on the router now: an earlier start's folder doesn't count
])
def test_the_restart_of_an_antigravity_cell_keeps_the_persons_own_sign_in(host, monkeypatch, own, home, more):
    """Without it the same cell starts on the a4sx router, which is billed. Its runner says how it runs."""
    iid = "ins_" + "9" * 32
    _store_cell("ag", iid=iid)
    monkeypatch.setattr(amdx, "_CELLS_STOP_HARNESS", {})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: [{"name": "ag", "proxy_pid": 2, "harness_pid": 3, "launcher_pid": 4, "why": None, "instance_id": iid}])
    argv = {4: ["a4sx", "launch", "--cell", "ag"], 2: ["ipc_proxy", "--mesh-tier", "reduced", "--harness-kind", "agy"], 3: ["a4sx", amdx.AGY_CELL_RUN_CMD, *(["--own-signin"] if own else [])]}
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv[pid]})
    monkeypatch.setattr(amdx, "_login_cell_off_mesh", lambda r: False)
    if home:
        d = os.path.join(amdx._state_home(), "a4sx", "agy", f"own-{iid}")
        os.makedirs(d, mode=0o700)
        amdx._ipc_write_private(os.path.join(d, "signin-home.json"), json.dumps({"home": home}))
    assert amdx._cells_restart_cmds(amdx._login_cells_that_stop()) == f"`a4sx launch --cell ag --harness agy{more}`"


@pytest.mark.parametrize("kind, runner, typed, want", [
    ("agy", [], ["--upstream", "https://gemini.example", "--model=gemini-x", "--agy-env", "A B"], " --harness agy --upstream https://gemini.example --model gemini-x --agy-env 'A B'"),
    ("agy", [], ["--upstream", "https://gemini.example/v1?key=SECRET", "--model", "m"], " --harness agy --upstream <your upstream URL> --model m"),
    ("agy", ["--own-signin"], ["--agy-auth", "own-signin", "--agy-signin-home", "agy", "--agy-approve", "workdir", "--agy-workdir", "/p"],
     " --harness agy --agy-auth own-signin --agy-signin-home <folder> --agy-approve workdir --agy-workdir /p"),
    ("agy", [], [], " --harness agy"),                                   # really on the router
    ("agy", [], ["--base-url", "https://gemini.example"], " --harness agy --upstream https://gemini.example"),       # its other name, and short forms
    ("agy", [], ["--upst=https://gemini.example", "--mesh", "m", "--agy-t", "9"], " --harness agy --upstream https://gemini.example --agy-turn-timeout 9"),
    ("agy", [], None, " --harness agy --upstream <your upstream URL>"),  # its start can't be read: never silently the billed one
    ("agy", [], ["--model", "--agy-env", "FOO"], " --harness agy --agy-env FOO"),                                    # --model ""
    ("grok-worker", [], ["--grok-worker", "--grok-always"], " --harness grok --grok-worker --grok-always-approve"),
    ("grok-worker", [], ["--grok-worker", "--grok-always-approve", "--worker-tasks-from", "lead", "--mesh-reduced-isolation", "--grok-worker-as-allowed"],
     " --harness grok --grok-worker --grok-always-approve --worker-tasks-from lead --mesh-reduced-isolation"),
    ("grok-worker", [], ["--grok-worker", "--", "--grok-always-approve"], " --harness grok --grok-worker"),
])
def test_the_restart_repeats_what_the_running_cells_own_start_was_given(host, monkeypatch, kind, runner, typed, want):
    """Without --upstream an Antigravity cell on the person's own endpoint starts on the a4sx router, which is billed. A Grok
    worker without its flags isn't the same program, and one with other rights than before is refused."""
    iid = "ins_" + "9" * 32
    _store_cell("ag", iid=iid)
    monkeypatch.setattr(amdx, "_CELLS_STOP_HARNESS", {})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: [{"name": "ag", "proxy_pid": 2, "harness_pid": 3, "launcher_pid": 4, "why": None, "instance_id": iid}])
    argv = {2: ["ipc_proxy", "--mesh-tier", "reduced", "--harness-kind", kind], 3: ["a4sx", "run", *runner], 4: ["a4sx", "launch", "--cell", "ag", *(typed or ())] if typed is not None else []}
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv[pid]})
    monkeypatch.setattr(amdx, "_login_cell_off_mesh", lambda r: False)
    got = amdx._cells_restart_cmds(amdx._login_cells_that_stop())
    assert got == f"`a4sx launch --cell ag{want}`" and "SECRET" not in got
