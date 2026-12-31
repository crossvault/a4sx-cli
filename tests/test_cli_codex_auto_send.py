"""Codex cells: mesh sends without a per-message yes (12-03, Grok's flow of 12-01 for Codex). Codex asks the person
before every a4sx_mesh send ("Allow the a4sx_mesh MCP server to run tool send_message?"); a person may allow that one
tool for one cell, once (off by default), in their own terminal, and take it back with --codex-ask-before-send. The
key (Codex's own per-tool `approval_mode = "approve"`) goes only into the cell's own CODEX_HOME config.toml."""
from __future__ import annotations

import os
import pathlib
import stat
import sys
import tomllib
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

CELL = {"name": "cx-one", "mesh_id": "msh_" + "a" * 32, "instance_id": "ins_" + "a" * 32,
        "base": "https://a4sx.example"}
MCP = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r/run", "name": "cx-one",
       "notices": "/s/state/sender-notices"}


@pytest.fixture
def outside(monkeypatch):
    for k in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)


@pytest.fixture
def stored(monkeypatch):
    """This computer's cell list holds CELL."""
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(CELL)]})


def _args(**kw):
    return types.SimpleNamespace(**dict({"yes": False, "codex_ask_before_send": False}, **kw))


def _answer(monkeypatch, text):
    asked = []

    def inp(prompt=""):
        asked.append(prompt)
        if text is None:
            raise EOFError
        return text
    monkeypatch.setattr("builtins.input", inp)
    return asked


def _tools(t):
    return t["mcp_servers"][amdx.GROK_MESH_MCP_NAME].get("tools")


# ---- the cell's config.toml --------------------------------------------------------------------------------------
def test_off_by_default_no_approval_key():
    t = tomllib.loads(amdx._codex_cell_config_toml(4242, None, MCP))
    assert _tools(t) is None
    assert "approval_mode" not in amdx._codex_cell_config_toml(4242, None, MCP)


def test_the_yes_approves_exactly_the_send_tool():
    text = amdx._codex_cell_config_toml(4242, "gpt-5-codex", MCP, auto_send=True)
    assert text.endswith('\n[mcp_servers.a4sx_mesh.tools.send_message]\napproval_mode = "approve"\n')
    t = tomllib.loads(text)
    assert _tools(t) == {"send_message": {"approval_mode": "approve"}}
    m = t["mcp_servers"]["a4sx_mesh"]
    assert "default_tools_approval_mode" not in m   # never the whole server
    assert m["command"] == MCP["python"] and m["env"]["A4SX_MESH_CELL"] == "cx-one"   # the rest is unchanged
    assert set(t["mcp_servers"]) == {"a4sx_mesh"}
    off = tomllib.loads(amdx._codex_cell_config_toml(4242, "gpt-5-codex", MCP))
    on = dict(t)
    on["mcp_servers"] = {"a4sx_mesh": {k: v for k, v in m.items() if k != "tools"}}
    assert on == off


def test_the_update_check_is_off_for_cells_only():
    """Codex's update dialog would hold a cell's TUI at start: `check_for_update_on_startup` (a top-level key)."""
    for auto in (False, True):
        t = tomllib.loads(amdx._codex_cell_config_toml(1, None, MCP, auto_send=auto))
        assert t["check_for_update_on_startup"] is False
    assert "check_for_update_on_startup" not in amdx._codex_config_toml(1, None)   # b1's session: unchanged


def test_the_key_lands_in_the_cells_own_home_never_the_persons(env, outside, monkeypatch, tmp_path, capsys):
    """Through _ipc_launch's own overlay write (b2's path), with the yes and without; ~/.codex is never touched."""
    home_codex = pathlib.Path(os.path.expanduser("~")) / ".codex"
    before = home_codex.exists() and sorted(p.name for p in home_codex.iterdir())
    monkeypatch.setattr(amdx, "_ipc_supervise", lambda *a, **k: 0)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 173, 0)})
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    for auto in (True, False):
        pre = {"name": "cx-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
               "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
               "harness": "codex", "codex_bin": "/opt/codex/codex", "codex_model": None, "codex_auto_send": auto}
        assert amdx._ipc_launch(pre, runner, dict(os.environ), 4242, "s3cret", "upkey") == 0
        path = os.path.join(pre["codex_home"], "config.toml")
        assert pre["codex_home"].startswith(os.path.join(amdx._state_home(), "a4sx", "codex") + os.sep)
        if sys.platform != "win32":
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        t = tomllib.loads(open(path).read())
        assert (_tools(t) == {"send_message": {"approval_mode": "approve"}}) is auto
        assert t["check_for_update_on_startup"] is False
        err = capsys.readouterr().err
        on = amdx.CODEX_TEXT_AUTO_SEND_ON.format(cell="cx-one")
        start = "starting Codex 0.173.0 (experimental) as the cell «cx-one»"
        assert start in err
        if auto:   # in the start notice, just before the start line (where Grok's is)
            assert on in err and err.index(on) < err.index(start)
        else:
            assert on not in err
    after = home_codex.exists() and sorted(p.name for p in home_codex.iterdir())
    assert before == after


# ---- the question, the stored yes, the off switch ---------------------------------------------------------------
def test_asked_once_and_a_yes_is_stored(env, outside, monkeypatch, capsys):
    asked = _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    err = capsys.readouterr().err
    assert amdx.CODEX_TEXT_AUTO_SEND_ASK.format(cell="cx-one", prog=amdx.PROG) in err
    p = amdx._codex_auto_send_path()
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    asked.clear()
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True   # the next start: not asked again
    assert asked == [] and "Let Codex" not in capsys.readouterr().err


@pytest.mark.parametrize("answer", ["", "n", "no", "yes please", None])
def test_anything_but_yes_is_no_and_nothing_is_stored(env, outside, monkeypatch, answer):
    _answer(monkeypatch, answer)
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False
    assert amdx._codex_auto_send_read() == {} and not os.path.lexists(amdx._codex_auto_send_path())


def test_never_asked_with_yes_flag_or_without_a_terminal(env, outside, monkeypatch):
    asked = _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(yes=True), CELL, "cx-one") is False
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False
    assert asked == [] and not os.path.lexists(amdx._codex_auto_send_path())


@pytest.mark.parametrize("marker", ["A4SX_HARNESS", "session", "process"])
def test_an_agent_or_a_peer_can_never_give_it(env, outside, monkeypatch, marker):
    """Inside a cell (Codex's own commands keep A4SX_HARNESS=1; the runner is in their ancestry) nothing asks and
    nothing is stored, whatever answer is typed."""
    asked = _answer(monkeypatch, "y")
    if marker == "A4SX_HARNESS":
        monkeypatch.setenv("A4SX_HARNESS", "1")
    elif marker == "session":
        monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    else:
        monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: True)
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False and asked == []
    with pytest.raises(amdx.ConfigError):
        amdx._codex_auto_send_write("k", {"text": "x"})
    assert not os.path.lexists(amdx._codex_auto_send_path())


def test_the_off_switch_takes_it_back_and_keeps_the_cell(env, outside, stored, monkeypatch, capsys):
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    asked = _answer(monkeypatch, "y")
    assert amdx._codex_ask_before_send(_args(codex_ask_before_send=True, cell="cx-one", mesh=None)) == 0
    assert amdx._codex_auto_send(_args(codex_ask_before_send=True), CELL, "cx-one") is False
    assert asked == [] and amdx._codex_auto_send_read() == {}
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF.format(cell="cx-one") in capsys.readouterr().err
    _answer(monkeypatch, "")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False   # asked again next time, default no
    assert "Let Codex in «cx-one»" in capsys.readouterr().err


def test_per_cell_only(env, outside, monkeypatch):
    """A yes for one cell never counts for another (another instance, or another name), nor for an older question."""
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    _answer(monkeypatch, "")
    assert amdx._codex_auto_send(_args(), dict(CELL, instance_id="ins_" + "b" * 32), "cx-one") is False
    assert amdx._codex_auto_send(_args(), dict(CELL, name="cx-two", instance_id="ins_" + "c" * 32), "cx-two") is False
    assert list(amdx._codex_auto_send_read()) == [amdx._cell_consent_key(CELL)]
    monkeypatch.setattr(amdx, "CODEX_TEXT_AUTO_SEND_ASK", amdx.CODEX_TEXT_AUTO_SEND_ASK + " (changed)")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False


def test_grok_and_codex_yeses_are_separate(env, outside, monkeypatch):
    """A Grok cell's yes never counts for a Codex cell (and the other way round): separate stores and texts."""
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(types.SimpleNamespace(yes=False, grok_ask_before_send=False), CELL, "cx-one") is True
    _answer(monkeypatch, "")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False
    assert amdx._codex_auto_send_path() != amdx._grok_auto_send_path()
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(CELL)]})
    assert amdx._codex_ask_before_send(_args(codex_ask_before_send=True, cell="cx-one", mesh=None)) == 0
    assert amdx._codex_auto_send_read() == {} and amdx._grok_auto_send_read() != {}   # Grok's stays


def test_a_store_that_isnt_private_counts_for_nothing(env, outside, monkeypatch, tmp_path):
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    if sys.platform != "win32":
        os.chmod(amdx._codex_auto_send_path(), 0o666)
        assert amdx._codex_auto_send_read() == {}
        os.chmod(amdx._codex_auto_send_path(), 0o600)
    p = amdx._codex_auto_send_path()
    real = tmp_path / "elsewhere.json"
    os.replace(p, real)
    try:
        os.symlink(real, p)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation requires Developer Mode or SeCreateSymbolicLinkPrivilege")
        raise
    assert amdx._codex_auto_send_read() == {}


def test_forgetting_the_cell_drops_the_yes(env, outside, monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    amdx._cell_consent_forget(CELL)
    assert amdx._codex_auto_send_read() == {}


def test_the_off_switch_works_without_a_codex_start_and_starts_nothing(env, outside, stored, monkeypatch, capsys):
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    for f in ("_launch_cell", "_cell_start_here", "_mesh_preflight", "_load_config", "_cell_running_first"):
        if hasattr(amdx, f):
            monkeypatch.setattr(amdx, f, lambda *x, **k: (_ for _ in ()).throw(AssertionError("a start step ran")))
    a = types.SimpleNamespace(harness=None, codex_ask_before_send=True, cell="cx-one", mesh=None)
    assert amdx.cmd_launch(a) == 0
    assert amdx._codex_auto_send_read() == {}
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF.format(cell="cx-one") in capsys.readouterr().err


def test_with_a_codex_cell_start_it_goes_on_and_says_only_the_first_sentence(env, outside, stored, capsys):
    amdx._CODEX_CELL[0] = True
    try:
        assert amdx._codex_ask_before_send(_args(codex_ask_before_send=True, cell="cx-one", mesh=None)) is None
    finally:
        amdx._CODEX_CELL[0] = False
    err = capsys.readouterr().err
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF_GOING.format(cell="cx-one") in err and "start it as usual" not in err


def test_a_cell_not_stored_here_changes_nothing(env, outside, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": []})
    monkeypatch.setattr(amdx, "_cell_start_here", lambda *x, **k: (_ for _ in ()).throw(AssertionError("re-keyed")))
    a = types.SimpleNamespace(harness=None, codex_ask_before_send=True, cell="cx-one", mesh=None)
    assert amdx.cmd_launch(a) == 1
    assert amdx.GROK_TEXT_ASK_NOT_HERE.format(cell="cx-one") in capsys.readouterr().err


def test_the_flag_without_a_cell_is_never_ignored(env, outside, capsys):
    a = types.SimpleNamespace(harness=None, codex_ask_before_send=True, cell=None, mesh=None)
    assert amdx.cmd_launch(a) == 2 and amdx.CODEX_TEXT_ASK_NEEDS_CELL in capsys.readouterr().err


def test_taking_it_back_works_inside_an_agent_session(env, outside, stored, monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert amdx._codex_ask_before_send(_args(codex_ask_before_send=True, cell="cx-one", mesh=None)) == 0
    assert amdx._codex_auto_send_read() == {}


def test_the_flag_is_a_launch_flag():
    src = pathlib.Path(amdx.__file__).read_text()
    i = src.index('p = sub.add_parser("launch"')
    flag = src.index('p.add_argument("--codex-ask-before-send", action="store_true",')
    assert i < flag < src.index("p.set_defaults(fn=cmd_launch)", i)


def test_the_question_is_asked_for_a_codex_cell_before_any_token():
    """The launch asks right after Codex's own check (before the router-token call), for a Codex cell only, and the
    answer goes to the cell's config write."""
    src = pathlib.Path(amdx.__file__).read_text()
    i = src.index("codex_bin = _codex_preflight()   # refuses")
    j = src.index('ipc_pre["codex_auto_send"] = _codex_auto_send(a, getattr(a, "mesh_cell", None), ipc_pre["name"])')
    assert 0 < j - i < 300 and "if _CODEX_CELL[0] and ipc_pre is not None:" in src[i:j]
    assert 'auto_send=bool(pre.get("codex_auto_send"))' in src


def test_the_texts():
    assert amdx.CODEX_TEXT_AUTO_SEND_ASK == (   # with its added reduced-isolation sentence
        "Let Codex in «{cell}» send mesh messages without asking you first? Codex then skips its approval question "
        "for its a4sx_mesh sends in this cell only; everything else Codex asks you about stays as it is. Without your "
        "check, a message from another cell could steer it into sending this cell's files or secrets to that cell. "
        "Under reduced isolation the agent in this cell could also change this setting itself; Codex's question "
        "protects against mistakes, not against a determined agent. This stays on for «{cell}» until you start it "
        "with `{prog} launch --cell {cell} --codex-ask-before-send`, which turns it off again. [y/N]")
    assert amdx.CODEX_TEXT_AUTO_SEND_ASK.endswith("[y/N]")
    assert "{prog} launch --cell {cell} --codex-ask-before-send" in amdx.CODEX_TEXT_AUTO_SEND_ASK
    assert amdx.CODEX_TEXT_AUTO_SEND_ON == amdx.GROK_TEXT_AUTO_SEND_ON.replace("Grok", "Codex")
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF == amdx.GROK_TEXT_AUTO_SEND_OFF.replace("Grok", "Codex")
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF_GOING == amdx.GROK_TEXT_AUTO_SEND_OFF_GOING.replace("Grok", "Codex")
    assert amdx.CODEX_TEXT_AUTO_SEND_STORE == amdx.GROK_TEXT_AUTO_SEND_STORE.replace("Grok", "Codex")
    assert amdx.CODEX_TEXT_ASK_NEEDS_CELL == amdx.GROK_TEXT_ASK_NEEDS_CELL.replace("grok", "codex").replace(
        "Grok", "Codex")


def test_grok_is_unchanged():
    """Grok's flow, texts and overlay are as they were (0.59.68)."""
    assert amdx.GROK_TEXT_AUTO_SEND_ASK == (
        "Let Grok in «{cell}» send mesh messages without asking you first? Grok's own reviewer then skips its "
        "a4sx_mesh sends for this cell only; everything else Grok does stays reviewed. Without your check, a message "
        "from another cell could steer it into sending this cell's files or secrets to that cell. This stays on for "
        "«{cell}» until you start it with `{prog} launch --cell {cell} --grok-ask-before-send`, which turns it off "
        "again. [y/N]")
    assert amdx.GROK_AUTO_SEND_RULE == "MCPTool(a4sx_mesh__send_message)"
    assert amdx.GROK_AUTO_SEND_FILE == "grok-auto-send.json"
    t = tomllib.loads(amdx._grok_config_toml(MCP, auto_send=True))
    assert t["permission"] == {"allow": ["MCPTool(a4sx_mesh__send_message)"]}
    assert "tools" not in t["mcp_servers"]["a4sx_mesh"] and "check_for_update_on_startup" not in t


# ---- #2648 review ------------------------------------------------------------------------------------------------
def _both_yeses(monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(types.SimpleNamespace(yes=False, grok_ask_before_send=False), CELL, "cx-one") is True
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is True


def test_both_flags_take_both_yeses_back_and_say_both(env, outside, stored, monkeypatch, capsys):
    """1: --grok-ask-before-send --codex-ask-before-send together drop both, say both lines and start nothing."""
    _both_yeses(monkeypatch)
    capsys.readouterr()
    a = types.SimpleNamespace(harness=None, grok_ask_before_send=True, codex_ask_before_send=True, cell="cx-one",
                              mesh=None)
    assert amdx.cmd_launch(a) == 0
    assert amdx._grok_auto_send_read() == {} and amdx._codex_auto_send_read() == {}
    err = capsys.readouterr().err
    assert amdx.GROK_TEXT_AUTO_SEND_OFF.format(cell="cx-one") in err
    assert amdx.CODEX_TEXT_AUTO_SEND_OFF.format(cell="cx-one") in err


def test_both_flags_without_a_cell_say_both_and_change_nothing(env, outside, capsys):
    a = types.SimpleNamespace(harness=None, grok_ask_before_send=True, codex_ask_before_send=True, cell=None,
                              mesh=None)
    assert amdx.cmd_launch(a) == 2
    err = capsys.readouterr().err
    assert amdx.GROK_TEXT_ASK_NEEDS_CELL in err and amdx.CODEX_TEXT_ASK_NEEDS_CELL in err


def test_forgetting_the_cell_inside_an_agent_session_drops_both_yeses(env, outside, monkeypatch):
    """2: taking a yes back is always safe, so `mesh cell forget` drops Grok's and Codex's inside an agent too."""
    _both_yeses(monkeypatch)
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert amdx._in_a4sx_harness()
    amdx._cell_consent_forget(CELL)
    assert amdx._grok_auto_send_read() == {} and amdx._codex_auto_send_read() == {}


def test_a_codex_cells_shell_counts_as_inside_an_agent_session(env, outside, monkeypatch, tmp_path):
    """3: a4sx's own CODEX_HOME (a Codex cell's home) marks an agent session, as a Grok cell's GROK_HOME does."""
    home = os.path.join(amdx._state_home(), "a4sx", "codex", "cell-cx-one")
    monkeypatch.setenv("CODEX_HOME", home)
    assert amdx._in_a4sx_harness()
    asked = _answer(monkeypatch, "y")
    assert amdx._codex_auto_send(_args(), CELL, "cx-one") is False and asked == []
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "my-own-codex"))   # the person's own Codex home: not a marker
    assert not amdx._in_a4sx_harness()
    env_file = tmp_path / "environ"
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(env_file, *a, **k)
                        if str(p).endswith("/environ") else real_open(p, *a, **k))
    env_file.write_bytes(b"PATH=/usr/bin\0CODEX_HOME=" + home.encode() + b"\0")
    assert amdx._proc_env_marks_harness(12345)
    env_file.write_bytes(b"PATH=/usr/bin\0CODEX_HOME=/home/me/.codex\0")
    assert not amdx._proc_env_marks_harness(12345)
