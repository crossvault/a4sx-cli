"""12-07 SECURITY: a4sx started Grok in its auto-review mode, where Grok's
own AI reviewer approved a4sx_mesh send_message with no dialog, so an N to the start question ("send mesh messages
without asking you first?") asked no person. Without the yes, a Grok cell's overlay now carries Grok's per-tool ask
rule for the send AND Grok's ask permission mode, and the start says so (and how the person can lose the check)."""
from __future__ import annotations

import ast
import os
import sys
import pathlib
import re
import stat
import string
import tomllib
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

CELL = {"name": "grok-m1", "mesh_id": "msh_" + "a" * 32, "instance_id": "ins_" + "a" * 32,
        "base": "https://a4sx.example"}
MCP = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r/run", "name": "grok-m1"}
SEND = "MCPTool(a4sx_mesh__send_message)"


@pytest.fixture
def outside(monkeypatch):
    for k in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)


def _answer(monkeypatch, text):
    monkeypatch.setattr("builtins.input", lambda prompt="": text)


def _launch(monkeypatch, tmp_path, answer, **kw):
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: "/opt/grok/bin/grok")
    monkeypatch.setattr(amdx, "_grok_auth_path", lambda cfg: str(tmp_path / "auth.json"))
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, *x, **k: 0)
    _answer(monkeypatch, answer)
    pre = {"name": "grok-m1"}
    a = types.SimpleNamespace(**dict({"yes": False, "grok_ask_before_send": False, "mesh_cell": CELL}, **kw))
    assert amdx._launch_grok(a, None, pre) == 0
    return pre, tomllib.loads(open(os.path.join(pre["grok_home"], "config.toml")).read())


# ---- the overlay ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mcp", [None, MCP])   # both writes: the first one and the one with the mesh tools
def test_without_the_yes_the_send_is_asked_and_grok_starts_in_ask_mode(mcp):
    t = tomllib.loads(amdx._grok_config_toml(mcp))
    assert t["permission"] == {"ask": [SEND]}             # the per-tool rule (deny > ask > allow), the send only
    assert t["ui"] == {"permission_mode": "ask"}          # never Grok's default auto-review at start
    assert "allow" not in t["permission"]


@pytest.mark.parametrize("mcp", [None, MCP])
def test_with_the_yes_neither_guard_is_written(mcp):
    t = tomllib.loads(amdx._grok_config_toml(mcp, auto_send=True))
    assert t["permission"] == {"allow": [SEND]} and "ui" not in t


def test_the_guards_name_the_mesh_tool_a4sx_serves():
    assert amdx.GROK_ASK_SEND_RULE == f"MCPTool({amdx.GROK_MESH_MCP_NAME}__send_message)" == SEND
    assert "send_message" in {t["name"] for t in amdx.GROK_MESH_TOOLS}
    assert amdx.GROK_ASK_PERMISSION_MODE == "ask"


@pytest.mark.parametrize("answer", ["", "n", "no"])
def test_an_n_at_the_start_lands_the_guards_on_disk(env, outside, monkeypatch, tmp_path, answer):
    pre, cfg = _launch(monkeypatch, tmp_path, answer)
    assert pre["grok_auto_send"] is False
    assert cfg["permission"] == {"ask": [SEND]} and cfg["ui"]["permission_mode"] == "ask"
    src = pathlib.Path(amdx.__file__).read_text()   # the rewrite with the mesh tools gets the same answer
    assert 'auto_send=bool(pre.get("grok_auto_send")))' in src


def test_no_terminal_or_yes_flag_is_an_n_with_the_guards(env, outside, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    pre, cfg = _launch(monkeypatch, tmp_path, "y")
    assert pre["grok_auto_send"] is False and cfg["permission"] == {"ask": [SEND]}
    pre, cfg = _launch(monkeypatch, tmp_path, "y", yes=True)
    assert pre["grok_auto_send"] is False and cfg["ui"]["permission_mode"] == "ask"


# ---- the start text matches what the overlay does ----------------------------------------------------------------
def _said(cell="grok-m1"):
    return amdx.GROK_TEXT_ASK_MODE.format(cell=cell) + " " + amdx.GROK_TEXT_ASK_MODE_SWITCH.format(cell=cell)


def test_the_start_says_ask_mode_exactly_when_the_overlay_has_it(env, outside, monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 106))
    pre, cfg = _launch(monkeypatch, tmp_path, "")
    assert _said() in capsys.readouterr().err and pre["grok_said"] == [_said()]
    assert cfg["ui"]["permission_mode"] == "ask" and cfg["permission"]["ask"] == [SEND]
    pre, cfg = _launch(monkeypatch, tmp_path, "y")
    err = capsys.readouterr().err
    assert "ask mode" not in err and "Shift+Tab" not in err and "checked with" not in err and not pre.get("grok_said")
    assert "ui" not in cfg and "ask" not in cfg["permission"]


@pytest.mark.parametrize("ver,shown", [((1, 0, 96), "1.0.96"), ((1, 0, 107), "1.0.107"), (None, "unknown")])
def test_an_unmeasured_grok_gets_the_guards_but_no_promise(env, outside, monkeypatch, tmp_path, capsys, ver, shown):
    """Warn, don't refuse. 1.0.96 sent unasked in ask mode in a test."""
    if ver is None:
        monkeypatch.delitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", raising=False)
    else:
        monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", ver)
    pre, cfg = _launch(monkeypatch, tmp_path, "")
    err = capsys.readouterr().err
    line = amdx.GROK_TEXT_ASK_UNMEASURED.format(version=shown)
    assert line in err and pre["grok_said"] == [line]
    assert "ask mode" not in err and "Shift+Tab" not in err
    assert cfg["permission"] == {"ask": [SEND]} and cfg["ui"]["permission_mode"] == "ask"   # written either way


def test_the_measured_versions_are_a_set_of_exact_versions():
    assert amdx.GROK_ASK_MEASURED_VERSIONS == frozenset({"1.0.106"})
    assert amdx._grok_ask_said("c", "1.0.106", []) == [_said("c")]
    assert amdx._grok_ask_said("c", "1.0.1060", []) == [amdx.GROK_TEXT_ASK_UNMEASURED.format(version="1.0.1060")]


def test_the_texts_verbatim():
    """GROK_TEXT_ASK_MODE and _SWITCH:.
    _UNMEASURED (also with "unknown") and _PURGE_FAILED: ."""
    assert amdx.GROK_TEXT_ASK_MODE == ("«{cell}» starts in Grok's ask mode, so Grok asks you before each mesh send "
                                       "(and before other actions).")
    assert amdx.GROK_TEXT_ASK_MODE_SWITCH == (
        "If you switch Grok to always-approve (Shift+Tab) or choose «Always allow» for a mesh send, Grok sends mesh "
        "messages without asking you until «{cell}» starts again.")
    assert amdx.GROK_TEXT_ASK_UNMEASURED == (
        "This Grok ({version}) hasn't been checked with a4sx's ask rule, so a4sx can't promise that Grok asks you "
        "before each mesh send.")
    assert amdx.GROK_TEXT_PURGE_FAILED == (
        "a4sx couldn't take back Grok's remembered «Always allow» for mesh sends in {path} ({why}), so Grok may "
        "still send mesh messages without asking you.")


# ---- (d) the lines survive Grok's alternate screen: the launch log and the terminal after Grok exits -------------
def test_the_start_lines_are_printed_again_after_grok_exits_and_logged(tmp_path, capsys):
    log = tmp_path / "launch-notices.log"
    n = amdx._LaunchNotices(str(log))
    r, w = os.pipe()
    n.attach(w)   # a session pipe: the lines must NOT go to the agent
    amdx._grok_said_after(n, {"grok_said": [_said(), "second"]})
    n.close()
    capsys.readouterr()
    n.print_after()
    err = capsys.readouterr().err
    assert f"{amdx.PROG}: {_said()}" in err and f"{amdx.PROG}: second" in err
    assert _said() in log.read_text(encoding="utf-8")
    assert n.sent == 0 and os.read(r, 1 << 16) == b""
    os.close(r)


def test_the_launch_and_the_supervisor_take_that_path():
    src = pathlib.Path(amdx.__file__).read_text()
    body = src[src.index("def _ipc_launch_locked("):]
    body = body[:body.index("\ndef ")]
    assert "_grok_said_after(notices, pre)" in body
    sup = src[src.index("def _ipc_supervise("):]
    assert "notices.print_after()" in sup[:sup.index("\ndef ")]


# ---- (a) a remembered «Always allow» is taken back at every start without the yes ---------------------------------
VM_FILE = (  # as the review found it (Grok 1.0.106): sessions/<url-encoded cwd>/permission_grok-shell.toml
    '# Grok remembered approvals\n'
    'allowed_mcp_tools = ["a4sx_mesh__send_message", "linear__get_issue"]\n'
    'allowed_bash = ["git status"]\n')
CWD_DIR = "%2Fhome%2Fcell01%2Fwork%20dir"


def _grant(home, text=VM_FILE, sub=CWD_DIR, name="permission_grok-shell.toml"):
    d = pathlib.Path(home) / "sessions" / sub
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")
    os.chmod(d / name, 0o600)
    return d / name


def test_the_vm_files_grant_goes_and_everything_else_stays(tmp_path):
    f = _grant(tmp_path)
    assert amdx._grok_purge_send_grants(str(tmp_path)) == []
    assert f.read_text() == ('# Grok remembered approvals\n'
                             'allowed_mcp_tools = [ "linear__get_issue"]\n'
                             'allowed_bash = ["git status"]\n')
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600 and not os.path.exists(str(f) + ".a4sx-tmp")


def test_servers_multiline_arrays_tables_and_single_quotes(tmp_path):
    f = _grant(tmp_path, '[grants]\nallowed_mcp_servers = [\n  "other",\n  \'a4sx_mesh\',\n]\n'
                         'allowed_mcp_tools = [\'a4sx_mesh__*\']\nnote = "a4sx_mesh__send_message"\n',
               sub="%2Ftmp", name="permission_other.toml")
    assert amdx._grok_purge_send_grants(str(tmp_path)) == []
    t = tomllib.loads(f.read_text())
    assert t == {"grants": {"allowed_mcp_servers": ["other"], "allowed_mcp_tools": [],
                            "note": "a4sx_mesh__send_message"}}   # only the arrays' entries go


def test_a_file_without_a4sx_entries_is_not_rewritten(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["linear__get_issue"]\n')
    before = os.stat(f).st_ino
    assert amdx._grok_purge_send_grants(str(tmp_path)) == [] and os.stat(f).st_ino == before


def test_no_sessions_folder_is_nothing_to_do(tmp_path):
    assert amdx._grok_purge_send_grants(str(tmp_path)) == []


def test_links_are_never_followed_and_never_skipped(tmp_path):
    """#2828 B1: a link (or a non-folder) in sessions/, at sessions/ itself, or named permission_*.toml is reported
    as a failure, never followed and never skipped; the promise then isn't made."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "permission_x.toml").write_text(VM_FILE)
    home = tmp_path / "home"
    (home / "sessions").mkdir(parents=True)
    os.symlink(outside, home / "sessions" / "%2Flinked")              # a linked session folder: refused, said
    real = home / "sessions" / "%2Freal"
    real.mkdir()
    os.symlink(outside / "permission_x.toml", real / "permission_y.toml")   # a linked file: refused, said
    said = amdx._grok_purge_send_grants(str(home))
    assert (outside / "permission_x.toml").read_text() == VM_FILE
    assert len(said) == 2 and all(amdx.GROK_PURGE_LINK_WHY in x for x in said)
    assert any("%2Flinked" in x for x in said) and any("permission_y.toml" in x for x in said)
    assert amdx._grok_ask_said("c", "1.0.106", said) == said          # no ask-mode promise
    home2 = tmp_path / "home2"
    home2.mkdir()
    os.symlink(outside, home2 / "sessions")                             # a linked sessions folder: refused, said
    said = amdx._grok_purge_send_grants(str(home2))
    assert (outside / "permission_x.toml").read_text() == VM_FILE
    assert len(said) == 1 and amdx.GROK_PURGE_LINK_WHY in said[0] and "home2/sessions" in said[0]


def test_only_link_session_folder_is_said(tmp_path):
    """The reviewer's demo exactly: the one linked session folder holds the grant; nothing else is there."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "permission_grok-shell.toml").write_text(VM_FILE)
    (tmp_path / "home" / "sessions").mkdir(parents=True)
    os.symlink(outside, tmp_path / "home" / "sessions" / CWD_DIR)
    said = amdx._grok_purge_send_grants(str(tmp_path / "home"))
    assert len(said) == 1 and amdx.GROK_PURGE_LINK_WHY in said[0]
    assert (outside / "permission_grok-shell.toml").read_text() == VM_FILE


def test_fifos_and_non_files_are_said_regular_files_left(tmp_path):
    """N5: a regular file at the top of sessions/ is left alone; a fifo is said."""
    (tmp_path / "sessions").mkdir()
    (tmp_path / "sessions" / "stray").write_text("x")
    os.mkfifo(tmp_path / "sessions" / "pipe")
    d = tmp_path / "sessions" / "%2Fw"
    d.mkdir()
    (d / "permission_dir.toml").mkdir()
    (d / "notes.toml").write_text(VM_FILE)                              # not a permission file: not Grok's grant
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 2
    assert any("pipe" in x and amdx.GROK_PURGE_NOT_FOLDER_WHY in x for x in said)
    assert any("permission_dir.toml" in x and "it isn't a regular file" in x for x in said)
    assert not any("stray" in x for x in said)
    assert (d / "notes.toml").read_text() == VM_FILE
    home3 = tmp_path / "h3"
    home3.mkdir()
    (home3 / "sessions").write_text("x")                                # sessions itself a file
    said = amdx._grok_purge_send_grants(str(home3))
    assert len(said) == 1 and amdx.GROK_PURGE_NOT_FOLDER_WHY in said[0]


def test_groks_own_session_search_files_keep_the_promise(env, outside, monkeypatch, tmp_path, capsys):
    """A normal Grok 1.0.106 cell's sessions/ holds session_search.sqlite (+ -wal, -shm)."""
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 106))
    home = amdx._grok_overlay("grok-m1")
    _grant(home)
    for n in ("session_search.sqlite", "session_search.sqlite-wal", "session_search.sqlite-shm"):
        (pathlib.Path(home) / "sessions" / n).write_bytes(b"SQLite format 3\x00")
    pre, _cfg = _launch(monkeypatch, tmp_path, "")
    err = capsys.readouterr().err
    assert pre["grok_said"] == [_said()] and _said() in err and "couldn't take back" not in err


def test_any_permission_toml_name_is_looked_at(tmp_path):
    f = _grant(tmp_path, name="permission_odd name é.toml")
    assert amdx._grok_purge_send_grants(str(tmp_path)) == [] and "a4sx_mesh__send_message" not in f.read_text()


def test_the_whys_verbatim():
    assert amdx.GROK_PURGE_LINK_WHY == "it is a link, which a4sx doesn't follow"
    assert amdx.GROK_PURGE_NOT_FOLDER_WHY == "it isn't a folder"
    assert amdx.GROK_LEADER_GONE_WHY == "Grok's background process couldn't be stopped"
    assert amdx.GROK_PURGE_PATTERN_WHY == "it holds a pattern a4sx can't check"


def test_no_why_has_brackets():
    for why in (amdx.GROK_PURGE_LINK_WHY, amdx.GROK_LEADER_GONE_WHY, amdx.GROK_PURGE_NOT_FOLDER_WHY,
                amdx.GROK_PURGE_PATTERN_WHY):
        assert not set(why) & set("()[]{}")


# ---- #2828 B2: the pre-TUI line is cleaned ---------------------------------------------------------------------
def test_control_characters_in_a_folder_name_never_reach_the_terminal(env, outside, monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 106))
    home = amdx._grok_overlay("grok-m1")
    bad = "\r\x1b[2K\x1b[1Aspoof\nX\u202eY"
    d = pathlib.Path(home) / "sessions" / bad
    d.mkdir(parents=True)
    (d / "permission_a.toml").mkdir()                                   # unfixable: a failure line naming the folder
    pre, _cfg = _launch(monkeypatch, tmp_path, "")
    err = capsys.readouterr().err
    assert not any(c in err for c in "\r\x1b\u202e")
    lines = [x for x in err.splitlines() if "couldn't take back" in x]
    assert len(lines) == 1 and "spoof" in lines[0] and "\ufffd" in lines[0]
    assert "it isn't a regular file" in lines[0] and "ask mode" not in err
    assert not any(c in "".join(pre["grok_said"]) for c in "\r\n\x1b\u202e")


def test_the_pre_tui_print_is_cleaned_at_the_print_too():
    src = pathlib.Path(amdx.__file__).read_text()
    assert 'print(f"{PROG}: {_launch_notice_clean(line, LAUNCH_NOTICE_TEXT_MAX)}", file=sys.stderr)' in src


# ---- #2828 N1: a long path is cut in the middle; the closing clause always survives ------------------------------
def test_a_long_path_keeps_the_closing_clause_after_exit(tmp_path, capsys):
    home = tmp_path / ("d" * 200) / ("e" * 200)
    sub = "%2F" + "w" * 240
    d = home / "sessions" / sub
    d.mkdir(parents=True)
    (d / "permission_a.toml").mkdir()
    said = amdx._grok_purge_send_grants(str(home))
    assert len(said) == 1 and len(str(d)) > 600
    n = amdx._LaunchNotices(None)
    amdx._grok_said_after(n, {"grok_said": amdx._grok_ask_said("c", "1.0.106", said)})
    capsys.readouterr()
    n.print_after()
    err = capsys.readouterr().err
    assert "so Grok may still send mesh messages without asking you." in err and "…" in err
    assert "it isn't a regular file" in err


# ---- #2828 S2: globs that let the send through go too ----------------------------------------------------------
def test_globs_matching_the_send_go_and_others_stay(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["*", "a4sx_*", "a4sx_mesh__send_*", "linear__*", "x"]\n'
                         'allowed_mcp_servers = ["?4sx_mesh", "a4sx_mesh*", "lin*"]\n')
    said = amdx._grok_purge_send_grants(str(tmp_path))   # removed; the other globs stay, and are said (hardening)
    assert len(said) == 1 and amdx.GROK_PURGE_PATTERN_WHY in said[0]
    assert tomllib.loads(f.read_text()) == {"allowed_mcp_tools": ["linear__*", "x"], "allowed_mcp_servers": ["lin*"]}


@pytest.mark.parametrize("key,entry", [
    ("allowed_mcp_tools", "[^x]4sx_mesh__send_message"), ("allowed_mcp_tools", "{a4sx_mesh__send_message,x}"),
    ("allowed_mcp_tools", "A4SX_MESH__SEND_MESSAGE"), ("allowed_mcp_tools", "a4sx_mesh__send_message "),
    ("allowed_mcp_tools", "A4sx_*"), ("allowed_mcp_tools", "(a4sx)"), ("allowed_mcp_tools", "a b"),
    ("allowed_mcp_servers", "A4sx_Mesh"), ("allowed_mcp_servers", "\ta4sx_mesh"), ("allowed_mcp_servers", "x]")])
def test_an_entry_a4sx_cant_check_is_said(tmp_path, key, entry):
    """#2828 delta review S2: a pattern in another dialect, an escape, whitespace or another case is never left
    silently; it isn't removed (it may be the person's own), but the promise isn't made."""
    import json
    text = f'{key} = [{json.dumps(entry)}, "x"]\nother = 1\n'
    f = _grant(tmp_path, text)
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 1 and amdx.GROK_PURGE_PATTERN_WHY in said[0], said
    assert tomllib.loads(f.read_text()) == tomllib.loads(text)


def test_plain_entries_left_are_not_doubted(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["a4sx_mesh__send_message", "linear__get_issue", '
                         '"a4sx_mesh__list_peers"]\nallowed_mcp_servers = ["linear"]\n')
    assert amdx._grok_purge_send_grants(str(tmp_path)) == []
    assert "send_message" not in f.read_text()


def test_an_unparsed_file_with_a_pattern_left_is_said(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["a4sx_mesh__send_message", "lin*"]\nbroken = = 1\n')
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 1 and amdx.GROK_PURGE_PATTERN_WHY in said[0]
    assert "a4sx_mesh__send_message" not in f.read_text()


def test_an_entry_a4sx_cant_read_plainly_is_said(tmp_path):
    text = 'allowed_mcp_tools = ["a4sx\\u005fmesh__send_message"]\n'    # an escape: the edit can't see it
    f = _grant(tmp_path, text)
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 1 and "couldn't be taken out safely" in said[0] and f.read_text() == text


# ---- #2828 S1: a leader a4sx couldn't stop is a failure -------------------------------------------------------
def _exe(tmp_path, rc):
    if sys.platform == "win32":
        p = tmp_path / f"grok{rc}.cmd"
        p.write_text(f"@echo off\r\nexit /b {rc}\r\n", encoding="utf-8")
        return str(p)
    p = tmp_path / f"grok{rc}"
    p.write_text(f"#!/bin/sh\nexit {rc}\n")
    os.chmod(p, 0o755)
    return str(p)


def _short_home():
    return a4t_tmp.short_tmp()


def test_leader_kill_ok_and_no_leader_running_are_fine(tmp_path):
    import shutil
    import socket
    h = _short_home()
    try:
        assert amdx._grok_leader_kill(_exe(tmp_path, 0), h) is None
        assert amdx._grok_leader_kill(_exe(tmp_path, 3), h) is None            # nothing there: no leader ran
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(h, "leader.sock"))
        s.close()                                                              # a stale socket file
        assert amdx._grok_leader_kill(_exe(tmp_path, 3), h) is None
    finally:
        shutil.rmtree(h)


def test_a_leader_still_answering_or_a_kill_that_cant_run_is_a_failure(tmp_path, monkeypatch):
    import shutil
    import socket
    import subprocess
    h = _short_home()
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(os.path.join(h, "leader.sock"))
        s.listen(1)
        assert amdx._grok_leader_kill(_exe(tmp_path, 3), h) == amdx.GROK_LEADER_GONE_WHY
        assert amdx._grok_leader_kill(str(tmp_path / "missing"), h) == amdx.GROK_LEADER_GONE_WHY   # OSError

        def slow(*a, **k):
            raise subprocess.TimeoutExpired(a[0], 20)
        monkeypatch.setattr(subprocess, "run", slow)
        assert amdx._grok_leader_kill(_exe(tmp_path, 0), h) == amdx.GROK_LEADER_GONE_WHY
    finally:
        s.close()
        shutil.rmtree(h)


def test_a_leader_that_couldnt_be_stopped_replaces_the_promise(env, outside, monkeypatch, tmp_path, capsys):
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 106))
    _launch(monkeypatch, tmp_path, "")   # the launch's patches; then a kill that fails
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: amdx.GROK_LEADER_GONE_WHY)
    capsys.readouterr()
    a = types.SimpleNamespace(yes=False, grok_ask_before_send=False, mesh_cell=CELL)
    pre = {"name": "grok-m1"}
    _answer(monkeypatch, "")
    assert amdx._launch_grok(a, None, pre) == 0
    err = capsys.readouterr().err
    line = amdx.GROK_TEXT_PURGE_FAILED.format(path=amdx._tilde(pre["grok_home"]), why=amdx.GROK_LEADER_GONE_WHY)
    assert pre["grok_said"] == [line] and line in err and "ask mode" not in err


def test_a_file_that_doesnt_parse_gets_the_line_edit(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["a4sx_mesh__send_message", "x"]\nbroken = = 1\n')
    assert amdx._grok_purge_send_grants(str(tmp_path)) == []
    assert f.read_text() == 'allowed_mcp_tools = [ "x"]\nbroken = = 1\n'


def test_a_file_a4sx_cant_fix_is_said_plainly_and_the_start_goes_on(tmp_path):
    f = _grant(tmp_path, 'allowed_mcp_tools = ["a4sx_mesh__send_message"\n')   # never closed: no safe edit
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 1 and "couldn't all be taken out" in said[0] and "permission_grok-shell.toml" in said[0]
    assert f.read_text() == 'allowed_mcp_tools = ["a4sx_mesh__send_message"\n'


def test_the_purge_runs_at_every_start_without_the_yes_and_its_failure_is_said(env, outside, monkeypatch, tmp_path,
                                                                                capsys):
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 106))
    home = amdx._grok_overlay("grok-m1")
    f = _grant(home)
    _launch(monkeypatch, tmp_path, "")
    assert "a4sx_mesh__send_message" not in f.read_text()
    f = _grant(home, 'allowed_mcp_tools = ["a4sx_mesh__send_message"\n')
    capsys.readouterr()
    pre, _cfg = _launch(monkeypatch, tmp_path, "")
    assert len(pre["grok_said"]) == 1 and "couldn't all be taken out" in pre["grok_said"][0]
    err = capsys.readouterr().err
    assert "couldn't all be taken out" in err and "ask mode" not in err and "Shift+Tab" not in err


def test_a_failed_purge_replaces_the_ask_mode_promise(tmp_path, capsys):
    """With a grant a4sx couldn't take back, "Grok asks you before each mesh send" is false: the
    failure line stands instead of it, before Grok's screen and after it exits. Unmeasured: both lines (both true)."""
    fail = amdx.GROK_TEXT_PURGE_FAILED.format(path="~/x/permission_a.toml", why="it can't be written")
    assert amdx._grok_ask_said("c", "1.0.106", [fail]) == [fail]
    assert amdx._grok_ask_said("c", "1.0.96", [fail]) == [amdx.GROK_TEXT_ASK_UNMEASURED.format(version="1.0.96"), fail]
    assert amdx._grok_ask_said("c", "", [fail])[0] == amdx.GROK_TEXT_ASK_UNMEASURED.format(version="unknown")
    n = amdx._LaunchNotices(str(tmp_path / "launch-notices.log"))
    amdx._grok_said_after(n, {"grok_said": amdx._grok_ask_said("c", "1.0.106", [fail])})
    capsys.readouterr()
    n.print_after()
    err = capsys.readouterr().err
    assert fail in err and "ask mode" not in err and "Shift+Tab" not in err


def test_with_the_yes_the_files_are_left(env, outside, monkeypatch, tmp_path):
    home = amdx._grok_overlay("grok-m1")
    f = _grant(home)
    pre, _cfg = _launch(monkeypatch, tmp_path, "y")
    assert pre["grok_auto_send"] is True and f.read_text() == VM_FILE


# ---- every *_TEXT_*.format() call supplies its text's fields -----------------------------------------------------
def _fields(text: str) -> set[str]:
    out = set()
    for _lit, name, _spec, _conv in string.Formatter().parse(text):
        if name is not None:
            out.add(re.split(r"[.\[]", name, maxsplit=1)[0])
    return out


@pytest.mark.parametrize("mod", ["amdx"])
def test_every_text_format_call_supplies_the_fields_its_text_needs(mod):
    src = pathlib.Path(amdx.__file__).read_text()
    bad, seen = [], 0
    for node in ast.walk(ast.parse(src)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and isinstance(node.func.value, ast.Name) and "_TEXT_" in node.func.value.id):
            continue
        name = node.func.value.id
        text = getattr(amdx, name, None)
        if not isinstance(text, str) or any(k.arg is None for k in node.keywords) or node.args:
            continue   # a local name, **kwargs or positional: not checkable here
        seen += 1
        need, given = _fields(text), {k.arg for k in node.keywords}
        if need - given:
            bad.append(f"line {node.lineno}: {name} needs {sorted(need - given)}")
    assert seen > 100 and not bad, bad


def test_an_edit_that_would_change_anything_else_is_not_written(tmp_path):
    """The line edit is checked against the parsed file: here it would also change a multi-line string."""
    text = ('note = """\nallowed_mcp_tools = ["a4sx_mesh__send_message"]\n"""\n'
            'allowed_mcp_tools = ["a4sx_mesh__send_message"]\n')
    f = _grant(tmp_path, text)
    said = amdx._grok_purge_send_grants(str(tmp_path))
    assert len(said) == 1 and "couldn't be taken out safely" in said[0] and f.read_text() == text


def test_win_purge_walks_by_path_without_dir_fd_and_rejects_reparse_points(tmp_path, monkeypatch):
    """Windows CPython cannot os.open(dir) or pass dir_fd=; pf_win() walks by path and rejects links/reparse points."""
    home = tmp_path / "home"
    s1 = home / "sessions" / "s1"
    s1.mkdir(parents=True)
    f = s1 / "permission_1.toml"
    f.write_text('allowed_mcp_tools = ["a4sx_mesh__send_message", "other__tool"]\n', encoding="utf-8")
    outside = tmp_path / "outside.toml"
    outside.write_text('allowed_mcp_tools = ["a4sx_mesh__send_message"]\n', encoding="utf-8")
    (s1 / "permission_2.toml").symlink_to(outside)
    junction = home / "sessions" / "s_junc"
    junction.mkdir()
    (junction / "permission_1.toml").write_text('allowed_mcp_tools = ["a4sx_mesh__send_message"]\n', encoding="utf-8")

    real_open = os.open
    real_lstat = os.lstat

    def win_open(path, flags, *args, **kwargs):
        if "dir_fd" in kwargs:
            raise NotImplementedError("dir_fd unavailable on Windows")
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied", path)
        return real_open(path, flags, *args, **kwargs)

    class _ReparseStat:
        def __init__(self, st):
            self._st = st
            self.st_file_attributes = 0x400

        def __getattr__(self, name):
            return getattr(self._st, name)

    def win_lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.abspath(path) == str(junction):
            return _ReparseStat(st)
        return st

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(os, "open", win_open)
    monkeypatch.setattr(os, "lstat", win_lstat)

    said = amdx._grok_purge_send_grants(str(home))
    assert "a4sx_mesh__send_message" not in f.read_text(encoding="utf-8")
    assert "other__tool" in f.read_text(encoding="utf-8")
    assert "a4sx_mesh__send_message" in outside.read_text(encoding="utf-8")
    assert "a4sx_mesh__send_message" in (junction / "permission_1.toml").read_text(encoding="utf-8")
    assert len(said) == 2 and all(amdx.GROK_PURGE_LINK_WHY in line for line in said)
