"""Windows sees a PowerShell command where the CLI used to tell a person to type a POSIX one.

Each changed text is checked twice: pf_win() false keeps today's sentence, pf_win() true swaps only that
command. A chmod line that was left alone stays chmod on both.
"""
from __future__ import annotations

import inspect
import os
import shlex
import types

import pytest

from tests._builders import load_python_module
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(REPO / "cli" / "amdx.py", "amdx_win_shell_advice", cache=False)


def _win(monkeypatch, win: bool) -> None:
    monkeypatch.setattr(amdx, "pf_win", lambda: win)


def _aside(path: str) -> str:
    name = os.path.basename(path) + ".bad"
    return (f"Rename-Item -LiteralPath '{amdx._ipc_ps_quote(path)}' "
            f"-NewName '{amdx._ipc_ps_quote(name)}'")


def _mv(path: str) -> str:
    q = shlex.quote(path)
    return f"mv -- {q} {q}.bad"


def test_constants_keep_the_posix_sentence():
    """The Go mirror reads these constants. The Windows command is chosen when the line is shown."""
    assert "mv -- {qpath} {qpath}.bad" in amdx.CONFIG_TEXT_NOT_FILE
    assert "mv -- {qpath} {qpath}.bad" in amdx.SESSION_TEXT_NOT_FILE
    assert "mv -- {qpath} {qpath}.bad" in amdx.LIB_TEXT_NOT_FILE
    assert "mv -- {qov} {qov}.bad" in amdx.IPC_TEXT_OVERLAY_MARK_NOT_FILE
    assert "mv -- {qlog} {qlog}.bad" in amdx.IPC_TEXT_PROXY_LOG_NOT_FILE_FIX
    assert "curl -fsSL https://{apex}/install.sh | sh" in amdx.UPDATE_TEXT_AUTH_APEX
    assert "chmod u+w -- {qdir}" in amdx.LOCAL_PROFILES_TEXT_DIR


def test_rename_notice_installer(monkeypatch, tmp_path, capsys):
    empty = tmp_path / "bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    for name in ("A4SX_HINTS", "AGENT_MDX_HINTS", "AMDX_HINTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(amdx.sys, "argv", [str(tmp_path / "amdx")])
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg-posix"))
    amdx._set_prog("amdx")
    try:
        _win(monkeypatch, False)
        amdx._rename_notice()
        err = capsys.readouterr().err
        assert f"curl -fsSL https://{amdx.PUBLIC_DOMAIN}/install.sh | sh" in err
        assert "irm " not in err and "install.ps1" not in err
        monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg-win"))
        _win(monkeypatch, True)
        # The day stamp calls Win32 mkdir and private-file write when pf_win() is true. This host has no kernel32/msvcrt.
        monkeypatch.setattr(amdx, "_a4sx_makedirs", lambda d: os.makedirs(d, exist_ok=True))
        monkeypatch.setattr(amdx, "pf_write_private", lambda p, data, **k: pathlib.Path(p).write_bytes(data))
        amdx._rename_notice()
        err = capsys.readouterr().err
        assert f"irm https://{amdx.PUBLIC_DOMAIN}/install.ps1 | iex" in err
        assert "curl " not in err and "install.sh" not in err
        assert "re-run the installer to add `a4sx`" in err
    finally:
        amdx._set_prog("a4sx")


def test_update_refusal_commands(monkeypatch):
    _win(monkeypatch, False)
    posix_env = amdx._update_failed_text("staging.example", "A4SX_BASE", 401)
    posix_apex = amdx._update_failed_text(amdx.PUBLIC_DOMAIN, "", 403)
    posix_base = amdx._update_failed_text("staging.example", "--base", 401)
    posix_other = amdx._update_failed_text("staging.example", "A4SX_BASE", 500)
    assert "`env -u A4SX_BASE a4sx update`." in posix_env and "Remove-Item" not in posix_env
    assert f"curl -fsSL https://{amdx.PUBLIC_DOMAIN}/install.sh | sh" in posix_apex
    assert "irm " not in posix_apex
    _win(monkeypatch, True)
    win_env = amdx._update_failed_text("staging.example", "A4SX_BASE", 401)
    win_apex = amdx._update_failed_text(amdx.PUBLIC_DOMAIN, "", 403)
    win_base = amdx._update_failed_text("staging.example", "--base", 401)
    win_other = amdx._update_failed_text("staging.example", "A4SX_BASE", 500)
    assert "`Remove-Item Env:A4SX_BASE; a4sx update`." in win_env
    assert "env -u" not in win_env
    assert f"irm https://{amdx.PUBLIC_DOMAIN}/install.ps1 | iex" in win_apex
    assert "curl " not in win_apex and "install.sh" not in win_apex
    assert win_base == posix_base and "`a4sx update` without --base." in win_base
    assert win_other == posix_other


def test_session_missing_export(monkeypatch):
    _win(monkeypatch, False)
    posix = amdx._load_session_missing()
    assert "export A4SX_SESSION=<session> (this shell only)" in posix
    assert "$env:" not in posix
    _win(monkeypatch, True)
    win = amdx._load_session_missing()
    assert "$env:A4SX_SESSION = '<session>' (this shell only)" in win
    assert "export " not in win
    assert "login --token <session>" in win and "login --token <session>" in posix


def test_launch_export_commands(monkeypatch):
    src = inspect.getsource(amdx._cmd_launch)
    assert "_export_env_cmd(ENV_PREFIX + 'API_KEY', '<KEY>')" in src
    assert "_export_env_cmd('ANTHROPIC_API_KEY', '<your key>')" in src
    _win(monkeypatch, False)
    assert amdx._export_env_cmd(amdx.ENV_PREFIX + "API_KEY", "<KEY>") == "export A4SX_API_KEY=<KEY>"
    assert amdx._export_env_cmd("ANTHROPIC_API_KEY", "<your key>") == "export ANTHROPIC_API_KEY=<your key>"
    assert amdx._export_env_cmd("X", "a'b c") == "export X=a'b c"
    _win(monkeypatch, True)
    assert amdx._export_env_cmd(amdx.ENV_PREFIX + "API_KEY", "<KEY>") == "$env:A4SX_API_KEY = '<KEY>'"
    assert amdx._export_env_cmd("ANTHROPIC_API_KEY", "<your key>") == "$env:ANTHROPIC_API_KEY = '<your key>'"
    assert amdx._export_env_cmd("X", "a'b c") == "$env:X = 'a''b c'"


def test_profile_exports_stay_shell_lines(monkeypatch, capsys):
    """`eval "$(a4sx profile --exports)"` reads them, in Git Bash too: not a command a person types."""
    monkeypatch.setattr(amdx, "_effective_profile", lambda name=None: {"model": "sonnet's 4"})
    ns = types.SimpleNamespace(name=None, copy=None, force=False, set_default=None, delete=None,
                               set=None, header=None, flag=None, env=None, env_null=None, env_unset=None,
                               exports=True, effective=False)
    out = []
    for win in (False, True):
        _win(monkeypatch, win)
        assert amdx.cmd_profile(ns) == 0
        out.append(capsys.readouterr().out)
    assert out[0] == out[1] and "export LIB_MODEL=" + shlex.quote("sonnet's 4") in out[0]


def _bad_file(tmp_path) -> str:
    d = tmp_path / "my file's"
    d.mkdir(parents=True)
    return str(d)


def test_config_not_file_move(monkeypatch, tmp_path):
    path = _bad_file(tmp_path)
    _win(monkeypatch, False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._load_config(types.SimpleNamespace(config=path))
    assert f"`{_mv(path)}`" in str(e.value) and "Rename-Item" not in str(e.value)
    _win(monkeypatch, True)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._load_config(types.SimpleNamespace(config=path))
    assert f"`{_aside(path)}`" in str(e.value) and "mv --" not in str(e.value)


def test_session_not_file_move(monkeypatch, tmp_path, capsys):
    path = _bad_file(tmp_path)
    monkeypatch.setattr(amdx, "SESSION_FILE", path)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    _win(monkeypatch, False)
    with pytest.raises(SystemExit) as e:
        amdx._load_session()
    assert f"`{_mv(path)}`" in str(e.value) and "Rename-Item" not in str(e.value)
    _win(monkeypatch, True)
    with pytest.raises(SystemExit) as e:
        amdx._load_session()
    assert f"`{_aside(path)}`" in str(e.value) and "mv --" not in str(e.value)
    _win(monkeypatch, True)
    assert amdx.cmd_logout(types.SimpleNamespace()) == 1
    err = capsys.readouterr().err
    assert f"`{_aside(path)}`" in err and "mv --" not in err


def test_lib_not_file_move(monkeypatch, tmp_path, capsys):
    path = _bad_file(tmp_path)
    monkeypatch.setattr(amdx, "LIB_FILE", path)
    amdx._LIB_NOT_FILE_SAID.clear()
    _win(monkeypatch, False)
    amdx._load_lib()
    err = capsys.readouterr().err
    assert f"`{_mv(path)}`" in err and "Rename-Item" not in err
    amdx._LIB_NOT_FILE_SAID.clear()
    _win(monkeypatch, True)
    amdx._load_lib()
    err = capsys.readouterr().err
    assert f"`{_aside(path)}`" in err and "mv --" not in err


def test_local_profiles_moves(monkeypatch, tmp_path, capsys):
    path = _bad_file(tmp_path / "prof")
    monkeypatch.setattr(amdx, "_local_profiles_path", lambda a=None: path)
    amdx._LOCAL_PROFILES_SAID.clear()
    _win(monkeypatch, False)
    assert amdx._local_profiles(types.SimpleNamespace()) == {}
    err = capsys.readouterr().err
    assert f"`{_mv(path)}`" in err and "Rename-Item" not in err
    amdx._LOCAL_PROFILES_SAID.clear()
    _win(monkeypatch, True)
    assert amdx._local_profiles(types.SimpleNamespace()) == {}
    err = capsys.readouterr().err
    assert f"`{_aside(path)}`" in err and "mv --" not in err

    blocked = tmp_path / "not a dir"
    blocked.write_text("x")
    _win(monkeypatch, False)
    posix = str(amdx._a4sx_dir_refusal(str(blocked / "child"), PermissionError(13, "no")))
    assert f"`{_mv(str(blocked))}`" in posix
    _win(monkeypatch, True)
    win = str(amdx._a4sx_dir_refusal(str(blocked / "child"), PermissionError(13, "no")))
    assert f"`{_aside(str(blocked))}`" in win and "mv --" not in win

    folder = tmp_path / "real"
    folder.mkdir()
    _win(monkeypatch, True)
    left = str(amdx._a4sx_dir_refusal(str(folder / "child"), PermissionError(13, "no")))
    assert "chmod u+w --" in left and "Rename-Item" not in left and "icacls" not in left

    lock = tmp_path / "a lock"
    lock.mkdir()
    _win(monkeypatch, False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._a4sx_lock_open(str(lock))
    assert f"`{_mv(str(lock))}`" in str(e.value)
    _win(monkeypatch, True)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._a4sx_lock_open(str(lock))
    assert f"`{_aside(str(lock))}`" in str(e.value) and "mv --" not in str(e.value)

    _win(monkeypatch, True)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_read_for_update(path)
    assert f"`{_aside(path)}`" in str(e.value) and "mv --" not in str(e.value)
    _win(monkeypatch, False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_read_for_update(path)
    assert f"`{_mv(path)}`" in str(e.value) and "Rename-Item" not in str(e.value)


def test_overlay_mark_and_proxy_log_moves(monkeypatch, tmp_path):
    overlay = tmp_path / "overlay dir"
    overlay.mkdir()
    (overlay / amdx.IPC_OVERLAY_MARKER).mkdir()
    monkeypatch.setattr(amdx, "_ipc_secure_dir", lambda path, base: str(overlay))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path))
    _win(monkeypatch, False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay("cell", "aid", "short", str(tmp_path))
    assert f"`{_mv(str(overlay))}`" in str(e.value) and "Rename-Item" not in str(e.value)
    _win(monkeypatch, True)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay("cell", "aid", "short", str(tmp_path))
    assert f"`{_aside(str(overlay))}`" in str(e.value) and "mv --" not in str(e.value)

    log = tmp_path / "proxy log"
    log.mkdir()
    _win(monkeypatch, False)
    lines = amdx._ipc_proxy_not_started(OSError(1, "x"), str(log))
    assert f"`{_mv(str(log))}`" in lines[1] and "Rename-Item" not in lines[1]
    _win(monkeypatch, True)
    lines = amdx._ipc_proxy_not_started(OSError(1, "x"), str(log))
    assert f"`{_aside(str(log))}`" in lines[1] and "mv --" not in lines[1]


def test_cell_key_dir_file_removal(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "no-session"))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(tmp_path / "no-key"))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(tmp_path / "old"))
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(tmp_path / "root"))
    (tmp_path / "root").mkdir()
    p = str(tmp_path / "cell" / "my file's.dat")
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [("", "", p)])
    _win(monkeypatch, False)
    got = amdx._mesh_stored_credentials(None)
    assert len(got) == 1
    assert f"`rm -- {shlex.quote(p)}`" in got[0]
    assert "Delete" not in got[0] and "Remove-Item" not in got[0]
    _win(monkeypatch, True)
    got = amdx._mesh_stored_credentials(None)
    assert f"`[System.IO.File]::Delete('{amdx._ipc_ps_quote(p)}')`" in got[0]
    assert "rm --" not in got[0] and "Remove-Item" not in got[0] and "-Recurse" not in got[0]
