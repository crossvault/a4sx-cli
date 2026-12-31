"""Tests for the Windows Python `a4sx cell attach` Antigravity guard."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import pytest

import cli.amdx as amdx


MESH_ID = "msh_" + "a" * 32


def _make_args(**overrides) -> argparse.Namespace:
    base = {
        "mesh": None,
        "agent_as": None,
        "join": None,
        "target_pid": None,
        "target_session": None,
        "harness": None,
        "json": False,
        "cca_poll": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


@pytest.fixture
def win_env(monkeypatch, tmp_path):
    """Simulate Windows platform with isolated state/config dirs and clean harness env."""
    monkeypatch.setattr(sys, "platform", "win32")
    local_app = tmp_path / "AppData" / "Local"
    local_app.mkdir(parents=True)
    state_dir = tmp_path / "state"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    for k in (
        "ANTIGRAVITY_CONVERSATION_ID",
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "A4SX_HARNESS",
        "A4SX_CELL",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_cca_store_refusal", lambda: None)
    monkeypatch.setattr(amdx, "_login_tty", lambda: False)
    return local_app, state_dir


def _install_fake_native_exe(local_app: Path) -> Path:
    exe = local_app / "Programs" / "a4sx" / "native" / "a4sx.exe"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(b"MZ-stub")
    return exe


def test_win_agy_guard_native_exe_found_standard_path(win_env, monkeypatch, capsys):
    local_app, state_dir = win_env
    exe = _install_fake_native_exe(local_app)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = amdx.cmd_cell_attach(_make_args(mesh=MESH_ID, agent_as="my-cell", harness="agy-attach"))

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' cell attach --mesh {MESH_ID} --as my-cell --harness agy-attach"
    expected_msg = f"This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"
    assert out.err.strip() == f"{amdx.PROG}: {expected_msg}"
    assert out.out == ""


def test_win_agy_guard_native_exe_found_json_mode(win_env, monkeypatch, capsys):
    local_app, state_dir = win_env
    exe = _install_fake_native_exe(local_app)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = amdx.cmd_cell_attach(_make_args(agent_as="alpha", harness="agy-attach", json=True))

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    assert out.err == ""
    payload = json.loads(out.out)
    expected_cmd = f"& '{exe}' cell attach --as alpha --harness agy-attach --json"
    assert payload == {
        "v": 1,
        "state": "failed",
        "say": [f"This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"],
    }


def test_win_agy_guard_path_with_spaces_and_args_with_spaces(win_env, monkeypatch, capsys, tmp_path):
    _, state_dir = win_env
    spaced_local = tmp_path / "Jane Doe" / "AppData" / "Local"
    exe = _install_fake_native_exe(spaced_local)
    monkeypatch.setenv("LOCALAPPDATA", str(spaced_local))
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)

    # Space in native exe path AND space in --harness / --target-session values
    rc = amdx.cmd_cell_attach(
        _make_args(
            mesh=MESH_ID,
            agent_as="my-cell",
            target_session="sess with space",
            harness=" agy-attach ",
        )
    )

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = (
        f"& '{exe}' cell attach --mesh {MESH_ID} --as my-cell "
        f"--target-session 'sess with space' --harness ' agy-attach '"
    )
    assert out.err.strip() == f"{amdx.PROG}: This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"


def test_win_agy_guard_powershell_quoting_windows_path_and_single_quotes(win_env, monkeypatch, capsys):
    win_path = r"C:\Users\Jane O'Brien\AppData\Local\Programs\a4sx\native\a4sx.exe"
    monkeypatch.setattr(amdx, "_cca_win_native_exe", lambda: win_path)

    rc = amdx.cmd_cell_attach(_make_args(agent_as="cell-1", harness="antigravity"))
    assert rc == 1
    out = capsys.readouterr()
    expected_cmd = (
        r"& 'C:\Users\Jane O''Brien\AppData\Local\Programs\a4sx\native\a4sx.exe' "
        "cell attach --as cell-1 --harness antigravity"
    )
    assert out.err.strip() == f"{amdx.PROG}: This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"

    # Direct check on injection-prone arg tokens
    cmd = amdx._cca_win_agy_command(
        r"C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe",
        _make_args(agent_as="foo; calc.exe", target_session="a'b $env:TEMP"),
    )
    assert cmd == (
        r"& 'C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe' "
        "cell attach --as 'foo; calc.exe' --target-session 'a''b $env:TEMP'"
    )


def test_win_agy_guard_native_exe_not_found(win_env, monkeypatch, capsys):
    _, state_dir = win_env
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = amdx.cmd_cell_attach(_make_args(agent_as="foo", harness="agy-attach"))

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    assert out.err.strip() == (
        f"{amdx.PROG}: This a4sx can't attach an Antigravity chat. "
        'That needs the a4sx desktop app. In the app, turn on "a4sx starts when you sign in" and click "Install a4sx". Then run this again.'
    )


def test_win_agy_guard_ignores_directory_for_native_exe(win_env, capsys):
    local_app, _ = win_env
    native_dir = local_app / "Programs" / "a4sx" / "native"
    native_dir.mkdir(parents=True)
    exe_path = native_dir / "a4sx.exe"
    exe_path.mkdir()

    assert amdx._cca_win_native_exe() is None
    rc = amdx.cmd_cell_attach(_make_args(harness="agy-attach"))
    assert rc == 1
    assert "That needs the a4sx desktop app" in capsys.readouterr().err


def test_win_agy_guard_ignores_symlink_for_native_exe(win_env, capsys, tmp_path):
    local_app, _ = win_env
    native_dir = local_app / "Programs" / "a4sx" / "native"
    native_dir.mkdir(parents=True)
    exe_path = native_dir / "a4sx.exe"
    real_target = tmp_path / "other.exe"
    real_target.write_bytes(b"MZ")
    try:
        os.symlink(real_target, exe_path)
    except OSError as e:
        pytest.skip(f"symlink not permitted: {e}")

    assert amdx._cca_win_native_exe() is None
    rc = amdx.cmd_cell_attach(_make_args(harness="agy-attach"))
    assert rc == 1
    assert "That needs the a4sx desktop app" in capsys.readouterr().err


@pytest.mark.parametrize("alias", ["agy-attach", "AGY-ATTACH", "antigravity", "Antigravity", "agy", "AGY"])
def test_win_agy_guard_triggers_on_all_harness_aliases(win_env, monkeypatch, capsys, alias):
    local_app, _ = win_env
    exe = _install_fake_native_exe(local_app)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)

    rc = amdx.cmd_cell_attach(_make_args(harness=alias))

    assert rc == 1
    assert not restart_called
    out = capsys.readouterr()
    assert f"Run this instead: & '{exe}' cell attach --harness {alias}" in out.err


def test_win_agy_guard_triggers_via_env_before_restart(win_env, monkeypatch, capsys):
    local_app, state_dir = win_env
    exe = _install_fake_native_exe(local_app)
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-abc-123")
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)

    # Bare `cell attach --as foo` without --harness MUST bypass _cell_attach_restart!
    rc = amdx.cmd_cell_attach(_make_args(agent_as="foo"))

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' cell attach --as foo"
    assert out.err.strip() == f"{amdx.PROG}: This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"


def test_claude_code_chat_unaffected_without_agy_env(win_env, monkeypatch):
    local_app, _ = win_env
    _install_fake_native_exe(local_app)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda a, name, want_mesh: restart_called.append(name) or 0)

    rc = amdx.cmd_cell_attach(_make_args(agent_as="foo"))

    assert rc == 0
    assert restart_called == ["foo"]


def test_claude_code_chat_unaffected_with_agy_env_when_claude_ancestor_present(win_env, monkeypatch, capsys):
    local_app, _ = win_env
    _install_fake_native_exe(local_app)
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-inherited")
    # Verified Claude Code ancestor above this process -> guard MUST NOT fire
    monkeypatch.setattr(amdx, "_cca_host", lambda: (4242, "1000"))
    # Stop right after host check via _cell_attach_too_long so we don't touch real state
    monkeypatch.setattr(amdx, "_cell_attach_too_long", lambda: "sentinel-claude-path")

    rc = amdx.cmd_cell_attach(_make_args())

    assert rc == 1
    err = capsys.readouterr().err
    assert "sentinel-claude-path" in err
    assert "Antigravity" not in err


@pytest.mark.parametrize("env_key,env_val", [("CLAUDECODE", "1"), ("CLAUDE_CODE_ENTRYPOINT", "cli")])
def test_claude_code_chat_unaffected_with_agy_env_when_claude_env_present(
    win_env, monkeypatch, capsys, env_key, env_val
):
    local_app, _ = win_env
    _install_fake_native_exe(local_app)
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-inherited")
    monkeypatch.setenv(env_key, env_val)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = amdx.cmd_cell_attach(_make_args())

    assert rc == 1
    err = capsys.readouterr().err
    assert amdx.CELL_ATTACH_TEXT_NO_SESSION in err
    assert "Antigravity" not in err


def test_claude_code_target_pid_and_claude_harness_unaffected_with_agy_env(win_env, monkeypatch, capsys):
    local_app, _ = win_env
    _install_fake_native_exe(local_app)
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-inherited")
    target_calls = []
    monkeypatch.setattr(
        amdx,
        "_cell_attach_target_run",
        lambda a, name, want_mesh, join: target_calls.append((a.target_pid, a.harness)) or 0,
    )

    rc1 = amdx.cmd_cell_attach(_make_args(target_pid="1234", harness="claude-attach"))
    rc2 = amdx.cmd_cell_attach(_make_args(target_pid="5678"))
    rc3 = amdx.cmd_cell_attach(_make_args(harness="claude-attach"))

    assert rc1 == 0
    assert rc2 == 0
    assert target_calls == [("1234", "claude-attach"), ("5678", None)]
    assert rc3 == 1
    err = capsys.readouterr().err
    assert amdx.CELL_ATTACH_TEXT_HARNESS_REQUIRES_TARGET in err
    assert "Antigravity" not in err


def test_non_windows_platform_unaffected(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-linux")
    monkeypatch.setattr(amdx, "_cca_store_refusal", lambda: None)
    monkeypatch.setattr(amdx, "_login_tty", lambda: False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc_harness = amdx.cmd_cell_attach(_make_args(harness="agy-attach"))
    assert rc_harness == 1
    assert amdx.CELL_ATTACH_TEXT_HARNESS_REQUIRES_TARGET in capsys.readouterr().err

    rc_env = amdx.cmd_cell_attach(_make_args())
    assert rc_env == 1
    assert amdx.CELL_ATTACH_TEXT_NO_SESSION in capsys.readouterr().err


# ---- Real CLI-parser end-to-end tests (`amdx.main()` with real argparse) -------------------------------------------


def _run_main(monkeypatch, tmp_path: Path, argv: list[str]) -> int:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(amdx, "PROG", amdx.PROG)
    monkeypatch.setattr(amdx, "CFG_DIR", amdx.CFG_DIR)
    monkeypatch.setattr(amdx, "_win_store_reexec", lambda: None)
    monkeypatch.setattr(amdx, "pf_win_utf8_stdio", lambda: None)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    return amdx.main()


def test_cli_main_cell_attach_conversation_win_native_found(win_env, monkeypatch, capsys, tmp_path):
    local_app, state_dir = win_env
    exe = _install_fake_native_exe(local_app)
    restart_called = []
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_called.append(True) or 0)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--harness", "agy-attach", "--conversation", "conv-abc-123", "--as", "mycell"],
    )

    assert rc == 1
    assert not restart_called
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' cell attach --as mycell --harness agy-attach --conversation conv-abc-123"
    assert out.err.strip() == f"a4sx: This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"
    assert out.out == ""


def test_cli_main_cell_attach_conversation_win_path_with_space(win_env, monkeypatch, capsys, tmp_path):
    _, state_dir = win_env
    spaced_local = tmp_path / "Jane Doe" / "AppData" / "Local"
    exe = _install_fake_native_exe(spaced_local)
    monkeypatch.setenv("LOCALAPPDATA", str(spaced_local))

    rc = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--harness", "agy-attach", "--conversation", "conv-abc-123", "--as", "mycell"],
    )

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' cell attach --as mycell --harness agy-attach --conversation conv-abc-123"
    assert out.err.strip() == f"a4sx: This a4sx can't attach an Antigravity chat. Run this instead: {expected_cmd}"


def test_cli_main_cell_attach_conversation_win_native_not_found(win_env, monkeypatch, capsys, tmp_path):
    _, state_dir = win_env

    rc = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--harness", "agy-attach", "--conversation", "conv-abc-123", "--as", "mycell"],
    )

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    assert out.err.strip() == (
        "a4sx: This a4sx can't attach an Antigravity chat. "
        'That needs the a4sx desktop app. In the app, turn on "a4sx starts when you sign in" and click "Install a4sx". Then run this again.'
    )


def test_cli_main_cell_attach_conversation_hidden_from_help(win_env, monkeypatch, capsys, tmp_path):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, tmp_path, ["cell", "attach", "--help"])
    assert exc.value.code == 0
    assert "--conversation" not in capsys.readouterr().out


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_DIRECTORY test; covered on Linux")
def test_cli_main_cell_attach_conversation_refused_on_non_windows(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(sys, "platform", "linux")
    state_dir = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-abc-123")
    monkeypatch.setattr(amdx, "_cca_store_refusal", lambda: None)
    monkeypatch.setattr(amdx, "_login_tty", lambda: False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)

    rc = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--harness", "agy-attach", "--conversation", "conv-abc-123", "--as", "mycell"],
    )

    assert rc == 2
    assert not state_dir.exists()
    err = capsys.readouterr().err
    assert "--conversation" in err
    assert "Antigravity" not in err


def test_cli_main_cell_attach_conversation_refused_for_claude_code_on_windows(win_env, monkeypatch, capsys, tmp_path):
    local_app, state_dir = win_env
    _install_fake_native_exe(local_app)
    target_calls = []
    restart_calls = []
    monkeypatch.setattr(amdx, "_cell_attach_target_run", lambda *a, **kw: target_calls.append(True) or 0)
    monkeypatch.setattr(amdx, "_cell_attach_restart", lambda *a, **kw: restart_calls.append(True) or 0)
    monkeypatch.setattr(amdx, "_cca_host", lambda: (4242, "1000"))

    rc1 = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--harness", "claude-attach", "--conversation", "conv-abc-123", "--target-pid", "1234"],
    )
    assert rc1 == 2
    assert not target_calls
    assert "--conversation" in capsys.readouterr().err

    rc2 = _run_main(
        monkeypatch,
        tmp_path,
        ["cell", "attach", "--conversation", "conv-abc-123", "--as", "mycell"],
    )
    assert rc2 == 2
    assert not restart_calls
    assert not state_dir.exists()
    assert "--conversation" in capsys.readouterr().err


@pytest.mark.parametrize("subcmd", ["install", "uninstall", "status"])
@pytest.mark.parametrize("alias", ["antigravity", "Antigravity", "agy", "AGY", "agy-attach", "AGY-ATTACH"])
def test_cli_main_plugin_win_agy_native_found(win_env, monkeypatch, capsys, tmp_path, subcmd, alias):
    local_app, state_dir = win_env
    exe = _install_fake_native_exe(local_app)

    rc = _run_main(monkeypatch, tmp_path, ["plugin", subcmd, alias])

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' plugin {subcmd} {alias}"
    assert out.err.strip() == f"a4sx: This a4sx can't set up Antigravity. Run this instead: {expected_cmd}"
    assert out.out == ""


@pytest.mark.parametrize("subcmd", ["install", "uninstall", "status"])
def test_cli_main_plugin_win_agy_path_with_space(win_env, monkeypatch, capsys, tmp_path, subcmd):
    _, state_dir = win_env
    spaced_local = tmp_path / "Jane Doe" / "AppData" / "Local"
    exe = _install_fake_native_exe(spaced_local)
    monkeypatch.setenv("LOCALAPPDATA", str(spaced_local))

    rc = _run_main(monkeypatch, tmp_path, ["plugin", subcmd, "antigravity"])

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    expected_cmd = f"& '{exe}' plugin {subcmd} antigravity"
    assert out.err.strip() == f"a4sx: This a4sx can't set up Antigravity. Run this instead: {expected_cmd}"


@pytest.mark.parametrize("subcmd", ["install", "uninstall", "status"])
def test_cli_main_plugin_win_agy_native_not_found(win_env, monkeypatch, capsys, tmp_path, subcmd):
    _, state_dir = win_env

    rc = _run_main(monkeypatch, tmp_path, ["plugin", subcmd, "antigravity"])

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    assert out.err.strip() == (
        "a4sx: This a4sx can't set up Antigravity. "
        'That needs the a4sx desktop app. In the app, turn on "a4sx starts when you sign in" and click "Install a4sx". Then run this again.'
    )


def test_cli_main_plugin_install_claude_code_unaffected_on_windows(win_env, monkeypatch, tmp_path):
    local_app, _ = win_env
    _install_fake_native_exe(local_app)
    install_called = []
    monkeypatch.setattr(amdx, "_cc_plugin_install", lambda: install_called.append(True) or 0)

    rc = _run_main(monkeypatch, tmp_path, ["plugin", "install", "claude-code"])

    assert rc == 0
    assert install_called == [True]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_DIRECTORY test; covered on Linux")
@pytest.mark.parametrize("subcmd", ["install", "uninstall", "status"])
def test_cli_main_plugin_antigravity_non_windows_unaffected(monkeypatch, capsys, tmp_path, subcmd):
    monkeypatch.setattr(sys, "platform", "linux")
    state_dir = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    monkeypatch.setattr(amdx, "_cca_store_refusal", lambda: None)

    rc = _run_main(monkeypatch, tmp_path, ["plugin", subcmd, "antigravity"])

    assert rc == 2
    assert not state_dir.exists()
    err = capsys.readouterr().err
    assert "Antigravity" not in err


@pytest.mark.parametrize("q", ["\u2018", "\u2019", "\u201a", "\u201b"])
def test_cca_ps_quote_and_arg_double_curly_single_quotes(q):
    token = f"O{q}Brien"
    expected = f"'O{q}{q}Brien'"
    assert amdx._cca_ps_quote(token) == expected
    assert amdx._cca_ps_arg(token) == expected


def test_cli_main_plugin_win_agy_path_with_curly_apostrophe(win_env, monkeypatch, capsys, tmp_path):
    _, state_dir = win_env
    curly_local = tmp_path / "O\u2019Brien" / "AppData" / "Local"
    exe = _install_fake_native_exe(curly_local)
    monkeypatch.setenv("LOCALAPPDATA", str(curly_local))

    rc = _run_main(monkeypatch, tmp_path, ["plugin", "install", "antigravity"])

    assert rc == 1
    assert not state_dir.exists()
    out = capsys.readouterr()
    escaped_exe = str(exe).replace("\u2019", "\u2019\u2019")
    expected_cmd = f"& '{escaped_exe}' plugin install antigravity"
    assert out.err.strip() == f"a4sx: This a4sx can't set up Antigravity. Run this instead: {expected_cmd}"
