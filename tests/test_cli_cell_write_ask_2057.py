"""CLI 0.30.5 (#2057); CLI 1.0.3 flipped the default to off: a session that takes peers' messages without asking
(--auto-allow-ipc-messages or ipc.auto_allow_messages) gets a PreToolUse hook in the a4sx settings layer ONLY when
explicitly opted in via `ipc.auto_allow_writes_outside_cwd false`. Missing or `true` adds no write-ask hook at all.
Without auto-allow nothing changes. The hook itself runs here for real, with the CLI's interpreter, on sample
PreToolUse events. Temp dirs only."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess

import pytest

from tests.test_local_mode_p2_launch import PROF, _ns, _wire, amdx, env  # noqa: F401
from tests.test_cli_auto_allow_ipc_messages import _cfg_set, _layer, _write_cfg


def test_version():
    assert amdx.__version__ == "1.1.0"


def _settings(env, **kw) -> dict:
    overlay = env["tmp"] / "ov"
    overlay.mkdir(exist_ok=True)
    return json.loads(open(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 1, "s", False, **kw)).read())


def test_hook_present_only_when_auto_allow_and_explicit_false(env, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    # Without auto-allow: never any write-ask hook (missing, True, or False).
    assert "hooks" not in _settings(env, cwd=str(work))
    assert "hooks" not in _settings(env, cwd=str(work), cfg={"ipc": {"auto_allow_writes_outside_cwd": False}})
    assert "hooks" not in _settings(env, cwd=str(work), cfg={"ipc": {"auto_allow_writes_outside_cwd": True}})
    # With auto-allow: default (missing) and explicit True produce NO write-ask hook at all.
    s_default = _settings(env, cwd=str(work), auto_allow_messages=True)
    assert "hooks" not in s_default and s_default["crossSessionInbound"] == "accept"
    s_empty_ipc = _settings(env, cwd=str(work), auto_allow_messages=True, cfg={"ipc": {}})
    assert "hooks" not in s_empty_ipc and s_empty_ipc["crossSessionInbound"] == "accept"
    s_true = _settings(env, cwd=str(work), auto_allow_messages=True,
                       cfg={"ipc": {"auto_allow_writes_outside_cwd": True}})
    assert "hooks" not in s_true and s_true["crossSessionInbound"] == "accept"
    # With auto-allow and explicit False: write-ask hook IS installed.
    s = _settings(env, cwd=str(work), auto_allow_messages=True,
                  cfg={"ipc": {"auto_allow_writes_outside_cwd": False}})
    (entry,) = s["hooks"]["PreToolUse"]
    assert entry["matcher"] == "Write|Edit|MultiEdit|NotebookEdit"
    (h,) = entry["hooks"]
    assert h["type"] == "command"
    import shlex
    argv = shlex.split(h["command"])
    assert argv[:3] == [amdx.sys.executable, "-I", "-c"] and argv[4] == str(work.resolve())


def test_the_working_directory_is_the_resolved_cwd(env, tmp_path):
    real = tmp_path / "real-work"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    s = _settings(env, cwd=str(tmp_path / "link"), auto_allow_messages=True,
                  cfg={"ipc": {"auto_allow_writes_outside_cwd": False}})
    assert str(real) in s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]


def test_writes_asked_matrix_and_non_bool_rejected(env, tmp_path):
    # Missing, True, and non-bool values never enable the hook; only explicit False with auto_allow_messages=True does.
    for cfg in (None, {}, {"ipc": {}}, {"ipc": {"auto_allow_writes_outside_cwd": True}},
                {"ipc": {"auto_allow_writes_outside_cwd": None}},
                {"ipc": {"auto_allow_writes_outside_cwd": 0}},
                {"ipc": {"auto_allow_writes_outside_cwd": "false"}}):
        assert amdx._ipc_writes_asked(True, cfg) is False
        assert amdx._ipc_writes_asked(False, cfg) is False
    cfg_false = {"ipc": {"auto_allow_writes_outside_cwd": False}}
    assert amdx._ipc_writes_asked(True, cfg_false) is True
    assert amdx._ipc_writes_asked(False, cfg_false) is False
    s = _settings(env, cwd=str(tmp_path), auto_allow_messages=True, cfg=cfg_false)
    assert "hooks" in s and s["crossSessionInbound"] == "accept"


def _hook_cmd(env, cwd) -> str:
    return _settings(env, cwd=str(cwd), auto_allow_messages=True,
                     cfg={"ipc": {"auto_allow_writes_outside_cwd": False}})["hooks"]["PreToolUse"][0]["hooks"][0]["command"]


def _run_hook(env, cwd, event, cmd=None) -> str:
    cmd = cmd or _hook_cmd(env, cwd)   # as Claude Code runs it: through a POSIX shell
    r = subprocess.run(["/bin/sh", "-c", cmd], input=event if isinstance(event, str) else json.dumps(event),
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def _asks(out: str) -> bool:
    if not out:
        return False
    d = json.loads(out)["hookSpecificOutput"]
    assert d["hookEventName"] == "PreToolUse"
    assert d["permissionDecisionReason"].startswith("a4sx: this session takes peers' messages without asking you")
    return d["permissionDecision"] == "ask"


@pytest.mark.parametrize("tool,key", [("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"),
                                      ("NotebookEdit", "notebook_path")])
def test_outside_asks_inside_does_not(env, tmp_path, tool, key):
    work = tmp_path / "work"
    (work / "sub").mkdir(parents=True)
    ev = lambda p: {"tool_name": tool, "cwd": str(work), "tool_input": {key: str(p)}}  # noqa: E731
    assert not _asks(_run_hook(env, work, ev(work / "sub" / "new.txt")))
    assert not _asks(_run_hook(env, work, ev(work / "a.txt")))
    assert _asks(_run_hook(env, work, ev(tmp_path / "elsewhere.txt")))
    assert _asks(_run_hook(env, work, ev(tmp_path / "work-sibling" / "x")))   # a name that only starts the same
    assert _asks(_run_hook(env, work, ev(work / ".." / "x")))
    assert _asks(_run_hook(env, work, ev("~/.config/hypr/x.conf")))


def test_a_relative_path_is_taken_from_the_events_cwd(env, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    assert not _asks(_run_hook(env, work, {"cwd": str(work), "tool_input": {"file_path": "x.txt"}}))
    assert _asks(_run_hook(env, work, {"cwd": str(tmp_path), "tool_input": {"file_path": "x.txt"}}))


def test_a_link_inside_that_leads_outside_asks(env, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (tmp_path / "out").mkdir()
    (work / "door").symlink_to(tmp_path / "out")
    assert _asks(_run_hook(env, work, {"cwd": str(work), "tool_input": {"file_path": str(work / "door" / "x")}}))


def test_garbage_asks_and_no_path_gives_no_answer(env, tmp_path):
    assert _asks(_run_hook(env, tmp_path, "{not json"))
    assert _run_hook(env, tmp_path, {"cwd": str(tmp_path), "tool_input": {}}) == ""


def test_launch_line_and_layer(monkeypatch, env, capsys):
    # Default (missing key) with auto-allow: no write-ask hook and no start write-ask notice.
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", auto_allow_ipc_messages=True)) == 9
    assert "hooks" not in _layer(calls)
    assert "Write and Edit outside" not in capsys.readouterr().err
    # Explicit ipc.auto_allow_writes_outside_cwd=false with auto-allow: hook AND start notice appear.
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_messages": True, "auto_allow_writes_outside_cwd": False})
    assert amdx.cmd_launch(_ns()) == 9
    assert "PreToolUse" in _layer(calls)["hooks"]
    err = capsys.readouterr().err
    want = (f"a4sx: Write and Edit outside {amdx._tilde(os.path.realpath(os.getcwd()))} ask you first, as this "
            "session takes peers' messages without asking (`a4sx config set ipc.auto_allow_writes_outside_cwd true` "
            "turns that off). Shell commands (Bash) are not covered.")
    assert want in err


def test_no_line_and_no_hook_without_auto_allow_or_when_default_or_true(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    assert "hooks" not in _layer(calls)
    assert "ask you first" not in capsys.readouterr().err
    # Explicit false without auto-allow: still no hook and no start line.
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_writes_outside_cwd": False})
    assert amdx.cmd_launch(_ns()) == 9
    assert "hooks" not in _layer(calls)
    assert "ask you first" not in capsys.readouterr().err
    # Explicit true with auto-allow: no hook and no start line.
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_messages": True, "auto_allow_writes_outside_cwd": True})
    assert amdx.cmd_launch(_ns()) == 9
    assert "hooks" not in _layer(calls)
    assert "ask you first" not in capsys.readouterr().err


def test_config_key_is_a_settable_bool(env, capsys):
    path = env["tmp"] / "c.json"
    assert _cfg_set("ipc.auto_allow_writes_outside_cwd", "maybe", path) == 2
    assert _cfg_set("ipc.auto_allow_writes_outside_cwd", "true", path) == 0
    assert json.loads(path.read_text())["ipc"]["auto_allow_writes_outside_cwd"] is True
    err_true = capsys.readouterr().err
    assert ("sessions that take peers' messages without asking write outside their folder as Claude Code's "
            "permission mode allows, without an extra ask (the default). a4sx config set "
            "ipc.auto_allow_writes_outside_cwd false turns the ask on.") in err_true
    assert _cfg_set("ipc.auto_allow_writes_outside_cwd", "false", path) == 0
    assert json.loads(path.read_text())["ipc"]["auto_allow_writes_outside_cwd"] is False
    err_false = capsys.readouterr().err
    assert ("sessions that take peers' messages without asking now ask you before Write or Edit outside "
            "their folder. Nobody can answer in a cell that runs unattended.") in err_false
    for bad in ("yes", "false", 0, 1, None, []):
        with pytest.raises(amdx.ConfigError, match="true or false"):
            amdx._validate_config({"version": 1, "ipc": {"auto_allow_writes_outside_cwd": bad}})
    assert amdx._validate_config({"version": 1, "ipc": {"auto_allow_writes_outside_cwd": True}})["ipc"][
        "auto_allow_writes_outside_cwd"] is True
    assert amdx._validate_config({"version": 1, "ipc": {"auto_allow_writes_outside_cwd": False}})["ipc"][
        "auto_allow_writes_outside_cwd"] is False


def test_a_missing_interpreter_fails_closed(env, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    cmd = _hook_cmd(env, work).replace(amdx.shlex.quote(amdx.sys.executable), str(tmp_path / "gone" / "python3"), 1)
    assert str(tmp_path / "gone") in cmd
    ev = {"cwd": str(work), "tool_input": {"file_path": str(work / "a.txt")}}
    assert _asks(_run_hook(env, work, ev, cmd))   # even inside: nothing could check it


def test_started_in_home_its_dotfiles_and_dot_folders_are_outside(env, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    ev = lambda p: {"cwd": str(home), "tool_input": {"file_path": str(p)}}  # noqa: E731
    for p in (home / ".config" / "hypr" / "x.conf", home / ".bashrc", home / ".ssh" / "authorized_keys",
              home / ".claude" / "settings.json", home / "bin" / "x", home / ".local" / "bin" / "x",
              home / "Library" / "LaunchAgents" / "x.plist"):
        assert _asks(_run_hook(env, home, ev(p))), p
    for p in (home / "proj" / "x.py", home / "proj" / ".env", home / "notes.txt", home / "binder" / "x",
              home / "Library" / "Fonts" / "x", home / "proj" / "bin" / "x"):
        assert not _asks(_run_hook(env, home, ev(p))), p


def test_a_dot_folder_is_inside_when_started_elsewhere(env, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    work = tmp_path / "work"
    work.mkdir()
    assert not _asks(_run_hook(env, work, {"cwd": str(work), "tool_input": {"file_path": str(work / ".github" / "x")}}))


@pytest.mark.parametrize("platform,asks", [("darwin", True), ("win32", True), ("linux", False)])
def test_the_home_check_ignores_case_on_macos_and_windows(env, tmp_path, monkeypatch, platform, asks):
    """A case-insensitive file system: ~/library/launchagents/x.plist IS ~/Library/LaunchAgents/x.plist."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    real = os.path.realpath(home)
    code = f"import sys;sys.platform={platform!r}\n" + amdx._IPC_WRITE_HOOK_PY   # the hook as it runs on `platform`
    ev = lambda p: json.dumps({"cwd": real, "tool_input": {"file_path": str(p)}})  # noqa: E731
    run = lambda p: subprocess.run([amdx.sys.executable, "-I", "-c", code, real, "a4sx: reason", real],  # noqa: E731
                                   input=ev(p), capture_output=True, text=True, timeout=30).stdout.strip()
    for p in (home / "library" / "launchagents" / "x.plist", home / "LIBRARY" / "LaunchAgents" / "y.plist",
              home / "BIN" / "x"):
        assert bool(run(p)) is asks, p
    assert run(home / "Library" / "LaunchAgents" / "x.plist")   # the exact spelling asks everywhere
    assert run(home / "library" / "fonts" / "x") == ""          # only LaunchAgents, in any case
