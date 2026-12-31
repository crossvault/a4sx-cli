"""Focused tests for Wave 10 Windows path casing and cross-drive fixes in cli/amdx.py."""
from __future__ import annotations

import os
import pathlib
import stat
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_path_case_wave10", cache=False)


def _swap_case(s: str) -> str:
    return "".join(c.lower() if c.isupper() else c.upper() for c in s)


def test_runtime_version_of_case_insensitive_and_trailing_sep(monkeypatch):
    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower().replace("/", "\\"))
    monkeypatch.setattr(amdx.os.path, "abspath", lambda p: p)
    monkeypatch.setattr(amdx.os.path, "realpath", lambda p: p)
    monkeypatch.setattr(amdx.os, "sep", "\\")
    root = r"C:\Users\Alice\AppData\Local\a4sx\runtime"
    ver = "3.12.10+20261201"
    exe = rf"c:\users\alice\appdata\local\a4sx\runtime\{ver}\python.exe"
    assert amdx._runtime_version_of(root, exe) == ver
    assert amdx._runtime_version_of(root + "\\", exe) == ver
    assert amdx._runtime_version_of(root, rf"C:\Users\Alice\AppData\Local\a4sx\runtime2\{ver}\python.exe") is None


def test_read_provision_token_cwd_check_case_insensitive(monkeypatch, tmp_path):
    cwd_dir = tmp_path / "WorkProj"
    cwd_dir.mkdir()
    tok = cwd_dir / "provision.tok"
    tok.write_text("tok_" + "a" * 32 + "\n", encoding="utf-8")

    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower())
    monkeypatch.setattr(amdx.os, "getcwd", lambda: str(cwd_dir).upper())
    monkeypatch.setattr(amdx.os.path, "realpath", lambda p: str(p))

    with pytest.raises(SystemExit) as exc:
        amdx._read_provision_token(str(tok).lower(), cwd_check=True, follow=True, deploy=False)
    assert str(exc.value) == amdx.MESH_TEXT_PROVISION_IN_CWD.format(
        prog=amdx.PROG, cwd=amdx._mesh_clean(amdx._tilde(str(cwd_dir).upper()), 200)
    )


def test_vscode_read_cross_drive_raises_config_error(monkeypatch, tmp_path):
    target_dir = tmp_path / "Code" / "User"
    target_dir.mkdir(parents=True)
    settings = target_dir / "settings.json"
    settings.write_text("{}", encoding="utf-8")

    def _boom_relpath(_p, _base):
        raise ValueError("path is on mount 'D:', start on mount 'C:'")

    monkeypatch.setattr(amdx.os.path, "relpath", _boom_relpath)
    monkeypatch.setattr(amdx.os.path, "expanduser", lambda p: str(tmp_path) if p == "~" else p)
    monkeypatch.setattr(amdx, "_vscode_settings_base", lambda: str(tmp_path / "OtherBase"))
    monkeypatch.setattr(amdx, "_vscode_mine", lambda _p, _st: True)
    monkeypatch.setattr(amdx, "_pf_reparse", lambda _st: False)

    with pytest.raises(amdx.ConfigError) as exc:
        amdx._vscode_read(str(settings), "VS Code", "ws://127.0.0.1:1234")
    assert "settings" in str(exc.value).lower() or "link" in str(exc.value).lower()


def test_vscode_read_case_insensitive_home_anchor(monkeypatch, tmp_path):
    home = tmp_path / "Users" / "Alice"
    cfg_dir = home / "AppData" / "Roaming" / "Code" / "User"
    cfg_dir.mkdir(parents=True)
    settings = cfg_dir / "settings.json"
    settings.write_text("{}", encoding="utf-8")

    seen_bases: list[str] = []
    real_relpath = os.path.relpath

    real_lstat = os.lstat
    real_open = open
    real_by_lower = {}
    cur = settings
    while True:
        real_by_lower[str(cur).lower()] = str(cur)
        if cur == tmp_path or cur.parent == cur:
            break
        cur = cur.parent

    def _ci_resolve(path):
        return real_by_lower.get(str(path).lower(), path)

    def _spy_relpath(p, base):
        seen_bases.append(base)
        return real_relpath(_ci_resolve(p), _ci_resolve(base))

    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower())
    monkeypatch.setattr(amdx.os.path, "relpath", _spy_relpath)
    monkeypatch.setattr(amdx.os, "lstat", lambda p: real_lstat(_ci_resolve(p)))
    monkeypatch.setattr(amdx.os.path, "expanduser", lambda p: str(home).upper() if p == "~" else p)
    monkeypatch.setattr(amdx, "_vscode_settings_base", lambda: str(tmp_path / "WrongBase"))
    monkeypatch.setattr(amdx, "_vscode_mine", lambda _p, _st: True)
    monkeypatch.setattr(amdx, "_pf_reparse", lambda _st: False)

    text, before, _dkey = amdx._vscode_read(str(settings), "VS Code", "ws://127.0.0.1:1234")
    assert text == "{}"
    assert before is not None
    assert seen_bases == [str(home).upper()]


def test_deploy_chain_real_case_insensitive(monkeypatch, tmp_path):
    root = tmp_path / "StateRoot"
    sub = root / "agents" / "cell1"
    sub.mkdir(parents=True)

    real_lstat = os.lstat
    real_relpath = os.path.relpath
    real_by_lower = {}
    cur = sub
    while True:
        real_by_lower[str(cur).lower()] = str(cur)
        if cur == tmp_path or cur.parent == cur:
            break
        cur = cur.parent

    def _ci_resolve(path):
        return real_by_lower.get(str(path).lower(), path)

    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower())
    monkeypatch.setattr(amdx.os, "lstat", lambda p: real_lstat(_ci_resolve(p)))
    monkeypatch.setattr(amdx.os.path, "relpath", lambda p, base: real_relpath(_ci_resolve(p), _ci_resolve(base)))
    assert amdx._deploy_chain_real(str(sub).upper(), str(root).lower()) is True
    assert amdx._deploy_chain_real(str(root).upper(), str(root).lower()) is True
    assert amdx._deploy_chain_real(str(tmp_path / "StateRoot2" / "x"), str(root)) is False


def test_in_a4sx_dirs_case_insensitive(monkeypatch, tmp_path):
    cfg = tmp_path / "Config" / "a4sx"
    state = tmp_path / "State"
    inside_cfg = cfg / "mesh" / "cell.json"
    inside_state = state / "a4sx" / "agents" / "cell1"
    inside_cfg.parent.mkdir(parents=True)
    inside_state.mkdir(parents=True)
    inside_cfg.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(state))
    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower())

    assert amdx._in_a4sx_dirs(str(inside_cfg).upper()) is True
    assert amdx._in_a4sx_dirs(str(inside_state).upper()) is True
    assert amdx._in_a4sx_dirs(str(tmp_path / "Config" / "a4sx2" / "x")) is False
