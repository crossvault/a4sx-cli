"""Regression tests for Windows compatibility when POSIX `pwd`/`grp` modules are unavailable."""

import os
import sys

import pytest

from cli import amdx


def _make_signin_dir(tmp_path):
    """Create a valid 0700 sign-in folder with .gemini/antigravity-cli/oauth_creds.json (0600)."""
    home = tmp_path / "signin"
    home.mkdir(mode=0o700)
    os.chmod(home, 0o700)
    gem = home / ".gemini"
    gem.mkdir(mode=0o755)
    os.chmod(gem, 0o755)
    app = gem / amdx.AGY_OWN_APP_DATA_DIR
    app.mkdir(mode=0o755)
    os.chmod(app, 0o755)
    tok = app / amdx.AGY_OWN_TOKEN_FILE
    tok.write_text("{}", encoding="utf-8")
    os.chmod(tok, 0o600)
    return home


def test_agy_own_home_scan_succeeds_without_pwd_or_grp(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "pwd", None)
    monkeypatch.setitem(sys.modules, "grp", None)
    fake_home = tmp_path / "userhome"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    signin = _make_signin_dir(tmp_path)
    # _agy_own_home_scan must not raise ModuleNotFoundError when pwd/grp are missing
    seen = amdx._agy_own_home_scan(str(signin))
    assert os.path.realpath(str(signin)) in seen


def test_agy_own_home_path_and_person_homes_without_pwd(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "pwd", None)
    fake_home = tmp_path / "userhome"
    fake_home.mkdir()
    signin = tmp_path / "signin"
    signin.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    real_home = os.path.realpath(str(fake_home))

    assert amdx._agy_own_home_path() == real_home
    assert amdx._agy_person_homes(str(signin)) == {real_home}
    # When HOME points to the sign-in folder itself, _agy_person_homes excludes it
    assert amdx._agy_person_homes(str(fake_home)) == set()
    # _agy_shown formats paths under the fallback home without importing pwd
    assert amdx._agy_shown(os.path.join(real_home, "project")) == os.path.join("~", "project")


def test_agy_own_parent_ok_without_pwd_or_grp(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "pwd", None)
    monkeypatch.setitem(sys.modules, "grp", None)

    safe_dir = tmp_path / "safe"
    safe_dir.mkdir(mode=0o755)
    os.chmod(safe_dir, 0o755)
    assert amdx._agy_own_parent_ok(str(safe_dir)) is True

    # Group-writable non-sticky dir must fail closed (False), not crash with ModuleNotFoundError
    grp_dir = tmp_path / "grp_writable"
    grp_dir.mkdir(mode=0o775)
    os.chmod(grp_dir, 0o775)
    assert amdx._agy_own_parent_ok(str(grp_dir)) is False


def test_mesh_uid_checks_without_pwd(monkeypatch):
    monkeypatch.setitem(sys.modules, "pwd", None)
    info, problems = amdx._mesh_uid_checks({"mesh": {"proxy_user": "a4sx-proxy"}})
    assert info is None
    assert problems == ["a separate proxy user is supported on Linux only"]


def test_opencode_subreaper_state_handles_windows_cdll_typeerror(monkeypatch):
    import ctypes
    from tests import test_cli_opencode_cells as oc

    def _win_cdll(name, *args, **kwargs):
        if name is None:
            raise TypeError("WinDLL/CDLL(None) is unsupported on Windows")
        raise AssertionError("unexpected call")

    monkeypatch.setattr(ctypes, "CDLL", _win_cdll)
    assert oc._subreaper_state() is None
