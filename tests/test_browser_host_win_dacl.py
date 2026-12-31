"""Windows DACL verification for cli/browser_host.py profile_why()."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
bh = load_python_module(ROOT / "cli" / "browser_host.py", "browser_host_win_dacl", cache=False)


def _icacls(*args: str) -> None:
    res = subprocess.run(["icacls", *args], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"icacls {' '.join(args)} failed: {res.stdout}\n{res.stderr}"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL test")
def test_profile_why_windows_private_dir_accepted(tmp_path):
    """A profile dir with a protected DACL granting access only to the current user and SYSTEM is accepted."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    prof = tmp_path / "profile"
    amdx.pf_mkdir_private(str(prof))
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL test")
def test_profile_why_windows_everyone_ace_refused(tmp_path):
    """A profile dir with an extra Everyone (*S-1-1-0) ACE is refused by profile_why() on Windows."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    prof = tmp_path / "profile_open"
    amdx.pf_mkdir_private(str(prof))
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) is None
    _icacls(str(prof), "/grant", "*S-1-1-0:(OI)(CI)R")
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) == "not a private folder of yours"


def test_profile_why_nt_branch_calls_win_dir_private(tmp_path, monkeypatch):
    """When os.name == 'nt', profile_why() delegates privacy verification to _win_dir_private() (fail-closed)."""
    prof = tmp_path / "profile_mock"
    prof.mkdir(mode=0o700)
    monkeypatch.setattr(bh.os, "name", "nt")
    monkeypatch.setattr(bh, "_win_dir_private", lambda _p: False)
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) == "not a private folder of yours"
    monkeypatch.setattr(bh, "_win_dir_private", lambda _p: True)
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows path normalization test")
def test_profile_why_windows_personal_profile_mixed_slashes_and_case_refused(tmp_path):
    """Personal browser profile paths with mixed '/' vs '\\' and case differences are refused on Windows."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    home = tmp_path / "UserHome"
    chrome_dir = home / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    chrome_dir.mkdir(parents=True)
    amdx.pf_make_private(str(chrome_dir), is_dir=True)
    mixed = str(chrome_dir).replace("\\", "/").lower()
    expected = str(chrome_dir).upper()
    assert bh.profile_why(mixed, expected, home=str(home)) == "a browser's own profile"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL + unlink-after-close test")
def test_codex_key_file_take_windows_dacl_and_unlink(tmp_path):
    """_codex_key_file_take() enforces Windows DACL and deletes the one-time key file after closing fd."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    pdir = tmp_path / "priv"
    amdx.pf_mkdir_private(str(pdir))

    # 1. Private key file: read once and deleted
    k1 = pdir / "key_ok"
    k1.write_text("secret-token-123\n", encoding="utf-8")
    amdx.pf_make_private(str(k1), is_dir=False)
    assert amdx._codex_key_file_take(str(k1)) == "secret-token-123"
    assert not k1.exists()

    # 2. Everyone-readable key file: refused AND still deleted
    k2 = pdir / "key_open"
    k2.write_text("secret-token-456\n", encoding="utf-8")
    amdx.pf_make_private(str(k2), is_dir=False)
    _icacls(str(k2), "/grant", "*S-1-1-0:R")
    assert amdx._codex_key_file_take(str(k2)) == ""
    assert not k2.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows unlink-after-close test")
def test_codex_cell_refusal_windows_unlink_after_close(tmp_path):
    """_codex_cell_refusal() reads the refusal code and actually deletes the refused file on Windows."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    sock = tmp_path / "codex.sock"
    refused = tmp_path / amdx.CODEX_REFUSED_FILE
    refused.write_text(f"{amdx.CODEX_RC_NO_LOGIN}\n", encoding="utf-8")
    assert amdx._codex_cell_refusal(str(sock)) == amdx.CODEX_RC_NO_LOGIN
    assert not refused.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows inherit-only DACL test")
def test_profile_why_windows_inherit_only_everyone_ace_refused(tmp_path):
    """An inherit-only Everyone ACE ((OI)(IO)R) on a profile dir is refused because child files inherit it."""
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_dacl_test", cache=False)
    prof = tmp_path / "profile_io_everyone"
    amdx.pf_mkdir_private(str(prof))
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) is None
    _icacls(str(prof), "/grant", "*S-1-1-0:(OI)(IO)R")
    assert bh.profile_why(str(prof), str(prof), home=str(tmp_path / "home")) == "not a private folder of yours"


# ---- Pure unit tests for _win_dacl_aces_private() (run on all platforms including Linux) ----------------------------
_USER = "S-1-5-21-1000-2000-3000-1001"
_OTHER = "S-1-5-21-1000-2000-3000-1002"
_SYSTEM = "S-1-5-18"
_ADMINS = "S-1-5-32-544"
_EVERYONE = "S-1-1-0"
_CREATOR_OWNER = "S-1-3-0"
_OWNER_RIGHTS = "S-1-3-4"
_FULL = 0x001F01FF
_READ = 0x00120089
_OI_IO = 0x01 | 0x08  # OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE


def test_win_dacl_aces_private_inherit_only_everyone_refused():
    """(OI)(IO) Everyone:R must be refused because newly created files in the profile dir inherit it."""
    aces = [
        (0, 0x03, _FULL, _USER),
        (0, 0x03, _FULL, _SYSTEM),
        (0, _OI_IO, _READ, _EVERYONE),
    ]
    assert bh._win_dacl_aces_private(_USER, _USER, True, aces) is False


def test_win_dacl_aces_private_inherit_only_creator_owner_accepted():
    """(OI)(IO) CREATOR OWNER:F is accepted when INHERIT_ONLY is set, but refused without INHERIT_ONLY."""
    aces_io = [
        (0, 0x03, _FULL, _USER),
        (0, 0x03, _FULL, _SYSTEM),
        (0, _OI_IO, _FULL, _CREATOR_OWNER),
    ]
    assert bh._win_dacl_aces_private(_USER, _USER, True, aces_io) is True
    aces_direct = [
        (0, 0x03, _FULL, _USER),
        (0, 0x03, _FULL, _CREATOR_OWNER),
    ]
    assert bh._win_dacl_aces_private(_USER, _USER, True, aces_direct) is False


def test_win_dacl_aces_private_null_dacl_refused():
    """A NULL DACL (dacl_present=False) grants Everyone full access and must be refused."""
    assert bh._win_dacl_aces_private(_USER, _USER, False, []) is False


def test_win_dacl_aces_private_foreign_owner_refused():
    """A directory owned by another user SID must be refused."""
    aces = [(0, 0x03, _FULL, _USER)]
    assert bh._win_dacl_aces_private(_OTHER, _USER, True, aces) is False
    # OWNER RIGHTS with Administrators owner is also refused
    aces_or = [(0, 0x03, _FULL, _OWNER_RIGHTS)]
    assert bh._win_dacl_aces_private(_ADMINS, _USER, True, aces_or) is False
    assert bh._win_dacl_aces_private(_USER, _USER, True, aces_or) is True


def test_win_dacl_aces_private_unknown_ace_type_refused():
    """Unknown/object/callback ACE types (kind not in (0, 1)) must fail closed."""
    aces = [
        (0, 0x03, _FULL, _USER),
        (5, 0x00, _FULL, _USER),  # ACCESS_ALLOWED_OBJECT_ACE_TYPE
    ]
    assert bh._win_dacl_aces_private(_USER, _USER, True, aces) is False


