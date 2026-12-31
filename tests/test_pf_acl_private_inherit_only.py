"""Tests for pf_acl_private() and sibling Windows DACL helpers handling INHERIT_ONLY_ACE (0x08).

Previously, pf_acl_private (in cli/amdx.py and cli/ipc_proxy.py) and its sibling helpers
(_pf_win_grants, _pf_win_acl_problem, _pf_win_acl_others) skipped all ACEs with flags & 0x08
(INHERIT_ONLY_ACE). That allowed an inherit-only Everyone/Users ACE such as
`icacls <dir> /grant *S-1-1-0:(OI)(IO)R` to pass directory privacy audits even though every
file created inside the directory inherits that ACE.

Matching cli/browser_host.py:_win_dacl_aces_private() (#3494 r4):
- Skip only ACCESS_DENIED ACEs (kind == 1).
- Inspect ALL allow ACEs including INHERIT_ONLY (flags & 0x08).
- Allow CREATOR OWNER (S-1-3-0) ONLY when INHERIT_ONLY (flags & 0x08) is set.
- Fail closed on any other untrusted SID, missing SID, NULL DACL, or unknown ACE kind.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_pf_acl_io_test", cache=False)
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_pf_acl_io_test", cache=False)

_USER = "S-1-5-21-1000-2000-3000-1001"
_OTHER = "S-1-5-21-1000-2000-3000-1002"
_SYSTEM = "S-1-5-18"
_ADMINS = "S-1-5-32-544"
_EVERYONE = "S-1-1-0"
_USERS = "S-1-5-32-545"
_CREATOR_OWNER = "S-1-3-0"
_OWNER_RIGHTS = "S-1-3-4"

_FULL = 0x001F01FF
_READ = 0x00120089
_SYNC = 0x00100000
_OI_CI = 0x01 | 0x02          # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
_OI_IO = 0x01 | 0x08          # OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE
_OI_CI_IO = 0x01 | 0x02 | 0x08

_MODS = [pytest.param(amdx, id="amdx"), pytest.param(ipc, id="ipc_proxy")]


def _icacls(*args: str) -> None:
    res = subprocess.run(["icacls", *args], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"icacls {' '.join(args)} failed: {res.stdout}\n{res.stderr}"


# ---- Pure Linux-testable unit tests for pf_acl_aces_private() (amdx + ipc_proxy) ------------------------------------

@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_aces_private_everyone_inherit_only_rejected(mod):
    """Everyone with INHERIT_ONLY_ACE (0x08) must be rejected because child files inherit it."""
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]
    aces_read = base + [(0, _OI_IO, _READ, _EVERYONE)]
    assert mod.pf_acl_aces_private(_USER, aces_read, _USER) is False
    assert mod.pf_acl_aces_private(_USER, aces_read, _USER, write_only=True) is True

    aces_write = base + [(0, _OI_IO, _FULL, _EVERYONE)]
    assert mod.pf_acl_aces_private(_USER, aces_write, _USER) is False
    assert mod.pf_acl_aces_private(_USER, aces_write, _USER, write_only=True) is False

    aces_users = base + [(0, _OI_CI_IO, _READ, _USERS)]
    assert mod.pf_acl_aces_private(_USER, aces_users, _USER) is False


@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_aces_private_creator_owner_inherit_only_rules(mod):
    """CREATOR OWNER (S-1-3-0) is accepted ONLY when INHERIT_ONLY (0x08) is set, and rejected without it."""
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]

    aces_io = base + [(0, _OI_CI_IO, _FULL, _CREATOR_OWNER)]
    assert mod.pf_acl_aces_private(_USER, aces_io, _USER) is True
    assert mod.pf_acl_aces_private(_USER, aces_io, _USER, write_only=True) is True

    aces_direct = base + [(0, _OI_CI, _FULL, _CREATOR_OWNER)]
    assert mod.pf_acl_aces_private(_USER, aces_direct, _USER) is False
    assert mod.pf_acl_aces_private(_USER, aces_direct, _USER, write_only=True) is False


@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_aces_private_deny_ace_skipped(mod):
    """ACCESS_DENIED ACEs (kind == 1) are skipped whether direct or inherit-only."""
    aces = [
        (1, 0x00, _FULL, _EVERYONE),
        (1, _OI_IO, _FULL, _USERS),
        (0, _OI_CI, _FULL, _USER),
        (0, _OI_CI, _FULL, _SYSTEM),
    ]
    assert mod.pf_acl_aces_private(_USER, aces, _USER) is True
    assert mod.pf_acl_aces_private(_USER, aces, _USER, write_only=True) is True


@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_aces_private_unknown_ace_kind_fails_closed(mod):
    """Unknown/object/callback ACE types (kind not in (0, 1)) fail closed even with INHERIT_ONLY set."""
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]
    for bad_kind in (5, 9, 10):
        assert mod.pf_acl_aces_private(_USER, base + [(bad_kind, 0x00, _FULL, _USER)], _USER) is False
        assert mod.pf_acl_aces_private(_USER, base + [(bad_kind, _OI_IO, _FULL, _USER)], _USER) is False


@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_aces_private_fail_closed_edge_cases(mod):
    """NULL DACL, empty user_sid, missing SID in ACE, foreign owner, and OWNER RIGHTS rules fail closed."""
    base = [(0, _OI_CI, _FULL, _USER)]
    assert mod.pf_acl_aces_private(_USER, None, _USER) is False
    assert mod.pf_acl_aces_private(_USER, base, "") is False
    assert mod.pf_acl_aces_private(_USER, base, None) is False
    assert mod.pf_acl_aces_private(_OTHER, base, _USER) is False
    assert mod.pf_acl_aces_private(_USER, base + [(0, _OI_IO, _READ, None)], _USER) is False
    assert mod.pf_acl_aces_private(_USER, base + [(0, _OI_IO, _READ, "")], _USER) is False
    # SYNCHRONIZE-only ACE is harmless even for Everyone
    assert mod.pf_acl_aces_private(_USER, base + [(0, _OI_IO, _SYNC, _EVERYONE)], _USER) is True
    # OWNER RIGHTS with INHERIT_ONLY: trusted only when owner is user or SYSTEM
    aces_or = [(0, _OI_IO, _FULL, _OWNER_RIGHTS)]
    assert mod.pf_acl_aces_private(_USER, aces_or, _USER) is True
    assert mod.pf_acl_aces_private(_SYSTEM, aces_or, _USER) is True
    assert mod.pf_acl_aces_private(_ADMINS, aces_or, _USER) is False
    # Optional is_admin_member callback trusts enabled admin accounts
    aces_other = base + [(0, _OI_IO, _FULL, _OTHER)]
    assert mod.pf_acl_aces_private(_USER, aces_other, _USER, is_admin_member=lambda s: s == _OTHER) is True
    assert mod.pf_acl_aces_private(_USER, aces_other, _USER, is_admin_member=lambda _s: False) is False


@pytest.mark.parametrize("mod", _MODS)
def test_pf_acl_private_delegates_with_pf_uid(mod, monkeypatch):
    """pf_acl_private() enforces the exact same INHERIT_ONLY rules via pf_uid() and _pf_win_admin_member."""
    monkeypatch.setattr(mod, "pf_uid", lambda: _USER)
    monkeypatch.setattr(mod, "_pf_win_admin_member", lambda _sid: False)
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]
    assert mod.pf_acl_private(_USER, base + [(0, _OI_IO, _READ, _EVERYONE)]) is False
    assert mod.pf_acl_private(_USER, base + [(0, _OI_CI_IO, _FULL, _CREATOR_OWNER)]) is True
    assert mod.pf_acl_private(_USER, base + [(0, _OI_CI, _FULL, _CREATOR_OWNER)]) is False
    assert mod.pf_acl_private(_USER, base + [(1, _OI_IO, _FULL, _EVERYONE)]) is True
    assert mod.pf_acl_private(_USER, base + [(5, _OI_IO, _FULL, _USER)]) is False


# ---- Sibling helpers in cli/amdx.py (_pf_win_grants, _pf_win_acl_problem, _pf_win_acl_others) -----------------------

def test_pf_win_grants_inherit_only_parity(monkeypatch):
    """_pf_win_grants() mirrors pf_acl_private() on INHERIT_ONLY ACEs, CREATOR OWNER, deny, and unknown ACEs."""
    monkeypatch.setattr(amdx, "pf_uid", lambda: _USER)
    monkeypatch.setattr(amdx, "_pf_win_admin_member", lambda _sid: False)
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]

    # Everyone with INHERIT_ONLY is reported
    grants, unchecked = amdx._pf_win_grants((_USER, base + [(0, _OI_IO, _READ, _EVERYONE)]))
    assert grants == [(_EVERYONE, _READ)] and unchecked is False

    # CREATOR OWNER with INHERIT_ONLY is allowed (not reported)
    grants, unchecked = amdx._pf_win_grants((_USER, base + [(0, _OI_CI_IO, _FULL, _CREATOR_OWNER)]))
    assert grants == [] and unchecked is False

    # CREATOR OWNER without INHERIT_ONLY is reported
    grants, unchecked = amdx._pf_win_grants((_USER, base + [(0, _OI_CI, _FULL, _CREATOR_OWNER)]))
    assert grants == [(_CREATOR_OWNER, _FULL)] and unchecked is False

    # Deny ACE skipped
    grants, unchecked = amdx._pf_win_grants((_USER, base + [(1, _OI_IO, _FULL, _EVERYONE)]))
    assert grants == [] and unchecked is False

    # Unknown ACE kind (even with INHERIT_ONLY) sets unchecked=True
    grants, unchecked = amdx._pf_win_grants((_USER, base + [(5, _OI_IO, _FULL, _USER)]))
    assert grants == [] and unchecked is True


def test_pf_win_acl_problem_inherit_only_parity(monkeypatch):
    """_pf_win_acl_problem() reports the same INHERIT_ONLY failures as pf_acl_private()."""
    monkeypatch.setattr(amdx, "pf_uid", lambda: _USER)
    monkeypatch.setattr(amdx, "_pf_win_admin_member", lambda _sid: False)
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]

    # Everyone with INHERIT_ONLY -> named problem
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_IO, _READ, _EVERYONE)]))
    sid, msg, is_owner = amdx._pf_win_acl_problem("C:\\fake", write_only=False)
    assert sid == _EVERYONE and "Everyone" in msg and is_owner is False

    # CREATOR OWNER with INHERIT_ONLY -> no ACE problem (falls through to default)
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_CI_IO, _FULL, _CREATOR_OWNER)]))
    sid, msg, is_owner = amdx._pf_win_acl_problem("C:\\fake", write_only=False)
    assert sid is None and msg == "isn't private to you" and is_owner is False

    # CREATOR OWNER without INHERIT_ONLY -> named problem
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_CI, _FULL, _CREATOR_OWNER)]))
    sid, msg, is_owner = amdx._pf_win_acl_problem("C:\\fake", write_only=False)
    assert sid == _CREATOR_OWNER and "Creator owner" in msg and is_owner is False

    # Deny ACE skipped -> no ACE problem
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(1, _OI_IO, _FULL, _EVERYONE)]))
    sid, msg, is_owner = amdx._pf_win_acl_problem("C:\\fake", write_only=False)
    assert sid is None and msg == "isn't private to you" and is_owner is False

    # Unknown ACE kind even with INHERIT_ONLY -> unchecked problem
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(5, _OI_IO, _FULL, _USER)]))
    sid, msg, is_owner = amdx._pf_win_acl_problem("C:\\fake", write_only=False)
    assert sid is None and "can't check" in msg and is_owner is False


def test_pf_win_acl_others_inherit_only_parity(monkeypatch):
    """_pf_win_acl_others() includes inherit-only Everyone readers and excludes inherit-only CREATOR OWNER."""
    monkeypatch.setattr(amdx, "pf_uid", lambda: _USER)
    base = [(0, _OI_CI, _FULL, _USER), (0, _OI_CI, _FULL, _SYSTEM)]

    # Everyone with INHERIT_ONLY read -> reported as Everyone
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_IO, _READ, _EVERYONE)]))
    assert amdx._pf_win_acl_others("C:\\fake") == ["Everyone"]

    # CREATOR OWNER with INHERIT_ONLY -> NOT reported (falls back to ["other accounts"])
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_CI_IO, _FULL, _CREATOR_OWNER)]))
    assert amdx._pf_win_acl_others("C:\\fake") == ["other accounts"]

    # CREATOR OWNER without INHERIT_ONLY -> reported
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda _p: (_USER, base + [(0, _OI_CI, _FULL, _CREATOR_OWNER)]))
    assert amdx._pf_win_acl_others("C:\\fake") == ["Creator owner"]

    # Direct deny ACE still masks direct allow ACE for same SID
    monkeypatch.setattr(
        amdx,
        "_pf_win_read_acl",
        lambda _p: (_USER, base + [(1, 0x00, _READ, _USERS), (0, 0x00, _READ, _USERS)]),
    )
    assert amdx._pf_win_acl_others("C:\\fake") == ["other accounts"]


# ---- Real Windows icacls integration tests (skipped on non-Windows) -------------------------------------------------

@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL icacls integration test")
@pytest.mark.parametrize("mod", _MODS)
def test_windows_pf_owned_private_rejects_inherit_only_everyone_ace(tmp_path, mod):
    """Real Windows DACL: icacls *S-1-1-0:(OI)(IO)R on a private dir is rejected by pf_owned_private/pf_acl_private."""
    d = tmp_path / f"priv_{mod.__name__}"
    mod.pf_mkdir_private(str(d))
    assert mod.pf_owned_private(str(d)) is True

    _icacls(str(d), "/grant", "*S-1-1-0:(OI)(IO)R")
    acl = mod._pf_win_read_acl(str(d))
    assert acl is not None
    assert mod.pf_acl_private(acl[0], acl[1]) is False
    assert mod.pf_owned_private(str(d)) is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL icacls integration test")
@pytest.mark.parametrize("mod", _MODS)
def test_windows_pf_owned_private_accepts_inherit_only_creator_owner_ace(tmp_path, mod):
    """Real Windows DACL: icacls *S-1-3-0:(OI)(CI)(IO)F on a private dir is accepted by pf_owned_private."""
    d = tmp_path / f"priv_co_{mod.__name__}"
    mod.pf_mkdir_private(str(d))
    _icacls(str(d), "/grant", "*S-1-3-0:(OI)(CI)(IO)F")
    acl = mod._pf_win_read_acl(str(d))
    assert acl is not None
    assert mod.pf_acl_private(acl[0], acl[1]) is True
    assert mod.pf_owned_private(str(d)) is True
