"""Regression tests for #3378: migration marker must be created private (0600) at create time.

Ensures `_write_marker` (and both `_migrate_config` paths) never creates
`.migrated-from-agent-mdx` with default 0666-minus-umask (e.g. 0644) and then
tightens it via `os.chmod`, and never writes through a pre-planted symlink.
"""
from __future__ import annotations

import builtins
import os
import pathlib
import stat
import sys

import pytest

from tests._builders import load_python_module

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"

amdx = load_python_module(CLI_FILE, "amdx_cli_3378_marker_priv", cache=False)


def _mode(p: pathlib.Path) -> int:
    return stat.S_IMODE(p.lstat().st_mode)


def _install_marker_creation_guards(monkeypatch):
    """Guard against 0644-then-chmod for MIGRATION_MARKER and capture create-time modes."""
    marker_name = amdx.MIGRATION_MARKER
    created: list[tuple[str, int, int, int]] = []

    real_pf_open = amdx._pf_os.open
    real_chmod = os.chmod
    real_builtin_open = builtins.open

    def _is_marker_path(path) -> bool:
        try:
            name = os.path.basename(os.fspath(path))
        except TypeError:
            return False
        return name == marker_name or name.startswith(marker_name + ".")

    def guarded_pf_open(path, flags, mode=0o777, *args, **kwargs):
        fd = real_pf_open(path, flags, mode, *args, **kwargs)
        if _is_marker_path(path) and (flags & os.O_CREAT):
            created.append((os.fspath(path), flags, mode, stat.S_IMODE(os.fstat(fd).st_mode)))
        return fd

    def guarded_chmod(path, mode, *args, **kwargs):
        if _is_marker_path(path):
            raise AssertionError(f"os.chmod called on migration marker {path!r} (0644-then-chmod regression)")
        return real_chmod(path, mode, *args, **kwargs)

    def guarded_builtin_open(file, mode="r", *args, **kwargs):
        if _is_marker_path(file) and any(m in mode for m in ("w", "a", "x", "+")):
            raise AssertionError(f"builtins.open({file!r}, {mode!r}) used to write migration marker")
        return real_builtin_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(amdx._pf_os, "open", guarded_pf_open)
    monkeypatch.setattr(os, "chmod", guarded_chmod)
    monkeypatch.setattr(builtins, "open", guarded_builtin_open)
    return created


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX O_CREAT/0600 mode test; Windows path covered by test_write_marker_windows_uses_private_create_helper",
)
def test_write_marker_is_created_0600_without_chmod(tmp_path, monkeypatch):
    d = tmp_path / "cfg"
    d.mkdir()
    os.chmod(d, 0o755)
    old = tmp_path / "old-cfg"

    created = _install_marker_creation_guards(monkeypatch)
    prev_umask = os.umask(0o022)
    try:
        amdx._write_marker(str(d), str(old))
    finally:
        os.umask(prev_umask)

    assert created, "expected marker creation via private os.open"
    for path, flags, req_mode, actual_mode in created:
        assert flags & os.O_EXCL, f"expected O_EXCL on {path}"
        if amdx.PF_O_NOFOLLOW:
            assert flags & amdx.PF_O_NOFOLLOW, f"expected O_NOFOLLOW on {path}"
        assert req_mode == 0o600, f"expected create mode 0o600, got {oct(req_mode)}"
        assert actual_mode == 0o600, f"file created with mode {oct(actual_mode)} before any chmod"

    marker = d / amdx.MIGRATION_MARKER
    assert marker.is_file() and not marker.is_symlink()
    assert _mode(marker) == 0o600
    assert f"copied from {old} " in marker.read_text(encoding="utf-8")
    assert [p.name for p in d.iterdir()] == [amdx.MIGRATION_MARKER]


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX O_CREAT/0600 mode test; Windows path covered by test_write_marker_windows_uses_private_create_helper",
)
def test_migrate_config_existing_nonprivate_new_dir_marker_never_world_readable(tmp_path, monkeypatch):
    old = tmp_path / ".config" / "agent-mdx"
    old.mkdir(parents=True)
    (old / "session").write_text("ge_sess_old", encoding="utf-8")

    new = tmp_path / ".config" / "a4sx"
    new.mkdir(parents=True)
    os.chmod(new, 0o755)  # explicitly non-private dir, as in #3378

    created = _install_marker_creation_guards(monkeypatch)
    prev_umask = os.umask(0o022)
    try:
        assert amdx._migrate_config(str(new), str(old)) == str(new)
    finally:
        os.umask(prev_umask)

    assert created
    assert all(req_mode == 0o600 and actual_mode == 0o600 for _, _, req_mode, actual_mode in created)
    marker = new / amdx.MIGRATION_MARKER
    assert marker.is_file()
    assert _mode(marker) == 0o600
    assert f"copied from {old} " in marker.read_text(encoding="utf-8")
    assert not list(new.glob(f"{amdx.MIGRATION_MARKER}.*.tmp"))


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX O_CREAT/0600 mode test; Windows path covered by test_write_marker_windows_uses_private_create_helper",
)
def test_migrate_config_fresh_new_dir_marker_created_private(tmp_path, monkeypatch):
    old = tmp_path / ".config" / "agent-mdx"
    old.mkdir(parents=True)
    (old / "session").write_text("ge_sess_old", encoding="utf-8")
    new = tmp_path / ".config" / "a4sx"

    created = _install_marker_creation_guards(monkeypatch)
    prev_umask = os.umask(0o022)
    try:
        assert amdx._migrate_config(str(new), str(old)) == str(new)
    finally:
        os.umask(prev_umask)

    assert created
    assert all(req_mode == 0o600 and actual_mode == 0o600 for _, _, req_mode, actual_mode in created)
    marker = new / amdx.MIGRATION_MARKER
    assert marker.is_file()
    assert _mode(marker) == 0o600
    assert f"copied from {old} " in marker.read_text(encoding="utf-8")
    assert not list(new.glob(f"{amdx.MIGRATION_MARKER}.*.tmp"))


def test_write_marker_does_not_follow_symlink(tmp_path):
    d = tmp_path / "cfg"
    d.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("untouched", encoding="utf-8")
    os.chmod(victim, 0o644)

    marker = d / amdx.MIGRATION_MARKER
    try:
        os.symlink(victim, marker)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation requires Developer Mode or SeCreateSymbolicLinkPrivilege")
        raise

    amdx._write_marker(str(d), str(tmp_path / "old-cfg"))

    assert victim.read_text(encoding="utf-8") == "untouched"
    if sys.platform != "win32":
        assert _mode(victim) == 0o644
    assert not marker.is_symlink()
    assert marker.is_file()
    if sys.platform != "win32":
        assert _mode(marker) == 0o600


def test_write_marker_windows_uses_private_create_helper(tmp_path, monkeypatch):
    d = tmp_path / "cfg"
    d.mkdir()
    old = tmp_path / "old-cfg"

    win_created: list[str] = []

    def fake_win_create_file(path):
        win_created.append(path)
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_create_file", fake_win_create_file)

    amdx._write_marker(str(d), str(old))

    assert len(win_created) == 1
    assert os.path.dirname(win_created[0]) == str(d)
    assert os.path.basename(win_created[0]).startswith(amdx.MIGRATION_MARKER + ".")
    marker = d / amdx.MIGRATION_MARKER
    assert marker.is_file()
    assert f"copied from {old} " in marker.read_text(encoding="utf-8")
