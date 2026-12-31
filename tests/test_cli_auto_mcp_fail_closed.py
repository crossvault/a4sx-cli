"""Security tests for _mesh_auto_mcp_setting fail-closed alignment with _mesh_settings_layer."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_auto_mcp_fail_closed", cache=False)


@pytest.fixture
def env_layers(tmp_path, monkeypatch):
    user_dir = tmp_path / "user-claude"
    managed = tmp_path / "managed" / "managed-settings.json"
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(user_dir))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [str(managed)])
    return tmp_path, user_dir, managed


def test_clean_and_missing_layers_are_allowed(env_layers):
    tmp_path, user_dir, _managed = env_layers
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None

    proj = tmp_path / ".claude" / "settings.json"
    proj.parent.mkdir(parents=True, exist_ok=True)
    proj.write_bytes(b"\xef\xbb\xbf" + json.dumps({"enableAllProjectMcpServers": False}).encode("utf-8"))
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None

    # BOM-only empty file is treated as an empty object, not broken JSON
    user_dir.mkdir(parents=True, exist_ok=True)
    (user_dir / "settings.json").write_bytes(b"\xef\xbb\xbf")
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None


def _expected_fail(path: pathlib.Path, what: str) -> str:
    return (
        f"mesh mode can't start: the settings file {amdx._tilde(str(path))} is {what}, so a4sx can't check that "
        "enableAllProjectMcpServers is off. Fix the file (for managed settings, ask your administrator) "
        "and start again."
    )


@pytest.mark.parametrize(
    "payload",
    [
        '{\n  // comment accepted by JSONC parsers\n  "enableAllProjectMcpServers": true,\n}',
        '{"enableAllProjectMcpServers": true,}',
        "not json at all",
        "[1, 2, 3]",
    ],
)
def test_invalid_or_non_object_json_fails_closed(env_layers, payload):
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(payload, encoding="utf-8")

    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg == _expected_fail(p, "not valid JSON")
    assert "remove the file" not in msg.lower()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO test")
def test_posix_fifo_is_refused_without_hanging(env_layers):
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(str(p))

    t0 = time.monotonic()
    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    elapsed = time.monotonic() - t0

    assert elapsed < 2.0, f"FIFO check took too long ({elapsed:.2f}s)"
    assert msg == _expected_fail(p, "unreadable or not a regular file")


def test_deeply_nested_json_recursion_error_fails_closed(env_layers):
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    depth = 50000
    nested = "[" * depth + "]" * depth
    assert len(nested) < (1 << 20), "payload must fit under size cap so json.loads hits RecursionError"
    with pytest.raises(RecursionError):
        json.loads(nested)
    p.write_text(nested, encoding="utf-8")

    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg == _expected_fail(p, "not valid JSON")


def test_managed_settings_enable_all_project_mcp_servers_is_refused(env_layers):
    tmp_path, _user_dir, managed = env_layers
    managed.parent.mkdir(parents=True, exist_ok=True)
    managed.write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")

    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg is not None
    assert "mesh mode refuses enableAllProjectMcpServers" in msg


def test_managed_settings_dropin_dir_is_checked(tmp_path, monkeypatch):
    user_dir = tmp_path / "user-claude"
    managed_dir = tmp_path / "managed-root"
    dropin = managed_dir / "managed-settings.d"
    dropin.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(user_dir))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_dirs", lambda: [str(managed_dir)])

    (dropin / "10-clean.json").write_text(json.dumps({"enableAllProjectMcpServers": False}), encoding="utf-8")
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None

    (dropin / "20-auto-mcp.json").write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")
    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg is not None
    assert "mesh mode refuses enableAllProjectMcpServers" in msg


def test_managed_settings_dropin_uppercase_json_is_checked(tmp_path, monkeypatch):
    user_dir = tmp_path / "user-claude"
    managed_dir = tmp_path / "managed-root"
    dropin = managed_dir / "managed-settings.d"
    dropin.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(user_dir))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_dirs", lambda: [str(managed_dir)])

    (dropin / "50-X.JSON").write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")
    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg is not None
    assert "mesh mode refuses enableAllProjectMcpServers" in msg


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink test")
def test_symlinked_user_settings_is_followed(env_layers):
    tmp_path, user_dir, _managed = env_layers
    dotfiles = tmp_path / "dotfiles"
    dotfiles.mkdir()
    target = dotfiles / "claude-settings.json"
    user_dir.mkdir(parents=True, exist_ok=True)
    link = user_dir / "settings.json"
    link.symlink_to(target)

    target.write_text(json.dumps({"enableAllProjectMcpServers": False}), encoding="utf-8")
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None

    target.write_text(json.dumps({"enableAllProjectMcpServers": True}), encoding="utf-8")
    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg is not None
    assert "mesh mode refuses enableAllProjectMcpServers" in msg


def test_oversized_settings_file_fails_closed(env_layers):
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b" " * ((1 << 20) + 16))

    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg == _expected_fail(p, "too large")


def test_unreadable_eacces_settings_file_fails_closed(env_layers, monkeypatch):
    import errno
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"enableAllProjectMcpServers": False}), encoding="utf-8")

    if sys.platform != "win32" and hasattr(os, "geteuid") and os.geteuid() != 0:
        p.chmod(0o000)
        try:
            msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
        finally:
            p.chmod(0o600)
    else:
        real_open = amdx.pf_open_regular
        def _deny(path, *a, **k):
            if os.path.abspath(str(path)) == os.path.abspath(str(p)):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_open(path, *a, **k)
        monkeypatch.setattr(amdx, "pf_open_regular", _deny)
        msg = amdx._mesh_auto_mcp_setting(str(tmp_path))

    assert msg == _expected_fail(p, "unreadable or not a regular file")


def test_read_oserror_settings_file_fails_closed(env_layers, monkeypatch):
    import errno
    tmp_path, _user_dir, _managed = env_layers
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"enableAllProjectMcpServers": False}), encoding="utf-8")

    class _FailingReader:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self, *_a):
            raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(amdx.os, "fdopen", lambda *a, **k: _FailingReader())
    msg = amdx._mesh_auto_mcp_setting(str(tmp_path))
    assert msg == _expected_fail(p, "unreadable")


def test_mesh_settings_layer_and_json_catch_recursion_error(tmp_path):
    p = tmp_path / "nested.json"
    depth = 50000
    nested = "[" * depth + "]" * depth
    assert len(nested) < (1 << 20)
    with pytest.raises(RecursionError):
        json.loads(nested)
    p.write_text(nested, encoding="utf-8")

    assert amdx._mesh_settings_layer(str(p)) == (True, True)
    assert amdx._mesh_settings_json(str(p)) is None
