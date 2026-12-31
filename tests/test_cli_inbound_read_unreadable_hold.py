"""Fail-closed `"hold"` behavior for `amdx._mesh_inbound_read` on unreadable/unparseable/non-regular/oversized
Claude Code settings layers, matching `ipc_proxy.attach_cc_inbound`."""
from __future__ import annotations

import errno
import json
import os
import pathlib
import sys

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_inbound_unreadable_hold", cache=False)
BOM = b"\xef\xbb\xbf"


@pytest.fixture
def env(tmp_path, monkeypatch):
    user_dir = tmp_path / "user-claude"
    cwd = tmp_path / "proj"
    managed = tmp_path / "managed" / "managed-settings.json"
    user_dir.mkdir(parents=True)
    (cwd / ".claude").mkdir(parents=True)
    managed.parent.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(user_dir))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [str(managed)])
    return {
        "user": user_dir / "settings.json",
        "local": cwd / ".claude" / "settings.local.json",
        "project": cwd / ".claude" / "settings.json",
        "managed": managed,
        "cwd": cwd,
    }


def test_missing_layers_are_absent_not_hold(env):
    inbound, layer_mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert inbound == {"user": set(), "strict": set()}
    assert layer_mode == {}
    assert amdx._mesh_inbound_detail([], False, str(env["cwd"])) == ("prompting", "prompting")


def test_enotdir_parent_is_absent_not_hold(tmp_path, monkeypatch):
    not_a_dir = tmp_path / "file-not-dir"
    not_a_dir.write_text("x", encoding="utf-8")
    cwd = tmp_path / "proj"
    cwd.mkdir()
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(not_a_dir))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [str(not_a_dir / "managed-settings.json")])
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(cwd))
    assert inbound == {"user": set(), "strict": set()}


@pytest.mark.parametrize("slot, kind", [
    ("user", "user"),
    ("local", "user"),
    ("project", "strict"),
    ("managed", "strict"),
])
def test_malformed_json_counts_as_hold(env, slot, kind):
    env[slot].write_text("{not valid json", encoding="utf-8")
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound[kind]
    other = "strict" if kind == "user" else "user"
    assert inbound[other] == set()
    if kind == "strict":
        assert amdx._mesh_inbound_detail([], True, str(env["cwd"])) == ("hold", "strict")
        assert amdx._mesh_inbound_layers([], str(env["cwd"])) == (False, False, True)
    else:
        assert amdx._mesh_inbound_detail([], False, str(env["cwd"])) == ("hold", "user")
        assert amdx._mesh_inbound_layers([], str(env["cwd"])) == (False, True, False)


def test_invalid_utf8_counts_as_hold(env):
    env["project"].write_bytes(b"\xff\xfe\xfd")
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


@pytest.mark.parametrize("payload", ["[]", '"accept"', "123", "true", "null"])
def test_non_object_json_counts_as_hold(env, payload):
    env["project"].write_text(payload, encoding="utf-8")
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


def test_recursion_error_in_json_counts_as_hold(env):
    depth = sys.getrecursionlimit() + 500
    env["project"].write_text("[" * depth + "]" * depth, encoding="utf-8")
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


def test_oversized_layer_over_1mib_counts_as_hold(env):
    prefix = '{"crossSessionInbound":"accept","pad":"'
    suffix = '"}'
    # Exactly 1 MiB: valid and parsed normally
    exact_pad = (1 << 20) - len(prefix) - len(suffix)
    env["user"].write_bytes((prefix + "a" * exact_pad + suffix).encode("utf-8"))
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert inbound["user"] == {"accept"}
    # 1 MiB + 1 byte: oversized -> fail closed as "hold"
    env["user"].write_bytes((prefix + "a" * (exact_pad + 1) + suffix).encode("utf-8"))
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert inbound["user"] == {"hold"}


def test_directory_in_place_of_settings_file_counts_as_hold(env):
    env["project"].mkdir()
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


def test_eacces_oserror_platform_independent_counts_as_hold(env, monkeypatch):
    target = str(env["managed"])
    env["managed"].write_text(json.dumps({"crossSessionInbound": "accept"}), encoding="utf-8")
    real_open = os.open

    def fake_open(path, flags, *args, **kwargs):
        if os.path.normcase(os.path.abspath(str(path))) == os.path.normcase(os.path.abspath(target)):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(amdx.os, "open", fake_open)
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]
    assert amdx._mesh_inbound_detail([], True, str(env["cwd"])) == ("hold", "strict")


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="POSIX non-root chmod 000 test",
)
def test_posix_chmod_000_counts_as_hold(env):
    p = env["project"]
    p.write_text(json.dumps({"crossSessionInbound": "accept"}), encoding="utf-8")
    p.chmod(0o000)
    try:
        inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
        assert "hold" in inbound["strict"]
    finally:
        p.chmod(0o600)


@pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(os, "mkfifo"),
    reason="POSIX FIFO test",
)
def test_posix_fifo_counts_as_hold_without_blocking(env):
    p = env["project"]
    os.mkfifo(str(p))
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


def test_utf8_bom_valid_layer_is_parsed(env):
    env["user"].write_bytes(BOM + json.dumps({"crossSessionInbound": "accept"}).encode("utf-8"))
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert inbound["user"] == {"accept"}
    assert inbound["strict"] == set()


@pytest.mark.parametrize("raw", [b"", b"   \n", BOM, BOM + b"  \r\n"])
def test_empty_and_bom_only_layers_count_as_hold(env, raw):
    env["project"].write_bytes(raw)
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]


@pytest.mark.parametrize("val", [None, 123, True, [], {}, "", "bogus", "HOLD", "Allow", "ACCEPT", "Refuse", " hold "])
def test_unknown_wrong_case_or_non_string_cross_session_inbound_counts_as_hold(env, val, monkeypatch):
    monkeypatch.chdir(env["cwd"])
    env["project"].write_text(json.dumps({"crossSessionInbound": val}), encoding="utf-8")
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(env["cwd"]))
    assert "hold" in inbound["strict"]
    # Invalid value (including wrong-case "HOLD" / "Allow") is NOT an explicit "hold" -> texts-3463-1
    expected = (
        f"a4sx: the settings file {env['project']} can't be read or isn't valid, so this cell can't tell whether "
        "messages from other sessions should be held. Nothing was started. Fix the file (for managed settings, ask "
        "your administrator) and start again."
    )
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint_detail([], None, True)
    assert str(e.value) == expected


def test_hosted_launch_explicit_hold_vs_unreadable_layer_messages(env, monkeypatch):
    monkeypatch.chdir(env["cwd"])
    # Explicit crossSessionInbound: "hold" -> IPC_TEXT_HOST_FD_STRICT_HOLD
    env["project"].write_text(json.dumps({"crossSessionInbound": "hold"}), encoding="utf-8")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint_detail([], None, True)
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_STRICT_HOLD

    # Malformed project settings -> verbatim texts-3463-1 with exact failing path
    env["project"].write_text("{broken", encoding="utf-8")
    expected_proj = (
        f"a4sx: the settings file {env['project']} can't be read or isn't valid, so this cell can't tell whether "
        "messages from other sessions should be held. Nothing was started. Fix the file (for managed settings, ask "
        "your administrator) and start again."
    )
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint_detail([], None, True)
    assert str(e.value) == expected_proj

    # Unreadable/malformed managed settings -> verbatim texts-3463-1 with managed path
    env["project"].unlink()
    env["managed"].write_text("{broken", encoding="utf-8")
    expected_managed = (
        f"a4sx: the settings file {env['managed']} can't be read or isn't valid, so this cell can't tell whether "
        "messages from other sessions should be held. Nothing was started. Fix the file (for managed settings, ask "
        "your administrator) and start again."
    )
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint_detail([], None, True)
    assert str(e.value) == expected_managed
