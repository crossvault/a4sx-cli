"""Tests for cross-CLI show-once warnings (shown-warnings.json) and cell status unattended note."""
import io
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "cli"))
import amdx  # noqa: E402


class _FakeTTY(io.StringIO):
    def __init__(self, is_tty: bool):
        super().__init__()
        self._tty = is_tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    return tmp_path


def test_emit_warning_once_lifecycle_and_permissions(isolated_state):
    path = amdx._shown_warnings_path()
    non_tty = _FakeTTY(False)
    assert amdx._emit_warning_once("cc_auto_allow|msh_a|default:bypassPermissions", "msg1", stream=non_tty) is True
    assert "msg1" in non_tty.getvalue()
    assert not os.path.lexists(path), "non-TTY must not consume marker"

    tty1 = _FakeTTY(True)
    key = amdx._shown_warning_key("cc_auto_allow", amdx._warning_mesh_key("msh_a", "alpha"), "default:bypassPermissions")
    assert key == "cc_auto_allow|msh_a|default:bypassPermissions"
    assert amdx._emit_warning_once(key, "warn alpha", stream=tty1) is True
    assert "warn alpha" in tty1.getvalue()
    assert os.path.isfile(path)
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600

    # Same key suppressed on next TTY start.
    tty2 = _FakeTTY(True)
    assert amdx._emit_warning_once(key, "warn alpha", stream=tty2) is False
    assert tty2.getvalue() == ""

    # Mesh change shows again once.
    key_beta = amdx._shown_warning_key("cc_auto_allow", amdx._warning_mesh_key("msh_b", "beta"), "default:bypassPermissions")
    tty3 = _FakeTTY(True)
    assert amdx._emit_warning_once(key_beta, "warn beta", stream=tty3) is True
    assert "warn beta" in tty3.getvalue()
    tty4 = _FakeTTY(True)
    assert amdx._emit_warning_once(key_beta, "warn beta", stream=tty4) is False

    # Setting change on same mesh shows again once.
    key_set = amdx._shown_warning_key("cc_auto_allow", amdx._warning_mesh_key("msh_a", "alpha"), "explicit:flag:unasked")
    tty5 = _FakeTTY(True)
    assert amdx._emit_warning_once(key_set, "warn explicit", stream=tty5) is True
    assert "warn explicit" in tty5.getvalue()
    tty6 = _FakeTTY(True)
    assert amdx._emit_warning_once(key_set, "warn explicit", stream=tty6) is False


def test_emit_warning_once_fail_safe(isolated_state, monkeypatch):
    path = amdx._shown_warnings_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)

    # Corrupt JSON -> still shows warning.
    with open(path, "w", encoding="utf-8") as f:
        f.write("{corrupt")
    tty = _FakeTTY(True)
    assert amdx._emit_warning_once("k", "shown corrupt", stream=tty) is True
    assert "shown corrupt" in tty.getvalue()

    # Bad schema -> treated as unseen.
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"v": 2, "shown": {"k": 1}}, f)
    assert amdx._shown_warning_seen("k") is False

    # Symlink -> never suppresses and never modifies target.
    if os.name != "nt":
        victim = isolated_state / "victim.json"
        victim.write_text(json.dumps({"v": 1, "shown": {"k": 1}}), encoding="utf-8")
        os.remove(path)
        os.symlink(str(victim), path)
        tty_sym = _FakeTTY(True)
        assert amdx._emit_warning_once("k", "shown symlink", stream=tty_sym) is True
        assert "shown symlink" in tty_sym.getvalue()
        assert amdx._mark_shown_warning("new_key") is False
        assert "new_key" not in victim.read_text(encoding="utf-8")
        os.remove(path)

    # Write failure -> always shows again on subsequent calls.
    def boom(*_a, **_kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(amdx, "_atomic_write", boom)
    t1, t2 = _FakeTTY(True), _FakeTTY(True)
    assert amdx._emit_warning_once("wf", "warn1", stream=t1) is True
    assert amdx._emit_warning_once("wf", "warn2", stream=t2) is True
    assert "warn1" in t1.getvalue() and "warn2" in t2.getvalue()


def test_cross_cli_key_parity_with_go(isolated_state):
    pre_default = {"auto_allow_default": True, "auto_allow": None}
    assert amdx._auto_allow_warning_setting_key(pre_default, "default", ["--permission-mode", "bypassPermissions"]) == "default:bypassPermissions"
    assert amdx._auto_allow_warning_setting_key(pre_default, "default", ["--permission-mode", "auto"]) == "default:auto"

    pre_explicit = {"auto_allow_default": False, "auto_allow": "--auto-allow-ipc-messages"}
    assert amdx._auto_allow_warning_setting_key(pre_explicit, "--auto-allow-ipc-messages", ["--dangerously-skip-permissions"]) == "explicit:flag:unasked"
    assert amdx._auto_allow_warning_setting_key(pre_explicit, "--auto-allow-ipc-messages", ["--permission-mode", "default"]) == "explicit:flag:asks"
    assert amdx._auto_allow_warning_setting_key(pre_explicit, "the cell's setting `a4sx mesh cell auto-allow w on`", ["--permission-mode", "default"]) == "explicit:cell:asks"
    assert amdx._auto_allow_warning_setting_key(pre_explicit, "config ipc.auto_allow_messages", ["--permission-mode", "default"]) == "explicit:config:asks"


def test_cell_unattended_status_note(isolated_state, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda: {
        "cells": [
            {"name": "cc-on", "instance_id": "ins_1", "auto_allow_ipc": True},
            {"name": "cc-off", "instance_id": "ins_2", "auto_allow_ipc_off": True},
            {"name": "cc-unset", "instance_id": "ins_3"},
        ]
    })
    monkeypatch.setattr(amdx, "_load_config", lambda *_a, **_kw: {})

    on, note = amdx._cell_unattended_status_note("cc-on", {"name": "cc-on", "instance_id": "ins_1"})
    assert on is True and "unattended action: enabled" in note and "mesh cell auto-allow cc-on off" in note

    off, note_off = amdx._cell_unattended_status_note("cc-off", {"name": "cc-off", "instance_id": "ins_2"}, deployed=True)
    assert off is False and note_off == ""

    dep_on, dep_note = amdx._cell_unattended_status_note("cc-unset", {"name": "cc-unset", "instance_id": "ins_3"}, deployed=True)
    assert dep_on is True and "unattended action: enabled" in dep_note

    grok_on, grok_note = amdx._cell_unattended_status_note("cc-on", {"name": "cc-on", "instance_id": "ins_1", "harness": "grok"}, deployed=True)
    assert grok_on is False and grok_note == ""
