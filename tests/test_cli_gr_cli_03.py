"""Tests for cli/amdx.py, repairs of 1.1.1: part 3."""
from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from cli import amdx


def test_opencode2_jsonc_preserves_comma_before_brace_or_bracket_inside_strings():
    """Strings holding ",}" or ",]" must not have commas stripped as trailing commas."""
    doc = (
        "{\n"
        '  // comment with trailing comma below\n'
        '  "note": "a,]b and c, }d",\n'
        '  "provider": {"p": {"options": {"apiKey": "{env:MY_KEY,}"}}},\n'
        '  "arr": ["x,]", "y, ]",],\n'
        "}\n"
    )
    parsed = amdx._opencode2_jsonc(doc)
    assert parsed == {
        "note": "a,]b and c, }d",
        "provider": {"p": {"options": {"apiKey": "{env:MY_KEY,}"}}},
        "arr": ["x,]", "y, ]"],
    }


def test_opencode2_env_key_missing_ignores_corrupt_comma_inside_env_string(tmp_path, monkeypatch):
    """apiKey "{env:MY_KEY,}" must not be rewritten to "{env:MY_KEY}" by _opencode2_jsonc."""
    cfg_dir = tmp_path / "opencode"
    cfg_dir.mkdir()
    (cfg_dir / "opencode.jsonc").write_text(
        '{"provider": {"p": {"options": {"apiKey": "{env:MY_KEY,}"}}}}\n',
        encoding="utf-8",
    )
    env = {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path)}
    assert amdx._opencode2_env_key_missing("p", env, str(tmp_path)) == "MY_KEY,"


def test_opencode_recap_failed_steer_does_not_leak_into_surviving_prompt(tmp_path, monkeypatch):
    """If a steered prompt fails while turn_ended=False, its output must not be recorded under the survivor."""
    monkeypatch.setattr(amdx, "_opencode_recap_peer_policy", lambda *a, **kw: (set(), set(), set()))
    scope = "mesh-msh_steer1"
    path = str(tmp_path / f"opencode-recap.{scope}.json")
    rec = amdx._OpenCodeRecap(path, "oc-1", scope)
    rec.on_prompt(1, "person question", "person")
    rec.on_prompt(2, "steered message", "mesh")
    rec.on_update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "LEAKED_FROM_REFUSAL"}})
    assert rec.on_prompt_done(2, True, "refusal", False) is None
    rec.on_update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "later reply"}})
    assert rec.on_prompt_done(1, True, "end_turn", True) is None
    assert rec.turns == []
    # Next clean turn still records normally
    rec.on_prompt(3, "clean", "person")
    rec.on_update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"}})
    snap = rec.on_prompt_done(3, True, "end_turn", True)
    assert snap == [{"src": "person", "in": "clean", "out": "ok"}]


def test_agy_own_settings_update_refuses_file_growing_past_limit(tmp_path, monkeypatch):
    """If settings.json grows past AGY_OWN_SETTINGS_MAX between fstat and read, refuse instead of truncating."""
    home = tmp_path / "agy-home"
    app = home / ".gemini" / amdx.AGY_OWN_APP_DATA_DIR
    app.mkdir(parents=True)
    os.chmod(home, 0o700)
    os.chmod(home / ".gemini", 0o700)
    os.chmod(app, 0o700)
    sp = app / "settings.json"
    original = "{}" + (" " * (amdx.AGY_OWN_SETTINGS_MAX + 32))
    sp.write_text(original, encoding="utf-8")

    real_fstat = os.fstat

    def small_fstat(fd):
        st = real_fstat(fd)
        if st.st_size > amdx.AGY_OWN_SETTINGS_MAX and stat.S_ISREG(st.st_mode):
            return os.stat_result((
                st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid,
                16, st.st_atime, st.st_mtime, st.st_ctime,
            ))
        return st

    monkeypatch.setattr(os, "fstat", small_fstat)
    called = []
    with pytest.raises(amdx.ConfigError):
        amdx._agy_own_settings_update(str(home), lambda cur: (called.append(cur), {"agentMode": ""})[1])
    assert called == []
    assert sp.read_text(encoding="utf-8") == original


def test_agy_unshim_nonzero_exit_with_output_does_not_say_named_nothing(tmp_path, monkeypatch, capsys):
    """When `mise which agy` exits non-zero WITH stdout text, the warning must not claim it named nothing."""
    shim = tmp_path / "shims" / "agy"
    shim.parent.mkdir(parents=True)
    shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    shim.chmod(0o755)
    mise = tmp_path / "bin" / "mise"
    mise.parent.mkdir(parents=True)
    mise.write_text("#!/bin/sh\necho /some/output/path\nexit 1\n", encoding="utf-8")
    mise.chmod(0o755)
    monkeypatch.setattr(amdx, "_claude_is_mise_shim", lambda _p: True)
    monkeypatch.setenv("PATH", str(mise.parent) + os.pathsep + os.environ.get("PATH", ""))

    assert amdx._agy_unshim(str(shim)) == str(shim)
    err = capsys.readouterr().err
    assert "`mise which agy` ended with 1" in err
    assert "named nothing" not in err
